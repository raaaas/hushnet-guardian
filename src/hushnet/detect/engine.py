"""Sliding-window detection engine.

Feed it ParsedFrame objects; it learns the target AP, maintains AP/client
registries, evaluates the v1 rule set and emits deduplicated Alert objects.
No I/O: persistence and WebSocket fan-out are injected through ``on_alert``.
"""
from __future__ import annotations

import time
from collections import deque
from typing import Any, Callable, Optional

from ..dot11 import constants as C
from ..dot11.parser import ParsedFrame
from ..models import Alert, AccessPoint, Client, severity_rank, now
from .rules import RULES, rule_meta

AlertCallback = Callable[[Alert, bool], Optional[int]]


class DetectionEngine:
    def __init__(self, target_ssid: str = "HOME_NETWORK",
                 target_bssid: Optional[str] = None,
                 muted_rules: Optional[list[str]] = None,
                 thresholds: Optional[dict[str, int]] = None,
                 on_alert: Optional[AlertCallback] = None) -> None:
        self.target_ssid = target_ssid
        self.target_bssid = target_bssid.lower() if target_bssid else None
        self.muted_rules = set(muted_rules or [])
        self.thresholds = {
            "deauth_flood": 10, "deauth_window": 10,
            "auth_flood": 20, "auth_macs": 10,
            "beacon_flood": 10, "wps_attack": 5, "probe_flood": 50,
            "window": 10, "handshake_window": 15, "dedup_seconds": 60,
        }
        if thresholds:
            self.thresholds.update({k: int(v) for k, v in thresholds.items() if v is not None})
        self.on_alert = on_alert

        # Registries
        self.aps: dict[str, AccessPoint] = {}
        self.clients: dict[str, Client] = {}
        self.legit: dict[str, dict[str, Any]] = {}
        self.suspects: dict[str, dict[str, Any]] = {}

        # Sliding windows
        self._deauth: deque[tuple[float, str, str, int, bool]] = deque()
        self._auth: deque[tuple[float, str]] = deque()
        self._beacons: deque[tuple[float, str]] = deque()
        self._wps: deque[tuple[float, str, bool]] = deque()
        self._probes: deque[tuple[float, str, str]] = deque()
        self._eapol: deque[tuple[float]] = deque()

        # Channel learning: only a corroborated DS-IE value may retune the monitor.
        self.learned_channel: Optional[int] = None
        self._channel_candidate: Optional[dict[str, Any]] = None

        # Alerts / dedup
        self._open: dict[tuple, Alert] = {}
        self._last_emit: dict[tuple, float] = {}
        self._last_deauth_burst = 0.0
        self._last_wps_burst = 0.0
        self._prune_at = 0.0

        # Counters
        self.frames = 0
        self.frames_by_type: dict[str, int] = {"mgmt": 0, "ctrl": 0, "data": 0}
        self.rule_hits: dict[str, int] = {rule: 0 for rule in RULES}
        self.last_frame_ts = 0.0
        self.started_at = now()

    # ------------------------------------------------------------------
    # configuration
    # ------------------------------------------------------------------
    def update_config(self, *, target_ssid: Optional[str] = None,
                      target_bssid: Optional[str] = None,
                      muted_rules: Optional[list[str]] = None,
                      thresholds: Optional[dict[str, int]] = None,
                      reset_learning: bool = False) -> None:
        if target_ssid is not None and target_ssid != self.target_ssid:
            self.target_ssid = target_ssid
            reset_learning = True
        if target_bssid is not None:
            new = target_bssid.lower() or None
            if new != self.target_bssid:
                self.target_bssid = new
                reset_learning = True
        if muted_rules is not None:
            self.muted_rules = set(muted_rules)
        if thresholds:
            self.thresholds.update({k: int(v) for k, v in thresholds.items()
                                    if v is not None})
        if reset_learning:
            self.reset_learning()

    def reset_learning(self) -> None:
        self.legit.clear()
        self.suspects.clear()
        self.learned_channel = None
        self._channel_candidate = None
        for ap in self.aps.values():
            ap.is_target = False

    def set_on_alert(self, cb: Optional[AlertCallback]) -> None:
        self.on_alert = cb

    # ------------------------------------------------------------------
    # main entry
    # ------------------------------------------------------------------
    def process(self, f: ParsedFrame, channel_hint: Optional[int] = None) -> list[Alert]:
        """Evaluate one parsed frame. Returns alerts created/updated this call."""
        emitted: list[Alert] = []
        if f is None:
            return emitted
        if not f.ts:
            f.ts = now()
        if f.channel is None and channel_hint:
            f.channel = channel_hint
        self.frames += 1
        self.last_frame_ts = f.ts
        self.frames_by_type[f.type] = self.frames_by_type.get(f.type, 0) + 1
        self._prune(f.ts)

        if f.type == "mgmt":
            if f.is_beacon:
                emitted += self._on_beacon(f)
            elif f.is_probe_req:
                emitted += self._on_probe_req(f)
            if f.is_deauth_like:
                emitted += self._on_deauth(f)
            if f.is_auth_like:
                emitted += self._on_auth(f)
            if f.wps:
                emitted += self._on_wps(f)
        elif f.type == "data":
            if f.eapol:
                emitted += self._on_eapol(f)
            if f.wps_eap:
                emitted += self._on_wps(f)
        elif f.type == "ctrl":
            pass

        self._track_client(f)
        return emitted

    # ------------------------------------------------------------------
    # registries
    # ------------------------------------------------------------------
    def _is_target_ssid(self, ssid: Optional[str]) -> bool:
        if not ssid:
            return False
        return ssid == self.target_ssid

    def _target_match(self, bssid: Optional[str]) -> bool:
        if not bssid:
            return False
        if self.target_bssid:
            return bssid.lower() == self.target_bssid
        if bssid in self.legit:
            return True
        # Before the first beacon, a broadcast attack is still attributable.
        return not self.legit

    def _register_ap(self, f: ParsedFrame) -> AccessPoint:
        bssid = f.bssid or ""
        ap = self.aps.get(bssid)
        if ap is None:
            ap = AccessPoint(
                bssid=bssid, ssid=f.ssid or "", channel=f.channel, rssi=f.rssi,
                security=f.security, vendor=C.vendor_for(bssid),
                first_seen=f.ts, last_seen=f.ts,
                is_target=self._is_target_ssid(f.ssid))
            self.aps[bssid] = ap
        else:
            ap.last_seen = f.ts
            ap.beacons += 1
            if f.ssid:
                ap.ssid = f.ssid
            if f.channel:
                ap.channel = f.channel
            ap.rssi = f.rssi
            if f.security:
                ap.security = f.security
        return ap

    def _track_client(self, f: ParsedFrame) -> None:
        mac = f.source
        if not mac or C.is_broadcast(mac) or C.is_multicast(mac):
            return
        if f.type == "ctrl":
            return
        # Beacons/probe responses are APs, and any known AP must not be listed as a station.
        if f.is_beacon or f.subtype in ("probe_resp", "assoc_resp", "reassoc_resp"):
            return
        if mac in self.aps:
            return
        c = self.clients.get(mac)
        if c is None:
            bssid = f.bssid if f.bssid and not C.is_broadcast(f.bssid) else None
            c = Client(mac=mac, bssid=bssid, rssi=f.rssi, first_seen=f.ts,
                       last_seen=f.ts, is_random=C.is_locally_administered(mac),
                       vendor=C.vendor_for(mac))
            self.clients[mac] = c
        else:
            c.last_seen = f.ts
            c.rssi = f.rssi
            if f.bssid and not C.is_broadcast(f.bssid):
                c.bssid = f.bssid
        if f.is_probe_req:
            c.probes += 1
            if f.ssid:
                c.ssid_probed = f.ssid

    # ------------------------------------------------------------------
    # rules
    # ------------------------------------------------------------------
    def _on_beacon(self, f: ParsedFrame) -> list[Alert]:
        emitted: list[Alert] = []
        if not f.bssid:
            return emitted
        bssid = f.bssid
        target_ssid = self._is_target_ssid(f.ssid)
        pinned = self.target_bssid is not None and bssid.lower() == self.target_bssid
        target = target_ssid or pinned
        if not target:
            self._register_ap(f)
            return emitted

        self._register_ap(f)
        self.aps[bssid].is_target = True
        self._learn_channel(f, bssid)

        # Beacon flood accounting (all BSSIDs claiming the target SSID).
        if target_ssid:
            self._beacons.append((f.ts, bssid))
            self._trim(self._beacons, self.thresholds["window"], f.ts, key_ts=0)
            distinct = {b for _, b in self._beacons}
            if len(distinct) >= self.thresholds["beacon_flood"]:
                emitted += self._emit(
                    rule="beacon_flood", severity="medium", confidence=0.75,
                    title=f"Beacon flood: {len(distinct)} BSSIDs claim '{self.target_ssid}'",
                    description=(f"{len(distinct)} distinct BSSIDs advertised the target SSID "
                                 f"within {self.thresholds['window']}s."),
                    bssid=None, attacker=None, ap_ssid=self.target_ssid, channel=f.channel,
                    rssi=f.rssi,
                    evidence={"distinct_bssids": sorted(distinct)[:25],
                              "count": len(distinct), "window_s": self.thresholds["window"]},
                )

        baseline = self._legit_baseline()
        legit_security = baseline.get("security")

        # First legitimate sighting becomes the baseline (unless a BSSID was pinned).
        if not self.legit:
            if not self.target_bssid or bssid.lower() == self.target_bssid:
                self.legit[bssid] = {
                    "security": f.security, "channel": f.channel,
                    "first_seen": f.ts, "last_seen": f.ts, "beacons": 1,
                }
                return emitted

        if bssid in self.legit:
            learned = self.legit[bssid]
            learned["last_seen"] = f.ts
            learned["beacons"] = learned.get("beacons", 0) + 1
            chan = f.channel
            if chan and not learned.get("channel"):
                learned["channel"] = chan
            if chan and learned.get("channel") and chan != learned["channel"]:
                emitted += self._emit(
                    rule="channel_anomaly", severity="low", confidence=0.7,
                    title=f"Channel anomaly on {bssid}",
                    description=(f"Target BSSID {bssid} observed on channel {chan}; "
                                 f"learned channel is {learned['channel']}."),
                    bssid=bssid, attacker=None, ap_ssid=self.target_ssid,
                    channel=chan, rssi=f.rssi,
                    evidence={"learned_channel": learned["channel"], "observed_channel": chan},
                )
            return emitted

        # Unknown BSSID claiming the target SSID (or pinned mismatch).
        rec = self.suspects.get(bssid)
        if rec is None:
            rec = {"first_seen": f.ts, "count": 0, "security": f.security,
                   "channel": f.channel}
            self.suspects[bssid] = rec
        rec["count"] += 1
        rec["last_seen"] = f.ts
        downgrade = C.is_downgrade(f.security)
        mismatch = bool(self.target_bssid and bssid.lower() != self.target_bssid)
        severity = "critical" if downgrade else "high"
        confidence = 0.93 if downgrade else 0.86
        # A single stray beacon only becomes an evil twin once it persists;
        # a security downgrade or a pinned-BSSID mismatch is immediate.
        if rec["count"] >= 2 or downgrade or mismatch:
            emitted += self._emit(
                rule="evil_twin", severity=severity, confidence=confidence,
                title=f"Evil twin: '{self.target_ssid}' on {bssid}",
                description=(f"Rogue BSSID {bssid} advertises '{self.target_ssid}' "
                             f"({f.security or 'unknown'} security, channel {f.channel}). "
                             f"Legitimate BSSID(s): {', '.join(sorted(self.legit)) or 'none learned'}."),
                bssid=bssid, attacker=bssid, ap_ssid=self.target_ssid,
                channel=f.channel, rssi=f.rssi,
                evidence={"bssid": bssid, "vendor": C.vendor_for(bssid),
                          "oui": C.oui(bssid), "channel": f.channel,
                          "security": f.security,
                          "legit_security": legit_security,
                          "security_downgrade": downgrade,
                          "legitimate_bssids": sorted(self.legit),
                          "sightings": rec["count"]},
            )
        return emitted

    def _legit_baseline(self) -> dict[str, Any]:
        for bssid, rec in self.legit.items():
            return {"bssid": bssid, **rec}
        return {}

    def _learn_channel(self, f: ParsedFrame, bssid: str) -> None:
        """Learn the target channel from the beacon DS parameter.

        A single DS IE is attacker-spoofable, so only a value seen three times
        in a row from the same BSSID and security is accepted. One stray
        off-channel beacon never retunes the monitor.
        """
        channel = f.channel
        if not channel:
            return
        rec = self._channel_candidate
        if (rec is not None and rec["bssid"] == bssid
                and rec["channel"] == channel and rec["security"] == f.security):
            rec["count"] += 1
        else:
            self._channel_candidate = {
                "bssid": bssid, "channel": channel,
                "security": f.security, "count": 1,
            }
            return
        if rec["count"] >= 3 and self.learned_channel != channel:
            self.learned_channel = channel

    @property
    def target_channel(self) -> Optional[int]:
        """Corroborated channel learned from the target AP's DS IE."""
        return self.learned_channel

    def _on_deauth(self, f: ParsedFrame) -> list[Alert]:
        emitted: list[Alert] = []
        broadcast = C.is_broadcast(f.dest)
        if not (broadcast and not self.legit) and not self._target_match(f.bssid):
            return emitted
        window = self.thresholds["deauth_window"]
        self._deauth.append((f.ts, f.source or "", f.bssid or "", f.reason or 0, broadcast))
        self._trim(self._deauth, window, f.ts, key_ts=0)
        recent = list(self._deauth)
        count = len(recent)
        sources = {s for _, s, _, _, _ in recent if s}
        reasons = sorted({r for _, _, _, r, _ in recent if r})
        threshold = self.thresholds["deauth_flood"]

        # Deauth frames are routinely spoofed as the AP, a known client, or a
        # broadcast/multicast address. Never blame a spoofed source for the
        # attack: attribute only a genuinely external MAC.
        claimed = f.source or ""
        spoofed = bool(claimed) and (
            C.is_broadcast(claimed) or C.is_multicast(claimed)
            or (f.bssid is not None and claimed.lower() == f.bssid.lower())
            or claimed.lower() in self.aps or claimed.lower() in self.clients
        )
        attacker = None if spoofed else (f.source or None)

        if count >= 5 or broadcast:
            self._last_deauth_burst = f.ts
        if broadcast or count >= threshold:
            severity = "critical" if broadcast else "high"
            victim = f.dest if not broadcast else "broadcast"
            emitted += self._emit(
                rule="deauth_flood", severity=severity,
                confidence=0.92 if broadcast else 0.86,
                title=("Broadcast deauthentication attack" if broadcast
                       else f"Deauthentication flood ({count} frames)"),
                description=(
                    f"{count} deauth/disassoc frame(s) in {window}s toward "
                    f"{f.bssid or 'unknown BSSID'}; {len(sources)} source MAC(s). "
                    f"Reasons: {', '.join(map(str, reasons)) or 'unspecified'}."
                    + (f" Claimed source {claimed} is spoofed." if spoofed else "")),
                bssid=f.bssid, attacker=attacker, victim=victim,
                ap_ssid=self.target_ssid, channel=f.channel, rssi=f.rssi,
                evidence={"frame_count": count, "distinct_sources": len(sources),
                          "sources": sorted(sources)[:12], "reason_codes": reasons,
                          "broadcast_destination": broadcast, "window_s": window,
                          "spoofed_source": spoofed, "claimed_source": claimed or None,
                          "reason_text": f.reason_text},
                dedup_attacker=claimed or "-",
            )
        return emitted

    def _on_auth(self, f: ParsedFrame) -> list[Alert]:
        emitted: list[Alert] = []
        if not self._target_match(f.bssid):
            return emitted
        window = self.thresholds["window"]
        self._auth.append((f.ts, f.source or ""))
        self._trim(self._auth, window, f.ts, key_ts=0)
        counts: dict[str, int] = {}
        for _, mac in self._auth:
            if mac:
                counts[mac] = counts.get(mac, 0) + 1
        macs = set(counts)
        if len(self._auth) >= self.thresholds["auth_flood"] or len(macs) >= self.thresholds["auth_macs"]:
            local = sum(1 for m in macs if C.is_locally_administered(m))
            dominant = max(counts, key=counts.get) if counts else None
            emitted += self._emit(
                rule="auth_flood", severity="high", confidence=0.82,
                title=f"Authentication flood ({len(macs)} distinct MACs)",
                description=(f"{len(self._auth)} auth/association frames from {len(macs)} "
                             f"distinct MAC(s) in {window}s against {f.bssid}."),
                bssid=f.bssid, attacker=None, victim=f.dest,
                ap_ssid=self.target_ssid, channel=f.channel, rssi=f.rssi,
                evidence={"frame_count": len(self._auth), "distinct_macs": len(macs),
                          "locally_administered": local,
                          "locally_administered_ratio": round(local / max(1, len(macs)), 2),
                          "sample_macs": sorted(macs)[:12], "window_s": window},
                dedup_attacker=dominant or "-",
            )
        return emitted

    @staticmethod
    def _is_wps_attempt(f: ParsedFrame) -> bool:
        """Only client-originated WPS traffic is an attempt.

        AP beacons and probe responses carry the AP's own WPS IE; they must
        never be counted as an attack.
        """
        if f.type == "data":
            return bool(f.wps_eap)
        if f.type != "mgmt" or f.is_beacon:
            return False
        if f.is_probe_req:
            return bool(f.wps)
        if f.subtype in ("assoc_req", "reassoc_req"):
            return bool(f.wps)
        return False

    def _on_wps(self, f: ParsedFrame) -> list[Alert]:
        emitted: list[Alert] = []
        if not self._is_wps_attempt(f):
            return emitted
        if not self._target_match(f.bssid) and not self._is_target_ssid(f.ssid):
            return emitted

        window = self.thresholds["window"]
        self._wps.append((f.ts, f.source or "", bool(f.wps_eap)))
        self._trim(self._wps, window, f.ts, key_ts=0)

        per_mac: dict[str, int] = {}
        eap_per_mac: dict[str, int] = {}
        for _, mac, is_eap in self._wps:
            if not mac:
                continue
            per_mac[mac] = per_mac.get(mac, 0) + 1
            if is_eap:
                eap_per_mac[mac] = eap_per_mac.get(mac, 0) + 1

        attempt_frames = len(self._wps)
        distinct_macs = len(per_mac)
        eap_frames = sum(eap_per_mac.values())
        single_burst_mac = next((m for m, c in per_mac.items() if c >= 3), None)
        eap_sequence_mac = next((m for m, c in eap_per_mac.items() if c >= 3), None)

        triggers: list[str] = []
        if attempt_frames >= self.thresholds["wps_attack"]:
            triggers.append("rate")
        if single_burst_mac is not None:
            triggers.append("single_mac_burst")
        if eap_sequence_mac is not None:
            triggers.append("eap_wsc_sequence")
        if not triggers:
            return emitted

        dominant = max(per_mac, key=per_mac.get) if per_mac else None
        attacker = eap_sequence_mac or single_burst_mac
        if attacker is None and dominant is not None and len(per_mac) == 1:
            attacker = dominant

        self._last_wps_burst = f.ts
        target_bssid = self.target_bssid or next(iter(self.legit), None)
        alert_bssid = (f.bssid if f.bssid and not C.is_broadcast(f.bssid)
                       else target_bssid)
        title = (f"WPS attack from {attacker}" if attacker
                 else f"WPS attack: {attempt_frames} attempt frames")
        description = (
            f"{attempt_frames} client WPS attempt frame(s) from {distinct_macs} "
            f"MAC(s) in {window}s toward {alert_bssid or self.target_ssid}"
            + (f"; dominant source {attacker}." if attacker else "."))
        emitted += self._emit(
            rule="wps_attack", severity="high", confidence=0.85,
            title=title, description=description,
            bssid=alert_bssid, attacker=attacker, ap_ssid=self.target_ssid,
            channel=f.channel, rssi=f.rssi,
            evidence={"attempt_frames": attempt_frames,
                      "distinct_macs": distinct_macs,
                      "eap_wsc": eap_frames > 0,
                      "eap_wsc_frames": eap_frames,
                      "sources": sorted(per_mac)[:12],
                      "sample_macs": sorted(per_mac)[:12],
                      "window_s": window, "trigger": triggers},
            dedup_attacker=attacker or dominant or "-",
        )
        return emitted

    def _on_eapol(self, f: ParsedFrame) -> list[Alert]:
        emitted: list[Alert] = []
        self._eapol.append((f.ts,))
        self._trim(self._eapol, self.thresholds["handshake_window"], f.ts, key_ts=0)
        target = self._target_match(f.bssid)

        # Routine M1s often carry a PMKID; only a target-scoped M1 that follows
        # a recent deauth/WPS burst is a medium-confidence capture attempt.
        if f.has_pmkid and f.eapol_msg in (1, None) and target:
            window = self.thresholds["handshake_window"]
            correlated = bool(
                (self._last_deauth_burst
                 and f.ts - self._last_deauth_burst <= window)
                or (self._last_wps_burst
                    and f.ts - self._last_wps_burst <= window))
            emitted += self._emit(
                rule="pmkid_attempt",
                severity="medium" if correlated else "informational",
                confidence=0.78 if correlated else 0.55,
                title="PMKID capture attempt",
                description=(f"EAPOL-Key M1 with a PMKID KDE from {f.source} "
                             f"to {f.dest} (BSSID {f.bssid})."
                             + ("" if correlated
                                else " No recent deauth/WPS burst to correlate.")),
                bssid=f.bssid, attacker=None, victim=f.dest,
                ap_ssid=self.target_ssid, channel=f.channel, rssi=f.rssi,
                evidence={"eapol_message": f.eapol_msg, "pmkid": f.pmkid,
                          "source": f.source, "destination": f.dest,
                          "bssid": f.bssid, "correlated": correlated},
            )

        if f.eapol_msg in (1, 2, 3) and target:
            window = self.thresholds["handshake_window"]
            if self._last_deauth_burst and f.ts - self._last_deauth_burst <= window:
                emitted += self._emit(
                    rule="handshake_capture", severity="high", confidence=0.88,
                    title="Handshake capture sequence detected",
                    description=(f"Deauth burst followed by EAPOL-Key M{f.eapol_msg} "
                                 f"within {int(f.ts - self._last_deauth_burst)}s on {f.bssid}."),
                    bssid=f.bssid, attacker=None, victim=f.dest,
                    ap_ssid=self.target_ssid, channel=f.channel, rssi=f.rssi,
                    evidence={"eapol_message": f.eapol_msg,
                              "deauth_burst_ts": self._last_deauth_burst,
                              "eapol_ts": f.ts,
                              "delta_s": round(f.ts - self._last_deauth_burst, 2),
                              "handshake_frames_seen": len(self._eapol),
                              "window_s": window},
                )
        return emitted

    def _on_probe_req(self, f: ParsedFrame) -> list[Alert]:
        emitted: list[Alert] = []
        wanted = self._is_target_ssid(f.ssid) or not f.ssid
        if not wanted:
            return emitted
        window = self.thresholds["window"]
        self._probes.append((f.ts, f.source or "", f.ssid or ""))
        self._trim(self._probes, window, f.ts, key_ts=0)
        macs = {m for _, m, _ in self._probes if m}
        # A single spoofed MAC can flood just as effectively as many, so gate on
        # total frame count as well as distinct MACs.
        threshold = self.thresholds["probe_flood"]
        if len(macs) >= threshold or len(self._probes) >= threshold:
            emitted += self._emit(
                rule="probe_flood", severity="informational", confidence=0.6,
                title=f"Probe request flood ({len(macs)} MACs)",
                description=(f"{len(self._probes)} probe requests from {len(macs)} "
                             f"distinct clients for '{self.target_ssid}' or wildcard "
                             f"in {window}s."),
                bssid=None, attacker=None, ap_ssid=self.target_ssid,
                channel=f.channel, rssi=f.rssi,
                evidence={"distinct_macs": len(macs),
                          "frame_count": len(self._probes), "window_s": window,
                          "sample_macs": sorted(macs)[:12]},
            )
        return emitted

    # ------------------------------------------------------------------
    # dedup / emit
    # ------------------------------------------------------------------
    def _emit(self, *, rule: str, severity: str, confidence: float, title: str,
              description: str, bssid: Optional[str], attacker: Optional[str],
              victim: Optional[str] = None, ap_ssid: Optional[str] = None,
              channel: Optional[int] = None, rssi: Optional[int] = None,
              evidence: Optional[dict[str, Any]] = None,
              dedup_attacker: Optional[str] = None) -> list[Alert]:
        if rule in self.muted_rules:
            return []
        dedup = dedup_attacker if dedup_attacker is not None else attacker
        key = (rule, (bssid or "-").lower(), (dedup or "-").lower())
        ts = now()
        cooldown = self.thresholds.get("dedup_seconds", 60)
        existing = self._open.get(key)
        if existing is not None and ts - existing.last_seen <= cooldown:
            existing.count += 1
            existing.last_seen = ts
            existing.description = description
            existing.evidence.update(evidence or {})
            old_rank = severity_rank(existing.severity)
            if severity_rank(severity) > old_rank:
                existing.severity = severity
                existing.confidence = max(existing.confidence, confidence)
                existing.title = title
            existing.channel = channel or existing.channel
            existing.rssi = rssi if rssi is not None else existing.rssi
            self.rule_hits[rule] = self.rule_hits.get(rule, 0) + 1
            # Broadcast updates at most once per second.
            last = self._last_emit.get(key, 0)
            if ts - last >= 1.0:
                self._last_emit[key] = ts
                self._notify(existing, False)
            return [existing]

        alert = Alert(
            rule=rule, severity=severity, confidence=confidence, title=title,
            description=description, ts=ts, last_seen=ts, ap_ssid=ap_ssid,
            ap_bssid=bssid, attacker_mac=attacker, victim_mac=victim,
            channel=channel, rssi=rssi, evidence=evidence or {},
        )
        # Mark threats on the client registry.
        if attacker and attacker in self.clients:
            self.clients[attacker].threat = True
        self._open[key] = alert
        self._last_emit[key] = ts
        self.rule_hits[rule] = self.rule_hits.get(rule, 0) + 1
        self._notify(alert, True)
        return [alert]

    def _notify(self, alert: Alert, is_new: bool) -> None:
        if self.on_alert is None:
            return
        try:
            result = self.on_alert(alert, is_new)
            if result:
                alert.id = int(result)
        except Exception:
            # Detection must never stop because persistence/notification failed.
            pass

    def _prune(self, ts: float) -> None:
        if ts < self._prune_at:
            return
        self._prune_at = ts + 5.0
        cooldown = self.thresholds.get("dedup_seconds", 60)
        stale = [k for k, a in self._open.items() if ts - a.last_seen > cooldown * 2]
        for k in stale:
            self._open.pop(k, None)
            self._last_emit.pop(k, None)
        # Bound the registries so long demo/observation runs cannot grow forever.
        horizon = ts - 120.0
        for mac, client in list(self.clients.items()):
            if client.last_seen < horizon:
                self.clients.pop(mac, None)
        for bssid, ap in list(self.aps.items()):
            if ap.is_target or bssid in self.legit:
                continue
            if ap.last_seen < horizon:
                self.aps.pop(bssid, None)
        for bssid, rec in list(self.suspects.items()):
            if rec.get("last_seen", 0) < ts - 300.0:
                self.suspects.pop(bssid, None)
        if len(self.clients) > 600:
            keep = sorted(self.clients.values(), key=lambda c: c.last_seen, reverse=True)[:600]
            self.clients = {c.mac: c for c in keep}
        if len(self.aps) > 300:
            keep_aps = sorted(self.aps.values(),
                              key=lambda a: (a.is_target, a.last_seen), reverse=True)[:300]
            self.aps = {a.bssid: a for a in keep_aps}
        self._trim(self._deauth, 60, ts, key_ts=0)
        self._trim(self._auth, 60, ts, key_ts=0)
        self._trim(self._beacons, 60, ts, key_ts=0)
        self._trim(self._wps, 60, ts, key_ts=0)
        self._trim(self._probes, 60, ts, key_ts=0)
        self._trim(self._eapol, 60, ts, key_ts=0)

    @staticmethod
    def _trim(dq: deque, seconds: float, ts: float, key_ts: int = 0) -> None:
        cutoff = ts - seconds
        while dq and dq[0][key_ts] < cutoff:
            dq.popleft()

    # ------------------------------------------------------------------
    # introspection
    # ------------------------------------------------------------------
    def ap_list(self) -> list[dict[str, Any]]:
        return [ap.to_dict() for ap in sorted(
            self.aps.values(), key=lambda a: (not a.is_target, -a.last_seen))]

    def client_list(self) -> list[dict[str, Any]]:
        return [c.to_dict() for c in sorted(
            self.clients.values(), key=lambda c: -c.last_seen)]

    def snapshot(self) -> dict[str, Any]:
        return {
            "target_ssid": self.target_ssid,
            "target_bssid": self.target_bssid,
            "target_channel": self.learned_channel,
            "learned_channel": self.learned_channel,
            "legit_bssids": sorted(self.legit),
            "suspect_bssids": sorted(self.suspects),
            "aps": len(self.aps),
            "clients": len(self.clients),
            "frames": self.frames,
            "frames_by_type": dict(self.frames_by_type),
            "rule_hits": dict(self.rule_hits),
            "last_frame_ts": self.last_frame_ts,
            "uptime": max(0, now() - self.started_at),
        }

    def simulate_alert(self, rule: Optional[str] = None) -> Optional[Alert]:
        """Demo-only: manufacture one alert without any over-the-air activity."""
        rule = rule if rule and rule in RULES else "deauth_flood"
        meta = rule_meta(rule)
        attacker = "02:de:ad:be:ef:01"
        bssid = self.target_bssid or next(iter(self.legit), "aa:bb:cc:dd:ee:01")
        channel = 6
        for ap in self.aps.values():
            if ap.is_target and ap.channel:
                channel = ap.channel
                break
        evidence = {"demo": True, "simulated": True, "rule": rule,
                    "attacker": attacker, "bssid": bssid}
        self._open.pop((rule, bssid, attacker), None)
        severity = "critical" if rule in ("deauth_flood", "evil_twin") else meta["severity"]
        out = self._emit(
            rule=rule, severity=severity, confidence=meta["confidence"],
            title=f"[Demo] {meta['title']}",
            description=(f"Simulated {meta['title'].lower()} against "
                         f"'{self.target_ssid}' from {attacker}."),
            bssid=bssid, attacker=attacker, ap_ssid=self.target_ssid,
            channel=channel, rssi=-42, evidence=evidence,
        )
        return out[0] if out else None
