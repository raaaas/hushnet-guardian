"""Minimal, defensive 802.11 parser.

Parses management, control (address-only) and data frames, information elements
(SSID / DS / RSN / vendor / WPS) and EAPOL-Key messages including PMKID KDEs.
No transmission, no cryptography, no third-party dependencies.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional

from . import constants as C


@dataclass
class ParsedFrame:
    ts: float
    rssi: int
    type_id: int
    subtype_id: int
    type: str = ""            # mgmt | ctrl | data
    subtype: str = ""
    bssid: Optional[str] = None
    source: Optional[str] = None
    dest: Optional[str] = None
    to_ds: bool = False
    from_ds: bool = False
    protected: bool = False
    channel: Optional[int] = None
    ssid: Optional[str] = None
    security: Optional[str] = None
    vendor: Optional[str] = None
    ie_tags: list[int] = field(default_factory=list)
    reason: Optional[int] = None
    reason_text: Optional[str] = None
    privacy: bool = False
    wps: bool = False
    rsn: bool = False
    wpa: bool = False
    akms: list[int] = field(default_factory=list)
    ciphers: list[int] = field(default_factory=list)
    eapol: bool = False
    eapol_type: Optional[int] = None
    eapol_msg: Optional[int] = None
    has_pmkid: bool = False
    pmkid: Optional[str] = None
    wps_eap: bool = False
    raw_len: int = 0

    @property
    def is_beacon(self) -> bool:
        return self.type_id == C.TYPE_MGMT and self.subtype_id in (C.SUBTYPE_BEACON, C.SUBTYPE_PROBE_RESP)

    @property
    def is_probe_req(self) -> bool:
        return self.type_id == C.TYPE_MGMT and self.subtype_id == C.SUBTYPE_PROBE_REQ

    @property
    def is_deauth_like(self) -> bool:
        return self.type_id == C.TYPE_MGMT and self.subtype_id in (C.SUBTYPE_DEAUTH, C.SUBTYPE_DISASSOC)

    @property
    def is_auth_like(self) -> bool:
        return self.type_id == C.TYPE_MGMT and self.subtype_id in (C.SUBTYPE_AUTH, C.SUBTYPE_ASSOC_REQ, C.SUBTYPE_REASSOC_REQ)

    def to_dict(self) -> dict[str, Any]:
        d = {
            "ts": self.ts, "rssi": self.rssi, "type": self.type,
            "subtype": self.subtype, "bssid": self.bssid, "source": self.source,
            "dest": self.dest, "channel": self.channel, "ssid": self.ssid,
            "security": self.security, "reason": self.reason,
            "eapol": self.eapol, "eapol_msg": self.eapol_msg,
            "has_pmkid": self.has_pmkid, "wps": self.wps,
        }
        return d


class FrameParser:
    """Stateless parser: ``parse(mpdu, rssi, ts, channel_hint)`` -> ParsedFrame | None."""

    @classmethod
    def parse(cls, frame: bytes, rssi: int = 0, ts: float = 0.0,
              channel_hint: Optional[int] = None) -> Optional[ParsedFrame]:
        if not frame or len(frame) < 10:
            return None
        fc0, fc1 = frame[0], frame[1]
        if (fc0 & 0x03) != 0:
            return None
        type_id = (fc0 >> 2) & 0x03
        subtype = (fc0 >> 4) & 0x0F
        to_ds = bool(fc1 & 0x01)
        from_ds = bool(fc1 & 0x02)
        protected = bool(fc1 & 0x40)

        has_addr = len(frame) >= 22
        bssid = source = dest = None
        if type_id == C.TYPE_CTRL:
            if len(frame) >= 10:
                dest = C.mac_to_str(frame[4:10])
            if len(frame) >= 16:
                source = C.mac_to_str(frame[10:16])
        elif has_addr:
            addr1 = C.mac_to_str(frame[4:10])
            addr2 = C.mac_to_str(frame[10:16])
            addr3 = C.mac_to_str(frame[16:22])
            if type_id == C.TYPE_MGMT:
                dest, source, bssid = addr1, addr2, addr3
            elif not to_ds and not from_ds:
                dest, source, bssid = addr1, addr2, addr3
            elif not to_ds and from_ds:      # AP -> client
                dest, bssid, source = addr1, addr2, addr3
            elif to_ds and not from_ds:      # client -> AP
                bssid, source, dest = addr1, addr2, addr3
            else:                            # WDS 4-address: not handled
                return None

        f = ParsedFrame(
            ts=ts, rssi=rssi, type_id=type_id, subtype_id=subtype,
            bssid=bssid, source=source, dest=dest, to_ds=to_ds, from_ds=from_ds,
            protected=protected, channel=channel_hint, raw_len=len(frame),
        )

        if type_id == C.TYPE_MGMT:
            return cls._parse_mgmt(frame, subtype, f)
        if type_id == C.TYPE_CTRL:
            f.type, f.subtype = "ctrl", C.CTRL_NAMES.get(subtype, f"ctrl_{subtype}")
            return f
        if type_id == C.TYPE_DATA:
            f.type, f.subtype = "data", C.DATA_NAMES.get(subtype, f"data_{subtype}")
            cls._parse_data(frame, subtype, f, protected)
            return f
        return None

    # -- management -------------------------------------------------------
    @classmethod
    def _parse_mgmt(cls, frame: bytes, subtype: int, f: ParsedFrame) -> ParsedFrame:
        f.type = "mgmt"
        f.subtype = C.MGMT_NAMES.get(subtype, f"mgmt_{subtype}")

        if subtype in (C.SUBTYPE_BEACON, C.SUBTYPE_PROBE_RESP):
            if len(frame) < 36:
                return f
            f.privacy = bool(C.le16(frame, 34) & 0x0010)
            cls._parse_ies(frame, 36, f)
            if f.security is None:
                f.security = "WEP" if f.privacy else "OPEN"
        elif subtype in (C.SUBTYPE_PROBE_REQ,):
            cls._parse_ies(frame, 24, f)
        elif subtype in (C.SUBTYPE_ASSOC_REQ, C.SUBTYPE_REASSOC_REQ):
            off = 34 if subtype == C.SUBTYPE_REASSOC_REQ else 28
            cls._parse_ies(frame, off, f)
        elif subtype in (C.SUBTYPE_DEAUTH, C.SUBTYPE_DISASSOC):
            f.reason = C.le16(frame, 24)
            f.reason_text = C.REASON_CODES.get(f.reason, f"Reason {f.reason}")
        elif subtype == C.SUBTYPE_AUTH:
            # algorithm(2) seq(2) status(2) at body start
            if len(frame) >= 30:
                status = C.le16(frame, 28)
                if status:
                    f.reason = status
                    f.reason_text = f"Auth status {status}"
        return f

    @classmethod
    def _parse_ies(cls, frame: bytes, start: int, f: ParsedFrame) -> None:
        i, n = start, len(frame)
        while i + 2 <= n:
            tag = frame[i]
            length = frame[i + 1]
            end = i + 2 + length
            if end > n:
                break
            body = frame[i + 2:end]
            f.ie_tags.append(tag)
            if tag == 0:
                f.ssid = body.decode("utf-8", "replace")
            elif tag == 3 and body:
                f.channel = body[0]
            elif tag == 48 and len(body) >= 2:
                cls._parse_rsn(body, f)
            elif tag == 221 and len(body) >= 4:
                cls._parse_vendor(body, f)
            i = end

    @classmethod
    def _parse_rsn(cls, body: bytes, f: ParsedFrame) -> None:
        f.rsn = True
        if len(body) < 8:
            return
        pw_count = C.le16(body, 6)
        off = 8 + 4 * pw_count
        pairwise: list[int] = []
        for k in range(pw_count):
            _, t = C.parse_suite(body[8 + 4 * k:12 + 4 * k])
            pairwise.append(t)
        akms: list[int] = []
        if off + 2 <= len(body):
            akm_count = C.le16(body, off)
            off += 2
            for k in range(akm_count):
                if off + 4 > len(body):
                    break
                _, t = C.parse_suite(body[off:off + 4])
                akms.append(t)
                off += 4
        f.akms = akms
        f.ciphers = pairwise
        if f.security is None:
            f.security = C.security_label(True, False, f.privacy, akms)
        elif f.security in ("WPA", "OPEN"):
            f.security = C.security_label(True, True, f.privacy, akms)

    @classmethod
    def _parse_vendor(cls, body: bytes, f: ParsedFrame) -> None:
        oui = body[:3]
        vtype = body[3]
        if oui == b"\x00\x50\xf2" and vtype == 4:
            f.wps = True
        elif oui == b"\x00\x50\xf2" and vtype == 1:
            f.wpa = True
            if f.security is None:
                f.security = C.security_label(False, True, f.privacy, [])
        elif oui == b"\x00\x0f\xac" and f.security is None:
            f.security = "WPA2"

    # -- data -------------------------------------------------------------
    @classmethod
    def _parse_data(cls, frame: bytes, subtype: int, f: ParsedFrame,
                    protected: bool) -> None:
        if protected:
            return
        hdr = 26 if (subtype & 0x08) else 24      # QoS data carries 2 extra bytes
        if len(frame) < hdr + 8:
            return
        llc = frame[hdr:hdr + 8]
        if llc[:6] != b"\xaa\xaa\x03\x00\x00\x00":
            return
        ethertype = int.from_bytes(llc[6:8], "big")
        if ethertype != 0x888E:
            return
        f.eapol = True
        cls._parse_eapol(frame[hdr + 8:], f)

    @classmethod
    def _parse_eapol(cls, body: bytes, f: ParsedFrame) -> None:
        if len(body) < 4:
            return
        version = body[0]
        eapol_type = body[1]
        f.eapol_type = eapol_type
        if eapol_type == 0:                       # EAP packet (WSC uses EAP-WSC)
            # EAP header: code, id, length(2), then type. Expanded/WSC type is 0xFE.
            # Require the WSC vendor-id (00:50:f2) and vendor-type (00:00:00:04)
            # so an unrelated Expanded-EAP frame is not treated as WPS.
            if (len(body) >= 16 and body[4] in (1, 2)
                    and body[8] == 0xFE
                    and body[9:12] == b"\x00\x50\xf2"
                    and body[12:16] == b"\x00\x00\x00\x04"):
                f.wps_eap = True
            return
        if eapol_type != 3 or len(body) < 99:    # EAPOL-Key
            return
        key_info = int.from_bytes(body[5:7], "big")
        pairwise = bool(key_info & 0x0008)
        install = bool(key_info & 0x0040)
        ack = bool(key_info & 0x0080)
        mic = bool(key_info & 0x0100)
        secure = bool(key_info & 0x0200)
        key_data_len = int.from_bytes(body[97:99], "big")
        key_data = body[99:99 + key_data_len]
        if pairwise:
            if ack and not mic:
                f.eapol_msg = 1
            elif mic and ack:
                f.eapol_msg = 3
            elif mic and not ack:
                f.eapol_msg = 4 if secure else 2
        # PMKID KDE: vendor-specific KDE 00:0f:ac:04 followed by 16-byte PMKID.
        marker = b"\x00\x0f\xac\x04"
        idx = key_data.find(marker)
        if idx >= 0 and len(key_data) >= idx + 20:
            f.has_pmkid = True
            f.pmkid = ":".join(f"{b:02x}" for b in key_data[idx + 4:idx + 20])


# Backwards-friendly helper used by tests and the demo generator.
def parse_frame(frame: bytes, rssi: int = 0, ts: float = 0.0,
                channel: Optional[int] = None) -> Optional[ParsedFrame]:
    return FrameParser.parse(frame, rssi, ts, channel)
