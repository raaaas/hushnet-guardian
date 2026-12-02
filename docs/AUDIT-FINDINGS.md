# HUSH//NET Guardian — independent security audit

Date: 2026-12-01
Auditor: `hy4` (read-only adversarial review)
Inputs: `docs/LIVE-TEST-REPORT.md`, `docs/REWORK-PLAN.md`, engine/rules/parser/vr400/runtime, tests.

This document is the durable backlog produced by the audit. The confirmed live
defects D1–D8 are in `docs/REWORK-PLAN.md`; this file records the audit verdict
on each and the **additional** findings (A-series) that the plan did not cover.

---

## Verdict on D1–D8

| ID | Verdict | Code evidence |
|---|---|---|
| D1 real WPS invisible | **confirmed** | `engine.py` data branch calls only `_on_eapol`; `_on_wps` only for mgmt `f.wps` |
| D2 AP counted as attacker | **confirmed** | `_on_wps` runs for every WPS-IE mgmt frame incl. AP beacons; appends `f.source` |
| D3 wrong WPS threshold | **confirmed** | gate is `len(macs) >= 5` distinct MACs; no rate/burst/sequence |
| D4 deauth blames AP | **confirmed** | `attacker = f.source`, no spoof detection |
| D5 stale channel → blind | **confirmed, unfixed** | no channel-learning code; `channel_anomaly` only records evidence |
| D6 single-client foot-gun | **confirmed, partly mitigated** | reactive error text exists; no preflight before UI opens |
| D7 evil-twin noise | **confirmed** | one `evil_twin` per rogue BSSID, separate from `beacon_flood` |
| D8 constant RSSI | **confirmed, external** | `-96` originates in the VR400 agent; hushnet passes it through |

---

## Additional findings

### High

**A1 — Evil twin can poison the legitimate baseline.**
`engine.py` trusts the *first* beacon claiming the target SSID as `legit[bssid]`
with no corroboration. If the attacker beacons first (AP off-channel, monitor
started mid-attack, or simply out-beacons), the twin becomes "legitimate", the
real AP is flagged as the twin, and an OPEN twin poisons `legit_security`.
Fix: never auto-trust a single unpinned beacon. If a target BSSID is configured,
only that BSSID may enter `legit`. Otherwise require N≥3 consistent sightings
and reject downgrade security. Persist the baseline so restarts cannot be
re-poisoned.

**A2 — Spoofed-client deauth is still misattributed.**
Real floods also use `source = victim client` or a random/broadcast MAC. The
D4 fix only handles `source == bssid`, so client-spoofed floods still blame the
victim and can drive a response action against a legitimate station.
Fix: treat source as spoofed when it equals the BSSID, is a known client/AP, or
is broadcast/multicast → `attacker_mac=None` + `evidence.spoofed_source=True` +
`evidence.claimed_source`. Attribute only genuinely external sources.

**A3 — Auto-pinning on one beacon is attacker-spoofable.**
The baseline channel comes from a single DS IE. A spoofed beacon with a
different DS IE would redirect the monitor and blind it to the real AP. This
turns the nuisance `channel_anomaly` into a detection-evasion primitive.
Fix: require ≥3 consistent DS-IE sightings (same BSSID, same security) before
pinning; never pin on a one-off value; warn on change, do not silently retune;
keep a manual override.

**A4 — Dedup collapses distinct attackers.**
Dedup key is `(rule, bssid, attacker)`. `wps_attack`, `auth_flood`,
`handshake_capture`, `pmkid_attempt` pass `attacker=None`, so all sources share
one key per BSSID, and `last_seen` refresh keeps the alert open for the whole
attack. A second attacker never produces a new alert; after the D4 fix,
`deauth_flood` joins this set.
Fix: dedup on claimed/dominant source for those rules; when a new source
appears on an open alert, close it and open a fresh one.

### Medium

**A5 — Handshake correlation is global and order-agnostic.**
`_last_deauth_burst` is a single global timestamp set by any broadcast deauth or
any 5-frame burst on any BSSID; any later M1/M2/M3 from any BSSID within 15 s
fires a high-severity alert. No M1→M2/M3 ordering, no replay-counter continuity.
Fix: scope bursts per BSSID; require an M1 followed by M2/M3 from the same
client; exclude bare PMKID M1s from the handshake trigger.

**A6 — `pmkid_attempt` fires on routine M1s.**
Many WPA2 APs put a PMKID KDE in every M1. The rule fires on any M1 with a
PMKID, with no `_target_match` gate and no attack context → persistent medium
false positive that trains operators to ignore it.
Fix: require target match; drop to informational unless correlated with a
recent deauth/WPS burst.

**A7 — `auth_flood` conflates AP auth responses and WPS assoc requests.**
`is_auth_like` includes AUTH, ASSOC_REQ, REASSOC_REQ. AUTH covers both requests
and AP responses, so ~10 clients associating can trip `auth_flood`; a single-MAC
WPS reassoc sweep trips `auth_flood` while `wps_attack` stays silent.
Fix: parse the auth sequence, skip AP-origin/seq-2 responses, route WPS-flagged
assoc/reassoc to the WPS rule, add `wps_assoc` to evidence.

**A8 — WPS EAP detection accepts any Expanded EAP type.**
Only `body[8] == 0xFE` is checked; 0xFE is a generic vendor container. Any
expanded-EAP frame sets `wps_eap=True`, so a "sequence" trigger could fire on
unrelated traffic.
Fix: require `body[9:12] == 00:50:f2:04` (WSC) and ≥2–3 frames before firing.

**A9 — Unauthenticated API can disable detection.**
No auth on REST/WS. Anyone reaching the UI port can mute rules, raise
thresholds, or stop monitoring. Default bind is loopback, but `--web-host`
allows `0.0.0.0`.
Fix: loopback-only by default; token middleware on mutating endpoints and WS
upgrade when bound non-loopback; audit-log config/mute/stop changes.

**A10 — Single-source probe flood invisible.**
`probe_flood` requires ≥50 **distinct** MACs; one attacker flooding from a
single spoofed MAC never triggers. Same pattern as D3.
Fix: also gate on total probe count, keep distinct MACs as evidence.

### Low / informational

- **A11** EAPOL-Key parsing: unbounded `key_data_len`, PMKID found by raw byte
  `find()` rather than KDE walking → coincidental matches, truncated frames
  still classified. Validate `99 + key_data_len <= len(body)`; walk KDEs.
- **A12** Channel evidence is stamped from the hopper's `current_channel`, not
  capture time, so alerts can carry the wrong channel when hopping.
- **A13** Control/Action frames ignored (`ctrl: pass`), so RTS/CTS/BlockAck
  floods and 802.11h CSA / BSS-transition / 802.11w attacks are silent.
- **A14** A-MSDU / 4-address EAPOL dropped (`to_ds and from_ds` → `None`).
- **A15** Deauth counts benign churn (reason 1/3/4/7) equally with attacks.
- **A16** `pcap_path` accepts any local path via the config API.
- **A17** `builder.WPS_IE` is `dd0a...` but the value is 12 bytes, so the IE length
  byte should be `0x0c`, not `0x0a`. The parser slices by the declared length so
  it still sets `f.wps` today, but any stricter IE walker would mis-parse it.
  Cheap fix: `WPS_IE = bytes.fromhex("dd0c0050f204104a0001101044000102")`.

## EAP-WSC wire format (verified against the parser)

`FrameParser._parse_eapol` receives `body` starting at the EAPOL version byte:

| offset | field |
|---|---|
| `body[0]` | EAPOL version |
| `body[1]` | EAPOL type (0 = EAP) |
| `body[2:4]` | EAPOL length |
| `body[4]` | EAP code |
| `body[5]` | EAP identifier |
| `body[6:8]` | EAP length |
| `body[8]` | EAP type (0xFE = Expanded) |
| `body[9:12]` | vendor-id (WSC = `00:50:f2`) |
| `body[12:16]` | vendor-type (WSC = `00:00:00:04`) |

The pre-rework `builder.eapol_wsc()` emitted `FE 00 00 00` after the type byte —
i.e. no WSC vendor-id — so the "EAP-WSC" frames used in the first live run were
not genuine WSC frames. The corrected builder must emit
`bytes([2, 1, 0, 12, 0xFE, 0x00, 0x50, 0xF2, 0x00, 0x00, 0x00, 0x04])`, and the
parser's A8 gate must check `body[9:12] == b"\x00\x50\xf2"` (not the auditor's
off-by-one `00 50 f2 04`).

---

## Plan corrections the audit insisted on

1. "Any EAP-WSC sequence" must mean ≥2–3 frames **and** the WSC OUI check (A8).
2. The spoofed-deauth fix must cover client-spoofed sources (A2) and must be
   paired with dedup-by-claimed-source (A4).
3. Auto-pin must require corroboration (A3) or it becomes an evasion vector.
4. Add tests for: single-MAC EAP-WSC sweep, AP-beacon-only zero alerts,
   client-spoofed deauth, two concurrent attackers → two alerts, baseline
   poisoning, PMKID-on-normal-M1 suppression.

---

## Priority backlog

### Shipped in this pass (Phase 1 + audit must-fix)
D1, D2, D3 (+A8), D4 (+A2), D5 (+A3), A4, A6, A10, D6 guidance.

### Phase 2 (next)
A1 (baseline corroboration + persistence), A5 (handshake ordering/per-BSSID),
A7 (auth response/WPS-assoc separation), A9 (API auth), A11 (EAPOL bounds),
D7 (evil-twin noise cap).

### Phase 3 (UX / depth)
A12 (channel at capture time), A13 (ctrl/action frames), A14 (A-MSDU/4-addr),
A15 (reason-code weighting), A16 (pcap path allowlist), D8 (real RSSI path).
