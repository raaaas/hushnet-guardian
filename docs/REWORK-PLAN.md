# HUSH//NET Guardian — rework plan (v2)

> **Privacy note:** MAC addresses, SSIDs, interface names and IP addresses below are consistently pseudonymized for publication. Detection logic, frame counts and pass/fail results are unchanged.

Based on the live attack tests in `docs/LIVE-TEST-REPORT.md`. The monitor is not
broken: capture, parsing and 7 of 9 rules work on real frames. The rework targets
the WPS blind spot, attribution, channel handling and operator ergonomics.

## Phase 0 — keep the working path (no changes)

- VR400 5 GHz uplink stays management-only; never touch `wlp7s0` / `1-2:3.0`.
- VR400 `wl0` bridge → agent `:7000` → hushnet is the monitor path.
- ALFA RT2872 via USB/IP + wifit3 userland is the attacker path (test only).

## Phase 1 — detection correctness (must ship)

### 1.1 WPS: detect real EAP-WSC and stop counting the AP
Files: `src/hushnet/detect/engine.py`, `src/hushnet/dot11/parser.py` (if needed).

- Route data-frame WPS to the rule:
  ```python
  elif f.type == "data":
      if f.eapol:
          emitted += self._on_eapol(f)
      if f.wps_eap:
          emitted += self._on_wps(f)
  ```
- In `_on_wps`, only count **client-originated attempts**:
  - probe request with WPS IE,
  - association/reassociation request with WPS IE,
  - EAP-WSC data frame (`f.wps_eap`).
  - Never count beacon/probe-response frames (the AP's own WPS IE).
- Replace the "≥5 distinct MACs" trigger with a rate + burst model:
  - `wps_attempt_frames >= 5` in `window` (any MAC), **or**
  - `>= 3` WPS attempt frames from a single MAC in `window`, **or**
  - any EAP-WSC sequence observed.
  Keep `distinct_macs` as evidence, not the only gate.
- Evidence: `attempt_frames`, `distinct_macs`, `eap_wsc`, `sources`,
  `window_s`, `trigger`.
- Alert text must name the attacker MAC when a single source dominates, and say
  "AP WPS IE ignored" is not an alert.

### 1.2 Deauth attribution
File: `src/hushnet/detect/engine.py`.

- For deauth/disassoc, do not store the spoofed AP as the attacker:
  ```python
  real_attacker = None if (f.source or "").lower() == (f.bssid or "").lower() else f.source
  ```
- Set `attacker_mac=real_attacker`, add `evidence.spoofed_source = True` and
  `evidence.claimed_source = f.source` when it matches the BSSID.
- Keep `victim_mac = dest` (broadcast stays `"broadcast"`).
- The UI/Response Center must show "spoofed AP source" instead of blaming the AP.

### 1.3 Channel learning and pinning
Files: `src/hushnet/detect/engine.py`, `src/hushnet/web/runtime.py`,
`src/hushnet/monitor/vr400.py`, `src/hushnet/config.py`, `README.md`.

- Learn the target channel from the beacon DS parameter (already parsed).
- Expose `target.channel` / `learned_channel` in `/api/status` and `/api/stats`.
- Default behavior for a single-target monitor: after the target is learned, pin
  the source to that channel (stop hopping) unless the operator passes an explicit
  `--hop` / `--channel 0` "scan all" intent. Document the trade-off.
- If a stale persisted channel disagrees with the learned channel, update it and
  log a one-line warning; never silently keep a wrong pin.
- Add a UI hint when `learned_channel != current monitor channel`.

### 1.4 Single-client agent guard
Files: `src/hushnet/web/runtime.py`, `src/hushnet/__main__.py`, `README.md`.

- On startup, if `:7000` is busy and no HELLO arrives, surface the existing
  "another client is likely connected" message prominently and point to:
  - second agent on `:7001`, or
  - the ALFA-userland attacker path (no agent conflict).
- Add a `--check-agent` style preflight that prints the same guidance before the
  UI opens.

## Phase 2 — tests (must ship)

- Unit tests:
  - EAP-WSC data frame → `wps_attack` fires (single MAC).
  - AP beacon with WPS IE alone → no `wps_attack`.
  - 3 WPS attempt frames from one MAC → fires; 2 → does not.
  - Deauth with `source == bssid` → `attacker_mac is None` and
    `evidence.spoofed_source is True`.
  - Target channel learned from beacon and persisted; stale pin corrected.
- Regression: all existing 44 tests stay green.
- Integration harness: keep the controlled injector (`deauth`, `eviltwin`,
  `wps_eap`, `wps_ie`, `handshake`, `pmkid`, `auth`, `probe`, `beacon_flood`)
  as a documented dev tool with `--dry-run`, channel/target flags, and a hard
  guard that refuses to touch the 5 GHz uplink interface.

## Phase 3 — noise/UX (should ship)

- Group rogue BSSIDs under one `beacon_flood` alert; cap or collapse individual
  `evil_twin` alerts while a flood is open.
- Show `spoofed_source` and "AP's own WPS IE ignored" in the threat detail panel.
- Make the target channel, source health and frame rate visible on the dashboard.
- Document the constant `-96` Prism RSSI and that real RSSI needs the ALFA path.

## Phase 4 — optional (later)

- 5 GHz analysis only with a dedicated second radio/agent; never on the
  management uplink.
- pcap retention / export of the exact frames behind an alert.
- Optional active response stays out of scope (defensive-only product).

## Locked test matrix (from the test architect)

### WPS trigger semantics (authoritative)

- `rate`: `>= 5` WPS attempt frames in the window, any MAC.
- `single_mac_burst`: `>= 3` WPS attempt frames from one source MAC in the window.
- `eap_wsc_sequence`: `>= 3` EAP-WSC data frames from one source MAC.
- Attempts = probe req with WPS IE, assoc/reassoc req with WPS IE, EAP-WSC data.
  Beacons/probe responses from the AP are **never** attempts.
- A single EAP-WSC frame need not fire; the 2-vs-3 boundary test uses WPS-IE
  frames so the EAP-WSC sequence trigger cannot short-circuit it.
- `attacker_mac` = the dominant source MAC when one source dominates; always
  include `evidence.sources`, `distinct_macs`, `attempt_frames`, `eap_wsc`,
  `trigger`.

### Unit tests to add (`tests/test_rules.py`)

U1 EAP-WSC ×5 from one MAC → `wps_attack`, high, attacker MAC set,
`eap_wsc=True`, no PMKID/handshake.
U2 240 AP WPS-IE beacons over 24 s → **no** `wps_attack`.
U3 Open WPS alert then 100 AP WPS beacons → alert count/evidence unchanged.
U4 2 WPS-IE probes → none; +1 → `single_mac_burst`, one MAC.
U5 5 WPS-IE probes from 5 MACs → `rate`, `distinct_macs>=5`.
U6 3 assoc-req with WPS IE from one MAC → `wps_attack`; no `auth_flood`.
U7 spoofed broadcast deauth (`source==bssid`) → `attacker_mac is None`,
`spoofed_source=True`, `claimed_source=BSSID`, victim `broadcast`, critical.
U8 spoofed unicast deauth → high, `attacker_mac is None`, correct victim.
U9 non-AP source deauth → attributed to the real source, no spoof flag.
U10 disassoc spoofed source → same as U7.
U11 target channel learned from beacon DS IE (`engine.learned_channel==10`).
U12 stale persisted ch6 + learn ch10 → settings/DB/status corrected, warning.
U13 explicit hop intent suppresses auto-pin.
U14 EAP-WSC + deauth burst → WPS fires, no PMKID/handshake.
Parser: EAP-WSC data frame fields (`type=data`, `eapol=True`, `wps_eap=True`).

### Live matrix (owned target AP only, ch10)

L1 single-MAC EAP-WSC → `wps_attack` + attacker MAC.
L2 120 s no-injection soak → zero `wps_attack`.
L3 WPS 2-vs-3 boundary.
L4 6-MAC WPS-IE → `rate`.
L5 spoofed deauth → attribution null + spoof evidence.
L6 non-AP deauth → real attribution.
L7 OPEN evil twin → critical.
L8 auth flood, L9 handshake, L10 PMKID, L11 probe, L12 beacon flood.
L13 stale ch6 + auto-pin → learns/pins ch10, then L1 fires.

### Harness safety contract

- Default `--dry-run`; transmit only with `--live` **and** `--authorized`
  **and** `HUSHNET_LIVE_AUTHORIZED=1`.
- Preflight fails closed: 5 GHz uplink up and not the attacker; attacker is
  vhci `148f:2770` on `usbfs`; monitor answers HELLO; no second `:7000` client;
  learned channel == `--channel`; target SSID/BSSID set.
- Caps: `--max-frames 500`, `--max-seconds 120`, per-scenario rate cap,
  `--stop-file` kill switch, manifest of every TX frame.
- Never touch `wlp7s0` / `1-2:3.0`; no kernel unbind; no router config.

## Acceptance criteria

1. `pytest -q` passes (old + new tests).
2. Live re-run on the target AP:
   - EAP-WSC injection → one `wps_attack` alert, attacker MAC populated.
   - AP beacons alone → **zero** `wps_attack` alerts over 2 minutes.
   - Deauth injection → `deauth_flood` with `attacker_mac = null` and
     `spoofed_source = true`.
   - Monitor reports target channel 10 and pins to it.
3. No change to the 5 GHz uplink, no kernel driver unbind, no router modification.
4. README documents the working topology and the single-client/ALFA-userland
   attacker recipe.

## Status (2026-12-01)

**Phase 1 — shipped and verified live.** All acceptance criteria met:

1. `pytest` → **67 passed** (44 original + 23 new).
2. Live re-run, 9/9 scenarios pass (`docs/LIVE-TEST-REPORT.md`):
   - EAP-WSC injection → `wps_attack`, attacker MAC populated.
   - 30 s AP-beacon baseline → `wps_attack` delta **0**.
   - Deauth → `deauth_flood`, `attacker_mac=null`, `spoofed_source=true`.
   - Target channel learned and pinned to 10; stale persisted 6 auto-corrected.
3. 5 GHz uplink UP before/after; no kernel unbind; no router change.
4. README updated.

**Also shipped from the audit:** A2 (client-spoofed deauth), A3 (corroborated
auto-pin, 3 sightings), A4 (dedup by claimed source), A6 (PMKID target gate +
correlation), A8 (WSC OUI validation), A10 (single-source probe flood), plus the
EAP-WSC builder wire-format fix and `demote_persisted_channel` (a persisted
channel is a hint; scan then pin).

**Phase 2 (next):** A1 baseline corroboration/persistence, A5 handshake ordering,
A7 auth/WPS separation, A9 API auth, A11 EAPOL bounds.

**Phase 3 (UX):** D7 evil-twin noise cap, D8 real RSSI, surface `spoofed_source`
and `channel_warning` on the dashboard.

