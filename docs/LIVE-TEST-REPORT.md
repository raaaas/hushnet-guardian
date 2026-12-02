# HUSH//NET Guardian — live attack test report

> **Privacy note:** MAC addresses, SSIDs, interface names and IP addresses below are consistently pseudonymized for publication. Detection logic, frame counts and pass/fail results are unchanged.

Date: 2026-12-01
Target AP: `Juniper-7b2e` / `b4:8e:de:31:6a:09` (WPA2/WPA3, WPS enabled, all 3 methods)
Target channel: **10** (2.4 GHz)
Capture radio: VR400 BCM4352 bridge (`wl0` / `prism0`) → agent `10.24.7.1:7000`
Attacker radio: ALFA RT2872 (`148f:2770`) exported by the VR400 over USB/IP, driven
in userland by wifit3 over `usbfs` (no kernel bind, no root)
Management path: host 5 GHz uplink `wlp7s0` → `Uplink-5G-9f31` (**not touched**)

## Test topology (verified)

```
VR400 5 GHz  ── management only ── host (10.24.7.31)      [untouched]
VR400 2.4 GHz BCM4352 (wl0/prism0) ── agent :7000 ── hushnet monitor (pinned ch10)
VR400 USB ── ALFA RT2872 ── usbip/vhci ── wifit3 userland ── injected 802.11 (ch10)
```

The two radios are independent: hushnet owns the VR400 TCP agent; wifit3 owns only
the ALFA over `usbfs`. No single-client conflict, no root, no kernel driver change.

## Environment facts

- `10.24.7.1:7000` (agent), `:2323` (root shell), `:80` (web UI) are reachable.
- VR400 agent HELLO: MAC `02:6a:4f:9c:21:07`, band 0 (2.4 GHz).
- ALFA: `02:ac:71:d4:0e:3b`, channels 1–14, connect + `set_channel(10)` + TX all succeed.
- `pytest -q` on the current tree: **44 passed**.
- Persisted DB says target channel **6**; live scan found the target on **channel 10**
  (57 beacons / 1.5 s on ch10; only leakage on 8/9/11/12). A monitor pinned to ch6
  hears the target only ~1 beacon / 15 s → detection effectively blind.

## Live detection results

Monitor: `hushnet --source vr400 --ssid Juniper-7b2e --bssid b4:8e:de:31:6a:09 --channel 10`
(~39–250 fps, learned the legit BSSID). Attacker: real MPDUs injected on ch10.

| Scenario | Injected frames | Rule | Result | Verdict |
|---|---|---|---|---|
| Deauth flood | 40 deauth (30 bcast + 10 unicast), source = AP BSSID | `deauth_flood` | Critical broadcast alert, 310 hits | **PASS** (attribution bug) |
| Evil twin (OPEN downgrade) | 30 beacons, rogue `02:7c:4a:19:db:60`, target SSID, ch10 | `evil_twin` | Critical, 153 hits | **PASS** |
| WPS EAP-WSC (real PIN-attack traffic) | 18 EAP-WSC data frames, 6 MACs | `wps_attack` | **0 alerts** | **FAIL** |
| WPS IE assoc requests | 6 assoc-req with WPS IE, 6 MACs | `wps_attack` | Fired at 5 distinct MACs; then the AP's own WPS beacons inflated it 46→155 | **PARTIAL / unreliable** |
| Auth flood | 25 auth requests, random MACs | `auth_flood` | High, 21 hits | **PASS** |
| Handshake capture | deauth burst + EAPOL M1/M2/M3 | `handshake_capture` | High, 72 hits | **PASS** |
| PMKID | EAPOL M1 with PMKID KDE | `pmkid_attempt` | Medium, 23 hits | **PASS** |
| Probe flood | 60 probe requests, target SSID | `probe_flood` | Informational, 105 hits | **PASS** |
| Beacon flood | 15 rogue BSSIDs × 2 beacons | `beacon_flood` + `evil_twin` | Medium flood + 15 high evil twins | **PASS** (noisy) |

## Confirmed defects

### D1 — Real WPS attacks are invisible (critical)
`DetectionEngine.process()` routes data frames only to `_on_eapol()`:

```python
elif f.type == "data":
    if f.eapol:
        emitted += self._on_eapol(f)
```

The parser correctly marks EAP-WSC as `eapol=True, wps_eap=True`, but `_on_wps()`
is called only for management frames with `f.wps`. A WPS PIN brute-force
(reaver/wifit3 PIN campaign) is EAP-WSC **data** traffic, so it never reaches the
WPS rule. Live proof: 18 EAP-WSC frames from 6 MACs → `wps_attack` stayed 0.

### D2 — WPS rule counts the legitimate AP as an attacker (high)
`_on_wps()` is invoked for every management frame with `f.wps`, including the
target AP's own beacons/probe responses. Once the rule opens, every WPS-capable
beacon from the AP increments the alert (observed 46 → 155 with no new attack).
The rule must count only client-originated attempts (probe req, assoc req,
EAP-WSC data), never the AP's own beacons.

### D3 — WPS threshold is wrong for a single-attacker PIN sweep (high)
The rule requires `>= 5 distinct source MACs` in 10 s. A real PIN brute-force uses
**one** MAC. Live proof: 6 injected MACs triggered it; a single-MAC sweep would not.
Needed: rate-based (e.g. ≥5 WPS attempt frames / 10 s), plus a single-MAC burst
condition, plus an EAP-WSC sequence condition.

### D4 — Deauth attribution points at the AP (high, UI/response)
Deauth frames are normally spoofed with `source = AP BSSID`. The engine stores
`attacker_mac = f.source`, so the dashboard/Response Center names the victim AP as
the attacker. Observed: `attacker_mac = b4:8e:de:31:6a:09` (the AP itself).
Needed: when `source == bssid` (or source is the learned AP), record
`attacker_mac = None` + `evidence.spoofed_source = true`; attribute only a
non-AP source.

### D5 — Stale/incorrect target channel makes the monitor blind (high)
Persisted channel was 6; the target is on 10. The default hop (1..13, 250 ms) gives
the target only ~1/13 duty cycle, and a pinned wrong channel hears almost nothing.
Needed: learn and surface the target's real channel from beacon DS IE, persist it,
and either auto-pin after learning (default for single-target monitoring) or warn
loudly in status/UI. Do not silently keep a stale pin.

### D6 — Single-client agent foot-gun (medium)
The VR400 agent accepts one client. Running `wifit3 --vr400 10.24.7.1:7000`
alongside hushnet makes hushnet report `unavailable` (no HELLO). The current
README documents it, but the app does not detect/warn at startup. Needed: a clear
startup/status warning and a documented second-agent (`:7001`) or ALFA-userland
attacker recipe (the setup used in this test).

### D7 — Evil-twin/beacon-flood alert noise (low)
A beacon flood produced 15 individual `evil_twin` alerts plus one `beacon_flood`.
Detection is correct, but the UI floods. Consider grouping rogue BSSIDs under the
flood alert or capping individual evil twins while a flood is open.

### D8 — RSSI is a constant -96 (low, known)
The VR400 Prism header reports a placeholder RSSI. Real signal must come from the
ALFA path. This does not affect detection but makes signal/topology UI meaningless.

## What already works

- Reliable live capture and target learning (39–250 fps on a pinned channel).
- Deauth flood, evil twin, auth flood, handshake capture, PMKID, probe flood,
  beacon flood all fire on real over-the-air frames.
- Auto-reconnect/health plumbing, dedup, persistence, REST/WS all behaved.
- The ALFA can be driven as a controlled attacker without root or kernel binding,
  and without disturbing the 5 GHz management link.

## Safety notes for repeat runs

- Only inject on the 2.4 GHz target channel; never touch `wlp7s0` / `1-2:3.0`.
- Keep the VR400 agent on `:7000` for hushnet; do not start `wifit3 --vr400` at the
  same time.
- Deauth/evil-twin tests briefly disrupt the target's clients; run only on owned
  networks. WPS tests were frame-injection only (no PIN sweep) to avoid lockout.
- The target's WPS was enabled for the test and should be disabled afterwards.

---

# Post-fix verification (same hardware, same day)

After the rework in `docs/REWORK-PLAN.md` and `docs/AUDIT-FINDINGS.md`, the same
controlled attacks were re-run against the same target AP on channel 10.
Runner: `/tmp/opencode/run_live_suite.py` (isolated DB, preflight, uplink check).

## Unit tests

`PYTHONPATH=src python3 -m pytest -q -o addopts=` → **67 passed**.

## Live matrix — 9/9 pass

| Scenario | Result |
|---|---|
| no-attack baseline (30 s) | `wps_attack` delta **0** (AP WPS beacons no longer counted) |
| deauth flood | `deauth_flood` critical; **attacker=null**, `spoofed_source=true` |
| evil twin | `evil_twin` critical |
| WPS EAP-WSC | `wps_attack` high, attacker MAC set, 132 EAP-WSC frames |
| WPS IE assoc | `wps_attack` fires; still also trips `auth_flood` (A7, Phase 2) |
| auth flood | `auth_flood` high |
| handshake capture | `handshake_capture` high |
| PMKID | `pmkid_attempt` (medium when correlated) |
| probe flood | `probe_flood` informational |
| beacon flood | `beacon_flood` medium (+ 15 individual evil twins, D7) |

5 GHz management uplink verified **UP** after the run.

## Headline defect status

| Defect | Status | Live evidence |
|---|---|---|
| D1 real WPS invisible | **fixed** | single-MAC EAP-WSC → `wps_attack`, attacker set |
| D2 AP counted as attacker | **fixed** | 30 s AP-beacon soak → 0 `wps_attack` |
| D3 single-MAC sweep missed | **fixed** | triggers `single_mac_burst` / `eap_wsc_sequence` |
| D4 deauth blames AP | **fixed** | `attacker_mac=null`, `spoofed_source=true`, `claimed_source=AP` |
| D5 stale channel blind | **fixed** | persisted 6 → scans → confirms 10 → repins, persists 10 |
| D6 single-client foot-gun | **improved** | startup/status guidance to :7001 / ALFA path |
| D7 evil-twin noise | open | Phase 3 (cap individual twins during a flood) |
| D8 constant RSSI | open | external to hushnet; real RSSI needs the ALFA path |

## Wire-format correction found during the rework

The original `builder.eapol_wsc()` emitted `FE 00 00 00` after the EAP type byte —
no WSC vendor-id — so the first run's "EAP-WSC" frames were not genuine WSC. The
builder now emits the real 12-byte EAP-WSC
(`... 88 8e 02 00 00 0c 02 01 00 0c fe 00 50 f2 00 00 00 04`), and the parser
requires the WSC vendor-id `00:50:f2` + vendor-type `00:00:00:04` before setting
`wps_eap`. See `docs/AUDIT-FINDINGS.md` for the full offset table.

## Residual / Phase 2+

- A1 baseline poisoning (mitigated when `--bssid` is pinned — always pin it).
- A5 handshake correlation ordering/per-BSSID.
- A7 `auth_flood` still counts WPS assoc/reassoc requests and AP auth responses.
- A9 unauthenticated API when bound beyond loopback.
- D7 evil-twin alert noise; D8 RSSI.

