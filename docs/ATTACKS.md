# HUSH//NET Guardian — attack detection gallery

Every screenshot below is produced by the **real detection engine** (`hushnet.detect.engine`) fed with synthetic 802.11 frames. **All identifiers are randomly generated per run** — SSID, BSSID, attacker/client MACs, channel, gateway model and IP addresses — so nothing here refers to a real network. Live-hardware results (with pseudonymized identifiers) are in `docs/LIVE-TEST-REPORT.md`.

- Generated: 2026-12-02 08:15
- Random seed: `1369350202`
- Randomized SSID: `CornerBakery-d628`
- Randomized BSSID: `48:a6:b8:39:d6:2e`
- Randomized channel: `7`
- Randomized gateway: `Gateway-bb6e` / `10.34.135.1` (10.34.135.0/24)

![Dashboard](screenshots/00-dashboard.png)

![Threat Center](screenshots/00-threat-center.png)

## Detections

| # | Attack | Rule | Severity |
|---|--------|------|----------|
| 1 | Broadcast deauthentication | `deauth_flood` | Critical |
| 2 | Evil twin (OPEN downgrade) | `evil_twin` | Critical |
| 3 | WPS PIN exchange (EAP-WSC) | `wps_attack` | High |
| 4 | WPS probing / association | `wps_attack` | High |
| 5 | Authentication flood | `auth_flood` | High |
| 6 | Handshake capture sequence | `handshake_capture` | High |
| 7 | PMKID capture attempt | `pmkid_attempt` | Medium |
| 8 | Probe request flood | `probe_flood` | Informational |
| 9 | Beacon flood | `beacon_flood` | Medium |
| 10 | Channel anomaly | `channel_anomaly` | Low |

## 1. Broadcast deauthentication — `deauth_flood`

![Broadcast deauthentication](screenshots/01-deauth-flood.png)

**Severity:** Critical · **Confidence:** 92% · **Channel:** 7

**Alert:** Broadcast deauthentication attack

12 deauth/disassoc frame(s) in 10s toward 48:a6:b8:39:d6:2e; 1 source MAC(s). Reasons: 7. Claimed source 48:a6:b8:39:d6:2e is spoofed.

**Why it matters:** A spoofed broadcast deauth evicts every client. The monitor marks the claimed AP source as spoofed instead of blaming the AP itself.

- Attacker: `— (spoofed source)`
- Victim / dest: `broadcast`
- AP BSSID in alert: `48:a6:b8:39:d6:2e`
- Occurrences: 12

**Evidence**

- `frame_count`: 12
- `distinct_sources`: 1
- `sources`: 48:a6:b8:39:d6:2e
- `reason_codes`: 7
- `broadcast_destination`: True
- `window_s`: 10
- `spoofed_source`: True
- `claimed_source`: 48:a6:b8:39:d6:2e
- `reason_text`: Class 3 frame received from nonassociated STA

## 2. Evil twin (OPEN downgrade) — `evil_twin`

![Evil twin (OPEN downgrade)](screenshots/02-evil-twin.png)

**Severity:** Critical · **Confidence:** 93% · **Channel:** 7

**Alert:** Evil twin: 'CornerBakery-d628' on 1e:8b:d3:f1:d0:d9

Rogue BSSID 1e:8b:d3:f1:d0:d9 advertises 'CornerBakery-d628' (OPEN security, channel 7). Legitimate BSSID(s): 48:a6:b8:39:d6:2e.

**Why it matters:** A rogue BSSID advertises the target SSID with OPEN security, luring clients onto an attacker-controlled AP.

- Attacker: `1e:8b:d3:f1:d0:d9`
- Victim / dest: `—`
- AP BSSID in alert: `1e:8b:d3:f1:d0:d9`
- Occurrences: 3

**Evidence**

- `bssid`: 1e:8b:d3:f1:d0:d9
- `vendor`: Locally administered (randomized)
- `oui`: 1E:8B:D3
- `channel`: 7
- `security`: OPEN
- `legit_security`: WPA2
- `security_downgrade`: True
- `legitimate_bssids`: 48:a6:b8:39:d6:2e
- `sightings`: 3

## 3. WPS PIN exchange (EAP-WSC) — `wps_attack`

![WPS PIN exchange (EAP-WSC)](screenshots/03-wps-eap-wsc.png)

**Severity:** High · **Confidence:** 85% · **Channel:** 7

**Alert:** WPS attack from ca:7c:f8:48:7b:c2

5 client WPS attempt frame(s) from 1 MAC(s) in 10s toward 48:a6:b8:39:d6:2e; dominant source ca:7c:f8:48:7b:c2.

**Why it matters:** Real WPS PIN traffic is EAP-WSC data. It is now routed to the WPS rule and detected from a single attacker MAC.

- Attacker: `ca:7c:f8:48:7b:c2`
- Victim / dest: `—`
- AP BSSID in alert: `48:a6:b8:39:d6:2e`
- Occurrences: 3

**Evidence**

- `attempt_frames`: 5
- `distinct_macs`: 1
- `eap_wsc`: True
- `eap_wsc_frames`: 5
- `sources`: ca:7c:f8:48:7b:c2
- `sample_macs`: ca:7c:f8:48:7b:c2
- `window_s`: 10
- `trigger`: rate, single_mac_burst, eap_wsc_sequence

## 4. WPS probing / association — `wps_attack`

![WPS probing / association](screenshots/04-wps-association.png)

**Severity:** High · **Confidence:** 85% · **Channel:** 7

**Alert:** WPS attack from e2:6b:3d:1d:76:0d

4 client WPS attempt frame(s) from 1 MAC(s) in 10s toward 48:a6:b8:39:d6:2e; dominant source e2:6b:3d:1d:76:0d.

**Why it matters:** Client-originated WPS probe/association frames from one MAC trigger the rule; the AP's own WPS beacons are ignored.

- Attacker: `e2:6b:3d:1d:76:0d`
- Victim / dest: `—`
- AP BSSID in alert: `48:a6:b8:39:d6:2e`
- Occurrences: 2

**Evidence**

- `attempt_frames`: 4
- `distinct_macs`: 1
- `eap_wsc`: False
- `eap_wsc_frames`: 0
- `sources`: e2:6b:3d:1d:76:0d
- `sample_macs`: e2:6b:3d:1d:76:0d
- `window_s`: 10
- `trigger`: single_mac_burst

## 5. Authentication flood — `auth_flood`

![Authentication flood](screenshots/05-auth-flood.png)

**Severity:** High · **Confidence:** 82% · **Channel:** 7

**Alert:** Authentication flood (10 distinct MACs)

24 auth/association frames from 24 distinct MAC(s) in 10s against 48:a6:b8:39:d6:2e.

**Why it matters:** Many authentication frames from distinct MACs — an association-flood denial-of-service.

- Attacker: `— (unattributed)`
- Victim / dest: `48:a6:b8:39:d6:2e`
- AP BSSID in alert: `48:a6:b8:39:d6:2e`
- Occurrences: 15

**Evidence**

- `frame_count`: 24
- `distinct_macs`: 24
- `locally_administered`: 0
- `locally_administered_ratio`: 0.0
- `sample_macs`: 00:1c:10:15:a3:b1, 00:1c:10:57:ae:98, 00:1c:10:ab:eb:64, 48:a6:b8:a0:fe:2e, 48:a6:b8:c7:07:39, 48:a6:b8:d3:f4:c2, b0:be:76:9b:8d:1f, b0:be:76:cb:77:77, b0:be:76:db:0e:c6, b0:be:76:f5:3a:16, c8:3a:35:48:f6:40, c8:3a:35:97:c4:9f
- `window_s`: 10

## 6. Handshake capture sequence — `handshake_capture`

![Handshake capture sequence](screenshots/06-handshake-capture.png)

**Severity:** High · **Confidence:** 88% · **Channel:** 7

**Alert:** Handshake capture sequence detected

Deauth burst followed by EAPOL-Key M3 within 0s on 48:a6:b8:39:d6:2e.

**Why it matters:** A deauth burst followed by an EAPOL M1/M2/M3 exchange — an attempt to capture the 4-way handshake for offline cracking.

- Attacker: `— (unattributed)`
- Victim / dest: `f0:18:98:7d:fd:f8`
- AP BSSID in alert: `48:a6:b8:39:d6:2e`
- Occurrences: 3

**Evidence**

- `eapol_message`: 3
- `deauth_burst_ts`: 1796186656.2620316
- `eapol_ts`: 1796186656.4120317
- `delta_s`: 0.15
- `handshake_frames_seen`: 3
- `window_s`: 15

## 7. PMKID capture attempt — `pmkid_attempt`

![PMKID capture attempt](screenshots/07-pmkid.png)

**Severity:** Medium · **Confidence:** 78% · **Channel:** 7

**Alert:** PMKID capture attempt

EAPOL-Key M1 with a PMKID KDE from 48:a6:b8:39:d6:2e to b0:be:76:63:02:75 (BSSID 48:a6:b8:39:d6:2e).

**Why it matters:** An EAPOL M1 carrying a PMKID KDE, correlated with a recent deauth burst.

- Attacker: `— (unattributed)`
- Victim / dest: `b0:be:76:63:02:75`
- AP BSSID in alert: `48:a6:b8:39:d6:2e`
- Occurrences: 1

**Evidence**

- `eapol_message`: 1
- `pmkid`: 00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff
- `source`: 48:a6:b8:39:d6:2e
- `destination`: b0:be:76:63:02:75
- `bssid`: 48:a6:b8:39:d6:2e
- `correlated`: True

## 8. Probe request flood — `probe_flood`

![Probe request flood](screenshots/08-probe-flood.png)

**Severity:** Informational · **Confidence:** 60% · **Channel:** 7

**Alert:** Probe request flood (50 MACs)

55 probe requests from 55 distinct clients for 'CornerBakery-d628' or wildcard in 10s.

**Why it matters:** A burst of probe requests — reconnaissance or a disruption attempt.

- Attacker: `— (unattributed)`
- Victim / dest: `—`
- AP BSSID in alert: `—`
- Occurrences: 6

**Evidence**

- `distinct_macs`: 55
- `frame_count`: 55
- `window_s`: 10
- `sample_macs`: 00:1c:10:2e:19:2e, 00:1c:10:3d:53:df, 00:1c:10:43:33:c0, 00:1c:10:47:6d:cc, 00:1c:10:9b:17:dd, 00:1c:10:cc:15:a8, 00:1c:10:d3:0e:cc, 00:1c:10:fe:55:e0, 48:a6:b8:2a:fb:13, 48:a6:b8:49:69:87, 48:a6:b8:66:cd:df, 48:a6:b8:70:cd:c5

## 9. Beacon flood — `beacon_flood`

![Beacon flood](screenshots/09-beacon-flood.png)

**Severity:** Medium · **Confidence:** 75% · **Channel:** 7

**Alert:** Beacon flood: 10 BSSIDs claim 'CornerBakery-d628'

13 distinct BSSIDs advertised the target SSID within 10s.

**Why it matters:** Many rogue BSSIDs advertising the target SSID — a beacon-flood / evil-twin storm.

- Attacker: `— (unattributed)`
- Victim / dest: `—`
- AP BSSID in alert: `—`
- Occurrences: 4

**Evidence**

- `distinct_bssids`: 12:a0:c6:a5:77:45, 1e:c3:7a:a6:84:fe, 22:72:61:4b:5c:39, 32:f8:8f:49:ba:27, 3e:c3:21:bb:e6:59, 42:68:58:a5:1a:9c, 48:a6:b8:39:d6:2e, 56:5b:e6:2e:85:36, 6e:de:ac:76:fa:a9, 8e:50:4f:b9:d9:38, aa:7c:0d:c0:9e:76, ba:ef:28:44:02:a4, d2:c1:17:e7:4a:25
- `count`: 13
- `window_s`: 10

## 10. Channel anomaly — `channel_anomaly`

![Channel anomaly](screenshots/10-channel-anomaly.png)

**Severity:** Low · **Confidence:** 70% · **Channel:** 8

**Alert:** Channel anomaly on 48:a6:b8:39:d6:2e

Target BSSID 48:a6:b8:39:d6:2e observed on channel 8; learned channel is 7.

**Why it matters:** The learned BSSID appears on a different channel — a possible spoof or an AP move.

- Attacker: `— (unattributed)`
- Victim / dest: `—`
- AP BSSID in alert: `48:a6:b8:39:d6:2e`
- Occurrences: 2

**Evidence**

- `learned_channel`: 7
- `observed_channel`: 8

## Reproduce

```bash
# no radio, no root; regenerates every screenshot with new random IDs
PYTHONPATH=src python3 tools/screenshots/generate_attack_media.py
# deterministic run
PYTHONPATH=src python3 tools/screenshots/generate_attack_media.py --seed 1234
```

## Safety

HUSH//NET is defensive only: it never transmits, never attacks, and never modifies the router. The synthetic frames here exist only to exercise the detector. For live results, see `docs/LIVE-TEST-REPORT.md`.
