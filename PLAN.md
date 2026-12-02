# HUSH//NET Guardian — plan

A local defensive Wi-Fi monitor: give it an AP name (SSID), it watches 802.11
frames on the VR400 monitor radio, detects attacks against that AP, and raises
live alerts in the HUSH//NET Stitch UI.

The existing VR400 setup is unstable (router reboots, `/tmp` agents), so the
monitor must treat the frame source as an unreliable network service:
auto-reconnect, expose health, never crash the UI when the source disappears.

## Non-goals (v1)

- No over-the-air attacks/transmission. Demo mode synthesizes frames/events only.
- No router/firmware changes.
- No cloud service. Local-only web UI (bind 127.0.0.1 by default).
- No WPA cracking; detection/alerting only.

## Inputs that MUST be used

1. UI: `/home/raas/Downloads/stitch_hush_net_network_guardian.zip`
   - 5 static Tailwind pages, title `HUSH//NET`:
     `network_connection/code.html`, `observatory_dashboard/code.html`,
     `threat_center/code.html`, `response_center/code.html`,
     `mobile_observatory/code.html`.
   - Preserve the design (Tailwind CDN, fonts, colors, classes, layout).
     Wire the existing element IDs to live data; do not redesign.
2. Existing monitor/parser code for reference (do not modify):
   - `/home/raas/work/wifi/tools/wifit3/src/wifit3/chips/vr400/transport.py`
   - `/home/raas/work/wifi/tools/wifit3/src/wifit3/chips/vr400/driver.py`
   - `/home/raas/work/wifi/tools/wifit3/src/wifit3/dot11/`
   - `/home/raas/work/wifi/tools/wifit3/tools/vr400/vr400agent.c`

## Source: VR400 agent

The agent is a TCP server on `192.168.1.1:7000` (started by the host user
systemd timer `vr400-router.timer`; it can vanish on a router reboot).

Wire format (verify in `transport.py`):
`[1-byte type][4-byte BE length][payload]`

- `0x00 HELLO`: adapter MAC + band.
- `0x01 FRAME`: signed RSSI byte + raw 802.11 MPDU.
- `0x10 CHAN`: set channel; also flushes the current batch.
- `0x11 INJECT`: not used by this project.
- `0x12 PING` / `0x13 PONG`, `0x14 BYE`.

Important:
- The agent is **single-client** (`listen(srv, 1)` / one accept at a time).
  The monitor is the only client while running; document that wifit3 must not
  be connected at the same time.
- The agent starts with `-t 600` (10-minute batches). Sending `CHAN` flushes the
  batch, so the monitor must hop: send `CHAN` 1..13 every ~250 ms (like
  wifit3), or pin the learned AP channel.
- Reconnect with backoff (1, 2, 5, 10, 30 s), never busy-spin. Surface
  `connected/connecting/unavailable/last_error/last_frame/reconnects`.
- Optional `--ensure-agent`: run
  `/home/raas/work/wifi/tools/wifit3/tools/vr400/deploy.py` when the port is
  closed. Off by default; the systemd timer already does this.

## Architecture

```
VR400 agent (:7000) / demo / pcap
        │ framed 802.11 frames
        ▼
MonitorSource (asyncio, auto-reconnect, channel hopper)
        ▼
dot11 parser (mgmt/ctrl/data, IEs, EAPOL)
        ▼
DetectionEngine (AP/client registries, sliding windows, rules)
        ▼
SQLite (alerts, settings, APs, clients) + in-memory stats
        ▼
FastAPI: REST + WebSocket + HUSH//NET static pages
        ▼
Browser: live dashboard / threat center / response center / connection / mobile
```

## Detection rules (v1)

Each rule has: id, severity, confidence, dedup key, cooldown, evidence.
Default window 10 s unless noted.

1. `deauth_flood`
   - Deauth (subtype 12) / disassoc (10) frames for the target BSSID.
   - ≥10 frames in 10 s, or broadcast destination (`ff:ff:ff:ff:ff:ff`).
   - Severity high; broadcast = critical. Evidence: reason codes, source MACs.
2. `auth_flood`
   - Auth (subtype 11) or assoc request (subtype 0) to the target BSSID.
   - ≥20 frames or ≥10 distinct source MACs in 10 s.
   - Severity high. Evidence: distinct MAC count, locally-administered ratio.
3. `evil_twin`
   - Beacon/probe response with the target SSID but a BSSID outside the learned
     legitimate set (learn from beacons; allow `--bssid` pin).
   - Critical if security downgrade (OPEN/WEP) or same BSSID on another channel;
     high otherwise. Evidence: BSSID, OUI/vendor, channel, security.
4. `beacon_flood`
   - ≥10 distinct BSSIDs advertising the target SSID in 10 s.
   - Severity medium.
5. `wps_attack`
   - WPS IE (vendor `00:50:F2` type 4) or EAP-WSC frames to the AP.
   - ≥5 attempts/10 s from distinct MACs. Severity high.
6. `handshake_capture`
   - A deauth burst followed by EAPOL-Key frames (LLC/SNAP `0x888e`) within 15 s.
   - Severity high. Evidence: sequence + timestamps.
7. `pmkid_attempt`
   - EAPOL-Key M1 carrying a PMKID KDE (`00:0f:ac:04`).
   - Severity medium; evidence: source/dest, BSSID.
8. `probe_flood`
   - ≥50 probe requests with the target SSID or wildcard from distinct MACs/10 s.
   - Severity low/informational.
9. `channel_anomaly`
   - Same target BSSID observed on a channel different from the learned channel.
   - Severity low.

Dedup: per `(rule, ap_bssid, attacker_mac)` update an open alert for 60 s
(count++, last_seen) instead of inserting duplicates; escalate severity if the
count crosses the next threshold.

## Data model (SQLite, stdlib `sqlite3`, WAL)

`alerts`: id, ts, rule, severity, confidence, title, description, ap_ssid,
ap_bssid, attacker_mac, victim_mac, channel, rssi, count, evidence_json, status
(`new|ack|muted`).

`aps`: bssid, ssid, channel, rssi, security, vendor, first_seen, last_seen,
is_target.

`clients`: mac, bssid, rssi, last_seen, probes, is_random.

`settings`: key/value (ssid, source, host, port, thresholds, muted_rules).

Keep a bounded in-memory ring of recent frames/events for the live UI.

## API

- `GET /healthz`
- `GET /api/status` — target, source state, frames/s, uptime, last_error.
- `GET /api/stats` — totals, alerts by severity, top attackers, channel hist.
- `GET /api/alerts?severity=&rule=&q=&limit=&offset=`
- `GET /api/aps`, `GET /api/clients`
- `GET/PUT /api/config`
- `POST /api/start`, `POST /api/stop`
- `POST /api/alerts/{id}/ack`, `POST /api/alerts/{id}/mute`,
  `POST /api/alerts/ack_all`
- `GET /api/export?format=json|csv`
- `POST /api/demo/alert` (demo mode only)
- `WS /ws` — `{type: "alert"|"stats"|"status"|"frame", data: ...}`

## UI wiring (must preserve the Stitch code)

Serve pages at:
`/` dashboard, `/connection`, `/threats`, `/response`, `/mobile`.
Update the existing nav hrefs to these routes. Add
`<script src="/static/live.js" defer></script>` to each page.

Key hooks:
- connection: `#ssid-input`, `#connect-btn`, `#connect-btn-label`,
  `#router-status`, `#agent-status`, `#conn-feedback`, `.cs-btn` state buttons.
  Start/stop monitoring via `/api/start` / `/api/stop`; use the page's
  `setConnState`-style states (`connecting`, `connected`, `agent_unavailable`,
  `failed`) for real health.
- dashboard: `#hdr-ssid`, `#hdr-status-*`, `#hdr-router`, `#hdr-last-scan`,
  `#alert-banner`, `#alert-title`, `#alert-desc`, `#topology-container`,
  `#svg-nodes`, `#hostile-entity`, `#topology-summary`, `#device-table-body`,
  `#device-count-badge`, `#scan-btn`.
  Replace the hardcoded `DEVICES` demo data with live AP/client data; keep the
  topology visuals and reuse the hostile node for the latest attacker.
- threat center: severity filters, search, table; row click → detail panel with
  reasoning/evidence/recommended action; ack/mute.
- response center: ack all, mute rule, export JSON/CSV, copy MAC, local
  blocklist, settings; demo-only “simulate attack” calls `/api/demo/alert`.
- mobile: same live data, responsive summary + latest alerts.
- Browser notifications for critical/high alerts (`Notification` API) and an
  in-page toast.
- If `/api/status` is unreachable, keep the last rendered data and show a
  clear “source unavailable” banner; do not blank the dashboard.

The Stitch pages have inline demo scripts (hardcoded devices, simulated
handshake, counters). Keep their visual behavior but drive it from live data;
guard demo-only intervals so they do not overwrite live values.

## Folder layout

```
hushnet-guardian/
  PLAN.md
  README.md
  pyproject.toml
  run.sh
  src/hushnet/
    __init__.py
    __main__.py          # CLI: --demo / --source vr400 / --ssid / --web-port
    config.py
    db.py
    models.py
    monitor/base.py
    monitor/vr400.py
    monitor/demo.py
    monitor/pcap.py      # optional replay
    dot11/constants.py
    dot11/parser.py
    detect/engine.py
    detect/rules.py
    web/app.py
    web/api.py
    web/ws.py
  ui/                    # the 5 Stitch pages + static/live.js
  tests/
    test_parser.py
    test_rules.py
    test_api.py
    test_demo.py
  data/                  # runtime SQLite (gitignored)
```

## Run

```sh
cd /home/raas/work/bug-bounty/hushnet-guardian
uv sync                 # or system python3 (FastAPI/uvicorn already installed)
uv run hushnet --demo --ssid MapleGuest-4d2f --web-port 8080
# live:
uv run hushnet --source vr400 --host 192.168.1.1 --port 7000 --ssid MapleGuest-4d2f
```

Open `http://127.0.0.1:8080`.

## Acceptance criteria

- `--demo` shows live alerts (deauth flood, evil twin, auth flood, WPS) in the
  HUSH//NET UI; critical alert triggers a browser notification.
- Threat filters/search/ack/mute and JSON/CSV export work.
- `--source vr400` connects to the agent, parses frames, learns the AP, and
  updates dashboard/threat views; auto-reconnects after the source drops and
  shows `agent_unavailable` without losing the UI.
- `pytest -q` passes (parser, each rule, API/WS, demo).
- README documents setup, the single-client caveat, and the unstable-agent
  behavior.

## Future (not v1)

- ALFA/rt2872 source over USB/IP for TX-capable monitoring.
- Active response (deauth attacker) — requires explicit opt-in and TX.
- Telegram/webhook alerts, GeoIP/vendor enrichment, pcap retention.
