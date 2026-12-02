# HUSH//NET Guardian

![HUSH//NET Guardian — Monitor. Detect. Stay ahead.](assets/brand/hushnet-guardian-social.png)

## Table of contents

- [Quick start (live VR400)](#quick-start-live-vr400)
- [Synthetic demo (UI testing only)](#synthetic-demo-ui-testing-only)
- [Can this run on other modems?](#can-this-run-on-other-modems)
- [Rooting & connector guide (authorized only)](docs/agent-rooting.md)
- [Live VR400 capture](#live-vr400-capture)
  - [The VR400 agent is single-client](#the-vr400-agent-is-single-client)
  - [Run alongside wifit3 (second agent)](#run-alongside-wifit3-optional-second-agent)
  - [Verified live](#verified-live)
  - [Unstable source, by design](#unstable-source-by-design)
  - [Batching and `CHAN`](#batching-and-chan)
  - [Wire format](#wire-format-from-wifit3-vr400transportpy)
- [Detection rules (v1)](#detection-rules-v1)
- [UI routes](#ui-routes)
- [API](#api)
- [Tests](#tests)
- [Layout](#layout)
- [Limitations / known gaps](#limitations--known-gaps)
- [Attack gallery (screenshots)](docs/ATTACKS.md)

A local, defensive Wi-Fi monitor with the HUSH//NET observatory UI. Point it at
an SSID, feed it 802.11 frames from the TP-Link Archer VR400 capture agent (or
the built-in demo generator), and it raises live alerts when it sees
deauthentication floods, evil twins, WPS probing, handshake capture setups and
related attacks.

**Defensive only:** HUSH//NET never transmits frames, never attacks, never
modifies the router or `wifit3`, and never cracks WPA.

**Live by default.** The source defaults to `vr400` and `source` is never
persisted, so a simulator run cannot turn the next launch into a synthetic one.
The demo generator is opt-in only (`--demo`), uses its own `data/demo.sqlite`,
wipes it at startup, and prefixes **every** alert with `[Demo]`.

**Attack gallery:** [`docs/ATTACKS.md`](docs/ATTACKS.md) shows one screenshot per
detected attack. It is generated from synthetic frames through the real detector,
with every SSID, MAC and IP randomized — no radio required.

Brand assets from `assets/brand/` are used here: `hushnet-guardian-social.png` is
the README banner, `hushnet-guardian-mark.svg` is the dashboard header icon, and
`favicon.ico` is derived from `hushnet-guardian-mark.png`.

---

## Quick start (live VR400)

```sh
cd /home/raas/work/bug-bounty/hushnet-guardian

# system Python (FastAPI 0.115 + uvicorn are installed system-wide)
PYTHONPATH=src python3 -m hushnet \
  --source vr400 --host 192.168.1.1 --port 7000 \
  --ssid "YourNetwork" --web-port 8080
```

`--source` is optional: without it the monitor is live on the VR400 agent (it
shows `unavailable` if the agent is down or busy, not fabricated alerts). Data
is stored in `data/hushnet.sqlite`.

## Synthetic demo (UI testing only)

```sh
PYTHONPATH=src python3 -m hushnet --demo --ssid MapleGuest-4d2f --web-port 8080
```

The demo generator produces deauth, evil-twin, auth/WPS flood, handshake and
PMKID events so the UI can be exercised without a radio. These are synthetic:
the DB is `data/demo.sqlite`, it is wiped on each demo start, and every alert
title starts with `[Demo]`. It never writes to the live database.

With `uv` (if it can install packages for this project):

```sh
uv sync
uv run hushnet --demo --ssid MapleGuest-4d2f --web-port 8080
```

If `uv sync` is unavailable, use the system Python command above. Only
`fastapi`, `uvicorn` and `websockets` are needed; SQLite is stdlib.

## Can this run on other modems?

Most modern Linux-based cable/DSL modems and access points can act as the
capture source **once you have root (or an equivalent authorized capture agent)**
on the device. HUSH//NET itself stays passive — it never transmits and never
modifies the router. What varies by device is whether its Wi-Fi chipset/driver
can expose raw 802.11 frames, and whether vendor-supported root/SSH/serial
access exists on your exact model and firmware.

See [`docs/agent-rooting.md`](docs/agent-rooting.md) for an **authorized-only**
agent workflow: safe assessment, CVE research (with public NVD/CVE references),
supported root paths, stop conditions, and the connector steps that make a
rooted modem ready for this task. Exploit steps for devices you do not own are
out of scope.

---

## Live VR400 capture

```sh
PYTHONPATH=src python3 -m hushnet \
  --source vr400 --host 192.168.1.1 --port 7000 \
  --ssid "YourNetwork" --web-port 8080
```

Optional flags:

| Flag | Meaning |
| --- | --- |
| `--bssid aa:bb:cc:dd:ee:ff` | Pin the legitimate AP BSSID (stronger evil-twin matching). |
| `--channel 6` | Pin a channel explicitly. |
| `--hop` | Scan-all intent: hop 1..13 every 250 ms and never auto-pin. |
| `--ensure-agent` | Best-effort `deploy.py` run if the agent port is closed (off by default; the systemd timer normally handles this). |
| `--no-start` | Serve the UI without starting capture; use Connection → Start Monitoring. |
| `--pcap capture.pcap` | Replay a pcap (link type 105 raw 802.11 or 127 radiotap; no extra deps). |
| `--db path.sqlite` | Alternate database path. |

### ⚠ The VR400 agent is single-client

The agent is a TCP server with `listen(srv, 1)`: it accepts **one** client at a
time. While HUSH//NET is monitoring, **do not run wifit3 against the same
agent** and do not leave another monitor attached. Close wifit3 before starting
live monitoring.

If the agent accepts the TCP connection but another client owns it, no HELLO
arrives; the source reports `unavailable` with
`no HELLO from agent; another client is likely connected` and backs off. It
never shows a false `connected` state with zero frames.

If you see that message, the agent is busy. Either start a second agent on
`:7001` (see below) or drive the attacker with the ALFA in userland, which
never touches the VR400 agent at all:

```text
# attacker path used in the live test (no VR400 agent conflict):
# ALFA RT2872 exported over usbip -> wifit3 drives it in userland over usbfs
# (no root, no kernel bind, monitor keeps :7000 to itself)
```

The monitor keeps `:7000` to itself; only the ALFA path is used for injection.

### Run alongside wifit3 (optional, second agent)

A second agent instance on another port lets wifit3 keep 7000:

```sh
# on the router
/tmp/vr400agent -w wl0 -m 0 -p 7001 -t 600 > /tmp/vr400agent-7001.log 2>&1 &

# on the host
PYTHONPATH=src python3 -m hushnet \
  --source vr400 --host 192.168.1.1 --port 7001 \
  --ssid "YourNetwork" --web-port 8080
```

Both agents capture the same `prism0` radio. Channel changes are global, so the
two clients fight over the channel; pin the monitor with `--channel <AP ch>` for
stable capture, or stop wifit3 for accurate monitoring. This doubles capture
load on an already unstable VR400; the test instance was stopped after
verification.

### Verified live

A 20 s run against a second agent (7001) received **615 frames / 26 fps**,
learned `MapleGuest-4d2f` at `02:5a:33:9c:1e:70` (channel 4, WPA2) plus neighbors. The
VR400 Prism header reports a constant -96 dBm; real RSSI needs the ALFA path.
The busy-agent case (wifit3 holding 7000) correctly reports `unavailable` with
the no-HELLO message instead of a false `connected`.

### Unstable source, by design

The router can reboot and `/tmp` agents can vanish. The monitor therefore
treats the frame source as an unreliable network service:

* auto-connect with backoff **1, 2, 5, 10, 30, 30… seconds** (no busy spin);
* health states **connected / connecting / unavailable**;
* last error, last frame time, reconnect count and frames/s are exposed by
  `/api/status` and shown in the UI;
* on disconnect the UI **keeps the last data** and shows a source-health
  banner instead of blanking;
* the VR400 client sends `PING` every 5 s and treats 30 s of silence as a dead
  connection.

### Batching and `CHAN`

The agent runs with `-t 600` (10-minute capture batches), so frames can sit in
the router until the batch flushes. The monitor sends `CHAN` (record `0x10`)
every ~250 ms to both tune the radio and flush the pending batch. By default it
**auto-pins to the target AP's learned channel**: the channel is taken from the
beacon DS parameter and only accepted after three consistent sightings (same
BSSID, same security), so one spoofed off-channel beacon cannot blind the
monitor. Pass `--channel N` for an explicit pin, or `--hop` to scan 1..13 and
disable auto-pin. The learned target channel, the frame source channel and a
`channel_warning` (when a stale pin disagrees) are exposed by `/api/status` and
`/api/stats`; detection learns the AP's real channel regardless of the current
monitor channel.

### Wire format (from wifit3 `vr400/transport.py`)

```
[1-byte type][4-byte big-endian length][payload]
0x00 HELLO   agent→host: 6-byte MAC + 1-byte band
0x01 FRAME   agent→host: signed 16-bit RSSI + raw 802.11 MPDU
0x10 CHAN    host→agent: uint16 channel (also flushes the batch)
0x12 PING / 0x13 PONG / 0x14 BYE
0x11 INJECT  intentionally unused by this project
```

The client is implemented independently in
`src/hushnet/monitor/vr400.py`; the wifit3 tree is only a reference and is not
imported or modified.

---

## Detection rules (v1)

All windows are 10 s unless noted; alerts are deduplicated per
`(rule, AP BSSID, attacker MAC)` for 60 s (count increments, severity can
escalate) instead of inserting duplicates.

| Rule | Trigger | Severity |
| --- | --- | --- |
| `deauth_flood` | ≥10 deauth/disassoc frames, or any broadcast deauth; spoofed AP/client sources are not blamed | high / critical |
| `auth_flood` | ≥20 auth/assoc requests or ≥10 distinct source MACs | high |
| `evil_twin` | target SSID on a BSSID outside the learned legit set | high; critical on OPEN/WEP downgrade or pinned-BSSID mismatch |
| `beacon_flood` | ≥10 distinct BSSIDs advertising the target SSID | medium |
| `wps_attack` | ≥5 WPS attempt frames, ≥3 from one MAC, or a 3-frame EAP-WSC sequence; AP beacons/probe responses are ignored | high |
| `handshake_capture` | deauth burst followed by EAPOL-Key within 15 s | high |
| `pmkid_attempt` | target-scoped EAPOL-Key M1 with a PMKID KDE (`00:0f:ac:04`); medium only when correlated with a recent deauth/WPS burst, else informational | medium / informational |
| `probe_flood` | ≥50 distinct MACs probing the target/wildcard, or ≥50 probes total | informational |
| `channel_anomaly` | learned target BSSID seen on another channel | low |

A one-off WPA2 rogue BSSID only becomes an `evil_twin` after a second sighting;
an OPEN/WEP downgrade fires immediately. This avoids turning a beacon flood
into dozens of evil-twin alerts while still catching a real downgrade.

---

## UI routes

| Route | Page |
| --- | --- |
| `/` | Observatory dashboard (topology, devices, alert banner) |
| `/connection` | Target SSID + source health, start/stop monitoring |
| `/threats` | Timeline, severity filter, search, evidence, ack/mute |
| `/response` | Ack all, rule mute, JSON/CSV export, local blocklist, settings, demo simulate |
| `/mobile` | Compact mobile observatory |

The five Stitch pages are served as-is (Tailwind CDN, fonts, colors, classes,
layout); `ui/static/live.js` replaces the hard-coded demo data and wires the
existing element IDs to `/api/*` + `/ws`. Browser notifications are requested
on first use (Connection button or Response Center → Enable notifications) and
fire for high/critical alerts.

**Local actions only:** Response Center "block"/"isolate" records a local
blocklist/action log and never changes the Archer VR400 firewall. A local
block does not stop over-the-air traffic.

---

## API

```
GET  /healthz
GET  /api/status          target, source health, fps, uptime, last_error
GET  /api/stats           alert totals/severity/attackers/channels, APs, clients
GET  /api/alerts?severity=&rule=&q=&status=&limit=&offset=
GET  /api/aps, /api/clients, /api/rules
GET  /api/frames?limit=50  recent notable frames (bounded in-memory ring)
GET/PUT /api/config       ssid, source, host, port, channel, bssid,
                          muted_rules, thresholds, pcap_path
POST /api/start, /api/stop
POST /api/alerts/{id}/ack
POST /api/alerts/{id}/mute
POST /api/alerts/ack_all
POST /api/rules/{rule}/mute        (toggle)
GET  /api/export?format=json|csv
POST /api/demo/alert               (demo mode only)
GET/POST /api/blocklist, DELETE /api/blocklist/{mac}
GET/POST /api/actions              (local action history)
WS   /ws                           {type: alert|stats|status|frame, data}
```

---

## Tests

```sh
cd /home/raas/work/bug-bounty/hushnet-guardian
PYTHONPATH=src python3 -m pytest -q
# or: uv run pytest -q
```

The suite covers the dot11 parser (beacons/IEs/RSN/deauth/EAPOL/PMKID/control
frames), every detection rule, dedup/mute, REST + WebSocket, and the demo
generator (deterministic scenario + a short live run).

---

## Layout

```
src/hushnet/
  dot11/      constants, parser, synthetic frame builders
  detect/     engine + rule catalogue
  monitor/    base source, VR400 client, demo generator, pcap replay
  web/        app, runtime, REST API, WebSocket hub
  config.py   CLI/persisted settings
  db.py       SQLite (WAL) alerts/aps/clients/settings/actions/blocklist
  models.py   Alert / AccessPoint / Client / severity helpers
  __main__.py CLI
ui/           five Stitch pages + static/live.js
tests/
data/         runtime SQLite (gitignored)
```

---

## Limitations / known gaps

* **2.4 GHz only** in practice (`BCM4352`, channels 1–14). No 5 GHz analysis.
* **No active response / no TX.** Local blocklist and action log are records,
  not router enforcement. The VR400 is never modified.
* **No IP addresses.** Frames do not carry DHCP leases, so the dashboard's IP
  column shows `—`; identity is MAC/BSSID-based.
* **Heuristic detection.** Flood thresholds are defaults and can be tuned via
  `PUT /api/config` (thresholds). Randomized MACs, roaming/mesh BSSIDs and
  legitimate beacon bursts can cause benign alerts; the 60 s dedup and
  two-sighting evil-twin rule reduce noise but do not eliminate it.
* **Single radio, channel hopping.** With the default hop, frames on channels
  other than the current one are missed; pin a channel if you need continuous
  coverage of one AP.
* **Single-client agent.** Running wifit3 and HUSH//NET simultaneously against
  the VR400 agent is not supported.
* **No pcap retention / no capture upload.** Only parsed events and alerts are
  stored; raw frames stay in a bounded in-memory ring for live UI sampling.
* **No cloud/webhooks/GeoIP.** Local-only by design; binds `127.0.0.1` by
  default (set `--web-host 0.0.0.0` deliberately if you need LAN access).
* **`--ensure-agent` is best-effort** and only runs when explicitly enabled;
  the systemd timer remains the supported path.
* **Browser notifications** require HTTPS or localhost and user permission;
  the in-page toast is the fallback.
