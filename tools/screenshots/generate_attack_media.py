#!/usr/bin/env python3
"""Generate the attack-detection gallery: screenshots + README.

Everything is randomized per run (SSID, BSSID, attacker/client MACs, channel), so
the output never contains a real network identifier. Alerts are produced by the
*real* detection engine (`hushnet.detect.engine`) from synthetic 802.11 frames
built with `hushnet.dot11.builder`; no radio is touched.

Usage (from the project root):
    PYTHONPATH=src python3 tools/screenshots/generate_attack_media.py
    PYTHONPATH=src python3 tools/screenshots/generate_attack_media.py --seed 1234
"""
from __future__ import annotations

import argparse
import json
import os
import random
import subprocess
import sys
import time
import urllib.request
from datetime import datetime
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT / "src"))

from hushnet.db import Database  # noqa: E402
from hushnet.detect.engine import DetectionEngine  # noqa: E402
from hushnet.dot11 import builder as B  # noqa: E402
from hushnet.dot11.parser import FrameParser  # noqa: E402
from hushnet.models import now  # noqa: E402

VENDOR_OUIS = ["c8:3a:35", "f4:f2:6d", "00:1c:10", "b0:be:76",
               "48:a6:b8", "dc:a6:32", "a4:83:e7", "f0:18:98"]
SSID_NAMES = ["HarborCafe", "BlueFin", "MapleGuest", "Nimbus",
              "CornerBakery", "Juniper", "Atlas", "Sable", "NorthPier"]

# rule -> (gallery label, why it matters)
BLURBS = {
    "deauth_flood": (
        "Broadcast deauthentication",
        "A spoofed broadcast deauth evicts every client. The monitor marks the "
        "claimed AP source as spoofed instead of blaming the AP itself."),
    "evil_twin": (
        "Evil twin (OPEN downgrade)",
        "A rogue BSSID advertises the target SSID with OPEN security, luring "
        "clients onto an attacker-controlled AP."),
    "wps_eap": (
        "WPS PIN exchange (EAP-WSC)",
        "Real WPS PIN traffic is EAP-WSC data. It is now routed to the WPS rule "
        "and detected from a single attacker MAC."),
    "wps_probe": (
        "WPS probing / association",
        "Client-originated WPS probe/association frames from one MAC trigger the "
        "rule; the AP's own WPS beacons are ignored."),
    "auth_flood": (
        "Authentication flood",
        "Many authentication frames from distinct MACs — an association-flood "
        "denial-of-service."),
    "handshake_capture": (
        "Handshake capture sequence",
        "A deauth burst followed by an EAPOL M1/M2/M3 exchange — an attempt to "
        "capture the 4-way handshake for offline cracking."),
    "pmkid_attempt": (
        "PMKID capture attempt",
        "An EAPOL M1 carrying a PMKID KDE, correlated with a recent deauth burst."),
    "probe_flood": (
        "Probe request flood",
        "A burst of probe requests — reconnaissance or a disruption attempt."),
    "beacon_flood": (
        "Beacon flood",
        "Many rogue BSSIDs advertising the target SSID — a beacon-flood / evil-twin storm."),
    "channel_anomaly": (
        "Channel anomaly",
        "The learned BSSID appears on a different channel — a possible spoof or an AP move."),
}


def rand_mac(rng: random.Random, local: bool = False) -> str:
    if local:
        first = 0x02 | (rng.randrange(0, 64) << 2)   # locally administered, unicast
        b = [first] + [rng.randrange(256) for _ in range(5)]
    else:
        oui = [int(x, 16) for x in rng.choice(VENDOR_OUIS).split(":")]
        b = oui + [rng.randrange(256) for _ in range(3)]
    return ":".join(f"{x:02x}" for x in b)


def build_identifiers(rng: random.Random) -> dict:
    ssid = f"{rng.choice(SSID_NAMES)}-{rng.randrange(0x1000, 0xffff):04x}"
    bssid = rand_mac(rng)
    attacker = rand_mac(rng, local=True)
    rogue = rand_mac(rng, local=True)
    clients = [rand_mac(rng) for _ in range(6)]
    subnet = f"10.{rng.randint(8, 240)}.{rng.randint(0, 255)}"
    return {
        "ssid": ssid, "bssid": bssid, "attacker": attacker, "rogue": rogue,
        "clients": clients, "channel": rng.randint(1, 11),
        "subnet": f"{subnet}.0/24", "gateway_ip": f"{subnet}.1",
        "gateway_model": f"Gateway-{rng.randrange(0x1000, 0xffff):04x}",
        "gateway_short": f"GW-{rng.randrange(0x100, 0xfff):03x}",
    }


def scenario_frames(ids: dict, rng: random.Random) -> list[dict]:
    ssid, bssid, rogue = ids["ssid"], ids["bssid"], ids["rogue"]
    ch, attacker = ids["channel"], ids["attacker"]

    def rnd():
        return rand_mac(rng)

    wps_probe_mac = rand_mac(rng, local=True)
    hs_client = rand_mac(rng)
    pm_client = rand_mac(rng)

    items = [
        {"key": "deauth_flood", "rule": "deauth_flood", "file": "01-deauth-flood.png",
         "search": "Broadcast deauth",
         "frames": [B.deauth(bssid, B.C.BROADCAST, 7, source=bssid) for _ in range(12)]},
        {"key": "evil_twin", "rule": "evil_twin", "file": "02-evil-twin.png",
         "search": "Evil twin",
         "frames": [B.beacon(rogue, ssid, ch, "OPEN") for _ in range(3)]},
        {"key": "wps_eap", "rule": "wps_attack", "file": "03-wps-eap-wsc.png",
         "search": f"from {attacker}",
         "frames": [B.eapol_wsc(bssid, attacker) for _ in range(5)]},
        {"key": "wps_probe", "rule": "wps_attack", "file": "04-wps-association.png",
         "search": f"from {wps_probe_mac}",
         "frames": [B.probe_request(wps_probe_mac, ssid, ch, include_wps=True) for _ in range(4)]},
        {"key": "auth_flood", "rule": "auth_flood", "file": "05-auth-flood.png",
         "search": "distinct MACs",
         "frames": [B.auth_frame(rnd(), bssid) for _ in range(24)]},
        {"key": "handshake_capture", "rule": "handshake_capture", "file": "06-handshake-capture.png",
         "search": "Handshake capture",
         "frames": ([B.deauth(bssid, B.C.BROADCAST, 7, source=bssid) for _ in range(6)]
                    + [B.eapol_m1_pmkid(bssid, hs_client),
                       B.eapol_m2(bssid, hs_client),
                       B.eapol_m3(bssid, hs_client)])},
        {"key": "pmkid_attempt", "rule": "pmkid_attempt", "file": "07-pmkid.png",
         "search": "PMKID capture",
         "frames": ([B.deauth(bssid, B.C.BROADCAST, 7, source=bssid) for _ in range(5)]
                    + [B.eapol_m1_pmkid(bssid, pm_client)])},
        {"key": "probe_flood", "rule": "probe_flood", "file": "08-probe-flood.png",
         "search": "Probe request flood",
         "frames": [B.probe_request(rnd(), ssid if i % 2 else "", ch) for i in range(55)]},
        {"key": "beacon_flood", "rule": "beacon_flood", "file": "09-beacon-flood.png",
         "search": "Beacon flood",
         "frames": [B.beacon(rand_mac(rng, local=True), ssid, ch, "WPA2") for _ in range(12)]},
        {"key": "channel_anomaly", "rule": "channel_anomaly", "file": "10-channel-anomaly.png",
         "search": "Channel anomaly",
         "frames": ([B.beacon(bssid, ssid, ch, "WPA2") for _ in range(2)]
                    + [B.beacon(bssid, ssid, (ch % 11) + 1, "WPA2") for _ in range(2)])},
    ]
    # Give every item a stable offset (seconds ago) for a realistic timeline.
    for i, it in enumerate(items):
        it["offset"] = 15 + i * 45
    return items


def run_scenario(ids: dict, item: dict, rng: random.Random):
    """Feed one scenario through a fresh engine; return the expected alert."""
    eng = DetectionEngine(target_ssid=ids["ssid"], target_bssid=ids["bssid"])
    ch = ids["channel"]
    t0 = now() - 60.0
    base = FrameParser.parse(B.beacon(ids["bssid"], ids["ssid"], ch, "WPA2"), -45, t0, ch)
    if base:
        eng.process(base, ch)
    captured = None
    for i, raw in enumerate(item["frames"]):
        parsed = FrameParser.parse(raw, rng.randint(-78, -38), t0 + i * 0.05, ch)
        if parsed is None:
            continue
        for alert in eng.process(parsed, ch):
            if alert.rule == item["rule"]:
                captured = alert
    return captured


def http_ok(port: int) -> bool:
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/status", timeout=2) as r:
            return r.status == 200
    except Exception:
        return False


def free_port(start: int) -> int:
    import socket
    for port in range(start, start + 100):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind(("127.0.0.1", port))
                return port
            except OSError:
                continue
    raise RuntimeError(f"no free port in {start}..{start + 99}")


def scrub_template(html: str, ids: dict) -> str:
    """Replace the UI's hardcoded router model/IPs before rendering screenshots."""
    replacements = (
        ("TP-Link Archer VR400 V2", ids["gateway_model"]),
        ("Archer VR400 V2", ids["gateway_model"]),
        ("VR400 V2", ids["gateway_short"]),
        ("192.168.1.0/24", ids["subnet"]),
        ("192.168.1.44", f"{ids['gateway_ip'].rsplit('.', 1)[0]}.44"),
        ("192.168.1.1", ids["gateway_ip"]),
    )
    for old, new in replacements:
        html = html.replace(old, new)
    return html


def capture(port: int, items: list[dict], out: Path, ids: dict) -> None:
    from playwright.sync_api import sync_playwright

    with sync_playwright() as p:
        browser = p.chromium.launch(args=["--no-sandbox"])
        page = browser.new_page(viewport={"width": 1440, "height": 1000},
                                device_scale_factor=1)
        dashboard_url = f"http://127.0.0.1:{port}/"

        def scrub_route(route):
            response = route.fetch()
            route.fulfill(response=response,
                          body=scrub_template(response.text(), ids))

        page.route(dashboard_url, scrub_route)
        page.goto(dashboard_url, wait_until="networkidle")
        page.wait_for_timeout(1800)
        page.screenshot(path=str(out / "00-dashboard.png"), full_page=True)

        page.goto(f"http://127.0.0.1:{port}/threats", wait_until="networkidle")
        page.wait_for_selector("#event-timeline [data-alert-id]", timeout=20000)
        page.wait_for_timeout(1000)
        page.screenshot(path=str(out / "00-threat-center.png"), full_page=True)

        for it in items:
            try:
                # Short unique token keeps the filter field readable and avoids
                # substring collisions (e.g. "auth_flood" inside "deauth_flood").
                page.fill("#threat-search", it["search"])
            except Exception:
                pass
            page.wait_for_timeout(350)
            aid = it["alert_id"]
            page.evaluate(
                "(id) => { const el = document.querySelector('[data-alert-id=\"' + id + '\"]');"
                " if (el) el.click(); }", aid)
            page.wait_for_timeout(450)
            page.screenshot(path=str(out / it["file"]), full_page=True)
        browser.close()


def write_readme(ids: dict, items: list[dict], out: Path, seed: int) -> None:
    lines: list[str] = []
    lines.append("# HUSH//NET Guardian — attack detection gallery\n")
    lines.append(
        "Every screenshot below is produced by the **real detection engine** "
        "(`hushnet.detect.engine`) fed with synthetic 802.11 frames. "
        "**All identifiers are randomly generated per run** — SSID, BSSID, "
        "attacker/client MACs, channel, gateway model and IP addresses — so "
        "nothing here refers to a real network. Live-hardware results (with "
        "pseudonymized identifiers) are in `docs/LIVE-TEST-REPORT.md`.\n")
    lines.append(f"- Generated: {datetime.now().strftime('%Y-%m-%d %H:%M')}")
    lines.append(f"- Random seed: `{seed}`")
    lines.append(f"- Randomized SSID: `{ids['ssid']}`")
    lines.append(f"- Randomized BSSID: `{ids['bssid']}`")
    lines.append(f"- Randomized channel: `{ids['channel']}`")
    lines.append(f"- Randomized gateway: `{ids['gateway_model']}` / `{ids['gateway_ip']}` ({ids['subnet']})\n")
    lines.append("![Dashboard](screenshots/00-dashboard.png)\n")
    lines.append("![Threat Center](screenshots/00-threat-center.png)\n")
    lines.append("## Detections\n")
    lines.append("| # | Attack | Rule | Severity |")
    lines.append("|---|--------|------|----------|")
    for i, it in enumerate(items, 1):
        a = it["alert"]
        lines.append(f"| {i} | {it['label']} | `{a.rule}` | {a.severity.capitalize()} |")
    lines.append("")

    for i, it in enumerate(items, 1):
        a = it["alert"]
        lines.append(f"## {i}. {it['label']} — `{a.rule}`\n")
        lines.append(f"![{it['label']}](screenshots/{it['file']})\n")
        lines.append(f"**Severity:** {a.severity.capitalize()} · "
                     f"**Confidence:** {round(a.confidence * 100 if a.confidence <= 1 else a.confidence)}% · "
                     f"**Channel:** {a.channel}")
        lines.append("")
        lines.append(f"**Alert:** {a.title}")
        lines.append("")
        lines.append(f"{a.description}")
        lines.append("")
        lines.append(f"**Why it matters:** {it['blurb']}")
        lines.append("")
        ev = a.evidence or {}
        if a.attacker_mac:
            attacker = f"`{a.attacker_mac}`"
        elif ev.get("spoofed_source") or ev.get("claimed_source"):
            attacker = "`— (spoofed source)`"
        else:
            attacker = "`— (unattributed)`"
        lines.append(f"- Attacker: {attacker}")
        lines.append(f"- Victim / dest: `{a.victim_mac or '—'}`")
        lines.append(f"- AP BSSID in alert: `{a.ap_bssid or '—'}`")
        lines.append(f"- Occurrences: {a.count}")
        lines.append("")
        lines.append("**Evidence**\n")
        for k, v in list(a.evidence.items())[:10]:
            if isinstance(v, list):
                v = ", ".join(str(x) for x in v)
            elif isinstance(v, dict):
                v = json.dumps(v)
            lines.append(f"- `{k}`: {v}")
        lines.append("")

    lines.append("## Reproduce\n")
    lines.append("```bash")
    lines.append("# no radio, no root; regenerates every screenshot with new random IDs")
    lines.append("PYTHONPATH=src python3 tools/screenshots/generate_attack_media.py")
    lines.append("# deterministic run")
    lines.append("PYTHONPATH=src python3 tools/screenshots/generate_attack_media.py --seed 1234")
    lines.append("```\n")
    lines.append("## Safety\n")
    lines.append("HUSH//NET is defensive only: it never transmits, never attacks, and "
                 "never modifies the router. The synthetic frames here exist only to "
                 "exercise the detector. For live results, see `docs/LIVE-TEST-REPORT.md`.\n")
    (out.parent / "ATTACKS.md").write_text("\n".join(lines), encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(PROJECT / "docs" / "screenshots"))
    ap.add_argument("--db", default="/tmp/opencode/media.sqlite")
    ap.add_argument("--port", type=int, default=18090)
    ap.add_argument("--seed", type=int, default=None)
    ap.add_argument("--keep-server", action="store_true")
    args = ap.parse_args()

    seed = args.seed if args.seed is not None else random.SystemRandom().randrange(1, 2**31)
    rng = random.Random(seed)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    ids = build_identifiers(rng)
    items = scenario_frames(ids, rng)

    for suffix in ("", "-wal", "-shm"):
        try:
            os.remove(args.db + suffix)
        except FileNotFoundError:
            pass

    db = Database(args.db)
    for it in items:
        alert = run_scenario(ids, it, rng)
        if alert is None:
            print(f"[!] {it['key']}: no alert produced", file=sys.stderr)
            continue
        alert.ts = now() - it["offset"]
        alert.last_seen = alert.ts + min(it["offset"], 3)
        alert.status = "new"
        db.insert_alert(alert)
        it["alert"] = alert
        it["alert_id"] = alert.id
        it["label"], it["blurb"] = BLURBS[it["key"]]
        print(f"[+] {it['key']:<18} -> {alert.rule:<18} {alert.severity:<13} id={alert.id}")
    db.close()

    items = [it for it in items if "alert" in it]
    if not items:
        print("[FATAL] no alerts generated", file=sys.stderr)
        return 2

    env = dict(os.environ, PYTHONPATH=str(PROJECT / "src"))
    port = free_port(args.port)
    cmd = [sys.executable, str(PROJECT / "tools" / "screenshots" / "_serve_quiet.py"),
           "--db", args.db, "--ssid", ids["ssid"], "--bssid", ids["bssid"],
           "--channel", str(ids["channel"]), "--port", str(port),
           "--clients", ",".join(ids["clients"] + [ids["attacker"]])]
    log = open("/tmp/opencode/media-server.log", "w")
    proc = subprocess.Popen(cmd, cwd=str(PROJECT), env=env,
                            stdout=log, stderr=subprocess.STDOUT)
    try:
        for _ in range(60):
            if http_ok(port):
                break
            if proc.poll() is not None:
                print("[FATAL] server exited; see /tmp/opencode/media-server.log", file=sys.stderr)
                return 3
            time.sleep(0.5)
        else:
            print("[FATAL] server did not come up", file=sys.stderr)
            return 3

        capture(port, items, out, ids)
        write_readme(ids, items, out, seed)

        manifest = {
            "seed": seed, "identifiers": ids,
            "generated": datetime.now().isoformat(timespec="seconds"),
            "alerts": [{"rule": it["alert"].rule, "severity": it["alert"].severity,
                        "title": it["alert"].title, "file": it["file"],
                        "attacker_mac": it["alert"].attacker_mac,
                        "ap_bssid": it["alert"].ap_bssid,
                        "channel": it["alert"].channel,
                        "evidence": it["alert"].evidence} for it in items],
        }
        (out / "manifest.json").write_text(json.dumps(manifest, indent=2, default=str),
                                           encoding="utf-8")
        print(f"\n[+] screenshots -> {out}")
        print(f"[+] readme      -> {out.parent / 'ATTACKS.md'}")
        return 0
    finally:
        if not args.keep_server:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
        log.close()


if __name__ == "__main__":
    raise SystemExit(main())
