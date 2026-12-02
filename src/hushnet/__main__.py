"""CLI entry point: ``hushnet --demo --ssid MapleGuest-4d2f --web-port 8080``."""
from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

from .config import PERSISTED_KEYS, Settings, demote_persisted_channel, persist_settings
from .db import Database
from .web.app import create_app
from .web.runtime import Runtime


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="hushnet",
        description="HUSH//NET Guardian — local defensive 802.11 monitor")
    p.add_argument("--demo", action="store_true",
                   help="use the synthetic demo frame generator (no radio)")
    p.add_argument("--source", choices=["demo", "vr400", "pcap"], default=None,
                   help="frame source (default: demo)")
    p.add_argument("--ssid", default=None, help="target SSID to monitor")
    p.add_argument("--bssid", default=None, help="pin the legitimate AP BSSID")
    p.add_argument("--host", default=None, help="VR400 agent host (default 192.168.1.1)")
    p.add_argument("--port", type=int, default=None, help="VR400 agent port (default 7000)")
    p.add_argument("--channel", type=int, default=None,
                   help="pin a channel (0 = hop 1..13; default auto-pins after learning)")
    p.add_argument("--hop", action="store_true",
                   help="explicit scan-all: hop 1..13 every 250ms (disables auto-pin)")
    p.add_argument("--pcap", default=None, help="pcap file for --source pcap")
    p.add_argument("--pcap-loop", action="store_true", help="loop pcap replay")
    p.add_argument("--ensure-agent", action="store_true",
                   help="try deploy.py when the agent port is closed (off by default)")
    p.add_argument("--web-host", default=None, help="bind address (default 127.0.0.1)")
    p.add_argument("--web-port", type=int, default=None, help="HTTP port (default 8080)")
    p.add_argument("--db", default=None, help="SQLite path (default data/hushnet.sqlite)")
    p.add_argument("--no-start", action="store_true",
                   help="serve the UI but do not start capture until /api/start")
    p.add_argument("--keep-alerts", action="store_true",
                   help="do not wipe synthetic demo alerts on startup")
    p.add_argument("--log-level", default="info",
                   choices=["debug", "info", "warning", "error"])
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(
        level=getattr(logging, args.log_level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s")

    settings = Settings()
    demo_requested = args.demo or args.source == "demo"
    if demo_requested and not args.db:
        # Never mix the synthetic simulator with the live database.
        settings.db_path = "data/demo.sqlite"
    settings.db_path = args.db or settings.db_path
    settings.ensure_dirs()
    db = Database(settings.db_path)

    # Persisted settings are the base; explicit CLI flags win.
    stored = db.get_all_settings()
    merged = settings.to_dict()
    for key, value in stored.items():
        if key in PERSISTED_KEYS:
            merged[key] = value
    settings = Settings.from_dict(merged)
    if args.db:
        settings.db_path = args.db

    if args.demo:
        settings.source = "demo"
    if args.source:
        settings.source = args.source
    if args.ssid:
        settings.ssid = args.ssid
    if args.bssid is not None:
        settings.bssid = args.bssid.lower() or None
    if args.host:
        settings.host = args.host
    if args.port:
        settings.port = args.port
    if args.channel is not None:
        settings.channel = args.channel
        # An explicitly passed channel is operator intent: an explicit pin wins
        # over auto-pin, and an explicit `--channel 0` means hop.
        settings.extra["channel_explicit"] = True
        if args.channel == 0:
            settings.hop = True
    if args.hop:
        settings.hop = True
        settings.channel = 0          # scan-all: clear any persisted pin
    # A persisted channel is only a hint: scan to confirm the target's real
    # channel, then auto-pin, unless the operator passed --channel/--hop.
    demote_persisted_channel(settings)
    if args.pcap:
        settings.pcap_path = args.pcap
        settings.source = "pcap"
    if args.pcap_loop:
        settings.pcap_loop = True
    if args.ensure_agent:
        settings.ensure_agent = True
    if args.web_host:
        settings.web_host = args.web_host
    if args.web_port:
        settings.web_port = args.web_port
    settings.autostart = not args.no_start
    settings.ensure_dirs()

    if settings.is_demo and not args.keep_alerts:
        db.reset_demo()

    persist_settings(db, settings)

    runtime = Runtime(settings, db)
    app = create_app(runtime)

    try:
        import uvicorn
    except ImportError:  # pragma: no cover
        print("uvicorn is required. Install with: pip install fastapi uvicorn",
              file=sys.stderr)
        return 1

    url = f"http://{settings.web_host}:{settings.web_port}"
    print(f"HUSH//NET Guardian [{settings.source}] target SSID '{settings.ssid}'")
    print(f"  UI:      {url}")
    print(f"  DB:      {Path(settings.db_path).resolve()}")
    if settings.source == "vr400":
        print(f"  Agent:   {settings.host}:{settings.port}  "
              f"(single client — do not run wifit3 against it simultaneously)")
        print("  If capture stays 'unavailable' with no HELLO, another client owns "
              "the agent.")
        print("           Use a second agent on :7001 or the ALFA-userland attacker "
              "path (no agent conflict).")
    if settings.hop:
        print("  Channel: hopping 1..13 (--hop); auto-pin disabled")
    elif settings.channel:
        print(f"  Channel: pinned {settings.channel}")
    else:
        hint = settings.extra.get("persisted_channel_hint")
        if hint:
            print(f"  Channel: scanning to confirm (last known {hint}); "
                  f"auto-pin to the learned channel")
        else:
            print("  Channel: auto-pin to the learned target channel")
    print("  Stop with Ctrl-C.")
    try:
        uvicorn.run(app, host=settings.web_host, port=settings.web_port,
                    log_level=args.log_level, access_log=False)
    finally:
        db.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
