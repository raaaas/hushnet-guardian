#!/usr/bin/env python3
"""Serve the HUSH//NET UI over a pre-populated alert DB with a quiet source.

Used by ``generate_attack_media.py`` to screenshot the real UI without a radio.
The source reports CONNECTED and emits a small randomized baseline (one AP plus
client probes) so the dashboard topology and "MONITORING" state look live. It
never generates attack frames, so the only alerts shown are the ones already in
the database.

Run with ``PYTHONPATH=src`` from the project root.
"""
from __future__ import annotations

import argparse
import asyncio
import time

import uvicorn

from hushnet.config import Settings
from hushnet.db import Database
from hushnet.dot11 import builder as B
from hushnet.monitor.base import MonitorSource, STATE_CONNECTED, STATE_UNAVAILABLE
from hushnet.web.app import create_app
from hushnet.web.runtime import Runtime


class QuietSource(MonitorSource):
    name = "replay"

    def __init__(self, ssid: str, bssid: str, channel: int, clients: list[str]) -> None:
        super().__init__(channel=channel)
        self.ssid = ssid
        self.bssid = bssid
        self.clients = list(clients) or ["02:00:00:00:00:01"]
        self.info = {"note": "alert replay; no radio", "band": "2.4GHz"}
        self._stop: asyncio.Event | None = None
        self._task: asyncio.Task | None = None

    async def start(self) -> None:
        self._stop = asyncio.Event()
        self.started_at = time.time()
        ch = self.current_channel or 6
        self._set_state(STATE_CONNECTED)
        self._emit_frame(B.beacon(self.bssid, self.ssid, ch, "WPA2"), -42, ch)
        for mac in self.clients:
            self._emit_frame(B.probe_request(mac, self.ssid, ch), -63, ch)
        self._task = asyncio.create_task(self._loop())

    async def _loop(self) -> None:
        i = 0
        try:
            while self._stop is not None and not self._stop.is_set():
                await asyncio.sleep(0.5)
                i += 1
                ch = self.current_channel or 6
                if i % 2 == 0:
                    self._emit_frame(B.beacon(self.bssid, self.ssid, ch, "WPA2"), -42, ch)
                else:
                    mac = self.clients[i % len(self.clients)]
                    self._emit_frame(B.probe_request(mac, self.ssid, ch), -63, ch)
        except asyncio.CancelledError:
            raise

    async def stop(self) -> None:
        if self._stop is not None:
            self._stop.set()
        if self._task is not None:
            self._task.cancel()
            try:
                await self._task
            except (asyncio.CancelledError, Exception):
                pass
            self._task = None
        self._set_state(STATE_UNAVAILABLE, "stopped")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", required=True)
    ap.add_argument("--ssid", required=True)
    ap.add_argument("--bssid", required=True)
    ap.add_argument("--channel", type=int, default=6)
    ap.add_argument("--port", type=int, default=18090)
    ap.add_argument("--clients", default="", help="comma-separated MACs")
    args = ap.parse_args()

    clients = [m.strip() for m in args.clients.split(",") if m.strip()]
    settings = Settings(
        ssid=args.ssid, source="replay", bssid=args.bssid,
        channel=args.channel, autostart=True, db_path=args.db,
        web_host="127.0.0.1", web_port=args.port,
    )
    db = Database(args.db)
    runtime = Runtime(settings, db)
    source = QuietSource(args.ssid, args.bssid, args.channel, clients)
    runtime._make_source = lambda: source  # type: ignore[method-assign]
    app = create_app(runtime)
    uvicorn.run(app, host="127.0.0.1", port=args.port,
                log_level="warning", access_log=False)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
