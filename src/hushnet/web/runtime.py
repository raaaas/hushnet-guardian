"""Runtime glue: source lifecycle, parsing, engine feed, persistence, WS fan-out."""
from __future__ import annotations

import asyncio
import logging
import time
from collections import deque
from typing import Any, Optional

from ..config import Settings, persist_settings
from ..db import Database
from ..detect.engine import DetectionEngine
from ..detect.rules import RULES, rule_meta
from ..dot11.parser import FrameParser
from ..models import Alert, age, now, severity_rank
from ..monitor.base import MonitorSource, STATE_UNAVAILABLE
from ..monitor.demo import DemoSource
from ..monitor.pcap import PcapSource
from ..monitor.vr400 import VR400Source
from .ws import ConnectionManager

logger = logging.getLogger(__name__)


def _confidence_pct(value: Any) -> float:
    try:
        v = float(value)
    except (TypeError, ValueError):
        return 0.0
    return round(v * 100) if v <= 1 else round(v)


class Runtime:
    def __init__(self, settings: Settings, db: Database,
                 engine: Optional[DetectionEngine] = None) -> None:
        self.settings = settings
        self.db = db
        self.engine = engine or DetectionEngine(
            target_ssid=settings.ssid,
            target_bssid=settings.bssid,
            muted_rules=settings.muted_rules,
            thresholds=settings.thresholds,
        )
        self.engine.on_alert = self._on_alert
        self.ws = ConnectionManager()
        self.source: Optional[MonitorSource] = None
        self.running = False
        self.frames_received = 0
        self.last_error = ""
        self.recent_frames: deque[dict[str, Any]] = deque(maxlen=200)
        self._tasks: list[asyncio.Task] = []
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._frame_emit_at = 0.0
        self._last_stats_broadcast = 0.0
        self._started_at = 0.0
        self._learned_channel_applied: Optional[int] = None

    # ------------------------------------------------------------------
    # lifecycle
    # ------------------------------------------------------------------
    async def start(self) -> None:
        self._loop = asyncio.get_running_loop()
        self._started_at = time.time()
        self._tasks = [
            asyncio.create_task(self._broadcast_loop(), name="ws-broadcast"),
            asyncio.create_task(self._persist_loop(), name="registry-persist"),
        ]
        if self.settings.autostart:
            await self.start_monitoring()

    async def stop(self) -> None:
        await self.stop_monitoring()
        for task in self._tasks:
            task.cancel()
        for task in self._tasks:
            try:
                await task
            except (asyncio.CancelledError, Exception):
                pass
        self._tasks = []
        self._persist_registries()

    # ------------------------------------------------------------------
    # source
    # ------------------------------------------------------------------
    def _make_source(self) -> MonitorSource:
        s = self.settings
        if s.source == "pcap":
            return PcapSource(s.pcap_path or "capture.pcap", loop=s.pcap_loop)
        if s.source == "vr400":
            return VR400Source(host=s.host, port=s.port, channel=s.channel,
                               ensure_agent=s.ensure_agent)
        return DemoSource(ssid=s.ssid, channel=s.channel or 6)

    async def start_monitoring(self) -> dict[str, Any]:
        if self.running and self.source is not None:
            return self.status()
        self.source = self._make_source()
        self.source.register_frame_cb(self._on_frame)
        self.source.register_state_cb(self._on_source_state)
        self.running = True
        self.last_error = ""
        await self.source.start()
        await self.ws.broadcast({"type": "status", "data": self.status()})
        return self.status()

    async def stop_monitoring(self) -> dict[str, Any]:
        if self.source is not None:
            await self.source.stop()
        self.running = False
        self._persist_registries()
        await self.ws.broadcast({"type": "status", "data": self.status()})
        return self.status()

    async def restart_source(self) -> None:
        await self.stop_monitoring()
        self.source = None
        await self.start_monitoring()

    # ------------------------------------------------------------------
    # callbacks
    # ------------------------------------------------------------------
    def _on_frame(self, mpdu: bytes, rssi: int, channel: Optional[int]) -> None:
        ts = time.time()
        parsed = FrameParser.parse(mpdu, rssi, ts, channel)
        if parsed is None:
            return
        self.frames_received += 1
        self.engine.process(parsed, channel)
        self._maybe_auto_pin()
        if parsed.is_beacon or parsed.is_deauth_like or parsed.eapol or parsed.is_auth_like:
            self.recent_frames.append(parsed.to_dict())
        # Throttle per-frame WS traffic (the UI only needs a sample).
        if self._loop is not None and ts - self._frame_emit_at >= 0.15:
            self._frame_emit_at = ts
            self._loop.create_task(self.ws.broadcast(
                {"type": "frame", "data": parsed.to_dict()}))

    def _maybe_auto_pin(self) -> None:
        """Pin the source to the corroborated target channel when appropriate."""
        learned = self.engine.learned_channel
        if not learned or learned == self._learned_channel_applied:
            return
        self._learned_channel_applied = learned
        if self._loop is not None:
            self._loop.create_task(self._apply_learned_channel(learned))

    async def _apply_learned_channel(self, channel: int) -> None:
        # Explicit --hop / --channel wins; otherwise a stale or hopping source is
        # pinned to the channel the target actually beacons on.
        if self.settings.hop or self.settings.extra.get("channel_explicit"):
            return
        if self.source is None:
            return
        try:
            await self.source.set_channel(channel)
        except Exception:
            return
        if self.settings.channel != channel:
            old = self.settings.channel
            self.settings.channel = channel
            try:
                persist_settings(self.db, self.settings)
            except Exception:
                pass
            logger.warning("target channel learned as %s (was %s); pinning monitor",
                           channel, old or "hop")

    def _on_source_state(self, state: str, error: str) -> None:
        if error:
            self.last_error = error
        if self._loop is not None:
            self._loop.create_task(self.ws.broadcast(
                {"type": "status", "data": self.status()}))

    def _on_alert(self, alert: Alert, is_new: bool) -> int:
        if self.settings.is_demo:
            # Make every synthetic alert unmistakable in the API/UI/database.
            alert.evidence["demo"] = True
            if not alert.title.lower().startswith("[demo]"):
                alert.title = "[Demo] " + alert.title
        try:
            if is_new:
                self.db.insert_alert(alert)
            else:
                self.db.update_alert(alert)
        except Exception:
            pass
        if self._loop is not None:
            self._loop.create_task(self.ws.broadcast(
                {"type": "alert", "data": alert.to_dict()}))
        return alert.id

    # ------------------------------------------------------------------
    # background loops
    # ------------------------------------------------------------------
    async def _broadcast_loop(self) -> None:
        try:
            while True:
                await asyncio.sleep(1.0)
                await self.ws.broadcast({"type": "status", "data": self.status()})
                if time.time() - self._last_stats_broadcast >= 2.0:
                    self._last_stats_broadcast = time.time()
                    await self.ws.broadcast({"type": "stats", "data": self.stats()})
        except asyncio.CancelledError:
            raise

    async def _persist_loop(self) -> None:
        try:
            while True:
                await asyncio.sleep(3.0)
                self._persist_registries()
        except asyncio.CancelledError:
            raise

    def _persist_registries(self) -> None:
        try:
            for ap in list(self.engine.aps.values()):
                ap.is_target = (ap.bssid in self.engine.legit or
                                (self.engine.target_bssid or "").lower() == ap.bssid.lower())
                self.db.upsert_ap(ap)
            for client in list(self.engine.clients.values()):
                self.db.upsert_client(client)
        except Exception:
            pass

    # ------------------------------------------------------------------
    # views
    # ------------------------------------------------------------------
    def _channel_warning(self, source: dict[str, Any]) -> Optional[str]:
        learned = self.engine.learned_channel
        if not learned:
            return None
        pinned = self.settings.channel or None
        if pinned and pinned != learned:
            return (f"Stale channel pin {pinned}: target learned on "
                    f"channel {learned}.")
        current = source.get("channel")
        if current and current != learned:
            return (f"Monitor is on channel {current}; target learned on "
                    f"channel {learned}.")
        return None

    def status(self) -> dict[str, Any]:
        if self.source is not None:
            source = self.source.health()
        else:
            source = {
                "name": self.settings.source, "state": "unavailable",
                "connected": False, "last_error": self.last_error or None,
                "last_frame_ts": None, "last_frame_age": "never",
                "reconnects": 0, "frames": 0, "frames_per_sec": 0.0,
                "channel": self.settings.channel or None,
                "pinned_channel": self.settings.channel or None,
                "started_at": None, "uptime": 0, "info": {},
            }
        snap = self.engine.snapshot()
        learned = self.engine.learned_channel
        return {
            "target": {"ssid": self.engine.target_ssid,
                       "bssid": self.engine.target_bssid,
                       "channel": learned,
                       "channel_learned": bool(learned)},
            "source": source,
            "monitoring": self.running,
            "demo": self.settings.source == "demo",
            "mode": self.settings.source,
            "bssid_pin": self.settings.bssid,
            "channel_pin": self.settings.channel or None,
            "hop": self.settings.hop,
            "learned_channel": learned,
            "channel_warning": self._channel_warning(source),
            "muted_rules": sorted(self.engine.muted_rules),
            "frames_received": self.frames_received,
            "frames_per_sec": source.get("frames_per_sec", 0.0),
            "last_error": source.get("last_error") or self.last_error or None,
            "last_frame_ts": source.get("last_frame_ts"),
            "last_frame_age": source.get("last_frame_age", "never"),
            "legit_bssids": snap.get("legit_bssids", []),
            "learned": bool(snap.get("legit_bssids")),
            "uptime": round(now() - self._started_at, 1) if self._started_at else 0,
            "ws_clients": self.ws.count,
            "server_time": time.time(),
            "rules": {rid: rule_meta(rid) for rid in RULES},
        }

    def stats(self) -> dict[str, Any]:
        alert_stats = self.db.alert_stats()
        snap = self.engine.snapshot()
        source = self.source.health() if self.source else {}
        return {
            **alert_stats,
            "aps": len(self.engine.aps),
            "clients": len(self.engine.clients),
            "legit_bssids": snap.get("legit_bssids", []),
            "suspect_bssids": snap.get("suspect_bssids", []),
            "learned_channel": self.engine.learned_channel,
            "target_channel": self.engine.learned_channel,
            "channel_warning": self._channel_warning(source),
            "frames": self.frames_received,
            "frames_per_sec": source.get("frames_per_sec", 0.0),
            "frames_by_type": snap.get("frames_by_type", {}),
            "rule_hits": snap.get("rule_hits", {}),
            "source_state": source.get("state", "unavailable"),
            "source_name": source.get("name", self.settings.source),
            "uptime": round(now() - self._started_at, 1) if self._started_at else 0,
            "monitoring": self.running,
        }

    def alerts(self, **kwargs) -> list[dict[str, Any]]:
        rows = self.db.list_alerts(**kwargs)
        for row in rows:
            row["severity"] = row.get("severity", "").capitalize()
            row["age"] = age(row.get("ts"))
            row["last_seen_age"] = age(row.get("last_seen"))
            row["confidence"] = _confidence_pct(row.get("confidence"))
        return rows

    def config_view(self) -> dict[str, Any]:
        s = self.settings
        return {
            "ssid": s.ssid, "source": s.source, "host": s.host, "port": s.port,
            "channel": s.channel, "hop": s.hop, "bssid": s.bssid,
            "pcap_path": s.pcap_path,
            "pcap_loop": s.pcap_loop, "ensure_agent": s.ensure_agent,
            "muted_rules": sorted(self.engine.muted_rules),
            "thresholds": dict(self.engine.thresholds),
            "rules": {rid: rule_meta(rid) for rid in RULES},
            "web_host": s.web_host, "web_port": s.web_port,
            "db_path": s.db_path, "is_demo": s.source == "demo",
        }
