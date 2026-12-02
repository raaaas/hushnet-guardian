"""Runtime configuration (CLI defaults + persisted settings)."""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field, asdict
from typing import Any, Optional


DEFAULT_THRESHOLDS = {
    "deauth_flood": 10,
    "deauth_window": 10,
    "auth_flood": 20,
    "auth_macs": 10,
    "beacon_flood": 10,
    "wps_attack": 5,
    "probe_flood": 50,
    "window": 10,
    "handshake_window": 15,
    "dedup_seconds": 60,
}


@dataclass
class Settings:
    ssid: str = "HOME_NETWORK"
    source: str = "vr400"                 # live by default; demo only via --demo

    host: str = "192.168.1.1"
    port: int = 7000
    channel: int = 0                      # 0 = auto-pin after learning, >0 = pin
    hop: bool = False                     # explicit scan-all: hop 1..13, never auto-pin
    bssid: Optional[str] = None           # optional target BSSID pin
    web_host: str = "127.0.0.1"
    web_port: int = 8080
    db_path: str = "data/hushnet.sqlite"
    pcap_path: Optional[str] = None
    pcap_loop: bool = False
    autostart: bool = True
    ensure_agent: bool = False
    muted_rules: list[str] = field(default_factory=list)
    thresholds: dict[str, int] = field(default_factory=lambda: dict(DEFAULT_THRESHOLDS))
    extra: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @property
    def is_demo(self) -> bool:
        return self.source == "demo"

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Settings":
        known = {f for f in cls.__dataclass_fields__}       # type: ignore[attr-defined]
        core = {k: v for k, v in data.items() if k in known and k != "extra"}
        extra = data.get("extra") or {}
        s = cls(**core)
        th = dict(DEFAULT_THRESHOLDS)
        th.update(data.get("thresholds") or {})
        s.thresholds = th
        s.extra = dict(extra)
        return s

    def ensure_dirs(self) -> None:
        d = os.path.dirname(os.path.abspath(self.db_path))
        if d:
            os.makedirs(d, exist_ok=True)


# `source` is deliberately NOT persisted: a demo/simulator run must never turn
# the next live launch into a synthetic one.
PERSISTED_KEYS = {
    "ssid", "host", "port", "channel", "bssid",
    "muted_rules", "thresholds",
}


def demote_persisted_channel(settings: Settings) -> None:
    """Treat a persisted channel as a hint, not a hard pin.

    A stored channel can be stale (the AP moved) or simply wrong. Pinning to it
    at startup makes the monitor deaf to the real channel and it can never learn
    the truth, so unless the operator pinned a channel explicitly or asked to
    scan, start by hopping and auto-pin once the target channel is confirmed.
    """
    if settings.hop or settings.extra.get("channel_explicit"):
        return
    if settings.channel:
        settings.extra["persisted_channel_hint"] = settings.channel
        settings.channel = 0


def load_settings(db, base: Settings) -> Settings:
    """Overlay persisted settings from the DB on top of CLI defaults."""
    stored = db.get_all_settings()
    merged = base.to_dict()
    for key, value in stored.items():
        if key in PERSISTED_KEYS:
            merged[key] = value
    return Settings.from_dict(merged)


def persist_settings(db, settings: Settings) -> None:
    data = settings.to_dict()
    for key in PERSISTED_KEYS:
        if key in data:
            db.set_setting(key, data[key])
