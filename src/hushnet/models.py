"""Shared data models."""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Optional


SEVERITY_ORDER = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
SEVERITY_LABELS = {0: "Informational", 1: "Low", 2: "Medium", 3: "High", 4: "Critical"}


def now() -> float:
    return time.time()


def severity_rank(sev: str) -> int:
    return SEVERITY_ORDER.get((sev or "").lower(), 0)


def severity_label(sev: str | None) -> str:
    return SEVERITY_LABELS.get(severity_rank(sev or ""), "Low")


def iso(ts: float | None) -> str | None:
    if not ts:
        return None
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))


def age(ts: float | None) -> str:
    if not ts:
        return "never"
    delta = max(0, int(time.time() - ts))
    if delta < 2:
        return "just now"
    if delta < 60:
        return f"{delta}s ago"
    if delta < 3600:
        return f"{delta // 60}m ago"
    if delta < 86400:
        return f"{delta // 3600}h ago"
    return f"{delta // 86400}d ago"


@dataclass
class Alert:
    rule: str
    severity: str
    confidence: float
    title: str
    description: str
    ts: float = field(default_factory=now)
    last_seen: float = field(default_factory=now)
    ap_ssid: Optional[str] = None
    ap_bssid: Optional[str] = None
    attacker_mac: Optional[str] = None
    victim_mac: Optional[str] = None
    channel: Optional[int] = None
    rssi: Optional[int] = None
    count: int = 1
    evidence: dict[str, Any] = field(default_factory=dict)
    status: str = "new"
    id: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "ts": self.ts,
            "ts_iso": iso(self.ts),
            "age": age(self.ts),
            "last_seen": self.last_seen,
            "last_seen_iso": iso(self.last_seen),
            "last_seen_age": age(self.last_seen),
            "rule": self.rule,
            "severity": severity_label(self.severity),
            "severity_key": (self.severity or "").lower(),
            "confidence": round(self.confidence * 100 if self.confidence <= 1 else self.confidence, 0),
            "title": self.title,
            "description": self.description,
            "ap_ssid": self.ap_ssid,
            "ap_bssid": self.ap_bssid,
            "attacker_mac": self.attacker_mac,
            "victim_mac": self.victim_mac,
            "channel": self.channel,
            "rssi": self.rssi,
            "count": self.count,
            "evidence": self.evidence,
            "status": self.status,
            "demo": bool(self.evidence.get("demo") or self.evidence.get("simulated")),
        }


@dataclass
class AccessPoint:
    bssid: str
    ssid: str = ""
    channel: Optional[int] = None
    rssi: Optional[int] = None
    security: Optional[str] = None
    vendor: str = ""
    first_seen: float = field(default_factory=now)
    last_seen: float = field(default_factory=now)
    is_target: bool = False
    beacons: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "bssid": self.bssid, "ssid": self.ssid, "channel": self.channel,
            "rssi": self.rssi, "security": self.security, "vendor": self.vendor,
            "first_seen": self.first_seen, "first_seen_age": age(self.first_seen),
            "last_seen": self.last_seen, "last_seen_age": age(self.last_seen),
            "is_target": self.is_target, "beacons": self.beacons,
        }


@dataclass
class Client:
    mac: str
    bssid: Optional[str] = None
    rssi: Optional[int] = None
    last_seen: float = field(default_factory=now)
    first_seen: float = field(default_factory=now)
    probes: int = 0
    ssid_probed: Optional[str] = None
    is_random: bool = False
    vendor: str = ""
    threat: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "mac": self.mac, "bssid": self.bssid, "rssi": self.rssi,
            "last_seen": self.last_seen, "last_seen_age": age(self.last_seen),
            "first_seen": self.first_seen, "first_seen_age": age(self.first_seen),
            "probes": self.probes, "ssid_probed": self.ssid_probed,
            "is_random": self.is_random, "vendor": self.vendor,
            "threat": self.threat,
        }
