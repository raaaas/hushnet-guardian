"""SQLite persistence (stdlib sqlite3, WAL, one connection guarded by a lock)."""
from __future__ import annotations

import csv
import io
import json
import sqlite3
import threading
from typing import Any, Iterable, Optional

from .models import Alert, AccessPoint, Client

SCHEMA = """
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    last_seen REAL NOT NULL,
    rule TEXT NOT NULL,
    severity TEXT NOT NULL,
    confidence REAL NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    ap_ssid TEXT,
    ap_bssid TEXT,
    attacker_mac TEXT,
    victim_mac TEXT,
    channel INTEGER,
    rssi INTEGER,
    count INTEGER NOT NULL DEFAULT 1,
    evidence_json TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL DEFAULT 'new'
);
CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(ts DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_rule ON alerts(rule);
CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status);

CREATE TABLE IF NOT EXISTS aps (
    bssid TEXT PRIMARY KEY,
    ssid TEXT,
    channel INTEGER,
    rssi INTEGER,
    security TEXT,
    vendor TEXT,
    first_seen REAL,
    last_seen REAL,
    is_target INTEGER DEFAULT 0,
    beacons INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS clients (
    mac TEXT PRIMARY KEY,
    bssid TEXT,
    rssi INTEGER,
    first_seen REAL,
    last_seen REAL,
    probes INTEGER DEFAULT 0,
    ssid_probed TEXT,
    is_random INTEGER DEFAULT 0,
    vendor TEXT,
    threat INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS action_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    action TEXT NOT NULL,
    target TEXT,
    mac TEXT,
    result TEXT,
    note TEXT
);

CREATE TABLE IF NOT EXISTS blocklist (
    mac TEXT PRIMARY KEY,
    reason TEXT,
    ts REAL NOT NULL,
    active INTEGER NOT NULL DEFAULT 1
);
"""


class Database:
    def __init__(self, path: str = ":memory:") -> None:
        self.path = path
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=NORMAL")
        self._conn.executescript(SCHEMA)
        self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def reset_demo(self) -> None:
        """Clear synthetic/demo rows so a demo run never looks like live history.

        Settings (target SSID/thresholds) stay; alerts, learned APs/clients,
        action log and the local blocklist are wiped.
        """
        with self._lock:
            for table in ("alerts", "aps", "clients", "action_log", "blocklist"):
                self._conn.execute(f"DELETE FROM {table}")
            self._conn.commit()

    # -- alerts ----------------------------------------------------------
    def insert_alert(self, alert: Alert) -> int:
        with self._lock:
            cur = self._conn.execute(
                """INSERT INTO alerts
                   (ts,last_seen,rule,severity,confidence,title,description,ap_ssid,
                    ap_bssid,attacker_mac,victim_mac,channel,rssi,count,evidence_json,status)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (alert.ts, alert.last_seen, alert.rule, alert.severity,
                 alert.confidence, alert.title, alert.description, alert.ap_ssid,
                 alert.ap_bssid, alert.attacker_mac, alert.victim_mac, alert.channel,
                 alert.rssi, alert.count, json.dumps(alert.evidence), alert.status),
            )
            self._conn.commit()
            alert.id = int(cur.lastrowid)
            return alert.id

    def update_alert(self, alert: Alert) -> None:
        with self._lock:
            self._conn.execute(
                """UPDATE alerts SET last_seen=?,severity=?,confidence=?,count=?,
                   evidence_json=?,description=?,channel=?,rssi=?,status=?
                   WHERE id=?""",
                (alert.last_seen, alert.severity, alert.confidence,
                 alert.count, json.dumps(alert.evidence), alert.description,
                 alert.channel, alert.rssi, alert.status, alert.id),
            )
            self._conn.commit()

    def get_alert(self, alert_id: int) -> Optional[dict[str, Any]]:
        with self._lock:
            row = self._conn.execute("SELECT * FROM alerts WHERE id=?", (alert_id,)).fetchone()
        return self._alert_row(row) if row else None

    def list_alerts(self, severity: Optional[str] = None, rule: Optional[str] = None,
                    q: Optional[str] = None, status: Optional[str] = None,
                    limit: int = 200, offset: int = 0) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if severity and severity.lower() not in ("all", "*"):
            clauses.append("lower(severity)=?", )
            params.append(severity.lower())
        if rule:
            clauses.append("rule=?")
            params.append(rule)
        if status and status != "all":
            clauses.append("status=?")
            params.append(status)
        if q:
            like = f"%{q.lower()}%"
            clauses.append("(lower(title) LIKE ? OR lower(description) LIKE ? OR "
                           "lower(COALESCE(attacker_mac,'')) LIKE ? OR "
                           "lower(COALESCE(ap_bssid,'')) LIKE ? OR "
                           "lower(COALESCE(ap_ssid,'')) LIKE ? OR lower(rule) LIKE ?)")
            params.extend([like] * 6)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        sql = f"SELECT * FROM alerts{where} ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?"
        params.extend([max(1, min(limit, 1000)), max(0, offset)])
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
        return [self._alert_row(r) for r in rows]

    def count_alerts(self) -> int:
        with self._lock:
            return int(self._conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0])

    def set_alert_status(self, alert_id: int, status: str) -> bool:
        with self._lock:
            cur = self._conn.execute("UPDATE alerts SET status=? WHERE id=?", (status, alert_id))
            self._conn.commit()
            return cur.rowcount > 0

    def ack_all(self) -> int:
        with self._lock:
            cur = self._conn.execute(
                "UPDATE alerts SET status='ack' WHERE status='new'")
            self._conn.commit()
            return cur.rowcount

    def alert_stats(self) -> dict[str, Any]:
        with self._lock:
            total = int(self._conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0])
            by_sev = {
                r[0]: int(r[1])
                for r in self._conn.execute(
                    "SELECT lower(severity), COUNT(*) FROM alerts GROUP BY lower(severity)")
            }
            by_rule = {
                r[0]: int(r[1])
                for r in self._conn.execute(
                    "SELECT rule, COUNT(*) FROM alerts GROUP BY rule ORDER BY COUNT(*) DESC")
            }
            top = [
                {"mac": r[0], "count": int(r[1])}
                for r in self._conn.execute(
                    """SELECT attacker_mac, COUNT(*) c FROM alerts
                       WHERE attacker_mac IS NOT NULL AND attacker_mac != ''
                       GROUP BY attacker_mac ORDER BY c DESC LIMIT 8""")
            ]
            chan = {
                str(r[0]): int(r[1])
                for r in self._conn.execute(
                    "SELECT channel, COUNT(*) FROM alerts WHERE channel IS NOT NULL GROUP BY channel")
            }
            open_new = int(self._conn.execute(
                "SELECT COUNT(*) FROM alerts WHERE status='new'").fetchone()[0])
            last_ts = self._conn.execute("SELECT MAX(ts) FROM alerts").fetchone()[0]
        return {
            "total": total, "new": open_new, "by_severity": by_sev,
            "by_rule": by_rule, "top_attackers": top,
            "channel_hist": chan, "last_alert_ts": last_ts,
        }

    def _alert_row(self, row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        try:
            d["evidence"] = json.loads(d.pop("evidence_json") or "{}")
        except json.JSONDecodeError:
            d["evidence"] = {}
            d.pop("evidence_json", None)
        d["severity_key"] = (d.get("severity") or "").lower()
        d["demo"] = bool(d["evidence"].get("demo") or d["evidence"].get("simulated"))
        return d

    # -- APs / clients ---------------------------------------------------
    def upsert_ap(self, ap: AccessPoint) -> None:
        with self._lock:
            self._conn.execute(
                """INSERT INTO aps
                   (bssid,ssid,channel,rssi,security,vendor,first_seen,last_seen,is_target,beacons)
                   VALUES (?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(bssid) DO UPDATE SET
                     ssid=COALESCE(NULLIF(excluded.ssid,''), aps.ssid),
                     channel=excluded.channel, rssi=excluded.rssi,
                     security=COALESCE(excluded.security, aps.security),
                     vendor=excluded.vendor, last_seen=excluded.last_seen,
                     is_target=excluded.is_target, beacons=excluded.beacons""",
                (ap.bssid, ap.ssid, ap.channel, ap.rssi, ap.security, ap.vendor,
                 ap.first_seen, ap.last_seen, int(ap.is_target), ap.beacons),
            )
            self._conn.commit()

    def list_aps(self, limit: int = 200) -> list[AccessPoint]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM aps ORDER BY is_target DESC, last_seen DESC LIMIT ?",
                (limit,)).fetchall()
        out = []
        for r in rows:
            out.append(AccessPoint(
                bssid=r["bssid"], ssid=r["ssid"] or "", channel=r["channel"],
                rssi=r["rssi"], security=r["security"], vendor=r["vendor"] or "",
                first_seen=r["first_seen"] or 0, last_seen=r["last_seen"] or 0,
                is_target=bool(r["is_target"]), beacons=r["beacons"] or 0))
        return out

    def upsert_client(self, c: Client) -> None:
        with self._lock:
            self._conn.execute(
                """INSERT INTO clients
                   (mac,bssid,rssi,first_seen,last_seen,probes,ssid_probed,is_random,vendor,threat)
                   VALUES (?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(mac) DO UPDATE SET
                     bssid=COALESCE(excluded.bssid, clients.bssid), rssi=excluded.rssi,
                     last_seen=excluded.last_seen, probes=excluded.probes,
                     ssid_probed=COALESCE(excluded.ssid_probed, clients.ssid_probed),
                     is_random=excluded.is_random, vendor=excluded.vendor,
                     threat=excluded.threat""",
                (c.mac, c.bssid, c.rssi, c.first_seen, c.last_seen, c.probes,
                 c.ssid_probed, int(c.is_random), c.vendor, int(c.threat)),
            )
            self._conn.commit()

    def list_clients(self, limit: int = 300) -> list[Client]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM clients ORDER BY last_seen DESC LIMIT ?", (limit,)).fetchall()
        return [Client(
            mac=r["mac"], bssid=r["bssid"], rssi=r["rssi"],
            first_seen=r["first_seen"] or 0, last_seen=r["last_seen"] or 0,
            probes=r["probes"] or 0, ssid_probed=r["ssid_probed"],
            is_random=bool(r["is_random"]), vendor=r["vendor"] or "",
            threat=bool(r["threat"])) for r in rows]

    # -- settings --------------------------------------------------------
    def set_setting(self, key: str, value: Any) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO settings(key,value) VALUES(?,?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (key, json.dumps(value)))
            self._conn.commit()

    def get_setting(self, key: str, default: Any = None) -> Any:
        with self._lock:
            row = self._conn.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
        if not row:
            return default
        try:
            return json.loads(row[0])
        except json.JSONDecodeError:
            return default

    def get_all_settings(self) -> dict[str, Any]:
        with self._lock:
            rows = self._conn.execute("SELECT key,value FROM settings").fetchall()
        out: dict[str, Any] = {}
        for r in rows:
            try:
                out[r["key"]] = json.loads(r["value"])
            except json.JSONDecodeError:
                pass
        return out

    # -- actions / blocklist --------------------------------------------
    def log_action(self, action: str, target: str = "", mac: str = "",
                   result: str = "SUCCESSFUL", note: str = "", ts: float = 0) -> dict[str, Any]:
        import time
        ts = ts or time.time()
        with self._lock:
            cur = self._conn.execute(
                "INSERT INTO action_log(ts,action,target,mac,result,note) VALUES(?,?,?,?,?,?)",
                (ts, action, target, mac, result, note))
            self._conn.commit()
            return {"id": cur.lastrowid, "ts": ts, "action": action, "target": target,
                    "mac": mac, "result": result, "note": note}

    def list_actions(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM action_log ORDER BY ts DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]

    def add_block(self, mac: str, reason: str = "") -> None:
        import time
        with self._lock:
            self._conn.execute(
                "INSERT INTO blocklist(mac,reason,ts,active) VALUES(?,?,?,1) "
                "ON CONFLICT(mac) DO UPDATE SET reason=excluded.reason,ts=excluded.ts,active=1",
                (mac, reason, time.time()))
            self._conn.commit()

    def remove_block(self, mac: str) -> None:
        with self._lock:
            self._conn.execute("UPDATE blocklist SET active=0 WHERE mac=?", (mac,))
            self._conn.commit()

    def list_blocks(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM blocklist WHERE active=1 ORDER BY ts DESC").fetchall()
        return [dict(r) for r in rows]

    # -- export ----------------------------------------------------------
    def export_json(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM alerts ORDER BY ts ASC").fetchall()
        return [self._alert_row(r) for r in rows]

    def export_csv(self) -> str:
        rows = self.export_json()
        buf = io.StringIO()
        fields = ["id", "ts", "rule", "severity", "confidence", "title", "description",
                  "ap_ssid", "ap_bssid", "attacker_mac", "victim_mac", "channel",
                  "rssi", "count", "status"]
        writer = csv.DictWriter(buf, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            flat = dict(row)
            flat["evidence"] = json.dumps(flat.get("evidence", {}))
            writer.writerow(flat)
        return buf.getvalue()
