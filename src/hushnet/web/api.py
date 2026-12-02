"""REST API for HUSH//NET Guardian."""
from __future__ import annotations

import time
from typing import Any, Optional

from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import JSONResponse, PlainTextResponse

from ..config import persist_settings
from ..models import age
from .runtime import Runtime


def build_router(runtime: Runtime) -> APIRouter:
    router = APIRouter()
    db = runtime.db

    @router.get("/healthz")
    async def healthz() -> dict[str, Any]:
        return {"ok": True, "service": "hushnet-guardian",
                "ts": time.time(), "monitoring": runtime.running}

    @router.get("/api/status")
    async def status() -> dict[str, Any]:
        return runtime.status()

    @router.get("/api/stats")
    async def stats() -> dict[str, Any]:
        return runtime.stats()

    @router.get("/api/alerts")
    async def alerts(severity: Optional[str] = None, rule: Optional[str] = None,
                     q: Optional[str] = None, status: Optional[str] = None,
                     limit: int = Query(200, ge=1, le=1000),
                     offset: int = Query(0, ge=0)) -> dict[str, Any]:
        rows = runtime.alerts(severity=severity, rule=rule, q=q, status=status,
                              limit=limit, offset=offset)
        return {"alerts": rows, "total": db.count_alerts(), "limit": limit,
                "offset": offset, "server_time": time.time()}

    @router.get("/api/aps")
    async def aps() -> dict[str, Any]:
        return {"aps": runtime.engine.ap_list()}

    @router.get("/api/clients")
    async def clients() -> dict[str, Any]:
        return {"clients": runtime.engine.client_list()}

    @router.get("/api/frames")
    async def frames(limit: int = Query(50, ge=1, le=200)) -> dict[str, Any]:
        return {"frames": list(runtime.recent_frames)[-limit:][::-1]}

    @router.get("/api/rules")
    async def rules() -> dict[str, Any]:
        cfg = runtime.config_view()
        return {"rules": cfg["rules"], "muted_rules": cfg["muted_rules"]}

    @router.get("/api/config")
    async def get_config() -> dict[str, Any]:
        return runtime.config_view()

    @router.put("/api/config")
    async def put_config(payload: dict[str, Any]) -> dict[str, Any]:
        s = runtime.settings
        allowed = {"ssid", "source", "host", "port", "channel", "bssid",
                   "muted_rules", "thresholds", "pcap_path", "pcap_loop"}
        unknown = set(payload) - allowed
        if unknown:
            raise HTTPException(400, f"unknown config keys: {sorted(unknown)}")
        before = (s.source, s.host, s.port, s.channel, s.pcap_path,
                  s.pcap_loop, s.ssid, s.bssid)
        try:
            if "ssid" in payload:
                ssid = str(payload["ssid"]).strip()
                if not ssid:
                    raise ValueError("ssid must not be empty")
                s.ssid = ssid[:32]
            if "source" in payload:
                source = str(payload["source"]).lower()
                if source not in ("demo", "vr400", "pcap"):
                    raise ValueError("source must be demo, vr400 or pcap")
                s.source = source
            if "host" in payload:
                s.host = str(payload["host"]).strip() or "192.168.1.1"
            if "port" in payload:
                s.port = int(payload["port"])
                if not 1 <= s.port <= 65535:
                    raise ValueError("port out of range")
            if "channel" in payload:
                s.channel = int(payload["channel"] or 0)
                if not 0 <= s.channel <= 14:
                    raise ValueError("channel must be 0 (hop) or 1..14")
            if "bssid" in payload:
                bssid = (str(payload["bssid"]).strip().lower() or None) if payload["bssid"] else None
                if bssid and len(bssid.split(":")) != 6:
                    raise ValueError("bssid must be aa:bb:cc:dd:ee:ff")
                s.bssid = bssid
            if "pcap_path" in payload:
                s.pcap_path = str(payload["pcap_path"]).strip() or None
            if "pcap_loop" in payload:
                s.pcap_loop = bool(payload["pcap_loop"])
            if "muted_rules" in payload:
                muted = payload["muted_rules"] or []
                if not isinstance(muted, list):
                    raise ValueError("muted_rules must be a list")
                s.muted_rules = [str(r) for r in muted]
            if "thresholds" in payload:
                th = payload["thresholds"] or {}
                if not isinstance(th, dict):
                    raise ValueError("thresholds must be an object")
                s.thresholds.update({str(k): int(v) for k, v in th.items()
                                     if v is not None})
            if s.source == "pcap" and not s.pcap_path:
                raise ValueError("pcap source requires pcap_path")
        except (TypeError, ValueError) as exc:
            raise HTTPException(400, str(exc)) from exc

        runtime.engine.update_config(
            target_ssid=s.ssid, target_bssid=s.bssid,
            muted_rules=s.muted_rules, thresholds=s.thresholds,
        )
        persist_settings(db, s)
        after = (s.source, s.host, s.port, s.channel, s.pcap_path,
                 s.pcap_loop, s.ssid, s.bssid)
        restarted = False
        if runtime.running and after != before:
            await runtime.restart_source()
            restarted = True
        if not runtime.running and s.autostart:
            # Config change while stopped does not implicitly start monitoring.
            pass
        return {"ok": True, "config": runtime.config_view(),
                "restarted": restarted, "status": runtime.status()}

    @router.post("/api/start")
    async def start() -> dict[str, Any]:
        status = await runtime.start_monitoring()
        return {"ok": True, "status": status}

    @router.post("/api/stop")
    async def stop() -> dict[str, Any]:
        status = await runtime.stop_monitoring()
        return {"ok": True, "status": status}

    @router.post("/api/alerts/{alert_id}/ack")
    async def ack(alert_id: int) -> dict[str, Any]:
        row = db.get_alert(alert_id)
        if not row:
            raise HTTPException(404, "alert not found")
        db.set_alert_status(alert_id, "ack")
        row = db.get_alert(alert_id)
        await runtime.ws.broadcast({"type": "alert", "data": _alert_view(row)})
        return {"ok": True, "alert": _alert_view(row)}

    @router.post("/api/alerts/{alert_id}/mute")
    async def mute(alert_id: int) -> dict[str, Any]:
        row = db.get_alert(alert_id)
        if not row:
            raise HTTPException(404, "alert not found")
        db.set_alert_status(alert_id, "muted")
        row = db.get_alert(alert_id)
        await runtime.ws.broadcast({"type": "alert", "data": _alert_view(row)})
        return {"ok": True, "alert": _alert_view(row)}

    @router.post("/api/alerts/ack_all")
    async def ack_all() -> dict[str, Any]:
        changed = db.ack_all()
        await runtime.ws.broadcast({"type": "stats", "data": runtime.stats()})
        return {"ok": True, "changed": changed}

    @router.post("/api/rules/{rule_id}/mute")
    async def mute_rule(rule_id: str) -> dict[str, Any]:
        from ..detect.rules import RULES
        if rule_id not in RULES:
            raise HTTPException(404, "unknown rule")
        muted = set(runtime.settings.muted_rules)
        if rule_id in muted:
            muted.discard(rule_id)
        else:
            muted.add(rule_id)
        runtime.settings.muted_rules = sorted(muted)
        runtime.engine.update_config(muted_rules=sorted(muted))
        persist_settings(db, runtime.settings)
        return {"ok": True, "muted_rules": sorted(muted)}

    @router.get("/api/export")
    async def export(format: str = Query("json", pattern="^(json|csv)$")):
        if format == "csv":
            body = db.export_csv()
            return PlainTextResponse(
                body, media_type="text/csv",
                headers={"Content-Disposition":
                         'attachment; filename="hushnet-alerts.csv"'})
        rows = [_alert_view(r) for r in db.export_json()]
        return JSONResponse(
            {"exported_at": time.time(), "count": len(rows), "alerts": rows},
            headers={"Content-Disposition":
                     'attachment; filename="hushnet-alerts.json"'})

    @router.post("/api/demo/alert")
    async def demo_alert(payload: Optional[dict[str, Any]] = None) -> dict[str, Any]:
        if runtime.settings.source != "demo":
            raise HTTPException(403, "demo alerts are only available in demo mode")
        rule = (payload or {}).get("rule")
        alert = runtime.engine.simulate_alert(rule)
        if alert is None:
            raise HTTPException(429, "rule muted or suppressed")
        return {"ok": True, "alert": alert.to_dict()}

    @router.get("/api/blocklist")
    async def blocklist() -> dict[str, Any]:
        return {"blocklist": db.list_blocks()}

    @router.post("/api/blocklist")
    async def add_block(payload: dict[str, Any]) -> dict[str, Any]:
        mac = str(payload.get("mac", "")).strip().lower()
        if len(mac.split(":")) != 6:
            raise HTTPException(400, "mac must be aa:bb:cc:dd:ee:ff")
        reason = str(payload.get("reason", "local blocklist"))
        db.add_block(mac, reason)
        db.log_action("Block MAC Address (local)", target=payload.get("target", ""),
                      mac=mac, result="LOCAL", note=reason)
        return {"ok": True, "blocklist": db.list_blocks()}

    @router.delete("/api/blocklist/{mac}")
    async def remove_block(mac: str) -> dict[str, Any]:
        db.remove_block(mac)
        db.log_action("Unblock MAC Address (local)", mac=mac,
                      result="LOCAL", note="removed from local blocklist")
        return {"ok": True, "blocklist": db.list_blocks()}

    @router.get("/api/actions")
    async def actions(limit: int = Query(50, ge=1, le=500)) -> dict[str, Any]:
        rows = db.list_actions(limit)
        for row in rows:
            row["age"] = age(row.get("ts"))
            row["time"] = time.strftime("%H:%M:%S", time.localtime(row["ts"]))
        return {"actions": rows}

    @router.post("/api/actions")
    async def log_action(payload: dict[str, Any]) -> dict[str, Any]:
        action = str(payload.get("action", "Unknown action"))
        mac = str(payload.get("mac", ""))
        target = str(payload.get("target", ""))
        note = str(payload.get("note", "local only; router not modified"))
        result = str(payload.get("result", "LOCAL"))
        row = db.log_action(action, target=target, mac=mac, result=result, note=note)
        if mac and action.lower().startswith("block"):
            db.add_block(mac, note)
        return {"ok": True, "action": row}

    return router


def _alert_view(row: Optional[dict[str, Any]]) -> dict[str, Any]:
    if not row:
        return {}
    row = dict(row)
    row["severity"] = (row.get("severity") or "").capitalize()
    row["severity_key"] = (row.get("severity") or "").lower()
    row["age"] = age(row.get("ts"))
    row["last_seen_age"] = age(row.get("last_seen"))
    try:
        conf = float(row.get("confidence") or 0)
        row["confidence"] = round(conf * 100) if conf <= 1 else round(conf)
    except (TypeError, ValueError):
        row["confidence"] = 0
    row["ts_iso"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(row["ts"])) if row.get("ts") else None
    return row
