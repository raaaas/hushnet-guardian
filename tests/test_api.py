"""REST/WebSocket smoke tests against the real FastAPI app (demo, no radio)."""
import json
import time

import pytest
from fastapi.testclient import TestClient

from hushnet.config import Settings
from hushnet.db import Database
from hushnet.web.app import create_app
from hushnet.web.runtime import Runtime


@pytest.fixture()
def client(tmp_path):
    settings = Settings(ssid="MapleGuest-4d2f", source="demo", autostart=False,
                        db_path=str(tmp_path / "test.sqlite"))
    db = Database(settings.db_path)
    runtime = Runtime(settings, db)
    app = create_app(runtime, start_runtime=True)
    with TestClient(app) as c:
        c.runtime = runtime
        c.db = db
        yield c
    db.close()


def test_healthz_and_status(client):
    r = client.get("/healthz")
    assert r.status_code == 200
    assert r.json()["ok"] is True
    s = client.get("/api/status").json()
    assert s["target"]["ssid"] == "MapleGuest-4d2f"
    assert s["mode"] == "demo"
    assert s["monitoring"] is False
    assert "source" in s and "rules" in s


def test_pages_reference_live_js(client):
    for route in ("/", "/connection", "/threats", "/response", "/mobile"):
        r = client.get(route)
        assert r.status_code == 200, route
        assert "/static/live.js" in r.text, route
    assert client.get("/static/live.js").status_code == 200


def test_simulated_alert_flows_through_api(client):
    r = client.post("/api/demo/alert", json={"rule": "deauth_flood"})
    assert r.status_code == 200
    alert = r.json()["alert"]
    assert alert["rule"] == "deauth_flood"
    assert alert["severity"] == "Critical"
    alerts = client.get("/api/alerts").json()
    assert alerts["total"] >= 1
    assert any(a["rule"] == "deauth_flood" for a in alerts["alerts"])
    one = client.get("/api/alerts?severity=critical").json()
    assert any(a["id"] == alert["id"] for a in one["alerts"])
    assert 0 <= one["alerts"][0]["confidence"] <= 100


def test_ack_mute_and_ack_all(client):
    a1 = client.post("/api/demo/alert", json={"rule": "auth_flood"}).json()["alert"]
    r = client.post(f"/api/alerts/{a1['id']}/ack")
    assert r.status_code == 200 and r.json()["alert"]["status"] == "ack"
    a2 = client.post("/api/demo/alert", json={"rule": "wps_attack"}).json()["alert"]
    r = client.post(f"/api/alerts/{a2['id']}/mute")
    assert r.status_code == 200 and r.json()["alert"]["status"] == "muted"
    r = client.post("/api/alerts/ack_all")
    assert r.status_code == 200 and r.json()["changed"] >= 0
    assert client.post("/api/alerts/999999/ack").status_code == 404


def test_export_json_and_csv(client):
    client.post("/api/demo/alert", json={"rule": "evil_twin"})
    j = client.get("/api/export?format=json")
    assert j.status_code == 200
    assert "attachment" in j.headers.get("content-disposition", "")
    payload = j.json()
    assert payload["count"] >= 1 and payload["alerts"]
    c = client.get("/api/export?format=csv")
    assert c.status_code == 200
    assert c.headers["content-type"].startswith("text/csv")
    assert "rule,severity" in c.text.splitlines()[0]


def test_config_roundtrip_and_rule_mute(client):
    cfg = client.get("/api/config").json()
    assert cfg["ssid"] == "MapleGuest-4d2f"
    r = client.put("/api/config", json={"thresholds": {"deauth_flood": 7},
                                        "muted_rules": ["probe_flood"]})
    assert r.status_code == 200
    assert r.json()["config"]["thresholds"]["deauth_flood"] == 7
    assert "probe_flood" in r.json()["config"]["muted_rules"]
    assert client.put("/api/config", json={"source": "bogus"}).status_code == 400
    r = client.post("/api/rules/probe_flood/mute")
    assert r.status_code == 200
    assert "probe_flood" not in r.json()["muted_rules"]


def test_start_stop_demo_source(client):
    r = client.post("/api/start")
    assert r.status_code == 200
    assert r.json()["status"]["monitoring"] is True
    s = client.get("/api/status").json()
    assert s["monitoring"] is True
    assert s["source"]["state"] in ("connected", "connecting")
    assert isinstance(client.get("/api/frames").json()["frames"], list)
    r = client.post("/api/stop")
    assert r.status_code == 200
    assert r.json()["status"]["monitoring"] is False


def test_demo_alert_forbidden_outside_demo(tmp_path):
    settings = Settings(ssid="MapleGuest-4d2f", source="vr400", autostart=False,
                        db_path=str(tmp_path / "vr.sqlite"))
    db = Database(settings.db_path)
    runtime = Runtime(settings, db)
    app = create_app(runtime, start_runtime=True)
    with TestClient(app) as c:
        assert c.post("/api/demo/alert", json={}).status_code == 403
    db.close()


def test_websocket_initial_and_alert(client):
    with client.websocket_connect("/ws") as ws:
        types = set()
        for _ in range(2):
            msg = ws.receive_json()
            types.add(msg["type"])
        assert "status" in types
        assert "stats" in types
        client.post("/api/demo/alert", json={"rule": "pmkid_attempt"})
        got_alert = False
        for _ in range(12):
            msg = ws.receive_json()
            if msg["type"] == "alert":
                got_alert = True
                assert msg["data"]["rule"] == "pmkid_attempt"
                break
        assert got_alert


# -- channel auto-pin / stale-pin correction ---------------------------------

class _FakeSource:
    def __init__(self, channel):
        self.channel = channel

    async def set_channel(self, channel):
        self.channel = channel


def _runtime_for_channel(tmp_path, *, channel=6, hop=False):
    settings = Settings(ssid="MapleGuest-4d2f", source="demo", autostart=False,
                        channel=channel, hop=hop,
                        db_path=str(tmp_path / "chan.sqlite"))
    db = Database(settings.db_path)
    runtime = Runtime(settings, db)
    return runtime, db


def test_runtime_auto_pins_learned_channel(tmp_path):
    import asyncio

    runtime, db = _runtime_for_channel(tmp_path, channel=6)
    runtime.source = _FakeSource(6)
    asyncio.run(runtime._apply_learned_channel(10))
    assert runtime.source.channel == 10
    assert runtime.settings.channel == 10
    assert db.get_setting("channel") == 10
    db.close()


def test_runtime_hop_suppresses_auto_pin(tmp_path):
    import asyncio

    runtime, db = _runtime_for_channel(tmp_path, channel=0, hop=True)
    runtime.source = _FakeSource(0)
    asyncio.run(runtime._apply_learned_channel(10))
    assert runtime.source.channel == 0
    assert runtime.settings.channel == 0
    db.close()


def test_status_exposes_learned_channel_and_warns_on_stale_pin(tmp_path):
    runtime, db = _runtime_for_channel(tmp_path, channel=6)
    runtime.engine.learned_channel = 10
    status = runtime.status()
    assert status["learned_channel"] == 10
    assert status["target"]["channel"] == 10
    assert status["target"]["channel_learned"] is True
    assert "channel 10" in status["channel_warning"]
    stats = runtime.stats()
    assert stats["learned_channel"] == 10
    db.close()
