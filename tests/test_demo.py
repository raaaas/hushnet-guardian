"""Demo generator tests: deterministic scenarios plus a short live run."""
import asyncio
import time

from hushnet.detect.engine import DetectionEngine
from hushnet.dot11.parser import FrameParser
from hushnet.monitor.demo import (DEMO_BSSID, DemoSource, attack_frames)
from hushnet.dot11.builder import beacon


def test_default_source_is_live_and_not_persisted():
    from hushnet.config import PERSISTED_KEYS, Settings

    assert Settings().source == "vr400"
    assert "source" not in PERSISTED_KEYS


def test_attack_frames_trigger_every_rule():
    engine = DetectionEngine("MapleGuest-4d2f")
    t = 1_700_000_000.0

    def feed(frames, dt=0.01):
        nonlocal t
        for mpdu in frames:
            t += dt
            parsed = FrameParser.parse(mpdu, -40, t, 6)
            assert parsed is not None
            engine.process(parsed, 6)

    feed([beacon(DEMO_BSSID, "MapleGuest-4d2f", 6, "WPA2")], 0.1)
    frames = attack_frames("MapleGuest-4d2f")
    feed(frames["deauth"], 0.02)
    feed(frames["pmkid"] + frames["eapol"], 0.1)
    feed(frames["evil_twin"], 0.1)
    feed(frames["auth"], 0.02)
    feed(frames["wps"], 0.05)
    feed(frames["beacon_flood"], 0.05)
    feed(frames["probe_flood"], 0.01)
    feed(frames["channel_anomaly"], 0.1)

    seen = {a.rule for a in engine._open.values()}
    expected = {"deauth_flood", "handshake_capture", "pmkid_attempt", "evil_twin",
                "auth_flood", "wps_attack", "beacon_flood", "probe_flood",
                "channel_anomaly"}
    assert expected <= seen, expected - seen
    # The open evil twin must be critical (security downgrade).
    evil = [a for a in engine._open.values() if a.rule == "evil_twin"]
    assert evil and evil[0].severity == "critical"


def test_demo_source_emits_frames():
    async def run():
        source = DemoSource("MapleGuest-4d2f", auto_cycle=False)
        frames = []
        source.register_frame_cb(lambda mpdu, rssi, ch: frames.append((mpdu, rssi, ch)))
        await source.start()
        await asyncio.sleep(0.5)
        await source.stop()
        return frames

    frames = asyncio.run(run())
    assert len(frames) >= 3
    parsed = [FrameParser.parse(m, r, time.time(), ch) for (m, r, ch) in frames]
    assert any(p and p.is_beacon and p.ssid == "MapleGuest-4d2f" for p in parsed)


def test_demo_source_visibly_produces_alerts():
    async def run():
        engine = DetectionEngine("MapleGuest-4d2f")
        source = DemoSource("MapleGuest-4d2f", auto_cycle=True)

        def on_frame(mpdu, rssi, channel):
            parsed = FrameParser.parse(mpdu, rssi, time.time(), channel)
            if parsed is not None:
                engine.process(parsed, channel)

        source.register_frame_cb(on_frame)
        await source.start()
        await asyncio.sleep(2.4)
        await source.stop()
        return {a.rule for a in engine._open.values()}, engine.frames

    rules, frames = asyncio.run(run())
    assert frames > 0
    assert "deauth_flood" in rules
    assert any(r in rules for r in ("handshake_capture", "pmkid_attempt"))
