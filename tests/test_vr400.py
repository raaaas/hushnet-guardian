"""VR400 client: framing, HELLO handling and auto-reconnect against a fake agent.

The fake agent is a local TCP server; no router, no radio, no wifit3.
"""
import asyncio

from hushnet.dot11 import builder as B
from hushnet.monitor import vr400
from hushnet.monitor.vr400 import VR400Source, encode_record


async def _run_reconnect_scenario():
    hello = bytes.fromhex("aabbccddee01") + b"\x00"
    beacon = B.beacon("aa:bb:cc:dd:ee:01", "MapleGuest-4d2f", 6, "WPA2")
    frame_payload = b"\xff\xc8" + beacon  # RSSI -56
    connections = 0

    async def handler(reader, writer):
        nonlocal connections
        connections += 1
        writer.write(encode_record(vr400.HELLO, hello))
        writer.write(encode_record(vr400.FRAME, frame_payload))
        await writer.drain()
        await asyncio.sleep(0.15)
        writer.close()
        try:
            await writer.wait_closed()
        except (ConnectionError, OSError):
            pass

    server = await asyncio.start_server(handler, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    frames = []
    states = []
    source = VR400Source(host="127.0.0.1", port=port)
    source.register_frame_cb(lambda mpdu, rssi, ch: frames.append((mpdu, rssi, ch)))
    source.register_state_cb(lambda st, err: states.append((st, err)))
    try:
        await source.start()
        deadline = asyncio.get_running_loop().time() + 6.0
        while asyncio.get_running_loop().time() < deadline:
            if connections >= 2 and len(frames) >= 2 and source.reconnects >= 1:
                break
            await asyncio.sleep(0.05)
        health = source.health()
        assert connections >= 2
        assert len(frames) >= 2
        assert source.reconnects >= 1
        assert health["state"] == "connected"
        assert source.agent_mac == "aa:bb:cc:dd:ee:01"
        assert any(st == "unavailable" for st, _ in states)
        assert any(st == "connected" for st, _ in states)
        assert frames[0][0] == beacon
    finally:
        await source.stop()
        server.close()
        await server.wait_closed()


def test_vr400_reconnects_and_tracks_health():
    asyncio.run(_run_reconnect_scenario())


def test_vr400_backoff_sequence_and_health_shape():
    assert vr400.BACKOFF == [1, 2, 5, 10, 30]
    s = VR400Source(host="192.168.1.1", port=7000, channel=6)
    h = s.health()
    for key in ("state", "last_error", "last_frame_ts", "reconnects", "frames_per_sec"):
        assert key in h


async def _busy_agent_scenario():
    """A TCP connect with no HELLO is a busy agent, not a healthy source."""

    async def handler(reader, writer):
        try:
            await reader.read(1)      # hold the connection open; never send HELLO
        except Exception:
            pass
        finally:
            writer.close()

    server = await asyncio.start_server(handler, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    states = []
    source = VR400Source(host="127.0.0.1", port=port)
    source.register_state_cb(lambda st, err: states.append((st, err)))
    try:
        await source.start()
        loop = asyncio.get_running_loop()
        deadline = loop.time() + 8.0
        while loop.time() < deadline:
            if source.state == "unavailable" and "HELLO" in source.last_error:
                break
            await asyncio.sleep(0.1)
        assert source.state == "unavailable"
        assert "HELLO" in source.last_error
        assert any(st == "unavailable" for st, _ in states)
    finally:
        await source.stop()
        server.close()
        await server.wait_closed()


def test_vr400_reports_busy_agent_when_no_hello():
    asyncio.run(_busy_agent_scenario())
