"""VR400 capture-agent client.

The agent is a TCP service (default 192.168.1.1:7000) that forwards framed
802.11 MPDUs. It is single-client and can vanish when the router reboots, so
this source treats it as unreliable: exponential-ish backoff (1, 2, 5, 10, 30 s),
explicit health states, and a channel hopper that also flushes the agent's
10-minute frame batches.

IMPORTANT: wifit3 must not be connected to the same agent at the same time --
the agent accepts one client (``listen(srv, 1)``).
"""
from __future__ import annotations

import asyncio
import logging
import os
import struct
import time
from typing import Optional

from .base import MonitorSource, STATE_CONNECTED, STATE_CONNECTING, STATE_UNAVAILABLE

logger = logging.getLogger(__name__)

HELLO = 0x00
FRAME = 0x01
CHAN = 0x10
INJECT = 0x11
PING = 0x12
PONG = 0x13
BYE = 0x14

HEADER = struct.Struct(">BI")
RSSI = struct.Struct(">h")

BACKOFF = [1, 2, 5, 10, 30]
HOP_INTERVAL = 0.25
HOP_CHANNELS = list(range(1, 14))      # BCM4352 2.4 GHz
PING_INTERVAL = 5.0
IDLE_TIMEOUT = 30.0
CONNECT_TIMEOUT = 5.0
HELLO_TIMEOUT = 4.0


def encode_record(record_type: int, payload: bytes = b"") -> bytes:
    return HEADER.pack(record_type, len(payload)) + payload


class VR400Source(MonitorSource):
    name = "vr400"

    def __init__(self, host: str = "192.168.1.1", port: int = 7000,
                 channel: int = 0, ensure_agent: bool = False,
                 deploy_script: Optional[str] = None) -> None:
        super().__init__(channel=channel)
        self.host = host
        self.port = port
        self.ensure_agent = ensure_agent
        self.deploy_script = deploy_script or (
            "/home/raas/work/wifi/tools/wifit3/tools/vr400/deploy.py")
        self.info = {"host": host, "port": port, "protocol": "vr400-agent/1"}
        self.agent_mac: Optional[str] = None
        self.agent_band: Optional[int] = None
        self._task: Optional[asyncio.Task] = None
        self._hopper: Optional[asyncio.Task] = None
        self._keepalive: Optional[asyncio.Task] = None
        self._reader: Optional[asyncio.StreamReader] = None
        self._writer: Optional[asyncio.StreamWriter] = None
        self._stop = asyncio.Event()
        self._had_connection = False
        self._deploy_attempted = False

    # -- lifecycle -------------------------------------------------------
    async def start(self) -> None:
        if self._task and not self._task.done():
            return
        self._stop = asyncio.Event()
        self.started_at = time.time()
        self._task = asyncio.create_task(self._run(), name="vr400-source")

    async def stop(self) -> None:
        self._stop.set()
        if self._hopper:
            self._hopper.cancel()
        if self._keepalive:
            self._keepalive.cancel()
        await self._close_writer()
        if self._task:
            self._task.cancel()
            try:
                await self._task
            except (asyncio.CancelledError, Exception):
                pass
            self._task = None
        self._set_state(STATE_UNAVAILABLE, "stopped")

    async def set_channel(self, channel: int) -> None:
        self.pinned_channel = channel or None
        self.current_channel = channel or None

    # -- main reconnect loop --------------------------------------------
    async def _run(self) -> None:
        attempt = 0
        while not self._stop.is_set():
            self._set_state(STATE_CONNECTING)
            try:
                await self._connect_once()
                if self._had_connection:
                    self.reconnects += 1
                self._had_connection = True
                attempt = 0
                self._set_state(STATE_CONNECTED)
                await self._read_loop()
                raise ConnectionError("agent closed the connection")
            except asyncio.CancelledError:
                raise
            except Exception as exc:                       # noqa: BLE001 - source is hostile
                msg = self._describe(exc)
                logger.warning("VR400 source unavailable: %s", msg)
                self.last_error = msg
            finally:
                await self._stop_helpers()
                await self._close_writer()

            if self._stop.is_set():
                break
            self._set_state(STATE_UNAVAILABLE, self.last_error or "agent unavailable")
            delay = BACKOFF[min(attempt, len(BACKOFF) - 1)]
            attempt += 1
            try:
                await asyncio.wait_for(self._stop.wait(), timeout=delay)
                break
            except asyncio.TimeoutError:
                pass
        self._set_state(STATE_UNAVAILABLE, "stopped")

    async def _connect_once(self) -> None:
        if self.ensure_agent and not self._deploy_attempted:
            self._deploy_attempted = True
            await self._maybe_deploy()
        try:
            self._reader, self._writer = await asyncio.wait_for(
                asyncio.open_connection(self.host, self.port), timeout=CONNECT_TIMEOUT)
        except (OSError, asyncio.TimeoutError) as exc:
            raise ConnectionError(
                f"connect {self.host}:{self.port} failed: {self._describe(exc)}") from exc

        # The agent sends HELLO immediately to the client it accepted. A TCP
        # connect that produces no HELLO means another client owns the agent
        # (listen(srv, 1)) -- do not pretend to be connected with zero frames.
        try:
            first = await asyncio.wait_for(self._read_record(), timeout=HELLO_TIMEOUT)
        except asyncio.TimeoutError as exc:
            raise ConnectionError(
                "no HELLO from agent; another client is likely connected "
                "(the agent is single-client). Use a second agent on :7001 or "
                "the ALFA-userland attacker path (no agent conflict)") from exc
        if first is None:
            raise ConnectionError("agent closed before HELLO")
        rtype, payload = first
        if rtype == HELLO and len(payload) >= 7:
            self.agent_mac = ":".join(f"{b:02x}" for b in payload[:6])
            self.agent_band = payload[6]
            self.info["agent_mac"] = self.agent_mac
            self.info["band"] = "2.4GHz" if self.agent_band == 0 else str(self.agent_band)
        elif rtype == FRAME and len(payload) >= 3:
            # Tolerate a HELLO-less agent: process the first frame now.
            rssi = RSSI.unpack_from(payload, 0)[0]
            self._emit_frame(payload[2:], rssi, self.current_channel)
        elif rtype == PING:
            await self._send(PONG, b"")
        elif rtype == BYE:
            raise ConnectionError("agent sent BYE during HELLO")

        self.connected_since = time.time()
        self._hopper = asyncio.create_task(self._hop_loop(), name="vr400-hopper")
        self._keepalive = asyncio.create_task(self._keepalive_loop(), name="vr400-ping")

    async def _read_loop(self) -> None:
        while not self._stop.is_set():
            try:
                record = await asyncio.wait_for(self._read_record(), timeout=IDLE_TIMEOUT)
            except asyncio.TimeoutError as exc:
                raise ConnectionError("agent idle timeout") from exc
            if record is None:
                return
            rtype, payload = record
            if rtype == FRAME:
                if len(payload) < 3:
                    continue
                rssi = RSSI.unpack_from(payload, 0)[0]
                mpdu = payload[2:]
                self._emit_frame(mpdu, rssi, self.current_channel)
            elif rtype == PING:
                await self._send(PONG, b"")
            elif rtype in (PONG, HELLO, CHAN):
                continue
            elif rtype == BYE:
                return

    async def _hop_loop(self) -> None:
        i = 0
        try:
            while not self._stop.is_set():
                # Read pinned_channel every tick so set_channel() can retune a
                # running source (auto-pin after learning the target channel).
                if self.pinned_channel:
                    ch = self.pinned_channel
                else:
                    ch = HOP_CHANNELS[i % len(HOP_CHANNELS)]
                    i += 1
                await self._send(CHAN, struct.pack(">H", ch))
                self.current_channel = ch
                await asyncio.sleep(HOP_INTERVAL)
        except asyncio.CancelledError:
            raise
        except Exception as exc:                            # noqa: BLE001
            self.last_error = f"channel hop failed: {self._describe(exc)}"
            await self._close_writer()

    async def _keepalive_loop(self) -> None:
        try:
            while not self._stop.is_set():
                await asyncio.sleep(PING_INTERVAL)
                await self._send(PING, b"")
        except asyncio.CancelledError:
            raise
        except Exception:
            pass

    # -- socket helpers --------------------------------------------------
    async def _read_record(self):
        if self._reader is None:
            return None
        try:
            header = await self._reader.readexactly(HEADER.size)
            rtype, length = HEADER.unpack(header)
            if length > 1_000_000:
                raise ConnectionError(f"invalid record length {length}")
            payload = await self._reader.readexactly(length) if length else b""
            return rtype, payload
        except (asyncio.IncompleteReadError, ConnectionResetError, BrokenPipeError):
            return None

    async def _send(self, record_type: int, payload: bytes) -> None:
        if self._writer is None or self._writer.is_closing():
            raise ConnectionError("not connected")
        self._writer.write(encode_record(record_type, payload))
        await self._writer.drain()

    async def _stop_helpers(self) -> None:
        for task in (self._hopper, self._keepalive):
            if task and not task.done():
                task.cancel()
                try:
                    await task
                except (asyncio.CancelledError, Exception):
                    pass
        self._hopper = None
        self._keepalive = None

    async def _close_writer(self) -> None:
        writer, self._writer = self._writer, None
        self._reader = None
        if writer is None:
            return
        try:
            writer.write(encode_record(BYE))
            await writer.drain()
        except (ConnectionError, OSError):
            pass
        try:
            writer.close()
            await writer.wait_closed()
        except (ConnectionError, OSError):
            pass

    async def _maybe_deploy(self) -> None:
        """Optional best-effort agent deploy; off by default (systemd timer owns this)."""
        if not os.path.exists(self.deploy_script):
            return
        try:
            proc = await asyncio.create_subprocess_exec(
                "python3", self.deploy_script, "--start",
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
            )
            await asyncio.wait_for(proc.wait(), timeout=20)
        except Exception as exc:                            # noqa: BLE001
            logger.info("ensure-agent skipped: %s", exc)

    @staticmethod
    def _describe(exc: BaseException) -> str:
        if isinstance(exc, asyncio.TimeoutError):
            return "connection timed out"
        if isinstance(exc, ConnectionRefusedError):
            return "connection refused (agent not running?)"
        if isinstance(exc, OSError):
            return f"{type(exc).__name__}: {exc}".strip()
        return str(exc) or type(exc).__name__
