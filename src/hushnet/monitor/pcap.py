"""Optional pcap replay source (stdlib only).

Supports classic pcap with link type 105 (raw 802.11) and 127 (radiotap).
Frames are replayed at their recorded spawn spacing, or as fast as possible.
"""
from __future__ import annotations

import asyncio
import struct
import time
from typing import Optional

from .base import MonitorSource, STATE_CONNECTED, STATE_UNAVAILABLE

_LINKTYPE_IEEE802_11 = 105
_LINKTYPE_RADIOTAP = 127


class PcapSource(MonitorSource):
    name = "pcap"

    def __init__(self, path: str, loop: bool = False, rate: float = 1.0) -> None:
        super().__init__(channel=0)
        self.path = path
        self.loop = loop
        self.rate = max(0.1, rate)
        self.info = {"path": path, "loop": loop, "rate": rate}
        self._task: Optional[asyncio.Task] = None
        self._stop = asyncio.Event()

    async def start(self) -> None:
        if self._task and not self._task.done():
            return
        self._stop = asyncio.Event()
        self.started_at = time.time()
        self._task = asyncio.create_task(self._run(), name="pcap-source")

    async def stop(self) -> None:
        self._stop.set()
        if self._task:
            self._task.cancel()
            try:
                await self._task
            except (asyncio.CancelledError, Exception):
                pass
            self._task = None
        self._set_state(STATE_UNAVAILABLE, "stopped")

    async def _run(self) -> None:
        self._set_state(STATE_CONNECTED)
        loop_no = 0
        try:
            while not self._stop.is_set():
                loop_no += 1
                count = 0
                first_ts: Optional[float] = None
                try:
                    with open(self.path, "rb") as fh:
                        magic = fh.read(4)
                        if len(magic) < 4:
                            raise ValueError("empty pcap")
                        endian = "<" if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
                        nano = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
                        rest = fh.read(20)
                        if len(rest) < 20:
                            raise ValueError("truncated pcap header")
                        linktype = struct.unpack(endian + "I", rest[16:20])[0] & 0x0FFFFFFF
                        if linktype not in (_LINKTYPE_IEEE802_11, _LINKTYPE_RADIOTAP):
                            raise ValueError(f"unsupported pcap linktype {linktype}")
                        for ts, mpdu in self._records(fh, endian, nano, linktype):
                            if self._stop.is_set():
                                return
                            if first_ts is None:
                                first_ts = ts
                            if self.rate > 0 and ts > first_ts:
                                target = (ts - first_ts) / self.rate
                                await asyncio.sleep(min(0.25, max(0.0, target - (time.time() - self.started_at))))
                            self.current_channel = self.current_channel or None
                            self._emit_frame(mpdu, -50, None)
                            count += 1
                except (OSError, ValueError) as exc:
                    self._set_state(STATE_UNAVAILABLE, str(exc))
                    await asyncio.sleep(2.0)
                    self._set_state(STATE_CONNECTED)
                if count == 0:
                    self._set_state(STATE_UNAVAILABLE, "no frames in capture")
                    break
                if not self.loop:
                    self._set_state(STATE_UNAVAILABLE, "replay complete")
                    break
                await asyncio.sleep(0.5)
        except asyncio.CancelledError:
            raise

    @staticmethod
    def _records(fh, endian: str, nano: bool, linktype: int):
        rec = struct.Struct(endian + "IIII")
        while True:
            hdr = fh.read(16)
            if len(hdr) < 16:
                return
            ts_sec, ts_frac, incl_len, _orig = rec.unpack(hdr)
            data = fh.read(incl_len)
            if len(data) < incl_len:
                return
            ts = ts_sec + (ts_frac / 1e9 if nano else ts_frac / 1e6)
            if linktype == _LINKTYPE_RADIOTAP:
                if len(data) < 8:
                    continue
                rt_len = struct.unpack_from("<H", data, 2)[0]
                if rt_len < 8 or len(data) <= rt_len:
                    continue
                data = data[rt_len:]
            yield ts, data
