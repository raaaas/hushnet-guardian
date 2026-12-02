"""MonitorSource interface: an unreliable frame source with observable health."""
from __future__ import annotations

import time
from abc import ABC, abstractmethod
from collections import deque
from typing import Callable, Optional

from ..models import age, now

FrameCallback = Callable[[bytes, int, Optional[int]], None]
StateCallback = Callable[[str, str], None]

STATE_CONNECTED = "connected"
STATE_CONNECTING = "connecting"
STATE_UNAVAILABLE = "unavailable"


class MonitorSource(ABC):
    """A source of raw 802.11 MPDUs (VR400 agent, demo generator, pcap)."""

    name = "source"

    def __init__(self, channel: int = 0) -> None:
        self.state = STATE_CONNECTING
        self.last_error: str = ""
        self.last_frame_ts: float = 0.0
        self.connected_since: float = 0.0
        self.started_at: float = 0.0
        self.reconnects: int = 0
        self.frames: int = 0
        self.current_channel: Optional[int] = channel or None
        self.pinned_channel: Optional[int] = channel or None
        self.info: dict = {}
        self._frame_cb: Optional[FrameCallback] = None
        self._state_cb: Optional[StateCallback] = None
        self._frame_times: deque[float] = deque()

    # -- callbacks -------------------------------------------------------
    def register_frame_cb(self, cb: FrameCallback) -> None:
        self._frame_cb = cb

    def register_state_cb(self, cb: StateCallback) -> None:
        self._state_cb = cb

    def _emit_frame(self, mpdu: bytes, rssi: int = -50,
                    channel: Optional[int] = None) -> None:
        self.frames += 1
        ts = time.time()
        self.last_frame_ts = ts
        self._frame_times.append(ts)
        cutoff = ts - 3.0
        while self._frame_times and self._frame_times[0] < cutoff:
            self._frame_times.popleft()
        if self._frame_cb is not None:
            try:
                self._frame_cb(mpdu, rssi, channel if channel is not None else self.current_channel)
            except Exception:
                # A consumer bug must never kill the capture loop.
                pass

    def _set_state(self, state: str, error: str = "") -> None:
        changed = state != self.state or (error and error != self.last_error)
        self.state = state
        if error:
            self.last_error = error
        elif state == STATE_CONNECTED:
            self.last_error = ""
        if state == STATE_CONNECTED and not self.connected_since:
            self.connected_since = time.time()
        if state != STATE_CONNECTED:
            self.connected_since = 0.0
        if changed and self._state_cb is not None:
            try:
                self._state_cb(state, self.last_error)
            except Exception:
                pass

    @property
    def connected(self) -> bool:
        return self.state == STATE_CONNECTED

    def frames_per_sec(self) -> float:
        if not self._frame_times:
            return 0.0
        cutoff = time.time() - 3.0
        recent = [t for t in self._frame_times if t >= cutoff]
        if not recent:
            return 0.0
        span = max(1.0, min(3.0, time.time() - recent[0]))
        return round(len(recent) / span, 1)

    def health(self) -> dict:
        f = self.frames
        return {
            "name": self.name,
            "state": self.state,
            "connected": self.connected,
            "last_error": self.last_error or None,
            "last_frame_ts": self.last_frame_ts or None,
            "last_frame_age": age(self.last_frame_ts) if self.last_frame_ts else "never",
            "reconnects": self.reconnects,
            "frames": f,
            "frames_per_sec": self.frames_per_sec(),
            "channel": self.current_channel,
            "pinned_channel": self.pinned_channel,
            "started_at": self.started_at or None,
            "uptime": round(now() - self.started_at, 1) if self.started_at else 0,
            "info": self.info,
        }

    # -- lifecycle -------------------------------------------------------
    @abstractmethod
    async def start(self) -> None:
        """Start background work; must return promptly and never raise."""

    @abstractmethod
    async def stop(self) -> None:
        """Stop background work and release the connection."""

    async def set_channel(self, channel: int) -> None:
        """Optional channel control (pinned sources may no-op)."""
        self.current_channel = channel or None

    async def reconfigure(self, **kwargs) -> None:
        """Optional live reconfiguration; default requires a restart."""
        return None
