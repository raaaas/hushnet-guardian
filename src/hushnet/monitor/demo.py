"""Demo frame generator: synthesizes 802.11 frames only (never transmits).

The generator emits a believable baseline (one AP, a handful of clients) and
then cycles through attack scenarios so the detection engine -- and therefore
the UI -- produces real alerts. Nothing here touches a radio.
"""
from __future__ import annotations

import asyncio
import random
import time
from typing import Optional

from ..dot11 import builder as B
from ..dot11 import constants as C
from .base import MonitorSource, STATE_CONNECTED, STATE_UNAVAILABLE

DEMO_BSSID = "aa:bb:cc:dd:ee:01"
EVIL_BSSID = "de:ad:be:ef:00:01"
DEMO_CHANNEL = 6
CLIENT_POOL = [
    "a4:83:e7:19:4b:15", "f0:18:98:44:2e:18", "48:a6:b8:71:0c:22",
    "00:1a:2b:3c:4d:12", "7c:0a:3f:88:11:31", "3c:5a:b4:12:99:01",
    "dc:a6:32:11:22:33", "b0:be:76:44:55:66",
]
ATTACKER = "02:de:ad:be:ef:01"


def attack_frames(ssid: str, bssid: str = DEMO_BSSID,
                  channel: int = DEMO_CHANNEL, cycle: int = 0) -> dict[str, list[bytes]]:
    """Deterministic synthetic frames for each supported rule (tests use this)."""
    out: dict[str, list[bytes]] = {}
    out["deauth"] = [B.deauth(bssid, C.BROADCAST, reason=7, source=ATTACKER)
                     for _ in range(12)]
    out["auth"] = [B.auth_frame(B.random_mac("02"), bssid) for _ in range(22)]
    out["evil_twin"] = [B.beacon(EVIL_BSSID, ssid, channel, "OPEN") for _ in range(3)]
    out["beacon_flood"] = [
        B.beacon(f"02:aa:{cycle & 0xff:02x}:cc:{i:02x}:01", ssid, channel, "WPA2")
        for i in range(12)
    ]
    out["wps"] = [B.probe_request(B.random_mac("02"), ssid, channel, include_wps=True)
                  for _ in range(6)]
    out["probe_flood"] = [B.probe_request(B.random_mac("02"), "" if i % 2 else ssid, channel)
                          for i in range(55)]
    out["pmkid"] = [B.eapol_m1_pmkid(bssid, "02:11:22:33:44:55")]
    out["eapol"] = [B.eapol_m3(bssid, "02:11:22:33:44:55")]
    out["channel_anomaly"] = [B.beacon(bssid, ssid, 11, "WPA2") for _ in range(2)]
    return out


class DemoSource(MonitorSource):
    name = "demo"

    def __init__(self, ssid: str = "HOME_NETWORK", channel: int = DEMO_CHANNEL,
                 auto_cycle: bool = True) -> None:
        super().__init__(channel=channel)
        self.ssid = ssid or "HOME_NETWORK"
        self.demo_channel = channel or DEMO_CHANNEL
        self.auto_cycle = auto_cycle
        self.info = {"ssid": self.ssid, "synthetic": True,
                     "bssid": DEMO_BSSID, "note": "frames are synthesized; no radio TX"}
        self.cycle = 0
        self._tasks: list[asyncio.Task] = []
        self._stop = asyncio.Event()
        self.current_channel = self.demo_channel
        self.pinned_channel = self.demo_channel

    async def start(self) -> None:
        if self._tasks:
            return
        self._stop = asyncio.Event()
        self.started_at = time.time()
        self._set_state(STATE_CONNECTED)
        self._tasks = [asyncio.create_task(self._normal_loop(), name="demo-normal")]
        if self.auto_cycle:
            self._tasks.append(asyncio.create_task(self._attack_loop(), name="demo-attack"))

    async def stop(self) -> None:
        self._stop.set()
        for task in self._tasks:
            task.cancel()
        for task in self._tasks:
            try:
                await task
            except (asyncio.CancelledError, Exception):
                pass
        self._tasks = []
        self._set_state(STATE_UNAVAILABLE, "stopped")

    # -- emit helpers ----------------------------------------------------
    def _frame(self, mpdu: bytes, rssi: int, channel: Optional[int] = None) -> None:
        self._emit_frame(mpdu, rssi, channel or self.current_channel)

    async def _normal_loop(self) -> None:
        # Establish the legitimate baseline immediately.
        self._frame(B.beacon(DEMO_BSSID, self.ssid, self.demo_channel, "WPA2"), -38)
        await asyncio.sleep(0.05)
        try:
            tick = 0
            while not self._stop.is_set():
                tick += 1
                roll = random.random()
                if tick % 4 == 0 or roll < 0.25:
                    self._frame(B.beacon(DEMO_BSSID, self.ssid, self.demo_channel, "WPA2"),
                                random.randint(-48, -32))
                elif roll < 0.8:
                    client = random.choice(CLIENT_POOL)
                    ssid = self.ssid if random.random() < 0.55 else ""
                    self._frame(B.probe_request(client, ssid, self.demo_channel),
                                random.randint(-80, -45))
                else:
                    # Ordinary background probing (not auth/assoc -> no flood alert).
                    client = random.choice(CLIENT_POOL)
                    self._frame(B.probe_request(client, "", self.demo_channel),
                                random.randint(-84, -50))
                await asyncio.sleep(0.08)
        except asyncio.CancelledError:
            raise

    async def _attack_loop(self) -> None:
        await asyncio.sleep(1.2)
        try:
            while not self._stop.is_set():
                self.cycle += 1
                await self._scenario()
                try:
                    await asyncio.wait_for(self._stop.wait(), timeout=5.0)
                    break
                except asyncio.TimeoutError:
                    pass
        except asyncio.CancelledError:
            raise

    async def _scenario(self) -> None:
        bssid = DEMO_BSSID
        frames = attack_frames(self.ssid, bssid, self.demo_channel, cycle=self.cycle)

        # 1. broadcast deauth burst (critical) -> immediate alert
        for mpdu in frames["deauth"]:
            self._frame(mpdu, random.randint(-55, -35))
            await asyncio.sleep(0.02)
        await asyncio.sleep(0.35)

        # 2. EAPOL M1 + PMKID and M3 -> handshake_capture + pmkid_attempt
        for mpdu in frames["pmkid"] + frames["eapol"]:
            self._frame(mpdu, random.randint(-52, -38))
            await asyncio.sleep(0.06)
        await asyncio.sleep(0.7)

        # 3. evil twin, open security -> critical
        for mpdu in frames["evil_twin"]:
            self._frame(mpdu, -30)
            await asyncio.sleep(0.12)
        await asyncio.sleep(0.9)

        # 4. auth/association flood -> high
        for mpdu in frames["auth"]:
            self._frame(mpdu, random.randint(-85, -50))
            await asyncio.sleep(0.03)
        await asyncio.sleep(0.9)

        # 5. WPS probing from distinct randomized MACs -> high
        for mpdu in frames["wps"]:
            self._frame(mpdu, random.randint(-80, -55))
            await asyncio.sleep(0.08)
        await asyncio.sleep(0.9)

        # 6. beacon flood (12 rogue BSSIDs, same security -> medium, no evil-twin storm)
        for mpdu in frames["beacon_flood"]:
            self._frame(mpdu, random.randint(-88, -60))
            await asyncio.sleep(0.05)
        await asyncio.sleep(0.9)

        # 7. probe request flood -> informational
        for mpdu in frames["probe_flood"]:
            self._frame(mpdu, random.randint(-90, -55))
            await asyncio.sleep(0.012)
        await asyncio.sleep(0.9)

        # 8. learned BSSID appears on another channel -> low
        for mpdu in frames["channel_anomaly"]:
            self._frame(mpdu, -42)
            await asyncio.sleep(0.15)

    async def set_channel(self, channel: int) -> None:
        self.pinned_channel = channel or None
        self.current_channel = channel or self.demo_channel
