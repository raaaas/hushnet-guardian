"""Detection rule tests: each rule fires from synthetic frames."""
import time

from hushnet.detect.engine import DetectionEngine
from hushnet.dot11 import builder as B
from hushnet.dot11 import constants as C
from hushnet.dot11.parser import FrameParser

SSID = "MapleGuest-4d2f"
BSSID = "aa:bb:cc:dd:ee:01"


class Harness:
    def __init__(self, muted=None):
        self.t = 1_700_000_000.0
        self.alerts = []
        self.engine = DetectionEngine(
            target_ssid=SSID,
            muted_rules=muted or [],
            on_alert=self._on_alert,
        )

    def _on_alert(self, alert, is_new):
        self.alerts.append(alert)
        return len(self.alerts)

    def feed(self, mpdu, dt=0.01, channel=6):
        self.t += dt
        parsed = FrameParser.parse(mpdu, -40, self.t, channel)
        assert parsed is not None, "synthetic frame failed to parse"
        self.engine.process(parsed, channel)

    def learn(self, channel=6, security="WPA2"):
        for _ in range(2):
            self.feed(B.beacon(BSSID, SSID, channel, security), 0.2)

    def rules(self):
        return {a.rule for a in self.alerts}

    def by_rule(self, rule):
        return [a for a in self.alerts if a.rule == rule]


def test_deauth_broadcast_is_critical():
    h = Harness()
    h.learn()
    h.feed(B.deauth(BSSID, C.BROADCAST, reason=7, source="02:de:ad:be:ef:01"))
    alerts = h.by_rule("deauth_flood")
    assert alerts
    assert alerts[-1].severity == "critical"
    assert alerts[-1].evidence["broadcast_destination"] is True


def test_deauth_flood_threshold():
    h = Harness()
    h.learn()
    for _ in range(9):
        h.feed(B.deauth(BSSID, "02:11:22:33:44:55", reason=1, source="02:de:ad:be:ef:02"))
    assert not h.by_rule("deauth_flood")
    h.feed(B.deauth(BSSID, "02:11:22:33:44:55", reason=1, source="02:de:ad:be:ef:02"))
    alerts = h.by_rule("deauth_flood")
    assert alerts and alerts[-1].severity == "high"
    assert alerts[-1].evidence["frame_count"] >= 10


def test_auth_flood_distinct_macs():
    h = Harness()
    h.learn()
    for i in range(10):
        h.feed(B.auth_frame(f"02:00:00:00:00:{i:02x}", BSSID))
    alerts = h.by_rule("auth_flood")
    assert alerts
    assert alerts[-1].severity == "high"
    assert alerts[-1].evidence["distinct_macs"] >= 10


def test_evil_twin_open_is_critical():
    h = Harness()
    h.learn(security="WPA2")
    h.feed(B.beacon("de:ad:be:ef:00:01", SSID, 6, "OPEN"))
    alerts = h.by_rule("evil_twin")
    assert alerts
    assert alerts[-1].severity == "critical"
    assert alerts[-1].evidence["security_downgrade"] is True


def test_evil_twin_wpa2_requires_persistence():
    h = Harness()
    h.learn(security="WPA2")
    h.feed(B.beacon("de:ad:be:ef:00:02", SSID, 6, "WPA2"))
    assert not h.by_rule("evil_twin")
    h.feed(B.beacon("de:ad:be:ef:00:02", SSID, 6, "WPA2"))
    alerts = h.by_rule("evil_twin")
    assert alerts and alerts[-1].severity == "high"


def test_beacon_flood():
    h = Harness()
    h.learn()
    for i in range(10):
        h.feed(B.beacon(f"02:aa:bb:cc:00:{i:02x}", SSID, 6, "WPA2"))
    alerts = h.by_rule("beacon_flood")
    assert alerts
    assert alerts[-1].severity == "medium"
    assert alerts[-1].evidence["count"] >= 10


def test_wps_attack():
    h = Harness()
    h.learn()
    for i in range(5):
        h.feed(B.probe_request(f"02:00:00:00:01:{i:02x}", SSID, 6, include_wps=True))
    alerts = h.by_rule("wps_attack")
    assert alerts
    assert alerts[-1].severity == "high"
    assert alerts[-1].evidence["distinct_macs"] >= 5


def test_handshake_capture_sequence():
    h = Harness()
    h.learn()
    for _ in range(5):
        h.feed(B.deauth(BSSID, "02:11:22:33:44:55", reason=7, source="02:de:ad:be:ef:03"))
    h.feed(B.eapol_m3(BSSID, "02:11:22:33:44:55"), dt=1.0)
    alerts = h.by_rule("handshake_capture")
    assert alerts
    assert alerts[-1].severity == "high"
    assert alerts[-1].evidence["eapol_message"] == 3


def test_pmkid_attempt_lone_m1_is_informational():
    h = Harness()
    h.learn()
    h.feed(B.eapol_m1_pmkid(BSSID, "02:11:22:33:44:55"))
    alerts = h.by_rule("pmkid_attempt")
    assert alerts
    assert alerts[-1].severity == "informational"
    assert alerts[-1].evidence["correlated"] is False
    assert alerts[-1].evidence["pmkid"] == "00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff"


def test_pmkid_after_deauth_is_medium():
    h = Harness()
    h.learn()
    h.feed(B.deauth(BSSID, C.BROADCAST, reason=7, source="02:de:ad:be:ef:10"))
    h.feed(B.eapol_m1_pmkid(BSSID, "02:11:22:33:44:55"), dt=1.0)
    alerts = h.by_rule("pmkid_attempt")
    assert alerts
    assert alerts[-1].severity == "medium"
    assert alerts[-1].evidence["correlated"] is True


def test_probe_flood():
    h = Harness()
    for i in range(50):
        h.feed(B.probe_request(f"02:00:01:{i:02x}:{i:02x}:01", SSID))
    alerts = h.by_rule("probe_flood")
    assert alerts
    assert alerts[-1].severity == "informational"


def test_channel_anomaly():
    h = Harness()
    h.learn(channel=6)
    h.feed(B.beacon(BSSID, SSID, 11, "WPA2"))
    alerts = h.by_rule("channel_anomaly")
    assert alerts
    assert alerts[-1].evidence["observed_channel"] == 11


def test_dedup_coalesces_alerts():
    h = Harness()
    h.learn()
    for _ in range(12):
        h.feed(B.deauth(BSSID, C.BROADCAST, reason=7, source="02:de:ad:be:ef:04"))
    open_alerts = [a for a in h.engine._open.values() if a.rule == "deauth_flood"]
    assert len(open_alerts) == 1
    assert open_alerts[0].count == 12


def test_muted_rule_suppresses():
    h = Harness(muted=["deauth_flood"])
    h.learn()
    h.feed(B.deauth(BSSID, C.BROADCAST, reason=7, source="02:de:ad:be:ef:05"))
    assert not h.by_rule("deauth_flood")


def test_simulated_alert_only_for_known_rule():
    h = Harness()
    alert = h.engine.simulate_alert("evil_twin")
    assert alert is not None
    assert alert.rule == "evil_twin"
    assert alert.evidence.get("demo") is True


# -- WPS correctness ---------------------------------------------------------

def test_eap_wsc_sequence_fires_wps():
    h = Harness()
    h.learn()
    for _ in range(3):
        h.feed(B.eapol_wsc(BSSID, "02:11:22:33:44:55"))
    alerts = h.by_rule("wps_attack")
    assert alerts
    assert alerts[-1].severity == "high"
    assert alerts[-1].attacker_mac == "02:11:22:33:44:55"
    assert alerts[-1].evidence["eap_wsc"] is True
    assert "eap_wsc_sequence" in alerts[-1].evidence["trigger"]
    assert not h.by_rule("pmkid_attempt")
    assert not h.by_rule("handshake_capture")


def test_single_eap_wsc_frame_does_not_fire():
    h = Harness()
    h.learn()
    h.feed(B.eapol_wsc(BSSID, "02:11:22:33:44:55"))
    assert not h.by_rule("wps_attack")


def test_ap_wps_beacon_alone_does_not_fire():
    h = Harness()
    h.learn()
    for _ in range(20):
        h.feed(B.beacon(BSSID, SSID, 6, "WPA2", include_wps=True), 0.1)
    for _ in range(5):
        h.feed(B.probe_response(BSSID, SSID, 6, "WPA2", include_wps=True), 0.1)
    assert not h.by_rule("wps_attack")


def test_single_mac_wps_burst_boundary():
    h = Harness()
    h.learn()
    mac = "02:00:00:00:0a:01"
    h.feed(B.probe_request(mac, SSID, 6, include_wps=True))
    h.feed(B.probe_request(mac, SSID, 6, include_wps=True))
    assert not h.by_rule("wps_attack")
    h.feed(B.probe_request(mac, SSID, 6, include_wps=True))
    alerts = h.by_rule("wps_attack")
    assert alerts
    assert alerts[-1].attacker_mac == mac
    assert "single_mac_burst" in alerts[-1].evidence["trigger"]
    assert alerts[-1].evidence["attempt_frames"] == 3


def test_wps_assoc_requests_fire_without_auth_flood():
    h = Harness()
    h.learn()
    mac = "02:00:00:00:0b:01"
    for _ in range(3):
        h.feed(B.assoc_request(mac, BSSID, SSID, include_wps=True))
    assert h.by_rule("wps_attack")
    assert not h.by_rule("auth_flood")


def test_wps_rate_across_macs():
    h = Harness()
    h.learn()
    for i in range(5):
        h.feed(B.probe_request(f"02:00:00:00:01:{i:02x}", SSID, 6, include_wps=True))
    alerts = h.by_rule("wps_attack")
    assert alerts
    assert "rate" in alerts[-1].evidence["trigger"]
    assert alerts[-1].evidence["distinct_macs"] >= 5


# -- deauth attribution ------------------------------------------------------

def test_deauth_source_bssid_is_spoofed():
    h = Harness()
    h.learn()
    h.feed(B.deauth(BSSID, C.BROADCAST, reason=7))       # source defaults to BSSID
    alerts = h.by_rule("deauth_flood")
    assert alerts
    assert alerts[-1].attacker_mac is None
    assert alerts[-1].evidence["spoofed_source"] is True
    assert alerts[-1].evidence["claimed_source"] == BSSID
    assert alerts[-1].victim_mac == "broadcast"
    assert alerts[-1].severity == "critical"


def test_deauth_known_client_source_is_spoofed():
    h = Harness()
    h.learn()
    client = "02:00:00:00:0c:01"
    h.feed(B.probe_request(client, SSID))                 # register as a client
    h.feed(B.deauth(BSSID, C.BROADCAST, reason=7, source=client))
    alerts = h.by_rule("deauth_flood")
    assert alerts
    assert alerts[-1].attacker_mac is None
    assert alerts[-1].evidence["spoofed_source"] is True
    assert alerts[-1].evidence["claimed_source"] == client


def test_deauth_external_source_is_attributed():
    h = Harness()
    h.learn()
    src = "02:de:ad:be:ef:20"
    h.feed(B.deauth(BSSID, C.BROADCAST, reason=7, source=src))
    alerts = h.by_rule("deauth_flood")
    assert alerts
    assert alerts[-1].attacker_mac == src
    assert alerts[-1].evidence["spoofed_source"] is False


def test_two_spoofed_sources_open_distinct_alerts():
    h = Harness()
    h.learn()
    client = "02:00:00:00:0d:01"
    h.feed(B.probe_request(client, SSID))                 # known client
    h.feed(B.deauth(BSSID, C.BROADCAST, reason=7))        # claimed = AP
    h.feed(B.deauth(BSSID, C.BROADCAST, reason=7, source=client))
    open_deauth = [a for a in h.engine._open.values() if a.rule == "deauth_flood"]
    assert len(open_deauth) == 2
    assert {a.evidence["claimed_source"] for a in open_deauth} == {BSSID, client}


# -- channel learning --------------------------------------------------------

def test_channel_learned_from_beacons():
    h = Harness()
    for _ in range(3):
        h.feed(B.beacon(BSSID, SSID, 10, "WPA2"), 0.2)
    assert h.engine.learned_channel == 10
    assert h.engine.target_channel == 10


def test_single_spoofed_beacon_does_not_retune():
    h = Harness()
    for _ in range(3):
        h.feed(B.beacon(BSSID, SSID, 10, "WPA2"), 0.2)
    assert h.engine.learned_channel == 10
    h.feed(B.beacon(BSSID, SSID, 6, "WPA2"), 0.2)
    assert h.engine.learned_channel == 10
    for _ in range(3):
        h.feed(B.beacon(BSSID, SSID, 6, "WPA2"), 0.2)
    assert h.engine.learned_channel == 6


# -- probe flood -------------------------------------------------------------

def test_probe_flood_single_source():
    h = Harness()
    mac = "02:00:00:00:0e:01"
    for _ in range(50):
        h.feed(B.probe_request(mac, SSID), 0.01)
    alerts = h.by_rule("probe_flood")
    assert alerts
    assert alerts[-1].evidence["frame_count"] >= 50
    assert alerts[-1].evidence["distinct_macs"] == 1
