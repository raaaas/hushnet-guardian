"""Parser tests with synthetic frames (no radio, no pcap needed)."""
import time

from hushnet.dot11 import builder as B
from hushnet.dot11 import constants as C
from hushnet.dot11.parser import FrameParser


def parse(mpdu, rssi=-42, channel=6):
    return FrameParser.parse(mpdu, rssi, time.time(), channel)


def test_beacon_fields_and_ies():
    f = parse(B.beacon("aa:bb:cc:dd:ee:01", "MapleGuest-4d2f", 6, "WPA2"))
    assert f is not None
    assert f.type == "mgmt" and f.subtype == "beacon"
    assert f.bssid == "aa:bb:cc:dd:ee:01"
    assert f.ssid == "MapleGuest-4d2f"
    assert f.channel == 6
    assert f.security == "WPA2"
    assert f.rsn is True
    assert f.privacy is True
    assert f.is_beacon


def test_open_beacon_is_flagged_open():
    f = parse(B.beacon("de:ad:be:ef:00:01", "MapleGuest-4d2f", 6, "OPEN"))
    assert f.security == "OPEN"
    assert C.is_downgrade(f.security)


def test_wpa3_beacon():
    f = parse(B.beacon("aa:bb:cc:dd:ee:02", "Home", 11, "WPA3"))
    assert f.security == "WPA3"
    assert 8 in f.akms


def test_deauth_reason():
    f = parse(B.deauth("aa:bb:cc:dd:ee:01", C.BROADCAST, reason=7))
    assert f.subtype == "deauth"
    assert f.is_deauth_like
    assert f.reason == 7
    assert f.reason_text
    assert f.dest == C.BROADCAST


def test_disassoc_reason():
    f = parse(B.disassoc("aa:bb:cc:dd:ee:01", "02:11:22:33:44:55", reason=8))
    assert f.subtype == "disassoc"
    assert f.reason == 8


def test_probe_request_ssid_and_wps():
    f = parse(B.probe_request("02:00:00:00:00:01", "MapleGuest-4d2f"))
    assert f.is_probe_req
    assert f.ssid == "MapleGuest-4d2f"
    assert f.wps is False
    f2 = parse(B.probe_request("02:00:00:00:00:02", "MapleGuest-4d2f", include_wps=True))
    assert f2.wps is True


def test_assoc_request():
    f = parse(B.assoc_request("02:00:00:00:00:03", "aa:bb:cc:dd:ee:01", "MapleGuest-4d2f"))
    assert f.subtype == "assoc_req"
    assert f.ssid == "MapleGuest-4d2f"
    assert f.is_auth_like


def test_auth_frame():
    f = parse(B.auth_frame("02:00:00:00:00:04", "aa:bb:cc:dd:ee:01"))
    assert f.subtype == "auth"
    assert f.is_auth_like
    assert f.reason is None


def test_eapol_m1_pmkid():
    f = parse(B.eapol_m1_pmkid("aa:bb:cc:dd:ee:01", "02:11:22:33:44:55"))
    assert f.eapol is True
    assert f.eapol_type == 3
    assert f.eapol_msg == 1
    assert f.has_pmkid is True
    assert f.pmkid == "00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff"


def test_eapol_m2_m3_messages():
    m2 = parse(B.eapol_m2("aa:bb:cc:dd:ee:01", "02:11:22:33:44:55"))
    m3 = parse(B.eapol_m3("aa:bb:cc:dd:ee:01", "02:11:22:33:44:55"))
    assert m2.eapol_msg == 2
    assert m3.eapol_msg == 3


def test_eapol_wsc_flag():
    f = parse(B.eapol_wsc("aa:bb:cc:dd:ee:01", "02:11:22:33:44:55"))
    assert f.type == "data"
    assert f.eapol is True
    assert f.wps_eap is True
    # WSC is not a 4-way handshake or PMKID frame.
    assert f.eapol_msg is None
    assert f.has_pmkid is False


def _expanded_eap_frame(vendor: bytes) -> bytes:
    """EAPOL-EAP carrying an Expanded EAP frame for an arbitrary vendor-id."""
    eap = bytes([2, 1, 0, 12, 0xFE]) + vendor + bytes([0x00, 0x00, 0x00, 0x04])
    payload = bytes([2, 0]) + len(eap).to_bytes(2, "big") + eap
    llc = bytes.fromhex("aaaa03000000888e") + payload
    return B.mac_header(0x01, "aa:bb:cc:dd:ee:01", "02:11:22:33:44:55",
                        "aa:bb:cc:dd:ee:01", ftype=C.TYPE_DATA) + llc


def test_non_wsc_expanded_eap_not_flagged_as_wps():
    f = parse(_expanded_eap_frame(b"\x00\x0f\xac"))
    assert f.eapol is True
    assert f.wps_eap is False


def test_truncated_expanded_eap_not_flagged_as_wps():
    # 0xFE but only three vendor bytes: no complete WSC vendor-id/type.
    eap = bytes([2, 1, 0, 7, 0xFE, 0x00, 0x50, 0xF2])
    payload = bytes([2, 0]) + len(eap).to_bytes(2, "big") + eap
    llc = bytes.fromhex("aaaa03000000888e") + payload
    raw = B.mac_header(0x01, "aa:bb:cc:dd:ee:01", "02:11:22:33:44:55",
                       "aa:bb:cc:dd:ee:01", ftype=C.TYPE_DATA) + llc
    f = parse(raw)
    assert f.eapol is True
    assert f.wps_eap is False


def test_protected_data_frame_not_parsed_as_eapol():
    mpdu = bytearray(B.eapol_m1_pmkid("aa:bb:cc:dd:ee:01", "02:11:22:33:44:55"))
    mpdu[1] |= 0x40  # protected bit
    f = parse(bytes(mpdu))
    assert f.eapol is False
    assert f.has_pmkid is False


def test_garbage_rejected():
    assert FrameParser.parse(b"") is None
    assert FrameParser.parse(b"\x00") is None
    assert FrameParser.parse(b"\xff" * 8) is None


def test_control_frame_addresses():
    # RTS-like control frame: type=1 subtype=11, addr1 + addr2.
    raw = bytes([0xB4, 0x00]) + b"\x00\x00" + C.str_to_mac("aa:bb:cc:dd:ee:01") + \
        C.str_to_mac("02:11:22:33:44:55")
    f = FrameParser.parse(raw, -50, time.time(), 1)
    assert f is not None
    assert f.type == "ctrl"
    assert f.subtype == "rts"
    assert f.dest == "aa:bb:cc:dd:ee:01"
    assert f.source == "02:11:22:33:44:55"
