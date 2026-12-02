"""802.11 constants, MAC helpers and a tiny OUI vendor table.

Deliberately dependency-free: this package only needs stdlib.
"""
from __future__ import annotations

import struct

BROADCAST = "ff:ff:ff:ff:ff:ff"

TYPE_MGMT = 0
TYPE_CTRL = 1
TYPE_DATA = 2

SUBTYPE_ASSOC_REQ = 0
SUBTYPE_ASSOC_RESP = 1
SUBTYPE_REASSOC_REQ = 2
SUBTYPE_REASSOC_RESP = 3
SUBTYPE_PROBE_REQ = 4
SUBTYPE_PROBE_RESP = 5
SUBTYPE_BEACON = 8
SUBTYPE_DISASSOC = 10
SUBTYPE_AUTH = 11
SUBTYPE_DEAUTH = 12

MGMT_NAMES = {
    0: "assoc_req", 1: "assoc_resp", 2: "reassoc_req", 3: "reassoc_resp",
    4: "probe_req", 5: "probe_resp", 8: "beacon", 9: "atim",
    10: "disassoc", 11: "auth", 12: "deauth", 13: "action",
}
CTRL_NAMES = {
    4: "rts", 5: "cts", 8: "bar", 9: "ba", 10: "ps_poll",
    11: "rts", 12: "cts", 13: "ack", 14: "cf_end",
}
DATA_NAMES = {
    0: "data", 1: "data_cf_ack", 4: "null", 8: "qos_data", 12: "qos_null",
}

# IEEE 802.11 reason codes (subset that matters for defensive context).
REASON_CODES = {
    1: "Unspecified",
    2: "Previous authentication no longer valid",
    3: "Deauthenticated because sending STA is leaving",
    4: "Disassociated due to inactivity",
    5: "Disassociated because AP unable to handle all STAs",
    6: "Class 2 frame received from nonauthenticated STA",
    7: "Class 3 frame received from nonassociated STA",
    8: "Disassociated because sending STA is leaving",
    9: "STA requesting association before authentication",
    10: "Disassociated because power capability unacceptable",
    11: "Disassociated because supported channels unacceptable",
    12: "Disassociated because BSS transition management",
    13: "Invalid information element",
    14: "MIC failure",
    15: "4-Way Handshake timeout",
    16: "Group key handshake timeout",
    17: "4-Way Handshake IE different",
    18: "Invalid group cipher",
    19: "Invalid pairwise cipher",
    20: "Invalid AKMP",
    21: "Unsupported RSN IE version",
    22: "Invalid RSN IE capabilities",
    23: "IEEE 802.1X authentication failed",
    24: "Cipher suite rejected by security policy",
    25: "TDLS teardown",
    26: "STA leaving IBSS",
    27: "STA leaving IBSS (non-AP)",
    28: "Low RSSI",
    29: "Channel switch",
    30: "BSS transition management",
    31: "Refused due to insufficient bandwidth",
    32: "Refused due to poor channel conditions",
    33: "Refused, unsupported QoS",
    34: "Association rejected, RSN required",
    35: "Refused, BSS transition management",
    36: "Refused, BSS not found",
    37: "Refused, channel not supported",
    38: "Refused, BSS unavailable",
    39: "Refused, invalid cipher",
    40: "Refused, invalid AKM",
    45: "Refused, BSS transition management",
    46: "Refused, MFP required",
}


def mac_to_str(raw: bytes) -> str:
    return ":".join(f"{b:02x}" for b in raw)


def str_to_mac(mac: str) -> bytes:
    return bytes.fromhex(mac.replace(":", "").replace("-", ""))


def is_broadcast(mac: str | None) -> bool:
    return mac == BROADCAST or mac == "ff:ff:ff:ff:ff:ff"


def is_multicast(mac: str | None) -> bool:
    if not mac:
        return False
    try:
        return bool(int(mac.split(":")[0], 16) & 1)
    except (ValueError, IndexError):
        return False


def is_locally_administered(mac: str | None) -> bool:
    """True when the U/L bit is set (randomized / virtual interface)."""
    if not mac:
        return False
    try:
        return bool(int(mac.split(":")[0], 16) & 0x02)
    except (ValueError, IndexError):
        return False


def oui(mac: str | None) -> str:
    if not mac:
        return ""
    return ":".join(mac.split(":")[:3]).upper()


# A small, intentionally static vendor table. No network lookups.
OUI_VENDORS = {
    "00:1A:2B": "LG Electronics",
    "A4:83:E7": "Apple, Inc.",
    "F0:18:98": "Apple, Inc.",
    "48:A6:B8": "Sonos, Inc.",
    "7C:0A:3F": "Samsung Electronics",
    "D8:07:B6": "TP-Link",
    "00:0C:43": "Ralink",
    "00:1D:0F": "TP-Link",
    "B0:BE:76": "TP-Link",
    "F4:F2:6D": "TP-Link",
    "00:50:F2": "Microsoft (WPS/WPA)",
    "00:0F:AC": "IEEE 802.11",
    "00:11:22": "Cisco Systems",
    "3C:5A:B4": "Google, Inc.",
    "DC:A6:32": "Raspberry Pi Foundation",
    "00:1B:63": "Apple, Inc.",
    "AC:DE:48": "Private / randomized",
    "02:00:00": "Locally administered",
}


def vendor_for(mac: str | None) -> str:
    if not mac:
        return "Unknown"
    if is_locally_administered(mac):
        return "Locally administered (randomized)"
    return OUI_VENDORS.get(oui(mac), f"OUI {oui(mac)}")


# RSN / WPA suites -----------------------------------------------------------
AKM_NAMES = {
    1: "802.1X",
    2: "PSK",
    3: "FT-802.1X",
    4: "FT-PSK",
    5: "802.1X-SHA256",
    6: "PSK-SHA256",
    7: "TDLS",
    8: "SAE",
    9: "FT-SAE",
    11: "802.1X-SUITE-B-192",
    18: "OWE",
}
CIPHER_NAMES = {
    1: "WEP-40",
    2: "TKIP",
    4: "CCMP",
    5: "WEP-104",
    8: "GCMP",
    9: "GCMP-256",
    10: "CCMP-256",
}


def parse_suite(suite: bytes) -> tuple[str, int]:
    """4-byte suite selector -> (oui, type)."""
    if len(suite) < 4:
        return ("", 0)
    return (":".join(f"{b:02x}" for b in suite[:3]), suite[3])


def security_label(rsn: bool, wpa: bool, privacy: bool, akms: list[int]) -> str:
    if rsn:
        has_sae = any(a in (8, 9) for a in akms)
        has_psk = any(a in (2, 4, 6) for a in akms)
        has_owe = 18 in akms
        if has_sae and has_psk:
            return "WPA2/WPA3"
        if has_sae:
            return "WPA3"
        if has_owe:
            return "OWE"
        return "WPA2"
    if wpa:
        return "WPA"
    if privacy:
        return "WEP"
    return "OPEN"


def is_downgrade(security: str | None) -> bool:
    if not security:
        return False
    s = security.upper()
    return s.startswith("OPEN") or s.startswith("WEP")


def le16(buf: bytes, off: int) -> int:
    if off + 2 > len(buf):
        return 0
    return struct.unpack_from("<H", buf, off)[0]


def be16(buf: bytes, off: int) -> int:
    if off + 2 > len(buf):
        return 0
    return struct.unpack_from(">H", buf, off)[0]
