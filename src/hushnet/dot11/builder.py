"""Wire-format builders for synthetic 802.11 frames (tests + demo mode only).

Nothing here transmits: builders return bytes that are fed to the local parser
and detection engine. Hex literals are standard 802.11 / 802.1X layouts.
"""
from __future__ import annotations

import struct
from typing import Iterable, Optional

from . import constants as C

RSN_IE_WPA2 = bytes.fromhex("30140100000fac040100000fac040100000fac020000")
RSN_IE_WPA3 = bytes.fromhex("30180100000fac040100000fac040200000fac0800000fac0800c0")
WPA_IE = bytes.fromhex("dd160050f20101000050f20201000050f20201000050f202")
WPS_IE = bytes.fromhex("dd0a0050f204104a00011010440001")


# -- small builders ----------------------------------------------------------
def ie(tag: int, body: bytes) -> bytes:
    return bytes([tag, len(body)]) + body


def ssid_ie(ssid: str) -> bytes:
    raw = ssid.encode("utf-8", "ignore")[:32]
    return ie(0, raw)


def ds_ie(channel: int) -> bytes:
    return ie(3, bytes([channel & 0xFF]))


def rates_ie() -> bytes:
    return ie(1, bytes([0x82, 0x84, 0x8B, 0x96, 0x0C, 0x12, 0x18, 0x24]))


def ext_rates_ie() -> bytes:
    return ie(50, bytes([0x30, 0x48, 0x60, 0x6C]))


def mac_bytes(mac: str) -> bytes:
    return C.str_to_mac(mac)


def mac_header(fc1: int, addr1: str, addr2: str, addr3: str,
               subtype: int = 0, ftype: int = C.TYPE_MGMT) -> bytes:
    fc0 = ((subtype & 0x0F) << 4) | ((ftype & 0x03) << 2)
    return bytes([fc0, fc1]) + struct.pack("<H", 0) + mac_bytes(addr1) + \
        mac_bytes(addr2) + mac_bytes(addr3) + b"\x00\x00"


def beacon(bssid: str, ssid: str, channel: int = 6, security: str = "WPA2",
           rsn_ie: bytes = RSN_IE_WPA2, include_wps: bool = False) -> bytes:
    """Beacon / probe-response body (fixed 12 bytes + IEs)."""
    privacy = 0x0010 if security.upper() not in ("OPEN", "NONE", "") else 0
    capability = 0x0001 | privacy
    body = struct.pack("<QHH", 0, 100, capability) + ssid_ie(ssid) + \
        rates_ie() + ds_ie(channel) + ext_rates_ie()
    if security.upper().startswith("WPA3"):
        body += rsn_ie if rsn_ie != RSN_IE_WPA2 else RSN_IE_WPA3
    elif security.upper().startswith("WPA2"):
        body += rsn_ie
    elif security.upper().startswith("WPA"):
        body += WPA_IE
    if include_wps:
        body += WPS_IE
    return mac_header(0x00, C.BROADCAST, bssid, bssid, subtype=C.SUBTYPE_BEACON) + body


def probe_response(bssid: str, ssid: str, channel: int = 6,
                   security: str = "WPA2", include_wps: bool = False) -> bytes:
    frame = beacon(bssid, ssid, channel, security, include_wps=include_wps)
    # Rewrite frame-control subtype 8 -> 5; body layout is identical.
    return bytes([(frame[0] & 0x0F) | (C.SUBTYPE_PROBE_RESP << 4)]) + frame[1:]


def probe_request(client: str, ssid: Optional[str] = "", channel: int = 6,
                  include_wps: bool = False) -> bytes:
    body = ssid_ie(ssid or "")
    if include_wps:
        body += WPS_IE
    else:
        body += rates_ie() + ext_rates_ie()
    return mac_header(0x00, C.BROADCAST, client, C.BROADCAST,
                      subtype=C.SUBTYPE_PROBE_REQ) + body


def auth_frame(client: str, bssid: str, algorithm: int = 0, seq: int = 1,
               status: int = 0) -> bytes:
    body = struct.pack("<HHH", algorithm, seq, status)
    return mac_header(0x00, bssid, client, bssid, subtype=C.SUBTYPE_AUTH) + body


def assoc_request(client: str, bssid: str, ssid: str, channel: int = 6,
                  include_wps: bool = False) -> bytes:
    body = struct.pack("<HH", 0x0011, 10) + ssid_ie(ssid) + rates_ie() + \
        ds_ie(channel) + RSN_IE_WPA2
    if include_wps:
        body += WPS_IE
    return mac_header(0x00, bssid, client, bssid, subtype=C.SUBTYPE_ASSOC_REQ) + body


def deauth(bssid: str, client: str = C.BROADCAST, reason: int = 7,
           source: Optional[str] = None) -> bytes:
    src = source or bssid
    dest = client
    # AP -> client: addr1=dest addr2=bssid addr3=bssid, from-DS normally 0 for mgmt.
    return mac_header(0x00, dest, src, bssid, subtype=C.SUBTYPE_DEAUTH) + \
        struct.pack("<H", reason)


def disassoc(bssid: str, client: str = C.BROADCAST, reason: int = 8,
             source: Optional[str] = None) -> bytes:
    src = source or bssid
    return mac_header(0x00, client, src, bssid, subtype=C.SUBTYPE_DISASSOC) + \
        struct.pack("<H", reason)


# -- EAPOL -------------------------------------------------------------------
def eapol_key_frame(bssid: str, client: str, *, key_info: int = 0x008A,
                    replay: int = 1, nonce: Optional[bytes] = None,
                    key_data: bytes = b"", from_ap: bool = True) -> bytes:
    nonce = nonce or bytes(range(32))
    body = (
        bytes([2])                                # descriptor type: RSN
        + struct.pack(">H", key_info)
        + struct.pack(">H", 16)                   # key length
        + struct.pack(">Q", replay)               # replay counter
        + nonce
        + bytes(16)                               # key IV
        + bytes(8)                                # key RSC
        + bytes(8)                                # key ID
        + bytes(16)                               # MIC
        + struct.pack(">H", len(key_data))
        + key_data
    )
    payload = bytes([2, 3]) + struct.pack(">H", len(body)) + body
    llc = bytes.fromhex("aaaa03000000888e") + payload
    if from_ap:
        hdr = mac_header(0x02, client, bssid, bssid, subtype=0, ftype=C.TYPE_DATA)
    else:
        hdr = mac_header(0x01, bssid, client, bssid, subtype=0, ftype=C.TYPE_DATA)
    return hdr + llc


def pmkid_kde(pmkid: bytes) -> bytes:
    return bytes.fromhex("dd14") + bytes.fromhex("000fac04") + pmkid


def eapol_m1_pmkid(bssid: str, client: str, pmkid: Optional[bytes] = None) -> bytes:
    pmkid = pmkid or bytes.fromhex("00112233445566778899aabbccddeeff")
    key_data = pmkid_kde(pmkid)
    return eapol_key_frame(bssid, client, key_info=0x008A, key_data=key_data)


def eapol_m2(bssid: str, client: str) -> bytes:
    return eapol_key_frame(bssid, client, key_info=0x010A, replay=1, from_ap=False)


def eapol_m3(bssid: str, client: str) -> bytes:
    return eapol_key_frame(bssid, client, key_info=0x13CA, replay=2)


def eapol_wsc(bssid: str, client: str) -> bytes:
    # EAPOL-EAP: version 2, type 0, length 12. EAP Expanded type (0xFE) with the
    # WSC vendor-id 00:50:f2 and vendor-type 00:00:00:04.
    eap = bytes([2, 1, 0, 12, 0xFE, 0x00, 0x50, 0xF2, 0x00, 0x00, 0x00, 0x04])
    payload = bytes([2, 0]) + struct.pack(">H", len(eap)) + eap
    llc = bytes.fromhex("aaaa03000000888e") + payload
    hdr = mac_header(0x01, bssid, client, bssid, ftype=C.TYPE_DATA)
    return hdr + llc


# -- misc --------------------------------------------------------------------
def random_mac(prefix: str = "02") -> str:
    import random
    return ":".join([prefix] + [f"{random.randint(0, 255):02x}" for _ in range(5)])


def locally_administered(mac: str) -> bool:
    return C.is_locally_administered(mac)


def iter_bytes(frames: Iterable[bytes]):  # pragma: no cover - convenience
    yield from frames
