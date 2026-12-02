"""Detection rule catalogue (metadata shared by engine, API and UI)."""
from __future__ import annotations

RULES = {
    "deauth_flood": {
        "title": "Deauthentication flood",
        "severity": "high",
        "confidence": 0.9,
        "description": "Burst of deauthentication / disassociation frames targeting the monitored AP.",
        "recommended": "Treat as active disruption. Check the attacker MAC in the Response Center, "
                       "enable PMF on the AP if supported, and watch for a following handshake capture.",
    },
    "auth_flood": {
        "title": "Authentication / association flood",
        "severity": "high",
        "confidence": 0.82,
        "description": "Many authentication or association requests toward the AP, often from randomized MACs.",
        "recommended": "Rate-limit management frames on the AP, identify the source radio, and verify "
                       "whether a client device is stuck in a retry loop.",
    },
    "evil_twin": {
        "title": "Evil twin / rogue BSSID",
        "severity": "high",
        "confidence": 0.88,
        "description": "A BSSID advertising the target SSID outside the learned legitimate set.",
        "recommended": "Do not connect. Locate the rogue radio, block its BSSID, and confirm the "
                       "legitimate AP's channel and security baseline.",
    },
    "beacon_flood": {
        "title": "Beacon flood",
        "severity": "medium",
        "confidence": 0.75,
        "description": "Many distinct BSSIDs advertising the target SSID in a short window.",
        "recommended": "This is usually a local flood tool. Survey the area, then block offending "
                       "BSSIDs at the client/AP level; avoid auto-connecting to the SSID.",
    },
    "wps_attack": {
        "title": "WPS attack attempt",
        "severity": "high",
        "confidence": 0.8,
        "description": "WPS information elements or EAP-WSC exchanges from multiple clients toward the AP.",
        "recommended": "Disable WPS on the AP immediately. Re-check the WPS PIN state and firmware.",
    },
    "handshake_capture": {
        "title": "Handshake capture sequence",
        "severity": "high",
        "confidence": 0.86,
        "description": "A deauthentication burst followed by EAPOL-Key frames within the capture window.",
        "recommended": "Assume a WPA handshake was captured. Rotate the Wi-Fi passphrase and audit "
                       "connected clients for unusual behaviour.",
    },
    "pmkid_attempt": {
        "title": "PMKID capture attempt",
        "severity": "medium",
        "confidence": 0.78,
        "description": "EAPOL-Key message 1 carrying a PMKID key data encapsulation.",
        "recommended": "PMKID capture allows offline password guessing. Use a long unique passphrase, "
                       "disable WPS, and consider WPA3/SAE where supported.",
    },
    "probe_flood": {
        "title": "Probe request flood",
        "severity": "informational",
        "confidence": 0.6,
        "description": "Many probe requests for the target SSID or wildcard probes from distinct MACs.",
        "recommended": "Informational. Usually a scanning client, wardriving tool, or a busy venue. "
                       "Monitor for escalation; no blocking required.",
    },
    "channel_anomaly": {
        "title": "Channel anomaly",
        "severity": "low",
        "confidence": 0.7,
        "description": "The learned target BSSID was observed operating on a different channel.",
        "recommended": "Check for channel-switch announcements, DFS events, or a spoofed BSSID. "
                       "Re-baseline only after confirming the AP's configuration.",
    },
}


def rule_meta(rule_id: str) -> dict:
    meta = RULES.get(rule_id, {})
    return {
        "id": rule_id,
        "title": meta.get("title", rule_id.replace("_", " ").title()),
        "severity": meta.get("severity", "medium"),
        "confidence": meta.get("confidence", 0.7),
        "description": meta.get("description", ""),
        "recommended": meta.get("recommended", ""),
    }
