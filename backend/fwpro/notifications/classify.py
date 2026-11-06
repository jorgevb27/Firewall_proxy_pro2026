"""Map events to notification categories (spec §39) and to the key used for deduplication."""

from __future__ import annotations

import re

from fwpro.core.events import Event
from fwpro.notifications.models import Category

# Suricata signatures for tunnels/VPNs (ET POLICY/ET INFO OpenVPN, WireGuard, Tor, IPsec...). VPN
# detection is therefore as good as the enabled rule set: an unknown or obfuscated VPN is not seen.
_VPN = re.compile(r"\b(vpn|openvpn|wireguard|tor\b|ipsec|ikev2|l2tp|pptp|softether|tailscale|zerotier|psiphon|ultrasurf)", re.I)

_EXACT = {
    "file.malware": Category.MALWARE,
    "sandbox.malicious": Category.MALWARE,
    "security.ransomware_suspected": Category.RANSOMWARE,
    "file.suspicious": Category.SUSPICIOUS_FILE,
    "file.blocked": Category.SUSPICIOUS_FILE,
    "security.device_isolated": Category.ISOLATED,
    "wan.down": Category.WAN_DOWN,
    "wan.reapply_failed": Category.WAN_DOWN,
    "wan.failover": Category.FAILOVER,
    "wan.failback": Category.FAILOVER,
    "wan.up": Category.FAILOVER,
    "ha.master": Category.FAILOVER,  # HA node failover (phase 8)
    "ha.split": Category.FAILOVER,
    "device.unknown": Category.UNKNOWN_DEVICE,
    "device.spoofing_suspected": Category.UNKNOWN_DEVICE,
    "device.ip_conflict": Category.UNKNOWN_DEVICE,
    "security.port_scan": Category.PORT_SCAN,
    "security.lateral_movement": Category.PORT_SCAN,
    "config.failed": Category.SYSTEM,
    "config.drift": Category.SYSTEM,
    "config.auto_reverted": Category.SYSTEM,
    "auth.locked": Category.SYSTEM,
    "antivirus.unavailable": Category.SYSTEM,
    "antivirus.signatures_outdated": Category.SYSTEM,
    "ids.rules_outdated": Category.SYSTEM,
    "ids.rules_update_failed": Category.SYSTEM,
    "sandbox.failed": Category.SYSTEM,
}


def event_ip(event: Event) -> str | None:
    """Agent events carry the device IP in metadata; API events in the column."""
    return event.ip or event.metadata.get("ip")


def classify(event: Event) -> Category | None:
    """None = not notified outside the dashboard (configuration applied, logins, IP changes...)."""
    if event.type in ("ids.alert", "ids.alert_summary", "ioc.hit"):
        if _VPN.search(event.description):
            return Category.VPN
        return Category.IPS if event.metadata.get("ids_action") == "blocked" else Category.IDS
    if (cat := _EXACT.get(event.type)) is not None:
        return cat
    if event.type.startswith("service.") or event.type.startswith("system."):
        return Category.SYSTEM
    return None


def group_key(event: Event) -> str:
    """Repeats with the same key during the cooldown are summarised instead of sent."""
    m = event.metadata
    subject = event_ip(event) or event.device or m.get("wan_id") or ""
    detail = m.get("sid") or m.get("sha256") or ""
    return f"{event.type}|{subject}|{detail}"


def event_weight(event: Event) -> int:
    """How many occurrences an event stands for (summaries already aggregate several)."""
    n = event.metadata.get("count")
    return n if isinstance(n, int) and n > 0 else 1
