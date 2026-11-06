"""Roles and permissions (spec §50, docs/ARCHITECTURE.md §7)."""

from __future__ import annotations

from enum import StrEnum


class Role(StrEnum):
    SUPERADMIN = "superadmin"
    ADMIN = "admin"
    NETWORK_ADMIN = "network_admin"
    SECURITY_ADMIN = "security_admin"
    AUDITOR = "auditor"
    MONITOR = "monitor"
    READ_ONLY = "read_only"


_READ = {"network:read", "firewall:read", "devices:read", "events:read", "security:read"}

PERMISSIONS: dict[Role, frozenset[str]] = {
    Role.SUPERADMIN: frozenset({"*"}),
    Role.ADMIN: frozenset(
        _READ
        | {"network:write", "firewall:write", "devices:write", "config:read", "config:apply", "audit:read",
           "security:write", "security:respond", "notifications:write"}
    ),
    Role.NETWORK_ADMIN: frozenset(_READ | {"network:write", "firewall:write", "devices:write", "config:read", "config:apply"}),
    # security:write = IDS/response settings (applied by an admin), security:respond = isolate/block/incidents
    # notifications:write = channels, anti-spam policy and report schedules (they send data outside)
    Role.SECURITY_ADMIN: frozenset(_READ | {"devices:write", "config:read", "security:write", "security:respond",
                                            "notifications:write"}),
    Role.AUDITOR: frozenset(_READ | {"config:read", "audit:read"}),
    Role.MONITOR: frozenset(_READ),
    Role.READ_ONLY: frozenset(_READ),
}


def has_permission(role: str, permission: str) -> bool:
    try:
        perms = PERMISSIONS[Role(role)]
    except ValueError:
        return False
    return "*" in perms or permission in perms
