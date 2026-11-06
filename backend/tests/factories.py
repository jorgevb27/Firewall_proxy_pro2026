"""A realistic 3-WAN / 3-LAN state used across tests (mirrors the network in foto.png)."""

from __future__ import annotations

from typing import Any

from fwpro.state.models import DesiredState


def sample_state_dict(**overrides: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "version": 7,
        "interfaces": [
            {"name": "wan1", "role": "wan"},
            {"name": "wan2", "role": "wan"},
            {"name": "wan3", "role": "wan"},
            {"name": "lan.10", "role": "lan", "description": "Usuarios"},
            {"name": "lan.20", "role": "dmz", "description": "Servidores"},
            {"name": "lan.30", "role": "lan", "description": "WiFi"},
        ],
        "lans": [
            {"name": "usuarios", "interface": "lan.10", "network": "192.168.10.0/24", "gateway": "192.168.10.1", "vlan_id": 10},
            {"name": "servidores", "interface": "lan.20", "network": "192.168.20.0/24", "gateway": "192.168.20.1", "vlan_id": 20},
            {"name": "wifi", "interface": "lan.30", "network": "192.168.30.0/24", "gateway": "192.168.30.1", "vlan_id": 30},
        ],
        "wans": [
            {"id": 1, "name": "principal", "interface": "wan1", "gateway": "203.0.113.1", "address": "203.0.113.10/24", "priority": 1, "weight": 5},
            {"id": 2, "name": "secundaria", "interface": "wan2", "gateway": "198.51.100.1", "priority": 2, "weight": 3},
            {"id": 3, "name": "respaldo", "interface": "wan3", "gateway": "192.0.2.1", "priority": 3, "weight": 2},
        ],
        "multiwan": {"mode": "failover", "failback": "auto", "failback_delay_s": 30},
        "static_routes": [{"destination": "10.50.0.0/16", "gateway": "192.168.20.254", "metric": 50}],
        "pbr_rules": [
            {"id": 1, "order": 10, "in_interface": "lan.30", "wan_id": 3, "comment": "WiFi por WAN3"},
            {"id": 2, "order": 20, "src": "192.168.10.0/26", "protocol": "tcp", "dst_ports": ["5055", "5000-5150"], "wan_id": 1, "fallback": False, "comment": "Traccar"},
        ],
        "nat_rules": [
            {"id": 1, "type": "masquerade", "wan_id": 1},
            {"id": 2, "type": "masquerade", "wan_id": 2},
            {"id": 3, "type": "masquerade", "wan_id": 3},
            {"id": 4, "type": "dnat", "wan_id": 1, "protocol": "tcp", "dst_ports": ["443"], "to_address": "192.168.20.10", "to_port": 443, "reflection": True, "comment": "Web"},
            {"id": 5, "type": "one_to_one", "wan_id": 1, "dst": "203.0.113.20/32", "to_address": "192.168.20.11"},
        ],
        "firewall_rules": [
            {"id": 1, "chain": "forward", "order": 10, "in_interface": "lan.10", "out_interface": "lan.20", "protocol": "tcp", "dst_ports": ["445", "3389"], "action": "accept", "comment": "Usuarios a servidores"},
            {"id": 2, "chain": "forward", "order": 20, "src": "192.168.30.0/24", "dst": "192.168.20.0/24", "action": "reject", "log": True},
            {"id": 3, "chain": "forward", "order": 30, "out_interface": "wan1", "protocol": "udp", "dst_ports": ["443"], "action": "drop", "comment": "Bloquear QUIC"},
            {"id": 4, "chain": "input", "order": 10, "src": "192.168.10.50/32", "protocol": "tcp", "dst_ports": ["161"], "action": "log"},
        ],
        "devices": [
            {"mac": "AA-BB-CC-00-00-01", "ip": "192.168.10.21", "hostname": "PC-VENTAS-01", "status": "authorized"},
            {"mac": "aa:bb:cc:00:00:02", "ip": "192.168.10.22", "hostname": "PC-CONT-03", "status": "quarantined"},
            {"mac": "aabbcc000003", "ip": "192.168.10.23", "status": "blocked"},
            {"mac": "aa:bb:cc:00:00:04", "status": "unknown"},
        ],
        "firewall": {
            "management_cidrs": ["192.168.10.0/28", "10.99.0.0/16"],
            "enforce_internal_dns": True,
            "internal_dns_servers": ["192.168.20.53"],
            "quarantine_allowed": ["192.168.20.53/32", "192.168.20.100/32"],
        },
    }
    data.update(overrides)
    return data


def sample_state(**overrides: Any) -> DesiredState:
    return DesiredState.model_validate(sample_state_dict(**overrides))


def phase2_overrides() -> dict[str, Any]:
    """VLANs, ACL objects, applications, proxy and DNS on top of the sample network."""
    from fwpro.applications.catalog import BUILTIN

    base = sample_state_dict()
    return {
        "vlans": [
            {"vlan_id": 10, "parent": "trunk0", "name": "lan.10"},
            {"vlan_id": 20, "parent": "trunk0", "name": "lan.20"},
            {"vlan_id": 30, "parent": "trunk0", "name": "lan.30"},
        ],
        "address_groups": [
            {"name": "ventas", "networks": ["192.168.10.64/26"], "device_macs": ["aa:bb:cc:00:00:01"]},
            {"name": "gerencia", "networks": ["192.168.10.128/28"]},
        ],
        "schedules": [{"name": "laboral", "days": ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday"], "start": "08:00", "end": "18:00"}],
        "domain_lists": [
            {"name": "redes-sociales", "domains": ["facebook.com", "www.facebook.com", "instagram.com", "tiktok.com"]},
            {"name": "malware", "domains": ["evil.example", "bad.example"]},
            {"name": "permitidos", "domains": ["empresa.com"]},
        ],
        "applications": [a.model_dump(mode="json") for a in BUILTIN],
        "proxy_rules": [
            {"id": 1, "order": 10, "domain_lists": ["permitidos"], "action": "allow", "comment": "Sitios corporativos"},
            {"id": 2, "order": 20, "src_groups": ["ventas"], "schedule": "laboral", "domain_lists": ["redes-sociales"], "applications": ["youtube"], "action": "deny", "comment": "Ventas sin redes en horario"},
            {"id": 3, "order": 30, "domains": ["blocked.test"], "action": "deny"},
        ],
        "proxy": {"enabled": True, "https_sni_filter": True},
        "dns": {"enabled": True, "upstream": ["1.1.1.1"], "blocked_domain_lists": ["malware"], "blocked_applications": ["tiktok"],
                "local_records": [{"name": "nas.empresa.lan", "address": "192.168.20.5"}]},
        "firewall": {**base["firewall"], "block_quic": True, "block_doh_resolvers": True},
        "firewall_rules": base["firewall_rules"] + [
            {"id": 10, "chain": "forward", "order": 40, "src_group": "ventas", "schedule": "laboral", "applications": ["anydesk", "telegram"], "action": "drop", "comment": "Sin AnyDesk ni Telegram"},
        ],
    }


def phase2_state(**overrides: Any) -> DesiredState:
    return sample_state(**{**phase2_overrides(), **overrides})


# phase 8: an HA pair on the sample network (LAN gateways and WAN1 as virtual IPs)
HA = {
    "enabled": True, "sync_interface": "ha0", "primary_sync": "10.255.255.1/30", "secondary_sync": "10.255.255.2/30",
    "lan_addresses": [
        {"lan": "usuarios", "primary": "192.168.10.2", "secondary": "192.168.10.3"},
        {"lan": "servidores", "primary": "192.168.20.2", "secondary": "192.168.20.3"},
        {"lan": "wifi", "primary": "192.168.30.2", "secondary": "192.168.30.3"},
    ],
    "wan_vips": [{"wan_id": 1, "vip": "203.0.113.10/24", "primary": "203.0.113.11/24", "secondary": "203.0.113.12/24"}],
}


def ha_state(**ha) -> DesiredState:
    d = sample_state_dict()
    d["interfaces"] = d["interfaces"] + [{"name": "ha0", "role": "mgmt"}]
    d["ha"] = {**HA, **ha}
    return DesiredState.model_validate(d)
