"""Large synthetic configurations for load tests (spec §67 phase 8, target ~300 devices).

`scale_state(factor)`: factor 1 = the target size of the spec; the benchmarks also run 4x to show
headroom. Every object is valid (the same validation as the API applies).
"""

from __future__ import annotations

from typing import Any

from fwpro.state.models import DesiredState
from tests.factories import phase2_overrides, sample_state_dict


def scale_dict(factor: int = 1, *, domains: int = 100_000, ioc_ips: int = 5_000, ids_mode: str = "ips") -> dict[str, Any]:
    base = sample_state_dict()
    over = phase2_overrides()
    n_lans = 4 * factor
    lans, ifaces, vlans = [], list(base["interfaces"]), list(over["vlans"])
    for i in range(n_lans):
        vid = 100 + i
        name = f"lan.{vid}"
        ifaces.append({"name": name, "role": "lan"})
        vlans.append({"vlan_id": vid, "parent": "trunk0", "name": name})
        lans.append({"name": f"piso{i}", "interface": name, "network": f"10.{vid // 256}.{vid % 256}.0/24",
                     "gateway": f"10.{vid // 256}.{vid % 256}.1", "vlan_id": vid})
    devices = []
    per_lan = 75  # 4 LANs x 75 = 300 devices at factor 1
    for li, lan in enumerate(lans):
        prefix = lan["network"].rsplit(".", 1)[0]
        for h in range(per_lan):
            n = li * per_lan + h
            devices.append({
                "mac": f"02:00:{(n >> 16) & 255:02x}:{(n >> 8) & 255:02x}:{n & 255:02x}:01", "ip": f"{prefix}.{10 + h}",
                "hostname": f"PC-{li:02d}-{h:03d}", "status": "authorized" if h % 25 else "quarantined",
                **({"down_kbps": 4096, "up_kbps": 1024} if h % 3 == 0 else {}),
            })
    rules = list(over["firewall_rules"])
    for i in range(250 * factor):
        lan = lans[i % n_lans]
        rules.append({"id": 1000 + i, "chain": "forward", "order": 100 + i, "in_interface": lan["interface"],
                      "dst": f"172.{16 + i % 16}.{i % 256}.0/24", "protocol": "tcp",
                      "dst_ports": [str(1024 + i % 50000)], "action": "accept" if i % 2 else "drop"})
    big_list = [f"site{i}.blocked-example.com" for i in range(domains * factor)]
    domain_lists = over["domain_lists"] + [{"name": "lista-negra", "domains": big_list}]
    iocs = [{"id": i + 1, "type": "ip", "value": f"{100 + i // 65536 % 100}.{i // 256 % 256}.{i % 256}.7", "action": "block"}
            for i in range(ioc_ips * factor)]
    iocs += [{"id": 900_000 + i, "type": "domain", "value": f"c2-{i}.ioc-example.net", "action": "block"} for i in range(500 * factor)]
    return {
        **base, **over,
        "interfaces": ifaces, "vlans": vlans, "lans": base["lans"] + lans, "devices": base["devices"] + devices,
        "firewall_rules": rules, "domain_lists": domain_lists, "iocs": iocs,
        "dns": {**over["dns"], "blocked_domain_lists": ["malware", "lista-negra"]},
        "proxy_rules": over["proxy_rules"] + [{"id": 50, "order": 50, "domain_lists": ["lista-negra"], "action": "deny"}],
        "security": {"ids_mode": ids_mode},
    }


def scale_state(factor: int = 1, **kw: Any) -> DesiredState:
    return DesiredState.model_validate(scale_dict(factor, **kw))
