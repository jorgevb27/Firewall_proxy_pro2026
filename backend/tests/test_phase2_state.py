import pytest
from pydantic import ValidationError

from fwpro.state.models import DesiredState, Schedule, normalize_domain
from fwpro.state.validation import collect_errors
from tests.factories import phase2_overrides, phase2_state, sample_state, sample_state_dict


def errors_for(**overrides):
    return "\n".join(collect_errors(DesiredState.model_validate(sample_state_dict(**{**phase2_overrides(), **overrides}))))


def test_phase2_sample_is_valid():
    assert collect_errors(phase2_state()) == []


@pytest.mark.parametrize("raw,expected", [
    ("WWW.Example.COM.", "www.example.com"), ("*.example.com", "example.com"), (".example.com", "example.com"),
])
def test_domain_normalization(raw, expected):
    assert normalize_domain(raw) == expected


@pytest.mark.parametrize("raw", ["exa mple.com", "example", "-bad.com", 'x".com', "a..b.com", "http://x.com"])
def test_invalid_domains(raw):
    with pytest.raises(ValueError):
        normalize_domain(raw)


def test_schedule_cannot_cross_midnight():
    with pytest.raises(ValidationError):
        Schedule(name="noche", days=["Monday"], start="22:00", end="06:00")


def test_unknown_references_reported():
    data = phase2_overrides()
    data["proxy_rules"][1]["src_groups"] = ["no-existe"]
    data["proxy_rules"][1]["schedule"] = "nunca"
    data["dns"]["blocked_domain_lists"] = ["fantasma"]
    text = errors_for(**data)
    assert "unknown address group no-existe" in text
    assert "unknown schedule nunca" in text
    assert "DNS settings: unknown domain list fantasma" in text


def test_firewall_rule_cannot_use_domain_only_application():
    data = phase2_overrides()
    data["firewall_rules"][-1]["applications"] = ["youtube"]
    assert "has only domain signatures" in errors_for(**data)


def test_application_rule_excludes_ports():
    data = phase2_overrides()
    data["firewall_rules"][-1].update({"protocol": "tcp", "dst_ports": ["80"]})
    with pytest.raises(ValidationError):
        DesiredState.model_validate(sample_state_dict(**data))


def test_nft_identifier_collision():
    data = phase2_overrides()
    data["address_groups"].append({"name": "a-b"})
    data["address_groups"].append({"name": "a_b"})
    assert "collide" in errors_for(**data)


def test_vlan_must_be_declared_interface():
    data = phase2_overrides()
    data["vlans"].append({"vlan_id": 40, "parent": "trunk0", "name": "lan.40"})
    assert "must also be declared in interfaces" in errors_for(**data)


def test_dns_redirect_requires_lan_dns():
    data = phase2_overrides()
    data["firewall"] = {**data["firewall"], "allow_lan_dns": False, "enforce_internal_dns": False}
    assert "redirect_lan_dns requires" in errors_for(**data)


def test_proxy_port_collision_with_management():
    data = phase2_overrides()
    data["proxy"] = {"enabled": True, "explicit_port": 8000}
    assert "collide with management ports" in errors_for(**data)


def test_group_addresses_resolve_device_ips():
    s = phase2_state()
    assert s.group_addresses("ventas") == ["192.168.10.64/26", "192.168.10.21/32"]


def test_phase1_state_json_still_loads():
    """States stored by phase 1 (schema_version 1, no phase 2 keys) must stay loadable for rollback."""
    data = sample_state_dict(schema_version=1)
    state = DesiredState.model_validate(data)
    assert state.proxy.enabled is False and state.vlans == []


def test_group_with_a_device_inside_its_network_has_no_overlaps():
    state = sample_state(address_groups=[{"name": "g", "networks": ["192.168.10.70/32", "192.168.10.0/26", "192.168.10.64/26"],
                                          "device_macs": ["aa:bb:cc:00:00:01"]}])
    assert state.group_addresses("g") == ["192.168.10.0/26", "192.168.10.64/26"]
