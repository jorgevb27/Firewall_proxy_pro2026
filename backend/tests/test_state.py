import pytest
from pydantic import ValidationError

from fwpro.state.models import DesiredState, NatRule, normalize_mac
from fwpro.state.validation import collect_errors
from tests.factories import sample_state, sample_state_dict


def test_sample_state_is_valid():
    assert collect_errors(sample_state()) == []


@pytest.mark.parametrize("raw", ["AA-BB-CC-00-00-01", "aabbcc000001", "aa:bb:cc:00:00:01", " AA:BB:CC:00:00:01 "])
def test_mac_normalization(raw):
    assert normalize_mac(raw) == "aa:bb:cc:00:00:01"


@pytest.mark.parametrize("raw", ["aa:bb:cc:00:00", "zz:bb:cc:00:00:01", "aa:bb:cc:00:00:01:02"])
def test_invalid_mac(raw):
    with pytest.raises(ValueError):
        normalize_mac(raw)


@pytest.mark.parametrize(
    "name",
    ['eth0"; flush ruleset; "', "eth0 eth1", "a" * 16, "-eth0", "eth0\n"],
)
def test_interface_names_cannot_inject(name):
    data = sample_state_dict()
    data["interfaces"][0]["name"] = name
    with pytest.raises(ValidationError):
        DesiredState.model_validate(data)


def test_comment_cannot_inject_quotes():
    data = sample_state_dict()
    data["firewall_rules"][0]["comment"] = 'x" ; drop'
    with pytest.raises(ValidationError):
        DesiredState.model_validate(data)


def test_management_cidrs_required():
    data = sample_state_dict()
    data["firewall"]["management_cidrs"] = []
    with pytest.raises(ValidationError):
        DesiredState.model_validate(data)


def test_ports_require_l4_protocol():
    with pytest.raises(ValidationError):
        NatRule(id=1, type="dnat", wan_id=1, to_address="10.0.0.1", dst_ports=["80"])


def test_invalid_port_range():
    with pytest.raises(ValidationError):
        NatRule(id=1, type="dnat", wan_id=1, to_address="10.0.0.1", protocol="tcp", dst_ports=["90-80"])


def test_one_to_one_needs_public_32():
    with pytest.raises(ValidationError):
        NatRule(id=1, type="one_to_one", wan_id=1, to_address="10.0.0.1", dst="203.0.113.0/24")


def test_content_hash_ignores_version_and_timestamp():
    a = sample_state(version=1)
    b = sample_state(version=2)
    assert a.content_hash() == b.content_hash()
    c = sample_state(multiwan={"mode": "load_balance"})
    assert c.content_hash() != a.content_hash()


def test_semantic_errors_are_reported():
    data = sample_state_dict()
    data["wans"][1]["interface"] = "lan.10"  # not a WAN interface
    data["pbr_rules"][0]["wan_id"] = 99
    data["lans"][1]["network"] = "192.168.10.0/23"
    data["lans"][1]["gateway"] = "192.168.10.1"
    data["devices"].append({"mac": "aa:bb:cc:00:00:01", "status": "unknown"})
    errors = collect_errors(DesiredState.model_validate(data))
    joined = "\n".join(errors)
    assert "expected wan" in joined
    assert "unknown WAN 99" in joined
    assert "overlaps" in joined
    assert "MAC aa:bb:cc:00:00:01 is duplicated" in joined


def test_authorized_device_needs_ip_with_ip_mac_binding():
    data = sample_state_dict()
    data["devices"] = [{"mac": "aa:bb:cc:00:00:09", "status": "authorized"}]
    assert any("requires an IP" in e for e in collect_errors(DesiredState.model_validate(data)))
    data["firewall"]["device_binding"] = "mac"
    assert collect_errors(DesiredState.model_validate(data)) == []


def test_reflection_needs_static_wan_address():
    data = sample_state_dict()
    data["nat_rules"].append(
        {"id": 9, "type": "dnat", "wan_id": 2, "protocol": "tcp", "dst_ports": ["80"], "to_address": "192.168.20.10", "reflection": True}
    )
    assert any("reflection needs a static address" in e for e in collect_errors(DesiredState.model_validate(data)))
