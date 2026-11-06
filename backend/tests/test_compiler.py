from fwpro.firewall.compiler import compile_nftables
from fwpro.multiwan.policy import WanRuntime
from tests.factories import sample_state, sample_state_dict


def chain(text: str, name: str) -> list[str]:
    """Lines of one chain body."""
    lines = text.splitlines()
    start = next(i for i, l in enumerate(lines) if l.strip() == f"chain {name} {{")
    body = []
    for line in lines[start + 1 :]:
        if line.strip() == "}":
            break
        body.append(line.strip())
    return body


def index_of(lines: list[str], fragment: str) -> int:
    return next(i for i, l in enumerate(lines) if fragment in l)


def test_transaction_replaces_only_own_table():
    text = compile_nftables(sample_state())
    assert "add table inet fwpro\ndelete table inet fwpro\ntable inet fwpro {" in text
    assert "flush ruleset" not in text


def test_default_policies_are_drop():
    text = compile_nftables(sample_state())
    assert "type filter hook input priority filter; policy drop;" in text
    assert "type filter hook forward priority filter; policy drop;" in text


def test_management_access_precedes_user_rules():
    lines = chain(compile_nftables(sample_state()), "input")
    assert index_of(lines, "@mgmt_nets") < index_of(lines, "jump user_input")


def test_unknown_devices_dropped_before_user_rules():
    lines = chain(compile_nftables(sample_state()), "forward")
    unknown = index_of(lines, "!= @authorized_ipmac counter drop")
    assert unknown < index_of(lines, "jump user_forward")
    assert index_of(lines, "@blocked_mac") < unknown
    assert index_of(lines, "@quarantined_mac jump quarantine") < unknown


def test_device_sets_follow_status():
    text = compile_nftables(sample_state())
    assert "elements = { 192.168.10.21 . aa:bb:cc:00:00:01 }" in text  # authorized
    assert "elements = { aa:bb:cc:00:00:03 }" in text  # blocked
    assert "elements = { aa:bb:cc:00:00:02 }" in text  # quarantined
    assert "aa:bb:cc:00:00:04" not in text  # unknown devices are in no allow set


def test_ip_binding_mode_uses_ip_sets():
    data = sample_state_dict()
    data["firewall"]["device_binding"] = "ip"
    text = compile_nftables(sample_state(**data))
    assert "ip saddr != @authorized_ip counter drop" in text
    assert "ip saddr @quarantined_ip jump quarantine" in text
    assert "ether saddr" not in "\n".join(chain(text, "forward"))


def test_deny_unknown_can_be_disabled():
    data = sample_state_dict()
    data["firewall"]["deny_unknown_devices"] = False
    text = compile_nftables(sample_state(**data))
    assert "@authorized_ipmac counter drop" not in text


def test_dmz_is_not_given_default_internet():
    lines = chain(compile_nftables(sample_state()), "forward")
    default = [l for l in lines if l.endswith("accept") and 'oifname { "wan1", "wan2", "wan3" }' in l]
    assert default == ['iifname { "lan.10", "lan.30" } oifname { "wan1", "wan2", "wan3" } accept']


def test_dns_enforcement():
    text = compile_nftables(sample_state())
    assert "th dport { 53, 853 } ip daddr != @internal_dns counter drop" in text


def test_failover_marks_active_wan():
    lines = chain(compile_nftables(sample_state(), WanRuntime(healthy=frozenset({1, 2, 3}), active=1)), "lan_mark")
    assert lines[-1] == "ct state new meta mark set 0x101 ct mark set meta mark"
    lines = chain(compile_nftables(sample_state(), WanRuntime(healthy=frozenset({2, 3}), active=2)), "lan_mark")
    assert lines[-1] == "ct state new meta mark set 0x102 ct mark set meta mark"


def test_weighted_load_balance_map():
    state = sample_state(multiwan={"mode": "load_balance"})
    lines = chain(compile_nftables(state), "lan_mark")
    assert "numgen random mod 10 map { 0-4 : 0x101, 5-7 : 0x102, 8-9 : 0x103 }" in lines[-1]
    # WAN2 down: weights 5 and 2 remain
    lines = chain(compile_nftables(state, WanRuntime(healthy=frozenset({1, 3}))), "lan_mark")
    assert "numgen random mod 7 map { 0-4 : 0x101, 5-6 : 0x103 }" in lines[-1]


def test_source_balancing_uses_hash():
    state = sample_state(multiwan={"mode": "load_balance", "balance_by": "source"})
    assert "jhash ip saddr mod 10" in compile_nftables(state)


def test_pbr_skipped_when_wan_down_with_fallback():
    lines = chain(compile_nftables(sample_state(), WanRuntime(healthy=frozenset({1, 2}), active=1)), "lan_mark")
    assert not any("pbr:1" in l for l in lines)  # WiFi rule (fallback=True) falls back to default


def test_pbr_drops_when_wan_down_without_fallback():
    lines = chain(compile_nftables(sample_state(), WanRuntime(healthy=frozenset({2, 3}), active=2)), "lan_mark")
    traccar = next(l for l in lines if "pbr:2" in l)
    assert "counter drop" in traccar and "meta mark set" not in traccar


def test_all_wans_down_fails_open():
    lines = chain(compile_nftables(sample_state(multiwan={"mode": "load_balance"}), WanRuntime(healthy=frozenset())), "lan_mark")
    assert "mod 10" in lines[-1]


def test_inbound_connections_pinned_to_ingress_wan():
    lines = chain(compile_nftables(sample_state()), "mangle_prerouting")
    assert 'iifname "wan2" ct state new ct mark set 0x102' in lines


def test_nat_rules():
    text = compile_nftables(sample_state())
    pre = chain(text, "nat_prerouting")
    post = chain(text, "nat_postrouting")
    assert any('iifname "wan1" tcp dport 443 counter dnat ip to 192.168.20.10:443' in l for l in pre)
    assert any("ip daddr 203.0.113.10 tcp dport 443 counter dnat" in l for l in pre)  # reflection
    assert index_of(post, "snat ip to 203.0.113.20") < index_of(post, 'oifname "wan1" counter masquerade')


def test_disabled_rules_and_wans_are_omitted():
    data = sample_state_dict()
    data["firewall_rules"][0]["enabled"] = False
    data["wans"][2]["enabled"] = False
    text = compile_nftables(sample_state(**data))
    assert "rule:1 " not in text
    assert '"wan3"' not in text


def test_user_rule_rendering():
    lines = chain(compile_nftables(sample_state()), "user_forward")
    assert lines[0] == 'iifname "lan.10" oifname "lan.20" tcp dport { 445, 3389 } counter accept comment "rule:1 Usuarios a servidores"'
    assert "log prefix" in lines[1] and lines[1].endswith('reject comment "rule:2"')


def test_output_is_deterministic():
    a, b = sample_state(), sample_state()
    assert compile_nftables(a) == compile_nftables(b)
