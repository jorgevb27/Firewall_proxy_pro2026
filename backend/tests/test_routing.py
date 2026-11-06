from fwpro.multiwan.policy import WanRuntime
from fwpro.routing.compiler import RULE_PRIO_MAX, RULE_PRIO_MIN, compile_routing
from tests.factories import sample_state, sample_state_dict


def test_per_wan_tables_and_rules():
    plan = compile_routing(sample_state())
    assert "route replace default via 198.51.100.1 dev wan2 onlink table 102" in plan.routes
    assert "rule add priority 9502 fwmark 0x102 lookup 102" in plan.rules
    assert "rule add priority 9102 oif wan2 lookup 102" in plan.rules
    assert "rule add priority 9201 from 203.0.113.10 lookup 101" in plan.rules  # static address only
    assert not any("9202" in r for r in plan.rules)  # WAN2 is DHCP


def test_suppress_rule_comes_first():
    plan = compile_routing(sample_state())
    assert plan.rules[0] == "rule add priority 9000 lookup main suppress_prefixlength 0"


def test_all_priorities_inside_owned_range():
    for rule in compile_routing(sample_state()).rules:
        prio = int(rule.split("priority ")[1].split()[0])
        assert RULE_PRIO_MIN <= prio <= RULE_PRIO_MAX


def test_main_default_follows_active_wan():
    plan = compile_routing(sample_state(), WanRuntime(healthy=frozenset({2, 3}), active=2))
    assert plan.routes[-1] == "route replace default via 198.51.100.1 dev wan2 onlink"


def test_disabled_wan_table_is_flushed_but_not_routed():
    data = sample_state_dict()
    data["wans"][2]["enabled"] = False
    plan = compile_routing(sample_state(**data))
    assert 103 in plan.managed_tables
    assert not any("table 103" in r for r in plan.routes)


def test_static_routes():
    plan = compile_routing(sample_state())
    assert "route replace 10.50.0.0/16 via 192.168.20.254 metric 50" in plan.routes
