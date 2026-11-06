from fwpro.firewall.compiler import compile_nftables
from tests.factories import phase2_overrides, phase2_state, sample_state
from tests.test_compiler import chain, index_of


def test_group_and_application_sets():
    text = compile_nftables(phase2_state())
    assert "set grp_ventas {" in text
    assert "elements = { 192.168.10.64/26, 192.168.10.21 }" in text
    assert "set app_telegram {" in text and "149.154.160.0/20" in text
    assert "set app_youtube" not in text  # domain-only signature: no IP set


def test_application_rule_expands_to_or_lines():
    lines = [l for l in chain(compile_nftables(phase2_state()), "user_forward") if "rule:10" in l]
    sched = 'meta day { "Monday", "Tuesday", "Wednesday", "Thursday", "Friday" } meta hour "08:00"-"18:00"'
    assert len(lines) == 2  # anydesk tcp/7070 + telegram IP set
    assert all(l.startswith(f"ip saddr @grp_ventas {sched}") for l in lines)
    assert any("tcp dport 7070 counter drop" in l for l in lines)
    assert any("ip daddr @app_telegram counter drop" in l for l in lines)


def test_transparent_proxy_only_redirects_authorized_devices():
    pre = chain(compile_nftables(phase2_state()), "nat_prerouting")
    http = next(l for l in pre if "proxy http" in l)
    https = next(l for l in pre if "proxy https sni" in l)
    for line in (http, https):
        assert "ip saddr . ether saddr @authorized_ipmac" in line
        assert "ip daddr != @no_intercept_dst" in line
    assert "redirect to :3129" in http and "redirect to :3130" in https
    assert index_of(pre, "dnat ip to 192.168.20.10:443") < index_of(pre, "proxy https sni")  # reflection first


def test_dns_redirect():
    pre = chain(compile_nftables(phase2_state()), "nat_prerouting")
    assert any("th dport 53 counter redirect to :53" in l for l in pre)


def test_proxy_ports_in_input_require_authorization():
    lines = chain(compile_nftables(phase2_state()), "input")
    proxy = next(l for l in lines if 'comment "proxy"' in l)
    assert "tcp dport { 3128, 3129, 3130 } ip saddr . ether saddr @authorized_ipmac accept" in proxy


def test_anti_bypass_rules():
    lines = chain(compile_nftables(phase2_state()), "forward")
    assert any("ip daddr @doh_resolvers" in l and "th dport { 443, 853 }" in l for l in lines)
    assert any("udp dport 443 counter drop" in l and "quic" in l for l in lines)
    assert index_of(lines, "anti-bypass quic") < index_of(lines, "jump user_forward")


def test_no_phase2_rules_when_disabled():
    text = compile_nftables(sample_state())
    assert "redirect" not in text and "anti-bypass" not in text and 'comment "proxy"' not in text


def test_without_deny_unknown_redirect_has_no_auth_match():
    data = phase2_overrides()
    data["firewall"] = {**data["firewall"], "deny_unknown_devices": False}
    pre = chain(compile_nftables(sample_state(**data)), "nat_prerouting")
    assert "authorized" not in next(l for l in pre if "proxy http" in l)
