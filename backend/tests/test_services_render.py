from fwpro.dns.unbound import blocked_domains, render_unbound
from fwpro.multiwan.policy import WanRuntime
from fwpro.proxy.squid import minimal_domains, render_squid
from tests.factories import phase2_overrides, phase2_state, sample_state


def conf_lines(state, runtime=None):
    return render_squid(state, runtime).conf.splitlines()


def test_minimal_domains_drops_covered_subdomains():
    assert minimal_domains(["www.facebook.com", "facebook.com", "a.b.example.org", "b.example.org", "x.com"]) == [
        "b.example.org", "facebook.com", "x.com"]


def test_rule_order_and_annotation():
    lines = conf_lines(phase2_state())
    http = [l for l in lines if l.startswith("http_access")]
    assert http[:5] == ["http_access deny !Safe_ports", "http_access deny CONNECT !SSL_ports",
                        "http_access allow localhost manager", "http_access deny manager", "http_access deny !localnet"]
    assert http.index("http_access allow r1_dst r1_note") < http.index("http_access deny r2_src r2_time r2_dst r2_note")
    assert http[-2:] == ["http_access allow localnet default_note", "http_access deny all"]
    assert "acl r2_note annotate_transaction fwpro_rule=2" in lines
    assert "acl r2_time time MTWHF 08:00-18:00" in lines


def test_rule_files_merge_lists_and_applications():
    bundle = render_squid(phase2_state())
    rule2 = bundle.files["/etc/squid/fwpro/rule_2.txt"].splitlines()
    assert ".facebook.com" in rule2 and ".www.facebook.com" not in rule2  # deduplicated
    assert ".googlevideo.com" in rule2  # from application youtube
    assert all(l.startswith(".") for l in rule2)


def test_sni_filtering_uses_ssl_bump():
    lines = conf_lines(phase2_state())
    assert any(l.startswith("https_port 3130 intercept ssl-bump") and "generate-host-certificates=off" in l for l in lines)
    bump = [l for l in lines if l.startswith("ssl_bump")]
    assert bump[0] == "ssl_bump peek step1"
    assert "ssl_bump terminate r2_src r2_time r2_sni r2_note" in bump
    assert bump[-1] == "ssl_bump splice all default_note"
    assert "ssl_bump bump" not in "\n".join(bump)  # never decrypts


def test_no_ssl_bump_without_sni_filter():
    data = phase2_overrides()
    data["proxy"] = {"enabled": True, "https_sni_filter": False}
    conf = render_squid(sample_state(**data)).conf
    assert "ssl_bump" not in conf and "https_port" not in conf


def test_default_deny():
    data = phase2_overrides()
    data["proxy"] = {"enabled": True, "default_action": "deny", "https_sni_filter": True}
    lines = conf_lines(sample_state(**data))
    assert "http_access deny localnet default_note" in lines
    assert "ssl_bump terminate all default_note" in lines


def test_pbr_marks_for_proxied_traffic():
    lines = conf_lines(phase2_state())
    # PBR 1 (in_interface lan.30) becomes the LAN networks on that interface; PBR 2 has ports -> skipped
    assert "acl pbr1 src 192.168.30.0/24" in lines
    assert "tcp_outgoing_mark 0x103 pbr1" in lines
    assert not any("pbr2" in l for l in lines)


def test_pbr_mark_removed_when_wan_down():
    lines = conf_lines(phase2_state(), WanRuntime(healthy=frozenset({1, 2}), active=1))
    assert not any(l.startswith("tcp_outgoing_mark") for l in lines)


def test_unbound_blocklist():
    blocked = blocked_domains(phase2_state())
    assert {"evil.example", "bad.example", "tiktok.com", "use-application-dns.net", "dns.google"} <= set(blocked)
    conf = render_unbound(phase2_state())["/etc/unbound/unbound.conf.d/fwpro.conf"]
    assert 'local-zone: "tiktok.com." always_nxdomain' in conf
    assert 'local-data: "nas.empresa.lan. A 192.168.20.5"' in conf
    assert "forward-addr: 1.1.1.1" in conf
    assert "access-control: 192.168.30.0/24 allow" in conf
    assert "interface: 192.168.10.1" in conf


def test_unbound_recursive_without_upstream():
    data = phase2_overrides()
    data["dns"] = {"enabled": True, "block_doh": False}
    conf = render_unbound(sample_state(**data))["/etc/unbound/unbound.conf.d/fwpro.conf"]
    assert "forward-zone" not in conf and "use-application-dns" not in conf
