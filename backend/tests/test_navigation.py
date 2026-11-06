from fwpro.applications.catalog import BUILTIN, Classifier, Confidence
from fwpro.navigation.collector import LogTailer, NavigationCollector
from fwpro.navigation.parsers import parse_squid_line, parse_unbound_line
from tests.factories import phase2_state

SQUID_HTTP = "1761877200.123 192.168.10.21 aa:bb:cc:00:00:01 - GET www.youtube.com - 142.250.0.1 80 420 15000 TCP_MISS 200 default 3129\n"
SQUID_DENY = "1761877201.000 192.168.10.21 - - GET blocked.test - - - 300 3900 TCP_DENIED 403 3 3128\n"
SQUID_TLS = "1761877202.500 192.168.10.70 - - CONNECT 157.240.1.35 www.facebook.com 157.240.1.35 443 517 0 NONE_NONE 200 2 3130\n"
UNBOUND = "[1761877203] unbound[812:0] info: 192.168.30.15 www.tiktok.com. A IN\n"


def test_parse_squid_http():
    r = parse_squid_line(SQUID_HTTP, 3130)
    assert r.domain == "www.youtube.com" and r.protocol == "http" and r.evidence == "OBSERVED"
    assert r.client_mac == "aa:bb:cc:00:00:01" and r.bytes_received == 15000 and r.rule == "default"
    assert r.wan is None  # not observable for proxied traffic: never guessed


def test_parse_intercepted_tls_uses_sni():
    r = parse_squid_line(SQUID_TLS, 3130)
    assert r.domain == "www.facebook.com" and r.protocol == "https" and r.server_ip == "157.240.1.35"


def test_parse_rejects_garbage():
    assert parse_squid_line("not a squid line") is None
    assert parse_unbound_line("[123] unbound[1:0] notice: init module 0: validator") is None


def test_parse_unbound_is_inferred():
    r = parse_unbound_line(UNBOUND)
    assert (r.client_ip, r.domain, r.evidence, r.source) == ("192.168.30.15", "www.tiktok.com", "INFERRED", "dns")


def test_classifier_confidence_levels():
    c = Classifier(BUILTIN)
    assert c.classify("r3---sn-abc.googlevideo.com").application == "youtube"
    assert c.classify("r3---sn-abc.googlevideo.com").confidence == Confidence.HIGH
    m = c.classify(None, "149.154.167.51")
    assert (m.application, m.confidence) == ("telegram", Confidence.MEDIUM)
    m = c.classify(None, "10.0.0.1", 7070, "tcp")
    assert (m.application, m.confidence) == ("anydesk", Confidence.LOW)
    assert c.classify("example.org").confidence == Confidence.UNKNOWN
    assert c.classify("notyoutube.com").application is None  # suffix match on label boundaries only


def test_tailer_starts_at_end_and_follows_rotation(tmp_path):
    log = tmp_path / "a.log"
    log.write_text("old line\n")
    t = LogTailer(log)
    assert t.read_lines() == []  # history is not replayed
    with log.open("a") as f:
        f.write("new 1\npartial")
    assert t.read_lines() == ["new 1"]
    with log.open("a") as f:
        f.write(" done\n")
    assert t.read_lines() == ["partial done"]
    log.unlink()
    log.write_text("after rotation\n")
    assert t.read_lines() == ["after rotation"]


def test_collector_enriches_and_aggregates(tmp_path):
    squid, dns = tmp_path / "squid.log", tmp_path / "dns.log"
    squid.write_text("")
    dns.write_text("")
    state = phase2_state()
    col = NavigationCollector(lambda: state, {"192.168.10.70": "de:ad:be:ef:00:70"}.get, tmp_path / "nav.jsonl",
                              squid_log=squid, dns_log=dns)
    col.poll()  # positions tailers at the end
    squid.write_text(SQUID_HTTP + SQUID_DENY + SQUID_TLS)
    dns.write_text(UNBOUND)
    assert col.poll() == 4

    recs = {r["domain"]: r for r in col.query()}
    assert recs["www.youtube.com"]["application"] == "youtube" and recs["www.youtube.com"]["action"] == "allow"
    assert recs["blocked.test"]["action"] == "deny"
    fb = recs["www.facebook.com"]
    assert fb["action"] == "deny" and fb["rule"] == "2" and fb["client_mac"] == "de:ad:be:ef:00:70"
    assert recs["www.tiktok.com"]["action"] == "blocked"  # tiktok is blocked in DNS settings

    assert [r["domain"] for r in col.query(ip="192.168.30.15")] == ["www.tiktok.com"]
    usage = col.usage(minutes=10_000_000)
    yt = next(a for a in usage["applications"] if a["application"] == "youtube")
    assert yt["bytes"] == 15420 and yt["devices"] == 1
    assert (tmp_path / "nav.jsonl").read_text().count("\n") == 4
