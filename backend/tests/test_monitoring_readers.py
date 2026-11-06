from fwpro.monitoring import readers

# Captured from nftables 1.0.6 on kernel 6.x (integration container), see the phase 3 probe.
NFT_ACCT = (
    '{"nftables": [{"metainfo": {"version": "1.0.6", "release_name": "Lester Gooch #5", "json_schema_version": 1}}, '
    '{"set": {"family": "inet", "name": "acct_down", "table": "t", "type": "ipv4_addr", "handle": 4, "size": 65535, '
    '"flags": ["timeout"], "timeout": 3600, "elem": [{"elem": {"val": "192.168.10.21", "expires": 3599, '
    '"counter": {"packets": 5, "bytes": 5140}}}], "stmt": [{"counter": null}]}}]}'
)
NFT_ACCT_EMPTY = '{"nftables": [{"metainfo": {}}, {"set": {"family": "inet", "name": "acct_up", "type": "ipv4_addr"}}]}'

IP_STATS = (
    '[{"ifindex":4,"ifname":"lan0","flags":["BROADCAST","MULTICAST","UP","LOWER_UP"],"operstate":"UP",'
    '"stats64":{"rx":{"bytes":5428,"packets":8},"tx":{"bytes":5518,"packets":9}}},'
    '{"ifindex":5,"ifname":"wan3","flags":["BROADCAST","MULTICAST"],"operstate":"DOWN",'
    '"stats64":{"rx":{"bytes":0,"packets":0},"tx":{"bytes":0,"packets":0}}}]'
)

CONNTRACK = """\
tcp      6 431999 ESTABLISHED src=192.168.10.21 dst=142.250.0.10 sport=50001 dport=443 src=142.250.0.10 dst=203.0.113.10 sport=443 dport=50001 [ASSURED] mark=257 use=1
tcp      6 431990 ESTABLISHED src=192.168.10.21 dst=142.250.0.10 sport=50002 dport=443 src=142.250.0.10 dst=203.0.113.10 sport=443 dport=50002 [ASSURED] mark=257 use=1
udp      17 25 src=192.168.10.21 dst=142.250.0.11 sport=40000 dport=443 src=142.250.0.11 dst=203.0.113.10 sport=443 dport=40000 mark=258 use=1
udp      17 20 src=192.168.30.15 dst=192.168.30.1 sport=5353 dport=53 [UNREPLIED] src=192.168.30.1 dst=192.168.30.15 sport=53 dport=5353 mark=0 use=1
icmp     1 29 src=192.168.10.22 dst=1.1.1.1 type=8 code=0 id=7 src=1.1.1.1 dst=203.0.113.10 type=0 code=0 id=7 mark=257 use=1
tcp      6 118 SYN_SENT src=203.0.113.10 dst=1.1.1.1 sport=40100 dport=80 [UNREPLIED] src=1.1.1.1 dst=203.0.113.10 sport=80 dport=40100 mark=0 use=1
conntrack v1.4.7 (conntrack-tools): 6 flow entries have been shown.
"""


def test_parse_acct_set_real_output():
    assert readers.parse_acct_set(NFT_ACCT) == {"192.168.10.21": (5, 5140)}
    assert readers.parse_acct_set(NFT_ACCT_EMPTY) == {}


def test_parse_ip_stats():
    stats = readers.parse_ip_stats(IP_STATS)
    assert stats["lan0"].rx_bytes == 5428 and stats["lan0"].oper_up
    assert not stats["wan3"].oper_up


def test_parse_conntrack_uses_original_direction():
    conns = readers.parse_conntrack(CONNTRACK)
    assert len(conns) == 6  # the trailer line is ignored
    assert conns[0] == readers.Conn("tcp", "192.168.10.21", "142.250.0.10", 443, 257, "ESTABLISHED")
    assert conns[2].state is None and conns[2].proto == "udp"
    assert conns[4].dport is None  # ICMP


def test_summarize_connections():
    conns = readers.parse_conntrack(CONNTRACK)
    s = readers.summarize_connections(conns, sources={"192.168.10.21", "192.168.30.15", "192.168.10.22"})
    assert s.total == 6
    assert s.by_category == {"HTTPS": 2, "QUIC": 1, "DNS": 1, "Otros": 1, "HTTP": 1}
    assert s.by_mark == {0x101: 3, 0x102: 1}
    assert s.per_source == {"192.168.10.21": 3, "192.168.30.15": 1, "192.168.10.22": 1}  # gateway's own excluded
    assert s.top_destinations["192.168.10.21"][0] == {"dst": "142.250.0.10", "dport": 443, "proto": "tcp", "count": 2}


def test_read_system_from_proc_and_sys(tmp_path):
    proc, sys = tmp_path / "proc", tmp_path / "sys"
    (proc / "sys/net/netfilter").mkdir(parents=True)
    (proc / "stat").write_text("cpu  100 0 100 700 100 0 0 0 0 0\ncpu0 1 2 3 4\n")
    (proc / "meminfo").write_text("MemTotal:       8000000 kB\nMemFree:  1000000 kB\nMemAvailable:   2000000 kB\n")
    (proc / "loadavg").write_text("0.52 0.40 0.30 1/200 1234\n")
    (proc / "uptime").write_text("3600.5 7000.0\n")
    (proc / "sys/net/netfilter/nf_conntrack_count").write_text("1248\n")
    (proc / "sys/net/netfilter/nf_conntrack_max").write_text("524288\n")
    for i, t in enumerate(("45000", "61500")):
        (sys / f"class/thermal/thermal_zone{i}").mkdir(parents=True)
        (sys / f"class/thermal/thermal_zone{i}/temp").write_text(t)
    r = readers.read_system(proc, sys, str(tmp_path))
    assert r.cpu == readers.CpuTimes(busy=200, total=1000)
    assert (r.mem_total_kb, r.mem_available_kb) == (8000000, 2000000)
    assert r.load1 == 0.52 and r.temperature_c == 61.5 and r.conntrack_count == 1248
    assert r.disk_total > 0


def test_read_system_tolerates_missing_files(tmp_path):
    r = readers.read_system(tmp_path / "none", tmp_path / "none", str(tmp_path))
    assert r.cpu is None and r.temperature_c is None and r.conntrack_count is None


def test_cpu_percent():
    assert readers.cpu_percent(readers.CpuTimes(200, 1000), readers.CpuTimes(450, 1500)) == 50.0
    assert readers.cpu_percent(None, readers.CpuTimes(1, 2)) is None
