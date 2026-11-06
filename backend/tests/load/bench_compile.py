"""Compile-time benchmark of every renderer on large configurations.

    python -m tests.load.bench_compile            # factor 1 (target) and 4
"""

from __future__ import annotations

import json
import sys
import time

from fwpro.dns.unbound import render_unbound
from fwpro.firewall.compiler import compile_nftables
from fwpro.ids.suricata import render_suricata
from fwpro.proxy.squid import render_squid
from fwpro.routing.compiler import compile_routing
from fwpro.shaping.tc import compile_shaping, render_batch
from fwpro.state.validation import validate_state
from tests.load.scale import scale_dict


def bench(factor: int) -> dict:
    out: dict = {"factor": factor}

    def timed(name, fn):  # noqa: ANN001
        t = time.perf_counter()
        r = fn()
        out[name] = round(time.perf_counter() - t, 3)
        return r

    raw = timed("build_dict_s", lambda: scale_dict(factor))
    from fwpro.state.models import DesiredState

    state = timed("pydantic_validate_s", lambda: DesiredState.model_validate(raw))
    timed("semantic_validate_s", lambda: validate_state(state))
    nft = timed("nftables_s", lambda: compile_nftables(state))
    timed("routing_s", lambda: compile_routing(state))
    tc = timed("shaping_s", lambda: render_batch(compile_shaping(state)))
    sq = timed("squid_s", lambda: render_squid(state, conf_path="/tmp/s.conf", list_dir="/tmp", cert_path="/tmp/c.pem"))
    ub = timed("unbound_s", lambda: render_unbound(state, conf_path="/tmp/u.conf"))
    timed("suricata_s", lambda: render_suricata(state, root="/tmp/x"))
    out.update({
        "devices": len(state.devices), "lans": len(state.lans), "firewall_rules": len(state.firewall_rules),
        "blocked_domains": sum(len(d.domains) for d in state.domain_lists), "ioc": len(state.iocs),
        "nft_bytes": len(nft), "nft_lines": nft.count("\n"), "tc_lines": tc.count("\n"),
        "squid_bytes": sum(len(c) for c in sq.files.values()), "unbound_bytes": sum(len(c) for c in ub.values()),
    })
    return out


if __name__ == "__main__":
    factors = [int(a) for a in sys.argv[1:]] or [1, 4]
    for f in factors:
        print(json.dumps(bench(f)), flush=True)
