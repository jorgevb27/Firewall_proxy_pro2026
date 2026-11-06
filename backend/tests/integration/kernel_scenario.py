"""Runs INSIDE the integration container (root, private network namespace).

Exercises the real Applier against the real kernel: apply, verify, no-op, failover re-render,
a genuine kernel failure with automatic rollback, and operator rollback. Exit code 0 = success.
"""

from __future__ import annotations

import re
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, "/src")

from fwpro.agent.applier import Applier  # noqa: E402
from fwpro.agent.runner import SubprocessRunner  # noqa: E402
from fwpro.agent.store import StateStore  # noqa: E402
from fwpro.multiwan.policy import WanRuntime  # noqa: E402
from tests.factories import sample_state  # noqa: E402


def sh(*args: str) -> str:
    return subprocess.run(args, check=True, capture_output=True, text=True).stdout


def kernel_comment() -> str:
    m = re.search(r'^\tcomment "([^"]*)"$', sh("nft", "list", "table", "inet", "fwpro"), re.MULTILINE)
    return m.group(1) if m else ""


def expect(cond: bool, msg: str) -> None:
    print(("PASS " if cond else "FAIL ") + msg, flush=True)
    if not cond:
        sys.exit(1)


def main() -> None:
    for name in ("wan1", "wan2", "wan3", "lan.10", "lan.20", "lan.30"):
        sh("ip", "link", "add", name, "type", "dummy")
        sh("ip", "link", "set", name, "up")
    sh("ip", "addr", "add", "203.0.113.10/24", "dev", "wan1")
    sh("ip", "addr", "add", "192.168.20.1/24", "dev", "lan.20")

    # A foreign table and a foreign rule that fwpro must never touch.
    sh("nft", "add", "table", "ip", "docker_like")
    sh("ip", "rule", "add", "priority", "500", "lookup", "main")

    store = StateStore(Path(tempfile.mkdtemp()))
    applier = Applier(SubprocessRunner(), store)

    v1 = sample_state(version=1)
    r = applier.apply(v1)
    expect(r.ok, f"v1 applied: {r.error}")
    expect(kernel_comment().startswith("fwpro v1 "), "kernel table carries the version comment")
    expect("docker_like" in sh("nft", "list", "tables"), "foreign nft table untouched")
    rules = sh("ip", "rule", "show")
    expect("500:" in rules and "9501:" in rules and "suppress_prefixlength 0" in rules, "policy rules installed")
    expect("default via 203.0.113.1 dev wan1" in sh("ip", "route", "show"), "main default via active WAN1")
    expect(any(Path(r.backup_path).iterdir()), "backup snapshot written")

    expect(applier.apply(sample_state(version=2)).unchanged, "identical config is a no-op")

    # Failover re-render: WAN1 down, WAN2 active.
    applier.apply_runtime(v1, WanRuntime(healthy=frozenset({2, 3}), active=2))
    expect("meta mark set 0x00000102" in sh("nft", "list", "chain", "inet", "fwpro", "lan_mark"), "LAN traffic re-marked to WAN2")
    expect("default via 198.51.100.1 dev wan2" in sh("ip", "route", "show"), "main default moved to WAN2")
    expect(sh("ip", "rule", "show").count("9501:") == 1, "rules replaced, not duplicated")

    # A genuine kernel failure: v3 adds WAN4 on an interface that does not exist, so the kernel
    # refuses its route. The nft part already loaded, so this exercises the real rollback path.
    base = sample_state().model_dump(mode="json")
    v3 = sample_state(
        version=3,
        multiwan={"mode": "load_balance"},
        interfaces=base["interfaces"] + [{"name": "wan4", "role": "wan"}],
        wans=base["wans"] + [{"id": 4, "name": "cuarta", "interface": "wan4", "gateway": "100.64.0.1"}],
    )
    r = applier.apply(v3)
    expect(not r.ok and r.error.startswith("apply"), f"v3 failed at apply: {r.error}")
    expect(r.rolled_back, "automatic rollback reported")
    expect(kernel_comment().startswith("fwpro v1 "), "kernel back on v1 after failed v3")
    expect("default via 203.0.113.1 dev wan1" in sh("ip", "route", "show"), "routing back on v1")
    expect(store.current().version == 1, "failed version not committed")

    # Successful change once the interface exists, then operator rollback.
    sh("ip", "link", "add", "wan4", "type", "dummy")
    sh("ip", "link", "set", "wan4", "up")
    r = applier.apply(v3)
    expect(r.ok, f"v3 applied once wan4 exists: {r.error}")
    expect("numgen random mod 11" in sh("nft", "list", "chain", "inet", "fwpro", "lan_mark"), "weighted LB map loaded")
    r = applier.rollback()
    expect(r.ok, f"operator rollback ok: {r.error}")
    expect(kernel_comment().startswith("fwpro v1 "), "operator rollback restored v1")
    print("ALL KERNEL SCENARIOS PASSED")


if __name__ == "__main__":
    main()
