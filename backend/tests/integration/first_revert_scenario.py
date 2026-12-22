"""Runs INSIDE the integration container. The first ever configuration, when it is not confirmed, must
leave the host as it was: otherwise a mistake in it would lock the administrator out for good."""

from __future__ import annotations

import sys
import tempfile
from pathlib import Path

sys.path.insert(0, "/src")

from fwpro.agent.applier import Applier  # noqa: E402
from fwpro.agent.runner import SubprocessRunner  # noqa: E402
from fwpro.agent.store import StateStore  # noqa: E402
from tests.factories import sample_state_dict  # noqa: E402
from fwpro.state.models import DesiredState  # noqa: E402
from tests.integration.kernel_scenario import expect, sh  # noqa: E402


def picture() -> dict[str, str]:
    return {k: sh(*c) for k, c in {
        "nft": ("nft", "list", "ruleset"), "rules": ("ip", "rule", "show"), "routes": ("ip", "route", "show", "table", "main"),
        "addresses": ("ip", "-4", "-br", "addr", "show"), "links": ("sh", "-c", "ip -br link show | awk '{print $1}'"),
    }.items()}


def main() -> None:
    for name in ("wan1", "wan2", "wan3", "trunk0"):
        sh("ip", "link", "add", name, "type", "dummy")
    for name in ("wan1", "wan2", "wan3"):  # trunk0 stays down, like an unused card
        sh("ip", "link", "set", name, "up")
    sh("ip", "addr", "add", "203.0.113.10/24", "dev", "wan1")
    sh("ip", "route", "replace", "default", "via", "203.0.113.99", "dev", "wan1", "proto", "static", "metric", "100")
    sh("nft", "add", "table", "ip", "docker_like")
    before = picture()

    data = sample_state_dict(version=1, vlans=[{"vlan_id": v, "parent": "trunk0", "name": f"lan.{v}"} for v in (10, 20, 30)])
    store = StateStore(Path(tempfile.mkdtemp()))
    applier = Applier(SubprocessRunner(), store)
    r = applier.apply(DesiredState.model_validate(data))
    expect(r.ok, f"first configuration applied, VLANs on a card that was down: {r.error}")
    during = picture()
    expect("fwpro" in during["nft"] and "lan.10@trunk0" in during["links"] and "203.0.113.1 " in during["routes"], "it is active")
    r = applier.rollback()  # what commit-confirm runs when nobody confirms
    expect(r.ok, f"reverted: {r.error}")
    after = picture()
    for key in before:
        expect(after[key] == before[key], f"{key} as before the first apply\n--- before\n{before[key]}--- after\n{after[key]}" if after[key] != before[key] else f"{key} as before the first apply")
    expect(store.current() is None, "nothing left to re-apply at boot")
    r = applier.apply(DesiredState.model_validate({**data, "version": 2}))
    expect(r.ok and store.current().version == 2, f"a second attempt can be applied: {r.error}")
    print("ALL FIRST REVERT SCENARIOS PASSED")


if __name__ == "__main__":
    main()
