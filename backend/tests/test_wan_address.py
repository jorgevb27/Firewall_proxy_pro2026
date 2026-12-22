"""Manual WAN address: assigned by the agent, replaced, and undone without touching the host's own."""

import pytest

from fwpro.agent.applier import Applier
from fwpro.agent.store import StateStore
from fwpro.state.validation import StateValidationError, validate_state
from tests.factories import sample_state, sample_state_dict
from tests.fakes import FakeKernel


def state(version=1, address="203.0.113.10/24", **wan):
    wans = sample_state_dict()["wans"]
    wans[0] |= {"address": address, "manage_address": True, **wan}
    return sample_state(version=version, wans=wans)


@pytest.fixture
def kernel():
    return FakeKernel()


@pytest.fixture
def applier(kernel, tmp_path):
    return Applier(kernel, StateStore(tmp_path / "state"), fs_root=str(tmp_path / "root"))


def wan1(kernel):
    return {c for i, c in kernel.addresses if i == "wan1"}


def ok(result):
    assert result.ok, result.error


def test_assigned_and_card_brought_up(kernel, applier):
    ok(applier.apply(state()))
    assert wan1(kernel) == {"203.0.113.10/24"}
    assert ("ip", "link", "set", "dev", "wan1", "up") in kernel.ran("ip", "link", "set")


def test_not_assigned_when_the_host_manages_it(kernel, applier):
    ok(applier.apply(state(manage_address=False)))
    assert wan1(kernel) == set()


def test_change_removes_the_old_one_first(kernel, applier):
    ok(applier.apply(state()))
    ok(applier.apply(state(2, "203.0.113.11/24")))
    assert wan1(kernel) == {"203.0.113.11/24"}
    cmds = [c for c in kernel.ran("ip", "addr") if c[-1] == "wan1"]
    assert [c[2] for c in cmds] == ["replace", "del", "replace"]


def test_operator_rollback_restores_the_previous_one(kernel, applier):
    ok(applier.apply(state()))
    ok(applier.apply(state(2, "203.0.113.11/24")))
    ok(applier.rollback())
    assert wan1(kernel) == {"203.0.113.10/24"}


def test_first_configuration_undone(kernel, applier):
    ok(applier.apply(state()))
    ok(applier.rollback())
    assert wan1(kernel) == set()


def test_failed_apply_restores_the_previous_one(kernel, applier):
    ok(applier.apply(state()))
    fail = [True]
    kernel.fail_when(lambda a, i: a[:2] == ["ip", "-batch"] and "route replace" in (i or "") and bool(fail) and fail.pop())
    result = applier.apply(state(2, "203.0.113.11/24"))
    assert not result.ok and result.rolled_back
    assert wan1(kernel) == {"203.0.113.10/24"}


def test_address_the_host_already_had_is_never_removed(kernel, applier):
    kernel.addresses.add(("wan1", "203.0.113.10/24"))
    ok(applier.apply(state()))
    ok(applier.apply(state(2, "203.0.113.11/24")))
    assert wan1(kernel) == {"203.0.113.10/24", "203.0.113.11/24"}


def test_disabled_wan_loses_it(kernel, applier):
    ok(applier.apply(state()))
    ok(applier.apply(state(2, enabled=False)))
    assert wan1(kernel) == set()


@pytest.mark.parametrize("address, text", [
    (None, "is required"),
    ("203.0.113.0/24", "network or broadcast"),
    ("203.0.113.255/24", "network or broadcast"),
    ("203.0.113.1/24", "both 203.0.113.1"),
    ("192.168.10.5/24", "overlaps LAN"),
])
def test_wrong_addresses_rejected(address, text):
    with pytest.raises(StateValidationError, match=text):
        validate_state(state(address=address))
