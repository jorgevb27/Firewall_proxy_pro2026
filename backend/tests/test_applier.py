import pytest

from fwpro.agent.applier import Applier, Step
from fwpro.agent.store import StateStore
from fwpro.firewall.compiler import table_comment
from tests.factories import sample_state, sample_state_dict
from tests.fakes import FakeKernel


@pytest.fixture
def kernel():
    return FakeKernel()


@pytest.fixture
def store(tmp_path):
    return StateStore(tmp_path)


def steps(result):
    return [(s.step, s.ok) for s in result.steps]


def test_full_pipeline_in_order(kernel, store):
    state = sample_state(version=1)
    result = Applier(kernel, store).apply(state)
    assert result.ok, result.error
    assert steps(result) == [(Step.BACKUP, True), (Step.VALIDATE, True), (Step.SIMULATE, True), (Step.APPLY, True), (Step.VERIFY, True)]
    nft_cmds = [c[:2] for c, _ in kernel.commands if c[0] == "nft" and c[1] in ("-c", "-f")]
    assert nft_cmds == [("nft", "-c"), ("nft", "-f")]  # simulate strictly before apply
    assert kernel.table_comment == table_comment(state)
    assert store.current().version == 1
    assert (store.backup_dir / result.backup_path.split("\\")[-1].split("/")[-1] / "ruleset.json").exists()


def test_unchanged_state_is_noop(kernel, store):
    applier = Applier(kernel, store)
    applier.apply(sample_state(version=1))
    n = len(kernel.commands)
    result = applier.apply(sample_state(version=2))
    assert result.ok and result.unchanged
    assert len(kernel.commands) == n


def test_validation_failure_never_touches_kernel(kernel, store):
    data = sample_state_dict()
    data["pbr_rules"][0]["wan_id"] = 42
    result = Applier(kernel, store).apply(sample_state(**data))
    assert not result.ok and result.error.startswith("validate")
    assert kernel.ran("nft", "-f") == [] and kernel.ran("nft", "-c") == []
    assert store.current() is None


def test_simulate_failure_never_applies(kernel, store):
    kernel.fail_when(lambda args, _: args[:2] == ["nft", "-c"])
    result = Applier(kernel, store).apply(sample_state())
    assert not result.ok and result.error.startswith("simulate")
    assert kernel.ran("nft", "-f") == []
    assert not result.rolled_back


def test_routing_failure_rolls_back_to_previous(kernel, store):
    applier = Applier(kernel, store)
    v1 = sample_state(version=1)
    assert applier.apply(v1).ok

    v2 = sample_state(version=2, multiwan={"mode": "load_balance"})
    fail = {"armed": True}
    kernel.fail_when(lambda args, inp: fail["armed"] and args[:2] == ["ip", "-batch"] and "route replace" in (inp or ""))

    def disarm_after_failure(args, inp):
        # first routing batch fails, the rollback's batch succeeds
        if args[:2] == ["ip", "-batch"] and "route replace" in (inp or "") and fail["armed"]:
            fail["armed"] = False
            return True
        return False

    kernel.fail_rules = [disarm_after_failure]
    result = applier.apply(v2)
    assert not result.ok and result.error.startswith("apply")
    assert result.rolled_back
    assert steps(result)[-1] == (Step.ROLLBACK, True)
    assert kernel.table_comment == table_comment(v1)
    assert store.current().version == 1  # failed version never committed


def test_verify_detects_kernel_mismatch(kernel, store):
    applier = Applier(kernel, store)
    assert applier.apply(sample_state(version=1)).ok
    kernel.stale_comment = True
    result = applier.apply(sample_state(version=2, multiwan={"mode": "load_balance"}))
    assert not result.ok and result.error.startswith("verify")
    assert store.current().version == 1


def test_owned_ip_rules_replaced_not_accumulated(kernel, store):
    applier = Applier(kernel, store)
    applier.apply(sample_state(version=1))
    first = sorted(kernel.rule_priorities)
    applier.apply(sample_state(version=2, multiwan={"mode": "load_balance"}))
    assert sorted(kernel.rule_priorities) == first
    assert {0, 32766, 32767} <= set(kernel.rule_priorities)  # foreign rules untouched


def test_operator_rollback_restores_previous(kernel, store):
    applier = Applier(kernel, store)
    v1, v2 = sample_state(version=1), sample_state(version=2, multiwan={"mode": "load_balance"})
    applier.apply(v1)
    applier.apply(v2)
    result = applier.rollback()
    assert result.ok
    assert kernel.table_comment == table_comment(v1)
    assert store.current().content_hash() == v1.content_hash()


def test_backups_rotate(kernel, tmp_path):
    store = StateStore(tmp_path, keep_backups=2)
    applier = Applier(kernel, store)
    for v, mode in enumerate(["failover", "load_balance", "failover", "load_balance"], start=1):
        applier.apply(sample_state(version=v, multiwan={"mode": mode}))
    assert len(list(store.backup_dir.iterdir())) == 2
