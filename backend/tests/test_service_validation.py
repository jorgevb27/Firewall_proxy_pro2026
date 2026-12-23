from types import SimpleNamespace

from fwpro.agent.runner import CommandResult
from fwpro.agent.services import ServiceManager, ServiceSpec
from fwpro.ids.suricata import render_dropin
from tests.factories import sample_state


def test_unchanged_configuration_is_not_validated_again(tmp_path):
    calls = []
    runner = SimpleNamespace(run=lambda a, **_: calls.append(a) or CommandResult(tuple(a), 0, "", ""))
    content = {"v": "one"}
    spec = ServiceSpec("ids", "x.service", True, lambda root: {f"{root}/etc/x.conf": content["v"]}, lambda root: ["check", root])
    m = ServiceManager(runner, str(tmp_path))
    m.simulate(spec)
    assert [c[0] for c in calls] == ["check"]
    m.install(spec)
    m.simulate(spec)
    assert [c[0] for c in calls] == ["check"]
    content["v"] = "two"
    m.simulate(spec)
    assert [c[0] for c in calls] == ["check", "check"]


def test_suricata_reload_does_not_use_the_control_socket():
    assert "ExecReload=\nExecReload=/bin/kill -USR2 $MAINPID\n" in render_dropin(sample_state())
