"""Integration: real nftables + iproute2 in a throwaway container (needs Docker, Linux engine).

    pytest -m integration
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.integration

HERE = Path(__file__).parent
BACKEND = HERE.parent.parent
IMAGE = "fwpro-kernel-test"


def _docker_ok() -> bool:
    if shutil.which("docker") is None:
        return False
    res = subprocess.run(["docker", "info", "--format", "{{.OSType}}"], capture_output=True, text=True)
    return res.returncode == 0 and res.stdout.strip() == "linux"


@pytest.fixture(scope="module")
def image():
    if not _docker_ok():
        pytest.skip("Docker with a Linux engine is not available")
    subprocess.run(["docker", "build", "-q", "-t", IMAGE, "-f", str(HERE / "Dockerfile.nft"), str(HERE)], check=True)
    return IMAGE


def _run(image: str, script: str, privileged: bool = False) -> subprocess.CompletedProcess:
    caps = ["--privileged"] if privileged else ["--cap-add", "NET_ADMIN"]
    res = subprocess.run(
        ["docker", "run", "--rm", *caps, "-v", f"{BACKEND}:/src:ro", "-w", "/src",
         "-e", "PYTHONDONTWRITEBYTECODE=1", image, "python3", f"/src/tests/integration/{script}"],
        capture_output=True, text=True, timeout=300,
    )
    print(res.stdout, res.stderr)
    return res


def test_real_kernel_apply_failover_and_rollback(image):
    res = _run(image, "kernel_scenario.py")
    assert res.returncode == 0, res.stdout + res.stderr
    assert "ALL KERNEL SCENARIOS PASSED" in res.stdout


def test_first_configuration_is_reverted(image):
    res = _run(image, "first_revert_scenario.py")
    assert res.returncode == 0, res.stdout + res.stderr
    assert "ALL FIRST REVERT SCENARIOS PASSED" in res.stdout


def test_manual_wan_address(image):
    res = _run(image, "wan_address_scenario.py")
    assert res.returncode == 0, res.stdout + res.stderr
    assert "ALL WAN ADDRESS SCENARIOS PASSED" in res.stdout


def test_panel_only_from_management_networks(image):
    res = _run(image, "panel_access_scenario.py", privileged=True)
    assert res.returncode == 0, res.stdout + res.stderr
    assert "ALL PANEL ACCESS SCENARIOS PASSED" in res.stdout


def test_real_traffic_metrics(image):
    # privileged only to create a network namespace inside the (throwaway) container
    res = _run(image, "monitoring_scenario.py", privileged=True)
    assert res.returncode == 0, res.stdout + res.stderr
    assert "ALL MONITORING SCENARIOS PASSED" in res.stdout


def test_real_suricata_ids_ips_and_response(image):
    res = _run(image, "ids_scenario.py", privileged=True)
    assert res.returncode == 0, res.stdout + res.stderr
    assert "ALL IDS SCENARIOS PASSED" in res.stdout


def test_real_clamav_icap_smb_ransomware(image):
    res = _run(image, "av_scenario.py", privileged=True)
    assert res.returncode == 0, res.stdout + res.stderr
    assert "ALL ANTIVIRUS SCENARIOS PASSED" in res.stdout


def test_every_renderer_accepted_by_real_tools(image):
    res = _run(image, "config_scenario.py")
    assert res.returncode == 0, res.stdout + res.stderr
    assert "ALL CONFIG SCENARIOS PASSED" in res.stdout


def test_real_vlans_squid_and_unbound(image):
    res = _run(image, "services_scenario.py")
    assert res.returncode == 0, res.stdout + res.stderr
    assert "ALL SERVICE SCENARIOS PASSED" in res.stdout


def test_real_dhcp_server(image):
    res = _run(image, "dhcp_scenario.py", privileged=True)
    assert res.returncode == 0, res.stdout + res.stderr
    assert "ALL DHCP SCENARIOS PASSED" in res.stdout


def test_scale_and_throughput(image):
    res = _run(image, "scale_scenario.py", privileged=True)
    assert res.returncode == 0, res.stdout + res.stderr
    assert "ALL SCALE SCENARIOS PASSED" in res.stdout


def _run_ha(image: str, negative: bool) -> subprocess.CompletedProcess:
    deploy = BACKEND.parent / "deploy"
    res = subprocess.run(
        ["docker", "run", "--rm", "--privileged", "-v", f"{BACKEND}:/src:ro", "-v", f"{deploy}:/deploy:ro", "-w", "/src",
         "-e", "PYTHONDONTWRITEBYTECODE=1", "-e", f"HA_NEGATIVE={int(negative)}", image, "python3",
         "/src/tests/integration/ha_scenario.py"],
        capture_output=True, text=True, timeout=300,
    )
    print(res.stdout, res.stderr)
    return res


def test_real_ha_failover_keeps_sessions(image):
    res = _run_ha(image, negative=False)
    assert res.returncode == 0, res.stdout + res.stderr
    assert "ALL HA SCENARIOS PASSED" in res.stdout


def test_real_ha_failover_without_state_sync_breaks_sessions(image):
    """Negative control: proves the test above depends on conntrackd, not on loose TCP tracking."""
    res = _run_ha(image, negative=True)
    assert res.returncode == 0, res.stdout + res.stderr
    assert "NEGATIVE CONTROL PASSED" in res.stdout
