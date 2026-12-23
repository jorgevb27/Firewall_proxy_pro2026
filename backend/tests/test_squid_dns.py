import pytest

from fwpro.proxy.squid import render_squid
from tests.factories import sample_state


@pytest.mark.parametrize("dns, expected", [
    ({"enabled": True, "upstream": ["8.8.8.8"]}, "127.0.0.1"),
    ({"enabled": False, "upstream": ["9.9.9.9"]}, "9.9.9.9"),
    ({"enabled": False}, "1.1.1.1 8.8.8.8"),
])
def test_squid_never_depends_on_the_host_resolver(dns, expected):
    conf = render_squid(sample_state(proxy={"enabled": True}, dns=dns)).conf
    assert f"\ndns_nameservers {expected}\n" in conf
