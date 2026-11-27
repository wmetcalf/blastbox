"""AG3 (marla full2) preflight: a helper that cannot serve the pool's uplink (no net/1, the
uplink not declared) no longer refuses the FC tier -- the dispatcher starts it OFFLINE (ERROR)
and re-decides at each base rebuild -- so fc-jailer WARNs and preflight's exit code is 0, as
the dispatcher's (the Z9/AA1 principle)."""
from __future__ import annotations

import pytest

from blastbox.host import preflight as pf
from blastbox.host.preflight import Status

from .test_fc_net_preflight import _MAP, _NEW, _OLD, _UPLINK_ENV, _net_host, _uplink_map
from .test_preflight import _by_name, _healthy

_OFFLINE = "the FC tier starts offline; egress runs cold"


@pytest.mark.parametrize("hello", [_OLD, {**_NEW, "uplinks": {"registry": {"kind": "routed"}}}],
                         ids=["no-net1", "uplink-not-offered"])
def test_fc_jailer_warns_and_preflight_exits_0(hello):
    host = _healthy(env=dict(_UPLINK_ENV))
    host.jail = (hello, "", "")
    checks = pf.run_preflight(host, ["firecracker"])
    c = _by_name(checks)["fc-jailer"]
    assert c.status is Status.WARN, c.detail
    assert "cannot serve this networked Firecracker pool" in c.detail and _OFFLINE in c.detail
    assert not [x for x in checks if x.status is Status.FAIL], [
        (x.name, x.detail) for x in checks if x.status is Status.FAIL]
    assert pf.exit_code(checks) == 0


def test_a_root_run_warns_for_an_uplink_the_helper_does_not_declare():
    host = _net_host()
    host.files[_MAP] = _uplink_map(registry="proxy-only")
    c = _by_name(pf.run_preflight(host, ["firecracker"]))["fc-jailer"]
    assert c.status is Status.WARN, c.detail
    assert "does not declare uplink" in c.detail and _OFFLINE in c.detail


def test_an_invalid_uplink_list_still_fails():
    host = _healthy(env={**_UPLINK_ENV, "BLASTBOX_FC_NET_UPLINK": "a,b"})
    host.jail = (_NEW, "", "")
    assert _by_name(pf.run_preflight(host, ["firecracker"]))["fc-jailer"].status is Status.FAIL


def test_a_root_run_exits_0_for_an_undeclared_uplink():
    host = _net_host()
    host.files[_MAP] = _uplink_map(registry="proxy-only")
    checks = pf.run_preflight(host, ["firecracker"])
    assert pf.exit_code(checks) == 0, [(x.name, x.detail) for x in checks
                                        if x.status is Status.FAIL]
