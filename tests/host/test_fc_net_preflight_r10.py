"""Marla round 10 pins (PR4): AA1 (fc-net stays soft only for a skipped, deferred or
unselected FC tier -- an ADMITTED warm overflow tier keeps its root FAIL), AA6's preflight half,
and AA7's Z9 pin (fc-net is never a startup gate)."""
import subprocess

import pytest

from blastbox.host import preflight as pf

from .runtime.test_fc_jail_net import UPLINK, UPNS, NetEnv
from .test_fc_net_preflight import _MAP, _net_host, _uplink_map
from .test_preflight import _by_name

CASCADE = {"BLASTBOX_POOL_RUNTIME": "cascade", "BLASTBOX_POOL_TIERS": "gvisor:2,firecracker:2",
           "BLASTBOX_POOL_WARM_SNAPSHOT": "1"}
FW = "*nat\n:BFCN_3f2a9c1d0b7e4a5f6c8d - [0:0]\n"


@pytest.fixture(autouse=True)
def _networked_runtime(monkeypatch):
    """These checks judge a pool against the networked dispatcher (PR 5), whose FC runtime
    reads BLASTBOX_FC_NET_UPLINK; without it they skip (AG6, test_fc_net_preflight_full2)."""
    monkeypatch.setattr(pf, "_runtime_reads_fc_net_uplink", lambda: True)


# --- AA1 -----------------------------------------------------------------------------------
def test_aa1_an_admitted_warm_fc_tier_keeps_its_root_fc_net_fail():
    host = _net_host(env=CASCADE, ruleset=FW)
    checks = pf.run_preflight(host, ["gvisor", "firecracker"], explicit=False)
    assert _by_name(checks)["fc-net"].status is pf.Status.FAIL and pf.exit_code(checks) == 1
    host = _net_host(env=CASCADE, snmp_forwarding=1)
    host.files[_MAP] = _uplink_map(mailtor="proxy-only")
    checks = pf.run_preflight(host, ["gvisor", "firecracker"], explicit=False)
    assert _by_name(checks)["fc-net"].status is pf.Status.FAIL and pf.exit_code(checks) == 1


def test_aa1_a_skipped_warm_fc_tier_still_downgrades_fc_net():
    """Z9's intent survives: a tier skipped for another reason makes fc-net moot."""
    host = _net_host(env={**CASCADE, "BLASTBOX_FC_KERNEL": ""}, ruleset=FW)
    checks = pf.run_preflight(host, ["gvisor", "firecracker"], explicit=False)
    assert "firecracker" in pf._skipped_overflow_tiers(checks, host.env)
    assert _by_name(checks)["fc-net"].status is pf.Status.WARN


def test_aa1_the_gvisor_rootfs_warm_downgrade_is_unchanged():
    env = {"BLASTBOX_POOL_RUNTIME": "cascade", "BLASTBOX_POOL_TIERS": "firecracker:2,gvisor:2"}
    out = pf._downgrade_overflow([pf.Check("gvisor-rootfs", pf.Status.FAIL, "no rootfs")], env)
    assert out[0].status is pf.Status.WARN and "never becomes ready" in out[0].detail


def test_aa6_preflight_gives_the_gateway_hint_for_a_down_gateway(tmp_path):
    net = NetEnv(tmp_path)
    net.gen()
    real = net.helper._run
    once = {"n": 0}

    def run(argv, **kw):
        if "route" in argv and "table" in argv and "-n" not in argv and once["n"] == 0:
            once["n"] = 1
            raise subprocess.TimeoutExpired(argv, 10)
        return real(argv, **kw)
    net.helper._run = run
    net.helper.check_net_pools()
    path = net.fake.netns_dir / UPNS
    path.unlink()
    net.ns.info.pop(str(path))
    reply, _ = net.helper.op_hello(net.owner, {"op": "hello"}, [])
    assert "error" not in reply["uplinks"][UPLINK]
    problem, _ = pf._jail_net_offer(reply, {"BLASTBOX_FC_NET_UPLINK": UPLINK})
    assert "gateway container up" in problem


# --- AA7 -----------------------------------------------------------------------------------
def test_aa7_z9_fc_net_is_never_a_startup_gate():                   # z9_startup_gate
    env = {**_net_host(env=CASCADE).env}
    assert pf._fc_config_refusal(env) == ""
    checks = [pf.Check("fc-net", pf.Status.FAIL, "proxy-only gateway must not forward")]
    assert "firecracker" not in pf._skipped_overflow_tiers(checks, env)


# --- AB1/AB2 (marla round 11): fc-net is soft ONLY for a tier dropped at startup or unselected
def _deferred_root(case):
    if case == "fcnetd_chain":
        host = _net_host(env=CASCADE, ruleset=FW)
    else:
        host = _net_host(env=CASCADE, snmp_forwarding=1)
        host.files[_MAP] = _uplink_map(mailtor="proxy-only")
    host.jail = (None, "unreachable", "/run/blastbox-fc-jail/helper.sock: No such file")
    return host


@pytest.mark.parametrize("case", ["fcnetd_chain", "proxy_only_forwards"])
def test_ab1_a_deferred_fc_tier_keeps_its_root_fc_net_fail(case):
    """D1b: deferred means admitted later -- nothing re-judges the host firewall or a gateway's
    forwarding once the helper answers, so these stay FAIL (exit 1)."""
    checks = pf.run_preflight(_deferred_root(case), ["gvisor", "firecracker"], explicit=False)
    assert _by_name(checks)["fc-net"].status is pf.Status.FAIL and pf.exit_code(checks) == 1


def test_ab1_a_deferred_fc_tiers_own_undecided_fc_jailer_still_warns():
    """D1a control: fc-jailer's own undecided FAIL is still softened (deferred)."""
    checks = pf.run_preflight(_deferred_root("fcnetd_chain"), ["gvisor", "firecracker"],
                              explicit=False)
    c = _by_name(checks)["fc-jailer"]
    assert c.status is pf.Status.WARN and "defers it" in c.detail


def _down_hello(err):
    import copy

    from .test_fc_net_preflight import _NEW
    hello = copy.deepcopy(_NEW)
    hello["identity"] = "nsid"
    hello["uplinks"]["mailtor"]["netns_ino"] = None
    if err:
        hello["uplinks"]["mailtor"]["error"] = err
    return hello


@pytest.mark.parametrize("err", [None,
                                 "--net-pool 10.252.0.0/16 overlaps host route 10.252.1.0/24"])
def test_ab2_a_down_uplink_on_an_overflow_fc_tier_fails_at_the_dispatcher_uid(err):
    """F3d: hello LISTS the down uplink, so select_snapshot_runtime admits the tier -- fc-jailer
    is no startup gate then, and fc-net keeps its FAIL."""
    host = _net_host(env=CASCADE, root=False, hello=_down_hello(err))
    checks = pf.run_preflight(host, ["gvisor", "firecracker"], explicit=False)
    by = _by_name(checks)
    assert by["fc-net"].status is pf.Status.FAIL and pf.exit_code(checks) == 1
    assert "skips it at startup" not in by["fc-jailer"].detail


def test_ab2_an_undeclared_uplink_no_longer_skips_the_overflow_tier():
    """F3c, amended by AG3: an uplink hello does not list starts the tier OFFLINE at selection
    -- a net reason never skips an overflow FC tier (other skip reasons still do)."""
    from .test_fc_net_preflight import _NEW
    hello = {**_NEW, "identity": "nsid",
             "uplinks": {"registry": {"kind": "proxy-only", "netns_ino": 556}}}
    host = _net_host(env=CASCADE, root=False, hello=hello)
    checks = pf.run_preflight(host, ["gvisor", "firecracker"], explicit=False)
    by = _by_name(checks)
    assert "skips it at startup" not in by["fc-jailer"].detail
    assert by["fc-jailer"].status is pf.Status.WARN and "starts offline" in by["fc-jailer"].detail
    assert by["fc-net"].status is pf.Status.WARN and pf.exit_code(checks) == 0


def _root_fail(case, env):
    """A root run whose fc-net FAILs for ``case`` -- each root-only F4 row of round 11's table."""
    if case == "F4a_host_ruleset":
        return _net_host(env=env, ruleset=FW)
    if case == "F4e_proxy_only_forwards":
        host = _net_host(env=env, snmp_forwarding=1)
        host.files[_MAP] = _uplink_map(mailtor="proxy-only")
        return host
    host = _net_host(env=env)
    if case == "F4b_not_in_uplink_map":
        host.files[_MAP] = _uplink_map(registry="proxy-only")
    elif case == "F4c_netns_not_bound":
        host.ns_inodes = {}
    elif case == "F4d_no_gateway_process":
        host.links.pop("/proc/4242/ns/net", None)
    return host


# F4b (the uplink not in uplinks.json) left the hard rows with AG3: the tier starts offline.
_F4 = ["F4a_host_ruleset", "F4c_netns_not_bound",
       "F4d_no_gateway_process", "F4e_proxy_only_forwards"]


@pytest.mark.parametrize("case", _F4)
@pytest.mark.parametrize("branch", ["D1b_deferred", "D4_warm_admitted", "primary_fc"])
def test_every_hard_row_of_the_round11_table_stays_fail(case, branch):
    """Round 11's table, every row that must stay HARD: each root-only fc-net FAIL source on a
    deferred overflow tier (D1b), an admitted warm overflow tier (D4) and a primary FC tier."""
    if branch == "D4_warm_admitted" and case == "F4b_not_in_uplink_map":
        # Not an admitted tier: with the helper up, root fc-jailer fails the same undeclared
        # uplink as a startup gate and select_snapshot_runtime refuses it -- the tier really
        # is dropped (D2), so fc-net is soft there by the table's own rule.
        pytest.skip("D2 (dropped at startup), not D4")
    env = {"BLASTBOX_POOL_RUNTIME": "firecracker"} if branch == "primary_fc" else CASCADE
    host = _root_fail(case, env)
    if branch == "D1b_deferred":
        host.jail = (None, "unreachable", "/run/blastbox-fc-jail/helper.sock: No such file")
    tiers = ["firecracker"] if branch == "primary_fc" else ["gvisor", "firecracker"]
    checks = pf.run_preflight(host, tiers, explicit=False)
    assert _by_name(checks)["fc-net"].status is pf.Status.FAIL, _by_name(checks)["fc-net"].detail
    assert pf.exit_code(checks) == 1
