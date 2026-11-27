"""Marla round 10 pins (PR4): AA1 (fc-net stays soft only for a skipped, deferred or
unselected FC tier -- an ADMITTED warm overflow tier keeps its root FAIL), AA6's preflight half,
and AA7's Z9 pin (fc-net is never a startup gate)."""
import subprocess

from blastbox.host import preflight as pf

from .runtime.test_fc_jail_net import UPLINK, UPNS, NetEnv
from .test_fc_net_preflight import _MAP, _net_host, _uplink_map
from .test_preflight import _by_name

CASCADE = {"BLASTBOX_POOL_RUNTIME": "cascade", "BLASTBOX_POOL_TIERS": "gvisor:2,firecracker:2",
           "BLASTBOX_POOL_WARM_SNAPSHOT": "1"}
FW = "*nat\n:BFCN_3f2a9c1d0b7e4a5f6c8d - [0:0]\n"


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
