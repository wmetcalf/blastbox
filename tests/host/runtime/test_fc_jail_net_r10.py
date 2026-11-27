"""Marla round 10 pins (PR3): AA2 (host reads are ordered by a monotonic sequence), AA6 (a
down gateway is reported as one, not as a stale host read), AA7 (the Z6 inode seam and the Z3
hello route-read error, each pinned against its revert)."""
import os
import subprocess
import threading

from blastbox.host.runtime import fc_jail_helper as h

from .test_fc_jail_helper import _cfg
from .test_fc_jail_net import UPLINK, UPNS, NetEnv


# --- AA2 -----------------------------------------------------------------------------------
def _interleave(tmp_path, a_sees_conflict):
    """A reads first and parks; the routes change; B reads and checks; then A lands."""
    net = NetEnv(tmp_path)
    net.gen()
    helper = net.helper
    conflict = [{"dst": "10.250.0.0/29", "dev": "eth9"}]
    net.fake.host_routes = conflict if a_sees_conflict else []
    real_run = helper._run
    a_read, a_go = threading.Event(), threading.Event()

    def run(argv, **kw):
        out = real_run(argv, **kw)
        if threading.current_thread().name == "A" and "route" in argv and "-n" not in argv:
            a_read.set()
            a_go.wait(5)
        return out
    helper._run = run
    a = threading.Thread(target=helper.check_net_pools, name="A")
    a.start()
    assert a_read.wait(5)
    net.fake.host_routes = [] if a_sees_conflict else conflict
    real_check = helper.check_net_pools

    def b_check():
        ok = real_check()
        a_go.set()
        a.join(5)
        return ok
    helper.check_net_pools = b_check
    return net, helper


def test_aa2_an_older_clean_read_never_clears_a_newer_conflict(tmp_path):
    net, helper = _interleave(tmp_path, a_sees_conflict=False)
    try:
        net.spawn_restore()
        raise AssertionError("B spawned over a conflict its own read found")
    except h.HelperError as exc:
        assert exc.code == "uplink_unavailable"
    assert "overlaps" in helper._net_bad


def test_aa2_an_older_conflict_read_never_reinstates_a_cleared_one(tmp_path):
    net, helper = _interleave(tmp_path, a_sees_conflict=True)
    _, reply = net.spawn_restore()
    assert reply["net"]["guest_cidr"] and helper._net_bad == ""


# --- AA6 -----------------------------------------------------------------------------------
def test_aa6_a_down_gateway_is_reported_as_one_not_as_a_stale_host_read(tmp_path):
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
    assert "error" not in reply["uplinks"][UPLINK]      # preflight then gives the gateway hint


# --- AA7 -----------------------------------------------------------------------------------
def test_aa7_z6_the_production_inode_seam_never_reads_an_identity(tmp_path):
    # z6_default_seam_identity: the DEFAULT (ns_inspect=None) seam is a bare os.stat.
    helper = h.Helper(_cfg(tmp_path), popen=None, run=None, apparmor_enabled=False,
                      fchown=lambda *a: None, lchown=lambda *a: None, identity="nsid")

    def no_identity_reads(path):
        raise AssertionError(f"identity read of {path}")
    helper._ns_inspect = no_identity_reads
    assert helper._ns_ino("/proc/self/ns/net") == os.stat("/proc/self/ns/net").st_ino


def test_aa7_z3_hello_names_a_failed_host_route_read(tmp_path):     # z3_hello_no_routes_err
    net = NetEnv(tmp_path)
    net.gen()
    real = net.helper._run

    def run(argv, **kw):
        if "route" in argv and "table" in argv and "-n" not in argv:
            raise subprocess.TimeoutExpired(argv, 10)
        return real(argv, **kw)
    net.helper._run = run
    assert net.helper.check_net_pools() is False
    reply, _ = net.helper.op_hello(net.owner, {"op": "hello"}, [])
    assert "cannot read the host's routes" in reply["uplinks"][UPLINK]["error"]


def test_aa2_an_older_address_read_never_overwrites_a_newer_one(tmp_path):
    """AA2, same guard on read_host_addresses: A reads first and parks, a new host address
    appears, B's read sees it, then A lands -- the newer list (with the address) stands."""
    import json as _json

    net = NetEnv(tmp_path)
    helper = net.helper
    real_run = helper._run
    old = [{"addr_info": [{"family": "inet", "local": "203.0.113.10"}]}]
    new = [{"addr_info": [{"family": "inet", "local": "203.0.113.10"},
                          {"family": "inet", "local": "198.51.100.7"}]}]
    view = {"addrs": old}
    a_read, a_go = threading.Event(), threading.Event()

    def run(argv, **kw):
        if "addr" in argv and "show" in argv:
            out = subprocess.CompletedProcess(argv, 0, _json.dumps(view["addrs"]).encode(), b"")
            if threading.current_thread().name == "A":
                a_read.set()
                a_go.wait(5)
            return out
        return real_run(argv, **kw)
    helper._run = run
    a = threading.Thread(target=helper.read_host_addresses, name="A")
    a.start()
    assert a_read.wait(5)
    view["addrs"] = new
    assert helper.read_host_addresses()
    a_go.set()
    a.join(5)
    assert "198.51.100.7/32" in helper._host_blackholes
