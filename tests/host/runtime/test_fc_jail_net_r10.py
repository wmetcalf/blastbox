"""Marla round 10/11 pins (PR3): AA6 (a down gateway is reported as one, not as a stale host
read), AA7 (the Z6 inode seam and the Z3 hello route-read error, each pinned against its
revert), and AB-S (host reads are SERIALISED with their verdict and publish -- this replaced
round 10's sequence numbers, whose pins are retired)."""
import os
import subprocess
import threading
import time

import pytest

from blastbox.host.runtime import fc_jail_helper as h

from .test_fc_jail_helper import _cfg
from .test_fc_jail_net import UPLINK, UPNS, NetEnv, _code


@pytest.fixture
def net(tmp_path):
    yield NetEnv(tmp_path)      # its children are reaped by the runtime conftest (AB7)


# --- AA6 -----------------------------------------------------------------------------------
def test_aa6_a_down_gateway_is_reported_as_one_not_as_a_stale_host_read(tmp_path):
    net = NetEnv(tmp_path)
    net.gen()
    real = net.helper._run
    once = {"n": 0}

    def run(argv, **kw):
        if "route" in argv and "all" in argv and "-n" not in argv and "type" not in argv and once["n"] == 0:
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
        if "route" in argv and "all" in argv and "-n" not in argv and "type" not in argv:
            raise subprocess.TimeoutExpired(argv, 10)
        return real(argv, **kw)
    net.helper._run = run
    assert net.helper.check_net_pools() is False
    reply, _ = net.helper.op_hello(net.owner, {"op": "hello"}, [])
    assert "cannot read the host's routes" in reply["uplinks"][UPLINK]["error"]


# --- AB-S: serialised host reads ------------------------------------------------------------
_CONFLICT = [{"dst": "10.250.0.0/29", "dev": "eth9"}]


def _parkable(helper, which):
    """Wrap helper._run so the FIRST `ip` host read of ``which`` ("route"/"addr") parks."""
    real = helper._run
    parked, go, ran = threading.Event(), threading.Event(), []

    def run(argv, **kw):
        if which in argv and "-n" not in argv and ("show" in argv):
            ran.append(threading.current_thread().name)
            if not parked.is_set():
                parked.set()
                assert go.wait(10)
        return real(argv, **kw)
    helper._run = run
    return parked, go, ran


def test_abs_host_reads_never_overlap(net):
    """While A's host read is inside `ip`, B's read has not started (B waits on the lock)."""
    parked, go, ran = _parkable(net.helper, "route")
    a = threading.Thread(target=net.helper.check_net_pools, name="A")
    a.start()
    assert parked.wait(5)
    b = threading.Thread(target=net.helper.read_host_addresses, name="B")
    b.start()
    b.join(0.3)
    assert b.is_alive() and ran == ["A"]           # B is blocked, not reading
    go.set()
    a.join(5)
    b.join(5)
    assert not a.is_alive() and not b.is_alive()


def _park_first_read(helper, which, *, fail=False):
    """The FIRST host read of ``which`` parks BEFORE it observes the kernel (then, with
    ``fail``, times out); every later read runs normally."""
    real = helper._run
    parked, go, state = threading.Event(), threading.Event(), {"first": True}

    def run(argv, **kw):
        if (which in argv and "-n" not in argv and "show" in argv and state["first"]
                and (which != "route" or ("all" in argv and "type" not in argv))):
            state["first"] = False
            parked.set()
            assert go.wait(10)
            if fail:
                raise subprocess.TimeoutExpired(argv, 10)
        return real(argv, **kw)
    helper._run = run
    return parked, go


def _then_another_read(helper, read):
    """Start a second read while the first is parked, give it a moment to finish (it does on
    unserialised code; under AB-S it waits on the lock), and return its thread."""
    b = threading.Thread(target=read, name="B")
    b.start()
    b.join(0.3)
    return b


def test_abs_a_spawns_own_read_decides(net):
    """The start-order inversion (AB4): A's read starts first and parks; B reads clean; the
    routes change; A's read then SEES the conflict -- A is refused, never admitted on B's
    older verdict. The same holds for a new host /32 at net_up."""
    net.gen()
    parked, go = _park_first_read(net.helper, "route")
    out: dict = {}

    def spawn_a():
        out["code"] = _code(lambda: net.spawn_restore())
    a = threading.Thread(target=spawn_a, name="A")
    a.start()
    assert parked.wait(5)
    b = _then_another_read(net.helper, net.helper.check_net_pools)
    net.fake.host_routes = _CONFLICT
    go.set()
    a.join(10)
    b.join(10)
    assert out["code"] == "uplink_unavailable" and "overlaps" in net.helper._net_bad


def test_abs_a_net_ups_own_address_read_decides(net):
    net.gen()
    jail, _ = net.spawn_restore()
    parked, go = _park_first_read(net.helper, "addr")
    out: dict = {}
    a = threading.Thread(target=lambda: out.setdefault("v", net.helper._host_view(jail)),
                         name="A")
    a.start()
    assert parked.wait(5)
    b = _then_another_read(net.helper, net.helper.read_host_addresses)
    net.fake.host_addrs = [{"addr_info": [{"family": "inet", "local": "198.51.100.7"}]}]
    go.set()
    a.join(10)
    b.join(10)
    assert "198.51.100.7/32" in out["v"][0]


@pytest.mark.parametrize("which,read,text", [
    ("route", "check_net_pools", "cannot read the host's routes"),
    ("addr", "read_host_addresses", "cannot read the host's addresses")])
def test_abs_a_refused_op_names_its_own_read_error(net, which, read, text):
    """AB6: A's own read fails after B's succeeded -- A's refusal names A's error, never an
    empty or shared one."""
    net.gen()
    parked, go = _park_first_read(net.helper, which, fail=True)
    out: dict = {}

    def spawn_a():
        try:
            net.spawn_restore()
        except h.HelperError as exc:
            out["exc"] = exc
    a = threading.Thread(target=spawn_a, name="A")
    a.start()
    assert parked.wait(5)
    b = _then_another_read(net.helper, getattr(net.helper, read))
    go.set()
    a.join(10)
    b.join(10)
    exc = out["exc"]
    assert exc.code == "uplink_unavailable"
    assert text in exc.detail and "timed out" in exc.detail


def test_abs_hello_shows_the_latest_reads_error(net):
    """AB5: a clean read A starts first and parks; a read B fails; A lands. Whatever finishes
    LAST decides hello's error -- under AB-S that is B (it waited for A), so the failure shows."""
    real = net.helper._run
    parked, go, n = threading.Event(), threading.Event(), {"route": 0}

    def run(argv, **kw):
        if "route" in argv and "-n" not in argv and "show" in argv and "type" not in argv:
            n["route"] += 1
            if n["route"] == 1:
                parked.set()
                assert go.wait(10)
            else:
                raise subprocess.TimeoutExpired(argv, 10)
        return real(argv, **kw)
    net.helper._run = run
    a = threading.Thread(target=net.helper.check_net_pools, name="A")
    a.start()
    assert parked.wait(5)
    b = _then_another_read(net.helper, net.helper.check_net_pools)
    go.set()
    a.join(10)
    b.join(10)
    reply, _ = net.helper.op_hello(net.owner, {"op": "hello"}, [])
    assert "cannot read the host's routes" in reply["uplinks"][UPLINK].get("error", "")
    net.helper._run = real
    assert net.helper.check_net_pools() is True     # a later clean read clears it
    reply, _ = net.helper.op_hello(net.owner, {"op": "hello"}, [])
    assert "error" not in reply["uplinks"][UPLINK]


def test_abs_a_wedged_holder_refuses_waiters_within_the_timeout(net):
    """A holder wedged inside `ip` refuses a waiter once the (shrunk) lock timeout passes --
    with a non-empty reason; the waiter never reads concurrently."""
    net.gen()
    net.helper.host_read_timeout = 0.2
    parked, go, ran = _parkable(net.helper, "addr")
    a = threading.Thread(target=net.helper.read_host_addresses, name="A")
    a.start()
    assert parked.wait(5)
    t0 = time.monotonic()
    try:
        with pytest.raises(h.HelperError) as exc:
            net.spawn_restore()
        took = time.monotonic() - t0
    finally:
        go.set()
        a.join(5)
    assert exc.value.code == "uplink_unavailable" and "still running" in exc.value.detail
    assert took < 2.0 and ran == ["A"]
