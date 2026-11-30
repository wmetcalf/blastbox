"""net/1 helper: marla full-sweep fixes (Z3, Z4, Z5, Z6)."""
from __future__ import annotations

import ipaddress
import subprocess
import threading

import pytest

from blastbox.host.runtime import fc_jail_helper as h

from .test_fc_jail_helper import JID, JID2
from .test_fc_jail_net import UPNS, NetEnv, _code, _ns

JID3 = "2d6b8f30-3333-4444-8555-b66677778888"


@pytest.fixture
def net(tmp_path):
    e = NetEnv(tmp_path)
    yield e
    for jail in list(e.helper._jails.values()):
        if jail.proc is not None and jail.proc.poll() is None:
            jail.proc.kill()
            jail.proc.wait(5)


def _route_reads(net, fail_first=0):
    real = net.helper._run
    calls = {"n": 0}

    def run(argv, **kw):
        if "route" in argv and "all" in argv and "-n" not in argv and "type" not in argv:
            calls["n"] += 1
            if calls["n"] <= fail_first:
                raise subprocess.TimeoutExpired(argv, 10)
        return real(argv, **kw)
    net.helper._run = run
    return calls


# --------------------------------------------------------------------------- Z3
def test_a_transient_route_read_refuses_only_that_spawn_and_never_latches(net):
    """Z3 (S2 pattern): one timed-out host-route read refuses THAT op; nothing latches."""
    net.gen()
    calls = _route_reads(net, fail_first=1)
    assert net.helper.check_net_pools() is False
    assert net.helper._net_bad == "" and net.helper._host_routes_err
    _, reply = net.spawn_restore()                       # re-checked: clean now
    assert reply["net"]["guest_cidr"] and calls["n"] >= 2
    assert net.helper._host_routes_err == ""


def test_a_route_read_failure_during_a_spawn_refuses_that_spawn_as_transient(net):
    net.gen()
    _route_reads(net, fail_first=99)
    with pytest.raises(h.HelperError) as exc:
        net.spawn_restore()
    assert exc.value.code == "uplink_unavailable" and "routes" in exc.value.detail
    assert net.helper._net_bad == ""


def test_a_conflict_clears_once_its_route_goes(net):
    """An fc-netd-shaped host route overlapping the pool refuses networked spawns; once it is
    gone the next spawn succeeds -- no helper restart."""
    net.gen()
    net.fake.host_routes = [{"dst": "10.250.0.0/30", "dev": "bfc0123456789a",
                             "protocol": "kernel", "scope": "link"}]
    net.helper.check_net_pools()
    assert "overlaps" in net.helper._net_bad
    assert _code(lambda: net.spawn_restore()) == "uplink_unavailable"
    net.fake.host_routes = []
    _, reply = net.spawn_restore()
    assert reply["net"]["guest_cidr"] and net.helper._net_bad == ""


def test_a_conflict_that_appears_after_startup_refuses_the_next_spawn(net):
    net.gen()
    net.helper.check_net_pools()
    assert net.helper._net_bad == ""
    net.fake.host_routes = [{"dst": "10.250.0.0/29", "dev": "eth9"}]
    assert _code(lambda: net.spawn_restore()) == "uplink_unavailable"
    assert "overlaps" in net.helper._net_bad


def test_the_default_guest_pool_avoids_fc_netds_pool(monkeypatch):
    """fc-netd (0.1.46+g8089a91) puts 10.250.0.0/16 on host taps."""
    # --cgroup-parent defaults to auto, which moves THIS process into a new cgroup: never
    # from a test (CI runners refuse it; a dev box silently accepts it).
    monkeypatch.setattr(h, 'delegate_own_cgroup', lambda *a: pytest.fail('test delegated its cgroup'))
    args = h.parse_args(["--socket", "/run/x/h.sock", "--socket-group", "0",
                         "--allow-uid", "10001", "--firecracker", "/fc", "--jailer", "/j",
                         "--cgroup-parent", "blastbox-test/jails"])
    pool = ipaddress.IPv4Network(args.net_pool)
    assert not pool.overlaps(ipaddress.IPv4Network("10.250.0.0/16"))
    assert not pool.overlaps(ipaddress.IPv4Network(args.link_pool))


# --------------------------------------------------------------------------- Z4
def _req(jid):
    return h.validate_request({"op": "spawn", "jail": jid, "mode": "restore", "kernel": None,
                               "rootfs": None, "gen": "g" + "a" * 32, "outdisk_mib": 16,
                               "mem_mib": 64, "vcpus": 1, "ready_listener": False,
                               "net": "mailtor"}, 0)


def test_a_stale_prepare_never_sweeps_a_live_jails_peer_or_records_the_old_generation(net):
    """Z4: a prepare whose generation went stale re-verifies under the prepare lock and leaves
    the new gateway alone; a same-generation sweep lists BEFORE it snapshots the live set."""
    net.gen()
    up = net.helper._uplinks["mailtor"]
    net.spawn_restore(jail_id=JID)
    g1 = net.helper._prepared_ino["mailtor"]
    net.ns.info[str(net.fake.netns_dir / UPNS)] = _ns(ino=556)   # the gateway restarts
    net.fake.links[UPNS] = {}
    helper = net.helper
    helper._prepare_for_spawn(net.owner, _req(JID2))
    g2 = helper._prepared_ino["mailtor"]
    assert g2 != g1
    real_peers, real_prepare = helper._uplink_peers, helper._prepare_for_spawn
    state: dict = {}

    def peers_with_a_spawn_in_between(u):
        if not state:
            state["done"] = True
            helper._prepare_for_spawn = lambda *a: None
            try:
                helper.op_spawn(net.owner, _req(JID2), [])
            finally:
                helper._prepare_for_spawn = real_prepare
        return real_peers(u)
    helper._uplink_peers = peers_with_a_spawn_in_between
    helper._prepare_uplink(up, g1)                     # B: a stale generation
    assert helper._prepared_ino["mailtor"] == g2       # never records G1
    if JID2 in helper._jails:
        assert helper._jails[JID2].net_peer in net.fake.links[UPNS]
    # A same-generation sweep (the _uplink_bad re-prepare path) racing a registration keeps
    # the new jail's peer: the live set is snapshotted AFTER the listing.
    state.clear()

    def peers_with_another_spawn(u):
        if not state:
            state["done"] = True
            helper._prepare_for_spawn = lambda *a: None
            try:
                helper.op_spawn(net.owner, _req(JID3), [])
            finally:
                helper._prepare_for_spawn = real_prepare
        return real_peers(u)
    helper._uplink_peers = peers_with_another_spawn
    helper._prepare_uplink_once(up, g2)
    j3 = helper._jails[JID3]
    assert state and j3.net_peer in net.fake.links[UPNS]


# --------------------------------------------------------------------------- Z5
def test_destroy_waits_for_an_inflight_net_up(net):
    """Z5: _destroy takes jail.net_lock (busy without waiting), marks the jail isolated and
    only then deletes its netns -- an in-flight net_up finishes against its own netns."""
    net.gen()
    j1, _ = net.spawn_restore(jail_id=JID)
    j1.sealed = True
    parked, go = threading.Event(), threading.Event()
    real_view = h.Helper._host_view
    order: list[str] = []

    def parked_view(self, jail, *, fresh=True):
        parked.set()
        go.wait(5)
        return real_view(self, jail, fresh=fresh)
    h.Helper._host_view = parked_view
    try:
        t = threading.Thread(target=lambda: (net.helper.op_net_up(
            net.owner, {"op": "net_up", "jail": JID}, []), order.append("net_up")))
        t.start()
        assert parked.wait(5)
        j1.proc.kill()
        j1.proc.wait(5)                                  # the VMM exits on its own
        with pytest.raises(h.HelperError) as exc:
            net.helper._destroy(j1, wait=False)
        assert exc.value.code == "busy"
        d = threading.Thread(target=lambda: (net.helper._destroy(j1), order.append("destroy")))
        d.start()
        d.join(0.3)
        assert d.is_alive()                              # blocked behind the net_up
        go.set()
        t.join(5)
        d.join(5)
    finally:
        h.Helper._host_view = real_view
    assert order == ["net_up", "destroy"]
    assert j1.destroyed and j1.net_isolated
    assert _code(lambda: net.helper.op_net_up(net.owner, {"op": "net_up", "jail": JID}, [])) \
        in ("unknown_jail", "isolated", "exited")


# --------------------------------------------------------------------------- Z6
def test_verification_reads_one_identity_and_compares_the_rest_by_inode(net, tmp_path):
    """Z6: only the uplink's own netns gets the identity read; host, own, init-userns, caller
    and every jail netns are compared by inode (no ID read, none under the global lock)."""
    net.gen()
    for i in range(3):
        net.spawn_restore(jail_id=f"0ff1ce00-0000-4000-8000-00000000000{i}")
    seen: list = []
    inner = net.helper._ns_inspect

    def counting(path):
        seen.append(path)
        return inner(path)
    net.helper._ns_inspect = counting
    net.spawn_restore(jail_id=JID3)
    upath = str(net.fake.netns_dir / UPNS)
    assert seen and all(p == upath for p in seen), seen
