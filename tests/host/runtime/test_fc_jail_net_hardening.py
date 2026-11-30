"""net/1 hardening after the adversarial review (I1 helper side, I3, M1-M6).

I3: guest isolation from siblings, the host and metadata is the HELPER's guarantee, not the
gateway image's: blackhole routes in the jail netns, before forwarding. M1-M6: numeric netns
names, isolation vs net_up, teardown that never spins, per-owner uplink share, the caller's own
netns, gateway-netns pool overlap and late-appearing uplinks. I1: a root-readable uplink map so
a root preflight can inspect gateways without a hello.
"""
from __future__ import annotations

import errno
import ipaddress
import json
import os
import subprocess
import sys
import threading
import time

import pytest

from blastbox.host.runtime import fc_jail_helper as h

from .test_fc_jail_net import (CLONE_NEWNET, GEN, JID, JID2, NSID_OFFSET, UPLINK, UPNS, NetEnv,
                               _code, _ns, _SameUid)

JID3 = "2d6b8f3a-3333-4444-8555-b66677778888"


@pytest.fixture
def net(tmp_path):
    e = NetEnv(tmp_path)
    yield e
    for jail in list(e.helper._jails.values()):
        if jail.proc is not None and jail.proc.poll() is None:
            jail.proc.kill()
            jail.proc.wait(5)


def _route(fake, ns: str, ip: str) -> str:
    """Longest-prefix match over the simulated jail netns: connected /30 and /31 (from the
    addresses), blackholes, the default route and any via-routes. Returns the route kind."""
    addr = ipaddress.ip_address(ip)
    table: list[tuple[ipaddress.IPv4Network, str]] = []
    for ans, dev, cidr in fake.addrs:
        if ans == ns:
            table.append((ipaddress.ip_interface(cidr).network, f"connected:{dev}"))
    for rns, kind, dst, _ in fake.routes:
        if rns != ns:
            continue
        if kind == "blackhole":
            table.append((ipaddress.ip_network(dst), "blackhole"))
        elif kind == "default":
            table.append((ipaddress.ip_network("0.0.0.0/0"), "default"))
        else:
            table.append((ipaddress.ip_network(kind), "via"))
    hits = [(n.prefixlen, k) for n, k in table if addr in n]
    return max(hits)[1] if hits else "none"


# --------------------------------------------------------------------------- I3
def test_the_jail_blackholes_siblings_host_and_metadata_before_forwarding(net):
    net.gen()
    jail, reply = net.spawn_restore(jail_id=JID)
    _, other = net.spawn_restore(jail_id=JID2)
    jail.sealed = True
    net.helper.op_net_up(net.owner, {"op": "net_up", "jail": JID}, [])
    ns = f"bbfcj-{JID}"
    holes = {dst for rns, kind, dst, _ in net.fake.routes if rns == ns and kind == "blackhole"}
    for prefix in (net.cfg.net_pool, net.cfg.link_pool, "169.254.0.0/16", "127.0.0.0/8",
                   "0.0.0.0/8", "100.64.0.0/10", "224.0.0.0/4", "10.0.0.0/8", "172.16.0.0/12",
                   "192.168.0.0/16"):
        assert prefix in holes, prefix
    # The blackholes exist BEFORE forwarding is turned on.
    first_fwd = next(i for i, a in enumerate(net.fake.ran) if "net.ipv4.ip_forward=1" in a)
    last_hole = max(i for i, a in enumerate(net.fake.ran) if "blackhole" in a and ns in a)
    assert last_hole < first_fwd
    sibling = ipaddress.ip_interface(other["net"]["guest_cidr"]).ip
    own = ipaddress.ip_interface(reply["net"]["guest_cidr"]).ip
    assert _route(net.fake, ns, str(sibling)) == "blackhole"
    assert _route(net.fake, ns, str(ipaddress.ip_address(other["net"]["uplink_addr"]))) == \
        "blackhole"                                              # a sibling's link too
    assert _route(net.fake, ns, "169.254.169.254") == "blackhole"
    assert _route(net.fake, ns, "172.17.0.1") == "blackhole"     # docker bridge on the gateway
    assert _route(net.fake, ns, str(own)) == "connected:tap0"
    assert _route(net.fake, ns, reply["net"]["uplink_addr"]) == "connected:up0"
    assert _route(net.fake, ns, "93.184.216.34") == "default"   # the internet, via the gateway


def test_an_uplink_may_allow_exact_private_prefixes_only(net):
    up = h.parse_uplink("corp=/run/netns/bbgw-corp,exit=tor,allow=10.20.0.0/16+192.168.5.0/24")
    assert up.allow == ("10.20.0.0/16", "192.168.5.0/24")
    for bad in ("corp=/run/netns/x,exit=tor,allow=10.20.0.1/16",         # not an exact prefix
                "corp=/run/netns/x,exit=tor,allow=8.8.8.0/24",           # not private
                "corp=/run/netns/x,exit=tor,allow=169.254.0.0/16",       # metadata: never
                "corp=/run/netns/x,exit=tor,allow=0.0.0.0/0",
                "corp=/run/netns/x,exit=tor,allow=10.0.0.0/7"):
        with pytest.raises(ValueError):
            h.parse_uplink(bad)
    with pytest.raises(ValueError, match="overlap"):
        h.HelperConfig(**{**net.cfg.__dict__, "uplinks": (
            h.Uplink(name=UPLINK, netns=UPNS, allow=("10.250.0.4/30",), exit="tor"),)})


def test_an_allowed_prefix_is_routed_to_the_gateway_the_rest_stays_blackholed(tmp_path):
    e = NetEnv(tmp_path)
    try:
        up = h.Uplink(name=UPLINK, netns=UPNS, allow=("10.20.0.0/16",), exit="tor")
        e.helper.cfg = h.HelperConfig(**{**e.cfg.__dict__, "uplinks": (up,)})
        e.helper._uplinks = {UPLINK: up}
        e.gen()
        jail, _ = e.spawn_restore()
        jail.sealed = True
        e.helper.op_net_up(e.owner, {"op": "net_up", "jail": JID}, [])
        ns = f"bbfcj-{JID}"
        assert _route(e.fake, ns, "10.20.3.4") == "via"
        assert _route(e.fake, ns, "10.21.3.4") == "blackhole"
    finally:
        for j in list(e.helper._jails.values()):
            j.proc.kill()
            j.proc.wait(5)


# --------------------------------------------------------------------------- M1
@pytest.mark.parametrize("spec", ["m=/run/netns/1", "m=/run/netns/12345", "m=/run/netns/-x",
                                  "m=/run/netns/.x"])
def test_an_uplink_netns_must_start_with_a_letter(spec):
    """iproute2 reads an all-digit ``netns`` argument as a PID when the name is missing --
    "1" would be the host's netns."""
    with pytest.raises(ValueError):
        h.parse_uplink(spec)


# --------------------------------------------------------------------------- M2
def test_net_up_is_refused_once_the_jail_was_isolated(net):
    net.gen()
    jail, _ = net.spawn_restore()
    jail.sealed = True
    net.helper.op_signal(net.owner, {"op": "signal", "jail": JID, "sig": "TERM"}, [])
    assert _code(lambda: net.helper.op_net_up(net.owner, {"op": "net_up", "jail": JID}, [])) \
        in ("isolated", "exited")
    ns = f"bbfcj-{JID}"
    assert net.fake.sysctls.get((ns, "net.ipv4.ip_forward")) == "0"
    jail.proc.wait(5)


def test_isolation_waits_for_a_net_up_in_flight(net):
    net.gen()
    jail, _ = net.spawn_restore()
    jail.sealed = True
    gate, entered = threading.Event(), threading.Event()
    real = net.fake.run

    def slow(argv, **kw):
        if "net.ipv4.ip_forward=1" in argv:
            entered.set()
            gate.wait(5)
        return real(argv, **kw)
    net.helper._run = slow
    t = threading.Thread(target=lambda: net.helper.op_net_up(
        net.owner, {"op": "net_up", "jail": JID}, []), daemon=True)
    t.start()
    assert entered.wait(5)
    done = threading.Event()
    s = threading.Thread(target=lambda: (net.helper.op_signal(
        net.owner, {"op": "signal", "jail": JID, "sig": "KILL"}, []), done.set()), daemon=True)
    s.start()
    time.sleep(0.2)
    assert not done.is_set()                     # serialised behind net_up
    gate.set()
    t.join(5)
    s.join(5)
    # ...and the isolation that ran AFTER net_up is what stands.
    assert net.fake.sysctls[(f"bbfcj-{JID}", "net.ipv4.ip_forward")] == "0"
    jail.proc.wait(5)


# --------------------------------------------------------------------------- M3
def test_a_lagging_peer_never_makes_teardown_spin(net):
    net.gen()
    jail, _ = net.spawn_restore()
    net.kill(jail)
    net.fake.lagging_peers.add(jail.net_peer)
    t0 = time.monotonic()
    assert _code(lambda: net.destroy(jail)) == "cleanup_failed"
    net.helper.monitor_once()
    assert time.monotonic() - t0 < 0.5           # no busy wait, in the client or the monitor
    assert JID in net.helper._jails


def test_a_peer_that_outlives_the_grace_is_deleted_then_confirmed(net):
    net.gen()
    jail, _ = net.spawn_restore()
    net.kill(jail)
    peer = jail.net_peer
    net.fake.lagging_peers.add(peer)
    assert _code(lambda: net.destroy(jail)) == "cleanup_failed"
    net.helper._peer_grace_s = 0.0
    for _ in range(4):
        net.helper.monitor_once()
        if JID not in net.helper._jails:
            break
    assert JID not in net.helper._jails
    assert any(a[3:6] == ["link", "del", peer] for a in net.fake.ran)


# --------------------------------------------------------------------------- M4
def test_the_uplink_cap_is_per_dispatcher_with_a_global_total(tmp_path):
    e = NetEnv(tmp_path, max=1)
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    try:
        e.gen()
        e.spawn_restore(jail_id=JID)
        with pytest.raises(h.HelperError) as exc:
            e.spawn_restore(jail_id=JID2)
        assert exc.value.code == "exhausted" and "max=" in exc.value.detail
        other = e.helper.owner_for(child.pid, os.pidfd_open(child.pid))
        e.helper._gens[GEN].owner = other
        other.gens.add(GEN)
        e.owner, mine = other, e.owner
        e.spawn_restore(jail_id=JID3)            # another dispatcher still has its share
        assert len([j for j in e.helper._jails.values() if j.net_lease]) == 2
        assert h.Uplink(name="x", netns="y").total_max == 4 * h.UPLINK_MAX_JAILS
        e.owner = mine
    finally:
        for j in list(e.helper._jails.values()):
            j.proc.kill()
            j.proc.wait(5)
        child.kill()


# --------------------------------------------------------------------------- M5
def test_an_uplink_that_is_the_callers_own_netns_is_refused(net):
    net.gen()
    net.ns.info[f"/proc/{os.getpid()}/ns/net"] = _ns(ino=555, nstype=CLONE_NEWNET,
                                                          userns_ino=7)
    assert _code(lambda: net.spawn_restore()) == "uplink_unavailable"


# --------------------------------------------------------------------------- M6
def test_a_gateway_route_inside_a_pool_marks_the_uplink_unavailable(net):
    net.fake.ns_routes[UPNS] = [{"dst": "10.250.0.4/30", "dev": "eth0"}]
    net.helper.sweep_uplinks()
    assert "overlaps" in net.helper._uplink_bad[UPLINK]


def test_an_uplink_absent_at_startup_is_swept_and_checked_before_first_use(net):
    path = net.fake.netns_dir / UPNS
    path.unlink()
    info = net.ns.info.pop(str(path))
    net.helper.sweep_uplinks()                   # absent: skipped, not fatal
    net.fake.add_ns(UPNS)
    net.ns.info[str(path)] = info
    net.fake.links[UPNS]["bbu0123456789a"] = {"kind": "veth", "up": True}   # a stale peer
    net.gen()
    net.spawn_restore()
    assert "bbu0123456789a" not in net.fake.links[UPNS]
    net.fake.ns_routes[UPNS] = [{"dst": "10.251.0.0/29", "dev": "eth0"}]
    net.ns.info[str(path)] = _ns(ino=777, nstype=CLONE_NEWNET, userns_ino=7)   # replaced
    assert _code(lambda: net.spawn_restore(jail_id=JID2)) == "uplink_unavailable"


# --------------------------------------------------------------------------- I1 (helper side)
def test_the_helper_publishes_a_root_readable_uplink_map(net, tmp_path):
    out = tmp_path / "uplinks.json"
    net.helper.write_uplink_map(out)
    data = json.loads(out.read_text())
    assert data == {"features": ["net/1"], "identity": "nsid", "uplinks": {
        UPLINK: {"netns": UPNS, "kind": "routed", "exit": "tor", "max": 16, "total": 64, "allow": []}}}
    assert out.stat().st_mode & 0o777 == 0o640


# --------------------------------------------------------------------------- round 2: N1
@pytest.mark.parametrize("allow", [("172.16.0.0/12",), ("192.168.0.0/16",),
                                   ("10.20.0.0/16", "10.20.0.0/16")])
def test_an_allow_equal_to_a_blackhole_or_listed_twice_still_opens(tmp_path, allow):
    """N1: the allowed route must REPLACE its blackhole, not be added over it (EEXIST), and a
    duplicate must not be added twice -- either would fail every net_up."""
    up = h.Uplink(name=UPLINK, netns=UPNS, allow=allow, exit="tor")
    assert len(up.allow) == len(set(allow))
    e = NetEnv(tmp_path)
    try:
        e.helper.cfg = h.HelperConfig(**{**e.cfg.__dict__, "uplinks": (up,)})
        e.helper._uplinks = {UPLINK: up}
        e.gen()
        jail, _ = e.spawn_restore()
        jail.sealed = True
        e.helper.op_net_up(e.owner, {"op": "net_up", "jail": JID}, [])
        ns = f"bbfcj-{JID}"
        probe = str(ipaddress.ip_network(allow[0])[5])
        assert _route(e.fake, ns, probe) == "via"
        assert _route(e.fake, ns, "169.254.169.254") == "blackhole"
    finally:
        for j in list(e.helper._jails.values()):
            j.proc.kill()
            j.proc.wait(5)


# --------------------------------------------------------------------------- round 2: N2
@pytest.mark.parametrize("routes", [
    [{"dst": "0.0.0.0/1", "gateway": "10.8.0.1", "dev": "tun0"},       # OpenVPN def1
     {"dst": "128.0.0.0/1", "gateway": "10.8.0.1", "dev": "tun0"}],
    [{"dst": "10.0.0.0/8", "gateway": "10.8.0.1", "dev": "tun0"}],     # a pushed corporate /8
    [{"dst": "default", "gateway": "172.17.0.1", "dev": "eth0"}],
])
def test_supernet_gateway_routes_are_not_conflicts(net, routes):
    """N2: a supernet of a pool never mis-delivers -- the per-lease /30 and /31 are more
    specific. Only a route INSIDE a pool (or a connected one overlapping it) conflicts."""
    net.fake.ns_routes[UPNS] = routes
    net.helper.sweep_uplinks()
    net.gen()
    net.spawn_restore()


@pytest.mark.parametrize("route", [
    {"dst": "10.250.0.4/30", "gateway": "172.17.0.9", "dev": "eth0"},  # inside the net pool
    {"dst": "10.251.0.0/28", "dev": "eth1"},                           # equal to the link pool
    {"dst": "10.0.0.0/8", "dev": "eth1", "scope": "link", "protocol": "kernel"},  # connected
])
def test_a_gateway_route_inside_a_pool_marks_only_that_uplink_unavailable(net, route):
    net.fake.ns_routes[UPNS] = [route]
    net.helper.sweep_uplinks()                         # NOT fatal: offline FC keeps running
    reply, _ = net.helper.op_hello(net.owner, {"op": "hello"}, [])
    assert reply["uplinks"][UPLINK]["netns_ino"] is None
    assert "overlaps" in reply["uplinks"][UPLINK]["error"]
    net.gen()
    with pytest.raises(h.HelperError) as exc:
        net.spawn_restore()
    assert exc.value.code == "uplink_unavailable" and UPLINK in exc.value.detail


def test_a_bad_uplink_at_startup_leaves_the_helper_serving_offline_jails(net):
    net.fake.ns_routes[UPNS] = [{"dst": "10.250.0.4/30", "dev": "eth0", "scope": "link"}]
    net.fake.host_routes = [{"dst": "10.251.0.0/24", "dev": "eth9", "scope": "link",
                             "protocol": "kernel"}]                                   # connected
    net.helper.check_net_pools()                       # a host conflict disables net, not FC
    net.helper.sweep_uplinks()
    net.gen(net=None)
    jail, reply = net.spawn_restore(net=None)
    assert "net" not in reply and jail.proc.poll() is None


def test_net_up_on_an_uplink_that_went_bad_names_it(net):
    net.gen()
    jail, _ = net.spawn_restore()
    jail.sealed = True
    net.helper._uplink_bad[UPLINK] = "gateway route 10.250.0.0/24 overlaps --net-pool"
    with pytest.raises(h.HelperError) as exc:
        net.helper.op_net_up(net.owner, {"op": "net_up", "jail": JID}, [])
    assert exc.value.code == "uplink_unavailable" and UPLINK in exc.value.detail


def test_the_first_use_gateway_check_runs_outside_the_global_lock(net):
    """Nit: a slow sweep/route dump of a new gateway netns must not stall every client."""
    real = net.fake.run
    seen = []

    def run(argv, **kw):
        if "-j" in argv and UPNS in argv:
            seen.append(net.helper._lock._is_owned())  # type: ignore[attr-defined]
        return real(argv, **kw)
    net.helper._run = run
    net.gen()
    net.spawn_restore()
    assert seen and not any(seen)



# --------------------------------------------------------------------------- round 3
def _cfg_with(net, *allow):
    return h.HelperConfig(**{**net.cfg.__dict__, "uplinks": (
        h.Uplink(name=UPLINK, netns=UPNS, allow=tuple(allow), exit="tor"),)})


@pytest.mark.parametrize("which", ["net", "link"])
def test_an_allow_equal_to_a_lease_pool_is_refused(net, which):
    """R2-I1: allow=<a pool> used to pass and drop that pool's blackhole -- a sibling guest
    became reachable through the gateway."""
    pool = net.cfg.net_pool if which == "net" else net.cfg.link_pool
    with pytest.raises(ValueError, match="pool"):
        _cfg_with(net, pool)


@pytest.mark.parametrize("allow", ["10.0.0.0/8", "10.250.0.0/24", "10.250.0.4/30",
                                   "10.0.0.0/255.0.0.0"])
def test_an_allow_overlapping_a_lease_pool_in_any_way_is_refused(net, allow):
    with pytest.raises(ValueError, match="pool"):
        _cfg_with(net, allow)


def test_pool_blackholes_are_never_skipped_whatever_allow_says(net):
    """Defence in depth: even an Uplink built around the config check cannot lift a pool's
    blackhole -- only RFC1918 JAIL_BLACKHOLES entries may be replaced by an allow."""
    up = h.Uplink(name=UPLINK, netns=UPNS, exit="tor")
    object.__setattr__(up, "allow", (net.cfg.net_pool, net.cfg.link_pool, "169.254.0.0/16"))
    lease = net.helper._allocate_lease(up, 555)
    holes = {a[-1] for a in h.net_plumb_argvs(net.cfg, "bbfcj-x", 1, lease) if "blackhole" in a}
    for prefix in (net.cfg.net_pool, net.cfg.link_pool, "169.254.0.0/16"):
        assert prefix in holes, prefix
    net.helper._release_lease(lease)


@pytest.mark.parametrize("raw,canon", [("192.168.0.0/255.255.0.0", "192.168.0.0/16"),
                                       ("172.16.0.0/12", "172.16.0.0/12")])
def test_allow_entries_are_normalised_before_dedupe_and_skip(raw, canon):
    up = h.Uplink(name="x", netns="y", allow=(raw, canon))
    assert up.allow == (canon,)


@pytest.mark.parametrize("route", [
    {"dst": "10.0.0.0/8", "dev": "wg0", "scope": "link"},              # wg-quick AllowedIPs
    {"dst": "0.0.0.0/1", "dev": "tun0", "scope": "link"},              # tun2socks / tor
    {"dst": "128.0.0.0/1", "dev": "tun0", "scope": "link"},
])
def test_device_route_supernets_are_not_conflicts(net, route):
    net.fake.ns_routes[UPNS] = [route]
    net.helper.sweep_uplinks()
    assert UPLINK not in net.helper._uplink_bad
    net.gen()
    net.spawn_restore()


def test_a_device_route_inside_a_pool_still_conflicts(net):
    net.fake.ns_routes[UPNS] = [{"dst": "10.250.0.4/30", "dev": "eth1", "scope": "link"}]
    net.helper.sweep_uplinks()
    assert "overlaps" in net.helper._uplink_bad[UPLINK]


def test_a_networked_spawn_is_refused_after_a_host_route_conflict(net):
    net.fake.host_routes = [{"dst": "10.250.0.4/30", "dev": "eth9"}]
    net.helper.check_net_pools()
    net.gen()
    with pytest.raises(h.HelperError) as exc:
        net.spawn_restore()
    assert exc.value.code == "uplink_unavailable" and UPLINK in exc.value.detail
    assert "overlaps" in exc.value.detail             # refused FOR the host conflict
    assert JID not in net.helper._jails


def test_a_gateway_replaced_between_prepare_and_registration_is_refused(net, monkeypatch):
    real = net.helper._prepare_for_spawn
    path = str(net.fake.netns_dir / UPNS)

    def prepare_then_swap(owner, req):
        real(owner, req)
        net.ns.info[path] = _ns(ino=778, nstype=CLONE_NEWNET, userns_ino=7)
    monkeypatch.setattr(net.helper, "_prepare_for_spawn", prepare_then_swap)
    net.gen()
    with pytest.raises(h.HelperError) as exc:
        net.spawn_restore()
    assert exc.value.code == "uplink_unavailable" and "changed during the spawn" in exc.value.detail
    assert JID not in net.helper._jails


def test_an_uplink_recovers_once_its_routes_are_fixed(net):
    net.fake.ns_routes[UPNS] = [{"dst": "10.250.0.4/30", "dev": "eth0"}]
    net.helper.sweep_uplinks()
    net.gen()
    with pytest.raises(h.HelperError):
        net.spawn_restore()
    net.fake.ns_routes[UPNS] = []                       # the operator fixes the gateway
    net.spawn_restore()                                 # re-prepared on the next spawn
    assert UPLINK not in net.helper._uplink_bad
    reply, _ = net.helper.op_hello(net.owner, {"op": "hello"}, [])
    assert "error" not in reply["uplinks"][UPLINK]



# --------------------------------------------------------------------------- round 4
@pytest.mark.parametrize("pool", ["192.168.0.0/16", "172.16.0.0/16"])
def test_a_pool_equal_to_a_reserved_block_is_blackholed_once(tmp_path, pool):
    """R3-M1: a pool equal to a JAIL_BLACKHOLES entry emitted that blackhole twice (EEXIST),
    failing every networked spawn. The pool blackhole is always emitted; the duplicate goes."""
    e = NetEnv(tmp_path)
    try:
        cfg = h.HelperConfig(**{**e.cfg.__dict__, "net_pool": pool})
        e.helper.cfg = cfg
        e.helper._guest_pool = h.AddrPool(ipaddress.IPv4Network(pool), 30)
        e.gen()
        jail, _ = e.spawn_restore()
        holes = [a[-1] for a in e.fake.ran if "blackhole" in a and f"bbfcj-{JID}" in a]
        assert pool in holes and len(holes) == len(set(holes))
    finally:
        for j in list(e.helper._jails.values()):
            j.proc.kill()
            j.proc.wait(5)


def test_a_pool_blackhole_survives_a_bypassed_allow_equal_to_it(net):
    up = h.Uplink(name=UPLINK, netns=UPNS, exit="tor")
    cfg = h.HelperConfig(**{**net.cfg.__dict__, "net_pool": "192.168.0.0/16"})
    object.__setattr__(up, "allow", ("192.168.0.0/16",))
    lease = net.helper._allocate_lease(up, 555)
    holes = [a[-1] for a in h.net_plumb_argvs(cfg, "bbfcj-x", 1, lease) if "blackhole" in a]
    assert holes.count("192.168.0.0/16") == 1
    net.helper._release_lease(lease)


# --------------------------------------------------------------------------- marla round 1
@pytest.mark.parametrize("exc", [subprocess.TimeoutExpired(["ip"], 10), OSError(5, "EIO"),
                                 "badjson"])
def test_a_wedged_or_garbled_gateway_never_stops_the_helper(net, exc):
    """C8: TimeoutExpired / OSError / bad JSON from a gateway's ip used to escape the sweep and
    abort helper startup -- every FC dispatcher on the host lost its tier."""
    real = net.fake.run

    def run(argv, **kw):
        if UPNS in argv:
            if exc == "badjson":
                return subprocess.CompletedProcess(argv, 0, b"{not json", b"")
            raise exc
        return real(argv, **kw)
    net.helper._run = run
    net.helper.sweep_uplinks()
    assert UPLINK in net.helper._uplink_bad


@pytest.mark.parametrize("exc", [subprocess.CalledProcessError(1, ["ip"]),
                                 subprocess.TimeoutExpired(["ip"], 10), "badjson"])
def test_an_unreadable_host_route_table_never_latches(net, exc):
    real = net.fake.run

    def run(argv, **kw):
        if argv[1:3] == ["-j", "-4"] and "route" in argv:
            if exc == "badjson":
                return subprocess.CompletedProcess(argv, 0, b"[{", b"")
            raise exc
        return real(argv, **kw)
    net.helper._run = run
    # Z3 (marla full sweep): a read failure is transient -- it refuses only the current op.
    assert net.helper.check_net_pools() is False
    assert net.helper._net_bad == "" and net.helper._host_routes_err


@pytest.mark.parametrize("pool", ["169.254.0.0/16", "127.0.0.0/16", "240.0.0.0/16",
                                  "198.18.0.0/16", "0.0.0.0/16", "100.64.0.0/16"])
def test_a_pool_outside_rfc1918_is_refused(tmp_path, pool):
    """C14: is_private admitted link-local (a guest could be 169.254.169.254), loopback,
    reserved and benchmark ranges."""
    from .test_fc_jail_helper import _cfg
    with pytest.raises(ValueError, match="RFC1918"):
        _cfg(tmp_path, net_pool=pool)


def test_the_uplink_map_is_named_after_the_socket_and_only_ours_is_removed(tmp_path):
    """C15: a fixed uplinks.json in a shared socket directory was deleted (or overwritten) by
    another helper instance."""
    assert h.uplink_map_path(tmp_path / "a.sock") == tmp_path / "a.sock.uplinks.json"
    assert h.uplink_map_path(tmp_path / "b.sock") != h.uplink_map_path(tmp_path / "a.sock")


def test_the_cross_dispatcher_total_cap_is_enforced(tmp_path):
    """C17: max=2 per dispatcher, total=2: a second dispatcher's spawn is refused."""
    e = NetEnv(tmp_path, max=2)
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    try:
        up = h.Uplink(name=UPLINK, netns=UPNS, max_jails=2, total_max=2, exit="tor")
        e.helper.cfg = h.HelperConfig(**{**e.cfg.__dict__, "uplinks": (up,)})
        e.helper._uplinks = {UPLINK: up}
        e.gen()
        e.spawn_restore(jail_id=JID)
        e.spawn_restore(jail_id=JID2)
        other = e.helper.owner_for(child.pid, os.pidfd_open(child.pid))
        e.helper._gens[GEN].owner = other
        other.gens.add(GEN)
        e.owner = other
        with pytest.raises(h.HelperError) as exc:
            e.spawn_restore(jail_id=JID3)
        assert exc.value.code == "exhausted" and "total=2" in exc.value.detail
    finally:
        for j in list(e.helper._jails.values()):
            j.proc.kill()
            j.proc.wait(5)
        child.kill()


def test_the_hosts_own_addresses_and_reserved_ranges_are_blackholed(net):
    """D1: a gateway that NATs out could otherwise hand the guest the host's own (public)
    addresses; 198.18/15 and 240/4 are blackholed too."""
    net.fake.host_addrs = [
        {"ifname": "lo", "addr_info": [{"family": "inet", "local": "127.0.0.1"}]},
        {"ifname": "eth0", "addr_info": [{"family": "inet", "local": "203.0.113.10"},
                                         {"family": "inet6", "local": "2001:db8::1"}]},
        {"ifname": "docker0", "addr_info": [{"family": "inet", "local": "198.51.100.1"}]},
    ]
    net.helper.read_host_addresses()
    net.gen()
    jail, _ = net.spawn_restore()
    jail.sealed = True
    net.helper.op_net_up(net.owner, {"op": "net_up", "jail": JID}, [])
    ns = f"bbfcj-{JID}"
    for ip in ("203.0.113.10", "198.51.100.1", "198.18.0.1", "240.0.0.1"):
        assert _route(net.fake, ns, ip) == "blackhole", ip
    assert _route(net.fake, ns, "93.184.216.34") == "default"
    holes = [a[-1] for a in net.fake.ran if "blackhole" in a and ns in a]
    assert "203.0.113.10/32" in holes and len(holes) == len(set(holes))


# --------------------------------------------------------------------------- marla round 2
def _addr(ip):
    return {"ifname": "eth0", "addr_info": [{"family": "inet", "local": ip}]}


def test_an_address_that_appears_after_startup_is_blackholed_at_net_up(net):
    """R4 / DQ2: host addresses are re-read at every net_up (DHCP, a late docker bridge)."""
    net.fake.host_addrs = []
    net.helper.read_host_addresses()                  # helper start: before DHCP
    net.gen()
    jail, _ = net.spawn_restore()
    jail.sealed = True
    net.fake.host_addrs = [_addr("203.0.113.10")]
    net.helper.op_net_up(net.owner, {"op": "net_up", "jail": JID}, [])
    ns = f"bbfcj-{JID}"
    assert _route(net.fake, ns, "203.0.113.10") == "blackhole"
    first_fwd = next(i for i, a in enumerate(net.fake.ran) if "net.ipv4.ip_forward=1" in a)
    hole = max(i for i, a in enumerate(net.fake.ran) if "203.0.113.10/32" in a)
    assert hole < first_fwd


@pytest.mark.parametrize("allow", ["192.168.5.10/32", "192.168.5.0/24"])
def test_an_allow_equal_to_or_containing_a_host_address_never_opens_it(tmp_path, allow, caplog):
    """R6 / DQ2: the host blackhole wins -- the allow route is skipped with an error naming it;
    never EEXIST, never a path to the host."""
    up = h.Uplink(name=UPLINK, netns=UPNS, allow=(allow,), exit="tor")
    e = NetEnv(tmp_path)
    try:
        e.helper.cfg = h.HelperConfig(**{**e.cfg.__dict__, "uplinks": (up,)})
        e.helper._uplinks = {UPLINK: up}
        e.fake.host_addrs = [_addr("192.168.5.10")]
        e.helper.read_host_addresses()
        e.gen()
        jail, _ = e.spawn_restore()
        jail.sealed = True
        e.helper.op_net_up(e.owner, {"op": "net_up", "jail": JID}, [])
        ns = f"bbfcj-{JID}"
        assert _route(e.fake, ns, "192.168.5.10") == "blackhole"
        assert _route(e.fake, ns, "192.168.5.20") == "blackhole"   # 192.168/16 still holds
        assert allow in caplog.text
    finally:
        for j in list(e.helper._jails.values()):
            j.proc.kill()
            j.proc.wait(5)


def test_an_allow_whose_host_address_appears_late_is_still_closed(tmp_path):
    """An allow=192.168.0.0/16 lifts that block's blackhole at spawn; a host address inside it
    appearing before net_up puts the block's blackhole back instead of routing it."""
    up = h.Uplink(name=UPLINK, netns=UPNS, allow=("192.168.0.0/16",), exit="tor")
    e = NetEnv(tmp_path)
    try:
        e.helper.cfg = h.HelperConfig(**{**e.cfg.__dict__, "uplinks": (up,)})
        e.helper._uplinks = {UPLINK: up}
        e.gen()
        jail, _ = e.spawn_restore()
        jail.sealed = True
        e.fake.host_addrs = [_addr("192.168.5.10")]
        e.helper.op_net_up(e.owner, {"op": "net_up", "jail": JID}, [])
        ns = f"bbfcj-{JID}"
        assert _route(e.fake, ns, "192.168.5.10") == "blackhole"
        assert _route(e.fake, ns, "192.168.9.9") == "blackhole"
    finally:
        for j in list(e.helper._jails.values()):
            j.proc.kill()
            j.proc.wait(5)


def test_the_helper_unit_waits_for_the_network():
    from pathlib import Path

    unit = (Path(__file__).resolve().parents[3] / "deploy" / "systemd"
            / "blastbox-fc-jail-helper.service").read_text()
    after = " ".join(ln for ln in unit.splitlines() if ln.startswith("After="))
    wants = " ".join(ln for ln in unit.splitlines() if ln.startswith("Wants="))
    assert "network-online.target" in after and "network-online.target" in wants


# --------------------------------------------------------------------------- marla round 3
def test_one_failed_host_address_read_fails_only_that_op(net):
    """S2: a transient `ip -j -4 addr show` failure used to latch _net_bad forever, disabling
    every networked jail until a helper restart."""
    net.gen()
    jail, _ = net.spawn_restore(jail_id=JID)
    jail.sealed = True
    state = {"n": 0}

    def fail(a):
        if a[1:3] == ["-j", "-4"] and "addr" in a and state["n"] == 0:
            state["n"] += 1
            return True
        return False
    net.fake.fail = fail
    assert _code(lambda: net.helper.op_net_up(net.owner, {"op": "net_up", "jail": JID}, [])) \
        == "uplink_unavailable"
    net.fake.fail = None
    assert net.helper._net_bad == ""
    net.fake.host_addrs = [_addr("203.0.113.7")]
    j2, _ = net.spawn_restore(jail_id=JID2)
    j2.sealed = True
    net.helper.op_net_up(net.owner, {"op": "net_up", "jail": JID2}, [])
    assert _route(net.fake, f"bbfcj-{JID2}", "203.0.113.7") == "blackhole"
    assert net.helper._host_addrs_err == ""


def test_a_spawn_whose_host_address_read_fails_is_refused_not_stale(net):
    net.gen()
    net.fake.fail = lambda a: a[1:3] == ["-j", "-4"] and "addr" in a
    assert _code(lambda: net.spawn_restore()) == "uplink_unavailable"
    assert JID not in net.helper._jails
    reply, _ = net.helper.op_hello(net.owner, {"op": "hello"}, [])
    assert "transient" in reply["uplinks"][UPLINK]["error"]
    net.fake.fail = None
    net.spawn_restore()                                # recovers on the next good read


def test_the_spawn_reply_names_the_gateway_generation(net):
    """S4: the gateway netns inode the helper verified, so a client can tell stale slots."""
    net.gen()
    _, reply = net.spawn_restore()
    assert reply["net"]["uplink_gen"] == 555 + NSID_OFFSET


def test_net_up_after_the_gateway_was_replaced_says_so_distinctly(net):
    net.gen()
    jail, _ = net.spawn_restore()
    jail.sealed = True
    net.ns.info[str(net.fake.netns_dir / UPNS)] = _ns(ino=556, nstype=CLONE_NEWNET,
                                                           userns_ino=7)
    assert _code(lambda: net.helper.op_net_up(net.owner, {"op": "net_up", "jail": JID}, [])) \
        == "uplink_replaced"


# --------------------------------------------------------------------------- marla round 4
def test_a_gateway_replaced_on_a_recycled_inode_is_uplink_replaced(net):
    """T1: the old gateway died (its veth pairs with it) and the new one got the SAME nsfs
    inode -- a missing up0/peer is uplink_replaced, never a net_failed charged to the job."""
    net.gen()
    jail, reply = net.spawn_restore()
    jail.sealed = True
    net.fake.links[UPNS].pop(jail.net_lease.peer, None)
    net.fake.links[f"bbfcj-{JID}"].pop("up0", None)
    with pytest.raises(h.HelperError) as exc:
        net.helper.op_net_up(net.owner, {"op": "net_up", "jail": JID}, [])
    assert exc.value.code == "uplink_replaced"
    # U3/ruling C: a vanished veth proves only THIS jail's path is gone, never a new gateway.
    assert "current_gen" not in exc.value.extra


def test_the_gateway_generation_is_the_kernel_namespace_id(net):
    """T1: NS_GET_ID (unique, never reused) when the kernel has it, the inode otherwise."""
    path = str(net.fake.netns_dir / UPNS)
    net.ns.info[path] = h.NsInfo(ino=555, nstype=CLONE_NEWNET, userns_ino=7, nsid=9001)
    net.gen()
    _, reply = net.spawn_restore()
    assert reply["net"]["uplink_gen"] == 9001
    hello, _ = net.helper.op_hello(net.owner, {"op": "hello"}, [])
    assert hello["uplinks"][UPLINK]["netns_id"] == 9001


def test_the_real_namespace_id_is_read_from_the_kernel():
    me = h._inspect_netns("/proc/self/ns/net")
    assert me.gen > 0                             # NS_GET_ID, or the inode on an older kernel


def test_a_replaced_gateway_refusal_names_the_current_generation(net):
    net.gen()
    jail, _ = net.spawn_restore()
    jail.sealed = True
    net.ns.info[str(net.fake.netns_dir / UPNS)] = _ns(ino=556, nstype=CLONE_NEWNET,
                                                           userns_ino=7)
    with pytest.raises(h.HelperError) as exc:
        net.helper.op_net_up(net.owner, {"op": "net_up", "jail": JID}, [])
    assert exc.value.code == "uplink_replaced"
    assert exc.value.extra == {"current_gen": 556 + NSID_OFFSET}


def test_the_client_parses_uplink_gen_and_rejects_junk():
    """T5: the client half of S4 (a reverted from_reply used to stay green)."""
    from blastbox.host.runtime.fc_jail import JailNet

    base = {"uplink": UPLINK, "mac": "m", "guest_cidr": "10.250.0.2/30",
            "gateway_ipv4": "10.250.0.1", "uplink_addr": "10.251.0.0"}
    assert JailNet.from_reply({**base, "uplink_gen": 555}).uplink_gen == 555
    for junk in (True, "555", None, 1.5):
        assert JailNet.from_reply({**base, "uplink_gen": junk}).uplink_gen is None
    assert JailNet.from_reply(base).uplink_gen is None


def test_a_spawn_reply_round_trips_through_the_client(net):
    from blastbox.host.runtime.fc_jail import JailNet

    net.gen()
    _, reply = net.spawn_restore()
    assert JailNet.from_reply(reply["net"]).uplink_gen == 555 + NSID_OFFSET


def test_a_structured_refusal_reaches_the_client():
    """The refusal's current_gen crosses the wire as data, not only in the message text."""
    from blastbox.host.runtime.fc_jail import JailError, error_from_reply

    exc = error_from_reply({"ok": False, "error": "uplink_replaced", "detail": "x",
                            "current_gen": 556})
    assert isinstance(exc, JailError)
    assert exc.code == "uplink_replaced" and exc.info == {"current_gen": 556}


# --------------------------------------------------------------------------- marla round 5
@pytest.mark.parametrize("nsid", [555 + NSID_OFFSET, 9001])
def test_a_lagging_peer_keeps_the_lease_whatever_the_gateway_identity(net, nsid):
    """U1: teardown compares the gateway's GENERATION (the namespace ID), never its inode, with
    the lease's -- else on every NS_GET_ID kernel the peer looks gone and the lease is freed
    while the gateway-side peer and its /30 route still exist."""
    net.ns.info[str(net.fake.netns_dir / UPNS)] = h.NsInfo(ino=555, nstype=CLONE_NEWNET,
                                                           userns_ino=7, nsid=nsid)
    net.gen()
    jail, reply = net.spawn_restore()
    peer = jail.net_peer
    lease = ipaddress.ip_network(reply["net"]["guest_cidr"], strict=False)
    net.kill(jail)
    net.fake.lagging_peers.add(peer)
    net.helper._peer_wait_s = 0.0
    with pytest.raises(h.HelperError) as exc:
        net.destroy(jail)
    assert exc.value.code == "cleanup_failed"
    assert all(net.helper._guest_pool.net(i) != lease for i in net.helper._guest_pool._free)
    assert peer in net.fake.links[UPNS]


def test_a_lease_is_never_reused_while_its_old_route_lingers(net):
    """U1: the same bug, seen from the next spawns -- the early-freed /30 came back and its
    route was still in the gateway (EEXIST -> net_failed)."""
    net.gen()
    jail, _ = net.spawn_restore()
    net.kill(jail)
    net.fake.lagging_peers.add(jail.net_peer)
    net.helper._peer_wait_s = 0.0
    with pytest.raises(h.HelperError):
        net.destroy(jail)
    for i in range(3):
        _, r = net.spawn_restore(jail_id=f"jail-{i:04d}-x")
        assert r["net"]["guest_cidr"]


def _weak_env(tmp_path) -> NetEnv:
    """A host kernel with neither NS_GET_ID nor SO_NETNS_COOKIE (5.10 LTS): every namespace
    reads back with no ID, and the helper decides that ONCE, at startup."""
    env = NetEnv(tmp_path)
    for path, info in list(env.ns.info.items()):
        env.ns.info[path] = h.NsInfo(ino=info.ino, nstype=info.nstype,
                                     userns_ino=info.userns_ino, nsid=None)
    env.helper = h.Helper(env.cfg, popen=env._popen, run=env.fake.run, apparmor_enabled=False,
                          fchown=lambda *a: None, lchown=lambda *a: None,
                          netns_dir=env.fake.netns_dir, ns_inspect=env.ns, ns_ino=env.ns.ino)
    env.helper._uids = _SameUid()
    env.owner = env.helper.owner_for(os.getpid(), os.pidfd_open(os.getpid()))
    return env


def test_the_identity_method_is_decided_once_at_startup(net, tmp_path):
    """Ruling B: strong (an ID) when the helper's own netns has one, else weak (inode)."""
    assert net.helper.identity == "nsid"
    (tmp_path / "w").mkdir()
    weak = _weak_env(tmp_path / "w")
    assert weak.helper.identity == "inode"


def test_a_weak_identity_never_offers_the_uplink(tmp_path):
    """Ruling B: with only the inode, hello marks the uplink unavailable (naming why), and a
    networked restore is refused -- warm egress goes cold; offline is unaffected."""
    env = _weak_env(tmp_path)
    try:
        hello, _ = env.helper.op_hello(env.owner, {"op": "hello"}, [])
        entry = hello["uplinks"][UPLINK]
        assert entry["netns_id"] is None and "weak netns identity" in entry["error"]
        assert hello["identity"] == "inode"
        env.helper.write_uplink_map(env.tmp / "map.json")
        assert json.loads((env.tmp / "map.json").read_text())["identity"] == "inode"
        env.gen()
        with pytest.raises(h.HelperError) as exc:
            env.spawn_restore()
        assert exc.value.code == "uplink_unavailable" and "weak netns identity" in exc.value.detail
    finally:
        for j in list(env.helper._jails.values()):
            if j.proc is not None and j.proc.poll() is None:
                j.proc.kill()
                j.proc.wait(5)


def test_a_strong_identity_read_that_fails_is_unavailable_never_the_inode(net):
    """U3: on a strong-identity host a gateway that reads back with no ID is a FAILED read --
    refused as transient, never silently judged by its recyclable inode (which would skip the
    replacement's pool-overlap check)."""
    path = str(net.fake.netns_dir / UPNS)
    net.gen()
    net.spawn_restore(jail_id="jail-0001-a")
    net.ns.info[path] = h.NsInfo(ino=555, nstype=CLONE_NEWNET, userns_ino=7, nsid=None)
    net.fake.ns_routes[UPNS] = [{"dst": "10.250.0.8/30", "dev": "tun0", "protocol": "boot"}]
    with pytest.raises(h.HelperError) as exc:
        net.spawn_restore(jail_id="jail-0002-b")
    assert exc.value.code == "uplink_unavailable" and "netns ID" in exc.value.detail


def test_a_replacement_gateway_with_a_new_id_is_route_checked(net):
    path = str(net.fake.netns_dir / UPNS)
    net.gen()
    net.spawn_restore(jail_id="jail-0001-a")
    net.ns.info[path] = h.NsInfo(ino=555, nstype=CLONE_NEWNET, userns_ino=7, nsid=9002)
    net.fake.ns_routes[UPNS] = [{"dst": "10.250.0.8/30", "dev": "tun0", "protocol": "boot"}]
    assert _code(lambda: net.spawn_restore(jail_id="jail-0002-b")) == "uplink_unavailable"


def _no_ns_get_id(monkeypatch):
    import fcntl as _fcntl
    real = _fcntl.ioctl

    def ioctl(fd, req, *a):
        if req == h._NS_GET_ID:
            raise OSError(errno.ENOTTY, "no NS_GET_ID")
        return real(fd, req, *a)
    monkeypatch.setattr(h.fcntl, "ioctl", ioctl)


def test_a_late_cookie_thread_is_a_failed_read_not_the_inode(monkeypatch):
    """U3: the same netns used to read back as its cookie or its inode depending on whether a
    2 s thread finished in time. With the cookie method, a late thread is an error."""
    _no_ns_get_id(monkeypatch)
    monkeypatch.setattr(h, "_COOKIE_JOIN_S", 0.05)
    monkeypatch.setattr(h.os, "setns", lambda fd, nstype=0: time.sleep(0.5))
    with pytest.raises(OSError) as exc:
        h._inspect_netns("/proc/self/ns/net", method="cookie")
    assert exc.value.errno == errno.ETIMEDOUT


def test_a_thread_that_cannot_start_is_a_failed_read(monkeypatch):
    _no_ns_get_id(monkeypatch)

    def no_start(self):
        raise RuntimeError("can't start new thread")
    monkeypatch.setattr(h.threading.Thread, "start", no_start)
    with pytest.raises(OSError):
        h._inspect_netns("/proc/self/ns/net", method="cookie")


def test_an_nsid_host_whose_ioctl_fails_is_a_failed_read(monkeypatch):
    _no_ns_get_id(monkeypatch)
    with pytest.raises(OSError):
        h._inspect_netns("/proc/self/ns/net", method="nsid")
    assert h._inspect_netns("/proc/self/ns/net", method="inode").nsid is None


def test_the_startup_probe_picks_the_strongest_method(monkeypatch):
    if h._inspect_netns("/proc/self/ns/net", method="inode").nstype != CLONE_NEWNET:
        pytest.skip("no nsfs")
    _no_ns_get_id(monkeypatch)
    monkeypatch.setattr(h.os, "setns", lambda fd, nstype=0: None)   # own netns: unprivileged
    assert h.probe_identity_method() == "cookie"

    def no_sock(*a, **k):
        raise OSError(errno.ENOPROTOOPT, "no SO_NETNS_COOKIE")      # a DEFINITE absence
    monkeypatch.setattr(h.socket, "socket", no_sock)
    assert h.probe_identity_method() == "inode"


def test_the_real_kernel_namespace_id_is_read_when_it_exists():
    """U8 #1: on an NS_GET_ID kernel the gen IS the ID (``nsid_none`` mutation goes red)."""
    import fcntl as _fcntl
    fd = os.open("/proc/self/ns/net", os.O_RDONLY)
    try:
        _fcntl.ioctl(fd, h._NS_GET_ID, bytes(8))
    except OSError:
        pytest.skip("kernel lacks NS_GET_ID")
    finally:
        os.close(fd)
    me = h._inspect_netns("/proc/self/ns/net")
    assert me.nsid is not None and me.gen == me.nsid != me.ino


def test_hello_and_net_up_name_the_same_gateway_id(net):
    """U7: net_up's reply and evidence carry the gateway ID as ``netns_id`` (hello's key); no
    ``netns_ino`` carries an ID."""
    net.gen()
    jail, _ = net.spawn_restore()
    jail.sealed = True
    up, _ = net.helper.op_net_up(net.owner, {"op": "net_up", "jail": JID}, [])
    hello, _ = net.helper.op_hello(net.owner, {"op": "hello"}, [])
    assert up["netns_id"] == hello["uplinks"][UPLINK]["netns_id"] == 555 + NSID_OFFSET
    assert "netns_ino" not in up
    assert hello["uplinks"][UPLINK]["netns_ino"] == 555


def test_a_gen_mismatch_refusal_reaches_the_client_with_its_current_gen(net, tmp_path):
    """U8 #2: a real serve_conn -> JailClient round trip (``no_extra_on_wire`` goes red)."""
    import socket as _socket

    from blastbox.host.runtime.fc_jail import JailClient, JailError

    net.gen()
    jail, _ = net.spawn_restore()
    jail.sealed = True
    net.ns.info[str(net.fake.netns_dir / UPNS)] = h.NsInfo(ino=555, nstype=CLONE_NEWNET,
                                                           userns_ino=7, nsid=4242)
    path = str(tmp_path / "rt.sock")
    srv = _socket.socket(_socket.AF_UNIX, _socket.SOCK_SEQPACKET)
    srv.bind(path)
    srv.listen(1)
    assert os.getuid() in net.helper.cfg.allowed_uids

    def serve():
        conn, _ = srv.accept()
        net.helper.serve_conn(conn)
    t = threading.Thread(target=serve, daemon=True)
    t.start()
    try:
        with pytest.raises(JailError) as exc:
            JailClient(path).call("net_up", jail=JID)
    finally:
        t.join(5)
        srv.close()
    assert exc.value.code == "uplink_replaced"
    assert exc.value.info.get("current_gen") == 4242


def test_the_client_reads_the_helpers_identity():
    from .test_fc_jail_net import _Recorder, _NEW_HELLO
    r = _Recorder({**_NEW_HELLO, "identity": "inode"})
    r.client.hello()
    assert r.client.identity == "inode"
    old = _Recorder(_NEW_HELLO)
    old.client.hello()
    assert old.client.identity is None


# --------------------------------------------------------------------------- marla round 6
def _fail_gateway_reads(net, monkeypatch, how):
    """Reading the GATEWAY's identity fails the way the strong production inspector fails."""
    upath = str(net.fake.netns_dir / UPNS)
    fake = net.helper._ns_inspect
    if how == "real_cookie_late":
        monkeypatch.setattr(h, "_COOKIE_JOIN_S", 0.05)
        monkeypatch.setattr(h.os, "setns", lambda fd, nstype=0: time.sleep(0.3))

        def inspect(path):
            if path == upath:
                return h._inspect_netns("/proc/self/ns/net", method="cookie")
            return fake(path)
    else:
        err = how if isinstance(how, OSError) else OSError(errno.EAGAIN, "no thread")

        def inspect(path):
            if path == upath:
                raise err
            return fake(path)
    net.helper._ns_inspect = inspect


@pytest.mark.parametrize("how", ["real_cookie_late", "thread_eagain"])
def test_a_failed_gateway_id_read_at_teardown_keeps_the_lease(net, monkeypatch, how):
    """V1 (ruling F): an unreadable gateway ID at teardown is "maybe the same gateway" -- look
    for the peer by name; a lagging peer keeps the lease (cleanup_failed, monitor retries)."""
    net.gen()
    jail, reply = net.spawn_restore()
    peer = jail.net_peer
    lease = ipaddress.ip_network(reply["net"]["guest_cidr"], strict=False)
    net.kill(jail)
    net.fake.lagging_peers.add(peer)
    net.helper._peer_wait_s = 0.0
    _fail_gateway_reads(net, monkeypatch, how)
    with pytest.raises(h.HelperError) as exc:
        net.destroy(jail)
    assert exc.value.code == "cleanup_failed"
    assert all(net.helper._guest_pool.net(i) != lease for i in net.helper._guest_pool._free)


def test_a_kept_lease_is_never_handed_out_while_its_route_lingers(net, monkeypatch):
    net.gen()
    jail, _ = net.spawn_restore()
    net.kill(jail)
    net.fake.lagging_peers.add(jail.net_peer)
    net.helper._peer_wait_s = 0.0
    _fail_gateway_reads(net, monkeypatch, "thread_eagain")
    assert _code(lambda: net.destroy(jail)) == "cleanup_failed"
    net.helper._ns_inspect = net.ns
    for i in range(3):
        _, r = net.spawn_restore(jail_id=f"jail-{i:04d}-x")
        assert r["net"]["guest_cidr"]


@pytest.mark.parametrize("err,lagging,want", [
    (FileNotFoundError(errno.ENOENT, "gone"), True, "ok"),      # gateway unbound: release
    (OSError(errno.ETIMEDOUT, "late"), False, "ok"),            # peer gone: release after a look
    (OSError(errno.ETIMEDOUT, "late"), True, "cleanup_failed"), # peer still there: keep
])
def test_teardown_with_an_unreadable_gateway(net, monkeypatch, err, lagging, want):
    net.gen()
    jail, reply = net.spawn_restore()
    peer = jail.net_peer
    lease = ipaddress.ip_network(reply["net"]["guest_cidr"], strict=False)
    net.kill(jail)
    if lagging:
        net.fake.lagging_peers.add(peer)
    net.helper._peer_wait_s = 0.0
    _fail_gateway_reads(net, monkeypatch, err)
    code = _code(lambda: net.destroy(jail)) if want != "ok" else (net.destroy(jail) or "ok")
    freed = any(net.helper._guest_pool.net(i) == lease for i in net.helper._guest_pool._free)
    assert code == want and freed == (want == "ok")


def _cookie_kernel(monkeypatch, setns):
    """A cookie-class kernel (no NS_GET_ID): 6.1/6.6/6.12 LTS."""
    _no_ns_get_id(monkeypatch)
    monkeypatch.setattr(h.os, "setns", setns)
    monkeypatch.setattr(h, "_COOKIE_JOIN_S", 0.05)
    monkeypatch.setattr(h, "_PROBE_BACKOFF_S", 0.0)


def test_a_late_cookie_thread_at_startup_is_retried_not_latched_weak(monkeypatch):
    """V3 (ruling G): ETIMEDOUT is INDEFINITE -- retried, never 'the kernel lacks it'."""
    calls = []

    def setns(fd, nstype=0):
        calls.append(1)
        if len(calls) == 1:
            time.sleep(0.3)
    _cookie_kernel(monkeypatch, setns)
    assert h.probe_identity_method() == "cookie"


def test_definite_absence_of_both_is_weak(monkeypatch):
    _cookie_kernel(monkeypatch, lambda fd, nstype=0: None)

    class NoCookie:
        def __init__(self, *a, **k):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def getsockopt(self, *a):
            raise OSError(errno.ENOPROTOOPT, "Protocol not available")
    monkeypatch.setattr(h.socket, "socket", NoCookie)
    assert h.probe_identity_method() == "inode"
    with pytest.raises(OSError) as exc:
        h._netns_cookie(os.open("/proc/self/ns/net", os.O_RDONLY))
    assert exc.value.errno == errno.ENOPROTOOPT                    # the inner errno is kept


def test_an_indefinite_probe_is_strong_but_fails_closed_per_call(monkeypatch):
    """Still indefinite after the retries: ``pending`` (ruling M) -- each read then raises
    (uplink_unavailable), never the inode."""
    _cookie_kernel(monkeypatch, lambda fd, nstype=0: time.sleep(0.3))
    assert h.probe_identity_method() == "pending"
    with pytest.raises(OSError):
        h._inspect_netns("/proc/self/ns/net", method="pending")


# --------------------------------------------------------------------------- marla round 7
def _unreadable_gateway(net, err=None):
    """A lagging-peer teardown whose gateway ID read fails (ruling F's 'maybe the same')."""
    net.gen()
    jail, reply = net.spawn_restore()
    lease = ipaddress.ip_network(reply["net"]["guest_cidr"], strict=False)
    net.kill(jail)
    net.fake.lagging_peers.add(jail.net_peer)
    net.helper._peer_wait_s = 0.0
    upath = str(net.fake.netns_dir / UPNS)
    fake = net.helper._ns_inspect

    def inspect(path):
        if path == upath:
            raise err or OSError(errno.EIO, "io")
        return fake(path)
    net.helper._ns_inspect = inspect
    return jail, lease, fake


def _freed(net, lease):
    return any(net.helper._guest_pool.net(i) == lease for i in net.helper._guest_pool._free)


def _is_peer_look(argv):
    return "-n" in argv and "show" in argv and "del" not in argv


@pytest.mark.parametrize("err", [OSError(errno.EACCES, "denied"), OSError(errno.EIO, "io")])
def test_an_unenterable_gateway_netns_is_not_peer_gone(net, err):
    """W4 (ruling L): ip exiting 255 ("Cannot open network namespace") proves nothing: only a
    SUCCESSFUL listing without the peer releases the lease."""
    jail, lease, _ = _unreadable_gateway(net, err)
    real = net.helper._run

    def run(argv, **kw):
        if _is_peer_look(argv):
            return subprocess.CompletedProcess(argv, 255, b"", b"Cannot open network namespace")
        return real(argv, **kw)
    net.helper._run = run
    assert _code(lambda: net.destroy(jail)) == "cleanup_failed"
    assert jail.orphaned and not _freed(net, lease)


def test_a_successful_listing_without_the_peer_releases_after_one_look(net):
    jail, lease, _ = _unreadable_gateway(net)
    net.fake.lagging_peers.discard(jail.net_peer)
    net.fake.finish_cleanup()
    net.fake.links[UPNS].pop(jail.net_peer, None)
    net.destroy(jail)
    assert _freed(net, lease)


@pytest.mark.parametrize("exc", [BlockingIOError(errno.EAGAIN, "fork"),
                                 subprocess.TimeoutExpired(["ip"], 10)])
def test_an_ip_that_cannot_run_orphans_the_jail_for_the_monitor(net, exc):
    """W5 (ruling L): an OSError/TimeoutExpired from `ip` during the peer look is
    cleanup_failed with orphaned set (the monitor retries); a later healthy pass releases."""
    jail, lease, fake = _unreadable_gateway(net, OSError(errno.EAGAIN, "no thread"))
    real = net.helper._run

    def run(argv, **kw):
        if _is_peer_look(argv):
            raise exc
        return real(argv, **kw)
    net.helper._run = run
    assert _code(lambda: net.destroy(jail)) == "cleanup_failed"
    assert jail.orphaned and not _freed(net, lease)
    net.helper._run = real
    net.helper._ns_inspect = fake
    net.fake.finish_cleanup()
    net.helper._teardown_net(jail)
    assert _freed(net, lease)


def test_a_plain_exception_from_the_netns_delete_reaches_the_monitor(net):
    """W5: any non-HelperError from the net steps of destroy is cleanup_failed + orphaned."""
    net.gen()
    jail, _ = net.spawn_restore()
    net.kill(jail)
    real = net.helper._run

    def run(argv, **kw):
        if "netns" in argv and "del" in argv:
            raise subprocess.TimeoutExpired(argv, 10)
        return real(argv, **kw)
    net.helper._run = run
    assert _code(lambda: net.destroy(jail)) == "cleanup_failed"
    assert jail.orphaned


def _weak_kernel(monkeypatch, late_calls):
    """5.10: no NS_GET_ID (ENOTTY), no SO_NETNS_COOKIE (ENOPROTOOPT); the first
    ``late_calls`` cookie threads are slow (a loaded host)."""
    _no_ns_get_id(monkeypatch)

    class NoCookie:
        def __init__(self, *a, **k):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def getsockopt(self, *a):
            raise OSError(errno.ENOPROTOOPT, "Protocol not available")
    monkeypatch.setattr(h.socket, "socket", NoCookie)
    monkeypatch.setattr(h, "_COOKIE_JOIN_S", 0.05)
    monkeypatch.setattr(h, "_PROBE_BACKOFF_S", 0.0)
    calls = []

    def setns(fd, nstype=0):
        calls.append(1)
        if len(calls) <= late_calls:
            time.sleep(0.3)
    monkeypatch.setattr(h.os, "setns", setns)


def test_a_late_first_attempt_on_a_weak_kernel_is_retried_into_inode(monkeypatch):
    """W3: pins the retry (goes red with _PROBE_ATTEMPTS = 1)."""
    _weak_kernel(monkeypatch, late_calls=1)
    assert h.probe_identity_method() == "inode"


def test_an_indefinite_probe_is_pending_never_latched(monkeypatch):
    """W3 (ruling M): indefinite through every attempt is 'pending' -- never cookie or inode."""
    _weak_kernel(monkeypatch, late_calls=99)
    assert h.probe_identity_method() == "pending"


def test_a_pending_helper_reprobes_lazily_and_latches_the_first_definite_answer(net):
    """W3: while pending, hello says so (each uplink unavailable with the pending error);
    the lazy re-probe on hello latches inode, and hello then carries the weak error."""
    answers = iter(["pending", "inode"])
    net.helper.identity = "pending"
    net.helper._probe = lambda: next(answers)
    net.helper._identity_next = 0.0
    hello, _ = net.helper.op_hello(net.owner, {"op": "hello"}, [])
    assert hello["identity"] == "pending"
    entry = hello["uplinks"][UPLINK]
    assert entry["netns_id"] is None and entry["error"] == "netns identity pending"
    net.helper._identity_next = 0.0
    hello, _ = net.helper.op_hello(net.owner, {"op": "hello"}, [])
    assert hello["identity"] == "inode"
    assert "weak netns identity" in hello["uplinks"][UPLINK]["error"]


def test_a_pending_strong_host_fails_closed_then_serves_once_it_answers(net):
    """W3: a strong host indefinite at startup: restores are refused (transient) while
    pending; the re-probe on the next spawn latches cookie and restores succeed."""
    answers = iter(["pending", "cookie"])
    net.helper.identity = "pending"
    net.helper._probe = lambda: next(answers)
    net.helper._identity_next = 0.0
    net.gen()
    assert _code(lambda: net.spawn_restore(jail_id="jail-0001-a")) == "uplink_unavailable"
    net.helper._identity_next = 0.0
    _, reply = net.spawn_restore(jail_id="jail-0002-b")
    assert net.helper.identity == "cookie" and reply["net"]["guest_cidr"]


def test_the_reprobe_is_rate_limited(net):
    calls = []
    net.helper.identity = "pending"
    net.helper._probe = lambda: calls.append(1) or "pending"
    net.helper._identity_next = 0.0
    for _ in range(5):
        net.helper.op_hello(net.owner, {"op": "hello"}, [])
    assert len(calls) == 1
