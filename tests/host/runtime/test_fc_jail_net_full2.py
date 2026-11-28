"""net/1 helper: marla full2 fixes (AG2 local routing table, AG5 Azure WireServer)."""
from __future__ import annotations

import ipaddress
import subprocess

import pytest


from blastbox.host.runtime import fc_jail_helper as h

from .test_fc_jail_net import JID, UPLINK, UPNS, NetEnv
from .test_fc_jail_net_hardening import _route

#: The host of the real-kernel judge run: 10.20.1.15/16 on eth0, lo 192.0.2.1/24, AnyIP
#: ``local 198.51.100.0/24`` and ``local 10.40.0.0/16`` on lo.
HOST_ADDRS = [
    {"ifname": "lo", "addr_info": [{"family": "inet", "local": "127.0.0.1"},
                                   {"family": "inet", "local": "192.0.2.1"}]},
    {"ifname": "eth0", "addr_info": [{"family": "inet", "local": "10.20.1.15"}]},
]
HOST_LOCAL = [
    {"type": "local", "dst": "127.0.0.0/8", "dev": "lo"},
    {"type": "local", "dst": "127.0.0.1", "dev": "lo"},
    {"type": "broadcast", "dst": "127.255.255.255", "dev": "lo"},
    {"type": "local", "dst": "192.0.2.0/24", "dev": "lo"},
    {"type": "local", "dst": "198.51.100.0/24", "dev": "lo"},
    {"type": "local", "dst": "10.40.0.0/16", "dev": "lo"},
    {"type": "local", "dst": "10.20.1.15", "dev": "eth0"},
    {"type": "broadcast", "dst": "10.20.255.255", "dev": "eth0"},
    {"type": "broadcast", "dst": "203.0.113.255", "dev": "eth1"},
    {"type": "unicast", "dst": "10.99.0.0/16", "dev": "eth0"},      # not local delivery
]


def _env(tmp_path, *allow):
    up = h.Uplink(name=UPLINK, netns=UPNS, allow=tuple(allow), exit="tor")
    e = NetEnv(tmp_path)
    e.helper.cfg = h.HelperConfig(**{**e.cfg.__dict__, "uplinks": (up,)})
    e.helper._uplinks = {UPLINK: up}
    e.fake.host_addrs = HOST_ADDRS
    e.fake.host_local = HOST_LOCAL
    return e


def _up_jail(e):
    e.gen()
    jail, _ = e.spawn_restore()
    jail.sealed = True
    e.helper.op_net_up(e.owner, {"op": "net_up", "jail": JID}, [])
    return jail


def _mk(tmp_path, n, *allow):
    d = tmp_path / f"e{n}"
    d.mkdir()
    return _env(d, *allow)


def test_every_local_and_broadcast_destination_is_blackholed(tmp_path):
    """AG2: the kernel delivers locally every local/broadcast entry of table local -- subnet
    broadcasts, lo prefixes and AnyIP routes, not just interface addresses."""
    e = _mk(tmp_path, 0)
    try:
        jail = _up_jail(e)
        for p in ("10.20.255.255/32", "203.0.113.255/32", "192.0.2.0/24", "198.51.100.0/24",
                  "10.40.0.0/16", "10.20.1.15/32"):
            assert p in jail.net_holes, p
        assert not any(ipaddress.IPv4Network(p).subnet_of(ipaddress.IPv4Network("127.0.0.0/8"))
                       and p != "127.0.0.0/8" for p in jail.net_holes)
        assert "10.99.0.0/16" not in jail.net_holes
        ns = f"bbfcj-{JID}"
        for ip in ("203.0.113.255", "192.0.2.77", "198.51.100.7", "10.40.200.1"):
            assert _route(e.fake, ns, ip) == "blackhole", ip
        assert _route(e.fake, ns, "8.8.8.8") == "default"
    finally:
        for j in list(e.helper._jails.values()):
            j.proc.kill()
            j.proc.wait(5)


def test_an_allow_overlapping_a_local_supernet_is_skipped(tmp_path, caplog):
    """AG2: an AnyIP ``local 10.40.0.0/16`` that is a SUPERNET of allow=10.40.128.0/17 -- with
    subnet_of the /17 route beat the /16 blackhole by LPM and the guest reached the host."""
    e = _mk(tmp_path, 1, "10.40.128.0/17", "172.20.0.0/16")
    try:
        _up_jail(e)
        ns = f"bbfcj-{JID}"
        assert _route(e.fake, ns, "10.40.200.1") == "blackhole"
        assert _route(e.fake, ns, "172.20.0.9") == "via"                 # unrelated: kept
        assert "10.40.128.0/17" in caplog.text
    finally:
        for j in list(e.helper._jails.values()):
            j.proc.kill()
            j.proc.wait(5)


def test_an_allow_holding_a_broadcast_stays_routed_with_the_broadcast_blackholed(tmp_path):
    """AG2: allow=10.20.128.0/17 holds the host subnet broadcast 10.20.255.255. Skipping the
    allow for it would cut the allow's own target; the /32 blackhole already wins by LPM."""
    e = _mk(tmp_path, 2, "10.20.128.0/17")
    try:
        _up_jail(e)
        ns = f"bbfcj-{JID}"
        assert _route(e.fake, ns, "10.20.200.10") == "via"
        assert _route(e.fake, ns, "10.20.255.255") == "blackhole"
        assert _route(e.fake, ns, "10.20.1.15") == "blackhole"
    finally:
        for j in list(e.helper._jails.values()):
            j.proc.kill()
            j.proc.wait(5)


def test_effective_allow_matches_by_overlap_but_never_for_a_contained_broadcast():
    up = h.Uplink(name="t", netns="bbgw-t", exit="tor",
                  allow=("10.40.128.0/17", "10.20.128.0/17", "172.20.0.0/16",
                         "10.20.255.255/32"))
    host = ("10.20.1.15/32", h.HostBroadcast("10.20.255.255/32"), "10.40.0.0/16")
    assert h.effective_allow(up, host) == ("10.20.128.0/17", "172.20.0.0/16")


def test_a_failed_local_table_read_refuses_that_op_only(tmp_path):
    """AG2: same S2 semantics as the address dump -- refused once, never latched."""
    e = _mk(tmp_path, 3)
    try:
        real = e.fake.run
        fails = {"n": 1}

        def run(argv, **kw):
            if "type" in argv and "-n" not in argv and fails["n"]:
                fails["n"] -= 1
                raise subprocess.TimeoutExpired(argv, 10)
            return real(argv, **kw)
        e.helper._run = run
        assert e.helper.read_host_addresses() is False
        assert e.helper._host_blackholes == ()               # nothing half-published
        assert e.helper.read_host_addresses() is True
        assert "10.40.0.0/16" in e.helper._host_blackholes
    finally:
        for j in list(e.helper._jails.values()):
            j.proc.kill()
            j.proc.wait(5)


def test_the_local_table_is_read_under_the_host_read_lock(tmp_path):
    e = _mk(tmp_path, 4)
    held = []
    real = e.fake.run

    def run(argv, **kw):
        if "type" in argv and "-n" not in argv:
            held.append(e.helper._host_read_lock.locked())
        return real(argv, **kw)
    e.helper._run = run
    assert e.helper.read_host_addresses()
    assert held == [True, True]                     # both typed reads (AH2)


def test_azure_wireserver_is_blackholed_in_every_networked_jail(tmp_path):
    """AG5: 168.63.129.16 is not link-local; a gateway forwarding in the clear reached it."""
    assert "168.63.129.16/32" in h.JAIL_BLACKHOLES
    e = _mk(tmp_path, 5)
    try:
        jail = _up_jail(e)
        assert "168.63.129.16/32" in jail.net_holes
        assert _route(e.fake, f"bbfcj-{JID}", "168.63.129.16") == "blackhole"
    finally:
        for j in list(e.helper._jails.values()):
            j.proc.kill()
            j.proc.wait(5)


# --------------------------------------------------------------------------- marla round 16
def test_local_routes_in_any_table_are_blackholed(tmp_path):
    """AH2: rule 32766 consults table main for every packet, so a ``local`` route there (or in
    a numbered table a fwmark rule consults) is delivered locally too."""
    e = _mk(tmp_path, 6)
    e.fake.host_local = [*HOST_LOCAL,
                         {"type": "local", "dst": "198.51.99.0/24", "dev": "lo"},       # main
                         {"type": "local", "dst": "203.0.114.0/24", "dev": "lo", "table": "100"}]
    try:
        jail = _up_jail(e)
        assert "198.51.99.0/24" in jail.net_holes and "203.0.114.0/24" in jail.net_holes
        assert _route(e.fake, f"bbfcj-{JID}", "198.51.99.5") == "blackhole"
    finally:
        for j in list(e.helper._jails.values()):
            j.proc.kill()
            j.proc.wait(5)


def test_the_host_routes_are_read_by_type_across_every_table(tmp_path):
    e = _mk(tmp_path, 7)
    seen = []
    real = e.fake.run

    def run(argv, **kw):
        if "-n" not in argv and "type" in argv:
            seen.append(argv[-6:])
        return real(argv, **kw)
    e.helper._run = run
    assert e.helper.read_host_addresses()
    assert seen == [["route", "show", "table", "all", "type", "local"],
                    ["route", "show", "table", "all", "type", "broadcast"]]


def test_only_a_32_broadcast_is_exempt_from_the_overlap_rule(tmp_path, caplog):
    """AH3: a /32 blackhole beats any allow by LPM; a shorter broadcast entry does not, so an
    allow inside it would route over its blackhole to the host."""
    e = _mk(tmp_path, 8, "10.30.200.0/24", "10.20.128.0/17")
    e.fake.host_local = [*HOST_LOCAL,
                         {"type": "broadcast", "dst": "10.30.128.0/17", "dev": "eth0"}]
    try:
        _up_jail(e)
        ns = f"bbfcj-{JID}"
        assert _route(e.fake, ns, "10.30.200.10") == "blackhole"
        assert "10.30.200.0/24" in caplog.text
        assert _route(e.fake, ns, "10.20.200.10") == "via"       # a /32 broadcast inside: kept
    finally:
        for j in list(e.helper._jails.values()):
            j.proc.kill()
            j.proc.wait(5)


# --------------------------------------------------------------------------- marla round 17
def test_a_default_local_route_is_skipped_never_fatal_never_a_blackhole(tmp_path, caplog):
    """AI1: TPROXY's ``local 0.0.0.0/0 dev lo table N`` -- iproute2 prints dst "default".
    Parsed as 0.0.0.0/0, it is SKIPPED with a WARN: blackholing 0/0 would cut all egress, and
    it only takes effect under an fwmark rule. The rest of the host set still holds."""
    e = _mk(tmp_path, 9, "172.20.0.0/16")
    e.fake.host_local = [*HOST_LOCAL,
                         {"type": "local", "dst": "default", "dev": "lo", "table": "100"},
                         {"type": "broadcast", "dst": "0.0.0.0/0", "dev": "lo", "table": "101"}]
    try:
        with caplog.at_level("WARNING"):
            assert e.helper.read_host_addresses() is True
        assert "0.0.0.0/0" not in e.helper._host_blackholes
        assert "fc_jail.host_local_skipped" in caplog.text
        jail = _up_jail(e)
        ns = f"bbfcj-{JID}"
        assert "0.0.0.0/0" not in jail.net_holes
        assert _route(e.fake, ns, "8.8.8.8") == "default"
        assert _route(e.fake, ns, "172.20.0.9") == "via"            # no overlap with 0/0
        assert _route(e.fake, ns, "192.0.2.77") == "blackhole"      # the rest still drops
    finally:
        for j in list(e.helper._jails.values()):
            j.proc.kill()
            j.proc.wait(5)


def test_any_other_unparsable_entry_still_fails_closed(tmp_path):
    e = _mk(tmp_path, 10)
    e.fake.host_local = [*HOST_LOCAL, {"type": "local", "dst": "bogus", "dev": "lo"}]
    assert e.helper.read_host_addresses() is False
    assert e.helper._host_blackholes == ()


# --------------------------------------------------------------------------- marla round 18
_EVERYTHING_LOCAL = "host treats every destination as local; networked jails refused"


@pytest.mark.parametrize("table", ["local", "default", None, "254", "255", "253"])
def test_a_default_local_route_in_a_consulted_table_fails_closed(tmp_path, table):
    """AJ1: in local/main/default the host delivers EVERY destination locally -- a jail cannot
    blackhole 0/0, so the host read refuses (never latched), and hello names why."""
    e = _mk(tmp_path, 11)
    ent = {"type": "local", "dst": "default", "dev": "lo"}
    if table is not None:                                   # main entries carry no table key
        ent["table"] = table
    e.fake.host_local = [*HOST_LOCAL, ent]
    try:
        assert e.helper.read_host_addresses() is False
        assert e.helper._host_blackholes == ()
        e.gen()
        with pytest.raises(h.HelperError) as exc:
            e.spawn_restore()
        assert exc.value.code == "uplink_unavailable" and _EVERYTHING_LOCAL in exc.value.detail
        hello, _ = e.helper.op_hello(e.owner, {"op": "hello"}, [])
        assert _EVERYTHING_LOCAL in hello["uplinks"][UPLINK]["error"]
        e.fake.host_local = HOST_LOCAL                      # the route is gone: not latched
        assert e.helper.read_host_addresses() is True
    finally:
        for j in list(e.helper._jails.values()):
            j.proc.kill()
            j.proc.wait(5)


# --------------------------------------------------------------------------- marla round 19
_MAIN_DEFAULT = {"type": "unicast", "dst": "default", "gateway": "10.20.0.1", "dev": "eth0"}


@pytest.mark.parametrize("dst_table", [("default", "default"), ("0.0.0.0/0", "253")])
def test_a_default_table_catch_all_behind_a_main_default_route_is_skipped(tmp_path, caplog,
                                                                         dst_table):
    """AK2: table 253 is consulted only after main (rule 32767); with a default unicast route
    in main no destination ever reaches it, so its /0 local route is skipped, not refused."""
    dst, table = dst_table
    e = _mk(tmp_path, 12)
    e.fake.host_local = [*HOST_LOCAL, _MAIN_DEFAULT,
                         {"type": "local", "dst": dst, "dev": "lo", "table": table}]
    try:
        with caplog.at_level("WARNING"):
            assert e.helper.read_host_addresses() is True
        assert "fc_jail.host_local_skipped" in caplog.text
        jail = _up_jail(e)
        assert _route(e.fake, f"bbfcj-{JID}", "8.8.8.8") == "default"
        assert "0.0.0.0/0" not in jail.net_holes
    finally:
        for j in list(e.helper._jails.values()):
            j.proc.kill()
            j.proc.wait(5)


@pytest.mark.parametrize("table", ["local", "255", None, "254"])
def test_a_main_default_route_never_excuses_local_or_main(tmp_path, table):
    e = _mk(tmp_path, 13)
    ent = {"type": "local", "dst": "default", "dev": "lo"}
    if table is not None:
        ent["table"] = table
    e.fake.host_local = [*HOST_LOCAL, _MAIN_DEFAULT, ent]
    assert e.helper.read_host_addresses() is False


def test_everything_local_is_a_definite_hello_error(tmp_path):
    """AK1: never labelled transient -- preflight judges the uplink down on it."""
    e = _mk(tmp_path, 14)
    e.fake.host_local = [*HOST_LOCAL, {"type": "local", "dst": "default", "dev": "lo",
                                       "table": "local"}]
    e.helper.read_host_addresses()
    hello, _ = e.helper.op_hello(e.owner, {"op": "hello"}, [])
    err = hello["uplinks"][UPLINK]["error"]
    assert err == _EVERYTHING_LOCAL and not err.startswith("transient:")


def test_a_failed_host_read_is_still_a_transient_hello_error(tmp_path):
    e = _mk(tmp_path, 15)
    real = e.fake.run

    def run(argv, **kw):
        if "type" in argv and "-n" not in argv:
            raise subprocess.TimeoutExpired(argv, 10)
        return real(argv, **kw)
    e.helper._run = run
    e.helper.read_host_addresses()
    hello, _ = e.helper.op_hello(e.owner, {"op": "hello"}, [])
    assert hello["uplinks"][UPLINK]["error"].startswith("transient:")
