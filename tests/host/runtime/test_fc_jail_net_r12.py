"""Marla round 12 pins (PR3): AC-S's root-declared exit on --uplink, and the AB-S follow-ups
AC4 (one host snapshot per op), AC5 (the lock-timeout reason names the HOLDER), AC6 (a spawn's
host reads run before the uplink verification), AC7 (FAKE_FC's lifetime is the PROCESS)."""
import ipaddress
import json
import logging
import threading
import time
import types

import pytest

from blastbox.host.runtime import fc_jail_helper as h

from .test_fc_jail_helper import JID2, spawn_fake_fc
from .test_fc_jail_net import UPLINK, UPNS, NetEnv, _code, _ns


@pytest.fixture
def net(tmp_path):
    yield NetEnv(tmp_path)


# --- AC-S: the root declares the uplink's exit ------------------------------------------------
@pytest.mark.parametrize("exit_", ["tor", "openvpn", "wireguard"])
def test_an_uplink_declares_its_gateways_exit(exit_):
    up = h.parse_uplink(f"mailvpn=/run/netns/bbgw-mailvpn,exit={exit_}")
    assert up.exit == exit_


@pytest.mark.parametrize("spec", ["mailvpn=/run/netns/bbgw-mailvpn,exit=direct",
                                  "mailvpn=/run/netns/bbgw-mailvpn,exit=",
                                  "mailvpn=/run/netns/bbgw-mailvpn,exit=tor,exit=tor"])
def test_an_uplink_without_a_valid_exit_is_refused(spec):
    with pytest.raises(ValueError):
        h.parse_uplink(spec)


def test_hello_and_the_uplink_map_carry_the_declared_exit(net):
    hello, _ = net.helper.op_hello(net.owner, {"op": "hello"}, [])
    assert hello["uplinks"][UPLINK]["exit"] == "tor"
    net.helper.write_uplink_map(net.tmp / "map.json")
    assert json.loads((net.tmp / "map.json").read_text())["uplinks"][UPLINK]["exit"] == "tor"


# --- AC4 --------------------------------------------------------------------------------------
def test_host_view_computes_allow_and_host_from_one_snapshot(monkeypatch):
    """A concurrent address publish between two unlocked reads gave a torn (host, allow)."""
    up = h.Uplink(name="mailtor", netns="bbgw", allow=("10.1.0.5/32", "10.2.0.0/24"))
    helper = types.SimpleNamespace(cfg=types.SimpleNamespace(uplinks=(up,)),
                                   _host_blackholes=("192.168.1.10/32",))
    jail = types.SimpleNamespace(net_lease=types.SimpleNamespace(uplink=up))
    real = h.effective_allow

    def racing(u, host):
        out = real(u, host)
        helper._host_blackholes = ("192.168.1.10/32", "10.1.0.5/32", "10.2.0.9/32")
        return out
    monkeypatch.setattr(h, "effective_allow", racing)
    host, allow = h.Helper._host_view(helper, jail, fresh=False)
    torn = [p for p in allow
            if any(ipaddress.IPv4Network(x).subnet_of(ipaddress.IPv4Network(p)) for x in host)]
    assert torn == []


# --- AC5 --------------------------------------------------------------------------------------
def _hold(helper, which):
    real = helper._run
    parked, go = threading.Event(), threading.Event()

    def run(argv, **kw):
        if (which in argv and "-n" not in argv and "show" in argv and not parked.is_set()
                and (which != "route" or "all" in argv)):
            parked.set()
            go.wait(10)
        return real(argv, **kw)
    helper._run = run
    target = helper.check_net_pools if which == "route" else helper.read_host_addresses
    t = threading.Thread(target=target, name=f"{which}-holder")
    t.start()
    assert parked.wait(5)
    return t, go


def test_a_waiter_behind_a_route_dump_names_the_route_dump(net, caplog):
    net.gen()
    net.helper.host_read_timeout = 0.2
    t, go = _hold(net.helper, "route")
    caplog.set_level(logging.WARNING)
    try:
        with pytest.raises(h.HelperError) as exc:
            net.spawn_restore()             # its FIRST host read is an address read
    finally:
        go.set()
        t.join(5)
    assert "another host read (route dump" in exc.value.detail
    assert "host-address read is still running" not in exc.value.detail
    assert any("host_read_lock_timeout" in r.getMessage() for r in caplog.records)


def test_a_route_waiter_behind_an_address_dump_names_the_address_dump(net):
    net.helper.host_read_timeout = 0.2
    t, go = _hold(net.helper, "addr")
    try:
        ok, why = net.helper._check_net_pools()
    finally:
        go.set()
        t.join(5)
    assert not ok and "another host read (address dump" in why


# --- AC6 --------------------------------------------------------------------------------------
def test_a_spawn_reads_the_host_even_when_its_uplink_verify_fails(net):
    """A transient prepare-time verify failure no longer skips the host reads: the spawn's own
    read decides, so a host route that now overlaps the pool refuses it."""
    net.gen()
    net.spawn_restore()
    net.fake.host_routes = [{"dst": "10.250.0.0/29", "dev": "eth9"}]
    up_path = str(net.helper._netns_dir / UPNS)
    real = net.helper._ns_inspect
    state = {"armed": True}

    def flaky(path):
        if path == up_path and state["armed"]:
            state["armed"] = False
            return _ns(ino=555, nsid=None)
        return real(path)
    net.helper._ns_inspect = flaky
    before = len([a for a in net.fake.ran if a[1:3] == ["-j", "-4"]])
    assert _code(lambda: net.spawn_restore(jail_id=JID2)) == "uplink_unavailable"
    assert len([a for a in net.fake.ran if a[1:3] == ["-j", "-4"]]) - before >= 2
    assert "overlaps" in net.helper._net_bad


# --- AC7 --------------------------------------------------------------------------------------
def test_fake_fc_outlives_the_thread_that_spawned_it(tmp_path):
    """PR_SET_PDEATHSIG fired on the CREATING THREAD's exit; the lifetime pipe ends with the
    process."""
    out = {}

    def spawn():
        out["p"] = spawn_fake_fc(tmp_path)
        time.sleep(0.5)
    t = threading.Thread(target=spawn)
    t.start()
    t.join(5)
    p = out["p"]
    try:
        time.sleep(1.0)
        assert p.poll() is None, p.returncode
    finally:
        p.kill()
        p.wait(5)


def test_fake_fc_exits_when_its_lifetime_pipe_closes(tmp_path):
    p = spawn_fake_fc(tmp_path)
    time.sleep(0.3)
    p.stdin.close()                       # what the test process's exit does
    assert p.wait(5) == 0



# --- AD3-S (marla round 13): an ABSENT exit= disables only that uplink ------------------------
def test_an_absent_exit_parses_and_disables_only_that_uplink(monkeypatch):
    assert h.parse_uplink("legacy=/run/netns/bbgw-legacy").exit == ""
    # --cgroup-parent defaults to auto, which moves THIS process into a new cgroup: never
    # from a test (CI runners refuse it; a dev box silently accepts it).
    monkeypatch.setattr(h, 'delegate_own_cgroup', lambda *a: pytest.fail('test delegated its cgroup'))
    args = h.parse_args(["--socket", "/run/x/h.sock", "--socket-group", "0", "--allow-uid",
                         "10001", "--firecracker", "/fc", "--jailer", "/j",
                         "--cgroup-parent", "blastbox-test/jails",
                         "--uplink", "mailtor=/run/netns/bbgw-mailtor,exit=tor",
                         "--uplink", "legacy=/run/netns/bbgw-legacy"])
    assert [(u.name, u.exit) for u in args.uplinks] == [("mailtor", "tor"), ("legacy", "")]


@pytest.mark.parametrize("bad", ["exit=direct", "exit=", "exit=tor,exit=tor"])
def test_a_present_but_invalid_exit_stays_fatal(bad):
    with pytest.raises(ValueError):
        h.parse_uplink(f"legacy=/run/netns/bbgw-legacy,{bad}")


def test_an_exitless_uplink_refuses_networked_jails_and_serves_offline_ones(tmp_path, caplog):
    caplog.set_level(logging.ERROR)
    env = NetEnv(tmp_path, exit="")
    assert any("uplink_disabled" in r.getMessage() and "no exit= declared" in r.getMessage()
               for r in caplog.records)
    env.gen()
    assert _code(lambda: env.spawn_restore()) == "uplink_unavailable"
    hello, _ = env.helper.op_hello(env.owner, {"op": "hello"}, [])
    entry = hello["uplinks"][UPLINK]
    assert entry["exit"] == "" and "no exit= declared" in entry["error"]
    env.helper.write_uplink_map(env.tmp / "map.json")
    assert json.loads((env.tmp / "map.json").read_text())["uplinks"][UPLINK]["exit"] == ""
    env.gen(net=None)
    jail, _ = env.spawn_restore(jail_id="0ff1ce00-0000-4000-8000-000000000001", net=None)
    assert jail.net_lease is None                          # offline jails keep running


# --- AD1-S: the exit travels with the gateway generation -------------------------------------
def test_the_spawn_and_net_up_replies_carry_the_leases_exit(net):
    net.gen()
    jail, reply = net.spawn_restore()
    assert reply["net"]["uplink_exit"] == "tor"
    jail.sealed = True
    up, _ = net.helper.op_net_up(net.owner, {"op": "net_up", "jail": jail.id}, [])
    assert up["exit"] == "tor"


def test_the_net_up_evidence_digest_covers_the_exit(net, monkeypatch):
    net.gen()
    jail, _ = net.spawn_restore()
    jail.sealed = True
    a, _ = net.helper.op_net_up(net.owner, {"op": "net_up", "jail": jail.id}, [])
    seen = []
    real = h.hashlib.sha256

    def spy(data=b""):
        seen.append(data)
        return real(data)
    monkeypatch.setattr(h.hashlib, "sha256", spy)
    jail2, _ = net.spawn_restore(jail_id="0ff1ce00-0000-4000-8000-000000000002")
    jail2.sealed = True
    net.helper.op_net_up(net.owner, {"op": "net_up", "jail": jail2.id}, [])
    assert any(b'"exit": "tor"' in d for d in seen)
