"""Marla round 14 pins (PR5): AE1 (the REAL client passes net_up's exit through to the receipt),
AE2 (a malformed pool config is reported, never crashes node-status), AE3 (the "once the FC tier
is admitted" limit on every route-derived row; build and node-status agree), AE4 (from_reply and
the judged-route passthrough through a real pool), AE5 (the AD5 text, the cascade branch and the
forbidden -> uplinks.json branch)."""
from __future__ import annotations

import json
import logging
import socket
import subprocess
import threading
from types import SimpleNamespace

import pytest

from blastbox.host.jobs.base import JobStatus
from blastbox.host.jobs.memory import InMemoryJobStore
from blastbox.host.runtime.fc_guest_net import WarmRoute
from blastbox.host.runtime.fc_jail import JailClient, JailedProcess, JailError, JailNet

from .runtime.test_fc_jail_net import JID, NetEnv
from .runtime.test_fc_net_restore import _GuestHelper, _handle, _NetJail, _runtime
from .test_fc_net_r13 import (_HELLO, OVPN, TOR, UPLINK, _gate, _net, _node_env, _node_status,
                              _receipt_run)


def _serve(helper, path, n=16):
    """A real serve_conn loop: one connection per JailClient call."""
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    srv.bind(path)
    srv.listen(n)
    srv.settimeout(5.0)

    def loop():
        for _ in range(n):
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            helper.serve_conn(conn)
    threading.Thread(target=loop, daemon=True).start()
    return srv


def _reap(env):
    for jail in list(env.helper._jails.values()):
        if jail.proc is not None and jail.proc.poll() is None:
            jail.proc.kill()
            jail.proc.wait(5)


# --------------------------------------------------------------------------- AE1
def test_a_real_warm_tor_run_signs_net_exit_tor(tmp_path, monkeypatch):
    """Real helper -> real JailClient over a socket -> real JailedProcess -> real
    configure_network -> the dispatcher's receipt: net_exit=tor is signed."""
    from blastbox.host import attest

    (tmp_path / "h").mkdir()
    env = NetEnv(tmp_path / "h")
    try:
        env.gen()
        jail, reply = env.spawn_restore()
        jail.sealed = True
        path = str(tmp_path / "h.sock")
        srv = _serve(env.helper, path)
        try:
            guest = _GuestHelper()
            wd = tmp_path / "slot"
            wd.mkdir()
            handle = SimpleNamespace(proc=JailedProcess(JailClient(path), JID),
                                     jail_net=JailNet.from_reply(reply["net"]),
                                     vsock_uds=str(wd / "vsock.sock"), vsock_present=lambda: True,
                                     connect_vsock=guest.connect, net_evidence=None,
                                     network_capable=None)
            (tmp_path / "rt").mkdir()
            rt = _runtime(tmp_path / "rt", [handle])
            slot = rt.spawn()
            assert rt.is_ready(slot)
            ev = rt.configure_network(slot, TOR, route=WarmRoute(UPLINK, "tor"))
        finally:
            srv.close()
        assert ev.get("exit") == "tor"
    finally:
        _reap(env)
    k = attest.load_or_create_key(tmp_path / "attest.key")
    (tmp_path / "d").mkdir()
    doc = _receipt_run(tmp_path / "d", k, monkeypatch, ev)
    assert doc.get("worker_runtime") == "warm"
    assert doc.get("net_exit") == "tor" and doc.get("net_policy_effective") == TOR.name


# --------------------------------------------------------------------------- AE4
def test_the_real_spawn_reply_parsed_by_from_reply_routes_tor_warm(tmp_path):
    (tmp_path / "h").mkdir()
    env = NetEnv(tmp_path / "h")
    try:
        env.gen()
        _, reply = env.spawn_restore()
    finally:
        _reap(env)
    jnet = JailNet.from_reply(reply["net"])
    assert jnet.uplink_exit == "tor"
    rt = _runtime(tmp_path, [_handle(_NetJail(tmp_path), _GuestHelper(), "j", net=jnet)])
    rt.spawn()
    assert rt.warm_route(TOR) == WarmRoute(UPLINK, "tor")


def test_a_slot_redeclared_after_the_judgement_is_a_blame_free_requeue(tmp_path, monkeypatch):
    """Through a REAL WarmPool over a REAL CascadingRuntime: refuse() judged tor, the only idle
    slot was spawned uplink_exit=openvpn afterwards; configure_network raises uplink_replaced,
    the job is requeued and its net_setup_attempts is unchanged (kills d/p/c_route)."""
    from blastbox.host.pool import WarmPool
    from blastbox.host.runtime.cascade import CascadingRuntime, Tier

    from .test_dispatch import _ENGINE_NAME, _engine_spec, _make_dispatcher
    from .test_grants_enforcement_matrix import _queued

    monkeypatch.setenv("BLASTBOX_NETPOLICY_MAILTOR", f"exit=tor,fc_uplink={UPLINK},dns=1.1.1.1")
    monkeypatch.setenv("BLASTBOX_ALLOW_NETPOLICY_OVERRIDE", "1")
    jail = _NetJail(tmp_path)
    rt = _runtime(tmp_path, [])
    seen: list = []
    real = rt.configure_network

    def spy(slot, p, route=None):
        try:
            return real(slot, p, route=route)
        except Exception as exc:
            seen.append(exc)
            raise
    rt.configure_network = spy
    cas = CascadingRuntime([Tier("firecracker", rt, 1)])
    pool = WarmPool(runtime=cas, warm_size=0)
    judged = WarmRoute(UPLINK, "tor")
    store = InMemoryJobStore()
    job, _ = _queued(store, tmp_path, net_policy="mailtor")
    d = _make_dispatcher(store, job_root=tmp_path, engines={_ENGINE_NAME: _engine_spec()},
                         subprocess_runner=lambda a, **k: subprocess.CompletedProcess(a, 0, "", ""),
                         pool=pool)
    # The judgement is tor; the slot that then appears is the re-declared openvpn gateway.
    monkeypatch.setattr(d, "_warm_route", lambda p: judged)
    rt._manager.handles.append(_handle(jail, _GuestHelper(), "late", net=_net("openvpn")))
    slot = cas.spawn()                      # owned by the cascade's firecracker tier
    assert cas.is_ready(slot)
    monkeypatch.setattr(pool, "supports_net_policy", lambda p: True)
    monkeypatch.setattr(pool, "claim_networked", lambda **kw: slot)
    monkeypatch.setattr(pool, "release", lambda *a, **k: None)
    d.dispatch_once()
    assert seen and isinstance(seen[0], JailError) and seen[0].code == "uplink_replaced"
    got = store.get(job.job_id)
    assert got.status is JobStatus.QUEUED and got.net_setup_attempts == 0
    assert jail.net_ups == []


# --------------------------------------------------------------------------- AE2
@pytest.mark.parametrize("tiers", ["firecracker", "firecracker:0", "gvisor:4,firecracker:x", ""])
def test_a_malformed_cascade_is_reported_invalid_not_a_crash(monkeypatch, tmp_path, capsys, tiers):
    from blastbox.host.pool_config import PoolConfig, networked_warm_pool
    from blastbox.host.runtime.cascade import CascadeMisconfigured

    _node_env(monkeypatch, tmp_path, pool=False)
    monkeypatch.setenv("BLASTBOX_POOL_RUNTIME", "cascade")
    monkeypatch.setenv("BLASTBOX_POOL_WARM_SNAPSHOT", "1")
    monkeypatch.setenv("BLASTBOX_POOL_TIERS", tiers)
    with pytest.raises(CascadeMisconfigured):
        networked_warm_pool(PoolConfig.from_env())
    out = _node_status(monkeypatch, tmp_path, capsys, _HELLO)
    row = out["would_run_warm"]["mailvpn"]
    assert "the pool configuration is invalid" in row and "refuses to start" in row
    assert out.get("gate_armed") is not None or "why" in out


# --------------------------------------------------------------------------- AE3
def test_a_refused_route_row_carries_the_admission_limit(monkeypatch, tmp_path, capsys):
    """A cascade whose FC overflow tier was skipped at startup runs the job cold on the
    dispatcher; node-status's warm refusal says it applies only once the tier is admitted."""
    _node_env(monkeypatch, tmp_path, pool=False)
    monkeypatch.setenv("BLASTBOX_POOL_RUNTIME", "cascade")
    monkeypatch.setenv("BLASTBOX_POOL_WARM_SNAPSHOT", "1")
    monkeypatch.setenv("BLASTBOX_POOL_TIERS", "gvisor:4,firecracker:4")
    out = _node_status(monkeypatch, tmp_path, capsys, _HELLO)
    row = out["would_run_warm"]["mailvpn"]
    assert "credentials" in row and "once the FC tier is admitted" in row
    assert "overflow tier 'firecracker' unavailable at startup" in row


@pytest.mark.parametrize("env,expect", [
    ({"BLASTBOX_POOL_RUNTIME": "firecracker", "BLASTBOX_POOL_WARM_SNAPSHOT": "1"}, True),
    ({"BLASTBOX_POOL_RUNTIME": "firecracker", "BLASTBOX_POOL_WARM_SNAPSHOT": "0"}, False),
    ({"BLASTBOX_POOL_RUNTIME": "cascade", "BLASTBOX_POOL_WARM_SNAPSHOT": "1",
      "BLASTBOX_POOL_TIERS": "firecracker:4,gvisor:4"}, True),
    ({"BLASTBOX_POOL_RUNTIME": "cascade", "BLASTBOX_POOL_WARM_SNAPSHOT": "1",
      "BLASTBOX_POOL_TIERS": "gvisor:4"}, False),
    ({"BLASTBOX_POOL_RUNTIME": "none"}, False),
    ({"BLASTBOX_POOL_RUNTIME": "gvisor"}, False),
])
def test_networked_warm_pool_agrees_with_the_build(monkeypatch, tmp_path, env, expect):
    """networked_warm_pool(cfg, env) == "build_warm_pool (select stubbed available) yields a
    runtime with a networked warm_route"."""
    from blastbox.host import pool_config
    from blastbox.host.pool_config import PoolConfig, build_warm_pool, networked_warm_pool

    for k in ("BLASTBOX_POOL_RUNTIME", "BLASTBOX_POOL_WARM_SNAPSHOT", "BLASTBOX_POOL_TIERS"):
        monkeypatch.delenv(k, raising=False)
    for k, v in env.items():
        monkeypatch.setenv(k, v)

    def select(name, *, warm_snapshot=False, require_available=True):
        if name == "firecracker" and warm_snapshot:
            rt = _runtime(tmp_path, [])
            rt._declared_net_exit = "tor"
            return rt
        return SimpleNamespace(dispatch_style="file", spawn=lambda: None, reap=lambda s: None)
    monkeypatch.setattr(pool_config, "select_runtime_by_name", select)
    cfg = PoolConfig.from_env()
    built = None
    try:
        built = build_warm_pool(cfg)
    except Exception:  # noqa: BLE001 - a stub tier the build rejects: no networked route
        built = None
    routed = built is not None and built.warm_route(TOR) is not None
    assert networked_warm_pool(cfg) is expect
    assert routed is expect


# --------------------------------------------------------------------------- AE5
def test_only_mismatching_labels_warn_mismatch_without_fc_uplink_advice():
    """AD5 as ruled: helper exit=wireguard, only tor labels on mailtor."""
    from blastbox.host import preflight as pf
    from blastbox.host.preflight import Status

    from .test_fc_net_preflight import _NEW, _net_host
    from .test_preflight import _by_name

    hello = {**_NEW, "identity": "nsid",
             "uplinks": {"mailtor": {"kind": "routed", "exit": "wireguard", "netns_ino": 555}}}
    env = {"BLASTBOX_FC_NET_UPLINK": "mailtor",
           "BLASTBOX_NETPOLICY_MAILTOR": "exit=tor,fc_uplink=mailtor"}
    c = _by_name(pf.run_preflight(_net_host(env=env, root=False, hello=hello),
                                  ["firecracker"]))["fc-net"]
    assert c.status is Status.WARN
    assert "routes cold: exit mismatch" in c.detail
    assert "add fc_uplink=mailtor" not in c.detail


@pytest.mark.parametrize("tiers,warm", [("firecracker:4,gvisor:4", True), ("gvisor:4", False)])
def test_node_status_on_a_cascade(monkeypatch, tmp_path, capsys, tiers, warm):
    _node_env(monkeypatch, tmp_path, pool=False)
    monkeypatch.setenv("BLASTBOX_POOL_RUNTIME", "cascade")
    monkeypatch.setenv("BLASTBOX_POOL_WARM_SNAPSHOT", "1")
    monkeypatch.setenv("BLASTBOX_POOL_TIERS", tiers)
    row = _node_status(monkeypatch, tmp_path, capsys, _HELLO)["would_run_warm"]["mailvpn"]
    if warm:
        assert "credentials" in row
    else:
        assert row.startswith("cold: no networked warm pool")


@pytest.mark.parametrize("with_map", [True, False])
def test_a_forbidden_hello_resolves_from_the_uplink_map(monkeypatch, tmp_path, capsys, with_map):
    from blastbox.host import cli
    from blastbox.host.runtime import fc_jail_helper as h

    _node_env(monkeypatch, tmp_path)
    sock = tmp_path / "helper.sock"
    monkeypatch.setenv("BLASTBOX_FC_JAIL_SOCKET", str(sock))
    if with_map:
        h.uplink_map_path(sock).write_text(json.dumps({
            "features": ["net/1"], "identity": "nsid",
            "uplinks": {UPLINK: {"netns": "bbgw", "kind": "routed", "exit": "openvpn"}}}))

    def forbidden(_sock):
        raise JailError("forbidden", "uid 10001 is not allowed (--allow-uid)", decided=True)
    monkeypatch.setattr(cli, "_node_jail_hello", forbidden)
    cli.main(["pki", "--dir", str(tmp_path / "pki"), "node-status", "--engine", "email_render"])
    row = json.loads(capsys.readouterr().out)["would_run_warm"]["mailvpn"]
    if with_map:
        expect = _gate().refuse(engine="email_render", personality=OVPN,
                                warm_route=WarmRoute(UPLINK, "openvpn"))
        assert row.startswith(expect)
    else:
        assert row == "unknown (jail helper refuses this uid; run as the dispatcher uid)"



# --------------------------------------------------------------------------- marla round 15
def test_the_real_pool_and_cascade_carry_net_ups_exit_on_the_route_branch(tmp_path):
    """AF1: the production hops (WarmPool and CascadingRuntime route= branches) return the exit
    net_up reported -- real helper, client over a socket, JailedProcess, runtime, cascade, pool."""
    from blastbox.host.pool import WarmPool
    from blastbox.host.runtime.cascade import CascadingRuntime, Tier

    (tmp_path / "h").mkdir()
    env = NetEnv(tmp_path / "h")
    try:
        env.gen()
        jail, reply = env.spawn_restore()
        jail.sealed = True
        path = str(tmp_path / "h.sock")
        srv = _serve(env.helper, path)
        try:
            guest = _GuestHelper()
            wd = tmp_path / "slot"
            wd.mkdir()
            handle = SimpleNamespace(proc=JailedProcess(JailClient(path), JID),
                                     jail_net=JailNet.from_reply(reply["net"]),
                                     vsock_uds=str(wd / "vsock.sock"), vsock_present=lambda: True,
                                     connect_vsock=guest.connect, net_evidence=None,
                                     network_capable=None)
            (tmp_path / "rt").mkdir()
            rt = _runtime(tmp_path / "rt", [handle])
            cas = CascadingRuntime([Tier("firecracker", rt, 1)])
            pool = WarmPool(runtime=cas, warm_size=0)
            slot = cas.spawn()
            assert cas.is_ready(slot)
            ev = pool.configure_network(slot, TOR, route=WarmRoute(UPLINK, "tor"))
        finally:
            srv.close()
    finally:
        _reap(env)
    assert ev.get("exit") == "tor"


@pytest.mark.parametrize("env", [
    {"BLASTBOX_POOL_WARM_SNAPSHOT": "1", "BLASTBOX_POOL_TIERS": ","},
    {"BLASTBOX_POOL_WARM_SNAPSHOT": "1", "BLASTBOX_POOL_TIERS": " , "},
    {"BLASTBOX_POOL_WARM_SNAPSHOT": "0", "BLASTBOX_POOL_TIERS": "firecracker"},
    {"BLASTBOX_POOL_WARM_SNAPSHOT": "0", "BLASTBOX_POOL_TIERS": "gvisor:4,firecracker:x"},
    {},
])
def test_every_cascade_spec_the_build_refuses_is_reported_invalid(monkeypatch, tmp_path, capsys,
                                                                  env):
    """AF2: networked_warm_pool runs the build's own spec check before any warm_snapshot
    shortcut -- never "no networked warm pool" for a config the dispatcher refuses."""
    from blastbox.host import pool_config
    from blastbox.host.pool_config import PoolConfig, build_warm_pool, networked_warm_pool
    from blastbox.host.runtime.cascade import CascadeMisconfigured

    _node_env(monkeypatch, tmp_path, pool=False)
    monkeypatch.setenv("BLASTBOX_POOL_RUNTIME", "cascade")
    for k in ("BLASTBOX_POOL_WARM_SNAPSHOT", "BLASTBOX_POOL_TIERS"):
        monkeypatch.delenv(k, raising=False)
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    monkeypatch.setattr(pool_config, "select_runtime_by_name",
                        lambda name, **kw: SimpleNamespace(dispatch_style="file"))
    with pytest.raises(CascadeMisconfigured):
        build_warm_pool(PoolConfig.from_env())
    with pytest.raises(CascadeMisconfigured):
        networked_warm_pool(PoolConfig.from_env())
    row = _node_status(monkeypatch, tmp_path, capsys, _HELLO)["would_run_warm"]["mailvpn"]
    assert "the pool configuration is invalid" in row and "refuses to start" in row


@pytest.mark.parametrize("env,expect", [
    ({"BLASTBOX_POOL_WARM_SNAPSHOT": "0", "BLASTBOX_POOL_TIERS": "firecracker:4,gvisor:4"}, False),
    ({"BLASTBOX_POOL_WARM_SNAPSHOT": "1", "BLASTBOX_POOL_TIERS": "firecracker:4,gvisor:4"}, True),
    ({"BLASTBOX_POOL_WARM_SNAPSHOT": "1", "BLASTBOX_POOL_TIERS": "gvisor:4"}, False),
])
def test_valid_cascades_keep_their_networked_answer(monkeypatch, env, expect):
    from blastbox.host.pool_config import PoolConfig, networked_warm_pool

    monkeypatch.setenv("BLASTBOX_POOL_RUNTIME", "cascade")
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    assert networked_warm_pool(PoolConfig.from_env()) is expect


def test_the_caveat_quotes_the_line_the_dispatcher_logs(monkeypatch, tmp_path, capsys, caplog):
    """AF3: the quoted grep target is exactly what build_cascade_runtime logs for a skipped tier."""
    from blastbox.host import pool_config
    from blastbox.host.runtime import cascade
    from blastbox.host.runtime.firecracker import FCUnavailable

    _node_env(monkeypatch, tmp_path, pool=False)
    monkeypatch.setenv("BLASTBOX_POOL_RUNTIME", "cascade")
    monkeypatch.setenv("BLASTBOX_POOL_WARM_SNAPSHOT", "1")
    monkeypatch.setenv("BLASTBOX_POOL_TIERS", "gvisor:4,firecracker:4")

    def select(name, *, warm_snapshot=False, require_available=True):
        if name == "firecracker":
            raise FCUnavailable("guest kernel < 5.18")
        return SimpleNamespace(dispatch_style="file")
    monkeypatch.setattr(pool_config, "select_runtime_by_name", select)
    with caplog.at_level(logging.WARNING):
        cascade.build_cascade_runtime(warm_snapshot=True)
    logged = "\n".join(r.getMessage() for r in caplog.records)
    row = _node_status(monkeypatch, tmp_path, capsys, _HELLO)["would_run_warm"]["mailvpn"]
    quoted = "overflow tier 'firecracker' unavailable at startup"
    assert quoted in row and quoted in logged
