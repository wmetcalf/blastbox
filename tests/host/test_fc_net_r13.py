"""Marla round 13 pins (PR5).

AD1-S: the root-declared exit is part of the gateway generation -- each networked spawn reports
it (uplink_exit), the route follows the latest observation, a slot of another exit is stale and is
refused before net_up (uplink_replaced, blame-free), and the receipt signs the exit the slot's
own net_up reported. AD2-S: node-status shares networked_warm_pool / admitted_uplink / route_for
with the runtime. AD4: the AC-S plumbing pinned through PRODUCTION code (a real WarmPool over a
real CascadingRuntime over a real SnapshotSlotRuntime), no FakeWarmPool coupling."""
from __future__ import annotations

import json
import subprocess
from types import SimpleNamespace

import pytest

from blastbox.host.jobs.base import JobStatus
from blastbox.host.jobs.memory import InMemoryJobStore
from blastbox.host.netpolicy import parse_personalities
from blastbox.host.runtime.fc_guest_net import WarmRoute
from blastbox.host.runtime.fc_jail import JailError, JailNet

from .runtime.test_fc_net_restore import NET, _GuestHelper, _handle, _NetJail, _runtime
from .test_dispatch import _gate, _issue_node_cert

UPLINK = NET.uplink


def _p(decl, name="MAILTOR"):
    return parse_personalities({f"BLASTBOX_NETPOLICY_{name}": decl})[name.lower()]


TOR = _p(f"exit=tor,fc_uplink={UPLINK},dns=1.1.1.1")
OVPN = _p(f"exit=openvpn,fc_uplink={UPLINK},dns=1.1.1.1", "MAILVPN")


def _net(exit_, gen=555):
    return JailNet(**{**NET.__dict__, "uplink_gen": gen, "uplink_exit": exit_})


# --------------------------------------------------------------------------- AD1-S
def test_a_redeclared_exit_is_seen_at_the_next_spawn(tmp_path):
    """The helper restarted with mailtor re-declared exit=openvpn: the next spawn's reply says
    so; the tor label then gets no route, the openvpn label gets one, and every old-exit slot
    is stale (recycled blame-free)."""
    jail = _NetJail(tmp_path)
    old = _handle(jail, _GuestHelper(), "old", net=_net("tor"))
    new = _handle(jail, _GuestHelper(), "new", net=_net("openvpn"))
    rt = _runtime(tmp_path, [old, new])
    s_old = rt.spawn()
    assert rt.warm_route(TOR) == WarmRoute(UPLINK, "tor")
    s_new = rt.spawn()                                  # the re-declared gateway
    assert rt.warm_route(TOR) is None
    assert rt.warm_route(OVPN) == WarmRoute(UPLINK, "openvpn")
    assert rt.is_ready(s_old) and rt.is_ready(s_new)
    assert not rt.slot_net_capable(s_old)               # stale: (gen, exit) moved on
    assert rt.maintain_idle(s_old) is False             # recycled, no blame


def test_a_slot_of_another_exit_is_refused_before_net_up(tmp_path):
    """The per-slot enforcement point: a slot whose gateway is tor under a judged openvpn route
    is refused with uplink_replaced and net_up never runs."""
    jail = _NetJail(tmp_path)
    rt = _runtime(tmp_path, [_handle(jail, _GuestHelper(), "j", net=_net("tor"))])
    slot = rt.spawn()
    assert rt.is_ready(slot)
    with pytest.raises(JailError) as exc:
        rt.configure_network(slot, OVPN, route=WarmRoute(UPLINK, "openvpn"))
    assert exc.value.code == "uplink_replaced"
    assert jail.net_ups == []


def test_a_reply_without_uplink_exit_serves_no_egress_warm(tmp_path):
    assert JailNet.from_reply({"uplink": UPLINK, "mac": "m", "guest_cidr": None,
                               "gateway_ipv4": None, "uplink_addr": None,
                               "uplink_gen": 555}).uplink_exit == ""
    jail = _NetJail(tmp_path)
    rt = _runtime(tmp_path, [_handle(jail, _GuestHelper(), "j", net=_net(""))])
    rt.spawn()
    assert rt.warm_route(TOR) is None


def test_a_tor_label_never_runs_warm_through_a_redeclared_vpn_gateway_ungranted(
        tmp_path, monkeypatch):
    from blastbox.host import egress_apply as ea

    env = tmp_path / "egress.env"
    env.write_text("BLASTBOX_EGRESS_MODE=global\n")
    monkeypatch.setattr(ea, "ENV_FILE", env)
    jail = _NetJail(tmp_path)
    rt = _runtime(tmp_path, [_handle(jail, _GuestHelper(), "j", net=_net("openvpn"))])
    rt.spawn()
    _issue_node_cert(tmp_path, monkeypatch, engines=("email_render",),
                     tiers=("tor", "openvpn"), credentials=False)
    assert rt.warm_route(TOR) is None                   # cold: never through the VPN gateway
    route = rt.warm_route(OVPN)
    why = _gate().refuse(engine="email_render", personality=OVPN, warm_route=route)
    assert route is not None and why is not None and "credentials" in why


def _receipt_run(tmp_path, key, monkeypatch, evidence):
    from blastbox.host.dispatch import Dispatcher

    from .test_attest_dispatch import (_INPUT_SHA, _blobs, _ENGINE_NAME, _limits, _queue,
                                       _receipt_path, _verify)
    from .test_dispatch_warm import FakeWarmPool, _make_slot, _start_fake_worker
    from .test_dispatch_warm import _engine_spec as _warm_engine
    from .test_dispatch_warm import _fake_runtime as _warm_runtime
    from .test_dispatch_warm import _make_valid_output_dir as _warm_out

    monkeypatch.setenv("BLASTBOX_NETPOLICY_MAILTOR", f"exit=tor,fc_uplink={UPLINK}")
    monkeypatch.setenv("BLASTBOX_ALLOW_NETPOLICY_OVERRIDE", "1")

    class Pool(FakeWarmPool):
        net_route = WarmRoute(UPLINK, "tor")

        def supports_net_policy(self, p):
            return True

        def configure_network(self, slot, p, route=None):
            return dict(evidence)

    store = InMemoryJobStore()
    job = _queue(tmp_path, store, net_policy="mailtor")
    slot = _make_slot(tmp_path)
    _start_fake_worker(slot, output_fn=lambda o: _warm_out(o, input_sha256=_INPUT_SHA))
    d = Dispatcher(
        job_store=store, engines={_ENGINE_NAME: _warm_engine()}, limits=_limits(),
        job_root=tmp_path / "jobs", runtime_selector=_warm_runtime,
        subprocess_runner=lambda *a, **kw: subprocess.CompletedProcess(a[0], 0, "", ""),
        worker_timeout_s=10, pool=Pool(slot), tier="firecracker",
        warm_claim_timeout_s=0.5, warm_requeue_backoff_s=0.0, blob_store=_blobs(tmp_path),
        attest_key=key)
    assert d.dispatch_once() is True
    assert store.get(job.job_id).status == JobStatus.DONE
    return _verify(key, json.loads(_receipt_path(tmp_path, job).read_bytes()))


@pytest.mark.parametrize("evidence,signed", [
    ({"uplink": UPLINK, "exit": "tor"}, "tor"),          # net_up reported tor: signed
    ({"uplink": UPLINK, "exit": "openvpn"}, None),       # the slot took a VPN: never tor
    ({"uplink": UPLINK}, None),                          # no reported exit: omitted
])
def test_the_receipt_signs_the_exit_the_slots_net_up_reported(tmp_path, monkeypatch, evidence,
                                                              signed):
    from blastbox.host import attest

    k = attest.load_or_create_key(tmp_path / "attest.key")
    doc = _receipt_run(tmp_path, k, monkeypatch, evidence)
    assert doc.get("net_exit") == signed
    assert doc.get("net_exit") != "tor" or evidence.get("exit") == "tor"


# --------------------------------------------------------------------------- AD4: production pool
def _real_pool(tmp_path, *, exit_="openvpn"):
    from blastbox.host.pool import WarmPool
    from blastbox.host.runtime.cascade import CascadingRuntime, Tier

    rt = _runtime(tmp_path, [])
    rt._declared_net_exit = exit_
    return WarmPool(runtime=CascadingRuntime([Tier("firecracker", rt, 1)]), warm_size=0)


def test_a_real_cascade_pool_gives_the_dispatcher_its_route_and_the_gate_refuses(
        tmp_path, monkeypatch):
    """Kills the pool and cascade warm_route passthrough mutants (both -> None): no idle slot,
    yet the static route exists and an ungranted warm VPN job is refused."""
    from blastbox.host import egress_apply as ea
    from blastbox.host.dispatch import Dispatcher

    env = tmp_path / "egress.env"
    env.write_text("BLASTBOX_EGRESS_MODE=global\n")
    monkeypatch.setattr(ea, "ENV_FILE", env)
    pool = _real_pool(tmp_path)
    d = Dispatcher.__new__(Dispatcher)
    d._pool = pool
    route = d._warm_route(OVPN)
    assert route == WarmRoute(UPLINK, "openvpn")
    _issue_node_cert(tmp_path, monkeypatch, engines=("email_render",), tiers=("openvpn",),
                     credentials=False)
    why = _gate().refuse(engine="email_render", personality=OVPN, warm_route=route)
    assert why is not None and "credentials" in why


def test_no_warm_route_means_never_claimed_networked_even_with_a_capable_slot(tmp_path,
                                                                               monkeypatch):
    """Kills the dispatcher guard mutant (warm_route is not None deleted): supports_net_policy
    answering True must not make a job with no route take a networked warm slot."""
    from .test_dispatch import _ENGINE_NAME, _engine_spec, _make_dispatcher
    from .test_dispatch_warm import FakeWarmPool, _make_slot
    from .test_grants_enforcement_matrix import _queued

    monkeypatch.setenv("BLASTBOX_NETPOLICY_MAILTOR", f"exit=tor,fc_uplink={UPLINK}")
    monkeypatch.setenv("BLASTBOX_ALLOW_NETPOLICY_OVERRIDE", "1")
    claimed: list = []

    class Pool(FakeWarmPool):
        def warm_route(self, p):
            return None

        def supports_net_policy(self, p):
            return True

        def claim_networked(self, **kw):
            claimed.append(kw)
            return None

        def configure_network(self, slot, p, route=None):
            claimed.append("configure")
            return {}

    store = InMemoryJobStore()
    _queued(store, tmp_path, net_policy="mailtor")
    d = _make_dispatcher(store, job_root=tmp_path, engines={_ENGINE_NAME: _engine_spec()},
                         subprocess_runner=lambda a, **k: subprocess.CompletedProcess(a, 0, "", ""),
                         pool=Pool(_make_slot(tmp_path)))
    d.dispatch_once()
    assert claimed == []


# --------------------------------------------------------------------------- AD2-S: node-status
def _node_status(monkeypatch, tmp_path, capsys, client=None):
    from blastbox.host import cli

    if client is None:
        def unreachable(_sock):
            raise OSError("no helper")
        monkeypatch.setattr(cli, "_node_jail_hello", unreachable)
    else:
        monkeypatch.setattr(cli, "_node_jail_hello", lambda _sock: client)
    cli.main(["pki", "--dir", str(tmp_path / "pki"), "node-status", "--engine", "email_render"])
    return json.loads(capsys.readouterr().out)


def _node_env(monkeypatch, tmp_path, *, pool=True):
    from blastbox.host import egress_apply as ea

    env = tmp_path / "egress.env"
    env.write_text("BLASTBOX_EGRESS_MODE=global\n")
    monkeypatch.setattr(ea, "ENV_FILE", env)
    monkeypatch.setenv("BLASTBOX_FC_NET_UPLINK", UPLINK)
    monkeypatch.setenv("BLASTBOX_NETPOLICY_MAILVPN", f"exit=openvpn,fc_uplink={UPLINK}")
    monkeypatch.setenv("BLASTBOX_NETPOLICY_SEALED", f"exit=drop,fc_uplink={UPLINK}")
    if pool:
        monkeypatch.setenv("BLASTBOX_POOL_RUNTIME", "firecracker")
        monkeypatch.setenv("BLASTBOX_POOL_WARM_SNAPSHOT", "1")
    _issue_node_cert(tmp_path, monkeypatch, engines=("email_render",), tiers=("openvpn",),
                     credentials=False)


_HELLO = SimpleNamespace(supports_net=True, identity="nsid",
                         uplinks={UPLINK: {"kind": "routed", "exit": "openvpn"}})


@pytest.mark.parametrize("pool_env", [
    {}, {"BLASTBOX_POOL_RUNTIME": "gvisor"},
    {"BLASTBOX_POOL_RUNTIME": "firecracker", "BLASTBOX_POOL_WARM_SNAPSHOT": "0"},
    {"BLASTBOX_POOL_RUNTIME": "none"}])
def test_node_status_agrees_with_a_dispatcher_that_has_no_networked_pool(
        monkeypatch, tmp_path, capsys, pool_env):
    _node_env(monkeypatch, tmp_path, pool=False)
    for k, v in pool_env.items():
        monkeypatch.setenv(k, v)
    out = _node_status(monkeypatch, tmp_path, capsys, _HELLO)
    # The dispatcher's own gate for such a node: no warm route -> the cold rule (no grant in
    # global mode), never the credentials refusal nor "yes (warm)".
    assert _gate().refuse(engine="email_render", personality=OVPN, warm_route=None) is None
    assert out["would_run_warm"]["mailvpn"].startswith("cold: no networked warm pool")


def test_node_status_never_names_an_offline_personality(monkeypatch, tmp_path, capsys):
    _node_env(monkeypatch, tmp_path)
    out = _node_status(monkeypatch, tmp_path, capsys, _HELLO)
    assert "sealed" not in out["would_run_warm"]


@pytest.mark.parametrize("identity", ["inode", "pending"])
def test_node_status_gives_the_cold_answer_on_a_weak_or_pending_identity(
        monkeypatch, tmp_path, capsys, identity):
    """Kills the CLI identity-gate mutant: no WarmRoute, so no credentials refusal."""
    _node_env(monkeypatch, tmp_path)
    client = SimpleNamespace(supports_net=True, identity=identity,
                             uplinks={UPLINK: {"kind": "routed", "exit": "openvpn"}})
    out = _node_status(monkeypatch, tmp_path, capsys, client)
    row = out["would_run_warm"]["mailvpn"]
    assert row.startswith("cold:") and "credentials" not in row


def test_node_status_as_root_reads_the_uplink_map(monkeypatch, tmp_path, capsys):
    from blastbox.host.runtime import fc_jail_helper as h

    _node_env(monkeypatch, tmp_path)
    sock = tmp_path / "helper.sock"
    monkeypatch.setenv("BLASTBOX_FC_JAIL_SOCKET", str(sock))
    h.uplink_map_path(sock).write_text(json.dumps({
        "features": ["net/1"], "identity": "nsid",
        "uplinks": {UPLINK: {"netns": "bbgw", "kind": "routed", "exit": "openvpn"}}}))
    import os as _os
    monkeypatch.setattr(_os, "geteuid", lambda: 0)
    out = _node_status(monkeypatch, tmp_path, capsys)
    expect = _gate().refuse(engine="email_render", personality=OVPN,
                            warm_route=WarmRoute(UPLINK, "openvpn"))
    assert out["would_run_warm"]["mailvpn"].startswith(expect)


# --------------------------------------------------------------------------- AD3-S: selection
def test_a_listed_uplink_without_an_exit_builds_the_tier_offline(monkeypatch, tmp_path):
    from .runtime.test_fc_net_restore import _select

    jail = _NetJail(tmp_path)
    jail.uplinks = {UPLINK: {"kind": "routed", "exit": "", "netns_ino": None,
                             "error": "no exit= declared (--uplink ...)"}}
    rt = _select(monkeypatch, tmp_path, jail)
    assert rt is not None and rt._net_uplink() == ""          # offline tier, egress cold


def test_the_fc_tiers_undeclared_uplink_refusal_advises_the_exit():
    from blastbox.host.runtime.fc_snapshot_runtime import admitted_uplink

    _u, _e, why, refuse_tier = admitted_uplink(UPLINK, {"supports_net": True, "uplinks": {}})
    assert refuse_tier and "exit=tor|openvpn|wireguard" in why
