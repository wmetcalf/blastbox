"""Warm VPN credentials grant, by ONE static predicate (AC-S, marla round 12).

A warm networked restore leaves through the gateway behind its pool's uplink -- a LOCAL container
holding the provider profile, in every egress mode -- so a job the dispatcher would run warm on an
openvpn/wireguard uplink needs the credentials grant (Will's rule). WHETHER it runs warm is decided
once, statically, by ``warm_route``: the pool's post-selection uplink and the exit the ROOT
declared for it, admitted by ``warm_refusal``. The grants gate and the warm branch read the SAME
answer; credentials follow what the gateway IS, never the job's label. Everything else runs cold,
under the egress-mode rule (global mode forwards over the overlay: no grant)."""
from __future__ import annotations

import json
import logging
import subprocess
from types import SimpleNamespace

import pytest

from blastbox.host.jobs.memory import InMemoryJobStore
from blastbox.host.netpolicy import parse_personalities
from blastbox.host.runtime.fc_guest_net import WarmRoute, warm_refusal

from .runtime.test_fc_net_restore import _runtime
from .test_dispatch import _ENGINE_NAME, _engine_spec, _gate, _issue_node_cert, _make_dispatcher
from .test_grants_enforcement_matrix import _arm, _queued


def _mode(monkeypatch, tmp_path, mode):
    from blastbox.host import egress_apply as ea

    env = tmp_path / "egress.env"
    if mode is None:
        monkeypatch.setattr(ea, "ENV_FILE", tmp_path / "absent.env")     # unmanaged
    else:
        env.write_text(f"BLASTBOX_EGRESS_MODE={mode}\n")
        monkeypatch.setattr(ea, "ENV_FILE", env)


def _p(decl, name="MAILVPN"):
    return parse_personalities({f"BLASTBOX_NETPOLICY_{name}": decl})[name.lower()]


def _rt(tmp_path, *, uplink="mailvpn", exit_="openvpn", jailed=True):
    rt = _runtime(tmp_path, [], uplink=uplink, jailed=jailed)
    rt._declared_net_exit = exit_
    return rt


def _cert(tmp_path, monkeypatch, tiers=("openvpn", "wireguard", "tor")):
    _issue_node_cert(tmp_path, monkeypatch, engines=("email_render",), tiers=tiers,
                     credentials=False)


# --------------------------------------------------------------------------- Will's rule
@pytest.mark.parametrize("mode", ["global", "local", None])
@pytest.mark.parametrize("exit_", ["openvpn", "wireguard"])
def test_a_warm_eligible_vpn_job_needs_the_credentials_grant_in_every_mode(
        monkeypatch, tmp_path, mode, exit_):
    _mode(monkeypatch, tmp_path, mode)
    p = _p(f"exit={exit_},fc_uplink=mailvpn")
    route = _rt(tmp_path, exit_=exit_).warm_route(p)
    assert route == WarmRoute(uplink="mailvpn", exit=exit_)
    assert _gate().holds_credentials(p, warm_route=route) is True
    _cert(tmp_path, monkeypatch)
    why = _gate().refuse(engine="email_render", personality=p, warm_route=route)
    assert why is not None and "credentials" in why


# --------------------------------------------------------------------------- AC1: cold needs none
@pytest.mark.parametrize("decl", [
    "exit=openvpn,fc_uplink=mailvpn,egress_ports=443",
    "exit=wireguard,fc_uplink=mailvpn,block_internal=1",
    "exit=openvpn,fc_uplink=mailvpn,inspect=1",
])
def test_a_vpn_job_the_warm_path_refuses_runs_cold_without_the_grant(monkeypatch, tmp_path, decl):
    _mode(monkeypatch, tmp_path, "global")
    p = _p(decl)
    assert warm_refusal(p, "mailvpn", p.exit_driver) != ""
    route = _rt(tmp_path, exit_=p.exit_driver).warm_route(p)
    assert route is None                                   # never served warm
    _cert(tmp_path, monkeypatch)
    assert _gate().refuse(engine="email_render", personality=p, warm_route=route) is None


@pytest.mark.parametrize("case", ["weak_identity", "fc_jailer_off", "vm_dispatcher"])
def test_no_warm_route_means_the_cold_rule(monkeypatch, tmp_path, case):
    """A weak/pending identity resets the pool's uplink at selection; an unjailed pool has no
    networked mode; VmJobDispatcher has no warm pool -- each passes warm_route=None."""
    _mode(monkeypatch, tmp_path, "global")
    p = _p("exit=openvpn,fc_uplink=mailvpn")
    if case == "weak_identity":
        route = _rt(tmp_path, uplink="").warm_route(p)     # select reset fc_net_uplink=""
    elif case == "fc_jailer_off":
        route = _rt(tmp_path, jailed=False).warm_route(p)
    else:
        route = None
    assert route is None
    _cert(tmp_path, monkeypatch)
    assert _gate().refuse(engine="email_render", personality=p, warm_route=route) is None


def test_a_dispatcher_without_a_warm_pool_runs_vpn_jobs_with_no_grant(tmp_path, monkeypatch,
                                                                     caplog):
    """AC1 end to end: a pool=None dispatcher, global mode, a node issued openvpn without
    credentials -- the job is not released on credentials (its uplink env var is irrelevant)."""
    caplog.set_level(logging.WARNING)
    _mode(monkeypatch, tmp_path, "global")
    monkeypatch.setenv("BLASTBOX_NETPOLICY_MAILVPN", "exit=openvpn,fc_uplink=mailvpn")
    monkeypatch.setenv("BLASTBOX_FC_NET_UPLINK", "mailvpn")
    _arm(tmp_path, monkeypatch, engines=(_ENGINE_NAME,), tiers=("openvpn",), credentials=False)
    store = InMemoryJobStore()
    _queued(store, tmp_path)
    spec = _engine_spec()
    object.__setattr__(spec, "net_policy", "mailvpn")
    d = _make_dispatcher(store, job_root=tmp_path, engines={_ENGINE_NAME: spec},
                         subprocess_runner=lambda a, **k: subprocess.CompletedProcess(a, 0, "", ""))
    assert d._pool is None
    d.dispatch_once()
    assert not [r for r in caplog.records if "node grants refuse" in r.getMessage()]


# --------------------------------------------------------------------------- AC2: label vs gateway
def test_a_label_that_differs_from_the_uplinks_gateway_runs_cold(monkeypatch, tmp_path):
    """exit=tor on a wireguard-declared uplink: never warm (so never signed net_exit=tor over a
    VPN), never warm without the grant; cold honours its label."""
    _mode(monkeypatch, tmp_path, "global")
    tor = _p("exit=tor,fc_uplink=mailvpn,dns=1.1.1.1")
    rt = _rt(tmp_path, exit_="wireguard")
    assert "does not match uplink mailvpn's gateway (exit=wireguard)" in warm_refusal(
        tor, "mailvpn", "wireguard")
    assert rt.warm_route(tor) is None and not rt.supports_net_policy(tor)
    _cert(tmp_path, monkeypatch, tiers=("tor",))
    assert _gate().refuse(engine="email_render", personality=tor,
                          warm_route=rt.warm_route(tor)) is None     # cold tor: granted
    wg = _p("exit=wireguard,fc_uplink=mailvpn,dns=1.1.1.1")
    assert rt.warm_route(wg) == WarmRoute("mailvpn", "wireguard")    # the matching label


def test_an_uplink_with_no_declared_exit_serves_no_egress_warm(tmp_path):
    rt = _rt(tmp_path, exit_="")
    assert rt.warm_route(_p("exit=openvpn,fc_uplink=mailvpn")) is None


# --------------------------------------------------------------------------- agreement
def test_one_warm_route_feeds_the_grants_gate_and_the_warm_branch(tmp_path, monkeypatch):
    """The dispatcher asks the pool for the route ONCE, before the claim, hands that object to
    refuse(), and decides the warm branch from it -- never a recomputed eligibility."""
    from blastbox.host.placement import SelfGrants

    from .test_dispatch_warm import FakeWarmPool, _make_slot

    monkeypatch.setenv("BLASTBOX_NETPOLICY_MAILVPN", "exit=openvpn,fc_uplink=mailvpn")
    monkeypatch.setenv("BLASTBOX_ALLOW_NETPOLICY_OVERRIDE", "1")
    calls: list = []
    route = WarmRoute("mailvpn", "openvpn")

    class Pool(FakeWarmPool):
        def warm_route(self, p):
            calls.append("warm_route")
            return route

        def supports_net_policy(self, p):
            calls.append("supports_net_policy")
            return False                     # no idle capable slot right now: runs cold

    seen: dict = {}
    real = SelfGrants.refuse

    def spy(self, **kw):
        seen["route"] = kw.get("warm_route")
        calls.append("refuse")
        return real(self, **kw)
    monkeypatch.setattr(SelfGrants, "refuse", spy)
    store = InMemoryJobStore()
    _queued(store, tmp_path, net_policy="mailvpn")
    d = _make_dispatcher(store, job_root=tmp_path, engines={_ENGINE_NAME: _engine_spec()},
                         subprocess_runner=lambda a, **k: subprocess.CompletedProcess(a, 0, "", ""),
                         pool=Pool(_make_slot(tmp_path)))
    d.dispatch_once()
    assert seen["route"] is route
    assert calls.count("warm_route") == 1
    assert calls.index("warm_route") < calls.index("refuse") < calls.index("supports_net_policy")


# --------------------------------------------------------------------------- AC3: the CLI agrees
def _node_status(monkeypatch, tmp_path, capsys, client):
    from blastbox.host import cli

    if client is None:
        def unreachable(_sock):
            raise OSError("no helper")
        monkeypatch.setattr(cli, "_node_jail_hello", unreachable)
    else:
        monkeypatch.setattr(cli, "_node_jail_hello", lambda _sock: client)
    cli.main(["pki", "--dir", str(tmp_path / "pki"), "node-status", "--engine", "email_render"])
    return json.loads(capsys.readouterr().out)


def _networked_pool(monkeypatch):
    monkeypatch.setenv("BLASTBOX_POOL_RUNTIME", "firecracker")
    monkeypatch.setenv("BLASTBOX_POOL_WARM_SNAPSHOT", "1")


def test_node_status_would_run_warm_agrees_with_the_gate(monkeypatch, tmp_path, capsys):
    _mode(monkeypatch, tmp_path, "global")
    _networked_pool(monkeypatch)
    monkeypatch.setenv("BLASTBOX_FC_NET_UPLINK", "mailvpn")
    monkeypatch.setenv("BLASTBOX_NETPOLICY_MAILVPN", "exit=openvpn,fc_uplink=mailvpn")
    monkeypatch.setenv("BLASTBOX_NETPOLICY_MAILTOR", "exit=tor,fc_uplink=mailvpn")
    _cert(tmp_path, monkeypatch)
    client = SimpleNamespace(supports_net=True, identity="nsid",
                             uplinks={"mailvpn": {"kind": "routed", "exit": "openvpn"}})
    out = _node_status(monkeypatch, tmp_path, capsys, client)
    vpn = _p("exit=openvpn,fc_uplink=mailvpn")
    expect = _gate().refuse(engine="email_render", personality=vpn,
                            warm_route=WarmRoute("mailvpn", "openvpn"))
    assert expect is not None and out["would_run_warm"]["mailvpn"].startswith(expect)
    assert "once the FC tier is admitted" in out["would_run_warm"]["mailvpn"]
    assert out["would_run_warm"]["mailtor"].startswith("cold: exit=tor does not match")


def test_node_status_never_guesses_without_the_helper(monkeypatch, tmp_path, capsys):
    _mode(monkeypatch, tmp_path, "global")
    _networked_pool(monkeypatch)
    monkeypatch.setenv("BLASTBOX_FC_NET_UPLINK", "mailvpn")
    monkeypatch.setenv("BLASTBOX_NETPOLICY_MAILVPN", "exit=openvpn,fc_uplink=mailvpn")
    _cert(tmp_path, monkeypatch)
    out = _node_status(monkeypatch, tmp_path, capsys, None)
    assert out["would_run_warm"]["mailvpn"] == "unknown (jail helper unreachable)"


def test_credentials_follow_the_declared_gateway_not_the_label(monkeypatch, tmp_path):
    """holds_credentials reads what the uplink's gateway IS (warm_route.exit), never the label."""
    _mode(monkeypatch, tmp_path, "global")
    tor = _p("exit=tor,fc_uplink=mailvpn")
    assert _gate().holds_credentials(tor, warm_route=WarmRoute("mailvpn", "wireguard")) is True
    vpn = _p("exit=openvpn,fc_uplink=mailvpn")
    assert _gate().holds_credentials(vpn, warm_route=WarmRoute("mailvpn", "tor")) is False


def test_an_undeclared_exit_is_named_as_such():
    assert "declares no exit" in warm_refusal(_p("exit=openvpn,fc_uplink=mailvpn"), "mailvpn", "")


def test_selection_records_the_uplinks_declared_exit(monkeypatch, tmp_path):
    from .runtime.test_fc_net_restore import _NetJail, _select

    jail = _NetJail(tmp_path)
    jail.uplinks = {"mailtor": {"kind": "routed", "exit": "wireguard", "netns_ino": 555}}
    rt = _select(monkeypatch, tmp_path, jail)
    assert rt._net_exit() == "wireguard"
    (tmp_path / "b").mkdir()
    bare = _NetJail(tmp_path / "b")
    bare.uplinks = {"mailtor": {"kind": "routed", "netns_ino": 555}}      # an older helper
    assert _select(monkeypatch, tmp_path, bare)._net_exit() == ""


def test_preflight_names_a_label_that_routes_cold_on_a_mismatch():
    from blastbox.host import preflight as pf
    from blastbox.host.preflight import Status

    from .test_fc_net_preflight import _NEW, _net_host
    from .test_preflight import _by_name

    hello = {**_NEW, "identity": "nsid",
             "uplinks": {"mailtor": {"kind": "routed", "exit": "wireguard", "netns_ino": 555}}}
    env = {"BLASTBOX_FC_NET_UPLINK": "mailtor",
           "BLASTBOX_NETPOLICY_MAILWG": "exit=wireguard,fc_uplink=mailtor",
           "BLASTBOX_NETPOLICY_MAILTOR": "exit=tor,fc_uplink=mailtor"}
    c = _by_name(pf.run_preflight(_net_host(env=env, root=False, hello=hello),
                                  ["firecracker"]))["fc-net"]
    assert c.status is Status.WARN
    assert "mailtor routes cold: exit mismatch" in c.detail
    assert "exit=tor does not match uplink mailtor's gateway (exit=wireguard)" in c.detail
