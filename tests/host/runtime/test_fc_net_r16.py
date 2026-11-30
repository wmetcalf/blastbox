"""marla round 16 (AH1, AH4, AH5, AH6, AH7) pins for networked admission, preflight and
node-status ordering, and the per-generation network map."""
from __future__ import annotations

import threading
from types import SimpleNamespace

import pytest

from blastbox.host import preflight as pf
from blastbox.host.preflight import Status
from blastbox.host.runtime.fc_guest_net import NetAdmission, WarmRoute
from blastbox.host.runtime.fc_jail import JailError
from blastbox.host.runtime.fc_snapshot_runtime import SnapshotSlotRuntime as R

from ..test_fc_net_preflight import _MAP, _net_host, _uplink_map
from ..test_fc_net_r13 import _HELLO, _node_env, _node_status
from ..test_preflight import _by_name
from .test_fc_net_restore import TOR, UPLINK, _NetJail, _net_launcher, _select


# --- AH1: a pending hello at rebuild is a non-answer -----------------------------------------
def _boot_nets(rt, jail):
    launcher = rt._manager._backend._launcher
    n = len(jail.calls)
    launcher.boot_base().kill()
    return [c[2].get("net") for c in jail.calls[n:] if c[0] == "spawn"]


def test_a_transient_pending_at_rebuild_keeps_the_networked_admission(monkeypatch, tmp_path):
    jail = _NetJail(tmp_path)
    jail.identity = "nsid"
    jail.hello = lambda: None
    rt = _select(monkeypatch, tmp_path, jail)
    assert rt.warm_route(TOR) == WarmRoute(UPLINK, "tor")
    jail.identity = "pending"                       # the restarted helper's probe is indefinite
    assert _boot_nets(rt, jail) == [UPLINK]         # the base keeps its NIC
    assert rt.warm_route(TOR) == WarmRoute(UPLINK, "tor")


def test_a_pending_hello_at_rebuild_keeps_an_offline_admission_offline(monkeypatch, tmp_path):
    from blastbox.host.runtime import fc_snapshot_runtime as sr

    monkeypatch.setattr(sr, "_PENDING_HELLO_WAIT_S", 0.0)
    jail = _NetJail(tmp_path)
    jail.identity = "pending"
    jail.hello = lambda: None
    rt = _select(monkeypatch, tmp_path, jail)
    assert rt.warm_route(TOR) is None
    assert _boot_nets(rt, jail) == [None]
    assert rt.warm_route(TOR) is None


# --- AH4: the jailer mem-knob refusal wins over the undeclared-uplink WARN (root) ------------
_MEM = {"BLASTBOX_SNAPSHOT_MEM_TMPFS": "1", "BLASTBOX_POOL_WARM_SNAPSHOT": "1",
        "BLASTBOX_POOL_RUNTIME": "firecracker"}


def test_root_undeclared_uplink_never_masks_the_mem_knob_refusal():
    host = _net_host(env=_MEM)
    host.files[_MAP] = _uplink_map(registry="proxy-only")
    checks = pf.run_preflight(host, ["firecracker"])
    c = _by_name(checks)["fc-jailer"]
    assert c.status is Status.FAIL and "cannot apply under the jailer" in c.detail
    assert pf.exit_code(checks) == 1


def test_root_undeclared_uplink_alone_still_warns():
    host = _net_host()
    host.files[_MAP] = _uplink_map(registry="proxy-only")
    assert _by_name(pf.run_preflight(host, ["firecracker"]))["fc-jailer"].status is Status.WARN


# --- AH5: an invalid configuration outranks the capture row -----------------------------------
@pytest.mark.parametrize("tiers", ["firecracker", "gvisor:4,firecracker:x", ""])
def test_capture_never_hides_a_refused_pool_config(monkeypatch, tmp_path, capsys, tiers):
    _node_env(monkeypatch, tmp_path, pool=False)
    monkeypatch.setenv("BLASTBOX_POOL_RUNTIME", "cascade")
    monkeypatch.setenv("BLASTBOX_POOL_WARM_SNAPSHOT", "1")
    monkeypatch.setenv("BLASTBOX_POOL_TIERS", tiers)
    monkeypatch.setenv("BLASTBOX_NET_CAPTURE", "1")
    row = _node_status(monkeypatch, tmp_path, capsys, _HELLO)["would_run_warm"]["mailvpn"]
    assert "the pool configuration is invalid" in row and "BLASTBOX_NET_CAPTURE" not in row


def test_capture_never_hides_an_invalid_jailer_knob(monkeypatch, tmp_path, capsys):
    _node_env(monkeypatch, tmp_path, pool=True)
    monkeypatch.setenv("BLASTBOX_FC_JAILER", "bogus")
    monkeypatch.setenv("BLASTBOX_NET_CAPTURE", "1")
    row = _node_status(monkeypatch, tmp_path, capsys, _HELLO)["would_run_warm"]["mailvpn"]
    assert "refuses to start" in row and "BLASTBOX_NET_CAPTURE" not in row


def test_a_valid_config_with_capture_on_still_says_capture(monkeypatch, tmp_path, capsys):
    _node_env(monkeypatch, tmp_path, pool=True)
    monkeypatch.setenv("BLASTBOX_NET_CAPTURE", "1")
    row = _node_status(monkeypatch, tmp_path, capsys, _HELLO)["would_run_warm"]["mailvpn"]
    assert row == "cold: BLASTBOX_NET_CAPTURE is on (capture runs only on the cold path)"


# --- AH6: a restore uses its generation's BUILT network; the retry re-derives it ------------
def _spawns(jail, since):
    return [c[2] for c in jail.calls[since:] if c[0] == "spawn"]


def test_an_offline_generation_restores_offline_after_readmission(monkeypatch, tmp_path):
    from blastbox.host.runtime import fc_snapshot_runtime as sr

    monkeypatch.setattr(sr, "_PENDING_HELLO_WAIT_S", 0.0)
    jail = _NetJail(tmp_path)
    jail.identity = "pending"
    jail.hello = lambda: None
    rt = _select(monkeypatch, tmp_path, jail)
    launcher = rt._manager._backend._launcher
    base = launcher.boot_base()                      # pending -> OFFLINE base
    art = base.checkpoint(tmp_path / "dest")         # published offline
    jail.identity = "nsid"                           # latched; a refresh re-admits
    launcher.boot_base().kill()
    assert rt._net_uplink() == UPLINK
    n = len(jail.calls)
    launcher.restore_in(tmp_path / "slot", jail_gen=art.jail_gen).kill()
    nets = [k.get("net") for k in _spawns(jail, n)]
    print("restore net:", nets)
    assert nets == [None]


def test_the_unknown_asset_retry_sends_the_readmitted_network(tmp_path):
    jail = _NetJail(tmp_path)
    state = {"hello": 0, "spawn": 0}

    def hello():
        state["hello"] += 1
        if state["hello"] == 1:
            raise JailError("unreachable", "helper restarting")      # keep admission
        jail.uplinks = {}                                           # restarted w/o the uplink
    jail.hello = hello
    real = jail.spawn

    def spawn(jail_id, **kw):
        state["spawn"] += 1
        if state["spawn"] == 1:
            raise JailError("unknown_asset", "helper restarted")
        return real(jail_id, **kw)
    jail.spawn = spawn
    launcher, _ = _net_launcher(tmp_path, jail)
    from blastbox.host.runtime.fc_guest_net import NetAdmission
    launcher._admission = NetAdmission(UPLINK, "tor", "")
    n = len(jail.calls)
    launcher.boot_base().kill()
    nets = [k.get("net") for k in _spawns(jail, n)]
    print("retry spawn net:", nets)
    assert nets == [None]                            # the retry follows the re-admission


# --- AH7: a confirmed discard prunes the generation's network ---------------------------------
def _fresh_gens(jail):
    real_publish, seq = jail.publish, iter(range(10**6))

    def publish(jail_id):
        r = dict(real_publish(jail_id))
        r["gen"] = f"g{next(seq):032x}"
        return r
    jail.publish = publish


def test_publish_then_discard_leaves_no_generation_network(monkeypatch, tmp_path):
    jail = _NetJail(tmp_path)
    jail.identity = "nsid"
    jail.hello = lambda: None
    rt = _select(monkeypatch, tmp_path, jail)
    backend = rt._manager._backend
    launcher = backend._launcher
    _fresh_gens(jail)
    for i in range(3):
        backend.discard(launcher.boot_base().checkpoint(tmp_path / f"d{i}"))
    current = launcher.boot_base().checkpoint(tmp_path / "cur")
    assert launcher._gen_net == {current.jail_gen: UPLINK}       # the live one keeps its entry


# --- AI2 (round 17): pending keeps the admission for identity ONLY -----------------------------
@pytest.mark.parametrize("uplinks", [
    {UPLINK: {"kind": "routed", "exit": "", "netns_ino": None, "error": "no exit= declared"}},
    {"other": {"kind": "routed", "exit": "tor", "netns_ino": 556}},
], ids=["exitless", "not-offered"])
def test_a_pending_identity_never_hides_a_definite_uplink_error(monkeypatch, tmp_path, uplinks):
    jail = _NetJail(tmp_path)
    jail.identity = "nsid"
    jail.hello = lambda: None
    rt = _select(monkeypatch, tmp_path, jail)
    assert rt.warm_route(TOR) == WarmRoute(UPLINK, "tor")
    jail.identity = "pending"
    jail.uplinks = uplinks                          # restarted helper: the uplink is now disabled
    assert _boot_nets(rt, jail) == [None]           # rebuilt OFFLINE
    assert rt.warm_route(TOR) is None


def test_admitted_uplink_names_a_missing_exit_ahead_of_a_pending_identity():
    """AJ2 (round 18): AI2's admitted_uplink half -- the definite per-uplink answer wins."""
    from blastbox.host.runtime.fc_snapshot_runtime import admitted_uplink

    info = {"supports_net": True, "identity": "pending",
            "uplinks": {UPLINK: {"kind": "routed", "exit": "", "error": "no exit= declared"}}}
    admitted, exit_, why, refuse = admitted_uplink(UPLINK, info)
    assert (admitted, exit_, refuse) == ("", "", False)
    assert "declares no exit" in why and "pending" not in why
    info["uplinks"][UPLINK]["exit"] = "tor"
    assert "pending" in admitted_uplink(UPLINK, info)[2]


# --- final gate 3 follow-up: a NIC-less slot of an old offline base is never probed ----------
class _MaintainStub:
    _jailed = True
    _cfg = SimpleNamespace(fc_net_uplink=UPLINK)
    NET_PROBE_FAILURES = R.NET_PROBE_FAILURES
    NET_BASE_RECYCLES = R.NET_BASE_RECYCLES
    _net_probe_backoff_s = R._net_probe_backoff_s
    _net_uplink = R._net_uplink
    _maintain_net = R._maintain_net
    _probe_net = R._probe_net
    _gateway_stale = R._gateway_stale

    def __init__(self):
        self._admission = NetAdmission(UPLINK, "tor", "")     # readmitted networked
        self._lock = threading.Lock()
        self.t = 0.0
        self.rec: dict = {}
        self.inc: set = set()
        self.h: dict = {}

    def current_gen(self, u):
        return None

    def current_exit(self, u):
        return None

    def _gen_state(self):
        return self.rec, self.inc

    def _clock(self):
        return self.t

    def _get(self, sid):
        return self.h.get(sid)


def test_an_offline_base_slot_is_never_probed_recycled_or_marked(monkeypatch, caplog):
    """After an offline->networked re-admission the old offline base still serves offline jobs.
    Its slots have no NIC (and, since AM3, no listener): probing them can only fail, and each
    failure used to recycle the slot and finally mark the base net-incapable -- a spurious
    ERROR and metric for a base that was never networked."""
    from blastbox.host.runtime import fc_guest_net as G

    probes = []
    monkeypatch.setattr(G, "probe_guest_network",
                        lambda connect, timeout_s=0.5: probes.append(1) or False)
    rt = _MaintainStub()
    for _ in range(8):
        rt.h["s"] = SimpleNamespace(jail_net=None, network_capable=None, net_evidence=None,
                                    net_base_gen="offline-base", connect_vsock=lambda t: None)
        for _ in range(6):
            rt.t += 1000
            assert rt._maintain_net(SimpleNamespace(slot_id="s")) is True    # never recycled
    assert probes == [] and rt.inc == set() and rt.rec == {}
    assert "net_base_incapable" not in caplog.text
