"""AG4 (marla full2): BLASTBOX_NET_CAPTURE routes egress COLD -- capture runs only on the cold
path (netd labels docker egress workers; a jail netns is not one), so a captured egress job
never takes a warm slot. One predicate (netpolicy.capture_requested) is read by the
dispatcher's warm route -- and so the grants gate and the warm branch -- and by node-status."""
from __future__ import annotations

import subprocess
from types import SimpleNamespace

from blastbox.host import netpolicy
from blastbox.host.dispatch import Dispatcher
from blastbox.host.jobs.base import JobStatus  # noqa: F401
from blastbox.host.jobs.memory import InMemoryJobStore
from blastbox.host.runtime.fc_guest_net import WarmRoute

from .test_attest_dispatch import _INPUT_SHA, _ENGINE_NAME, _blobs, _limits, _queue, key  # noqa: F401
from .test_dispatch import _make_valid_output_dir
from .test_dispatch_warm import FakeWarmPool, _make_slot
from .test_dispatch_warm import _engine_spec as _warm_engine
from .test_dispatch_warm import _fake_runtime as _warm_runtime
from .test_warm_vpn_grants import _cert, _mode, _networked_pool, _node_status

DECL = "exit=tor,gateway=172.30.0.1,fc_uplink=mailtor"


def test_the_predicate_reads_the_operator_knob():
    for on in ("1", "true", "YES", " on "):
        assert netpolicy.capture_requested({"BLASTBOX_NET_CAPTURE": on}) is True
    for off in ("", "0", "no", "off"):
        assert netpolicy.capture_requested({"BLASTBOX_NET_CAPTURE": off}) is False
    assert netpolicy.capture_requested({}) is False


def test_capture_on_routes_a_warm_eligible_egress_job_cold(tmp_path, key, monkeypatch):  # noqa: F811
    monkeypatch.setenv("BLASTBOX_NETPOLICY_MAILTOR", DECL)
    monkeypatch.setenv("BLASTBOX_ALLOW_NETPOLICY_OVERRIDE", "1")
    monkeypatch.setenv("BLASTBOX_NET_CAPTURE", "1")
    sealed, configured = [], []
    monkeypatch.setattr(Dispatcher, "_seal_network_capture",
                        lambda self, env, out: sealed.append(out) or env)

    class Pool(FakeWarmPool):
        net_route = WarmRoute(uplink="mailtor", exit="tor")

        def warm_route(self, p):
            return self.net_route

        def supports_net_policy(self, p):
            return True

        def configure_network(self, slot, p, route=None):
            configured.append(route)
            return {"uplink": "mailtor", "exit": "tor", "netns_id": 7,
                    "uplink_addr": "10.251.0.0", "state_digest": "x" * 64}

    store = InMemoryJobStore()
    job = _queue(tmp_path, store, net_policy="mailtor")
    out = tmp_path / "jobs" / job.job_id / "output"
    launched = []

    def runner(argv, **kw):
        launched.append(list(argv))
        if argv[:2] == ["docker", "run"]:
            _make_valid_output_dir(out, input_sha256=_INPUT_SHA)
        return subprocess.CompletedProcess(argv, 0, "", "")

    d = Dispatcher(
        job_store=store, engines={_ENGINE_NAME: _warm_engine()}, limits=_limits(),
        job_root=tmp_path / "jobs", runtime_selector=_warm_runtime, subprocess_runner=runner,
        worker_timeout_s=10, pool=Pool(_make_slot(tmp_path)), tier="firecracker",
        warm_claim_timeout_s=0.5, warm_requeue_backoff_s=0.0, blob_store=_blobs(tmp_path),
        attest_key=key)
    assert d._warm_route(netpolicy.parse_personalities(
        {"BLASTBOX_NETPOLICY_MAILTOR": DECL})["mailtor"]) is None
    d.dispatch_once()
    assert configured == []                                       # never a warm slot
    argv = next(a for a in launched if a[:2] == ["docker", "run"])
    assert "blastbox.net.capture=1" in argv                       # labelled for netd
    assert store.get(job.job_id).worker_runtime != "warm"
    assert len(sealed) == 1


def test_node_status_says_capture_runs_egress_cold(monkeypatch, tmp_path, capsys):
    _mode(monkeypatch, tmp_path, "global")
    _networked_pool(monkeypatch)
    monkeypatch.setenv("BLASTBOX_FC_NET_UPLINK", "mailtor")
    monkeypatch.setenv("BLASTBOX_NETPOLICY_MAILTOR", "exit=tor,fc_uplink=mailtor")
    monkeypatch.setenv("BLASTBOX_NET_CAPTURE", "1")
    _cert(tmp_path, monkeypatch)
    client = SimpleNamespace(supports_net=True, identity="nsid",
                             uplinks={"mailtor": {"kind": "routed", "exit": "tor"}})
    out = _node_status(monkeypatch, tmp_path, capsys, client)
    assert out["would_run_warm"]["mailtor"] == (
        "cold: BLASTBOX_NET_CAPTURE is on (capture runs only on the cold path)")


def test_preflight_fc_net_warns_when_capture_and_an_uplink_are_both_set():
    from blastbox.host import preflight as pf
    from blastbox.host.preflight import Status

    from .test_fc_net_preflight import _NEW, _UPLINK_ENV
    from .test_preflight import _by_name, _healthy

    host = _healthy(env={**_UPLINK_ENV, "BLASTBOX_NET_CAPTURE": "1"})
    host.jail = (_NEW, "", "")
    c = _by_name(pf.run_preflight(host, ["firecracker"]))["fc-net"]
    assert c.status is not Status.PASS
    assert "BLASTBOX_NET_CAPTURE is on" in c.detail
    host = _healthy(env=dict(_UPLINK_ENV))
    host.jail = (_NEW, "", "")
    c = _by_name(pf.run_preflight(host, ["firecracker"]))["fc-net"]
    assert "BLASTBOX_NET_CAPTURE" not in c.detail
