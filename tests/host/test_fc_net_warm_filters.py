"""Z1 (marla full sweep, release blocker): a warm networked restore cannot enforce a
personality's destination filters (egress_ports, block_internal) -- the helper is policy-free
and the guest frame carries no filter -- so such a personality never routes warm: it runs cold,
where netd enforces them (or the cold path refuses them)."""
from __future__ import annotations

import subprocess

import pytest

from blastbox.host.dispatch import Dispatcher, EngineSpec
from blastbox.host.jobs.base import JobStatus
from blastbox.host.jobs.memory import InMemoryJobStore
from blastbox.host.netpolicy import parse_personalities
from blastbox.host.runtime.fc_guest_net import personality_ok, warm_refusal

from .test_attest_dispatch import (_INPUT_SHA, _blobs, _ENGINE_NAME, _limits,  # noqa: F401
                                   _queue, key)
from .test_dispatch import (_ENGINE_IMAGE, _make_dispatcher, _make_job, _make_valid_output_dir,
                            _setup_job_dirs)
from .test_dispatch_warm import FakeWarmPool, _make_slot, _start_fake_worker
from .test_dispatch_warm import _engine_spec as _warm_engine
from .test_dispatch_warm import _fake_runtime as _warm_runtime
from .test_dispatch_warm import _make_valid_output_dir as _warm_out

BASE = "exit=tor,gateway=172.30.0.1,fc_uplink=mailtor"
DECL = BASE + ",egress_ports=443,block_internal=1"


def _p(decl):
    return parse_personalities({"BLASTBOX_NETPOLICY_MAIL443": decl})["mail443"]


@pytest.mark.parametrize("extra,refused", [
    (",egress_ports=443", True),
    (",block_internal=1", True),
    (",block_internal=yes", True),
    (",egress_ports=443,block_internal=1", True),
    (",block_internal=0", False),               # off: still routes warm
    (",egress_ports=", False),                  # blank: no filter
    ("", False),
])
def test_a_personality_with_destination_filters_never_routes_warm(extra, refused):
    p = _p(BASE + extra)
    assert personality_ok(p, "mailtor", "tor") is (not refused)
    why = warm_refusal(p, "mailtor", "tor")
    assert bool(why) is refused
    if refused:
        assert "egress_ports" in why or "block_internal" in why
        assert "cold" in why


def test_the_dispatcher_never_runs_a_filtered_personality_warm(tmp_path, key, monkeypatch):  # noqa: F811
    """A real Dispatcher with a capable warm pool: the filtered personality is never
    configured warm; the job runs COLD, whose worker carries both filter labels."""
    monkeypatch.setenv("BLASTBOX_NETPOLICY_MAIL443", DECL)
    monkeypatch.setenv("BLASTBOX_ALLOW_NETPOLICY_OVERRIDE", "1")
    seen, launched = [], []

    class Pool(FakeWarmPool):
        def supports_net_policy(self, p):            # the REAL gate the runtime uses
            return personality_ok(p, "mailtor", "tor")

        def configure_network(self, slot, p, route=None):
            seen.append(p.config)
            return {"uplink": "mailtor"}

    store = InMemoryJobStore()
    job = _queue(tmp_path, store, net_policy="mail443")
    out = tmp_path / "jobs" / job.job_id / "output"

    def runner(argv, **kw):
        launched.append(list(argv))
        if argv[:2] == ["docker", "run"]:
            _make_valid_output_dir(out, input_sha256=_INPUT_SHA)
        return subprocess.CompletedProcess(argv, 0, "", "")
    slot = _make_slot(tmp_path)
    _start_fake_worker(slot, output_fn=lambda o: _warm_out(o, input_sha256=_INPUT_SHA))
    d = Dispatcher(
        job_store=store, engines={_ENGINE_NAME: _warm_engine()}, limits=_limits(),
        job_root=tmp_path / "jobs", runtime_selector=_warm_runtime,
        subprocess_runner=runner, worker_timeout_s=10, pool=Pool(slot), tier="firecracker",
        warm_claim_timeout_s=0.5, warm_requeue_backoff_s=0.0, blob_store=_blobs(tmp_path),
        attest_key=key)
    d.dispatch_once()
    assert seen == []                                     # never configured warm
    runs = [a for a in launched if a[:2] == ["docker", "run"]]
    assert runs, "the job must take the cold path"
    assert "blastbox.net.egress-ports=443" in runs[0]
    assert "blastbox.net.block-internal=1" in runs[0]


def test_the_same_personality_cold_still_gets_both_filter_labels(tmp_path, monkeypatch):
    monkeypatch.setenv("BLASTBOX_NETPOLICY_MAIL443", DECL)
    store = InMemoryJobStore()
    job = _make_job()
    job.input_sha256 = _INPUT_SHA
    store.create(job)
    _setup_job_dirs(tmp_path, job)
    out = tmp_path / job.job_id / "output"
    launched = []

    def runner(argv, **kw):
        launched.append(list(argv))
        if argv[:2] == ["docker", "run"]:
            _make_valid_output_dir(out, input_sha256=_INPUT_SHA)
        return subprocess.CompletedProcess(argv, 0, "", "")

    eng = EngineSpec(name=_ENGINE_NAME, image=_ENGINE_IMAGE, worker_argv=["worker", "run"],
                     net_policy="mail443")
    d = _make_dispatcher(store, job_root=tmp_path, engines={_ENGINE_NAME: eng},
                         subprocess_runner=runner)
    assert d.dispatch_once() is True
    argv = next(a for a in launched if a[:2] == ["docker", "run"])
    assert "blastbox.net.egress-ports=443" in argv
    assert "blastbox.net.block-internal=1" in argv
    assert store.get(job.job_id).status is JobStatus.DONE


# --------------------------------------------------------------------------- Z10, Z11, Z12
from blastbox.host import preflight as pf  # noqa: E402
from blastbox.host.preflight import Status  # noqa: E402

from .test_preflight import _by_name, _healthy  # noqa: E402

_HELLO = {"protocol": 1, "firecracker": "1.16.0", "apparmor": True, "ready_port": 10000,
          "features": ["net/1"], "identity": "nsid",
          "uplinks": {"mailtor": {"kind": "routed", "exit": "tor", "netns_ino": 555,
                                  "netns_id": 9}}}


def test_an_invalid_uplink_knob_is_a_dropped_fc_tier_in_preflight():
    """Z10: FCConfig refuses BLASTBOX_FC_NET_UPLINK=a,b at startup; preflight says so."""
    env = {**_healthy().env, "BLASTBOX_FC_NET_UPLINK": "mailtor,other"}
    assert "one uplink" in pf._fc_config_refusal(env)
    cascade = {**env, "BLASTBOX_POOL_RUNTIME": "cascade",
               "BLASTBOX_POOL_TIERS": "gvisor:2,firecracker:2"}
    assert "firecracker" in pf._skipped_overflow_tiers([], cascade)


def test_a_pool_uplink_no_personality_routes_to_warns_naming_the_fix():
    """Z11: the deployed lineage's MAILTOR (no fc_uplink) boots NIC bases that route nothing."""
    env = {**_healthy().env, "BLASTBOX_FC_NET_UPLINK": "mailtor",
           "BLASTBOX_NETPOLICY_MAILTOR": "exit=tor,tor_trans_port=9040,tor_dns_port=5353,"
                                         "dns=1.1.1.1"}
    host = _healthy(env=env)
    host.jail = (_HELLO, "", "")
    c = _by_name(pf.run_preflight(host, ["firecracker"]))["fc-net"]
    assert c.status is Status.WARN
    assert "no personality routes warm on uplink mailtor" in c.detail
    assert "fc_uplink=mailtor" in c.detail


def test_a_filtered_personality_on_the_pools_uplink_is_named_with_its_reason():
    env = {**_healthy().env, "BLASTBOX_FC_NET_UPLINK": "mailtor",
           "BLASTBOX_NETPOLICY_MAIL443": DECL}
    host = _healthy(env=env)
    host.jail = (_HELLO, "", "")
    c = _by_name(pf.run_preflight(host, ["firecracker"]))["fc-net"]
    assert c.status is Status.WARN
    assert "mail443" in c.detail and "egress_ports=443" in c.detail


def test_a_routing_personality_raises_no_warm_note():
    env = {**_healthy().env, "BLASTBOX_FC_NET_UPLINK": "mailtor",
           "BLASTBOX_NETPOLICY_MAIL": BASE}
    host = _healthy(env=env)
    host.jail = (_HELLO, "", "")
    c = _by_name(pf.run_preflight(host, ["firecracker"]))["fc-net"]
    assert "no personality routes warm" not in c.detail


def test_the_dead_trusted_network_state_is_gone():
    """Z12: fc_network.trusted_network_state had no caller."""
    from blastbox.worker import fc_network
    assert not hasattr(fc_network, "trusted_network_state")
