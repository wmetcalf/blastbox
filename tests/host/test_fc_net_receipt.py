"""C6: a warm networked run must not SIGN a VPN exit it never verified.

The cold path's _verified_net_claim omits an openvpn/wireguard exit unless a positive gateway
health verdict was taken this dispatch. A net/1 warm egress run has no such verdict (net_up
attests the jail's path to the uplink, not the gateway's tunnel), so the receipt omits the
network posture for a VPN exit, as the cold path would.
"""
from __future__ import annotations

import json
import subprocess

import pytest

from blastbox.host.dispatch import Dispatcher
from blastbox.host.jobs.base import JobStatus
from blastbox.host.jobs.memory import InMemoryJobStore

from .test_attest_dispatch import (_INPUT_SHA, _blobs, _clean_env, _ENGINE_NAME, _limits,  # noqa: F401
                                   _queue, _receipt_path, _verify, key)
from .test_dispatch_warm import FakeWarmPool, _make_slot, _start_fake_worker
from .test_dispatch_warm import _engine_spec as _warm_engine
from .test_dispatch_warm import _fake_runtime as _warm_runtime
from .test_dispatch_warm import _make_valid_output_dir as _warm_out


def _run(tmp_path, key, monkeypatch, exit_driver):  # noqa: F811
    monkeypatch.setenv("BLASTBOX_NETPOLICY_MAILNET", f"exit={exit_driver},fc_uplink=mailnet")
    monkeypatch.setenv("BLASTBOX_ALLOW_NETPOLICY_OVERRIDE", "1")

    class Pool(FakeWarmPool):
        def supports_net_policy(self, p):
            return True

        def configure_network(self, slot, p, route=None):
            return {"uplink": "mailnet"}

    store = InMemoryJobStore()
    job = _queue(tmp_path, store, net_policy="mailnet")
    slot = _make_slot(tmp_path)
    _start_fake_worker(slot, output_fn=lambda o: _warm_out(o, input_sha256=_INPUT_SHA))
    d = Dispatcher(
        job_store=store, engines={_ENGINE_NAME: _warm_engine()}, limits=_limits(),
        job_root=tmp_path / "jobs", runtime_selector=_warm_runtime,
        subprocess_runner=lambda *a, **kw: subprocess.CompletedProcess(a[0], 0, "", ""),
        worker_timeout_s=10, pool=Pool(slot), tier="firecracker",
        warm_claim_timeout_s=0.5, warm_requeue_backoff_s=0.0, blob_store=_blobs(tmp_path),
        attest_key=key,
    )
    assert d.dispatch_once() is True
    assert store.get(job.job_id).status == JobStatus.DONE
    return _verify(key, json.loads(_receipt_path(tmp_path, job).read_bytes()))


@pytest.mark.parametrize("driver", ["wireguard", "openvpn"])
def test_a_warm_vpn_exit_is_not_signed_without_verification(tmp_path, key, monkeypatch,  # noqa: F811
                                                            driver):
    doc = _run(tmp_path, key, monkeypatch, driver)
    assert doc.get("net_exit") is None and doc.get("net_policy_effective") is None
