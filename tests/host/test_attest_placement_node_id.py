"""A DB-backed local dispatcher that claims a node-fenced job signs the node id it claimed under.

`placement.nodes` fences a job to named nodes. A pull node's receipt carries its `node_id`; a
dispatcher that claims from the store directly judges the fence itself
(`local_placement_refusal`, `BLASTBOX_PLACEMENT_NODE_ID` or the node certificate's CN). Its
receipt must carry the id that passed that check -- and nothing else may: an unfenced job, or a
host with no placement identity, signs exactly the receipt it signed before.
"""
from __future__ import annotations

import json
import os
import subprocess

import pytest

from blastbox.host.dispatch import Dispatcher
from blastbox.host.jobs.base import JobStatus
from blastbox.host.jobs.memory import InMemoryJobStore
from blastbox.host import attest
from tests.host.test_attest_dispatch import (
    _INPUT_SHA,
    _blobs,
    _dispatcher,
    _queue,
    _receipt_path,
    _runner,
    _verify,
)
from tests.host.test_dispatch import _ENGINE_NAME, _limits

_FENCE = {"orgs": ["loadout"], "nodes": ["toolz2-fc"]}
#: What an unfenced cold receipt signs today: no node_* key of any kind.
_BASE_KEYS = {"v", "alg", "key_id", "host", "job_id", "engine", "status", "executor",
              "input_sha256", "metadata_sha256", "worker_runtime", "worker_tier",
              "started_at_ms", "finished_at_ms", "issued_at_ms", "net_policy_effective",
              "net_exit", "net_filters"}


@pytest.fixture(autouse=True)
def _placement_env(monkeypatch):
    for k in list(os.environ):
        if k.startswith("BLASTBOX_NETPOLICY_"):
            monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("BLASTBOX_HOST_ID", "dispatch-host")
    for k in ("BLASTBOX_ALLOW_NETPOLICY_OVERRIDE", "BLASTBOX_ATTEST_KEY", "BLASTBOX_PKI_DIR",
              "BLASTBOX_NODE_ORG", "BLASTBOX_NODE_ID", "BLASTBOX_PLACEMENT_NODE_ID",
              "BLASTBOX_NODE_CERT", "BLASTBOX_RECEIPT_EMIT_PULL_FIELDS"):
        monkeypatch.delenv(k, raising=False)


@pytest.fixture
def key(tmp_path):
    return attest.load_or_create_key(tmp_path / "keys" / "attest.key")


def _cold_doc(tmp_path, key, placement):
    store = InMemoryJobStore()
    job = _queue(tmp_path, store, placement=placement)
    d = _dispatcher(tmp_path, store, attest_key=key, runner=_runner(tmp_path, job))
    assert d.dispatch_once() is True
    assert store.get(job.job_id).status == JobStatus.DONE
    assert not d._placement_node_ids          # the claim's entry is dropped with the claim
    return _verify(key, json.loads(_receipt_path(tmp_path, job).read_bytes()))


def test_cold_fenced_job_receipt_carries_the_claimed_node_id(tmp_path, key, monkeypatch):
    monkeypatch.setenv("BLASTBOX_PLACEMENT_NODE_ID", "toolz2-fc")
    doc = _cold_doc(tmp_path, key, _FENCE)
    assert doc["node_id"] == "toolz2-fc"
    # only the id: no cert digest or pull field is claimed for a host that has none
    assert set(doc) == _BASE_KEYS | {"node_id"}


def test_unset_env_receipt_is_unchanged(tmp_path, key):
    doc = _cold_doc(tmp_path, key, None)
    assert set(doc) == _BASE_KEYS


def test_unfenced_job_signs_no_node_id_even_with_the_env_set(tmp_path, key, monkeypatch):
    """The id is attested only where it was judged: a job without `nodes` never resolved it."""
    monkeypatch.setenv("BLASTBOX_PLACEMENT_NODE_ID", "toolz2-fc")
    doc = _cold_doc(tmp_path, key, {"orgs": ["loadout"]})
    assert set(doc) == _BASE_KEYS


def test_the_id_is_the_one_judged_at_claim_not_reread_at_seal(tmp_path, key, monkeypatch):
    """A host whose env/cert changes mid-run still signs the id it claimed under."""
    monkeypatch.setenv("BLASTBOX_PLACEMENT_NODE_ID", "toolz2-fc")
    store = InMemoryJobStore()
    job = _queue(tmp_path, store, placement={"orgs": ["loadout"],
                                             "nodes": ["toolz2-fc", "toolz9-fc"]})
    d = _dispatcher(tmp_path, store, attest_key=key, runner=_runner(
        tmp_path, job, during=lambda: monkeypatch.setenv("BLASTBOX_PLACEMENT_NODE_ID",
                                                         "toolz9-fc")))
    assert d.dispatch_once() is True
    doc = _verify(key, json.loads(_receipt_path(tmp_path, job).read_bytes()))
    assert doc["node_id"] == "toolz2-fc"


def test_a_node_claim_is_not_attested_by_the_local_id(tmp_path, key, monkeypatch):
    """A `node:` claim was judged at the ingress, not under this host's id."""
    from blastbox.host.jobs.base import local_placement_check

    monkeypatch.setenv("BLASTBOX_PLACEMENT_NODE_ID", "toolz2-fc")
    store = InMemoryJobStore()
    job = _queue(tmp_path, store, placement=_FENCE)
    job.claim_id = "node:toolz7-fc:abc"
    assert local_placement_check(job) == (None, None)
    job.claim_id = "abc"
    assert local_placement_check(job) == (None, "toolz2-fc")


def test_warm_fenced_job_receipt_carries_the_claimed_node_id(tmp_path, key, monkeypatch):
    from tests.host.test_dispatch_warm import FakeWarmPool, _make_slot, _start_fake_worker
    from tests.host.test_dispatch_warm import _engine_spec as _warm_engine
    from tests.host.test_dispatch_warm import _fake_runtime as _warm_runtime
    from tests.host.test_dispatch_warm import _make_valid_output_dir as _warm_out

    monkeypatch.setenv("BLASTBOX_PLACEMENT_NODE_ID", "toolz2-fc")
    store = InMemoryJobStore()
    job = _queue(tmp_path, store, net_policy="undeclared", placement=_FENCE)
    slot = _make_slot(tmp_path)
    _start_fake_worker(slot, output_fn=lambda o: _warm_out(o, input_sha256=_INPUT_SHA))
    d = Dispatcher(
        job_store=store, engines={_ENGINE_NAME: _warm_engine()}, limits=_limits(),
        job_root=tmp_path / "jobs", runtime_selector=_warm_runtime,
        subprocess_runner=lambda *a, **kw: subprocess.CompletedProcess(a[0], 0, "", ""),
        worker_timeout_s=10, pool=FakeWarmPool(slot), tier="gvisor",
        warm_claim_timeout_s=0.5, warm_requeue_backoff_s=0.0, blob_store=_blobs(tmp_path),
        attest_key=key,
    )
    assert d.dispatch_once() is True
    assert store.get(job.job_id).status == JobStatus.DONE
    doc = _verify(key, json.loads(_receipt_path(tmp_path, job).read_bytes()))
    assert doc["node_id"] == "toolz2-fc" and doc["worker_tier"] == "gvisor"
    assert not d._placement_node_ids


@pytest.mark.parametrize("env,fence,expect", [
    ("toolz2-fc", _FENCE, "toolz2-fc"),
    ("toolz2-fc", None, None),
    (None, None, None),
])
def test_vm_dispatcher_fenced_receipt(tmp_path, key, monkeypatch, env, fence, expect):
    from blastbox.host.runtime.vm_dispatch import VmJobDispatcher
    from tests.host.test_vm_dispatch import _queue_job

    if env is not None:
        monkeypatch.setenv("BLASTBOX_PLACEMENT_NODE_ID", env)
    store = InMemoryJobStore()
    job = _queue_job(store, tmp_path / "jobs", body=b"MZ-real-bytes")
    job.placement = fence
    d = VmJobDispatcher(store, str(tmp_path / "jobs"), lambda p: ({"verdict": "ok"}, True),
                        worker_tier="libvirt-vm", blob_store=_blobs(tmp_path), attest_key=key)
    claimed = store.claim_next()
    assert d._claim_is_ours(claimed)
    d._process(claimed)
    assert store.get(job.job_id).status is JobStatus.DONE
    doc = _verify(key, json.loads(_receipt_path(tmp_path, job).read_bytes()))
    assert doc.get("node_id") == expect
    if expect is None:
        assert not any(k.startswith("node_") for k in doc)

