"""The WARM path in PULL mode: the dispatcher's store is an `HttpJobStore`.

The twin of `test_dispatch_pull_cold`. A warm slot runs the sample exactly as before; the node
then tars the slot's RAW output and PUTs it with a node-signed observation whose
``worker_runtime`` is ``"warm"`` and whose ``sandbox`` is the slot's signed tier. It never runs
the trust gate, never seals, never signs a receipt and never writes DONE.

"Launch" on this path is GO: the persisted claim is marked sandboxed before the sample is
staged into (or sent to) the slot, so from there it is only ever failed, never released.

Driven against the REAL node routes (finalizer-only) through a FastAPI TestClient, with a fake
vsock-style warm runtime.
"""
from __future__ import annotations

import contextlib
import hashlib
import subprocess
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from blastbox.host import attest
from blastbox.host import node_results as nr
from blastbox.host import pki
from blastbox.host.dispatch import Dispatcher, EngineSpec
from blastbox.host.ingress.node_claim import register_node_claim_routes
from blastbox.host.jobs.base import Job, JobStatus
from blastbox.host.jobs.http_store import HttpJobStore
from blastbox.host.jobs.memory import InMemoryJobStore
from blastbox.host.node_observation import VerifiedObservation, verify_observation
from blastbox.limits import Limits
from tests.host.test_dispatch_pull_cold import (RAW_META, SAMPLE, SAMPLE_SHA, WG,
                                                _BlobsMustNotBeTouched, _claim_files,
                                                _fail_writes, _tar_members)
from tests.host.test_dispatch_warm import (FakeWarmPool, _fake_runtime, _make_slot,
                                           _make_valid_output_dir)

ENGINE = "test-engine"
IMAGE = "registry.example.com/test-worker:latest"
_EVIDENCE = {"uplink": "mailnet", "exit": "tor", "netns_id": 4026532481,
             "blackholes_sha256": attest.blackholes_sha256(["10.250.0.0/28", "10.0.0.0/8"]),
             "allow": ["192.168.7.0/24", "10.20.0.0/16"]}


@pytest.fixture(autouse=True)
def _env(tmp_path, monkeypatch):
    import os

    for k in list(os.environ):
        if k.startswith("BLASTBOX_NETPOLICY_") or k in (
                "BLASTBOX_ALLOW_NETPOLICY_OVERRIDE", "BLASTBOX_ATTEST_KEY", "BLASTBOX_PKI_DIR",
                "BLASTBOX_NODE_CERT", "BLASTBOX_NODE_ORG", "BLASTBOX_RECEIPT_EMIT_PULL_FIELDS"):
            monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("BLASTBOX_HOST_ID", "pull-node")
    monkeypatch.setenv("BLASTBOX_NODE_RESULTS_DIR", str(tmp_path / "results"))
    monkeypatch.setenv("BLASTBOX_NODE_TERMINAL_WRITES", "finalizer-only")


@pytest.fixture
def fleet(tmp_path):
    d = tmp_path / "pki"
    ca = pki.ensure_ca(d)
    ca.issue_node("alpha", wg_pubkey=WG, grants=pki.NodeGrants(
        engines=(ENGINE,), tiers=("tor", "wireguard"),
        runtimes=("firecracker",))).write(d, "node-alpha")
    return d


def _raw_out(out: Path) -> None:
    """RAW output no trust gate would pass: the finalizer judges it, not this node."""
    out.mkdir(parents=True, exist_ok=True)
    (out / "metadata.json").write_bytes(RAW_META)
    (out / "notes.txt").write_bytes(b"warm worker wrote this")


class _Control:
    def __init__(self, rt: "_PullWarmRuntime") -> None:
        self.rt = rt

    def signal_go(self, spec: Any, *, deadline: float | None = None) -> None:
        self.rt.go(spec)

    def wait_for_done(self, *, timeout_s: float) -> str:
        if self.rt.wait_raises is not None:
            raise self.rt.wait_raises
        return "ok"


class _PullWarmRuntime:
    """vsock-style warm seam: records the node's state at GO, materializes RAW output."""

    def __init__(self, rig_ref: dict, output_fn=_raw_out) -> None:
        self.rig_ref = rig_ref
        self.output_fn = output_fn
        self.at_go: dict = {}
        self.at_stage: dict = {}
        self.wait_raises: BaseException | None = None
        self.gos = 0

    def _claims_sandboxed(self) -> list:
        return [d.get("sandboxed") for d in _claim_files(self.rig_ref["tmp"])]

    def stage_warm_input(self, slot, staged_input_path: Path) -> Path:
        self.at_stage.update(claims=self._claims_sandboxed())
        return staged_input_path

    def host_warm_control(self, slot) -> _Control:
        return _Control(self)

    def go(self, spec: Any) -> None:
        self.gos += 1
        jd = self.rig_ref["node_root"] / self.rig_ref["job_id"]
        self.at_go.update(marker=(jd / ".sandboxed").is_file(),
                          claims=self._claims_sandboxed(),
                          input=Path(spec.input_path).read_bytes())

    def materialize_warm_output(self, slot) -> None:
        self.output_fn(slot.output_dir)


class _NetPool(FakeWarmPool):
    def __init__(self, slot, runtime, evidence=None, configure_raises=None) -> None:
        super().__init__(slot, runtime=runtime)
        self.evidence = evidence
        self.configure_raises = configure_raises

    def supports_net_policy(self, p):
        return True

    def configure_network(self, slot, p, route=None):
        if self.configure_raises is not None:
            raise self.configure_raises
        return dict(self.evidence or {})


class Rig(SimpleNamespace):
    backing: InMemoryJobStore
    store: HttpJobStore
    dispatcher: Dispatcher
    job: Job
    node_root: Path
    pool: _NetPool
    runtime: _PullWarmRuntime
    puts: list
    writes: list


def _rig(tmp_path, fleet, monkeypatch, *, net_policy: str | None = None,
         decl: str | None = None, evidence: dict | None = None, output_fn=_raw_out,
         put_status: int | None = None, hook=None, configure_raises=None,
         limits: Limits | None = None) -> Rig:
    if decl is not None:
        monkeypatch.setenv("BLASTBOX_NETPOLICY_MAILNET", decl)
        monkeypatch.setenv("BLASTBOX_ALLOW_NETPOLICY_OVERRIDE", "1")
    backing = InMemoryJobStore()
    job = Job(job_id="job-pull-w", engine=ENGINE, filename="sample.bin",
              status=JobStatus.QUEUED, created_at=time.time(), input_sha256=SAMPLE_SHA,
              net_policy=net_policy)
    backing.create(job)
    ingress_root = tmp_path / "ingress"
    (ingress_root / job.job_id / "input").mkdir(parents=True)
    (ingress_root / job.job_id / "input" / "sample.bin").write_bytes(SAMPLE)
    app = FastAPI()
    assert register_node_claim_routes(app, job_store=backing, pki_dir=fleet,
                                      job_root=ingress_root) is True
    client = TestClient(app)
    writes: list = []

    def transport(method, path, *, json=None, params=None, headers=None):
        if method == "POST" and path.startswith("/v1/nodes/jobs/") and json:
            writes.append(dict(json))
        if hook is not None:
            forced = hook(method, path, json)
            if forced is not None:
                return forced
        r = client.request(method, path, json=json, params=params, headers=headers or {})
        try:
            return r.status_code, (r.json() if r.content else None)
        except ValueError:
            return r.status_code, None

    @contextlib.contextmanager
    def stream(method, path, *, headers=None, body=None, content_length=None, **_kw):
        if put_status is not None and method == "PUT":
            yield SimpleNamespace(status=put_status, headers={"retry-after": "1"},
                                  chunks=lambda: iter(()))
            return
        content = body.read() if body is not None else None
        with client.stream(method, path, headers=headers or {}, content=content) as r:
            yield SimpleNamespace(status=r.status_code, headers=r.headers, chunks=r.iter_raw)

    store = HttpJobStore("http://control-plane", cert_path=fleet / "node-alpha.crt",
                         transport=transport, stream_transport=stream,
                         claims_dir=tmp_path / "claims", env_only=False)
    store._sleep = lambda s: None
    puts: list = []
    real_put = store.put_result

    def spy_put(job_id, tar_path, **kw):
        puts.append({"job_id": job_id, "tar_bytes": Path(tar_path).read_bytes(), **kw})
        return real_put(job_id, tar_path, **kw)

    store.put_result = spy_put  # type: ignore[method-assign]
    node_root = tmp_path / "node"
    runtime = _PullWarmRuntime({"tmp": tmp_path, "node_root": node_root,
                                "job_id": job.job_id}, output_fn=output_fn)
    pool = _NetPool(_make_slot(tmp_path), runtime, evidence=evidence,
                    configure_raises=configure_raises)
    eng = EngineSpec(name=ENGINE, image=IMAGE, worker_argv=["worker", "run"])

    def no_docker(argv, **kw):
        raise AssertionError(f"the warm path ran a subprocess: {argv}")

    d = Dispatcher(job_store=store, engines={ENGINE: eng}, limits=limits or Limits(),
                   job_root=node_root, runtime_selector=_fake_runtime,
                   subprocess_runner=no_docker, worker_timeout_s=10, pool=pool,
                   tier="firecracker", warm_claim_timeout_s=0.5, warm_requeue_backoff_s=0.0,
                   blob_store=_BlobsMustNotBeTouched(), attest_key=None)
    d._pull_fail_backoff_s = 0.0
    d._NET_REQUEUE_BACKOFF_S = (0.0, 0.0, 0.0)
    return Rig(backing=backing, store=store, dispatcher=d, job=job, node_root=node_root,
               pool=pool, runtime=runtime, puts=puts, writes=writes)


def _verified(rig: Rig, put: dict) -> VerifiedObservation:
    claim_id = rig.backing.get(rig.job.job_id).claim_id
    v = verify_observation(put["observation"], rig.store.cert_path.read_bytes(),
                           job_id=rig.job.job_id, claim_id=claim_id,
                           node_id=rig.store.node_id, input_sha256=SAMPLE_SHA,
                           output_tar_sha256=hashlib.sha256(put["tar_bytes"]).hexdigest())
    assert isinstance(v, VerifiedObservation), v
    return v


# --------------------------------------------------------------------------------- brief

def test_pull_warm_uploads_slot_output_no_trust_gate(tmp_path, fleet, monkeypatch):
    rig = _rig(tmp_path, fleet, monkeypatch)
    d = rig.dispatcher
    called: list[str] = []
    for name in ("finalise_output", "_seal_receipt", "_upload_output",
                 "_materialize_sealed_warm_output", "_index_page_hashes"):
        monkeypatch.setattr(d, name, lambda *a, _n=name, **k: called.append(_n))
    import blastbox.host.dispatch as dispatch_mod
    monkeypatch.setattr(dispatch_mod, "validate_worker_output",
                        lambda *a, **k: called.append("validate_worker_output"))
    assert d.dispatch_once() is True
    assert called == []
    assert len(rig.puts) == 1, rig.backing.get(rig.job.job_id).error
    put = rig.puts[0]
    assert _tar_members(put["tar_bytes"]) == {"metadata.json": RAW_META,
                                              "notes.txt": b"warm worker wrote this"}
    assert put["worker_runtime"] == "warm"
    v = _verified(rig, put)
    assert v.doc["worker_runtime"] == "warm" and v.doc["sandbox"] == "firecracker"
    assert "net" in v.doc and v.doc["net"]["net_exit"] == "none"        # offline slot
    # The finalizer's job from here: RUNNING, spooled, never DONE.
    row = rig.backing.get(rig.job.job_id)
    assert row.status == JobStatus.RUNNING
    spool = nr.spool_dir(nr.results_root(tmp_path / "ingress"), rig.job.job_id, row.claim_id)
    assert (spool / nr.MARKER).is_file() and (spool / nr.OBSERVATION).is_file()
    # GO came after the persisted claim and the marker said "sandboxed", with the right bytes.
    assert rig.runtime.at_go == {"marker": True, "claims": [True], "input": SAMPLE}
    # ...and the slot never saw the sample before the claim said so.
    assert rig.runtime.at_stage["claims"] == [True]
    assert not (rig.node_root / rig.job.job_id).exists()
    assert _claim_files(tmp_path) == []
    # Every node write was one a finalizer-only ingress takes (none at all, on success).
    assert rig.writes == []


def test_pull_warm_networked_signs_net_up_in_observation(tmp_path, fleet, monkeypatch):
    rig = _rig(tmp_path, fleet, monkeypatch, net_policy="mailnet",
               decl="exit=tor,fc_uplink=mailnet", evidence=_EVIDENCE)
    assert rig.dispatcher.dispatch_once() is True
    assert len(rig.puts) == 1, rig.backing.get(rig.job.job_id).error
    net = _verified(rig, rig.puts[0]).doc["net"]
    assert net["net_policy_effective"] == "mailnet" and net["net_exit"] == "tor"
    assert net["net_up"] == {"uplink": "mailnet", "gen": 4026532481,
                             "blackholes_sha256": _EVIDENCE["blackholes_sha256"],
                             "allow": ["10.20.0.0/16", "192.168.7.0/24"]}


def test_pull_warm_wireguard_observation_has_no_net(tmp_path, fleet, monkeypatch):
    """C6: an unverified VPN exit signs no network posture at all."""
    rig = _rig(tmp_path, fleet, monkeypatch, net_policy="mailnet",
               decl="exit=wireguard,fc_uplink=mailnet",
               evidence={**_EVIDENCE, "exit": "wireguard"})
    assert rig.dispatcher.dispatch_once() is True
    assert len(rig.puts) == 1, rig.backing.get(rig.job.job_id).error
    v = _verified(rig, rig.puts[0])
    assert "net" not in v.doc
    assert v.doc["worker_runtime"] == "warm"


def test_pull_warm_slot_released_clean_on_accept(tmp_path, fleet, monkeypatch):
    rig = _rig(tmp_path, fleet, monkeypatch)
    assert rig.dispatcher.dispatch_once() is True
    assert len(rig.puts) == 1
    assert rig.pool.release_dirty == [False]
    assert rig.pool.release_fault == [None]
    assert rig.job.job_id not in rig.store.leased_job_ids()


def test_pull_warm_lost_claim_unknown_fault(tmp_path, fleet, monkeypatch):
    rig = _rig(tmp_path, fleet, monkeypatch, put_status=409)
    assert rig.dispatcher.dispatch_once() is True
    assert len(rig.puts) == 1
    assert rig.pool.release_dirty == [True]
    assert rig.pool.release_fault == ["unknown"]
    row = rig.backing.get(rig.job.job_id)
    assert row.status == JobStatus.RUNNING and not row.error       # nothing written
    assert _claim_files(tmp_path) == []


def test_db_mode_warm_unchanged(tmp_path, monkeypatch):
    """No `_pull_store`: the warm path's trust gate, seal, upload and DONE CAS run exactly as
    before, the mark-warm write narrates the run, nothing of pull mode happens, and the
    pre-GO network counters still reach a DB store."""
    from tests.host.test_attest_dispatch import _blobs
    from tests.host.test_dispatch_warm import _ENGINE_NAME, _INPUT_SHA, _make_job, _setup_job_dirs

    store = InMemoryJobStore()
    job = _make_job()
    job.input_sha256 = _INPUT_SHA
    store.create(job)
    _setup_job_dirs(tmp_path / "jobs", job)
    seen: dict = {}

    class _DbRuntime:
        def stage_warm_input(self, slot, p):
            return p

        def host_warm_control(self, slot):
            class C:
                def signal_go(self, spec, *, deadline=None):
                    seen["marker"] = (tmp_path / "jobs" / job.job_id / ".sandboxed").exists()

                def wait_for_done(self, *, timeout_s):
                    return "ok"
            return C()

        def materialize_warm_output(self, slot):
            _make_valid_output_dir(slot.output_dir, input_sha256=_INPUT_SHA)

    pool = FakeWarmPool(_make_slot(tmp_path), runtime=_DbRuntime())
    d = Dispatcher(job_store=store, engines={_ENGINE_NAME: EngineSpec(
        name=_ENGINE_NAME, image=IMAGE, worker_argv=["worker", "run"])}, limits=Limits(),
        job_root=tmp_path / "jobs", runtime_selector=_fake_runtime,
        subprocess_runner=lambda *a, **kw: subprocess.CompletedProcess(a[0], 0, "", ""),
        worker_timeout_s=10, pool=pool, tier="firecracker", warm_claim_timeout_s=0.5,
        warm_requeue_backoff_s=0.0, blob_store=_blobs(tmp_path), attest_key=None)
    assert d._pull_store is None
    import blastbox.host.dispatch as dispatch_mod
    gated: list = []
    real_gate = dispatch_mod.validate_worker_output
    monkeypatch.setattr(dispatch_mod, "validate_worker_output",
                        lambda *a, **k: gated.append(1) or real_gate(*a, **k))
    pull_finish: list = []
    monkeypatch.setattr(d, "_pull_finish", lambda *a, **k: pull_finish.append(a) or "accepted")
    assert d.dispatch_once() is True
    row = store.get(job.job_id)
    assert row.status == JobStatus.DONE, row.error
    assert row.worker_runtime == "warm" and row.worker_tier == "firecracker"
    assert row.result_summary is not None and row.result_summary["artifact_count"] == 1
    assert gated == [1] and pull_finish == []
    assert seen["marker"] is False
    assert pool.release_dirty == [False]
    assert not d._pull_net_budget

    # The pre-GO network counters still reach a DB store on a requeue.
    from blastbox.host.runtime.fc_guest_net import GuestNetworkRefused

    monkeypatch.setenv("BLASTBOX_NETPOLICY_MAILNET", "exit=tor,fc_uplink=mailnet")
    monkeypatch.setenv("BLASTBOX_ALLOW_NETPOLICY_OVERRIDE", "1")
    job2 = _make_job()
    job2.net_policy = "mailnet"
    job2.input_sha256 = _INPUT_SHA
    store.create(job2)
    _setup_job_dirs(tmp_path / "jobs", job2)

    class _Refusing(FakeWarmPool):
        def supports_net_policy(self, p):
            return True

        def configure_network(self, slot, p, route=None):
            raise GuestNetworkRefused("guest did not acknowledge")

    d2 = Dispatcher(job_store=store, engines={_ENGINE_NAME: EngineSpec(
        name=_ENGINE_NAME, image=IMAGE, worker_argv=["worker", "run"])}, limits=Limits(),
        job_root=tmp_path / "jobs", runtime_selector=_fake_runtime,
        subprocess_runner=lambda *a, **kw: subprocess.CompletedProcess(a[0], 0, "", ""),
        worker_timeout_s=10, pool=_Refusing(_make_slot(tmp_path), runtime=_DbRuntime()),
        tier="firecracker", warm_claim_timeout_s=0.5, warm_requeue_backoff_s=0.0,
        blob_store=_blobs(tmp_path), attest_key=None)
    d2._NET_REQUEUE_BACKOFF_S = (0.0, 0.0, 0.0)
    assert d2.dispatch_once() is True
    row2 = store.get(job2.job_id)
    assert row2.status == JobStatus.QUEUED, row2.error
    assert row2.net_setup_attempts == 1 and row2.net_refused is True
    assert not d2._pull_net_budget


# --------------------------------------------------------------------------------- extra

def test_pull_warm_upload_exhausted_fails_job_fault_job(tmp_path, fleet, monkeypatch):
    rig = _rig(tmp_path, fleet, monkeypatch, put_status=503)
    assert rig.dispatcher.dispatch_once() is True
    row = rig.backing.get(rig.job.job_id)
    assert row.status == JobStatus.FAILED and "result upload failed" in (row.error or "")
    assert rig.pool.release_fault == ["job"]


def test_pull_warm_timeout_after_go_fails_never_releases(tmp_path, fleet, monkeypatch):
    from blastbox.errors import WarmTimeout

    rig = _rig(tmp_path, fleet, monkeypatch)
    rig.runtime.wait_raises = WarmTimeout("no done")
    assert rig.dispatcher.dispatch_once() is True
    row = rig.backing.get(rig.job.job_id)
    assert row.status == JobStatus.FAILED and "timed out" in (row.error or "")
    assert rig.puts == []
    assert rig.pool.release_fault == ["worker"]
    assert not [w for w in rig.writes if w.get("fields", {}).get("status") == "queued"]


def test_pull_warm_timeout_whose_fail_write_503s_keeps_a_sandboxed_claim(tmp_path, fleet,
                                                                         monkeypatch):
    from blastbox.errors import WarmTimeout

    rig = _rig(tmp_path, fleet, monkeypatch, hook=_fail_writes(503))
    rig.runtime.wait_raises = WarmTimeout("no done")
    assert rig.dispatcher.dispatch_once() is True            # contained, not raised
    docs = _claim_files(tmp_path)
    assert [doc["sandboxed"] for doc in docs] == [True]
    assert rig.backing.get(rig.job.job_id).status == JobStatus.RUNNING
    assert rig.job.job_id not in rig.store.leased_job_ids()
    assert len(rig.pool.release_calls) == 1


def test_pull_warm_exception_after_go_fails(tmp_path, fleet, monkeypatch):
    rig = _rig(tmp_path, fleet, monkeypatch)

    def boom(*a, **k):
        raise RuntimeError("net claim exploded")

    monkeypatch.setattr(rig.dispatcher, "_net_claim_for", boom)
    assert rig.dispatcher.dispatch_once() is True
    row = rig.backing.get(rig.job.job_id)
    assert row.status == JobStatus.FAILED
    assert rig.puts == []
    assert len(rig.pool.release_calls) == 1 and rig.pool.release_dirty == [True]
    assert not [w for w in rig.writes if w.get("fields", {}).get("status") == "queued"]


def test_pull_warm_exception_before_the_mark_releases(tmp_path, fleet, monkeypatch):
    rig = _rig(tmp_path, fleet, monkeypatch)
    monkeypatch.setattr(rig.dispatcher, "_receipt_input_sha256",
                        lambda *a, **k: (_ for _ in ()).throw(RuntimeError("x")))
    assert rig.dispatcher.dispatch_once() is True
    assert rig.runtime.gos == 0
    row = rig.backing.get(rig.job.job_id)
    assert row.status == JobStatus.QUEUED and row.claim_id is None
    assert row.node_releases == 1
    assert not [doc for doc in _claim_files(tmp_path) if doc.get("sandboxed")]
    assert len(rig.pool.release_calls) == 1


def test_pull_warm_mark_failure_blocks_go(tmp_path, fleet, monkeypatch):
    rig = _rig(tmp_path, fleet, monkeypatch)
    monkeypatch.setattr(rig.store, "mark_sandboxed", lambda *a, **k: False)
    assert rig.dispatcher.dispatch_once() is True
    assert rig.runtime.gos == 0 and rig.runtime.at_stage == {}
    assert rig.backing.get(rig.job.job_id).status == JobStatus.FAILED


def test_pull_warm_pre_stage_claim_not_held_runs_nothing(tmp_path, fleet, monkeypatch):
    def hook(method, path, body):
        if method == "GET" and path == "/v1/nodes/jobs/job-pull-w":
            return 403, {"detail": "refused"}
        return None

    rig = _rig(tmp_path, fleet, monkeypatch, hook=hook)
    assert rig.dispatcher.dispatch_once() is True
    assert rig.runtime.gos == 0
    assert rig.backing.get(rig.job.job_id).status == JobStatus.RUNNING
    assert _claim_files(tmp_path) == []
    assert rig.pool.release_fault == ["unknown"]


def test_pull_warm_net_setup_failure_is_a_node_shaped_release(tmp_path, fleet, monkeypatch):
    """Under finalizer-only the pre-GO counters are not node-writable: the release carries
    none of them (the ingress would 403 it into a 'lost claim'), and it is an error release
    the server counts toward its cap."""
    from blastbox.host.runtime.fc_guest_net import GuestNetworkRefused

    rig = _rig(tmp_path, fleet, monkeypatch, net_policy="mailnet",
               decl="exit=tor,fc_uplink=mailnet",
               configure_raises=GuestNetworkRefused("guest did not acknowledge"))
    assert rig.dispatcher.dispatch_once() is True
    assert rig.runtime.gos == 0
    row = rig.backing.get(rig.job.job_id)
    assert row.status == JobStatus.QUEUED and row.claim_id is None
    assert row.node_releases == 1
    fields = [w["fields"] for w in rig.writes]
    assert fields and all("net_setup_attempts" not in f and "net_refused" not in f
                          for f in fields), fields
    assert rig.pool.release_fault == ["worker"]          # convicted once for this job


def test_pull_warm_net_refusal_convicts_the_base_once_per_job(tmp_path, fleet, monkeypatch):
    """The counters cannot be persisted through a finalizer-only ingress, so this node
    remembers them: a guest refusing the same job's configuration convicts a base ONCE, and
    the lifetime budget still fails the job on the 4th pre-GO failure."""
    from blastbox.host.runtime.fc_guest_net import GuestNetworkRefused

    rig = _rig(tmp_path, fleet, monkeypatch, net_policy="mailnet",
               decl="exit=tor,fc_uplink=mailnet",
               configure_raises=GuestNetworkRefused("guest did not acknowledge"))
    for _ in range(8):
        row = rig.backing.get(rig.job.job_id)
        if row.status is not JobStatus.QUEUED:
            break
        if row.claimable_after is not None:
            rig.backing.update(rig.job.job_id, claimable_after=None)
        rig.dispatcher.dispatch_once()
    row = rig.backing.get(rig.job.job_id)
    assert row.status is JobStatus.FAILED
    assert "network setup failed before GO" in (row.error or "")
    assert rig.pool.release_fault == ["worker", "unknown", "unknown", "unknown"]


def test_pull_warm_oversize_output_convicts_and_fails(tmp_path, fleet, monkeypatch):
    def big(out: Path) -> None:
        out.mkdir(parents=True, exist_ok=True)
        (out / "pad.bin").write_bytes(b"x" * 4096)

    rig = _rig(tmp_path, fleet, monkeypatch, output_fn=big,
               limits=Limits(max_total_artifact_bytes=1024))
    assert rig.dispatcher.dispatch_once() is True
    row = rig.backing.get(rig.job.job_id)
    assert row.status == JobStatus.FAILED and "too large" in (row.error or "")
    assert rig.puts == []
    assert rig.pool.release_fault == ["worker"]


# ------------------------------------------------- review round 1

def test_pull_warm_structural_refusal_convicts_the_worker(tmp_path, fleet, monkeypatch):
    """DB parity: a tree the ingress refuses synchronously (422 "result rejected") is the
    worker's, as a trust-gate rejection is in DB mode."""
    def no_meta(out: Path) -> None:
        out.mkdir(parents=True, exist_ok=True)
        (out / "notes.txt").write_bytes(b"x")

    rig = _rig(tmp_path, fleet, monkeypatch, output_fn=no_meta)
    assert rig.dispatcher.dispatch_once() is True
    row = rig.backing.get(rig.job.job_id)
    assert row.status == JobStatus.FAILED and "result upload refused" in (row.error or "")
    assert rig.pool.release_dirty == [True]
    assert rig.pool.release_fault == ["worker"]


def test_pull_warm_untarrable_tree_convicts_the_worker(tmp_path, fleet, monkeypatch):
    """NodeTarRefused (a symlink in the worker's output) is the worker's tree."""
    def linky(out: Path) -> None:
        _raw_out(out)
        (out / "evil").symlink_to("/etc/passwd")

    rig = _rig(tmp_path, fleet, monkeypatch, output_fn=linky)
    assert rig.dispatcher.dispatch_once() is True
    assert rig.backing.get(rig.job.job_id).status == JobStatus.FAILED
    assert rig.puts == []
    assert rig.pool.release_fault == ["worker"]


def test_pull_warm_tar_write_oserror_is_ours(tmp_path, fleet, monkeypatch):
    import blastbox.host.node_tar as node_tar

    def enospc(*a, **k):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(node_tar, "write_result_tar", enospc)
    rig = _rig(tmp_path, fleet, monkeypatch)
    assert rig.dispatcher.dispatch_once() is True
    assert rig.backing.get(rig.job.job_id).status == JobStatus.FAILED
    assert rig.pool.release_fault == ["job"]


def test_pull_finish_reports_status_and_cause(tmp_path, fleet, monkeypatch):
    rig = _rig(tmp_path, fleet, monkeypatch)
    seen: list = []
    real = rig.dispatcher._pull_finish

    def spy(*a, **k):
        out = real(*a, **k)
        seen.append((out, k.get("size_capped")))
        return out

    monkeypatch.setattr(rig.dispatcher, "_pull_finish", spy)
    assert rig.dispatcher.dispatch_once() is True
    assert [(o.status, o.cause, capped) for o, capped in seen] == [("accepted", "ok", True)]


def test_pull_warm_does_not_cap_the_output_twice(tmp_path, fleet, monkeypatch):
    rig = _rig(tmp_path, fleet, monkeypatch)
    calls: list = []
    real = rig.dispatcher._enforce_output_size_cap
    monkeypatch.setattr(rig.dispatcher, "_enforce_output_size_cap",
                        lambda p: calls.append(p) or real(p))
    assert rig.dispatcher.dispatch_once() is True
    assert len(calls) == 1 and len(rig.puts) == 1


def test_pull_warm_stale_slot_release_is_a_capacity_release(tmp_path, fleet, monkeypatch):
    from blastbox.host.runtime.fc_jail import JailError

    rig = _rig(tmp_path, fleet, monkeypatch, net_policy="mailnet",
               decl="exit=tor,fc_uplink=mailnet",
               configure_raises=JailError("uplink_replaced", "gateway replaced"))
    assert rig.dispatcher.dispatch_once() is True
    row = rig.backing.get(rig.job.job_id)
    assert row.status == JobStatus.QUEUED and row.node_releases == 0
    assert [w.get("reason") for w in rig.writes] == ["capacity"]


def test_pull_warm_cascade_signs_the_slot_tier(tmp_path, fleet, monkeypatch):
    rig = _rig(tmp_path, fleet, monkeypatch)
    rig.runtime.slot_tier = lambda slot: "gvisor"            # type: ignore[attr-defined]
    assert rig.dispatcher._tier == "firecracker"
    assert rig.dispatcher.dispatch_once() is True
    assert len(rig.puts) == 1, rig.backing.get(rig.job.job_id).error
    assert _verified(rig, rig.puts[0]).doc["sandbox"] == "gvisor"


def test_pull_warm_staging_raise_after_the_mark_fails(tmp_path, fleet, monkeypatch):
    rig = _rig(tmp_path, fleet, monkeypatch)

    def boom(slot, p):
        raise RuntimeError("staging exploded")

    rig.runtime.stage_warm_input = boom                      # type: ignore[method-assign]
    assert rig.dispatcher.dispatch_once() is True
    assert rig.runtime.gos == 0
    row = rig.backing.get(rig.job.job_id)
    assert row.status == JobStatus.FAILED
    assert not [w for w in rig.writes if w.get("fields", {}).get("status") == "queued"]


def test_a_released_claim_is_logged_quietly(tmp_path, fleet, monkeypatch, caplog):
    """After a release the node holds no claim: the outcome/purge reads get ClaimNotHeld,
    which is expected -- info, no traceback."""
    import logging

    from blastbox.host.runtime.fc_guest_net import GuestNetworkRefused

    caplog.set_level(logging.INFO, logger="blastbox.host.dispatch")
    rig = _rig(tmp_path, fleet, monkeypatch, net_policy="mailnet",
               decl="exit=tor,fc_uplink=mailnet",
               configure_raises=GuestNetworkRefused("guest did not acknowledge"))
    assert rig.dispatcher.dispatch_once() is True
    assert rig.backing.get(rig.job.job_id).status == JobStatus.QUEUED
    recs = [r for r in caplog.records if r.name == "blastbox.host.dispatch"]
    assert not [r for r in recs if r.exc_info], [r.getMessage() for r in recs if r.exc_info]
    assert "failed to record outcome metrics" not in caplog.text


def test_an_ingress_side_extraction_fault_is_not_the_workers(tmp_path, fleet, monkeypatch):
    """Only a tree the ingress REJECTS is the worker's. An ingress bug (or EACCES on its
    spool) while extracting a good tree is a different reason, scored as ours -> "job"."""
    def ingress_bug(*a, **k):
        raise RuntimeError("ingress bug")

    monkeypatch.setattr(nr, "fsync_tree", ingress_bug)
    rig = _rig(tmp_path, fleet, monkeypatch)
    assert rig.dispatcher.dispatch_once() is True
    row = rig.backing.get(rig.job.job_id)
    assert row.status == JobStatus.FAILED
    assert nr.RESULT_REJECTED_REASON not in (row.error or "")
    assert "could not be extracted" in (row.error or "")
    assert rig.pool.release_fault == ["job"]


def test_an_ingress_spool_eacces_is_not_the_workers(tmp_path, fleet, monkeypatch):
    def eacces(*a, **k):
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(nr, "fsync_tree", eacces)
    rig = _rig(tmp_path, fleet, monkeypatch)
    assert rig.dispatcher.dispatch_once() is True
    assert rig.backing.get(rig.job.job_id).status == JobStatus.FAILED
    assert rig.pool.release_fault == ["job"]
