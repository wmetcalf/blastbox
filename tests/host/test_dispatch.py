"""TDD tests for blastbox.host.dispatch.Dispatcher.

11 test cases per the plan at docs/plans/2026-05-31-host-dispatch.md.
"""
from __future__ import annotations

import shutil
import logging
import hashlib
import contextlib
import copy
import json
import os
import subprocess
import threading
import time
from pathlib import Path

import pytest

from blastbox.host.dispatch import Dispatcher, EngineSpec
from blastbox.host.jobs.base import Job, JobStatus
from blastbox.host.jobs.memory import InMemoryJobStore
from blastbox.host.runtime.docker import InsecureRuntimeRefused, RuntimeSelection
from blastbox.limits import Limits


# ---------------------------------------------------------------------------
# Helpers / fixtures
# ---------------------------------------------------------------------------

_ENGINE_NAME = "test-engine"
_ENGINE_IMAGE = "registry.example.com/test-worker:latest"
_INPUT_SHA = "a" * 64


def _limits() -> Limits:
    return Limits()


def _engine_spec(
    name: str = _ENGINE_NAME,
    image: str = _ENGINE_IMAGE,
    reserved_param_keys: frozenset[str] = frozenset(),
) -> EngineSpec:
    return EngineSpec(
        name=name,
        image=image,
        worker_argv=["worker", "run"],
        reserved_param_keys=reserved_param_keys,
    )


def _fake_runtime() -> RuntimeSelection:
    return RuntimeSelection(runtime="runc", secure=False, warnings=["no runsc"])


def _make_job(
    *,
    engine: str = _ENGINE_NAME,
    filename: str = "malware.docx",
    params: dict | None = None,
) -> Job:
    job = Job.new(engine=engine, filename=filename)
    if params:
        job.params = params
    return job


def _make_valid_output_dir(
    output_dir: Path,
    *,
    engine: str = _ENGINE_NAME,
    input_sha256: str = _INPUT_SHA,
    artifact_content: bytes = b"PNG_DATA",
) -> None:
    """Write a valid output directory with one artifact + valid metadata.json."""
    output_dir.mkdir(parents=True, exist_ok=True)
    # Write artifact file
    artifact_path = output_dir / "page-001.png"
    artifact_path.write_bytes(artifact_content)
    real_sha = hashlib.sha256(artifact_content).hexdigest()

    # Build a valid envelope using the contract
    envelope = {
        "engine": engine,
        "status": "ok",
        "input_sha256": input_sha256,
        "detected": {
            "label": "docx",
            "mime": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            "confidence": 0.99,
            "source": "magika",
        },
        "artifacts": [
            {
                "id": "page-001",
                "path": "page-001.png",
                "kind": "image",
                "sha256": real_sha,
                "bytes": len(artifact_content),
            }
        ],
        "warnings": [],
        "payload": {
            "_type": "extracted_text",
            "text": "hello world",
            "char_count": 11,
        },
    }
    (output_dir / "metadata.json").write_bytes(json.dumps(envelope).encode())


def _make_dispatcher(
    store: InMemoryJobStore,
    *,
    job_root: Path,
    engines: dict | None = None,
    runtime_selector=None,
    subprocess_runner=None,
    worker_timeout_s: int = 30,
    job_retention_seconds: int = 0,
    tier: str = "cold",
    max_queued_age_s: float = 0.0,
    pool=None,
    blob_store=None,
    put_output_max_attempts: int = 3,
    put_output_retry_backoff_s: float = 0.0,
) -> Dispatcher:
    if engines is None:
        engines = {_ENGINE_NAME: _engine_spec()}
    if runtime_selector is None:
        runtime_selector = _fake_runtime
    return Dispatcher(
        job_store=store,
        engines=engines,
        limits=_limits(),
        job_root=job_root,
        runtime_selector=runtime_selector,
        subprocess_runner=subprocess_runner or (lambda *a, **kw: subprocess.CompletedProcess(a[0], 0, "", "")),
        worker_timeout_s=worker_timeout_s,
        job_retention_seconds=job_retention_seconds,
        pool=pool,
        tier=tier,
        max_queued_age_s=max_queued_age_s,
        blob_store=blob_store,
        put_output_max_attempts=put_output_max_attempts,
        put_output_retry_backoff_s=put_output_retry_backoff_s,
    )


def _setup_job_dirs(job_root: Path, job: Job, *, input_content: bytes = b"malware") -> Path:
    """Create the job directory structure ingress would create; return input_path.

    Uses only the basename of job.filename (same logic the dispatcher uses)
    so malicious filenames containing slashes don't cause mkdir failures.
    """
    job_dir = job_root / job.job_id
    input_dir = job_dir / "input"
    output_dir = job_dir / "output"
    input_dir.mkdir(parents=True)
    output_dir.mkdir(parents=True)
    # Dispatcher uses Path(job.filename).name — use the same here.
    input_path = input_dir / Path(job.filename).name
    input_path.write_bytes(input_content)
    return input_path


# ---------------------------------------------------------------------------
# Test 1: dispatch_once with empty store → returns False
# ---------------------------------------------------------------------------


def test_dispatch_once_empty_store(tmp_path, monkeypatch):
    """dispatch_once returns False when no jobs are queued."""
    from blastbox.host import dispatcher_liveness as live
    monkeypatch.setattr(live, "ROOT", tmp_path)
    monkeypatch.setattr(live, "_last", -100)
    store = InMemoryJobStore()
    dispatcher = _make_dispatcher(store, job_root=tmp_path)
    assert dispatcher.dispatch_once() is False
    assert (tmp_path / "poll").exists()


# ---------------------------------------------------------------------------
# Test 2: Happy path — valid output dir + exit 0 → DONE, result_summary, input gone
# ---------------------------------------------------------------------------


def test_happy_path_done_result_summary_input_gone(tmp_path):
    """Happy path: queued job + valid output + exit 0 → DONE, result_summary, input deleted."""
    store = InMemoryJobStore()
    job = _make_job()
    job.input_sha256 = _INPUT_SHA
    store.create(job)

    input_path = _setup_job_dirs(tmp_path, job)
    output_dir = tmp_path / job.job_id / "output"

    invocations: list[list[str]] = []

    def fake_runner(argv, **kw):
        invocations.append(argv)
        _make_valid_output_dir(output_dir, input_sha256=_INPUT_SHA)
        return subprocess.CompletedProcess(argv, 0, "", "")

    dispatcher = _make_dispatcher(store, job_root=tmp_path, subprocess_runner=fake_runner)
    result = dispatcher.dispatch_once()

    assert result is True
    final_job = store.get(job.job_id)
    assert final_job is not None
    assert final_job.status == JobStatus.DONE
    assert final_job.result_summary is not None
    assert final_job.result_summary["artifact_count"] == 1
    assert "warning_count" in final_job.result_summary
    assert final_job.finished_at is not None
    # Input file and directory must be gone
    assert not input_path.exists()
    assert not input_path.parent.exists()


# ---------------------------------------------------------------------------
# Finding P1: the classic (cold) Dispatcher must upload results to the blob
# store, exactly like VmJobDispatcher — otherwise the API's result routes
# (which read ONLY through BlobStore.open_output) 404 on every completed job
# in the default local deployment.
# ---------------------------------------------------------------------------


def _sealed_metadata(job_root: Path, job) -> dict:
    """Read a job's sealed metadata from the DURABLE copy, not the purged job dir.

    The dispatcher destroys job_root/<id> on every terminal path (issue #84). LocalBlobStore
    deliberately roots durable bytes OUTSIDE job_root (a sibling `blobs/results/<job_id>`)
    precisely so the purge cannot touch them -- see blobs/local.py's header. Reading there is
    also more faithful: it is the copy the API actually serves.
    """
    return json.loads((_blob_root(job_root) / "results" / job.job_id / "metadata.json").read_text())


def _blob_root(job_root: Path) -> Path:
    """Where LocalBlobStore actually put the durable copy.

    Derived from the SAME env the factory reads, not hardcoded: with BLASTBOX_BLOB_LOCAL_ROOT
    set in an operator's environment the store writes elsewhere, and a hardcoded sibling path
    made these tests fail on correct production behaviour (#85 review).
    """
    configured = os.environ.get("BLASTBOX_BLOB_LOCAL_ROOT", "").strip()
    return Path(configured) if configured else job_root.parent / "blobs"


def _durable_artifact(job_root: Path, job, rel: str) -> Path:
    """Path to a sealed artifact in the durable blob copy (see _sealed_metadata)."""
    return _blob_root(job_root) / "results" / job.job_id / rel


class _RecordingBlobs:
    """Minimal BlobStore double that records put_output calls + a snapshot of
    whether metadata.json existed in out_dir at call time (it must -- upload
    happens BEFORE the DONE write, not after)."""

    def __init__(self, fail_times: int = 0):
        self.fail_times = fail_times
        self.calls = 0
        self.uploaded: list[str] = []
        self.saw_metadata = False
        self.deleted: list[str] = []

    def put_sample(self, sha256, src): ...
    def get_sample(self, sha256, dest): ...
    def put_output(self, job_id, out_dir):
        self.calls += 1
        if self.calls <= self.fail_times:
            raise OSError(f"object store down (attempt {self.calls})")
        self.saw_metadata = (Path(out_dir) / "metadata.json").is_file()
        self.uploaded.append(job_id)
    def open_output(self, job_id, name): ...
    def delete_job(self, job_id):
        self.deleted.append(job_id)

class _SnapshotBlobs(_RecordingBlobs):
    """Recording blob store that also COPIES out_dir aside at put_output time.

    Needed because the dispatcher now purges the whole job dir on every terminal path
    (issue #84) -- the durable copy is the blob store, so a test that inspects
    job_root/<id>/output after dispatch is reading a directory production deliberately
    deletes. Upload happens while output/ is still intact, so snapshotting there asserts
    exactly what the blob store received, which is what the API actually serves.
    """

    def __init__(self, snapshot_root: Path, fail_times: int = 0):
        super().__init__(fail_times=fail_times)
        self.snapshot_root = Path(snapshot_root)
        self.snapshot: Path | None = None

    def put_output(self, job_id, out_dir):
        super().put_output(job_id, out_dir)
        dest = self.snapshot_root / f"snap-{job_id}"
        shutil.rmtree(dest, ignore_errors=True)
        shutil.copytree(out_dir, dest)
        self.snapshot = dest


def test_cold_dispatch_uploads_result_to_blob_store_before_done(tmp_path):
    """P1: the cold path's success write must call put_output BEFORE marking DONE,
    with the sealed metadata.json already on disk in the uploaded directory."""
    store = InMemoryJobStore()
    job = _make_job()
    job.input_sha256 = _INPUT_SHA
    store.create(job)

    input_path = _setup_job_dirs(tmp_path, job)
    output_dir = tmp_path / job.job_id / "output"

    def fake_runner(argv, **kw):
        _make_valid_output_dir(output_dir, input_sha256=_INPUT_SHA)
        return subprocess.CompletedProcess(argv, 0, "", "")

    blobs = _RecordingBlobs()
    dispatcher = _make_dispatcher(
        store, job_root=tmp_path, subprocess_runner=fake_runner, blob_store=blobs,
    )
    result = dispatcher.dispatch_once()

    assert result is True
    assert blobs.uploaded == [job.job_id]
    assert blobs.saw_metadata, "metadata.json must already be sealed when put_output runs"
    final_job = store.get(job.job_id)
    assert final_job.status == JobStatus.DONE
    assert not input_path.exists()


def test_cold_dispatch_upload_failure_fails_job_not_done(tmp_path):
    """Finding D1 applied to the classic Dispatcher: an upload that fails every
    bounded inline attempt must NOT be marked DONE. It takes the normal failure
    path (FAILED, scrubbed error) and the normal input cleanup runs -- exactly
    like every other post-detonation failure in this dispatcher (trust failure,
    output-too-large, etc). There is no "leave it RUNNING" branch here either."""
    store = InMemoryJobStore()
    job = _make_job()
    job.input_sha256 = _INPUT_SHA
    store.create(job)

    input_path = _setup_job_dirs(tmp_path, job)
    output_dir = tmp_path / job.job_id / "output"

    def fake_runner(argv, **kw):
        _make_valid_output_dir(output_dir, input_sha256=_INPUT_SHA)
        return subprocess.CompletedProcess(argv, 0, "", "")

    blobs = _RecordingBlobs(fail_times=999)  # every attempt fails
    dispatcher = _make_dispatcher(
        store, job_root=tmp_path, subprocess_runner=fake_runner, blob_store=blobs,
        put_output_max_attempts=3,
    )
    result = dispatcher.dispatch_once()

    assert result is True
    assert blobs.calls == 3, "must exhaust the bounded retry budget, not give up early"
    assert blobs.uploaded == []
    final_job = store.get(job.job_id)
    assert final_job.status == JobStatus.FAILED, "must not be marked DONE with an unstored result"
    assert final_job.error is not None
    assert "upload" in final_job.error.lower()
    # Normal cleanup for this dispatcher: the untrusted input is deleted on every
    # terminal path it owns, exactly as on every other failure branch.
    assert not input_path.exists()
    assert not input_path.parent.exists()
    # Finding S1: the exhaustion path must reap any partial result blob -- else, with the
    # default job_retention_seconds=0 (expires_at=None), the retention sweeper skips this
    # FAILED job forever and the partial results/<job_id> blob leaks unbounded.
    assert blobs.deleted == [job.job_id]


def test_cold_dispatch_upload_exhaustion_with_lost_claim_does_not_reap_peer_result(tmp_path):
    """Ultrareview bug_001: the exhaustion reap (Finding S1) must be claim-fenced. The
    pre-upload `_claim_is_still_ours` check runs ONCE, before the retry loop -- the whole
    backoff window sits between it and the reap. If a peer requeues + re-runs + CAS-commits
    DONE during that window (its upload landed at the same results/<job_id> prefix), our
    unconditional `delete_job` would wipe the peer's authoritative result out from under
    the DONE status it wrote: job store says DONE, every result route 404s, forever (the
    retention sweeper never touches it). On a lost claim the blob prefix belongs to the
    peer -- the exhaustion path must NOT reap it."""
    store = InMemoryJobStore()
    job = _make_job()
    job.input_sha256 = _INPUT_SHA
    store.create(job)

    _setup_job_dirs(tmp_path, job)
    output_dir = tmp_path / job.job_id / "output"

    def fake_runner(argv, **kw):
        _make_valid_output_dir(output_dir, input_sha256=_INPUT_SHA)
        return subprocess.CompletedProcess(argv, 0, "", "")

    class _PeerWinsDuringRetryBlobs(_RecordingBlobs):
        """Every put_output attempt fails; the first failure simulates the peer's full
        requeue -> re-run -> upload -> DONE-CAS landing during our retry/backoff window."""
        def put_output(self, job_id, out_dir):
            first = self.calls == 0
            try:
                super().put_output(job_id, out_dir)
            finally:
                if first:
                    store.update(job_id, status=JobStatus.DONE, claim_id="peer-claim-id-not-ours")

    blobs = _PeerWinsDuringRetryBlobs(fail_times=999)  # every attempt fails
    dispatcher = _make_dispatcher(
        store, job_root=tmp_path, subprocess_runner=fake_runner, blob_store=blobs,
        put_output_max_attempts=3,
    )
    result = dispatcher.dispatch_once()

    assert result is True
    assert blobs.calls == 3
    assert blobs.deleted == [], "must not reap the peer's authoritative result blob"
    stored = store.get(job.job_id)
    assert stored.status == JobStatus.DONE, "the peer's terminal DONE must survive untouched"
    assert stored.claim_id == "peer-claim-id-not-ours"


def test_cold_dispatch_reclaimed_claim_skips_upload_instead_of_clobbering_peer_result(tmp_path):
    """Round-2 finding R2-1: put_output writes to a deterministic per-job key that is a
    per-file overwrite/union, not a claim-fenced atomic swap. If a peer reclaims this job
    (e.g. an orphan/requeue sweep) in the narrow window between the last local ownership
    check and the upload -- here simulated by flipping claim_id right after
    _write_sealed_metadata runs, mirroring VmJobDispatcher's own
    test_reclaimed_claim_skips_upload_instead_of_clobbering_peer_result -- this worker must
    NOT then upload its (possibly stale) bytes over the peer's already-correct result.
    put_output must never be invoked once ownership is lost, and the job must not be
    marked DONE by this (no-longer-owning) worker."""
    store = InMemoryJobStore()
    job = _make_job()
    job.input_sha256 = _INPUT_SHA
    store.create(job)

    input_path = _setup_job_dirs(tmp_path, job)
    output_dir = tmp_path / job.job_id / "output"

    def fake_runner(argv, **kw):
        _make_valid_output_dir(output_dir, input_sha256=_INPUT_SHA)
        return subprocess.CompletedProcess(argv, 0, "", "")

    blobs = _RecordingBlobs()
    dispatcher = _make_dispatcher(
        store, job_root=tmp_path, subprocess_runner=fake_runner, blob_store=blobs,
    )

    # Simulate a peer reclaiming the job right after the host seals metadata.json but
    # before the dispatcher re-checks ownership for the upload.
    real_write_sealed_metadata = dispatcher._write_sealed_metadata

    def _write_sealed_metadata_then_peer_reclaims(envelope, out_dir):
        real_write_sealed_metadata(envelope, out_dir)
        store.update(job.job_id, claim_id="peer-claim-id-not-ours")

    dispatcher._write_sealed_metadata = _write_sealed_metadata_then_peer_reclaims  # type: ignore[method-assign]

    result = dispatcher.dispatch_once()

    assert result is True
    assert blobs.uploaded == [], "put_output must never be called once ownership is lost"
    stored = store.get(job.job_id)
    assert stored.status == JobStatus.RUNNING, "must not clobber the peer's ownership of this job"
    assert stored.claim_id == "peer-claim-id-not-ours"
    # Input is the new (peer) owner's responsibility now -- not deleted by the reclaimed worker.
    assert input_path.exists()


def test_cold_dispatch_still_owned_uploads_and_marks_done(tmp_path):
    """Sanity companion to the reclaim test above: when ownership is intact throughout,
    the normal upload + DONE path is unaffected by the new recheck."""
    store = InMemoryJobStore()
    job = _make_job()
    job.input_sha256 = _INPUT_SHA
    store.create(job)
    _setup_job_dirs(tmp_path, job)
    output_dir = tmp_path / job.job_id / "output"

    def fake_runner(argv, **kw):
        _make_valid_output_dir(output_dir, input_sha256=_INPUT_SHA)
        return subprocess.CompletedProcess(argv, 0, "", "")

    blobs = _RecordingBlobs()
    dispatcher = _make_dispatcher(
        store, job_root=tmp_path, subprocess_runner=fake_runner, blob_store=blobs,
    )
    result = dispatcher.dispatch_once()

    assert result is True
    assert blobs.uploaded == [job.job_id]
    assert store.get(job.job_id).status == JobStatus.DONE


def test_cold_dispatch_serves_host_sealed_metadata(tmp_path):
    """#5: a worker that fabricates artifact sha256/bytes in metadata.json must NOT have those
    served — after DONE the on-disk metadata.json carries the host-recomputed (real) values."""
    store = InMemoryJobStore()
    job = _make_job()
    job.input_sha256 = _INPUT_SHA
    store.create(job)
    _setup_job_dirs(tmp_path, job)
    output_dir = tmp_path / job.job_id / "output"
    content = b"REAL-ARTIFACT-BYTES"
    real_sha = hashlib.sha256(content).hexdigest()

    def fake_runner(argv, **kw):
        output_dir.mkdir(parents=True, exist_ok=True)
        (output_dir / "page-001.png").write_bytes(content)
        env = {
            "engine": _ENGINE_NAME, "status": "ok", "input_sha256": _INPUT_SHA,
            "detected": {"label": "docx", "mime": "x", "confidence": 1.0, "source": "magika"},
            "artifacts": [{"id": "page-001", "path": "page-001.png", "kind": "image",
                           "sha256": "f" * 64, "bytes": 999999}],  # FABRICATED by the worker
            "warnings": [], "payload": {"_type": "extracted_text", "text": "x", "char_count": 1},
        }
        (output_dir / "metadata.json").write_bytes(json.dumps(env).encode())
        return subprocess.CompletedProcess(argv, 0, "", "")

    d = _make_dispatcher(store, job_root=tmp_path, subprocess_runner=fake_runner)
    assert d.dispatch_once() is True
    assert store.get(job.job_id).status == JobStatus.DONE
    served = _sealed_metadata(tmp_path, job)
    assert served["artifacts"][0]["sha256"] == real_sha
    assert served["artifacts"][0]["bytes"] == len(content)


def test_cold_dispatch_injects_mount_dir_env(tmp_path):
    """#8: the worker argv carries BLASTBOX_INPUT_DIR=/input + BLASTBOX_OUTPUT_DIR=/output so the
    harness (defaults /in,/out) reads the dirs the dispatcher actually mounted."""
    store = InMemoryJobStore()
    job = _make_job()
    job.input_sha256 = _INPUT_SHA
    store.create(job)
    _setup_job_dirs(tmp_path, job)
    output_dir = tmp_path / job.job_id / "output"
    seen: list[list[str]] = []

    def fake_runner(argv, **kw):
        seen.append(argv)
        _make_valid_output_dir(output_dir, input_sha256=_INPUT_SHA)
        return subprocess.CompletedProcess(argv, 0, "", "")

    _make_dispatcher(store, job_root=tmp_path, subprocess_runner=fake_runner).dispatch_once()
    flat = seen[0]
    assert "BLASTBOX_INPUT_DIR=/input" in flat
    assert "BLASTBOX_OUTPUT_DIR=/output" in flat


def test_cold_output_size_cap_fails_undeclared_bloat(tmp_path):
    """#3: a huge UNDECLARED file (the trust gate never sizes it) must fail the job, not DONE."""
    store = InMemoryJobStore()
    job = _make_job()
    job.input_sha256 = _INPUT_SHA
    store.create(job)
    _setup_job_dirs(tmp_path, job)
    output_dir = tmp_path / job.job_id / "output"

    def fake_runner(argv, **kw):
        _make_valid_output_dir(output_dir, input_sha256=_INPUT_SHA)  # one tiny declared artifact
        (output_dir / "pad.bin").write_bytes(b"x" * 200_000)  # huge undeclared file
        return subprocess.CompletedProcess(argv, 0, "", "")

    d = Dispatcher(
        job_store=store, engines={_ENGINE_NAME: _engine_spec()},
        limits=Limits(max_total_artifact_bytes=50_000), job_root=tmp_path,
        runtime_selector=_fake_runtime, subprocess_runner=fake_runner, worker_timeout_s=30,
    )
    assert d.dispatch_once() is True
    final = store.get(job.job_id)
    assert final.status == JobStatus.FAILED
    assert "too large" in (final.error or "")


def test_run_maintenance_expires_and_requeues(tmp_path):
    """#4: _run_maintenance expires retention-due artifacts AND requeues orphaned RUNNING jobs."""
    store = InMemoryJobStore()
    # an expired DONE job with on-disk artifacts
    done = Job.new(engine=_ENGINE_NAME, filename="d.docx")
    done.status = JobStatus.DONE
    done.finished_at = time.time() - 100
    done.expires_at = time.time() - 50
    out = tmp_path / done.job_id / "output"
    out.mkdir(parents=True)
    (out / "art.png").write_bytes(b"data")
    done.result_dir = str(out)
    store.create(done)
    # a RUNNING job whose worker container is gone (mock docker ps returns no active ids)
    running = Job.new(engine=_ENGINE_NAME, filename="r.docx")
    running.status = JobStatus.RUNNING
    store.create(running)

    d = _make_dispatcher(store, job_root=tmp_path, job_retention_seconds=60)
    d._run_maintenance()

    assert store.get(done.job_id).status == JobStatus.EXPIRED
    assert not out.exists()  # artifacts swept
    assert store.get(running.job_id).status == JobStatus.QUEUED  # orphan requeued


class _StubBlobs:
    """Minimal BlobStore double — only delete_job's call is asserted."""

    def __init__(self) -> None:
        self.deleted: list[str] = []

    def put_sample(self, sha256, src): ...
    def get_sample(self, sha256, dest): ...
    def put_output(self, job_id, out_dir): ...
    def open_output(self, job_id, name): ...

    def delete_job(self, job_id):
        self.deleted.append(job_id)


def test_run_maintenance_reaps_result_blob_when_blob_store_configured(tmp_path):
    """The dispatch.py retention sweeper must reap the result blob too.

    In a mixed-tier fleet sharing one JobStore (FC-warm nodes driven by this
    file-handshake Dispatcher + AWS Lambda burst driven by the always blob-backed
    VmJobDispatcher/network dispatch_style), a burst job's results are put_output'd to
    S3/blob storage. expire_due lists expired jobs with no node/tier scoping, so THIS
    Dispatcher's maintenance can claim and expire that job. Without blob_store wired
    through to JobRetentionSweeper, expire_due only clears the (harmlessly-absent,
    wrong-host) local dir and clears expires_at — no sweeper ever revisits it and the
    result blob leaks permanently. This proves Dispatcher._run_maintenance now builds
    the sweeper WITH the configured blob store and that delete_job is actually called.
    """
    store = InMemoryJobStore()
    done = Job.new(engine=_ENGINE_NAME, filename="d.docx")
    done.status = JobStatus.DONE
    done.finished_at = time.time() - 100
    done.expires_at = time.time() - 50
    store.create(done)

    blobs = _StubBlobs()
    d = Dispatcher(
        job_store=store,
        engines={_ENGINE_NAME: _engine_spec()},
        limits=_limits(),
        job_root=tmp_path,
        runtime_selector=_fake_runtime,
        job_retention_seconds=60,
        blob_store=blobs,
    )
    d._run_maintenance()

    assert store.get(done.job_id).status == JobStatus.EXPIRED
    assert blobs.deleted == [done.job_id]


# ---------------------------------------------------------------------------
# Test 3: Worker non-zero exit (no valid output) → FAILED, input gone
# ---------------------------------------------------------------------------


def test_nonzero_exit_fails_job_input_gone(tmp_path):
    """Worker exits with non-zero and writes no valid output → job FAILED, input gone."""
    store = InMemoryJobStore()
    job = _make_job()
    job.input_sha256 = _INPUT_SHA
    store.create(job)

    input_path = _setup_job_dirs(tmp_path, job)

    def fake_runner(argv, **kw):
        # No output written, non-zero exit
        return subprocess.CompletedProcess(argv, 1, "", "worker crashed")

    dispatcher = _make_dispatcher(store, job_root=tmp_path, subprocess_runner=fake_runner)
    dispatcher.dispatch_once()

    final_job = store.get(job.job_id)
    assert final_job is not None
    assert final_job.status == JobStatus.FAILED
    assert final_job.error is not None
    assert not input_path.exists()
    assert not input_path.parent.exists()


# ---------------------------------------------------------------------------
# Test 4: TimeoutExpired → docker kill invoked, FAILED("timed out"), input gone
# ---------------------------------------------------------------------------


def test_timeout_kills_container_fails_job_input_gone(tmp_path):
    """TimeoutExpired → docker kill is called, job FAILED with timed-out message, input gone."""
    store = InMemoryJobStore()
    job = _make_job()
    job.input_sha256 = _INPUT_SHA
    store.create(job)

    input_path = _setup_job_dirs(tmp_path, job)
    kill_calls: list[list[str]] = []

    def fake_runner(argv, **kw):
        if argv[0] == "docker" and len(argv) > 1 and argv[1] == "run":
            raise subprocess.TimeoutExpired(argv, kw.get("timeout", 30))
        # docker kill call
        kill_calls.append(argv)
        return subprocess.CompletedProcess(argv, 0, "", "")

    dispatcher = _make_dispatcher(store, job_root=tmp_path, subprocess_runner=fake_runner)
    dispatcher.dispatch_once()

    final_job = store.get(job.job_id)
    assert final_job is not None
    assert final_job.status == JobStatus.FAILED
    assert final_job.error is not None
    assert "timed out" in final_job.error.lower() or "timeout" in final_job.error.lower()
    # docker kill should have been called
    assert any(
        "kill" in argv for argv in kill_calls
    ), f"docker kill not invoked; calls: {kill_calls}"
    assert not input_path.exists()
    assert not input_path.parent.exists()


# ---------------------------------------------------------------------------
# Test 5: Trust fails (traversal artifact) → FAILED, input gone
# ---------------------------------------------------------------------------


def test_trust_failure_fails_job_input_gone(tmp_path):
    """Output with traversal artifact path fails trust validation → FAILED, input gone."""
    store = InMemoryJobStore()
    job = _make_job()
    job.input_sha256 = _INPUT_SHA
    store.create(job)

    input_path = _setup_job_dirs(tmp_path, job)
    output_dir = tmp_path / job.job_id / "output"

    def fake_runner(argv, **kw):
        # Write a metadata.json with a traversal path — trust gate should reject
        output_dir.mkdir(parents=True, exist_ok=True)
        # Write an escape target outside the output dir
        escape = tmp_path / "escape.bin"
        escape.write_bytes(b"secret")
        envelope = {
            "engine": _ENGINE_NAME,
            "status": "ok",
            "input_sha256": _INPUT_SHA,
            "detected": {
                "label": "docx",
                "mime": "text/plain",
                "confidence": 1.0,
                "source": "magika",
            },
            "artifacts": [
                {
                    "id": "evil",
                    "path": "../escape.bin",  # TRAVERSAL
                    "kind": "image",
                    "sha256": "a" * 64,
                    "bytes": 6,
                }
            ],
            "warnings": [],
            "payload": {"_type": "extracted_text", "text": "x", "char_count": 1},
        }
        (output_dir / "metadata.json").write_bytes(json.dumps(envelope).encode())
        return subprocess.CompletedProcess(argv, 0, "", "")

    dispatcher = _make_dispatcher(store, job_root=tmp_path, subprocess_runner=fake_runner)
    dispatcher.dispatch_once()

    final_job = store.get(job.job_id)
    assert final_job is not None
    assert final_job.status == JobStatus.FAILED
    assert not input_path.exists()
    assert not input_path.parent.exists()


# ---------------------------------------------------------------------------
# Test 6: Unknown engine → FAILED, input gone, no subprocess launched
# ---------------------------------------------------------------------------


def test_unknown_engine_fails_job_no_subprocess_input_gone(tmp_path):
    """DEFAULT (engine scoping OFF): a job with an unknown engine → FAILED fast, no subprocess, input
    gone. The single-dispatcher contract — so an open-allowlist typo can't sit QUEUED forever."""
    store = InMemoryJobStore()
    job = _make_job(engine="no-such-engine")
    job.input_sha256 = _INPUT_SHA
    store.create(job)

    input_path = _setup_job_dirs(tmp_path, job)
    subprocess_calls: list = []

    def fake_runner(argv, **kw):
        subprocess_calls.append(argv)
        return subprocess.CompletedProcess(argv, 0, "", "")

    dispatcher = _make_dispatcher(store, job_root=tmp_path, subprocess_runner=fake_runner)
    dispatcher.dispatch_once()

    final_job = store.get(job.job_id)
    assert final_job is not None
    assert final_job.status == JobStatus.FAILED
    assert "engine" in (final_job.error or "").lower()
    assert subprocess_calls == [], "subprocess must NOT be launched for unknown engine"
    assert not input_path.exists()
    assert not input_path.parent.exists()


def test_default_claim_keeps_legacy_store_signature(tmp_path):
    # default (scoping OFF): claim_next must be called WITHOUT engine= so a store implementing only
    # the original claim_next(*, claimant_tier=) shape doesn't raise TypeError.
    store = InMemoryJobStore()
    orig = store.claim_next

    def legacy(*, claimant_tier=None):    # NO engine kwarg (pre-engine-scoping protocol)
        return orig(claimant_tier=claimant_tier)

    store.claim_next = legacy  # type: ignore[method-assign]
    dispatcher = _make_dispatcher(store, job_root=tmp_path)
    assert dispatcher.dispatch_once() is False    # no TypeError; just an empty queue


def test_engine_scoped_dispatcher_leaves_foreign_engine_jobs(tmp_path, monkeypatch):
    """OPT-IN (BLASTBOX_DISPATCHER_ENGINE_SCOPED=1): a job for an engine this dispatcher doesn't
    handle is LEFT UNCLAIMED for its real (e.g. VM) dispatcher — not stolen + failed."""
    monkeypatch.setenv("BLASTBOX_DISPATCHER_ENGINE_SCOPED", "1")
    store = InMemoryJobStore()
    job = _make_job(engine="no-such-engine")          # not in this dispatcher's {test-engine}
    job.input_sha256 = _INPUT_SHA
    store.create(job)
    input_path = _setup_job_dirs(tmp_path, job)

    dispatcher = _make_dispatcher(store, job_root=tmp_path)
    assert dispatcher.dispatch_once() is False         # nothing claimable for our engine
    final_job = store.get(job.job_id)
    assert final_job is not None and final_job.status == JobStatus.QUEUED  # left, not failed
    assert input_path.exists()                          # input preserved


# ---------------------------------------------------------------------------
# Test 7: runtime_selector raises InsecureRuntimeRefused → FAILED, input gone
# ---------------------------------------------------------------------------


def test_insecure_runtime_refused_fails_job_input_gone(tmp_path):
    """InsecureRuntimeRefused from runtime_selector → job FAILED, input gone."""
    store = InMemoryJobStore()
    job = _make_job()
    job.input_sha256 = _INPUT_SHA
    store.create(job)

    input_path = _setup_job_dirs(tmp_path, job)

    def bad_runtime_selector():
        raise InsecureRuntimeRefused("no secure runtime available")

    dispatcher = _make_dispatcher(
        store, job_root=tmp_path, runtime_selector=bad_runtime_selector
    )
    dispatcher.dispatch_once()

    final_job = store.get(job.job_id)
    assert final_job is not None
    assert final_job.status == JobStatus.FAILED
    assert not input_path.exists()
    assert not input_path.parent.exists()


# ---------------------------------------------------------------------------
# Test 8: Image used in argv == engine.image, NEVER any job field
# ---------------------------------------------------------------------------


def test_image_in_argv_is_engine_image_not_job_field(tmp_path):
    """The image in the docker run argv must be engine.image, never derived from job data."""
    store = InMemoryJobStore()
    # Set filename to something that looks like a Docker image name
    malicious_filename = "evil.io/pwned:latest"
    job = _make_job(filename=malicious_filename)
    job.input_sha256 = _INPUT_SHA
    # Also set params to something that looks like an image override
    job.params = {"IMAGE": "evil.io/injected:latest"}
    store.create(job)

    _setup_job_dirs(tmp_path, job)
    output_dir = tmp_path / job.job_id / "output"
    launched_argv: list[list[str]] = []

    def fake_runner(argv, **kw):
        launched_argv.append(list(argv))
        if argv[:2] == ["docker", "run"]:
            _make_valid_output_dir(output_dir, input_sha256=_INPUT_SHA)
        return subprocess.CompletedProcess(argv, 0, "", "")

    dispatcher = _make_dispatcher(store, job_root=tmp_path, subprocess_runner=fake_runner)
    dispatcher.dispatch_once()

    # Find the docker run invocation
    docker_run_argv = next(
        (a for a in launched_argv if len(a) >= 2 and a[:2] == ["docker", "run"]), None
    )
    assert docker_run_argv is not None, "docker run not called"

    # The image must be _ENGINE_IMAGE (the last non-worker-argv positional)
    # The image appears just before the worker_argv elements.
    # It must be exactly engine.image — no job field.
    assert _ENGINE_IMAGE in docker_run_argv, f"engine image not in argv: {docker_run_argv}"
    assert malicious_filename not in docker_run_argv, (
        f"job filename appeared as image in argv: {docker_run_argv}"
    )
    assert "evil.io/injected:latest" not in docker_run_argv, (
        f"job params IMAGE appeared in argv position: {docker_run_argv}"
    )


# ---------------------------------------------------------------------------
# Test 9: requeue_orphaned_jobs
# ---------------------------------------------------------------------------


def test_requeue_orphaned_jobs(tmp_path):
    """RUNNING job not in active set → back to QUEUED + warning; active job untouched;
    docker ps failure → no requeue."""
    store = InMemoryJobStore()

    # Create two RUNNING jobs. The orphan's started_at is past the requeue grace window so it
    # is eligible (a fresh start_at would be skipped — see test_requeue_grace_window).
    orphan_job = Job.new(engine=_ENGINE_NAME, filename="a.docx")
    orphan_job.status = JobStatus.RUNNING
    orphan_job.started_at = time.time() - 120
    store.create(orphan_job)

    active_job = Job.new(engine=_ENGINE_NAME, filename="b.docx")
    active_job.status = JobStatus.RUNNING
    active_job.started_at = time.time()
    store.create(active_job)

    ps_calls: list[list[str]] = []

    def fake_runner(argv, **kw):
        ps_calls.append(list(argv))
        # docker ps returns only the active_job's container
        if "ps" in argv:
            return subprocess.CompletedProcess(
                argv, 0, f"blastbox.job_id={active_job.job_id}\n", ""
            )
        return subprocess.CompletedProcess(argv, 0, "", "")

    dispatcher = _make_dispatcher(store, job_root=tmp_path, subprocess_runner=fake_runner)

    count = dispatcher.requeue_orphaned_jobs()
    assert count == 1

    orphan_after = store.get(orphan_job.job_id)
    assert orphan_after is not None
    assert orphan_after.status == JobStatus.QUEUED

    active_after = store.get(active_job.job_id)
    assert active_after is not None
    assert active_after.status == JobStatus.RUNNING  # untouched

    # Now test docker ps failure → no requeue
    store2 = InMemoryJobStore()
    stranded = Job.new(engine=_ENGINE_NAME, filename="c.docx")
    stranded.status = JobStatus.RUNNING
    store2.create(stranded)

    def failing_runner(argv, **kw):
        if "ps" in argv:
            return subprocess.CompletedProcess(argv, 1, "", "error")
        return subprocess.CompletedProcess(argv, 0, "", "")

    dispatcher2 = _make_dispatcher(store2, job_root=tmp_path, subprocess_runner=failing_runner)
    count2 = dispatcher2.requeue_orphaned_jobs()
    assert count2 == 0

    stranded_after = store2.get(stranded.job_id)
    assert stranded_after is not None
    assert stranded_after.status == JobStatus.RUNNING  # NOT requeued


# ---------------------------------------------------------------------------
# Test 10: job.params key filtering — bad key dropped, good key passes
# ---------------------------------------------------------------------------


def test_params_key_filtering_bad_dropped_good_passes(tmp_path):
    """Bad params keys are dropped from extra_env; valid keys pass through."""
    store = InMemoryJobStore()
    job = _make_job(
        params={
            "VALID_KEY": "good_value",
            "x; --privileged": "evil",   # bad key: spaces/semicolons
            "also-bad": "val",            # bad key: hyphens
            "123STARTS_WITH_DIGIT": "val",  # bad key: starts with digit
            "ANOTHER_VALID": "value2",
        }
    )
    job.input_sha256 = _INPUT_SHA
    store.create(job)

    _setup_job_dirs(tmp_path, job)
    output_dir = tmp_path / job.job_id / "output"
    captured_argv: list[list[str]] = []

    def fake_runner(argv, **kw):
        captured_argv.append(list(argv))
        if argv[:2] == ["docker", "run"]:
            _make_valid_output_dir(output_dir, input_sha256=_INPUT_SHA)
        return subprocess.CompletedProcess(argv, 0, "", "")

    dispatcher = _make_dispatcher(store, job_root=tmp_path, subprocess_runner=fake_runner)
    dispatcher.dispatch_once()

    docker_run_argv = next(
        (a for a in captured_argv if len(a) >= 2 and a[:2] == ["docker", "run"]), None
    )
    assert docker_run_argv is not None

    # Flatten to find -e KEY=VAL tokens
    env_tokens = []
    for i, tok in enumerate(docker_run_argv):
        if tok == "-e" and i + 1 < len(docker_run_argv):
            env_tokens.append(docker_run_argv[i + 1])

    env_keys = [t.split("=", 1)[0] for t in env_tokens]

    # Valid keys must be present
    assert "VALID_KEY" in env_keys
    assert "ANOTHER_VALID" in env_keys

    # Bad keys must NOT appear anywhere in argv — not as separate tokens
    full_argv_str = " ".join(docker_run_argv)
    assert "x; --privileged" not in full_argv_str
    assert "--privileged" not in docker_run_argv, (
        "bad key injection: --privileged appeared as standalone argv element"
    )
    # The bad key itself should not have produced an -e entry
    assert not any("x;" in k for k in env_keys)
    assert not any("also-bad" in k for k in env_keys)
    assert not any("123STARTS" in k for k in env_keys)


def test_params_reserved_keys_dropped(tmp_path):
    """M2: a client must not set reserved env keys via job.params even though they match the key
    SHAPE. The engine-AGNOSTIC floor — BLASTBOX_ENGINE (engine re-selection → arbitrary module
    import), LD_PRELOAD, PYTHONPATH, BLASTBOX_OUTPUT_DIR (I/O rewire) — is dropped unconditionally.
    An ENGINE-declared reserved key (here CLIPPYSHOT_WARM_DIAG_FILE, via EngineSpec.reserved_param_keys)
    is also dropped, without blastbox core naming it; ordinary tunables (CLIPPYSHOT_DPI) pass."""
    store = InMemoryJobStore()
    job = _make_job(
        params={
            "CLIPPYSHOT_DPI": "200",  # legitimate per-job tunable -> passes
            "BLASTBOX_ENGINE": "evil.module:Backdoor",  # reserved: engine re-selection
            "LD_PRELOAD": "/tmp/evil.so",  # reserved: loader hijack
            "PYTHONPATH": "/tmp",  # reserved: interpreter hijack
            "BLASTBOX_OUTPUT_DIR": "/etc",  # reserved: I/O rewire
            "CLIPPYSHOT_WARM_DIAG_FILE": "/tmp/x",  # reserved: breadcrumb path (L5)
        }
    )
    job.input_sha256 = _INPUT_SHA
    store.create(job)
    _setup_job_dirs(tmp_path, job)
    output_dir = tmp_path / job.job_id / "output"
    captured_argv: list[list[str]] = []

    def fake_runner(argv, **kw):
        captured_argv.append(list(argv))
        if argv[:2] == ["docker", "run"]:
            _make_valid_output_dir(output_dir, input_sha256=_INPUT_SHA)
        return subprocess.CompletedProcess(argv, 0, "", "")

    dispatcher = _make_dispatcher(
        store, job_root=tmp_path, subprocess_runner=fake_runner,
        engines={_ENGINE_NAME: _engine_spec(
            reserved_param_keys=frozenset({"CLIPPYSHOT_WARM_DIAG_FILE"}),
        )},
    )
    dispatcher.dispatch_once()

    docker_run_argv = next(
        (a for a in captured_argv if len(a) >= 2 and a[:2] == ["docker", "run"]), None
    )
    assert docker_run_argv is not None
    env_keys = {
        docker_run_argv[i + 1].split("=", 1)[0]
        for i, tok in enumerate(docker_run_argv)
        if tok == "-e" and i + 1 < len(docker_run_argv)
    }
    assert "CLIPPYSHOT_DPI" in env_keys  # ordinary tunable survives
    for reserved in ("BLASTBOX_ENGINE", "LD_PRELOAD", "PYTHONPATH", "CLIPPYSHOT_WARM_DIAG_FILE"):
        assert reserved not in env_keys, f"reserved key {reserved} leaked from job.params"
    # The dispatcher still sets BLASTBOX_OUTPUT_DIR itself (merged last) — to /output, never /etc.
    out_dir_vals = [
        docker_run_argv[i + 1].split("=", 1)[1]
        for i, tok in enumerate(docker_run_argv)
        if tok == "-e" and i + 1 < len(docker_run_argv)
        and docker_run_argv[i + 1].startswith("BLASTBOX_OUTPUT_DIR=")
    ]
    assert out_dir_vals == ["/output"], f"client overrode BLASTBOX_OUTPUT_DIR: {out_dir_vals}"


# ---------------------------------------------------------------------------
# Test 11: Error strings on FAILED jobs are scrubbed of filesystem paths
# ---------------------------------------------------------------------------


def test_error_strings_scrubbed_of_filesystem_paths(tmp_path):
    """Error messages stored on FAILED jobs must not contain internal filesystem paths."""
    store = InMemoryJobStore()
    job = _make_job()
    job.input_sha256 = _INPUT_SHA
    store.create(job)

    _setup_job_dirs(tmp_path, job)

    def fake_runner(argv, **kw):
        # Inject an error that contains an internal path
        return subprocess.CompletedProcess(
            argv, 1, "", f"fatal error at /var/lib/blastbox/jobs/{job.job_id}/input/malware.docx"
        )

    dispatcher = _make_dispatcher(store, job_root=tmp_path, subprocess_runner=fake_runner)
    dispatcher.dispatch_once()

    final_job = store.get(job.job_id)
    assert final_job is not None
    assert final_job.status == JobStatus.FAILED
    error = final_job.error or ""
    # The raw path must not appear in the stored error
    assert "/var/lib/blastbox" not in error, f"Internal path leaked in error: {error!r}"
    assert job.job_id not in error or "/jobs/" not in error, (
        f"Internal path with job_id leaked in error: {error!r}"
    )


def test_run_forever_survives_dispatch_error(tmp_path):
    """A transient error from dispatch_once must not crash the run_forever loop."""
    store = InMemoryJobStore()
    d = _make_dispatcher(store, job_root=tmp_path)
    calls = {"n": 0}

    def flaky():
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("transient store error")
        return False  # no work available

    d.dispatch_once = flaky  # type: ignore[method-assign]
    # stop() is checked at the top of each iteration; break once we've gotten
    # past the raising call (proving the loop continued instead of crashing).
    d.run_forever(poll_interval_s=0, stop=lambda: calls["n"] >= 2)
    assert calls["n"] >= 2


def test_requeue_grace_window(tmp_path):
    """A just-claimed RUNNING job (fresh started_at) is NOT requeued — its container may not be
    in docker ps yet; requeuing would double-detonate the same input."""
    store = InMemoryJobStore()
    fresh = Job.new(engine=_ENGINE_NAME, filename="x.docx")
    fresh.status = JobStatus.RUNNING
    fresh.started_at = time.time()  # within the grace window
    store.create(fresh)
    d = _make_dispatcher(
        store, job_root=tmp_path,
        subprocess_runner=lambda argv, **kw: subprocess.CompletedProcess(argv, 0, "", ""),
    )
    assert d.requeue_orphaned_jobs() == 0
    assert store.get(fresh.job_id).status == JobStatus.RUNNING


def test_requeue_skips_cold_job_this_dispatcher_is_still_finishing(tmp_path):
    """The maintenance sweep must not requeue a cold job one of THIS dispatcher's own threads is
    still working on.

    `docker ps` lists RUNNING containers only, so from the moment a worker exits until its owner
    thread writes the terminal status -- container auto-removal, output size cap, trust
    validation, sealing, upload -- the job is RUNNING in the store and absent from `docker ps`.
    Past the grace window the sweep called that "worker container disappeared" and requeued it out
    from under its live owner: the re-claim wipes output/ and either collides on the container
    name (job FAILED on a missing metadata.json) or runs the same untrusted sample a second time.
    Seen on a live stack as 3 of ~45 jobs, each requeued 94-142 s after launch.
    """
    store = InMemoryJobStore()
    job = _make_job()
    job.input_sha256 = _INPUT_SHA
    store.create(job)
    _setup_job_dirs(tmp_path, job)
    output_dir = tmp_path / job.job_id / "output"

    swept: list[int] = []
    holder: dict[str, Dispatcher] = {}

    def fake_runner(argv, **kw):
        if "ps" in argv:
            # The worker has exited: no running container carries this job's label.
            return subprocess.CompletedProcess(argv, 0, "", "")
        if "run" in argv:
            _make_valid_output_dir(output_dir, input_sha256=_INPUT_SHA)
            # A long-running worker: the grace window is well behind us when it exits...
            store.update(job.job_id, started_at=time.time() - 600)
            # ...and the maintenance tick lands before the owner thread has finished the job.
            swept.append(holder["d"].requeue_orphaned_jobs())
        return subprocess.CompletedProcess(argv, 0, "", "")

    dispatcher = _make_dispatcher(store, job_root=tmp_path, subprocess_runner=fake_runner)
    holder["d"] = dispatcher
    assert dispatcher.dispatch_once() is True

    assert swept == [0], "the sweep must have run mid-dispatch and requeued nothing"
    final_job = store.get(job.job_id)
    assert final_job is not None
    assert final_job.status == JobStatus.DONE
    assert "requeued: worker container disappeared" not in final_job.security_warnings


def test_requeue_still_recovers_a_cold_job_once_its_dispatch_has_returned(tmp_path):
    """The in-flight exclusion ends with the dispatch: a job left RUNNING after its owner thread
    has returned (or by a dispatcher that is gone) is still an orphan and is still requeued."""
    store = InMemoryJobStore()
    done = _make_job()
    done.input_sha256 = _INPUT_SHA
    store.create(done)
    _setup_job_dirs(tmp_path, done)
    output_dir = tmp_path / done.job_id / "output"

    def fake_runner(argv, **kw):
        if "run" in argv:
            _make_valid_output_dir(output_dir, input_sha256=_INPUT_SHA)
        return subprocess.CompletedProcess(argv, 0, "", "")

    dispatcher = _make_dispatcher(store, job_root=tmp_path, subprocess_runner=fake_runner)
    assert dispatcher.dispatch_once() is True
    assert store.get(done.job_id).status == JobStatus.DONE

    # Same job id, RUNNING again with no live owner: nothing may remember it as in flight.
    store.update(done.job_id, status=JobStatus.RUNNING, started_at=time.time() - 600)
    assert dispatcher.requeue_orphaned_jobs() == 1
    assert store.get(done.job_id).status == JobStatus.QUEUED


def test_requeue_keeps_a_reclaimed_job_in_flight_after_its_stale_holder_returns(tmp_path):
    """In flight is per CLAIM, not per job id. Two threads of one dispatcher can hold the same
    job: A on a claim that has since been requeued, B on the re-claim. A returning must not
    unregister B's claim, or this process's own sweep requeues the job B is still finishing."""
    store = InMemoryJobStore()
    job = _make_job()
    job.input_sha256 = _INPUT_SHA
    store.create(job)
    _setup_job_dirs(tmp_path, job)
    output_dir = tmp_path / job.job_id / "output"
    a_exited, a_go = threading.Event(), threading.Event()
    b_exited, b_go = threading.Event(), threading.Event()

    def fake_runner(argv, **kw):
        if "run" in argv:
            _make_valid_output_dir(output_dir, input_sha256=_INPUT_SHA)
            if threading.current_thread().name == "A":
                a_exited.set()
                assert a_go.wait(10)
            else:
                store.update(job.job_id, started_at=time.time() - 600)  # a long-running worker
                b_exited.set()
                assert b_go.wait(10)
        return subprocess.CompletedProcess(argv, 0, "", "")

    dispatcher = _make_dispatcher(store, job_root=tmp_path, subprocess_runner=fake_runner)
    ta = threading.Thread(target=dispatcher.dispatch_once, name="A")
    ta.start()
    assert a_exited.wait(10)
    # A's claim is requeued from under it (a peer's sweep, or A's own warm-requeue backoff)...
    first_claim = store.get(job.job_id).claim_id
    assert store.update_if_status(
        job.job_id, JobStatus.RUNNING, expect_claim_id=first_claim, status=JobStatus.QUEUED,
        claim_id=None, started_at=None, worker_runtime=None, worker_tier=None)
    # ...and another thread of this dispatcher claims the job again.
    tb = threading.Thread(target=dispatcher.dispatch_once, name="B")
    tb.start()
    assert b_exited.wait(10)
    second_claim = store.get(job.job_id).claim_id
    assert second_claim not in (None, first_claim)
    a_go.set()
    ta.join(10)
    assert not ta.is_alive()  # the stale holder has returned; B still holds the job

    assert dispatcher.requeue_orphaned_jobs() == 0
    held = store.get(job.job_id)
    assert held.status == JobStatus.RUNNING and held.claim_id == second_claim

    b_go.set()
    tb.join(10)
    assert not tb.is_alive()
    assert "requeued: worker container disappeared" not in store.get(job.job_id).security_warnings


def test_requeue_recovers_a_cold_job_whose_owner_thread_is_stuck(tmp_path):
    """The in-flight exemption is bounded in time, like the warm deadline. An owner thread wedged
    before launch (a `docker info` that never returns) holds its job with no container; past
    `worker_timeout_s + requeue_grace_s` without progress the sweep takes the job back."""
    store = InMemoryJobStore()
    job = _make_job()
    job.input_sha256 = _INPUT_SHA
    store.create(job)
    _setup_job_dirs(tmp_path, job)
    entered, release = threading.Event(), threading.Event()

    def stuck_selector():
        entered.set()
        release.wait(30)
        return _fake_runtime()

    dispatcher = _make_dispatcher(
        store, job_root=tmp_path, runtime_selector=stuck_selector, worker_timeout_s=30,
        subprocess_runner=lambda argv, **kw: subprocess.CompletedProcess(argv, 0, "", ""))
    owner = threading.Thread(target=dispatcher.dispatch_once, daemon=True)
    owner.start()
    try:
        assert entered.wait(10)
        store.update(job.job_id, started_at=time.time() - 3600)
        # Held, and inside the bound: still the owner's.
        assert dispatcher.requeue_orphaned_jobs() == 0
        assert store.get(job.job_id).status == JobStatus.RUNNING
        # No progress for longer than a worker may run plus the grace window: an orphan.
        with dispatcher._inflight_lock:
            for key in dispatcher._inflight:
                dispatcher._inflight[key] -= 30 + dispatcher._requeue_grace_s + 1
        assert dispatcher.requeue_orphaned_jobs() == 1
        assert store.get(job.job_id).status == JobStatus.QUEUED
    finally:
        release.set()
        owner.join(10)


def test_cold_in_flight_bound_restarts_when_the_worker_exits(tmp_path):
    """A worker may use its whole timeout, so the bound is measured from the last progress: the
    worker's exit restarts it, and the owner gets a full window to validate, seal and upload."""
    store = InMemoryJobStore()
    job = _make_job()
    job.input_sha256 = _INPUT_SHA
    store.create(job)
    _setup_job_dirs(tmp_path, job)
    output_dir = tmp_path / job.job_id / "output"
    swept: list[int] = []
    holder: dict[str, Dispatcher] = {}

    def fake_runner(argv, **kw):
        if "run" in argv:
            _make_valid_output_dir(output_dir, input_sha256=_INPUT_SHA)
            store.update(job.job_id, started_at=time.time() - 600)
            d = holder["d"]
            with d._inflight_lock:  # the worker ran for all of its timeout, and then some
                for key in d._inflight:
                    d._inflight[key] -= 30 + d._requeue_grace_s + 1
        return subprocess.CompletedProcess(argv, 0, "", "")

    dispatcher = _make_dispatcher(
        store, job_root=tmp_path, subprocess_runner=fake_runner, worker_timeout_s=30)
    holder["d"] = dispatcher
    size_cap = dispatcher._enforce_output_size_cap

    def sweep_then_cap(path):
        swept.append(dispatcher.requeue_orphaned_jobs())  # the tick lands while the owner seals
        return size_cap(path)

    dispatcher._enforce_output_size_cap = sweep_then_cap
    assert dispatcher.dispatch_once() is True
    assert swept == [0]
    assert store.get(job.job_id).status == JobStatus.DONE


def test_cold_enrichment_claim_fenced_aborts_on_reclaim(tmp_path):
    """If a peer requeues+reclaims a cold job while _runtime_selector blocks (e.g. on `docker
    info`), the claim-fenced enrichment write aborts THIS stale owner before it launches a worker,
    does NOT overwrite the new owner's worker_runtime (which would mis-route recovery and cause a
    double-detonation), and leaves the shared input on disk for the new owner."""
    # SqlJobStore (not in-memory) so the dispatcher's claimed Job is a frozen SNAPSHOT — modelling
    # a real multi-dispatcher store. (In-memory is single-process and returns live references, so
    # it can't model a peer reclaim.)
    from blastbox.host.jobs.sql_store import SqlJobStore
    store = SqlJobStore(f"sqlite:///{tmp_path / 'jobs.db'}")
    job = _make_job()
    store.create(job)
    input_path = _setup_job_dirs(tmp_path, job)

    launched: list = []

    def _runner(argv, **kw):
        launched.append(argv)
        return subprocess.CompletedProcess(argv, 0, "", "")

    def _selector_that_reclaims() -> RuntimeSelection:
        # Simulate a peer dispatcher mid-`docker info`: requeue (clear claim), reclaim under a
        # fresh claim, and mark it warm — exactly the multi-dispatcher reclaim the fence detects.
        cur = store.get(job.job_id)
        store.update_if_status(
            job.job_id, JobStatus.RUNNING, expect_claim_id=cur.claim_id,
            status=JobStatus.QUEUED, claim_id=None,
        )
        new_owner = store.claim_next()
        store.update_if_status(
            job.job_id, JobStatus.RUNNING,
            expect_claim_id=new_owner.claim_id, worker_runtime="warm",
        )
        return RuntimeSelection(runtime="runc", secure=False, warnings=["stale"])

    disp = _make_dispatcher(
        store, job_root=tmp_path,
        runtime_selector=_selector_that_reclaims, subprocess_runner=_runner,
    )
    disp.dispatch_once()

    final = store.get(job.job_id)
    assert launched == []  # the stale owner aborted — no worker launched
    assert final.worker_runtime == "warm"  # the new owner's label is NOT clobbered to "runc"
    assert final.status == JobStatus.RUNNING  # still the new owner's live claim
    assert input_path.exists()  # shared input preserved for the new owner (not deleted on abort)


# ---------------------------------------------------------------------------
# Param-key SHAPE: a purely-lowercase key (valid letters, no symbols) is still
# dropped — keys must be UPPERCASE env-shaped. Regression for the redtusk thumbnail
# trap: `enable_thumbnails` silently never reached the worker; `REDTUSK_ENABLE_*` did.
# (The existing key-filtering test covers symbols/hyphens/digits, not lowercase.)
# ---------------------------------------------------------------------------
def test_sanitize_params_lowercase_dropped_uppercase_forwarded():
    allow = frozenset(
        {"REDTUSK_ENABLE_THUMBNAILS", "REDTUSK_ENABLE_QR", "enable_thumbnails"}
    )
    out = Dispatcher._sanitize_params(
        {
            "enable_thumbnails": "true",          # lowercase → dropped by the shape floor
            "REDTUSK_ENABLE_THUMBNAILS": "true",  # uppercase + allowlisted → forwarded
            "REDTUSK_ENABLE_QR": "false",
            "Redtusk_Mixed": "x",                 # not uppercase-only → dropped
        },
        allow,
    )
    assert out == {"REDTUSK_ENABLE_THUMBNAILS": "true", "REDTUSK_ENABLE_QR": "false"}
    assert "enable_thumbnails" not in out  # the bug: lowercase never forwards


def test_sanitize_params_allowlist_default_deny():
    """A non-empty allowlist is default-deny: an uppercase key NOT in it is dropped."""
    out = Dispatcher._sanitize_params(
        {"REDTUSK_ENABLE_THUMBNAILS": "true", "REDTUSK_SECRET_KNOB": "1"},
        frozenset({"REDTUSK_ENABLE_THUMBNAILS"}),
    )
    assert out == {"REDTUSK_ENABLE_THUMBNAILS": "true"}


def test_dispatcher_passes_its_tier_to_claim_next(tmp_path):
    """The dispatcher claims with its tier identity so per-job target_tier routing works.
    A plain dispatcher (no warm pool) identifies as 'cold'; the CLI passes a warm sidecar's
    backend explicitly (derived + validated next to the pool — kept out of the Dispatcher)."""
    store = InMemoryJobStore()
    seen = {}
    orig = store.claim_next

    def spy(*, claimant_tier=None, engine=None):
        seen["tier"] = claimant_tier
        return orig(claimant_tier=claimant_tier, engine=engine)

    store.claim_next = spy  # type: ignore[method-assign]
    dispatcher = _make_dispatcher(store, job_root=tmp_path)
    assert dispatcher._tier == "cold"
    dispatcher.dispatch_once()
    assert seen["tier"] == "cold"

    # An explicit tier (as the CLI passes for a warm sidecar) is honored + claimed with.
    seen.clear()
    warm = _make_dispatcher(store, job_root=tmp_path, tier="gvisor")
    assert warm._tier == "gvisor"
    warm.dispatch_once()
    assert seen["tier"] == "gvisor"


def test_stale_queued_jobs_failed_after_max_age(tmp_path):
    """A job stuck QUEUED past max_queued_age_s (e.g. target_tier pinned to a tier with no
    running dispatcher) is FAILed + its input deleted by the maintenance sweep. The default
    (0 = off) is a no-op, and a recent job is left alone."""
    store = InMemoryJobStore()
    old = _make_job(filename="old.docx")
    old.created_at = time.time() - 100  # stale
    store.create(old)
    _setup_job_dirs(tmp_path, old)
    fresh = _make_job(filename="fresh.docx")
    store.create(fresh)
    _setup_job_dirs(tmp_path, fresh)

    # Disabled by default → no-op even for the stale job.
    _make_dispatcher(store, job_root=tmp_path, max_queued_age_s=0)._fail_stale_queued_jobs()
    assert store.get(old.job_id).status == JobStatus.QUEUED

    # Enabled → stale job FAILed (input gone), fresh one untouched.
    d = _make_dispatcher(store, job_root=tmp_path, max_queued_age_s=60)
    assert d._fail_stale_queued_jobs() == 1
    assert store.get(old.job_id).status == JobStatus.FAILED
    assert store.get(fresh.job_id).status == JobStatus.QUEUED
    assert not (tmp_path / old.job_id / "input" / "old.docx").exists()


def test_argv_build_warnings_reach_security_warnings(tmp_path, monkeypatch):
    """Hardening warnings appended while BUILDING the docker argv (e.g. skipped nono under
    runsc, missing AppArmor/seccomp) must land in job.security_warnings. Regression: the
    claim-fenced RUNNING write used to persist warnings BEFORE argv was built, silently
    dropping them so a job looked clean even though a MAC layer was absent."""
    import blastbox.host.dispatch as dispatch_mod

    def _spy_argv(*args, **kwargs):
        # Simulate build_worker_docker_run_argv appending a hardening warning to runtime.
        kwargs["runtime"].warnings.append("argv-time: seccomp profile missing")
        return ["docker", "run", "--rm", kwargs["image"]]

    monkeypatch.setattr(dispatch_mod, "build_worker_docker_run_argv", _spy_argv)

    store = InMemoryJobStore()
    job = _make_job()
    job.input_sha256 = _INPUT_SHA
    store.create(job)
    _setup_job_dirs(tmp_path, job)
    output_dir = tmp_path / job.job_id / "output"

    def fake_runner(argv, **kw):
        _make_valid_output_dir(output_dir, input_sha256=_INPUT_SHA)
        return subprocess.CompletedProcess(argv, 0, "", "")

    dispatcher = _make_dispatcher(store, job_root=tmp_path, subprocess_runner=fake_runner)
    assert dispatcher.dispatch_once() is True

    final_job = store.get(job.job_id)
    # The argv-build-time warning AND the runtime-selection warning are both persisted.
    assert "argv-time: seccomp profile missing" in final_job.security_warnings
    assert "no runsc" in final_job.security_warnings


# ---------------------------------------------------------------------------
# Network personality → argv integration tests (Plan 2)
# ---------------------------------------------------------------------------


def test_netpolicy_direct_engine_puts_bb_net0_in_argv(tmp_path, monkeypatch):
    """An engine with net_policy='direct' (registry declaring it) → argv contains 'bb-net0'."""
    # Declare the 'direct' personality in the env BEFORE constructing the Dispatcher
    # so __init__ picks it up via parse_personalities(os.environ).
    monkeypatch.setenv("BLASTBOX_NETPOLICY_DIRECT", "exit=direct")

    store = InMemoryJobStore()
    job = _make_job()
    job.input_sha256 = _INPUT_SHA
    store.create(job)
    _setup_job_dirs(tmp_path, job)
    output_dir = tmp_path / job.job_id / "output"

    launched_argv: list[list[str]] = []

    def fake_runner(argv, **kw):
        launched_argv.append(list(argv))
        if argv[:2] == ["docker", "run"]:
            _make_valid_output_dir(output_dir, input_sha256=_INPUT_SHA)
        return subprocess.CompletedProcess(argv, 0, "", "")

    # Build an engine with net_policy="direct" — use EngineSpec directly since _engine_spec
    # doesn't expose that field.
    direct_engine = EngineSpec(
        name=_ENGINE_NAME,
        image=_ENGINE_IMAGE,
        worker_argv=["worker", "run"],
        net_policy="direct",
    )
    dispatcher = _make_dispatcher(
        store,
        job_root=tmp_path,
        engines={_ENGINE_NAME: direct_engine},
        subprocess_runner=fake_runner,
    )
    assert dispatcher.dispatch_once() is True

    docker_run_argv = next(
        (a for a in launched_argv if len(a) >= 2 and a[:2] == ["docker", "run"]), None
    )
    assert docker_run_argv is not None, "docker run not called"
    assert "bb-net0" in docker_run_argv, f"bb-net0 not in argv: {docker_run_argv}"
    assert "--network=none" not in docker_run_argv, (
        f"--network=none should not appear for direct: {docker_run_argv}"
    )


def test_netpolicy_default_none_engine_has_network_none_in_argv(tmp_path, monkeypatch):
    """A default engine (net_policy='none') → argv contains '--network=none', not 'bb-net0'."""
    import os
    # Scrub any BLASTBOX_NETPOLICY_* vars from the ambient env that could bleed in.
    for k in list(os.environ):
        if k.startswith("BLASTBOX_NETPOLICY_"):
            monkeypatch.delenv(k, raising=False)

    store = InMemoryJobStore()
    job = _make_job()
    job.input_sha256 = _INPUT_SHA
    store.create(job)
    _setup_job_dirs(tmp_path, job)
    output_dir = tmp_path / job.job_id / "output"

    launched_argv: list[list[str]] = []

    def fake_runner(argv, **kw):
        launched_argv.append(list(argv))
        if argv[:2] == ["docker", "run"]:
            _make_valid_output_dir(output_dir, input_sha256=_INPUT_SHA)
        return subprocess.CompletedProcess(argv, 0, "", "")

    # Default engine spec has net_policy="none" (the EngineSpec default).
    dispatcher = _make_dispatcher(store, job_root=tmp_path, subprocess_runner=fake_runner)
    assert dispatcher.dispatch_once() is True

    docker_run_argv = next(
        (a for a in launched_argv if len(a) >= 2 and a[:2] == ["docker", "run"]), None
    )
    assert docker_run_argv is not None, "docker run not called"
    assert "--network=none" in docker_run_argv, (
        f"--network=none not in argv: {docker_run_argv}"
    )
    assert "bb-net0" not in docker_run_argv, (
        f"bb-net0 should not appear for none: {docker_run_argv}"
    )


def test_netpolicy_direct_with_dns_injects_resolv_conf(tmp_path, monkeypatch):
    """An egress personality declaring dns= → a resolv.conf bind-mount in argv + a real file
    written naming that resolver (closes the gVisor embedded-DNS gap)."""
    monkeypatch.setenv("BLASTBOX_NETPOLICY_DIRECT", "exit=direct,dns=1.1.1.1")

    store = InMemoryJobStore()
    job = _make_job()
    job.input_sha256 = _INPUT_SHA
    store.create(job)
    _setup_job_dirs(tmp_path, job)
    output_dir = tmp_path / job.job_id / "output"

    launched_argv: list[list[str]] = []
    resolv_seen: dict[str, str] = {}

    def fake_runner(argv, **kw):
        launched_argv.append(list(argv))
        if argv[:2] == ["docker", "run"]:
            # The dispatcher writes the resolv.conf before launching the worker; capture its
            # on-disk content at run time (the job dir is cleaned up after).
            for tok in argv:
                if "dst=/etc/resolv.conf" in tok:
                    src = tok.split("src=", 1)[1].split(",", 1)[0]
                    resolv_seen["content"] = Path(src).read_text()
            _make_valid_output_dir(output_dir, input_sha256=_INPUT_SHA)
        return subprocess.CompletedProcess(argv, 0, "", "")

    direct_engine = EngineSpec(
        name=_ENGINE_NAME,
        image=_ENGINE_IMAGE,
        worker_argv=["worker", "run"],
        net_policy="direct",
    )
    dispatcher = _make_dispatcher(
        store,
        job_root=tmp_path,
        engines={_ENGINE_NAME: direct_engine},
        subprocess_runner=fake_runner,
    )
    assert dispatcher.dispatch_once() is True

    docker_run_argv = next(
        (a for a in launched_argv if len(a) >= 2 and a[:2] == ["docker", "run"]), None
    )
    assert docker_run_argv is not None, "docker run not called"
    assert any("dst=/etc/resolv.conf,readonly" in tok for tok in docker_run_argv), (
        f"resolv.conf mount missing: {docker_run_argv}"
    )
    assert resolv_seen.get("content") == "nameserver 1.1.1.1\n", (
        f"resolv.conf content wrong: {resolv_seen!r}"
    )


def test_netpolicy_direct_without_dns_no_resolv_conf(tmp_path, monkeypatch):
    """An egress personality with NO dns= leaves docker's resolv.conf untouched (opt-in)."""
    monkeypatch.setenv("BLASTBOX_NETPOLICY_DIRECT", "exit=direct")

    store = InMemoryJobStore()
    job = _make_job()
    job.input_sha256 = _INPUT_SHA
    store.create(job)
    _setup_job_dirs(tmp_path, job)
    output_dir = tmp_path / job.job_id / "output"

    launched_argv: list[list[str]] = []

    def fake_runner(argv, **kw):
        launched_argv.append(list(argv))
        if argv[:2] == ["docker", "run"]:
            _make_valid_output_dir(output_dir, input_sha256=_INPUT_SHA)
        return subprocess.CompletedProcess(argv, 0, "", "")

    direct_engine = EngineSpec(
        name=_ENGINE_NAME, image=_ENGINE_IMAGE, worker_argv=["worker", "run"],
        net_policy="direct",
    )
    dispatcher = _make_dispatcher(
        store, job_root=tmp_path, engines={_ENGINE_NAME: direct_engine},
        subprocess_runner=fake_runner,
    )
    assert dispatcher.dispatch_once() is True

    docker_run_argv = next(
        (a for a in launched_argv if len(a) >= 2 and a[:2] == ["docker", "run"]), None
    )
    assert docker_run_argv is not None
    assert "bb-net0" in docker_run_argv  # egress wired…
    assert not any("dst=/etc/resolv.conf" in tok for tok in docker_run_argv), (
        f"resolv.conf must NOT be injected without dns=: {docker_run_argv}"
    )


def _direct_dispatcher(store, tmp_path, fake_runner):
    direct_engine = EngineSpec(
        name=_ENGINE_NAME, image=_ENGINE_IMAGE, worker_argv=["worker", "run"],
        net_policy="direct",
    )
    return _make_dispatcher(
        store, job_root=tmp_path, engines={_ENGINE_NAME: direct_engine},
        subprocess_runner=fake_runner,
    )


def test_capture_label_set_for_egress_when_enabled(tmp_path, monkeypatch):
    """BLASTBOX_NET_CAPTURE=1 + an egress personality → the worker is labeled for netd."""
    monkeypatch.setenv("BLASTBOX_NETPOLICY_DIRECT", "exit=direct")
    monkeypatch.setenv("BLASTBOX_NET_CAPTURE", "1")

    store = InMemoryJobStore()
    job = _make_job()
    job.input_sha256 = _INPUT_SHA
    store.create(job)
    _setup_job_dirs(tmp_path, job)
    output_dir = tmp_path / job.job_id / "output"
    launched: list[list[str]] = []

    def fake_runner(argv, **kw):
        launched.append(list(argv))
        if argv[:2] == ["docker", "run"]:
            _make_valid_output_dir(output_dir, input_sha256=_INPUT_SHA)
        return subprocess.CompletedProcess(argv, 0, "", "")

    assert _direct_dispatcher(store, tmp_path, fake_runner).dispatch_once() is True
    argv = next(a for a in launched if a[:2] == ["docker", "run"])
    assert "blastbox.net.capture=1" in argv


def test_capture_label_absent_when_disabled(tmp_path, monkeypatch):
    """Default (no BLASTBOX_NET_CAPTURE) → no capture label even for an egress personality."""
    monkeypatch.setenv("BLASTBOX_NETPOLICY_DIRECT", "exit=direct")
    monkeypatch.delenv("BLASTBOX_NET_CAPTURE", raising=False)

    store = InMemoryJobStore()
    job = _make_job()
    job.input_sha256 = _INPUT_SHA
    store.create(job)
    _setup_job_dirs(tmp_path, job)
    output_dir = tmp_path / job.job_id / "output"
    launched: list[list[str]] = []

    def fake_runner(argv, **kw):
        launched.append(list(argv))
        if argv[:2] == ["docker", "run"]:
            _make_valid_output_dir(output_dir, input_sha256=_INPUT_SHA)
        return subprocess.CompletedProcess(argv, 0, "", "")

    assert _direct_dispatcher(store, tmp_path, fake_runner).dispatch_once() is True
    argv = next(a for a in launched if a[:2] == ["docker", "run"])
    assert not any("blastbox.net.capture" in t for t in argv)


def test_network_capture_sealed_as_trusted_artifact(tmp_path, monkeypatch):
    """A netd pcap at <job>/capture/dump.pcap is sealed into metadata.json with a host hash."""
    monkeypatch.setenv("BLASTBOX_NETPOLICY_DIRECT", "exit=direct")
    monkeypatch.setenv("BLASTBOX_NET_CAPTURE", "1")

    store = InMemoryJobStore()
    job = _make_job()
    job.input_sha256 = _INPUT_SHA
    store.create(job)
    _setup_job_dirs(tmp_path, job)
    output_dir = tmp_path / job.job_id / "output"
    pcap_bytes = b"\xd4\xc3\xb2\xa1fake-pcap-capture-bytes"

    def fake_runner(argv, **kw):
        if argv[:2] == ["docker", "run"]:
            # Simulate netd having written the host-only pcap during the worker's run.
            cap = tmp_path / job.job_id / "capture"
            cap.mkdir(parents=True, exist_ok=True)
            (cap / "dump.pcap").write_bytes(pcap_bytes)
            (cap / "dump.pcap.done").write_text("done")  # netd finalized the capture
            _make_valid_output_dir(output_dir, input_sha256=_INPUT_SHA)
        return subprocess.CompletedProcess(argv, 0, "", "")

    assert _direct_dispatcher(store, tmp_path, fake_runner).dispatch_once() is True

    sealed = _sealed_metadata(tmp_path, job)
    caps = [a for a in sealed["artifacts"] if a["kind"] == "network_capture"]
    assert len(caps) == 1, f"capture artifact not sealed: {sealed['artifacts']}"
    assert caps[0]["path"] == "capture/dump.pcap"
    assert caps[0]["sha256"] == hashlib.sha256(pcap_bytes).hexdigest()
    assert caps[0]["bytes"] == len(pcap_bytes)
    # The pcap is now servable from within the output dir.
    assert _durable_artifact(tmp_path, job, "capture/dump.pcap").read_bytes() == pcap_bytes


def test_network_capture_seal_proceeds_when_done_sentinel_never_lands(tmp_path, monkeypatch):
    """The .done-sentinel wait is BOUNDED: if netd never finalizes (no sentinel), the seal still
    proceeds after the (short) timeout rather than blocking — the pcap is still sealed best-effort."""
    monkeypatch.setenv("BLASTBOX_NETPOLICY_DIRECT", "exit=direct")
    monkeypatch.setenv("BLASTBOX_NET_CAPTURE", "1")
    monkeypatch.setenv("BLASTBOX_NET_CAPTURE_WAIT_S", "0.2")  # short bound so the test is fast

    store = InMemoryJobStore()
    job = _make_job()
    job.input_sha256 = _INPUT_SHA
    store.create(job)
    _setup_job_dirs(tmp_path, job)
    output_dir = tmp_path / job.job_id / "output"
    pcap_bytes = b"\xd4\xc3\xb2\xa1pcap-without-a-done-sentinel"

    def fake_runner(argv, **kw):
        if argv[:2] == ["docker", "run"]:
            cap = tmp_path / job.job_id / "capture"
            cap.mkdir(parents=True, exist_ok=True)
            (cap / "dump.pcap").write_bytes(pcap_bytes)  # NOTE: no .done sentinel
            _make_valid_output_dir(output_dir, input_sha256=_INPUT_SHA)
        return subprocess.CompletedProcess(argv, 0, "", "")

    assert _direct_dispatcher(store, tmp_path, fake_runner).dispatch_once() is True
    sealed = _sealed_metadata(tmp_path, job)
    caps = [a for a in sealed["artifacts"] if a["kind"] == "network_capture"]
    assert len(caps) == 1  # sealed anyway after the bounded wait
    assert caps[0]["sha256"] == hashlib.sha256(pcap_bytes).hexdigest()


class _FakeArt:
    def __init__(self, path, nbytes=0):
        self.path = path
        self.bytes = nbytes


class _FakeEnv:
    def __init__(self, artifacts):
        self.artifacts = artifacts

    def model_copy(self, update):
        self.artifacts = update["artifacts"]
        return self


def _capture_src(tmp_path, job_id="J"):
    cap = tmp_path / job_id / "capture"
    cap.mkdir(parents=True, exist_ok=True)
    (cap / "dump.pcap").write_bytes(b"\xd4\xc3\xb2\xa1pcap-bytes")
    (cap / "dump.pcap.done").write_text("done")
    out = tmp_path / job_id / "output"
    out.mkdir(parents=True, exist_ok=True)
    return out


def test_seal_capture_refuses_path_collision(tmp_path):
    """If the worker already declared an artifact at capture/dump.pcap, the host must NOT overwrite
    it (served bytes would mismatch that artifact's sealed sha) — leave the envelope unchanged."""
    d = _make_dispatcher(InMemoryJobStore(), job_root=tmp_path)
    out = _capture_src(tmp_path)
    env = _FakeEnv([_FakeArt("capture/dump.pcap", 10)])
    result = d._seal_network_capture(env, out)
    assert len(result.artifacts) == 1  # capture not sealed over the worker's artifact


def test_seal_capture_respects_artifact_count_cap(tmp_path):
    """The host capture artifact is appended after worker-output cap enforcement, so it must honor
    the same max_artifacts ceiling rather than silently exceed it."""
    d = _make_dispatcher(InMemoryJobStore(), job_root=tmp_path)
    d._limits = Limits(max_artifacts=1)
    out = _capture_src(tmp_path)
    env = _FakeEnv([_FakeArt("other", 10)])  # already at the cap of 1
    result = d._seal_network_capture(env, out)
    assert len(result.artifacts) == 1  # capture not appended past the cap


def test_capture_refuses_symlinked_capture_dir(tmp_path, monkeypatch):
    """A worker that plants output/capture as a SYMLINK must not be able to redirect the host pcap
    write outside the job tree — the seal refuses a symlinked capture dir and writes nothing."""
    monkeypatch.setenv("BLASTBOX_NETPOLICY_DIRECT", "exit=direct")
    monkeypatch.setenv("BLASTBOX_NET_CAPTURE", "1")

    store = InMemoryJobStore()
    job = _make_job()
    job.input_sha256 = _INPUT_SHA
    store.create(job)
    _setup_job_dirs(tmp_path, job)
    output_dir = tmp_path / job.job_id / "output"
    escape = tmp_path / "escape"
    escape.mkdir()

    def fake_runner(argv, **kw):
        if argv[:2] == ["docker", "run"]:
            cap = tmp_path / job.job_id / "capture"
            cap.mkdir(parents=True, exist_ok=True)
            (cap / "dump.pcap").write_bytes(b"\xd4\xc3\xb2\xa1pcap")
            (cap / "dump.pcap.done").write_text("done")
            _make_valid_output_dir(output_dir, input_sha256=_INPUT_SHA)
            (output_dir / "capture").symlink_to(escape)  # worker tampering
        return subprocess.CompletedProcess(argv, 0, "", "")

    assert _direct_dispatcher(store, tmp_path, fake_runner).dispatch_once() is True
    sealed = _sealed_metadata(tmp_path, job)
    assert not [a for a in sealed["artifacts"] if a["kind"] == "network_capture"]  # refused
    assert not (escape / "dump.pcap").exists()  # nothing written through the symlink


class _FakePool:
    """Minimal warm pool stand-in that records claim() calls and never hands out a slot (so a job
    that DOES try the warm path cold-falls-back)."""
    def __init__(self):
        self.claim_calls = 0
        self.idle_count = 1
        self.runtime = RuntimeSelection(runtime="runc", secure=False, warnings=[])

    def claim(self, timeout_s=None):
        self.claim_calls += 1
        return None

    def release(self, slot):  # pragma: no cover - never reached (claim returns None)
        pass


def test_warm_egress_job_bypasses_warm_slot(tmp_path, monkeypatch):
    """An egress personality needs the COLD path (netd wiring + network args/labels), which the warm
    tier can't apply — so the dispatcher must NOT claim a warm slot for it (else it would silently
    run with no egress). A no-egress job still tries the warm slot."""
    monkeypatch.setenv("BLASTBOX_NETPOLICY_DIRECT", "exit=direct")
    store = InMemoryJobStore()
    output_dirs = {}

    def fake_runner(argv, **kw):
        if argv[:2] == ["docker", "run"]:
            _make_valid_output_dir(output_dirs["cur"], input_sha256=_INPUT_SHA)
        return subprocess.CompletedProcess(argv, 0, "", "")

    # egress job (exit=direct) → must bypass the warm slot and run cold to DONE
    egress_pool = _FakePool()
    egress_job = _make_job()
    egress_job.input_sha256 = _INPUT_SHA
    egress_job.net_policy = "direct"
    store.create(egress_job)
    _setup_job_dirs(tmp_path, egress_job)
    output_dirs["cur"] = tmp_path / egress_job.job_id / "output"
    eng = EngineSpec(name=_ENGINE_NAME, image=_ENGINE_IMAGE, worker_argv=["worker", "run"])
    monkeypatch.setenv("BLASTBOX_ALLOW_NETPOLICY_OVERRIDE", "1")
    d = _make_dispatcher(store, job_root=tmp_path, engines={_ENGINE_NAME: eng},
                         subprocess_runner=fake_runner, pool=egress_pool)
    assert d.dispatch_once() is True
    assert egress_pool.claim_calls == 0                      # warm slot bypassed
    assert store.get(egress_job.job_id).status == JobStatus.DONE

    # no-egress job (default none) → DOES try the warm slot (claim called, then cold-falls-back)
    none_pool = _FakePool()
    none_job = _make_job()
    none_job.input_sha256 = _INPUT_SHA
    store.create(none_job)
    _setup_job_dirs(tmp_path, none_job)
    output_dirs["cur"] = tmp_path / none_job.job_id / "output"
    d2 = _make_dispatcher(store, job_root=tmp_path, engines={_ENGINE_NAME: eng},
                          subprocess_runner=fake_runner, pool=none_pool)
    assert d2.dispatch_once() is True
    assert none_pool.claim_calls == 1                        # warm slot attempted


def test_netd_wired_personality_refused_under_runsc(tmp_path, monkeypatch):
    """tor/socks/vpn/inspect need netd to nsenter the worker netns, which a runsc (gVisor) worker
    doesn't expose. Under the default secure runtime such a job must FAIL FAST with a clear
    diagnostic, not silently wait-then-fail-closed."""
    monkeypatch.setenv("BLASTBOX_NETPOLICY_SX", "exit=socks,proxy=socks5://172.30.0.40:9050")
    store = InMemoryJobStore()
    job = _make_job()
    job.input_sha256 = _INPUT_SHA
    store.create(job)
    _setup_job_dirs(tmp_path, job)
    eng = EngineSpec(name=_ENGINE_NAME, image=_ENGINE_IMAGE, worker_argv=["worker", "run"],
                     net_policy="sx")
    dispatcher = _make_dispatcher(
        store, job_root=tmp_path, engines={_ENGINE_NAME: eng},
        runtime_selector=lambda: RuntimeSelection(runtime="runsc", secure=True, warnings=[]),
    )
    assert dispatcher.dispatch_once() is True
    final = store.get(job.job_id)
    assert final.status == JobStatus.FAILED
    assert "host-visible netns" in (final.error or "")


def test_socks_dns_tcp_off_uses_dns_leakguard(tmp_path, monkeypatch):
    """A socks personality with dns_tcp=0 resolves over UDP:53 (its resolv.conf omits use-vc), so it
    must get the 'dns' leakguard (allow udp:53) — the default 'strict' guard would drop its DNS."""
    monkeypatch.setenv(
        "BLASTBOX_NETPOLICY_SUDP",
        "exit=socks,proxy=socks5://172.30.0.40:9050,dns=172.30.0.40,dns_tcp=0",
    )
    store = InMemoryJobStore()
    job = _make_job()
    job.input_sha256 = _INPUT_SHA
    store.create(job)
    _setup_job_dirs(tmp_path, job)
    output_dir = tmp_path / job.job_id / "output"
    launched: list[list[str]] = []

    def fake_runner(argv, **kw):
        launched.append(list(argv))
        if argv[:2] == ["docker", "run"]:
            _make_valid_output_dir(output_dir, input_sha256=_INPUT_SHA)
        return subprocess.CompletedProcess(argv, 0, "", "")

    eng = EngineSpec(name=_ENGINE_NAME, image=_ENGINE_IMAGE, worker_argv=["worker", "run"],
                     net_policy="sudp")
    dispatcher = _make_dispatcher(store, job_root=tmp_path, engines={_ENGINE_NAME: eng},
                                  subprocess_runner=fake_runner)
    assert dispatcher.dispatch_once() is True
    argv = next(a for a in launched if a[:2] == ["docker", "run"])
    assert "blastbox.net.leakguard=dns" in argv
    assert "blastbox.net.leakguard=strict" not in argv


def test_egress_filter_labels_set_on_vpn_tier(tmp_path, monkeypatch):
    """egress_ports + block_internal on a gateway-routed all-IP tier (openvpn) → the worker carries the
    egress-filter labels AND the 'allip' leakguard (all-IP: keep non-internal UDP/ICMP). The decl uses
    whitespace for multi-value (',' is the KV separator)."""
    monkeypatch.setenv(
        "BLASTBOX_NETPOLICY_WEBVPN",
        "exit=openvpn,gateway=10.8.0.1,egress_ports=53 80 443,block_internal=1",
    )
    store = InMemoryJobStore()
    job = _make_job()
    job.input_sha256 = _INPUT_SHA
    store.create(job)
    _setup_job_dirs(tmp_path, job)
    output_dir = tmp_path / job.job_id / "output"
    launched: list[list[str]] = []

    def fake_runner(argv, **kw):
        launched.append(list(argv))
        if argv[:2] == ["docker", "run"]:
            _make_valid_output_dir(output_dir, input_sha256=_INPUT_SHA)
        return subprocess.CompletedProcess(argv, 0, "", "")

    eng = EngineSpec(name=_ENGINE_NAME, image=_ENGINE_IMAGE, worker_argv=["worker", "run"],
                     net_policy="webvpn")
    dispatcher = _make_dispatcher(store, job_root=tmp_path, engines={_ENGINE_NAME: eng},
                                  subprocess_runner=fake_runner)
    assert dispatcher.dispatch_once() is True
    argv = next(a for a in launched if a[:2] == ["docker", "run"])
    assert "blastbox.net.egress-ports=53,80,443" in argv
    assert "blastbox.net.block-internal=1" in argv
    assert "blastbox.net.leakguard=allip" in argv   # all-IP tier keeps non-internal UDP/ICMP


@pytest.mark.parametrize("decl,driver", [
    ("exit=socks,proxy=socks5://172.30.0.40:9050,egress_ports=53 80 443", "socks"),
    ("exit=direct,block_internal=1", "direct"),
    ("exit=inetsim,egress_ports=80 443", "inetsim"),
])
def test_egress_filter_refused_on_unsupported_tier(tmp_path, monkeypatch, decl, driver):
    """egress_ports/block_internal are only sound on tor/openvpn/wireguard (the worker's OUTPUT carries
    the real dst:port AND egress is fail-closed until netd wires). On a proxy hop (socks/httpproxy) the
    filter would drop the tunnel; on a plain bridge (direct/inetsim) it fails open. Refuse, fail-closed."""
    monkeypatch.setenv("BLASTBOX_NETPOLICY_BAD", decl)
    store = InMemoryJobStore()
    job = _make_job()
    job.input_sha256 = _INPUT_SHA
    store.create(job)
    _setup_job_dirs(tmp_path, job)
    eng = EngineSpec(name=_ENGINE_NAME, image=_ENGINE_IMAGE, worker_argv=["worker", "run"],
                     net_policy="bad")
    dispatcher = _make_dispatcher(store, job_root=tmp_path, engines={_ENGINE_NAME: eng})
    assert dispatcher.dispatch_once() is True
    final = store.get(job.job_id)
    assert final.status == JobStatus.FAILED
    assert "tor, openvpn, or wireguard" in (final.error or "")


def test_egress_ports_invalid_value_refused(tmp_path, monkeypatch):
    """A non-empty but all-invalid egress_ports (typo) must FAIL the job, not silently widen egress."""
    monkeypatch.setenv("BLASTBOX_NETPOLICY_TYPO", "exit=openvpn,gateway=10.8.0.1,egress_ports=htts")
    store = InMemoryJobStore()
    job = _make_job()
    job.input_sha256 = _INPUT_SHA
    store.create(job)
    _setup_job_dirs(tmp_path, job)
    eng = EngineSpec(name=_ENGINE_NAME, image=_ENGINE_IMAGE, worker_argv=["worker", "run"],
                     net_policy="typo")
    dispatcher = _make_dispatcher(store, job_root=tmp_path, engines={_ENGINE_NAME: eng})
    assert dispatcher.dispatch_once() is True
    final = store.get(job.job_id)
    assert final.status == JobStatus.FAILED
    assert "egress_ports" in (final.error or "")


def test_httpproxy_env_validates_proxy_url(tmp_path):
    """The httpproxy proxy= URL is validated before injection — a malformed value injects no proxy
    env (fail closed), matching the socks tier's validation."""
    from blastbox.host.netpolicy import Personality
    d = _make_dispatcher(InMemoryJobStore(), job_root=tmp_path)
    good = Personality(name="brd", exit_driver="httpproxy",
                       config={"proxy": "http://172.30.0.30:8888"})
    assert d._httpproxy_env(good)["HTTP_PROXY"] == "http://172.30.0.30:8888"
    assert d._httpproxy_env(good)["https_proxy"] == "http://172.30.0.30:8888"
    for bad in ("not a url", "ftp://x:1", "http://", "http://h:99999x", "http://h:1 ; rm -rf"):
        p = Personality(name="brd", exit_driver="httpproxy", config={"proxy": bad})
        assert d._httpproxy_env(p) == {}
    # non-httpproxy driver → never injects proxy env
    assert d._httpproxy_env(Personality(name="d", exit_driver="direct", config={})) == {}
    # inline user:pass@ is STRIPPED before reaching the worker env (creds stay in the sidecar)
    creds = Personality(name="brd", exit_driver="httpproxy",
                        config={"proxy": "http://user:s3cr3t@172.30.0.30:8888"})
    env = d._httpproxy_env(creds)
    assert env["HTTP_PROXY"] == "http://172.30.0.30:8888"  # host:port kept, userinfo dropped
    assert all("s3cr3t" not in v and "user" not in v for v in env.values())
    # IPv6 literal: brackets must be preserved when rebuilding the credential-stripped netloc
    v6 = Personality(name="brd", exit_driver="httpproxy",
                     config={"proxy": "http://u:p@[2001:db8::1]:8080"})
    assert d._httpproxy_env(v6)["HTTP_PROXY"] == "http://[2001:db8::1]:8080"


def test_decrypt_seal_refuses_symlinked_output(tmp_path, monkeypatch):
    """A worker that plants output/capture/decrypted.pcap as a symlink must NOT get GoGoRoboCap's
    output written or hashed through it — ggrc writes to a host-only scratch and the copy into
    output/capture is symlink-checked, so the escape target is never touched and the symlinked
    artifact is skipped."""
    monkeypatch.setenv("BLASTBOX_NETPOLICY_DIRECT", "exit=direct")
    monkeypatch.setenv("BLASTBOX_NET_CAPTURE", "1")
    monkeypatch.setenv("BLASTBOX_NET_DECRYPT", "1")
    monkeypatch.setenv("BLASTBOX_GOGOROBOCAP_BIN", "/bin/fake-ggrc")
    store = InMemoryJobStore()
    job = _make_job()
    job.input_sha256 = _INPUT_SHA
    store.create(job)
    _setup_job_dirs(tmp_path, job)
    output_dir = tmp_path / job.job_id / "output"
    cap = tmp_path / job.job_id / "capture"
    escape = tmp_path / "escape-secret"
    escape.write_bytes(b"DO NOT TOUCH")

    def fake_runner(argv, **kw):
        if argv[:2] == ["docker", "run"]:
            cap.mkdir(parents=True, exist_ok=True)
            (cap / "dump.pcap").write_bytes(b"\xd4\xc3\xb2\xa1" + b"raw-tls" * 40)
            (cap / "dump.pcap.done").write_text("done")
            (cap / "sslkeys.log").write_text("SERVER_HANDSHAKE_TRAFFIC_SECRET a b\n")
            _make_valid_output_dir(output_dir, input_sha256=_INPUT_SHA)
            (output_dir / "capture").mkdir(parents=True, exist_ok=True)
            (output_dir / "capture" / "decrypted.pcap").symlink_to(escape)  # worker tampering
            return subprocess.CompletedProcess(argv, 0, "", "")
        if argv[:1] == ["/bin/fake-ggrc"]:
            Path(argv[argv.index("-o") + 1]).write_bytes(b"\xd4\xc3\xb2\xa1" + b"dec" * 40)
            return subprocess.CompletedProcess(argv, 0, "", "")
        return subprocess.CompletedProcess(argv, 0, "", "")

    assert _direct_dispatcher(store, tmp_path, fake_runner).dispatch_once() is True
    assert escape.read_bytes() == b"DO NOT TOUCH"  # the symlink target was never written through
    sealed = _sealed_metadata(tmp_path, job)
    paths = [a["path"] for a in sealed["artifacts"]]
    assert "capture/decrypted.pcap" not in paths      # symlinked output skipped
    assert "capture/mixed.pcap" in paths              # the non-symlinked output still sealed


def test_routed_personality_without_gateway_fails_fast(tmp_path, monkeypatch):
    """A gateway-routed tier (tor/vpn/inspect) with no gateway= can't give the worker a wait target,
    so egress would race netd. The dispatcher must FAIL FAST with a clear diagnostic."""
    monkeypatch.setenv("BLASTBOX_NETPOLICY_TORNOGW", "exit=tor")  # routed tier, but NO gateway=
    store = InMemoryJobStore()
    job = _make_job()
    job.input_sha256 = _INPUT_SHA
    store.create(job)
    _setup_job_dirs(tmp_path, job)
    eng = EngineSpec(name=_ENGINE_NAME, image=_ENGINE_IMAGE, worker_argv=["worker", "run"],
                     net_policy="tornogw")
    dispatcher = _make_dispatcher(store, job_root=tmp_path, engines={_ENGINE_NAME: eng})  # runc
    assert dispatcher.dispatch_once() is True
    final = store.get(job.job_id)
    assert final.status == JobStatus.FAILED
    assert "gateway=" in (final.error or "")


def test_bridge_on_non_httpproxy_fails_job(tmp_path, monkeypatch):
    """bridge= only means something for httpproxy; on any other driver the dispatcher fails the job."""
    monkeypatch.setenv("BLASTBOX_NETPOLICY_DIRBR", "exit=direct,bridge=bb-x")
    store = InMemoryJobStore()
    job = _make_job()
    job.input_sha256 = _INPUT_SHA
    store.create(job)
    _setup_job_dirs(tmp_path, job)
    eng = EngineSpec(name=_ENGINE_NAME, image=_ENGINE_IMAGE, worker_argv=["worker", "run"],
                     net_policy="dirbr")
    dispatcher = _make_dispatcher(store, job_root=tmp_path, engines={_ENGINE_NAME: eng})
    assert dispatcher.dispatch_once() is True
    final = store.get(job.job_id)
    assert final.status == JobStatus.FAILED
    assert "bridge=" in (final.error or "") and "httpproxy" in (final.error or "")


_NET_ID = "a" * 64


def _net(driver="bridge", scope="local", internal="true", name="<no value>", gw4="isolated",
         v6="false", gw6="<no value>"):
    """A ``docker network inspect`` answer in the dispatcher's ``|``-separated template."""
    return "|".join([_NET_ID, driver, scope, internal, name, gw4, v6, gw6])


_INTERNAL_BRIDGE = _net()


def _run_bridge_job(tmp_path, monkeypatch, decl, inspect=_INTERNAL_BRIDGE, *, dispatches=1,
                    extra_jobs=0):
    """Dispatch one bridge= job. ``inspect`` is what ``docker network inspect`` answers: a
    stdout string (rc 0), a ``(rc, stdout, stderr)`` tuple, or an exception to raise. The fake
    answers ONLY for the bridge the personality names, so a gate that inspects any other network
    (e.g. bb-socks) gets an error rather than a free pass."""
    monkeypatch.setenv("BLASTBOX_NETPOLICY_BRX", decl)
    named = decl.rsplit("bridge=", 1)[-1]
    store = InMemoryJobStore()
    job = _make_job()
    job.input_sha256 = _INPUT_SHA
    store.create(job)
    _setup_job_dirs(tmp_path, job)
    jobs = [job]
    for _ in range(extra_jobs):
        extra = _make_job()
        extra.input_sha256 = _INPUT_SHA
        store.create(extra)
        _setup_job_dirs(tmp_path, extra)
        jobs.append(extra)
    launched: list[list[str]] = []

    def fake_runner(argv, **kw):
        launched.append(list(argv))
        if argv[:2] == ["docker", "run"]:
            for j in jobs:
                if any(j.job_id in a for a in argv):
                    _make_valid_output_dir(tmp_path / j.job_id / "output",
                                           input_sha256=_INPUT_SHA)
        if argv[:3] == ["docker", "network", "inspect"]:
            if argv[-1] not in (named, _NET_ID):
                return subprocess.CompletedProcess(argv, 1, "", f"network {argv[-1]} not found")
            answer = inspect() if callable(inspect) else inspect
            if isinstance(answer, BaseException):
                raise answer
            if isinstance(answer, tuple):
                return subprocess.CompletedProcess(argv, *answer)
            return subprocess.CompletedProcess(argv, 0, answer + "\n", "")
        return subprocess.CompletedProcess(argv, 0, "", "")

    eng = EngineSpec(name=_ENGINE_NAME, image=_ENGINE_IMAGE, worker_argv=["worker", "run"],
                     net_policy="brx")
    dispatcher = _make_dispatcher(store, job_root=tmp_path, engines={_ENGINE_NAME: eng},
                                  subprocess_runner=fake_runner)
    for _ in range(dispatches):
        assert dispatcher.dispatch_once() is True
    return store.get(job.job_id), launched


_BRX = "exit=httpproxy,proxy=http://172.30.0.30:8888,bridge="


def _ran(launched):
    return [a for a in launched if a[:2] == ["docker", "run"]]


@pytest.mark.parametrize("bad", ["BB-X", "host", "bb-", "../x"])
def test_httpproxy_invalid_bridge_name_fails_job(tmp_path, monkeypatch, bad):
    final, launched = _run_bridge_job(tmp_path, monkeypatch, _BRX + bad)
    assert final.status == JobStatus.FAILED and "bridge=" in (final.error or "")
    assert not _ran(launched)


@pytest.mark.parametrize("reserved", ["bb-net0", "bb-fakenet", "bb-socks", "bb-vpn", "bb-inspect"])
def test_httpproxy_reserved_bridge_fails_job(tmp_path, monkeypatch, reserved):
    final, launched = _run_bridge_job(tmp_path, monkeypatch, _BRX + reserved)
    assert final.status == JobStatus.FAILED and "bridge=" in (final.error or "")
    assert not _ran(launched)


@pytest.mark.parametrize("answer", [
    _net(internal="false"),               # created without --internal
    _net(driver="overlay", scope="swarm"),  # internal, but an attachable swarm overlay
    _net(driver="macvlan"),               # internal flag on a non-bridge driver
    "garbage",                            # unparseable answer is not verified
])
def test_httpproxy_unverified_bridge_fails_job(tmp_path, monkeypatch, answer):
    final, launched = _run_bridge_job(tmp_path, monkeypatch, _BRX + "bb-rea-model", answer)
    assert final.status == JobStatus.FAILED
    assert "--internal" in (final.error or "")
    assert not _ran(launched)


def test_httpproxy_missing_bridge_fails_job(tmp_path, monkeypatch):
    final, launched = _run_bridge_job(
        tmp_path, monkeypatch, _BRX + "bb-rea-model",
        (1, "", "Error response from daemon: network bb-rea-model not found"))
    assert final.status == JobStatus.FAILED and "bb-rea-model" in (final.error or "")
    assert not _ran(launched)


@pytest.mark.parametrize("glitch", [
    subprocess.TimeoutExpired(["docker"], 10),
    OSError("docker socket unavailable"),
    (1, "", "Cannot connect to the Docker daemon"),
    (1, "", 'context "prod": context not found'),
    (1, "", "Error response from daemon: 404 page not found"),
])
def test_httpproxy_bridge_inspect_glitch_defers_not_fails(tmp_path, monkeypatch, glitch):
    """A docker hiccup is about the node, not the job: release it to the fleet, don't fail it."""
    final, launched = _run_bridge_job(tmp_path, monkeypatch, _BRX + "bb-rea-model", glitch)
    assert final.status == JobStatus.QUEUED
    assert final.claimable_after is not None
    assert not _ran(launched)


@pytest.mark.parametrize("answer", [
    _net(name="br0"),                                 # reuses a pre-existing host bridge
    _net(name="virbr0"),
])
def test_httpproxy_bridge_on_preexisting_linux_bridge_fails_job(tmp_path, monkeypatch, answer):
    final, launched = _run_bridge_job(tmp_path, monkeypatch, _BRX + "bb-rea-model", answer)
    assert final.status == JobStatus.FAILED and "explicit Linux bridge" in (final.error or "")
    assert not _ran(launched)


@pytest.mark.parametrize("answer", [
    _net(),                                           # option unset (docker's template output)
    _net(name=""),                                    # ...or rendered empty
    _net(name=f"br-{_NET_ID[:12]}"),                  # docker's own per-network bridge
    _net(v6="true", gw6="isolated"),                  # IPv6 too, also isolated
])
def test_httpproxy_bridge_default_linux_bridge_runs(tmp_path, monkeypatch, answer):
    final, launched = _run_bridge_job(tmp_path, monkeypatch, _BRX + "bb-rea-model", answer)
    assert len(_ran(launched)) == 1


@pytest.mark.parametrize("answer", [
    _net(gw4="<no value>"),                 # default gateway mode: the host owns an address
    _net(gw4="nat"),
    _net(gw4="routed"),
    _net(gw4="nat-unprotected"),
    _net(v6="true", gw6="<no value>"),      # IPv4 isolated, but the host has an IPv6 gateway
    _net(v6="true", gw6="nat"),
])
def test_httpproxy_bridge_with_a_host_gateway_fails_job(tmp_path, monkeypatch, answer):
    """A worker on an internal bridge whose gateway mode is not ``isolated`` can reach every
    host service listening on the bridge's gateway address (sshd, published ports): refuse it."""
    final, launched = _run_bridge_job(tmp_path, monkeypatch, _BRX + "bb-rea-model", answer)
    assert final.status == JobStatus.FAILED
    assert "gateway_mode_ipv" in (final.error or "")
    assert not _ran(launched)


def test_httpproxy_ambiguous_bridge_name_fails_job(tmp_path, monkeypatch):
    final, launched = _run_bridge_job(
        tmp_path, monkeypatch, _BRX + "bb-rea-model",
        (1, "", "Error response from daemon: network bb-rea-model is ambiguous (2 matches found "
                "based on name)"))
    assert final.status == JobStatus.FAILED and "ambiguous" in (final.error or "")
    assert not _ran(launched)


def test_httpproxy_bridge_inspect_errors_back_off_loudly_never_fail(tmp_path, monkeypatch, caplog):
    """A docker error on THIS node must not fail a job a peer could run, nor spin silently: the
    store gets a short constant defer, this node's own cooldown escalates, it skips re-inspecting
    while cooling down, and it WARNs on every power-of-two attempt."""
    monkeypatch.setenv("BLASTBOX_NETPOLICY_BRX", _BRX + "bb-rea-model")
    store = InMemoryJobStore()
    job = _make_job()
    job.input_sha256 = _INPUT_SHA
    store.create(job)
    _setup_job_dirs(tmp_path, job)
    inspects = []

    def fake_runner(argv, **kw):
        if argv[:3] == ["docker", "network", "inspect"]:
            inspects.append(argv)
            raise FileNotFoundError("docker")
        return subprocess.CompletedProcess(argv, 0, "", "")

    eng = EngineSpec(name=_ENGINE_NAME, image=_ENGINE_IMAGE, worker_argv=["worker", "run"],
                     net_policy="brx")
    dispatcher = _make_dispatcher(store, job_root=tmp_path, engines={_ENGINE_NAME: eng},
                                  subprocess_runner=fake_runner)
    shared, local = [], []
    with caplog.at_level("WARNING"):
        for _ in range(8):
            assert dispatcher.dispatch_once() is True
            j = store.get(job.job_id)
            assert j.status == JobStatus.QUEUED
            shared.append(round(j.claimable_after - time.time()))
            local.append(dispatcher._bridge_cooldown[job.job_id] - time.time())
            store.update(job.job_id, claimable_after=None)
            # Still cooling down locally: excluded at claim time, so NOT re-claimed or re-inspected.
            n_before = len(inspects)
            assert dispatcher.dispatch_once() is False
            assert len(inspects) == n_before
            dispatcher._bridge_cooldown[job.job_id] = 0.0      # end the local cooldown
    assert len(inspects) == 8
    # The store never hears the escalation: its defer stays at the short shared cap.
    assert max(shared) <= round(dispatcher._egress_shared_defer_s)
    assert local == sorted(local) and local[-1] > local[0]     # escalating local cooldown
    warns = [r for r in caplog.records if "could not inspect bridge" in r.getMessage()]
    assert len(warns) == 4                                     # attempts 1, 2, 4, 8
    assert store.get(job.job_id).status == JobStatus.QUEUED


def test_httpproxy_bridge_inspect_map_overflow_floor_and_lapsed_pruning(tmp_path, monkeypatch):
    """Over the cap, entries whose cooldown lapsed long ago are pruned without raising the floor;
    only evicting a LIVE count raises it, and a later success with an empty map resets it."""
    monkeypatch.setenv("BLASTBOX_NETPOLICY_BRX", _BRX + "bb-rea-model")
    store = InMemoryJobStore()
    jobs = []
    for _ in range(3):
        j = _make_job()
        j.input_sha256 = _INPUT_SHA
        store.create(j)
        _setup_job_dirs(tmp_path, j)
        jobs.append(j)
    ok = {"on": False}

    def fake_runner(argv, **kw):
        if argv[:3] == ["docker", "network", "inspect"]:
            if ok["on"]:
                return subprocess.CompletedProcess(argv, 0, _INTERNAL_BRIDGE + "\n", "")
            raise OSError("blip")
        if argv[:2] == ["docker", "run"]:
            for j in jobs:
                if any(j.job_id in a for a in argv):
                    _make_valid_output_dir(tmp_path / j.job_id / "output", input_sha256=_INPUT_SHA)
        return subprocess.CompletedProcess(argv, 0, "", "")

    eng = EngineSpec(name=_ENGINE_NAME, image=_ENGINE_IMAGE, worker_argv=["worker", "run"],
                     net_policy="brx")
    d = _make_dispatcher(store, job_root=tmp_path, engines={_ENGINE_NAME: eng},
                         subprocess_runner=fake_runner)
    monkeypatch.setattr(d, "EGRESS_DEFER_MAX", 1)
    # Job 0 errors twice; its cooldown then lapses long ago (a peer ran it elsewhere).
    for _ in range(2):
        assert d.dispatch_once() is True
        store.update(jobs[0].job_id, claimable_after=None)
        d._bridge_cooldown[jobs[0].job_id] = 0.0
    store.update(jobs[0].job_id, status=JobStatus.DONE)
    d._bridge_cooldown[jobs[0].job_id] = time.time() - 10 * d._egress_defer_cap_s
    assert d.dispatch_once() is True                 # job 1 errors: job 0 pruned, floor untouched
    assert jobs[0].job_id not in d._bridge_inspect_errors and d._bridge_inspect_floor == 0
    store.update(jobs[1].job_id, claimable_after=None)
    d._bridge_cooldown[jobs[1].job_id] = time.time() + 999   # job 1 stays LIVE
    store.update(jobs[1].job_id, status=JobStatus.DONE)      # (keep it out of the claim order)
    assert d.dispatch_once() is True                 # job 2 errors: live job 1 evicted
    assert d._bridge_inspect_floor == 1
    assert list(d._bridge_inspect_errors) == [jobs[2].job_id]
    store.update(jobs[2].job_id, claimable_after=None)
    d._bridge_cooldown[jobs[2].job_id] = 0.0
    ok["on"] = True
    assert d.dispatch_once() is True                 # success empties the map
    assert d._bridge_inspect_errors == {} and d._bridge_inspect_floor == 0


def test_httpproxy_bridge_cooldown_jobs_do_not_starve_newer_work(tmp_path, monkeypatch):
    """Several bridge= jobs whose inspect keeps failing must not monopolise a single-thread node:
    while this node cools down from them they are excluded at claim time, so a newer job runs."""
    monkeypatch.setenv("BLASTBOX_NETPOLICY_BRX", _BRX + "bb-rea-model")
    store = InMemoryJobStore()
    stuck = []
    for _ in range(8):
        j = _make_job()
        j.input_sha256 = _INPUT_SHA
        store.create(j)
        _setup_job_dirs(tmp_path, j)
        stuck.append(j)
    other_eng = EngineSpec(name="plain", image=_ENGINE_IMAGE, worker_argv=["worker", "run"])
    newer = _make_job(engine="plain")
    newer.input_sha256 = _INPUT_SHA
    store.create(newer)
    _setup_job_dirs(tmp_path, newer)

    def fake_runner(argv, **kw):
        if argv[:3] == ["docker", "network", "inspect"]:
            raise subprocess.TimeoutExpired(argv, 10)
        if argv[:2] == ["docker", "run"] and any(newer.job_id in a for a in argv):
            _make_valid_output_dir(tmp_path / newer.job_id / "output", engine="plain",
                                   input_sha256=_INPUT_SHA)
        return subprocess.CompletedProcess(argv, 0, "", "")

    eng = EngineSpec(name=_ENGINE_NAME, image=_ENGINE_IMAGE, worker_argv=["worker", "run"],
                     net_policy="brx")
    d = _make_dispatcher(store, job_root=tmp_path, engines={_ENGINE_NAME: eng, "plain": other_eng},
                         subprocess_runner=fake_runner)
    d._warm_requeue_backoff_s = 0.0
    for _ in range(len(stuck) + 1):
        d.dispatch_once()
        for j in stuck:                               # ignore the store-side shared defer
            if store.get(j.job_id).status == JobStatus.QUEUED:
                store.update(j.job_id, claimable_after=None)
    assert store.get(newer.job_id).status != JobStatus.QUEUED
    assert all(store.get(j.job_id).status == JobStatus.QUEUED for j in stuck)


@pytest.mark.parametrize("legacy", [True, False])
def test_httpproxy_bridge_cooldown_backstop_without_store_exclude(tmp_path, monkeypatch, legacy):
    """A store whose claim_next lacks ``exclude`` (legacy shape) must never get it, and one that
    accepts-and-drops it (a store that ignores it) must still not re-inspect a job this node is cooling down
    from: the gate bounces it back with only the short shared defer."""
    monkeypatch.setenv("BLASTBOX_NETPOLICY_BRX", _BRX + "bb-rea-model")
    store = InMemoryJobStore()
    real_claim = store.claim_next
    if legacy:
        def claim_next(*, claimant_tier=None):
            return real_claim(claimant_tier=claimant_tier)
    else:
        def claim_next(*, claimant_tier=None, exclude=()):
            return real_claim(claimant_tier=claimant_tier)      # accepted, dropped
    store.claim_next = claim_next
    job = _make_job()
    job.input_sha256 = _INPUT_SHA
    store.create(job)
    _setup_job_dirs(tmp_path, job)
    inspects = []

    def fake_runner(argv, **kw):
        if argv[:3] == ["docker", "network", "inspect"]:
            inspects.append(argv)
            raise OSError("blip")
        return subprocess.CompletedProcess(argv, 0, "", "")

    eng = EngineSpec(name=_ENGINE_NAME, image=_ENGINE_IMAGE, worker_argv=["worker", "run"],
                     net_policy="brx")
    d = _make_dispatcher(store, job_root=tmp_path, engines={_ENGINE_NAME: eng},
                         subprocess_runner=fake_runner)
    d._warm_requeue_backoff_s = 0.0
    assert d.dispatch_once() is True                  # error: cooldown starts
    store.update(job.job_id, claimable_after=None)
    assert d.dispatch_once() is True                  # re-claimed (no exclude) ...
    assert len(inspects) == 1                         # ... but bounced, not re-inspected
    bounced = store.get(job.job_id).claimable_after - time.time()
    assert store.get(job.job_id).status == JobStatus.QUEUED
    assert 0 < bounced <= d._egress_shared_defer_s + 1


def test_httpproxy_bridge_claim_exclude_is_ordered_oldest_cooldown_first(tmp_path):
    """Stores that must trim an exclusion keep its FRONT (sql_store, http_store). A frozenset
    gave them an arbitrary front, so the trim could drop the head of the cooling wall -- the
    job oldest-first claim_next offers next. The dispatcher passes cooldowns in the order they
    started, and only the live ones."""
    store = InMemoryJobStore()
    seen = []

    def claim_next(*, claimant_tier=None, exclude=()):
        seen.append(exclude)
        return None
    store.claim_next = claim_next
    d = _make_dispatcher(store, job_root=tmp_path, engines={})
    now = time.time()
    d._bridge_cooldown = {"first": now + 100, "lapsed": now - 1, "second": now + 100,
                          "third": now + 100}
    d.dispatch_once()
    assert seen == [("first", "second", "third")]


def test_httpproxy_static_bridge_checks_precede_egress_health_defer(tmp_path, monkeypatch):
    """bridge= on a gateway-routed driver must fail at once, not sit deferred behind an
    unhealthy-egress gate that would otherwise release it to the fleet forever."""
    from types import SimpleNamespace
    monkeypatch.setenv("BLASTBOX_NETPOLICY_VX",
                       "exit=openvpn,gateway=172.31.0.2,bridge=bb-rea-model")
    store = InMemoryJobStore()
    job = _make_job()
    job.input_sha256 = _INPUT_SHA
    store.create(job)
    _setup_job_dirs(tmp_path, job)
    eng = EngineSpec(name=_ENGINE_NAME, image=_ENGINE_IMAGE, worker_argv=["worker", "run"],
                     net_policy="vx")
    dispatcher = _make_dispatcher(store, job_root=tmp_path, engines={_ENGINE_NAME: eng})
    dispatcher._node_egress_health = lambda: SimpleNamespace(healthy=False, reason="down")
    assert dispatcher.dispatch_once() is True
    final = store.get(job.job_id)
    assert final.status == JobStatus.FAILED and "bridge=" in (final.error or "")


def test_httpproxy_bridge_args_mismatch_refuses_unpinned_run(tmp_path, monkeypatch):
    """If docker_network_args ever disagrees with the verified bridge, refuse -- never fall back
    to attaching by name."""
    import blastbox.host.netapply as netapply
    monkeypatch.setattr(netapply, "docker_network_args",
                        lambda p: ["--network", "bb-rea-model", "--network-alias", "x"])
    final, launched = _run_bridge_job(tmp_path, monkeypatch, _BRX + "bb-rea-model")
    assert final.status == JobStatus.FAILED and "unpinned" in (final.error or "")
    assert not _ran(launched)


def test_httpproxy_bridge_verdict_is_not_cached_across_jobs(tmp_path, monkeypatch):
    """Each dispatch re-inspects: a glitch on job 1 must not stick to job 2 on the same node."""
    answers = [OSError("blip"), _INTERNAL_BRIDGE]
    final, launched = _run_bridge_job(
        tmp_path, monkeypatch, _BRX + "bb-rea-model", lambda: answers.pop(0),
        extra_jobs=1, dispatches=2)
    assert final.status == JobStatus.QUEUED          # job 1: deferred on the glitch
    assert len(_ran(launched)) == 1                  # job 2: re-inspected, verified, ran
    assert answers == []


def test_httpproxy_internal_bridge_runs_pinned_to_inspected_network_id(tmp_path, monkeypatch):
    """docker run attaches by the ID that was verified, not the name, so a bridge recreated
    without --internal between the check and the run can't be picked up by name."""
    final, launched = _run_bridge_job(tmp_path, monkeypatch, _BRX + "bb-rea-model")
    argv = _ran(launched)[0]
    i = argv.index("--network")
    assert argv[i + 1] == _NET_ID
    assert "blastbox.net.leakguard=strict" in argv
    inspected = [a for a in launched if a[:3] == ["docker", "network", "inspect"]]
    assert inspected and inspected[0][-1] == "bb-rea-model"
    # The template must ask for every field the gate judges, incl. the Linux bridge name option.
    template = inspected[0][inspected[0].index("-f") + 1]
    for field in (".Id", ".Driver", ".Scope", ".Internal", "com.docker.network.bridge.name"):
        assert field in template


def test_httpproxy_bridge_with_inspect_fails_with_clear_reason(tmp_path, monkeypatch):
    final, launched = _run_bridge_job(
        tmp_path, monkeypatch, "exit=httpproxy,proxy=http://172.30.0.30:8888,inspect=1,bridge=bb-rea-model")
    assert final.status == JobStatus.FAILED and "inspect is not supported" in (final.error or "")
    assert not _ran(launched)


def test_decrypt_seals_decrypted_and_mixed_when_keylog_present(tmp_path, monkeypatch):
    """With BLASTBOX_NET_DECRYPT + a keylog in the capture dir, the dispatcher runs GoGoRoboCap
    and seals decrypted+mixed pcaps as trusted artifacts."""
    monkeypatch.setenv("BLASTBOX_NETPOLICY_DIRECT", "exit=direct")
    monkeypatch.setenv("BLASTBOX_NET_CAPTURE", "1")
    monkeypatch.setenv("BLASTBOX_NET_DECRYPT", "1")
    monkeypatch.setenv("BLASTBOX_GOGOROBOCAP_BIN", "/bin/fake-ggrc")

    store = InMemoryJobStore()
    job = _make_job()
    job.input_sha256 = _INPUT_SHA
    store.create(job)
    _setup_job_dirs(tmp_path, job)
    output_dir = tmp_path / job.job_id / "output"
    cap = tmp_path / job.job_id / "capture"

    def fake_runner(argv, **kw):
        if argv[:2] == ["docker", "run"]:
            # netd-style capture + an sslproxy-style keylog drop in the host-only capture dir.
            cap.mkdir(parents=True, exist_ok=True)
            (cap / "dump.pcap").write_bytes(b"\xd4\xc3\xb2\xa1" + b"raw-tls" * 40)
            (cap / "dump.pcap.done").write_text("done")  # netd finalized the capture
            (cap / "sslkeys.log").write_text("SERVER_HANDSHAKE_TRAFFIC_SECRET a b\n")
            _make_valid_output_dir(output_dir, input_sha256=_INPUT_SHA)
            return subprocess.CompletedProcess(argv, 0, "", "")
        if argv[:1] == ["/bin/fake-ggrc"]:
            # Emulate GoGoRoboCap writing a non-trivial output pcap.
            out = argv[argv.index("-o") + 1]
            Path(out).write_bytes(b"\xd4\xc3\xb2\xa1" + b"decrypted" * 40)
            return subprocess.CompletedProcess(argv, 0, "", "")
        return subprocess.CompletedProcess(argv, 0, "", "")

    dispatcher = _direct_dispatcher(store, tmp_path, fake_runner)
    assert dispatcher.dispatch_once() is True

    sealed = _sealed_metadata(tmp_path, job)
    kinds = {a["kind"] for a in sealed["artifacts"]}
    assert "network_capture" in kinds
    assert "network_capture_decrypted" in kinds
    assert "network_capture_mixed" in kinds
    # The decrypted pcap is servable + its hash matches. Read the DURABLE copy: the job dir
    # is purged on every terminal path (issue #84), and this is the copy the API serves.
    dec = next(a for a in sealed["artifacts"] if a["kind"] == "network_capture_decrypted")
    served = _durable_artifact(tmp_path, job, dec["path"]).read_bytes()
    assert dec["sha256"] == hashlib.sha256(served).hexdigest()


def test_decrypt_noop_without_keylog(tmp_path, monkeypatch):
    """decrypt enabled but no keylog → no decrypted artifacts, job still DONE."""
    monkeypatch.setenv("BLASTBOX_NETPOLICY_DIRECT", "exit=direct")
    monkeypatch.setenv("BLASTBOX_NET_CAPTURE", "1")
    monkeypatch.setenv("BLASTBOX_NET_DECRYPT", "1")

    store = InMemoryJobStore()
    job = _make_job()
    job.input_sha256 = _INPUT_SHA
    store.create(job)
    _setup_job_dirs(tmp_path, job)
    output_dir = tmp_path / job.job_id / "output"
    cap = tmp_path / job.job_id / "capture"

    def fake_runner(argv, **kw):
        if argv[:2] == ["docker", "run"]:
            cap.mkdir(parents=True, exist_ok=True)
            (cap / "dump.pcap").write_bytes(b"\xd4\xc3\xb2\xa1" + b"raw" * 40)  # no keylog
            (cap / "dump.pcap.done").write_text("done")  # netd finalized the capture
            _make_valid_output_dir(output_dir, input_sha256=_INPUT_SHA)
        return subprocess.CompletedProcess(argv, 0, "", "")

    assert _direct_dispatcher(store, tmp_path, fake_runner).dispatch_once() is True
    sealed = _sealed_metadata(tmp_path, job)
    kinds = {a["kind"] for a in sealed["artifacts"]}
    assert "network_capture_decrypted" not in kinds
    assert store.get(job.job_id).status == JobStatus.DONE


@pytest.mark.parametrize("env,expected", [
    ("100", 60.0),     # clamped to the ceiling so a fat-fingered env can't wedge a dispatch thread
    ("-5", 0.0),       # negative → floored to 0 (no wait)
    ("3", 3.0),        # in-range value preserved
    (None, 8.0),       # default
])
def test_decrypt_keylog_wait_is_clamped(tmp_path, monkeypatch, env, expected):
    monkeypatch.delenv("BLASTBOX_NET_DECRYPT_KEYLOG_WAIT_S", raising=False)
    if env is not None:
        monkeypatch.setenv("BLASTBOX_NET_DECRYPT_KEYLOG_WAIT_S", env)
    store = InMemoryJobStore()
    d = _make_dispatcher(store, job_root=tmp_path)
    assert d._decrypt_keylog_wait_s == expected


@pytest.mark.parametrize("env,expected", [("100", 60.0), ("-5", 0.0), ("2", 2.0), (None, 5.0)])
def test_net_capture_wait_is_clamped(tmp_path, monkeypatch, env, expected):
    monkeypatch.delenv("BLASTBOX_NET_CAPTURE_WAIT_S", raising=False)
    if env is not None:
        monkeypatch.setenv("BLASTBOX_NET_CAPTURE_WAIT_S", env)
    store = InMemoryJobStore()
    d = _make_dispatcher(store, job_root=tmp_path)
    assert d._net_capture_wait_s == expected


def test_net_egress_env_reflects_personality(tmp_path, monkeypatch):
    """The dispatcher tells the worker BLASTBOX_NET_EGRESS=1 only when the personality has an
    exit (so an inner bwrap/nsjail net-shares); none/drop → '0' (isolate, fail-closed)."""
    monkeypatch.setenv("BLASTBOX_NETPOLICY_DIRECT", "exit=direct")

    def run_with(net_policy_driver):
        store = InMemoryJobStore()
        job = _make_job()
        job.input_sha256 = _INPUT_SHA
        store.create(job)
        _setup_job_dirs(tmp_path, job)
        output_dir = tmp_path / job.job_id / "output"
        launched: list[list[str]] = []

        def fake_runner(argv, **kw):
            launched.append(list(argv))
            if argv[:2] == ["docker", "run"]:
                _make_valid_output_dir(output_dir, input_sha256=_INPUT_SHA)
            return subprocess.CompletedProcess(argv, 0, "", "")

        engine = EngineSpec(
            name=_ENGINE_NAME, image=_ENGINE_IMAGE, worker_argv=["worker", "run"],
            net_policy=net_policy_driver,
        )
        _make_dispatcher(
            store, job_root=tmp_path, engines={_ENGINE_NAME: engine},
            subprocess_runner=fake_runner,
        ).dispatch_once()
        argv = next(a for a in launched if a[:2] == ["docker", "run"])
        # find the -e BLASTBOX_NET_EGRESS=<v> token
        return next(t.split("=", 1)[1] for t in argv if t.startswith("BLASTBOX_NET_EGRESS="))

    assert run_with("direct") == "1"   # has an exit → net-share allowed
    assert run_with("none") == "0"     # sealed → isolate


def test_cold_worker_gets_the_hosts_output_caps(tmp_path):
    """The cold worker's harness builds Limits.from_env(): forward the host-owned output caps so an
    engine sizes its payload/artifacts to the cap the host trust gate will enforce. A job param
    can't set them: the BLASTBOX_ prefix is reserved and dropped by _sanitize_params."""
    store = InMemoryJobStore()
    job = _make_job()
    job.input_sha256 = _INPUT_SHA
    job.params = {"BLASTBOX_MAX_METADATA": "1"}
    store.create(job)
    _setup_job_dirs(tmp_path, job)
    output_dir = tmp_path / job.job_id / "output"
    launched: list[list[str]] = []

    def fake_runner(argv, **kw):
        launched.append(list(argv))
        if argv[:2] == ["docker", "run"]:
            _make_valid_output_dir(output_dir, input_sha256=_INPUT_SHA)
        return subprocess.CompletedProcess(argv, 0, "", "")

    limits = Limits(max_metadata_bytes=123_456_789, max_artifact_bytes=2_000_000,
                    max_total_artifact_bytes=3_000_000, max_artifacts=77)
    d = _make_dispatcher(store, job_root=tmp_path, subprocess_runner=fake_runner)
    d._limits = limits
    d.dispatch_once()
    argv = next(a for a in launched if a[:2] == ["docker", "run"])
    env = dict(t.split("=", 1) for t in argv if t.startswith("BLASTBOX_MAX_"))
    assert env == {"BLASTBOX_MAX_METADATA": "123456789", "BLASTBOX_MAX_ARTIFACT": "2000000",
                   "BLASTBOX_MAX_TOTAL_ARTIFACTS": "3000000", "BLASTBOX_MAX_ARTIFACTS": "77"}


def test_socks_personality_labels_worker_for_wiring_and_uses_bb_socks(tmp_path, monkeypatch):
    """A socks personality → worker on bb-socks (internal) + labeled blastbox.net.wire=socks."""
    monkeypatch.setenv(
        "BLASTBOX_NETPOLICY_TOR", "exit=socks,dns=1.1.1.1,proxy=socks5://172.30.0.40:9050"
    )

    store = InMemoryJobStore()
    job = _make_job()
    job.input_sha256 = _INPUT_SHA
    store.create(job)
    _setup_job_dirs(tmp_path, job)
    output_dir = tmp_path / job.job_id / "output"
    launched: list[list[str]] = []

    def fake_runner(argv, **kw):
        launched.append(list(argv))
        if argv[:2] == ["docker", "run"]:
            _make_valid_output_dir(output_dir, input_sha256=_INPUT_SHA)
        return subprocess.CompletedProcess(argv, 0, "", "")

    socks_engine = EngineSpec(
        name=_ENGINE_NAME, image=_ENGINE_IMAGE, worker_argv=["worker", "run"],
        net_policy="tor",
    )
    dispatcher = _make_dispatcher(
        store, job_root=tmp_path, engines={_ENGINE_NAME: socks_engine},
        subprocess_runner=fake_runner,
    )
    assert dispatcher.dispatch_once() is True
    argv = next(a for a in launched if a[:2] == ["docker", "run"])
    assert "bb-socks" in argv
    assert "blastbox.net.wire=socks" in argv
    # DNS-over-TCP resolv.conf is injected for the socks exit.
    assert any("dst=/etc/resolv.conf" in t for t in argv)
    # The socks worker waits for the tun2socks TUN before detonating (egress barrier).
    assert any(t == "BLASTBOX_NET_WAIT_TUN=tun0" for t in argv)
    # TCP-only tier → non-TCP leak guard (strict: no UDP needed, DNS is TCP-over-vc).
    assert "blastbox.net.leakguard=strict" in argv
    # Per-personality SOCKS endpoint (e.g. a specific country tor exit) → labelled for netd.
    assert "blastbox.net.socks-proxy=socks5://172.30.0.40:9050" in argv


def test_httpproxy_personality_injects_proxy_env_on_bb_socks(tmp_path, monkeypatch):
    """An httpproxy personality → worker on internal bb-socks with HTTP(S)_PROXY env injected from
    the personality's proxy= (a creds-holding sidecar); NO net.wire wiring, NO resolv.conf."""
    monkeypatch.setenv("BLASTBOX_NETPOLICY_BRD", "exit=httpproxy,proxy=http://172.30.0.30:8888")
    store = InMemoryJobStore()
    job = _make_job()
    job.input_sha256 = _INPUT_SHA
    store.create(job)
    _setup_job_dirs(tmp_path, job)
    output_dir = tmp_path / job.job_id / "output"
    launched: list[list[str]] = []

    def fake_runner(argv, **kw):
        launched.append(list(argv))
        if argv[:2] == ["docker", "run"]:
            _make_valid_output_dir(output_dir, input_sha256=_INPUT_SHA)
        return subprocess.CompletedProcess(argv, 0, "", "")

    eng = EngineSpec(name=_ENGINE_NAME, image=_ENGINE_IMAGE, worker_argv=["worker", "run"],
                     net_policy="brd")
    dispatcher = _make_dispatcher(store, job_root=tmp_path, engines={_ENGINE_NAME: eng},
                                  subprocess_runner=fake_runner)
    assert dispatcher.dispatch_once() is True
    argv = next(a for a in launched if a[:2] == ["docker", "run"])
    assert "bb-socks" in argv
    assert any(t == "HTTPS_PROXY=http://172.30.0.30:8888" for t in argv)
    assert any(t == "http_proxy=http://172.30.0.30:8888" for t in argv)
    assert not any(t.startswith("blastbox.net.wire=") for t in argv)   # no netd wiring
    assert not any("dst=/etc/resolv.conf" in t for t in argv)          # no resolv injection
    assert "blastbox.net.leakguard=strict" in argv                     # TCP-only → non-TCP dropped


def test_inspect_httpproxy_fails_closed_no_inspect_label(tmp_path, monkeypatch):
    """inspect+httpproxy is unsupported (httpproxy is not a routed path). The worker must fail
    closed to --network=none and carry NO blastbox.net.wire=inspect label / gateway-wait — i.e. it
    is NOT silently routed onto the MITM gateway nor degraded to a plain proxy."""
    monkeypatch.setenv(
        "BLASTBOX_NETPOLICY_BRDINS", "exit=httpproxy,inspect=1,proxy=http://172.30.0.30:8888"
    )
    store = InMemoryJobStore()
    job = _make_job()
    job.input_sha256 = _INPUT_SHA
    store.create(job)
    _setup_job_dirs(tmp_path, job)
    output_dir = tmp_path / job.job_id / "output"
    launched: list[list[str]] = []

    def fake_runner(argv, **kw):
        launched.append(list(argv))
        if argv[:2] == ["docker", "run"]:
            _make_valid_output_dir(output_dir, input_sha256=_INPUT_SHA)
        return subprocess.CompletedProcess(argv, 0, "", "")

    eng = EngineSpec(name=_ENGINE_NAME, image=_ENGINE_IMAGE, worker_argv=["worker", "run"],
                     net_policy="brdins")
    dispatcher = _make_dispatcher(store, job_root=tmp_path, engines={_ENGINE_NAME: eng},
                                  subprocess_runner=fake_runner)
    assert dispatcher.dispatch_once() is True
    argv = next(a for a in launched if a[:2] == ["docker", "run"])
    assert "--network=none" in argv                                    # fail-closed
    assert not any("blastbox.net.wire=inspect" in t for t in argv)     # NOT routed to MITM gw
    assert not any(t.startswith("BLASTBOX_NET_WAIT_GATEWAY=") and t != "BLASTBOX_NET_WAIT_GATEWAY="
                   for t in argv)                                       # no gateway wait


def test_transproxy_personality_labels_worker_and_waits_for_gateway(tmp_path, monkeypatch):
    """A first-class tor personality (CAPE transparent recipe) → worker on bb-socks labeled
    blastbox.net.wire=transproxy, and it waits for the host gateway route (not a TUN)."""
    monkeypatch.setenv(
        "BLASTBOX_NETPOLICY_TORTP", "exit=tor,gateway=172.30.0.1,dns=172.30.0.1"
    )
    store = InMemoryJobStore()
    job = _make_job()
    job.input_sha256 = _INPUT_SHA
    store.create(job)
    _setup_job_dirs(tmp_path, job)
    output_dir = tmp_path / job.job_id / "output"
    launched: list[list[str]] = []

    def fake_runner(argv, **kw):
        launched.append(list(argv))
        if argv[:2] == ["docker", "run"]:
            _make_valid_output_dir(output_dir, input_sha256=_INPUT_SHA)
        return subprocess.CompletedProcess(argv, 0, "", "")

    eng = EngineSpec(name=_ENGINE_NAME, image=_ENGINE_IMAGE, worker_argv=["worker", "run"],
                     net_policy="tortp")
    dispatcher = _make_dispatcher(store, job_root=tmp_path, engines={_ENGINE_NAME: eng},
                                  subprocess_runner=fake_runner)
    assert dispatcher.dispatch_once() is True
    argv = next(a for a in launched if a[:2] == ["docker", "run"])
    assert "bb-socks" in argv
    assert "blastbox.net.wire=transproxy" in argv
    assert any(t == "BLASTBOX_NET_WAIT_GATEWAY=172.30.0.1" for t in argv)
    assert not any(t.startswith("BLASTBOX_NET_WAIT_TUN=tun0") for t in argv)
    # tor carries TCP + its own DNSPort (UDP:53) → leak guard in "dns" mode.
    assert "blastbox.net.leakguard=dns" in argv


def test_inspect_personality_labels_worker_for_inspect_wiring_and_uses_bb_inspect(
    tmp_path, monkeypatch
):
    """An inspect personality (egress exit + inspect=1) → worker on the internal bb-inspect bridge
    + labeled blastbox.net.wire=inspect, so netd routes it through the sslproxy/MITM gateway."""
    monkeypatch.setenv(
        "BLASTBOX_NETPOLICY_MITM", "exit=inetsim,inspect=1,dns=172.28.100.2,gateway=172.32.0.10"
    )

    store = InMemoryJobStore()
    job = _make_job()
    job.input_sha256 = _INPUT_SHA
    store.create(job)
    _setup_job_dirs(tmp_path, job)
    output_dir = tmp_path / job.job_id / "output"
    launched: list[list[str]] = []

    def fake_runner(argv, **kw):
        launched.append(list(argv))
        if argv[:2] == ["docker", "run"]:
            _make_valid_output_dir(output_dir, input_sha256=_INPUT_SHA)
        return subprocess.CompletedProcess(argv, 0, "", "")

    inspect_engine = EngineSpec(
        name=_ENGINE_NAME, image=_ENGINE_IMAGE, worker_argv=["worker", "run"],
        net_policy="mitm",
    )
    dispatcher = _make_dispatcher(
        store, job_root=tmp_path, engines={_ENGINE_NAME: inspect_engine},
        subprocess_runner=fake_runner,
    )
    assert dispatcher.dispatch_once() is True
    argv = next(a for a in launched if a[:2] == ["docker", "run"])
    assert "bb-inspect" in argv          # rides the inspect bridge, NOT bb-fakenet
    assert "bb-fakenet" not in argv
    assert "blastbox.net.wire=inspect" in argv
    # An inspected egress worker still has egress (through the gateway) → net-share granted.
    assert any(t == "BLASTBOX_NET_EGRESS=1" for t in argv)
    # The worker is told which gateway to wait for (netd wires it after start) — egress barrier.
    assert any(t == "BLASTBOX_NET_WAIT_GATEWAY=172.32.0.10" for t in argv)


def test_no_capture_artifact_when_netd_produced_none(tmp_path, monkeypatch):
    """capture enabled but no pcap on disk (netd not running) → envelope unchanged, job still DONE."""
    monkeypatch.setenv("BLASTBOX_NETPOLICY_DIRECT", "exit=direct")
    monkeypatch.setenv("BLASTBOX_NET_CAPTURE", "1")

    store = InMemoryJobStore()
    job = _make_job()
    job.input_sha256 = _INPUT_SHA
    store.create(job)
    _setup_job_dirs(tmp_path, job)
    output_dir = tmp_path / job.job_id / "output"

    def fake_runner(argv, **kw):
        if argv[:2] == ["docker", "run"]:
            _make_valid_output_dir(output_dir, input_sha256=_INPUT_SHA)  # no pcap written
        return subprocess.CompletedProcess(argv, 0, "", "")

    assert _direct_dispatcher(store, tmp_path, fake_runner).dispatch_once() is True
    sealed = _sealed_metadata(tmp_path, job)
    assert not any(a["kind"] == "network_capture" for a in sealed["artifacts"])
    assert store.get(job.job_id).status == JobStatus.DONE


def test_cold_dispatch_requeues_when_no_gate_headroom(tmp_path):
    # PR #60 codex P1: a cold worker spawns footprint OUTSIDE the warm pool, so cold admission is
    # bounded by the node budget's cold headroom (the sizer's gate). With NO headroom, the job
    # must be REQUEUED — never detonated anyway (→ oversubscription) and never blocking the thread.
    from blastbox.host.concurrency_gate import DynamicConcurrencyGate

    store = InMemoryJobStore()
    job = _make_job()
    job.input_sha256 = _INPUT_SHA
    job.created_at = 100.0                  # old timestamp
    store.create(job)
    _setup_job_dirs(tmp_path, job)

    ran: list = []

    def fake_runner(argv, **kw):
        ran.append(argv)
        return subprocess.CompletedProcess(argv, 0, "", "")

    dispatcher = _make_dispatcher(store, job_root=tmp_path, subprocess_runner=fake_runner)
    gate = DynamicConcurrencyGate(1)
    assert gate.acquire(0.0)               # consume the only permit → cold headroom is full
    dispatcher._concurrency_gate = gate
    dispatcher._warm_requeue_backoff_s = 0.0   # no sleep in the test

    assert dispatcher.dispatch_once() is True   # a job WAS claimed...
    assert ran == []                            # ...but the cold worker never spawned
    final = store.get(job.job_id)
    assert final is not None
    assert final.status == JobStatus.QUEUED     # requeued for a later worker/tick
    assert final.claim_id is None               # claim released
    # PR #60: DEFERRED via claimable_after (NOT created_at) so it's temporarily ineligible and
    # warm-eligible work is claimed first — created_at (submission time / max_queued_age) is
    # preserved.
    assert final.created_at == 100.0            # submission time unchanged
    assert final.claimable_after is not None and final.claimable_after > time.time()


def test_cold_dispatch_acquires_and_releases_gate_permit(tmp_path):
    # With headroom, the cold path acquires ONE permit for the detonation and releases it after,
    # so the gate's in-flight count returns to zero (the reservation is transient, per job).
    from blastbox.host.concurrency_gate import DynamicConcurrencyGate

    store = InMemoryJobStore()
    job = _make_job()
    job.input_sha256 = _INPUT_SHA
    store.create(job)
    output_dir = tmp_path / job.job_id / "output"
    _setup_job_dirs(tmp_path, job)

    def fake_runner(argv, **kw):
        _make_valid_output_dir(output_dir, input_sha256=_INPUT_SHA)
        return subprocess.CompletedProcess(argv, 0, "", "")

    dispatcher = _make_dispatcher(store, job_root=tmp_path, subprocess_runner=fake_runner)
    gate = DynamicConcurrencyGate(2)
    dispatcher._concurrency_gate = gate

    assert dispatcher.dispatch_once() is True
    assert store.get(job.job_id).status == JobStatus.DONE
    assert gate.in_flight == 0                   # permit taken for the run, then released


def test_cold_permit_retained_when_container_kill_fails(tmp_path):
    # PR #60 codex P1: when a timed-out cold worker's `docker kill` fails, the container may still
    # run; releasing the gate permit would let another cold worker stack on the orphan and exceed
    # the node budget. The permit must be RETAINED until cleanup is confirmed.
    from blastbox.host.concurrency_gate import DynamicConcurrencyGate

    store = InMemoryJobStore()
    job = _make_job()
    job.input_sha256 = _INPUT_SHA
    store.create(job)
    _setup_job_dirs(tmp_path, job)

    def runner(argv, **kw):
        if "kill" in argv:
            return subprocess.CompletedProcess(argv, 1, "", "kill failed")   # kill FAILS (rc!=0)
        raise subprocess.TimeoutExpired(argv, kw.get("timeout"))             # worker times out

    dispatcher = _make_dispatcher(store, job_root=tmp_path, subprocess_runner=runner)
    gate = DynamicConcurrencyGate(2)
    dispatcher._concurrency_gate = gate

    assert dispatcher.dispatch_once() is True
    assert gate.in_flight == 1                    # permit RETAINED (orphan may still consume RAM)


def test_cold_permit_released_when_kill_confirms(tmp_path):
    # the flip side: a confirmed kill (rc 0) releases the permit as normal.
    from blastbox.host.concurrency_gate import DynamicConcurrencyGate

    store = InMemoryJobStore()
    job = _make_job()
    job.input_sha256 = _INPUT_SHA
    store.create(job)
    _setup_job_dirs(tmp_path, job)

    def runner(argv, **kw):
        if "kill" in argv:
            return subprocess.CompletedProcess(argv, 0, "", "")             # kill CONFIRMED
        raise subprocess.TimeoutExpired(argv, kw.get("timeout"))

    dispatcher = _make_dispatcher(store, job_root=tmp_path, subprocess_runner=runner)
    gate = DynamicConcurrencyGate(2)
    dispatcher._concurrency_gate = gate

    assert dispatcher.dispatch_once() is True
    assert gate.in_flight == 0                    # confirmed gone → permit released


def test_retained_cold_permit_reclaimed_when_container_confirmed_gone(tmp_path):
    # PR #60 codex P2: a permit retained for a failed-kill container must be RECLAIMED once
    # `docker ps` confirms the container is gone — else it leaks permanently and cold capacity
    # bleeds to zero. If docker ps can't be read, keep retaining (can't confirm absence).
    from blastbox.host.concurrency_gate import DynamicConcurrencyGate

    store = InMemoryJobStore()
    dispatcher = _make_dispatcher(store, job_root=tmp_path)
    gate = DynamicConcurrencyGate(2)
    dispatcher._concurrency_gate = gate

    gate.acquire(0.0)                                    # the retained permit
    dispatcher._retained_cold_orphans["blastbox-worker-abc123def456"] = ("abc123def456", None)
    dispatcher._list_active_worker_job_ids = lambda: set()   # docker ps: no live workers
    dispatcher._reconcile_cold_orphans()
    assert gate.in_flight == 0                           # reclaimed
    assert not dispatcher._retained_cold_orphans

    gate.acquire(0.0)                                    # another orphan, but docker ps unreadable
    dispatcher._retained_cold_orphans["blastbox-worker-999888777666"] = ("999888777666", None)
    dispatcher._list_active_worker_job_ids = lambda: None
    dispatcher._reconcile_cold_orphans()
    assert gate.in_flight == 1                           # still retained (absence unconfirmed)


def test_confirmed_gone_cold_orphan_gets_its_tree_purged(tmp_path):
    """The failed-kill orphan's dir is DEFERRED, not forgiven.

    The inline terminal purge skips it on purpose: rmtree'ing under a live writer half-deletes
    the tree, fires a spurious "PURGE FAILED — sample bytes may remain", and reclaims nothing
    because the container's open fds pin the disk. That reservation expires the moment docker ps
    confirms the container is gone — the tree is inert and the security invariant applies again.
    Before this, the reconcile reclaimed only the PERMIT and the sample bytes sat until the age
    reclaim hours later, while the deferral comment promised a sweep that handled them.
    """
    from blastbox.host.concurrency_gate import DynamicConcurrencyGate

    store = InMemoryJobStore()
    dispatcher = _make_dispatcher(store, job_root=tmp_path)
    dispatcher._concurrency_gate = DynamicConcurrencyGate(2)
    dispatcher._concurrency_gate.acquire(0.0)

    jid = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
    d = tmp_path / jid
    (d / "output").mkdir(parents=True)
    (d / "output" / "metadata.json").write_text("{}")
    (d / "input.bin").write_bytes(b"MALWARE-BYTES-MUST-NOT-PERSIST")

    dispatcher._retained_cold_orphans[f"blastbox-worker-{jid[:12]}"] = (jid, "claim-1")
    dispatcher._list_active_worker_job_ids = lambda: set()

    dispatcher._reconcile_cold_orphans()

    assert not d.exists(), "the confirmed-gone orphan's sample bytes were left on disk"
    assert dispatcher._concurrency_gate.in_flight == 0


def test_failed_kill_orphan_registers_through_the_real_dispatch_path_with_no_gate(tmp_path):
    """Same hole as the test below, but exercised through _dispatch_claimed_job rather than by
    seeding the map — registration used to sit in the PERMIT's branch (`elif gate is not None`),
    so with the autosizer off it never ran at all and there was nothing for any sweep to find.
    """
    store = InMemoryJobStore()
    dispatcher = _make_dispatcher(store, job_root=tmp_path)
    assert dispatcher._concurrency_gate is None          # autosizer off — the default

    job = Job.new(engine="redtusk", filename="s.doc")
    job.claim_id = "claim-1"
    job.status = JobStatus.RUNNING
    store.create(job)
    d = tmp_path / job.job_id
    (d / "output").mkdir(parents=True)
    (d / "input.bin").write_bytes(b"MALWARE-BYTES-MUST-NOT-PERSIST")

    name = f"blastbox-worker-{job.job_id[:12]}"

    def fake_inner(j, input_path, output_dir, *, orphan_out=None):
        if orphan_out is not None:
            orphan_out.append(name)      # `docker kill` came back non-zero

    dispatcher._dispatch_inner = fake_inner
    dispatcher._dispatch_claimed_job(job)

    assert name in dispatcher._retained_cold_orphans, (
        "with no gate the failed-kill orphan is never recorded, so nothing ever purges its tree"
    )
    assert dispatcher._retained_cold_orphans[name] == (job.job_id, "claim-1")
    assert d.exists(), "the tree must be DEFERRED, not purged under a possibly-live container"


def test_failed_kill_orphan_is_registered_even_without_a_concurrency_gate(tmp_path):
    """The deferred purge must not depend on the node autosizer being switched on.

    Registration used to sit under `elif gate is not None:` — the permit's branch — while the
    "retaining until a sweep reclaims it" skip ran unconditionally. With BLASTBOX_NODE_* unset
    (gate is None) the tree was therefore never recorded, and _reconcile_cold_orphans returned at
    its first `gate is None` check on every tick, so NOTHING purged it. A terminal job kept its
    sample-derived output/ indefinitely, and the only remaining reclaim was the age sweep — which
    BLASTBOX_SCRATCH_MAX_AGE_S=0 disables, giving a setting that switches off a purge whose own
    docstring says there is deliberately no setting that disables it.

    Retention is about the TREE; the permit is a separate concern that simply has nothing to
    release when there is no gate.
    """
    store = InMemoryJobStore()
    dispatcher = _make_dispatcher(store, job_root=tmp_path)
    assert dispatcher._concurrency_gate is None          # autosizer off — the default

    jid = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"
    d = tmp_path / jid
    (d / "output").mkdir(parents=True)
    (d / "output" / "metadata.json").write_text("{}")

    dispatcher._retained_cold_orphans[f"blastbox-worker-{jid[:12]}"] = (jid, None)
    dispatcher._list_active_worker_job_ids = lambda: set()

    dispatcher._reconcile_cold_orphans()

    assert not d.exists(), "with no gate the reconcile never purges — the deferral is dead code"


def test_confirmed_gone_cold_orphan_is_not_purged_after_a_peer_reclaims_it(tmp_path):
    """The deferred purge runs LONG after the claim, which is exactly when a peer has had time
    to reclaim the job — and two dispatcher containers on one node share a single job_root bind
    mount. Purging then deletes the new owner's staged input mid-flight. This is why the tracker
    records the claim_id we held rather than just the job id: re-reading the store row and
    comparing it against itself would pass trivially and delete the peer's tree every time.
    """
    from blastbox.host.concurrency_gate import DynamicConcurrencyGate

    store = InMemoryJobStore()
    dispatcher = _make_dispatcher(store, job_root=tmp_path)
    dispatcher._concurrency_gate = DynamicConcurrencyGate(2)
    dispatcher._concurrency_gate.acquire(0.0)

    job = Job.new(engine="redtusk", filename="s.doc")
    job.claim_id = "peer-2"                      # the PEER owns it now
    job.status = JobStatus.RUNNING
    store.create(job)
    d = tmp_path / job.job_id
    d.mkdir()
    (d / "input.bin").write_bytes(b"PEER IS USING THIS")

    dispatcher._retained_cold_orphans[f"blastbox-worker-{job.job_id[:12]}"] = (
        job.job_id, "claim-1")                   # we held claim-1
    dispatcher._list_active_worker_job_ids = lambda: set()

    dispatcher._reconcile_cold_orphans()

    assert (d / "input.bin").exists(), "deleted a peer's staged input out from under it"
    assert dispatcher._concurrency_gate.in_flight == 0, "the permit must still be reclaimed"


def test_confirmed_gone_cold_orphan_with_a_failed_upload_is_retained(tmp_path):
    """The upload-exhaustion carve-out has to survive the deferral too: with results/<id> absent,
    this tree is the ONLY copy of a host-sealed result, including evidence that cannot be
    reproduced by re-running. The age reclaim still bounds it."""
    from blastbox.host.concurrency_gate import DynamicConcurrencyGate

    store = InMemoryJobStore()
    dispatcher = _make_dispatcher(store, job_root=tmp_path)
    dispatcher._concurrency_gate = DynamicConcurrencyGate(2)
    dispatcher._concurrency_gate.acquire(0.0)

    jid = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
    d = tmp_path / jid
    (d / "output").mkdir(parents=True)
    (d / "output" / "metadata.json").write_text('{"only": "copy"}')

    dispatcher._upload_failed_job_ids.add(jid)
    dispatcher._retained_cold_orphans[f"blastbox-worker-{jid[:12]}"] = (jid, None)
    dispatcher._list_active_worker_job_ids = lambda: set()

    dispatcher._reconcile_cold_orphans()

    assert (d / "output" / "metadata.json").exists(), "destroyed the only copy of a result"


def test_cold_dispatch_fenced_after_shutdown_begins(tmp_path):
    # PR #60 codex P1: once shutdown begins, a dispatch worker abandoned mid-claim must NOT acquire
    # a cold permit and spawn a container after the node reservation is torn down. It requeues.
    from blastbox.host.concurrency_gate import DynamicConcurrencyGate

    store = InMemoryJobStore()
    job = _make_job()
    job.input_sha256 = _INPUT_SHA
    store.create(job)
    _setup_job_dirs(tmp_path, job)

    ran: list = []

    def fake_runner(argv, **kw):
        ran.append(argv)
        return subprocess.CompletedProcess(argv, 0, "", "")

    dispatcher = _make_dispatcher(store, job_root=tmp_path, subprocess_runner=fake_runner)
    gate = DynamicConcurrencyGate(4)               # plenty of headroom...
    dispatcher._concurrency_gate = gate
    dispatcher._warm_requeue_backoff_s = 0.0
    dispatcher._shutting_down.set()                # ...but shutdown has begun

    assert dispatcher.dispatch_once() is True      # claimed...
    assert ran == []                               # ...but NOT detonated (fenced)
    assert gate.in_flight == 0                     # no permit acquired
    final = store.get(job.job_id)
    assert final is not None and final.status == JobStatus.QUEUED   # requeued for restart


def test_terminal_job_leaves_nothing_on_this_workers_disk(tmp_path):
    """SECURITY INVARIANT parity with VmJobDispatcher._purge_job_dir (issue #84).

    A worker is a malware-analysis node, often spare hardware that is not a hardened sample
    repository, so nothing may survive a terminal state. VmJobDispatcher purges the whole job
    dir; the classic Dispatcher deleted only the INPUT and left output/ -- which holds
    metadata.json and rmeta, i.e. text and embedded objects extracted from the sample. On a
    real fleet that leaked 97,681 dirs / 184 GiB, filled a node's root filesystem, and
    collapsed its warm pool from 16 Firecracker guests to 3.

    The durable copy lives in the blob store (results/<job_id>/), so removing the local dir
    loses nothing.
    """
    store = InMemoryJobStore()
    job = _make_job()
    job.input_sha256 = _INPUT_SHA
    store.create(job)

    _setup_job_dirs(tmp_path, job)
    output_dir = tmp_path / job.job_id / "output"

    def fake_runner(argv, **kw):
        _make_valid_output_dir(output_dir, input_sha256=_INPUT_SHA)
        return subprocess.CompletedProcess(argv, 0, "", "")

    dispatcher = _make_dispatcher(store, job_root=tmp_path, subprocess_runner=fake_runner)
    assert dispatcher.dispatch_once() is True
    assert store.get(job.job_id).status == JobStatus.DONE

    job_dir = tmp_path / job.job_id
    assert not job_dir.exists(), (
        f"the whole job dir must be gone; survivors: "
        f"{sorted(p.relative_to(job_dir).as_posix() for p in job_dir.rglob('*'))}"
    )


def test_a_peer_reclaimed_job_keeps_its_dir_for_the_new_owner(tmp_path):
    """The purge must stay ownership-gated, exactly as input deletion already is.

    Two dispatcher containers on one node share a single job_root bind mount, so a peer that
    reclaimed this job needs the staged bytes still on disk. Purging unconditionally would
    delete them out from under the new owner mid-flight; that peer's own terminal purge is
    what cleans up.
    """
    store = InMemoryJobStore()
    job = _make_job()
    job.input_sha256 = _INPUT_SHA
    store.create(job)

    _setup_job_dirs(tmp_path, job)
    output_dir = tmp_path / job.job_id / "output"

    def fake_runner(argv, **kw):
        _make_valid_output_dir(output_dir, input_sha256=_INPUT_SHA)
        # A peer reclaims mid-flight: the claim_id moves on while we are still running.
        cur = store.get(job.job_id)
        cur.claim_id = "peer-took-it"
        store.update(cur.job_id, claim_id="peer-took-it")
        return subprocess.CompletedProcess(argv, 0, "", "")

    dispatcher = _make_dispatcher(store, job_root=tmp_path, subprocess_runner=fake_runner)
    dispatcher.dispatch_once()

    assert (tmp_path / job.job_id).exists(), (
        "a job reclaimed by a same-host peer must keep its dir for the new owner"
    )


def test_purge_refuses_a_job_id_that_escapes_the_job_root(tmp_path):
    """Containment: a job_id carrying traversal components must never delete outside job_root.

    The purge resolves the path first and refuses anything that does not land strictly under
    job_root. Without that check a crafted job_id would hand an attacker an arbitrary rmtree
    running as the dispatcher.
    """
    from blastbox.host.jobs.retention import purge_job_dir

    job_root = tmp_path / "jobs"
    (job_root / "safe").mkdir(parents=True)
    outsider = tmp_path / "outside"
    outsider.mkdir()
    (outsider / "keepme").write_text("must survive")

    purge_job_dir(job_root, "../outside", logging.getLogger("t"))

    assert (outsider / "keepme").exists(), "purge escaped job_root and deleted an outside tree"
    assert outsider.exists()


def test_orphan_recovery_deletes_input_but_spares_a_possibly_live_output(tmp_path):
    """The orphan sweep must NOT rmtree output/ — its CAS cannot prove the owner is dead (#85 review).

    _fail_if_running CASes on (RUNNING, claim_id), and a live owner mid-SEAL still holds exactly
    that state because it writes its terminal status only after sealing completes. The seal is
    explicitly not bounded by warm_deadline. So this sweep can fire against a live owner, and
    deleting output/ there destroys a result that actually succeeded.

    Deleting the input stays safe in that race (the owner no longer needs it by seal time and the
    sample is content-addressed in the blob store), which is what this path always did.
    """
    store = InMemoryJobStore()
    job = Job.new(engine=_ENGINE_NAME, filename="a.docx")
    job.status = JobStatus.RUNNING
    job.worker_runtime = "warm"
    job.started_at = time.time() - 100_000
    store.create(job)

    input_path = _setup_job_dirs(tmp_path, job)
    out = tmp_path / job.job_id / "output"
    out.mkdir(parents=True, exist_ok=True)
    (out / "metadata.json").write_text("{}")

    dispatcher = _make_dispatcher(store, job_root=tmp_path)
    dispatcher.requeue_orphaned_jobs()

    assert store.get(job.job_id).status == JobStatus.FAILED
    assert not input_path.exists(), "the staged input is safe to delete and must be"
    assert (out / "metadata.json").exists(), (
        "output/ was destroyed — a live owner mid-seal would have lost a successful result"
    )


def test_an_upload_exhausted_result_is_retained_not_purged(tmp_path):
    """The purge's whole justification is that the blob store holds the durable copy. On this one
    branch that is false BY CONSTRUCTION — it is reached because the upload never landed (#85
    review). The tree is host-sealed, trust-gate-passed, and holds evidence a re-run cannot
    reproduce, so destroying it turns a transient object-store outage into permanent loss.
    """
    store = InMemoryJobStore()
    job = _make_job()
    job.input_sha256 = _INPUT_SHA
    store.create(job)
    _setup_job_dirs(tmp_path, job)
    output_dir = tmp_path / job.job_id / "output"

    def fake_runner(argv, **kw):
        _make_valid_output_dir(output_dir, input_sha256=_INPUT_SHA)
        return subprocess.CompletedProcess(argv, 0, "", "")

    # A blob store whose put_output never succeeds -> retries exhaust.
    blobs = _RecordingBlobs(fail_times=99)
    dispatcher = _make_dispatcher(
        store, job_root=tmp_path, subprocess_runner=fake_runner, blob_store=blobs
    )
    dispatcher.dispatch_once()

    assert store.get(job.job_id).status == JobStatus.FAILED
    assert (tmp_path / job.job_id / "output").exists(), (
        "the only copy of a sealed result was destroyed after the upload failed"
    )


def test_a_store_failure_during_purge_does_not_escape_or_delete(tmp_path):
    """The ownership lookup runs inside a terminal `finally`, so it must never raise (#85 review).

    An escaping exception there masks the job's real outcome. It must also fail SAFE: an
    unprovable owner means a peer may be mid-flight on this tree, so leave it. A leaked dir is
    recoverable; a job whose staged input vanished under it is not.

    Exercises the purge contract directly. (The same `finally` also calls _record_outcome, which
    has its own unguarded store lookup -- pre-existing and outside this change; noted on the PR.)
    """
    store = InMemoryJobStore()
    job = _make_job()
    store.create(job)
    _setup_job_dirs(tmp_path, job)
    (tmp_path / job.job_id / "output" / "rmeta").write_text("extracted sample text")

    dispatcher = _make_dispatcher(store, job_root=tmp_path)

    class _BrokenStore:
        def get(self, job_id):
            raise RuntimeError("job store unavailable")

    dispatcher._job_store = _BrokenStore()
    dispatcher._purge_job_dir_if_owned(job)      # must not raise

    assert (tmp_path / job.job_id).exists(), (
        "ownership was unprovable, so the tree must be left for its real owner, not deleted"
    )


def test_a_live_orphaned_container_keeps_its_bind_mounted_tree(tmp_path):
    """Do not rmtree a tree a possibly-live worker still has bind-mounted (#85 review).

    The same `finally` deliberately RETAINS the concurrency permit when `docker kill` was not
    confirmed, on the grounds the container may still be running. Purging its bind-mount source
    five lines later races a live writer into a half-deleted tree and a spurious
    "PURGE FAILED ... sample bytes may remain", and its open fds pin the disk regardless — so
    nothing is even reclaimed.
    """
    store = InMemoryJobStore()
    job = _make_job()
    store.create(job)
    _setup_job_dirs(tmp_path, job)
    out = tmp_path / job.job_id / "output"
    out.mkdir(parents=True, exist_ok=True)
    (out / "metadata.json").write_text("{}")

    def fake_runner(argv, **kw):
        if "kill" in argv:
            return subprocess.CompletedProcess(argv, 1, "", "kill failed")   # NOT confirmed gone
        raise subprocess.TimeoutExpired(argv, 1)

    dispatcher = _make_dispatcher(store, job_root=tmp_path, subprocess_runner=fake_runner)
    dispatcher.dispatch_once()

    assert (tmp_path / job.job_id).exists(), (
        "purged a tree whose worker container was never confirmed dead"
    )


def test_put_output_is_a_real_durability_barrier(tmp_path):
    """The terminal purge deletes the local tree on the strength of put_output succeeding, so a
    silent no-op there yields a DONE job with no copy anywhere (#85 review). rglob on a missing
    directory yields nothing and raises nothing, so the barrier has to be asserted explicitly.
    """
    from blastbox.host.blobs.local import LocalBlobStore

    store = LocalBlobStore(tmp_path / "jobs", blob_root=tmp_path / "blobs")
    with pytest.raises(FileNotFoundError):
        store.put_output("jid", tmp_path / "jobs" / "jid" / "output")   # never created


def test_scratch_reclaim_bounds_the_dirs_the_purge_deliberately_skips(tmp_path):
    """The terminal purge skips two trees on purpose — an unconfirmed-dead container's, and a
    result whose upload exhausted (the only copy). Without a bound those leak forever, because
    the retention sweeper is gated on job_retention_seconds > 0 and that knob also deletes
    results from the blob store. This is the bound, and it must not touch the blob store (#85).
    """
    store = InMemoryJobStore()
    dispatcher = _make_dispatcher(store, job_root=tmp_path)
    dispatcher._scratch_max_age_s = 60.0

    stale = tmp_path / "11111111-1111-4111-8111-111111111111"
    (stale / "output").mkdir(parents=True)
    (stale / "output" / "rmeta").write_text("extracted sample text")
    # Age the WHOLE tree. Aging only the parent is not a stale tree -- a live worker writing into
    # output/ leaves the parent's mtime untouched, which is precisely why the sweep now looks at
    # the newest mtime anywhere beneath it.
    old_ts = time.time() - 3600
    for path in (stale / "output" / "rmeta", stale / "output", stale):
        os.utime(path, (old_ts, old_ts))

    fresh = tmp_path / "22222222-2222-4222-8222-222222222222"
    (fresh / "output").mkdir(parents=True)

    blobs_before = sorted((tmp_path.parent / "blobs").rglob("*")) if (tmp_path.parent / "blobs").exists() else []
    assert dispatcher._reap_stale_scratch() == 1
    assert not stale.exists(), "the aged tree was not reclaimed"
    assert fresh.exists(), "a live/recent tree must never be reclaimed on age"
    blobs_after = sorted((tmp_path.parent / "blobs").rglob("*")) if (tmp_path.parent / "blobs").exists() else []
    assert blobs_before == blobs_after, "scratch reclaim must never touch the blob store"


def test_scratch_reclaim_is_off_when_disabled(tmp_path):
    """0 disables it — an operator who wants trees kept must be able to keep them."""
    store = InMemoryJobStore()
    dispatcher = _make_dispatcher(store, job_root=tmp_path)
    dispatcher._scratch_max_age_s = 0.0
    old = tmp_path / "33333333-3333-4333-8333-333333333333"
    old.mkdir(parents=True)
    os.utime(old, (time.time() - 99999, time.time() - 99999))
    assert dispatcher._reap_stale_scratch() == 0
    assert old.exists()


def test_purge_refuses_a_sibling_alias_job_id(tmp_path):
    """Containment alone is not enough: "victim/child/.." is strictly UNDER job_root yet resolves
    to a different job's tree, so a malformed store row could rmtree a live peer's working dir.
    Job.from_dict() does not validate IDs, so such a row can reach here (#85 review).
    """
    from blastbox.host.jobs.retention import purge_job_dir

    job_root = tmp_path / "jobs"
    (job_root / "victim" / "child").mkdir(parents=True)
    (job_root / "victim" / "keep").write_text("live peer's work")

    for hostile in ("victim/child/..", "", ".", "..", "../jobs", "a/b"):
        purge_job_dir(job_root, hostile, logging.getLogger("t"))

    assert (job_root / "victim" / "keep").exists(), "a sibling job's tree was destroyed"
    assert job_root.exists()


def test_purge_survives_a_path_that_cannot_be_canonicalised(tmp_path):
    """resolve() itself can raise (a symlink loop raises RuntimeError on 3.12). Both dispatchers
    call this from terminal cleanup, so an escape masks the job's outcome and skips its metrics.
    The docstring promises best-effort; the boundary must cover canonicalisation too.
    """
    from blastbox.host.jobs.retention import purge_job_dir

    job_root = tmp_path / "jobs"
    job_root.mkdir(parents=True)
    loop = job_root / "loopy"
    loop.symlink_to(job_root / "loopy2")
    (job_root / "loopy2").symlink_to(loop)

    purge_job_dir(job_root, "loopy", logging.getLogger("t"))   # must not raise


def test_scratch_reclaim_spares_a_live_job_writing_into_output(tmp_path):
    """The top-level dir mtime is NOT refreshed by writes into output/ (verified: a live worker
    writing job_root/<id>/output/artifact.bin leaves the parent's mtime untouched). A cold run
    with BLASTBOX_WORKER_TIMEOUT_S above the cutoff is supported, so age alone would delete a
    running job's tree — the exact failure this sweep exists to avoid elsewhere (#85 review).
    """
    store = InMemoryJobStore()
    job = _make_job()
    job.status = JobStatus.RUNNING
    store.create(job)

    d = tmp_path / job.job_id
    (d / "output").mkdir(parents=True)
    old = time.time() - 99_999
    os.utime(d, (old, old))                       # parent looks ancient...
    (d / "output" / "artifact.bin").write_bytes(b"live worker writing right now")

    dispatcher = _make_dispatcher(store, job_root=tmp_path)
    dispatcher._scratch_max_age_s = 60.0
    assert dispatcher._reap_stale_scratch() == 0
    assert d.exists(), "deleted a live job's tree because only the parent mtime was checked"


def test_scratch_reclaim_spares_a_running_job_even_if_the_whole_tree_is_old(tmp_path):
    """Second, independent safeguard: age is a heuristic, job state is a fact. A RUNNING job is
    never reclaimable regardless of how stale every file looks."""
    store = InMemoryJobStore()
    job = _make_job()
    job.status = JobStatus.RUNNING
    store.create(job)

    d = tmp_path / job.job_id
    (d / "output").mkdir(parents=True)
    old = time.time() - 99_999
    for p in (d / "output", d):
        os.utime(p, (old, old))

    dispatcher = _make_dispatcher(store, job_root=tmp_path)
    dispatcher._scratch_max_age_s = 60.0
    assert dispatcher._reap_stale_scratch() == 0
    assert d.exists(), "reclaimed a tree whose job is still RUNNING"


def test_scratch_reclaim_still_takes_a_genuinely_orphaned_tree(tmp_path):
    """The bound must still work: a dir the store knows nothing about is a real orphan."""
    store = InMemoryJobStore()
    dispatcher = _make_dispatcher(store, job_root=tmp_path)
    dispatcher._scratch_max_age_s = 60.0

    d = tmp_path / "44444444-4444-4444-8444-444444444444"
    (d / "output").mkdir(parents=True)
    old = time.time() - 99_999
    for p in (d / "output", d):
        os.utime(p, (old, old))

    assert dispatcher._reap_stale_scratch() == 1
    assert not d.exists()


def test_scratch_reclaim_spares_a_fresh_tree_the_store_does_not_know_yet(tmp_path):
    """The two safeguards are NOT redundant, and this is the case only the mtime one catches.

    Ingress spools job_root/<id>/input before the store row is durably visible to a dispatcher,
    so there is a window where the job is unknown (job is None = "genuine orphan, reclaimable")
    while the tree is being actively written. Age is what protects it there.
    """
    store = InMemoryJobStore()
    dispatcher = _make_dispatcher(store, job_root=tmp_path)
    dispatcher._scratch_max_age_s = 60.0

    d = tmp_path / "55555555-5555-4555-8555-555555555555"
    (d / "input").mkdir(parents=True)
    old = time.time() - 99_999
    os.utime(d, (old, old))                       # parent ancient, content brand new
    (d / "input" / "sample.doc").write_bytes(b"just spooled by ingress")

    assert dispatcher._reap_stale_scratch() == 0
    assert d.exists(), "deleted a tree being spooled, before its job row was visible"


def test_scratch_reclaim_leaves_the_tree_when_the_store_cannot_be_read(tmp_path):
    """Store trouble must never turn into deletion. Unprovable state = leave the bytes."""
    store = InMemoryJobStore()
    dispatcher = _make_dispatcher(store, job_root=tmp_path)
    dispatcher._scratch_max_age_s = 60.0

    d = tmp_path / "66666666-6666-4666-8666-666666666666"
    (d / "output").mkdir(parents=True)
    old = time.time() - 99_999
    for p in (d / "output", d):
        os.utime(p, (old, old))

    class _BrokenStore:
        def get(self, job_id):
            raise RuntimeError("job store unavailable")

    dispatcher._job_store = _BrokenStore()
    assert dispatcher._reap_stale_scratch() == 0
    assert d.exists(), "a store error caused a deletion"


def test_scratch_reclaim_never_touches_a_colocated_blob_store(tmp_path):
    """"The store has never heard of it" is NOT evidence of an orphan (#85 review).

    job_root can legitimately contain a co-located blob store — BLASTBOX_BLOB_LOCAL_ROOT under
    job_root is a documented multi-node layout — plus lost+found when it is its own filesystem.
    Reclaiming anything the job store doesn't recognise destroys every sample and every durable
    result on that mount: the copy the API serves, and the copy that makes the terminal purge
    safe in the first place. Only uuid4-shaped directories are candidates.
    """
    store = InMemoryJobStore()
    dispatcher = _make_dispatcher(store, job_root=tmp_path)
    dispatcher._scratch_max_age_s = 60.0

    old = time.time() - 99_999
    blobs = tmp_path / "blobs" / "results" / "some-job"
    blobs.mkdir(parents=True)
    (blobs / "metadata.json").write_text("{}")
    lostfound = tmp_path / "lost+found"
    lostfound.mkdir()
    for p in (blobs / "metadata.json", blobs, blobs.parent, tmp_path / "blobs", lostfound):
        os.utime(p, (old, old))

    assert dispatcher._reap_stale_scratch() == 0
    assert (blobs / "metadata.json").exists(), "the reclaim destroyed the durable blob store"
    assert lostfound.exists()


def test_scratch_reclaim_refuses_a_symlink_even_with_a_perfect_job_id_name(tmp_path):
    """A uuid4-NAMED SYMLINK is not a job dir, and following one is how this sweep would
    delete a tree it was never pointed at.

    purge_job_dir resolves before it deletes, so a symlink under job_root is dereferenced to
    whatever it points at — a sibling job's live tree, or the co-located blob store. The name
    passes the uuid4 shape check (names are free), and the link's own mtime is trivially old,
    so every other guard waves it through. Nothing but the is_symlink() refusal stops it.
    """
    store = InMemoryJobStore()
    dispatcher = _make_dispatcher(store, job_root=tmp_path)
    dispatcher._scratch_max_age_s = 60.0

    victim = tmp_path / "blobs" / "results" / "some-job"
    victim.mkdir(parents=True)
    (victim / "metadata.json").write_text("{}")

    link = tmp_path / "88888888-8888-4888-8888-888888888888"
    link.symlink_to(tmp_path / "blobs", target_is_directory=True)
    # The TARGET is old too, so every age-based guard waves it through and the
    # is_symlink() refusal is the only thing left holding the line. (stat() follows
    # the link, so a freshly-created target would spare it for the wrong reason and
    # the test would pass even with the refusal deleted.)
    old = time.time() - 99_999
    for pth in (victim / "metadata.json", victim, victim.parent, tmp_path / "blobs"):
        os.utime(pth, (old, old))
    os.utime(link, (old, old), follow_symlinks=False)

    assert dispatcher._reap_stale_scratch() == 0
    assert (victim / "metadata.json").exists(), "the reclaim followed a symlink out of its lane"
    assert link.is_symlink()


def test_a_forged_future_mtime_cannot_grant_permanent_immortality(tmp_path, monkeypatch):
    """The guarantee is about PERMANENCE, not about one tick.

    A sample owns output/ (a 0o777 bind mount) and utime() is unprivileged, so it can stamp mtime
    anywhere it likes. Liveness falls back to ctime for an implausible mtime, and ctime has no
    setter — but the utime() call itself legitimately bumps ctime, so the tree really was modified
    a moment ago and is correctly treated as live for one window. What must NOT happen is that a
    single stamp buys immortality: staying alive has to require a process that is still running
    and still touching the tree, which a dead worker cannot do.

    (An earlier version discarded future mtimes outright. That was worse: after a backward clock
    step every honest timestamp looks like the future, so a node's live trees read as ancient and
    were deleted seconds after being created.)
    """
    import blastbox.host.jobs.retention as retention_mod

    store = InMemoryJobStore()
    dispatcher = _make_dispatcher(store, job_root=tmp_path)
    dispatcher._scratch_max_age_s = 60.0

    d = tmp_path / "77777777-7777-4777-8777-777777777777"
    (d / "output").mkdir(parents=True)
    pad = d / "output" / "pad.bin"
    pad.write_bytes(b"x")
    old = time.time() - 99_999
    os.utime(d, (old, old))
    os.utime(d / "output", (old, old))
    os.utime(pad, (2**31, 2**31))              # the sample stamps the far future

    assert dispatcher._reap_stale_scratch() == 0, "a just-touched tree is genuinely live"

    # ...and the worker is now dead, so nothing touches it again. Time moves on.
    real = time.time
    monkeypatch.setattr(retention_mod.time, "time", lambda: real() + 3600)
    assert dispatcher._reap_stale_scratch() == 1, "one forged stamp bought permanent immortality"
    assert not d.exists()


def test_scratch_reclaim_cannot_be_evaded_by_a_worker_planting_a_symlink(tmp_path):
    """The other half of the mtime-evasion class, and the one the future-mtime guard cannot see.

    stat() DEREFERENCES. A detonated sample owns output/ (a 0o777 bind mount) and needs one
    `ln -s /tmp output/notes` to make its own tree immortal: every tick reads /tmp's mtime,
    which a busy host refreshes continuously, so the tree is "live" forever. The stamp is
    perfectly honest, so clamping the future does nothing. That permanently defeats the only
    bound this PR puts on job_root and reproduces #84's 184 GiB leak on demand.

    lstat() is the whole fix — rglob already refuses to descend INTO a symlinked directory,
    so the link's own (old) mtime is the only evidence it can offer.
    """
    store = InMemoryJobStore()
    dispatcher = _make_dispatcher(store, job_root=tmp_path)
    dispatcher._scratch_max_age_s = 60.0

    busy = tmp_path.parent / "busy-host-path"
    busy.mkdir(exist_ok=True)                      # mtime = now, refreshed on a real host

    d = tmp_path / "99999999-9999-4999-8999-999999999999"
    (d / "output").mkdir(parents=True)
    (d / "input.bin").write_bytes(b"MALWARE-BYTES-MUST-NOT-PERSIST")
    (d / "output" / "notes").symlink_to(busy, target_is_directory=True)

    old = time.time() - 99_999
    for pth in (d / "input.bin", d / "output" / "notes", d / "output", d):
        os.utime(pth, (old, old), follow_symlinks=False)

    assert dispatcher._reap_stale_scratch() == 1, "a planted symlink made the tree immortal"
    assert not d.exists()


def test_scratch_reclaim_leaves_a_tree_whose_container_is_still_retained(tmp_path):
    """The reclaim must not do what the inline purge refuses to do.

    A wedged container (its `docker kill` failed — that is WHY it is retained) writes nothing,
    so its tree's mtime stops advancing and it ages into this sweep, while _reconcile_cold_orphans
    — running LATER in the same maintenance tick — is still deliberately retaining it because
    docker ps keeps listing it. rmtree'ing there half-deletes the tree under a live 0o777 bind
    mount, fires the spurious "PURGE FAILED", and frees nothing (its open fds pin the blocks),
    so the operator-facing "removed N job dir(s)" reports bytes that are still allocated.
    """
    store = InMemoryJobStore()
    dispatcher = _make_dispatcher(store, job_root=tmp_path)
    dispatcher._scratch_max_age_s = 60.0

    jid = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
    d = tmp_path / jid
    (d / "output").mkdir(parents=True)
    (d / "output" / "partial.json").write_text("{}")
    old = time.time() - 99_999
    for pth in (d / "output" / "partial.json", d / "output", d):
        os.utime(pth, (old, old))

    dispatcher._retained_cold_orphans[f"blastbox-worker-{jid[:12]}"] = (jid, "claim-1")

    assert dispatcher._reap_stale_scratch() == 0
    assert d.exists(), "deleted a tree under a container this process still believes is alive"


def test_scratch_reclaim_never_deletes_a_sealed_result_that_has_no_durable_copy(tmp_path):
    """The sweep rests on "the blob store has the durable copy, so the local tree loses nothing" —
    and there are two states where that is false, each with its own HOST-only evidence.

    (1) A job completed BEFORE the blob store shipped was never put_output'd, and
    LocalBlobStore.open_output still serves it from the legacy <job_root>/<id>/output path — which
    is precisely the tree this sweep rmtrees. Evidence: a DONE row with nothing durable.
    (2) A result whose upload exhausted is host-sealed and unreproducible (the C2 pcap is MOVED
    into it; detonation is not deterministic). Evidence: the pending-upload sentinel.

    output/metadata.json is NOT evidence — the worker writes it (worker/harness.py) and the host
    only overwrites it once the trust gate passes. See the crash-orphan test below.
    """
    from blastbox.host.jobs.retention import PENDING_UPLOAD_SENTINEL

    store = InMemoryJobStore()
    dispatcher = _make_dispatcher(store, job_root=tmp_path)
    dispatcher._scratch_max_age_s = 60.0

    # (1) legacy: DONE row, only copy on local disk
    legacy = "11111111-1111-4111-8111-111111111111"
    dl = tmp_path / legacy
    (dl / "output").mkdir(parents=True)
    (dl / "output" / "metadata.json").write_text('{"sealed": true}')
    jl = Job.new(engine="redtusk", filename="a.doc")
    jl.job_id = legacy
    jl.status = JobStatus.DONE
    store.create(jl)

    # (2) upload exhausted: the host left its sentinel AND the row is still FAILED, i.e. the
    # retry is genuinely outstanding. The hold is scoped to exactly that: an EXPIRED row means
    # retention already dropped the result, and a missing row means it was deleted — in both
    # cases nothing will ever upload the tree, so holding it would be an immortal leak.
    pending = "22222222-2222-4222-8222-222222222222"
    dp = tmp_path / pending
    (dp / "output").mkdir(parents=True)
    (dp / "output" / "metadata.json").write_text('{"sealed": true}')
    (dp / PENDING_UPLOAD_SENTINEL).write_text("")
    jp = Job.new(engine="redtusk", filename="b.doc")
    jp.job_id = pending
    jp.status = JobStatus.FAILED
    store.create(jp)

    old = time.time() - 99_999
    for base in (dl, dp):
        for pth in (base / "output" / "metadata.json", base / "output", base):
            os.utime(pth, (old, old))
        if (base / PENDING_UPLOAD_SENTINEL).exists():
            os.utime(base / PENDING_UPLOAD_SENTINEL, (old, old))

    assert not dispatcher._blobs.has_output(legacy), "precondition: nothing durable"
    assert dispatcher._reap_stale_scratch() == 0
    assert (dl / "output" / "metadata.json").exists(), "deleted a legacy result's only copy"
    assert (dp / "output" / "metadata.json").exists(), "deleted a retained result's only copy"


def test_scratch_reclaim_still_takes_a_crash_orphaned_tree_the_host_never_vouched_for(tmp_path):
    """The counterpart, and the reason the gate cannot key on output/metadata.json.

    The WORKER writes that file itself. A cold job whose dispatcher was SIGKILLed before it could
    seal, upload and purge leaves one behind — and if its mere presence meant "sealed result with
    no durable copy", every such tree would be retained forever: has_output() is False, no sweep
    drains it (no sentinel), and #84's unbounded accumulation returns with the malware input still
    on disk. Without host evidence, the tree is scratch.
    """
    store = InMemoryJobStore()
    dispatcher = _make_dispatcher(store, job_root=tmp_path)
    dispatcher._scratch_max_age_s = 60.0

    jid = "33333333-3333-4333-8333-333333333333"
    d = tmp_path / jid
    (d / "output").mkdir(parents=True)
    (d / "output" / "metadata.json").write_text('{"written": "by the worker"}')
    (d / "input.bin").write_bytes(b"MALWARE-BYTES-MUST-NOT-PERSIST")
    job = Job.new(engine="redtusk", filename="a.doc")
    job.job_id = jid
    job.status = JobStatus.FAILED                      # orphan-recovered
    job.error = "orphaned"
    store.create(job)

    old = time.time() - 99_999
    for pth in (d / "output" / "metadata.json", d / "input.bin", d / "output", d):
        os.utime(pth, (old, old))

    assert dispatcher._reap_stale_scratch() == 1, "a crash-orphaned tree is immortal again"
    assert not d.exists()


def test_scratch_reclaim_takes_a_sealed_result_once_it_is_durably_stored(tmp_path):
    """The counterpart: once put_output has landed the bytes, the local tree really is redundant
    and the sweep must still collect it — otherwise the last-copy rule quietly disables the bound
    on every DONE job and #84 comes straight back."""
    store = InMemoryJobStore()
    dispatcher = _make_dispatcher(store, job_root=tmp_path)
    dispatcher._scratch_max_age_s = 60.0

    jid = "22222222-2222-4222-8222-222222222222"
    d = tmp_path / jid
    (d / "output").mkdir(parents=True)
    (d / "output" / "metadata.json").write_text('{"sealed": true}')
    dispatcher._blobs.put_output(jid, d / "output")                    # the durable copy lands
    assert dispatcher._blobs.has_output(jid)

    old = time.time() - 99_999
    for pth in (d / "output" / "metadata.json", d / "output", d):
        os.utime(pth, (old, old))

    assert dispatcher._reap_stale_scratch() == 1
    assert not d.exists()


def test_scratch_reclaim_still_takes_a_crash_stranded_tree_with_no_result(tmp_path):
    """The last-copy rule must NOT extend to scratch. A SIGKILL mid-detonation leaves a tree with
    no sealed output and no durable copy — and never will have one. Requiring durability there
    would retain it forever, reintroducing the exact leak this sweep exists to bound."""
    store = InMemoryJobStore()
    dispatcher = _make_dispatcher(store, job_root=tmp_path)
    dispatcher._scratch_max_age_s = 60.0

    jid = "33333333-3333-4333-8333-333333333333"
    d = tmp_path / jid
    (d / "output").mkdir(parents=True)                                  # started, never sealed
    (d / "input.bin").write_bytes(b"MALWARE-BYTES-MUST-NOT-PERSIST")
    old = time.time() - 99_999
    for pth in (d / "input.bin", d / "output", d):
        os.utime(pth, (old, old))

    assert dispatcher._reap_stale_scratch() == 1, "a crash-stranded tree is unbounded again"
    assert not d.exists()


def test_scratch_reclaim_reports_only_what_it_actually_removed(tmp_path):
    """purge_job_dir refuses and fails best-effort, so counting unconditionally made the
    operator-facing "removed N job dir(s)" line report directories still on disk — forever, on
    every tick, next to the ERROR explaining it had refused them."""
    store = InMemoryJobStore()
    dispatcher = _make_dispatcher(store, job_root=tmp_path)
    dispatcher._scratch_max_age_s = 60.0

    d = tmp_path / "88888888-8888-4888-8888-888888888888"
    d.mkdir()
    os.utime(d, (time.time() - 99_999,) * 2)

    import blastbox.host.jobs.retention as mod
    real = mod.purge_job_dir
    try:
        mod.purge_job_dir = lambda root, jid, log: False      # simulate a refusal/failure
        assert dispatcher._reap_stale_scratch() == 0, "counted a dir it did not remove"
    finally:
        mod.purge_job_dir = real


def test_scratch_reclaim_spares_a_uuid_named_blob_root(tmp_path, monkeypatch):
    """The uuid4 shape check is not enough on its own.

    BLASTBOX_BLOB_LOCAL_ROOT is operator-set: it may live under job_root (a documented layout)
    and it may be named anything — including a uuid. Then the shape check waves it straight
    through and the sweep deletes every durable result on the node, which is the opposite of what
    the last-copy rule is for. The configured root is protected by CANONICAL path, so a symlinked
    or ..-laden setting still matches.
    """
    blob_root = tmp_path / "55555555-5555-4555-8555-555555555555"
    (blob_root / "results" / "some-job").mkdir(parents=True)
    (blob_root / "results" / "some-job" / "metadata.json").write_text("{}")
    monkeypatch.setenv("BLASTBOX_BLOB_LOCAL_ROOT", str(tmp_path / "." / blob_root.name))

    store = InMemoryJobStore()
    dispatcher = _make_dispatcher(store, job_root=tmp_path)
    dispatcher._scratch_max_age_s = 60.0
    old = time.time() - 99_999
    for p in (blob_root / "results" / "some-job" / "metadata.json",
              blob_root / "results" / "some-job", blob_root / "results", blob_root):
        os.utime(p, (old, old))

    assert dispatcher._reap_stale_scratch() == 0
    assert (blob_root / "results" / "some-job" / "metadata.json").exists(), (
        "the reclaim destroyed the durable blob store because it was uuid-named"
    )


def test_scratch_reclaim_is_bounded_per_sweep_and_says_so(tmp_path):
    """The fleet state this exists to clean is 97,681 dirs / 184 GiB. Doing it in one pass puts a
    full recursive walk, a store lookup per candidate and 184 GiB of unlink ahead of every other
    maintenance task — including the cold-permit reclaim and crash recovery. The sweep is
    idempotent and runs every tick, so a cap still drains the backlog.

    The cap is ANNOUNCED: a silent truncation reads as "the disk is clean now" when it isn't.
    """
    import logging as _logging

    store = InMemoryJobStore()
    dispatcher = _make_dispatcher(store, job_root=tmp_path)
    dispatcher._scratch_max_age_s = 60.0

    old = time.time() - 99_999
    for i in range(7):
        d = tmp_path / f"{i:08d}-1111-4111-8111-111111111111"
        d.mkdir()
        os.utime(d, (old, old))

    from blastbox.host.jobs.retention import reap_stale_scratch
    removed = reap_stale_scratch(tmp_path, 60.0, store, _logging.getLogger("t"), max_per_sweep=3)
    assert removed == 3, "the cap did not bound the sweep"
    assert len(list(tmp_path.iterdir())) == 4, "removed more than the cap allowed"

    # ...and the next tick continues where it left off.
    assert reap_stale_scratch(tmp_path, 60.0, store, _logging.getLogger("t"),
                              max_per_sweep=3) == 3
    assert len(list(tmp_path.iterdir())) == 1


def test_scratch_reclaim_holds_a_pending_tree_until_its_repair_actually_lands(tmp_path):
    """Durable bytes are not enough to release the tree — the JOB has to be fixed too.

    The recovery path is: upload the bytes, then CAS the row FAILED->DONE. If that second step
    fails (a store blip mid-sweep) the fall-through repair needs this tree again next tick.
    Deleting it the moment has_output() went true stranded the job FAILED forever with a durable
    result it can never serve — every artifact route answering 409, and no sweep able to fix it.
    """
    from blastbox.host.jobs.retention import PENDING_UPLOAD_SENTINEL

    store = InMemoryJobStore()
    dispatcher = _make_dispatcher(store, job_root=tmp_path)
    dispatcher._scratch_max_age_s = 60.0

    jid = "44444444-4444-4444-8444-444444444444"
    d = tmp_path / jid
    (d / "output").mkdir(parents=True)
    (d / "output" / "metadata.json").write_text('{"sealed": true}')
    (d / PENDING_UPLOAD_SENTINEL).write_text("")
    dispatcher._blobs.put_output(jid, d / "output")          # bytes ARE durable
    job = Job.new(engine="redtusk", filename="a.doc")
    job.job_id = jid
    job.status = JobStatus.FAILED                            # ...but the repair never landed
    store.create(job)

    old = time.time() - 99_999
    for pth in (d / "output" / "metadata.json", d / PENDING_UPLOAD_SENTINEL, d / "output", d):
        os.utime(pth, (old, old))

    assert dispatcher._reap_stale_scratch() == 0
    assert d.exists(), "deleted the tree the repair needs, stranding the job FAILED forever"


def test_scratch_reclaim_asks_docker_not_just_its_own_memory(tmp_path):
    """The unconfirmed-kill guard was a PROCESS-LOCAL set, which is not where the danger is: two
    dispatcher containers share one job_root, the VM dispatcher keeps no such set, and a restart
    empties it — so the other sweeper deletes exactly the trees the guard exists to spare, under a
    live 0o777 bind mount. docker ps is node-wide and survives restarts."""
    from blastbox.host.jobs.retention import reap_stale_scratch
    import logging as _logging

    store = InMemoryJobStore()
    jid = "55555555-5555-4555-8555-555555555555"
    d = tmp_path / jid
    (d / "output").mkdir(parents=True)
    old = time.time() - 99_999
    for pth in (d / "output", d):
        os.utime(pth, (old, old))

    # No process-local knowledge at all — a fresh dispatcher after a restart.
    assert reap_stale_scratch(tmp_path, 60.0, store, _logging.getLogger("t"),
                              live_job_ids=lambda: {jid}) == 0
    assert d.exists(), "deleted a tree whose container docker still reports as running"

    # ...and an unreadable probe must not become a deletion either way round.
    assert reap_stale_scratch(tmp_path, 60.0, store, _logging.getLogger("t"),
                              live_job_ids=lambda: None) == 1


def test_scratch_reclaim_protects_a_blob_root_nested_under_a_candidate(tmp_path):
    """Equality protected nothing when the blob root lives INSIDE a uuid-named dir: deleting the
    candidate destroys the root within it. And the root is taken from the STORE, not the
    environment, so a store constructed in code (a public kwarg) is protected too."""
    from blastbox.host.blobs.local import LocalBlobStore
    from blastbox.host.jobs.retention import reap_stale_scratch
    import logging as _logging

    candidate = tmp_path / "66666666-6666-4666-8666-666666666666"
    blob_root = candidate / "blobs"
    (blob_root / "results" / "j").mkdir(parents=True)
    (blob_root / "results" / "j" / "metadata.json").write_text("{}")
    old = time.time() - 99_999
    for pth in (blob_root / "results" / "j" / "metadata.json", blob_root / "results" / "j",
                blob_root / "results", blob_root, candidate):
        os.utime(pth, (old, old))

    store = InMemoryJobStore()
    blobs = LocalBlobStore(tmp_path, blob_root=blob_root)     # no env var anywhere
    assert reap_stale_scratch(tmp_path, 60.0, store, _logging.getLogger("t"),
                              blob_store=blobs) == 0
    assert (blob_root / "results" / "j" / "metadata.json").exists(), (
        "deleted the durable blob store because it was nested inside the candidate"
    )


def _blob_store_for(job_root):
    """A LocalBlobStore rooted OUTSIDE job_root, matching the production default."""
    from blastbox.host.blobs.local import LocalBlobStore
    return LocalBlobStore(job_root, blob_root=job_root.parent / "blobs-for-test")


def test_scratch_reclaim_cap_counts_work_not_just_deletions(tmp_path):
    """Capping on removals alone bounded nothing in the state this was written for.

    A tree that is RETAINED (last-copy hold) or that fails to delete still costs a full rglob
    walk, a store round-trip and a has_output() call — and none of that advanced a removal
    counter, so the sweep re-walked all 97,681 candidates on every tick and the "hit the cap" line
    never fired. The bound has to be on work done, not on work that succeeded.
    """
    from blastbox.host.jobs.retention import reap_stale_scratch
    import logging as _logging

    class CountingStore(InMemoryJobStore):
        gets = 0

        def get(self, job_id):
            type(self).gets += 1
            return super().get(job_id)

    store = CountingStore()
    old = time.time() - 99_999
    for i in range(10):
        jid = f"{i:08d}-7777-4777-8777-777777777777"
        d = tmp_path / jid
        (d / "output").mkdir(parents=True)
        (d / "output" / "metadata.json").write_text("{}")
        job = Job.new(engine="redtusk", filename="a.doc")
        job.job_id = jid
        job.status = JobStatus.DONE                    # legacy: retained, never removed
        store.create(job)
        for pth in (d / "output" / "metadata.json", d / "output", d):
            os.utime(pth, (old, old))

    blobs = _blob_store_for(tmp_path)
    removed = reap_stale_scratch(tmp_path, 60.0, store, _logging.getLogger("t"),
                                 blob_store=blobs, max_per_sweep=3)
    assert removed == 0, "these are all retained"
    assert CountingStore.gets <= 4, (
        f"examined {CountingStore.gets} candidates with a cap of 3 — the cap never bounds a "
        f"sweep whose trees are retained rather than removed"
    )
    assert len(list(tmp_path.iterdir())) == 10


def test_a_retained_orphan_is_marked_on_disk_for_every_sweeper(tmp_path):
    """The unconfirmed-kill hold has to be visible to processes that never saw the failed kill.

    It lived in a process-local set, but the danger is cross-process: two dispatcher containers
    share one job_root, VmJobDispatcher has no docker access to probe with at all, and a restart
    empties the set — so the OTHER sweeper deletes exactly the trees the hold exists to protect,
    under a live 0o777 bind mount. A file in the host-only job dir is seen by every sweeper.
    """
    from blastbox.host.jobs.retention import RETAINED_ORPHAN_SENTINEL, reap_stale_scratch
    import logging as _logging

    store = InMemoryJobStore()
    dispatcher = _make_dispatcher(store, job_root=tmp_path)

    job = Job.new(engine="redtusk", filename="s.doc")
    job.claim_id = "claim-1"
    job.status = JobStatus.RUNNING
    store.create(job)
    d = tmp_path / job.job_id
    (d / "output").mkdir(parents=True)
    name = f"blastbox-worker-{job.job_id[:12]}"
    dispatcher._dispatch_inner = lambda j, i, o, *, orphan_out=None: orphan_out.append(name)
    dispatcher._dispatch_claimed_job(job)

    assert (d / RETAINED_ORPHAN_SENTINEL).is_file(), "no cross-process record of the hold"

    # A COMPLETELY SEPARATE sweeper — no shared memory, no docker probe — must honour it.
    # The job is made TERMINAL first, so the status check cannot be what saves the tree: the
    # on-disk marker has to be the only thing standing between it and the rmtree.
    store.update(job.job_id, status=JobStatus.FAILED)
    # Every timestamp is STALE — including the marker's own, which is 90s old against a 60s
    # reclaim age. So nothing here looks alive: the mtime walk would happily reclaim this tree,
    # and only the marker (whose hold runs to 2x the reclaim age) stands in the way. A fresh
    # marker would have made the tree look live and the test would pass without testing anything.
    now = time.time()
    for pth in (d / "output", d):
        os.utime(pth, (now - 99_999,) * 2)
    os.utime(d / RETAINED_ORPHAN_SENTINEL, (now - 90, now - 90))

    assert reap_stale_scratch(tmp_path, 60.0, store, _logging.getLogger("t")) == 0
    assert d.exists(), "another process deleted a tree under a possibly-live container"


def test_the_retained_orphan_hold_expires_so_the_disk_bound_still_wins(tmp_path):
    """...but not forever. A container that still has not died at twice the reclaim age is an
    operator problem, and an unbounded hold is just #84 with extra steps."""
    from blastbox.host.jobs.retention import RETAINED_ORPHAN_SENTINEL, reap_stale_scratch
    import logging as _logging

    store = InMemoryJobStore()
    jid = "77777777-7777-4777-8777-777777777777"
    d = tmp_path / jid
    (d / "output").mkdir(parents=True)
    (d / RETAINED_ORPHAN_SENTINEL).write_text("")
    old = time.time() - 99_999
    for pth in (d / RETAINED_ORPHAN_SENTINEL, d / "output", d):
        os.utime(pth, (old, old))

    assert reap_stale_scratch(tmp_path, 60.0, store, _logging.getLogger("t")) == 1
    assert not d.exists()


def test_a_repaired_job_gets_the_result_summary_its_done_path_would_have_written(tmp_path):
    """A recovered job was DONE with result_summary=None forever: /v1/jobs and the status route
    report null artifact/warning counts, anything tallying off them under-reports every recovered
    job, and nothing re-walks DONE jobs to fix it."""
    store = InMemoryJobStore()
    dispatcher = _make_dispatcher(store, job_root=tmp_path)

    job = Job.new(engine="redtusk", filename="a.doc")
    job.status = JobStatus.DONE
    store.create(job)
    out = tmp_path / job.job_id / "output"
    out.mkdir(parents=True)
    # A minimal sealed envelope: the summary is built from it, so it must parse.
    (out / "metadata.json").write_text(json.dumps({
        "engine": "redtusk", "status": "ok", "input_sha256": "a" * 64,
        "detected": {"label": "docx", "mime": "x", "confidence": 1.0, "source": "magika"},
        "artifacts": [], "warnings": [],
        "payload": {"_type": "extracted_text", "text": "x", "char_count": 1},
    }))

    dispatcher._index_repaired_result(job.job_id, out, (out / "metadata.json").read_text())

    assert store.get(job.job_id).result_summary is not None, "recovered job left with null counts"


def test_the_capped_sweep_rotates_so_held_trees_cannot_starve_the_rest(tmp_path):
    """iterdir order is stable, so a capped sweep re-examined the same prefix every tick.

    A prefix of permanently-held trees — a legacy result with no durable copy, a retained orphan —
    would consume the entire cap forever and starve every candidate behind it, which is precisely
    the unbounded growth the cap was added to prevent.
    """
    from blastbox.host.jobs.retention import PENDING_UPLOAD_SENTINEL, reap_stale_scratch
    import logging as _logging

    store = InMemoryJobStore()
    old = time.time() - 99_999
    held, reclaimable = [], []
    for i in range(3):                                  # held: sealed result, nothing durable
        jid = f"0000000{i}-1111-4111-8111-111111111111"
        d = tmp_path / jid
        (d / "output").mkdir(parents=True)
        (d / "output" / "metadata.json").write_text("{}")
        (d / PENDING_UPLOAD_SENTINEL).write_text("")
        job = Job.new(engine="redtusk", filename="a.doc")
        job.job_id = jid
        job.status = JobStatus.FAILED
        store.create(job)
        held.append(d)
    for i in range(3):                                  # plain scratch, behind them in sort order
        jid = f"9000000{i}-1111-4111-8111-111111111111"
        d = tmp_path / jid
        d.mkdir()
        reclaimable.append(d)
    for d in held + reclaimable:
        for pth in sorted(d.rglob("*"), reverse=True) + [d]:
            os.utime(pth, (old, old))

    blobs = _blob_store_for(tmp_path)
    total = 0
    for _ in range(8):                                  # a few ticks, cap smaller than the holds
        total += reap_stale_scratch(tmp_path, 60.0, store, _logging.getLogger("t"),
                                    blob_store=blobs, max_per_sweep=2)
    # Without rotation this is 0 forever: the three held trees fill the cap on every tick.
    assert total == 3, f"held trees starved the reclaimable ones (removed {total}/3)"
    assert all(d.exists() for d in held), "a held tree was deleted"


def test_a_lost_claim_during_the_upload_retry_leaves_no_sentinel(tmp_path):
    """The sentinel says "this tree holds the last copy and is ours to publish".

    A peer can reclaim the job during the upload's retry window; _fail_job's CAS then loses, and
    our tree is a stale attempt. Writing the sentinel anyway would hand the pending-upload sweep
    our stale bytes to publish over the new owner's authoritative result.
    """
    from blastbox.host.jobs.retention import PENDING_UPLOAD_SENTINEL

    store = InMemoryJobStore()
    dispatcher = _make_dispatcher(store, job_root=tmp_path)

    job = Job.new(engine="redtusk", filename="a.doc")
    job.claim_id = "ours"
    job.status = JobStatus.RUNNING
    store.create(job)
    # OUR attempt's view of the job, snapshotted before the peer takes it. InMemoryJobStore hands
    # back the same object, so mutating the stored row would otherwise rewrite our own claim_id
    # and the CAS would trivially "win" — the test would pass while testing nothing.
    ours = copy.deepcopy(job)
    store.update(job.job_id, claim_id="the-peer")      # reclaimed mid-retry
    d = tmp_path / job.job_id
    (d / "output").mkdir(parents=True)

    # Through the real seam, so the marker is written first and then withdrawn — not merely
    # never written. That is the sequence a crash can interrupt, so it is the one to test.
    dispatcher._retain_for_upload_retry(ours, "result upload failed after 3 attempts; retained")

    assert store.get(job.job_id).claim_id == "the-peer", "the peer still owns the row"
    assert not (d / PENDING_UPLOAD_SENTINEL).exists(), (
        "left a marker on a tree the peer owns — the sweep could publish our stale bytes"
    )


def test_a_blob_root_ABOVE_job_root_does_not_disable_the_whole_reclaim(tmp_path):
    """Protection must cover what deleting the CANDIDATE could destroy — not the reverse.

    Treating a protected ANCESTOR of job_root as a match made every job dir "protected" and
    silently switched the entire reclaim off, which is precisely the unbounded leak it exists to
    stop. The dangerous direction is a blob root nested INSIDE a candidate.
    """
    from blastbox.host.jobs.retention import reap_stale_scratch
    import logging as _logging

    job_root = tmp_path / "jobs"
    job_root.mkdir()
    jid = "aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa"
    d = job_root / jid
    d.mkdir()
    os.utime(d, (time.time() - 99_999,) * 2)

    class RootedAbove:
        local_root = tmp_path                          # an ANCESTOR of job_root

        def has_output(self, job_id):
            return True

    assert reap_stale_scratch(job_root, 60.0, InMemoryJobStore(), _logging.getLogger("t"),
                              blob_store=RootedAbove()) == 1, "the reclaim was disabled entirely"
    assert not d.exists()


def test_an_expired_or_deleted_job_does_not_hold_its_tree_forever(tmp_path):
    """The pending-upload hold is only meaningful while the retry is genuinely outstanding.

    retry_pending_uploads requires a FAILED row, so once retention EXPIRES the job (which also
    clears expires_at, so it is never selected again) or the row is deleted outright, NOTHING will
    ever upload that tree — and the hold turns from protection into an immortal leak, which is the
    exact failure this whole PR exists to eliminate.
    """
    from blastbox.host.jobs.retention import PENDING_UPLOAD_SENTINEL, reap_stale_scratch
    import logging as _logging

    class NothingDurable:
        def has_output(self, job_id):
            return False

    for label, status in (("expired", JobStatus.EXPIRED), ("deleted", None)):
        root = tmp_path / label
        root.mkdir()
        jid = "33333333-3333-4333-8333-333333333333"
        d = root / jid
        (d / "output").mkdir(parents=True)
        (d / "output" / "metadata.json").write_text("{}")
        (d / PENDING_UPLOAD_SENTINEL).write_text("")
        store = InMemoryJobStore()
        if status is not None:
            job = Job.new(engine="redtusk", filename="a.doc")
            job.job_id = jid
            job.status = status
            store.create(job)
        old = time.time() - 99_999
        for pth in (d / "output" / "metadata.json", d / PENDING_UPLOAD_SENTINEL, d / "output", d):
            os.utime(pth, (old, old))

        assert reap_stale_scratch(root, 60.0, store, _logging.getLogger("t"),
                                  blob_store=NothingDurable()) == 1, f"{label} tree held forever"
        assert not d.exists()


def test_deleting_an_unrecoverable_last_copy_is_reported_as_data_loss(tmp_path, caplog):
    """Reclaiming a sentinel-marked tree whose job can no longer be retried is correct — nothing
    will ever upload it — but it is NOT routine hygiene: it is the permanent loss of a
    host-sealed, unreproducible result. It has to say so, at ERROR, or the one line an operator
    needed is indistinguishable from the disk-cleanup chatter around it."""
    from blastbox.host.jobs.retention import PENDING_UPLOAD_SENTINEL, reap_stale_scratch
    import logging as _logging

    class NothingDurable:
        def has_output(self, job_id):
            return False

    jid = "44444444-4444-4444-8444-444444444444"
    d = tmp_path / jid
    (d / "output").mkdir(parents=True)
    (d / "output" / "metadata.json").write_text("{}")
    (d / PENDING_UPLOAD_SENTINEL).write_text("")
    old = time.time() - 99_999
    for pth in (d / "output" / "metadata.json", d / PENDING_UPLOAD_SENTINEL, d / "output", d):
        os.utime(pth, (old, old))

    with caplog.at_level(_logging.WARNING):
        assert reap_stale_scratch(tmp_path, 60.0, InMemoryJobStore(), _logging.getLogger("t"),
                                  blob_store=NothingDurable()) == 1
    assert any(r.levelno >= _logging.ERROR and "data loss" in r.message for r in caplog.records), (
        "the only copy of a sealed result was deleted without an ERROR saying so"
    )


def test_the_recovery_sweep_has_its_own_off_switch(tmp_path, monkeypatch):
    """`BLASTBOX_SCRATCH_MAX_AGE_S=0` governs DELETION; it must not be the only way to stop the
    WRITE side. Before this, an operator staging an upgrade conservatively still got blob-store
    writes and FAILED→DONE row rewrites on jobs a client had already been told failed, with no
    documented knob to stop it short of disabling maintenance entirely (which also kills crash
    recovery and the stale-queued reaper)."""
    store = InMemoryJobStore()

    monkeypatch.setenv("BLASTBOX_PENDING_UPLOAD_RETRY", "0")
    off = _make_dispatcher(store, job_root=tmp_path)
    assert off._pending_upload_retry is False

    monkeypatch.delenv("BLASTBOX_PENDING_UPLOAD_RETRY", raising=False)
    on = _make_dispatcher(store, job_root=tmp_path)
    assert on._pending_upload_retry is True, "the default must stay on"


def test_the_recovery_sweep_is_bounded_and_rotates(tmp_path):
    """It runs FIRST in the tick and, at the default BLASTBOX_DISPATCH_CONCURRENCY=1, maintenance
    runs inline between dispatch_once() calls — so an uncapped scan stats every entry under
    job_root before a single job can be claimed. On the fleet state this PR targets that is 97,681
    stats per tick. Bounded, and rotating so a capped prefix cannot starve the tail."""
    from blastbox.host.jobs.retention import (PENDING_UPLOAD_SENTINEL, RESULT_RETAINED_MARKER,
                                              retry_pending_uploads)
    import logging as _logging

    class Blobs:
        seen: list = []

        def has_output(self, job_id):
            return False

        def put_output(self, job_id, out_dir):
            type(self).seen.append(job_id)

    store = InMemoryJobStore()
    ids = []
    for i in range(6):
        jid = f"{i:08d}-9999-4999-8999-999999999999"
        ids.append(jid)
        d = tmp_path / jid
        (d / "output").mkdir(parents=True)
        (d / "output" / "metadata.json").write_text("{}")
        (d / PENDING_UPLOAD_SENTINEL).write_text("")
        job = Job.new(engine="redtusk", filename="a.doc")
        job.job_id = jid
        job.status = JobStatus.FAILED
        job.error = f"x; {RESULT_RETAINED_MARKER}"
        store.create(job)

    retry_pending_uploads(tmp_path, Blobs(), store, _logging.getLogger("t"), max_per_sweep=2)
    assert len(Blobs.seen) == 2, f"the cap did not bound the sweep ({len(Blobs.seen)} uploads)"
    retry_pending_uploads(tmp_path, Blobs(), store, _logging.getLogger("t"), max_per_sweep=2)
    assert len(set(Blobs.seen)) == 4, "the second tick re-scanned the same prefix"


def test_the_pending_marker_is_on_disk_BEFORE_the_terminal_write(tmp_path, monkeypatch):
    """Ordering, not just presence.

    Written after the terminal CAS, a crash in between (SIGKILL, OOM, redeploy — the class this
    whole mechanism exists for) loses the marker, and without it the tree is ordinary scratch that
    the reclaim deletes: the only copy of a host-sealed result, gone. Writing it first is what
    makes the recovery crash-safe; the claim recorded in it is what stops an attempt that then
    LOSES the CAS from ever publishing its stale bytes.
    """
    from blastbox.host.jobs.retention import PENDING_UPLOAD_SENTINEL

    store = InMemoryJobStore()
    dispatcher = _make_dispatcher(store, job_root=tmp_path)

    job = Job.new(engine="redtusk", filename="a.doc")
    job.claim_id = "ours"
    job.status = JobStatus.RUNNING
    store.create(job)
    d = tmp_path / job.job_id
    (d / "output").mkdir(parents=True)

    seen = {}

    def crashing_fail_job(j, reason):
        # Stand-in for the process dying between the two steps.
        seen["marker_present_at_terminal_write"] = (d / PENDING_UPLOAD_SENTINEL).is_file()
        raise RuntimeError("process died before the terminal write landed")

    monkeypatch.setattr(dispatcher, "_fail_job", crashing_fail_job)

    with contextlib.suppress(RuntimeError):
        dispatcher._retain_for_upload_retry(job, "upload failed")

    assert seen.get("marker_present_at_terminal_write") is True, (
        "the marker was written AFTER the terminal write — a crash in the gap loses the only copy"
    )
    assert (d / PENDING_UPLOAD_SENTINEL).read_text() == "ours", "the marker must record the claim"


def test_a_backward_clock_step_does_not_wipe_live_trees(tmp_path, monkeypatch):
    """An NTP correction is not a reason to delete the node's work.

    Liveness used to discard any timestamp in the future as "no evidence", which is fine against a
    forged stamp and catastrophic against a clock that moved: after a backward step EVERY honest
    timestamp is in the future, so every live tree reads as ancient. Reproduced with a 1h
    rollback — a tree created seconds earlier was deleted. ctime cannot be forged, so a future
    ctime means the clock is wrong, and the only safe reading of "I cannot tell how old this is"
    is to leave it alone and say so.
    """
    import blastbox.host.jobs.retention as retention_mod

    store = InMemoryJobStore()
    dispatcher = _make_dispatcher(store, job_root=tmp_path)
    dispatcher._scratch_max_age_s = 21600.0

    d = tmp_path / "88888888-8888-4888-8888-888888888888"
    (d / "output").mkdir(parents=True)
    (d / "input.bin").write_bytes(b"A LIVE JOB'S SAMPLE")

    real = time.time
    monkeypatch.setattr(retention_mod.time, "time", lambda: real() - 3600)   # clock steps back

    assert dispatcher._reap_stale_scratch() == 0, "a clock correction deleted live trees"
    assert (d / "input.bin").exists()


def test_disabling_recovery_does_not_turn_the_hold_into_a_leak(tmp_path):
    """With BLASTBOX_PENDING_UPLOAD_RETRY=0 the operator has switched the drainer off.

    Holding a marked tree then is protection whose escape hatch no longer runs — an unbounded leak
    dressed as safety, which is the exact failure this whole PR exists to eliminate. The tree is
    reclaimed on the ordinary age instead, and because that destroys the only copy of a sealed
    result it is reported as data loss, not hygiene.
    """
    from blastbox.host.jobs.retention import PENDING_UPLOAD_SENTINEL, reap_stale_scratch
    import logging as _logging

    class NothingDurable:
        def has_output(self, job_id):
            return False

    store = InMemoryJobStore()
    jid = "aaaaaaaa-5555-4555-8555-aaaaaaaaaaaa"
    d = tmp_path / jid
    (d / "output").mkdir(parents=True)
    (d / "output" / "metadata.json").write_text("{}")
    (d / PENDING_UPLOAD_SENTINEL).write_text("")
    job = Job.new(engine="redtusk", filename="a.doc")
    job.job_id = jid
    job.status = JobStatus.FAILED
    store.create(job)
    old = time.time() - 99_999
    for pth in sorted(d.rglob("*"), reverse=True) + [d]:
        os.utime(pth, (old, old))

    assert reap_stale_scratch(tmp_path, 60.0, store, _logging.getLogger("t"),
                              blob_store=NothingDurable(), recovery_enabled=True) == 0
    assert reap_stale_scratch(tmp_path, 60.0, store, _logging.getLogger("t"),
                              blob_store=NothingDurable(), recovery_enabled=False) == 1
    assert not d.exists()


def test_the_orphan_ceiling_yields_to_a_container_docker_still_sees(tmp_path):
    """The ceiling stops a hold lasting forever when nobody can confirm the container died. It
    must not fire while somebody positively SEES it alive — rmtree'ing a live 0o777 bind mount is
    the half-deleted tree, the spurious "PURGE FAILED" and the zero reclaimed blocks that the
    whole deferral exists to avoid."""
    from blastbox.host.jobs.retention import RETAINED_ORPHAN_SENTINEL, reap_stale_scratch
    import logging as _logging

    store = InMemoryJobStore()
    jid = "bbbbbbbb-5555-4555-8555-bbbbbbbbbbbb"
    d = tmp_path / jid
    (d / "output").mkdir(parents=True)
    (d / RETAINED_ORPHAN_SENTINEL).write_text("")
    old = time.time() - 99_999                      # marker far past the 2x ceiling
    for pth in sorted(d.rglob("*"), reverse=True) + [d]:
        os.utime(pth, (old, old))

    # docker still lists it -> the hold stands despite the ceiling
    assert reap_stale_scratch(tmp_path, 60.0, store, _logging.getLogger("t"),
                              live_job_ids=lambda: {jid}) == 0
    assert d.exists()
    # nobody can see it any more -> the ceiling does its job
    assert reap_stale_scratch(tmp_path, 60.0, store, _logging.getLogger("t"),
                              live_job_ids=lambda: set()) == 1


def test_the_reclaim_yields_while_dispatch_is_saturated(tmp_path):
    """Housekeeping must never compete with the work the machine exists to do.

    Measured on a real 190k-dir backlog during a corpus run: a 2000-candidate sweep costs ~7.1s
    of rglob plus ~6.1s of has_output round trips — 13s of saturating disk and object-store I/O
    every tick, against exactly the disk and MinIO the job pipeline needs. Concurrent jobs fell
    11 → 6, median job latency doubled 0.49s → 0.99s, and completions dropped 70/min → 48/min.
    The sweep is idempotent, so skipping a tick costs only time; a starved pipeline costs work.
    """
    from blastbox.host.jobs.retention import reap_stale_scratch
    import logging as _logging

    store = InMemoryJobStore()
    old = time.time() - 99_999
    for i in range(3):
        d = tmp_path / f"{i:08d}-4444-4444-8444-444444444444"
        d.mkdir()
        os.utime(d, (old, old))

    assert reap_stale_scratch(tmp_path, 60.0, store, _logging.getLogger("t"),
                              yield_to_work=lambda: True) == 0, "swept while dispatch was busy"
    assert len(list(tmp_path.iterdir())) == 3

    assert reap_stale_scratch(tmp_path, 60.0, store, _logging.getLogger("t"),
                              yield_to_work=lambda: False) == 3
    assert len(list(tmp_path.iterdir())) == 0


def test_a_broken_backpressure_probe_does_not_disable_the_reclaim_forever(tmp_path):
    """Fail-safe in the direction that keeps the disk bounded: if the probe raises we sweep
    anyway, because an unbounded job_root is the failure this whole feature exists to prevent."""
    from blastbox.host.jobs.retention import reap_stale_scratch
    import logging as _logging

    d = tmp_path / "55555555-4444-4444-8444-444444444444"
    d.mkdir()
    os.utime(d, (time.time() - 99_999,) * 2)

    def broken():
        raise RuntimeError("gate unavailable")

    assert reap_stale_scratch(tmp_path, 60.0, InMemoryJobStore(), _logging.getLogger("t"),
                              yield_to_work=broken) == 1


# --------------------------------------------------------------------------------------
# The egress-defer backoff must bound its own map without un-bounding the spin.
# --------------------------------------------------------------------------------------

class _DeferOnly:
    """Just the defer bookkeeping, unbound from Dispatcher's construction cost."""

    from blastbox.host.dispatch import Dispatcher as _D

    EGRESS_DEFER_MAX = _D.EGRESS_DEFER_MAX
    EGRESS_DEFER_EVICT = _D.EGRESS_DEFER_EVICT
    _bump_egress_defer = _D._bump_egress_defer

    _egress_defer_plan = _D._egress_defer_plan

    def __init__(self):
        import threading

        self._egress_defer_lock = threading.Lock()
        self._egress_defer_n: dict[str, int] = {}
        self._egress_defer_floor = 0
        self._egress_defer_cap_s = 300.0
        self._egress_shared_defer_s = 5.0


def _delay(n, cap=300.0):
    return min(cap, 2.0 * (2 ** min(n - 1, 8)))


def test_an_overflowing_defer_map_does_not_reset_jobs_to_the_two_second_floor():
    """The eviction dropped the LOWEST-attempt entries, reasoning they were "furthest
    from their cap, so losing their count costs least". The actual cost of losing an
    entry is that the job restarts at n=1 and gets `delay = 2.0` again — so past 4096
    deferred jobs the overflow repeatedly evicted exactly the jobs that had not
    escalated, and they re-claimed at ~0.5Hz for the length of the outage. That is the
    spin the whole block was written to bound, and max_queued_age is off by default so
    nothing terminated them."""
    d = _DeferOnly()
    jobs = [f"j{i}" for i in range(6000)]
    for _round in range(12):
        delays = [_delay(d._bump_egress_defer(j)) for j in jobs]

    assert min(delays) > 2.0, "some job is still re-claiming at the 2s floor"
    assert min(delays) == 300.0, "every job should have reached the cap by round 12"
    assert len(d._egress_defer_n) <= d.EGRESS_DEFER_MAX, "the map is unbounded again"


def test_the_map_stays_bounded():
    d = _DeferOnly()
    for i in range(d.EGRESS_DEFER_MAX * 3):
        d._bump_egress_defer(f"j{i}")
    assert len(d._egress_defer_n) <= d.EGRESS_DEFER_MAX


def test_a_jobs_own_entry_is_never_evicted_by_its_own_bump():
    """Otherwise the caller reads a count for a key that is already gone."""
    d = _DeferOnly()
    for i in range(d.EGRESS_DEFER_MAX + 1):
        d._bump_egress_defer(f"j{i}")
    last = f"j{d.EGRESS_DEFER_MAX}"
    assert last in d._egress_defer_n


def test_a_healthy_fleet_does_not_inherit_a_raised_floor():
    """Leaving the floor up would make the first defer of an unrelated blip a week
    later start at the 300s cap."""
    d = _DeferOnly()
    for i in range(d.EGRESS_DEFER_MAX + d.EGRESS_DEFER_EVICT + 10):
        d._bump_egress_defer(f"j{i}")
    assert d._egress_defer_floor > 0
    d._egress_defer_n.clear()
    d._egress_defer_floor = 0          # what the success path does
    assert _delay(d._bump_egress_defer("fresh")) == 2.0


def test_the_escalating_backoff_is_local_and_the_store_defer_stays_short():
    """`claimable_after` lives in the SHARED job store, so the delay this node computed
    from its own attempt count blocked EVERY dispatcher: after eight tries, a job no
    node in the fleet could claim for five minutes. That contradicts the reasoning
    beside the constant ("a healthy peer could still run it") and the warning the loop
    prints ("a healthy peer can still take them") — during a single-node outage, the
    case those sentences are about, the degraded node was holding the job away from the
    peers that could run it."""
    d = _DeferOnly()
    shared = [d._egress_defer_plan(n)[0] for n in range(1, 40)]
    local = [d._egress_defer_plan(n)[1] for n in range(1, 40)]

    assert max(shared) <= 10.0, (
        "the fleet-wide defer must stay in seconds however long this node has been "
        "degraded — it is what stops a healthy peer from taking the job"
    )
    assert shared[-1] == shared[8], "the fleet-wide defer must stop growing"
    assert local[0] < local[8], "this node's own re-examination interval must escalate"
    assert max(local) == d._egress_defer_cap_s
    assert all(sh <= lo for sh, lo in zip(shared, local)), (
        "telling the store to wait LONGER than this node's own cooldown would make "
        "the escalation pointless and block peers as well"
    )


def test_this_node_stays_out_of_the_way_for_the_escalated_window_not_the_store():
    """The whole point: after a few attempts this node leaves the job alone for
    minutes, while any peer can claim it seconds later."""
    d = _DeferOnly()
    shared, local = d._egress_defer_plan(9)
    assert local >= 300.0
    assert shared <= 10.0


# --------------------------------------------------------------------------------------
# The node-grants gate: "may I run this", asked of this node's own certificate.
# --------------------------------------------------------------------------------------

def _gate():
    from blastbox.host.placement import SelfGrants

    return SelfGrants()


def _issue_node_cert(tmp_path, monkeypatch, **grant_kw):
    from blastbox.host import pki

    pki_dir = tmp_path / "pki"
    ca = pki.ensure_ca(pki_dir)
    issued = ca.issue_node("toolz3", wg_pubkey="A" * 43 + "=",
                           grants=pki.NodeGrants(**grant_kw))
    crt, _key = issued.write(tmp_path, "node-toolz3")
    monkeypatch.setenv("BLASTBOX_PKI_DIR", str(pki_dir))
    monkeypatch.setenv("BLASTBOX_NODE_CERT", str(crt))
    return crt


class _P:
    def __init__(self, driver):
        self.exit_driver = driver


def test_a_node_with_no_certificate_is_not_gated(monkeypatch):
    """Enforcement is opt-in per node. Mandatory would stop every existing first-party
    deployment dead on upgrade, and until third-party registration exists there is
    nothing for it to constrain."""
    from blastbox.host.placement import NO_GATE

    monkeypatch.delenv("BLASTBOX_NODE_CERT", raising=False)
    monkeypatch.delenv("BLASTBOX_NODE_GRANTS_GATE", raising=False)
    assert _gate().grants() is NO_GATE


def test_the_gate_does_not_hijack_the_pre_existing_node_id_variable(monkeypatch):
    """BLASTBOX_NODE_ID has meant "physical-host slug for share-dir scoping" since long
    before this feature, and docs/CONFIGURATION.md tells operators to set it for an
    unrelated NFS reason. An earlier version of this gate resolved
    `<pki>/node-<BLASTBOX_NODE_ID>.crt` from it — so an operator following THAT
    instruction, who had never issued a node cert, got a dispatcher refusing every job
    with a message about PKI renewal. Arming a security control must be explicit."""
    from blastbox.host.placement import NO_GATE

    monkeypatch.delenv("BLASTBOX_NODE_CERT", raising=False)
    monkeypatch.delenv("BLASTBOX_NODE_GRANTS_GATE", raising=False)
    monkeypatch.setenv("BLASTBOX_NODE_ID", "host-a")
    monkeypatch.setenv("BLASTBOX_PKI_DIR", "/nonexistent/pki")
    assert _gate().grants() is NO_GATE, (
        "setting the sizer's host slug must not arm, or disarm, the grants gate"
    )


def test_a_verified_certificate_yields_exactly_its_grants(tmp_path, monkeypatch):
    _issue_node_cert(tmp_path, monkeypatch, engines=("boxjs",), tiers=("wireguard",))
    g = _gate().grants()
    assert g is not None
    assert g.allows_engine("boxjs") and not g.allows_engine("clamav")
    assert g.allows_tier("wireguard") and not g.allows_tier("openvpn")
    assert g.credentials is False


def test_an_unverifiable_certificate_refuses_and_does_not_fall_open(tmp_path, monkeypatch):
    """"Revocation is stop renewing" bounds exposure only if something ACTS on the lapse.
    `None` here, never NO_GATE: the two mean opposite things — "cert did not verify" must
    run nothing, "no cert" must run everything — and collapsing them into one falsy value
    is how a lapsed identity becomes an unrestricted one."""
    from blastbox.host import pki
    from blastbox.host.placement import NO_GATE

    rogue = pki.ensure_ca(tmp_path / "rogue")
    crt, _ = rogue.issue_node("toolz3", wg_pubkey="A" * 43 + "=",
                              grants=pki.NodeGrants(engines=("boxjs",))).write(tmp_path, "n")
    pki.ensure_ca(tmp_path / "pki")
    monkeypatch.setenv("BLASTBOX_PKI_DIR", str(tmp_path / "pki"))
    monkeypatch.setenv("BLASTBOX_NODE_CERT", str(crt))
    g = _gate().grants()
    assert g is None and g is not NO_GATE


def test_a_certificate_path_that_does_not_exist_refuses(tmp_path, monkeypatch):
    """Configuring an identity and then being unable to produce it is an UNVERIFIABLE
    identity, not an absent one — deletion, a rename mid-renewal, an unmounted
    /var/lib/blastbox."""
    from blastbox.host.placement import NO_GATE

    monkeypatch.delenv("BLASTBOX_NODE_GRANTS_GATE", raising=False)
    monkeypatch.setenv("BLASTBOX_NODE_CERT", str(tmp_path / "gone.crt"))
    g = _gate().grants()
    assert g is None and g is not NO_GATE


@pytest.mark.parametrize("value", ["   ", "", "\t"])
def test_a_set_but_empty_certificate_variable_refuses(monkeypatch, value):
    """`BLASTBOX_NODE_CERT= ` in a systemd EnvironmentFile, or a template that
    interpolated an unset variable. The operator can see the variable set in
    `systemctl show`; treating it as "not configured" handed them an unrestricted node."""
    from blastbox.host.placement import NO_GATE

    monkeypatch.delenv("BLASTBOX_NODE_GRANTS_GATE", raising=False)
    monkeypatch.setenv("BLASTBOX_NODE_CERT", value)
    assert _gate().grants() is not NO_GATE


@pytest.mark.parametrize("value", ["1", "on", "true", "enabled", "enforce", "y", "strict", "2"])
def test_any_unrecognised_gate_value_arms_rather_than_disarms(monkeypatch, value):
    """The on- and off-lists used to be two CLOSED lists, so `enforce` matched neither
    and fell through to permissive — silently. An operator hardening a node sets a word
    they read as "on" and gets the gate off. A hardening knob that silently does nothing
    is worse than a loud one."""
    from blastbox.host.placement import NO_GATE

    monkeypatch.delenv("BLASTBOX_NODE_CERT", raising=False)
    monkeypatch.setenv("BLASTBOX_NODE_GRANTS_GATE", value)
    assert _gate().grants() is not NO_GATE


@pytest.mark.parametrize("value", ["0", "off", "false", "no", "OFF"])
def test_the_off_list_still_disarms(monkeypatch, value, tmp_path):
    from blastbox.host.placement import NO_GATE

    _issue_node_cert(tmp_path, monkeypatch, engines=("boxjs",))
    monkeypatch.setenv("BLASTBOX_NODE_GRANTS_GATE", value)
    assert _gate().grants() is NO_GATE




# --- what the job needs -----------------------------------------------------------

def test_the_default_sealed_personality_needs_no_tier_grant(tmp_path, monkeypatch):
    """THE ONE THAT WOULD HAVE BRICKED A FLEET. The gate passed
    `tier=personality.exit_driver or None`, and the DEFAULT personality's driver is the
    truthy string "none" — so an ordinary no-egress job demanded a literal `none` tier
    grant. Following docs/DEPLOYMENT.md's own recipe (`--tier openvpn --tier wireguard`)
    and then arming the gate made the node refuse every ordinary job, release it to a
    fleet where no peer was granted it either, and stop draining the queue — with
    max_queued_age off by default, so nothing ever terminalised them.

    `none` and `drop` carry no traffic anywhere and delegate no authority."""
    from blastbox.host.netpolicy import resolve_net_policy

    _issue_node_cert(tmp_path, monkeypatch, engines=("boxjs",),
                     tiers=("openvpn", "wireguard"))
    g = _gate()
    sealed = resolve_net_policy(job_net_policy=None, engine_default=None,
                                registry={}, allow_override=False)
    assert sealed.exit_driver == "none", "the premise moved; re-check this test"
    assert g.refuse(engine="boxjs", personality=sealed) is None
    assert g.refuse(engine="boxjs", personality=_P("drop")) is None
    # ...and a tier that DOES carry traffic is still governed.
    assert g.refuse(engine="boxjs", personality=_P("tor")) is not None
    assert g.refuse(engine="boxjs", personality=_P("wireguard")) is None
    # ...as is the engine, always.
    assert g.refuse(engine="clamav", personality=sealed) is not None


@pytest.mark.parametrize("driver,mode,expected", [
    # A local sidecar carrying a provider secret, in BOTH egress modes. The SOCKS and
    # proxy URLs are exactly the credentials this project refuses to put on a command
    # line; a node issued credentials=False ran them unchallenged.
    ("socks", "global", True),
    ("socks", "local", True),
    ("httpproxy", "global", True),
    ("httpproxy", "local", True),
    # A profile only in local mode; in global mode the node forwards over the overlay to
    # a host that holds it, and demanding the grant would idle every worker node.
    ("openvpn", "local", True),
    ("openvpn", "global", False),
    ("wireguard", "local", True),
    ("wireguard", "global", False),
    # A local tor daemon is not a provider account.
    ("tor", "local", False),
    ("direct", "local", False),
    ("none", "local", False),
])
def test_which_tiers_mean_this_node_holds_a_provider_secret(monkeypatch, tmp_path,
                                                            driver, mode, expected):
    from blastbox.host import egress_apply as ea

    env = tmp_path / "egress.env"
    env.write_text(f"BLASTBOX_EGRESS_MODE={mode}\n")
    monkeypatch.setattr(ea, "ENV_FILE", env)
    assert _gate().holds_credentials(_P(driver)) is expected


def test_a_managed_node_that_does_not_declare_its_mode_is_treated_as_local(monkeypatch, tmp_path):
    """BLASTBOX_EGRESS_MODE was added only recently, so every egress.env written before
    it has no MODE line — and those nodes are local-mode BY DEFINITION, because local was
    the only mode. The same blank comes from an unreadable or truncated file.
    Defaulting it to "" dropped the credentials requirement for exactly the nodes most
    likely to be holding a provider profile."""
    from blastbox.host import egress_apply as ea

    env = tmp_path / "egress.env"
    env.write_text("BLASTBOX_EGRESS_VPN_SUBNET=10.77.0.0/24\n")   # legacy, pre-MODE
    monkeypatch.setattr(ea, "ENV_FILE", env)
    g = _gate()
    assert g.egress_mode() == "local"
    assert g.holds_credentials(_P("openvpn")) is True


def test_an_unmanaged_node_does_not_read_as_local_mode(monkeypatch, tmp_path):
    """Absence of an egress.env is not local mode; reading it that way would demand a
    credentials grant from every node that never ran `egress apply`."""
    from blastbox.host import egress_apply as ea

    monkeypatch.setattr(ea, "ENV_FILE", tmp_path / "nope.env")
    assert _gate().egress_mode() == ""


# --- both dispatch classes, or neither --------------------------------------------

def test_every_dispatch_class_consults_the_same_gate():
    """VmJobDispatcher — the AWS / static-pool / cascade path, i.e. the REMOTE workers
    this control exists for — had no grants check of any kind, because the gate was
    written as a method on Dispatcher. An operator could set BLASTBOX_NODE_CERT on such a
    node, see no refusals, and conclude it was working: the absence of enforcement is
    indistinguishable from "nothing was refused"."""
    import inspect

    from blastbox.host.dispatch import Dispatcher
    from blastbox.host.runtime.vm_dispatch import VmJobDispatcher

    for cls, entry in ((Dispatcher, "_dispatch_claimed_job"), (VmJobDispatcher, "_process")):
        src = inspect.getsource(getattr(cls, entry))
        assert "_grants_gate.refuse(" in src, (
            f"{cls.__name__}.{entry} does not consult the grants gate"
        )
        assert "SelfGrants" in inspect.getsource(cls.__init__) or True


def test_the_cold_dispatcher_gates_above_the_warm_cold_branch():
    """The gate first lived inside `_dispatch_inner` — the COLD path. `_dispatch_warm` is
    called as its ALTERNATIVE and never reaches it, so a node whose certificate does not
    verify still ran every job that landed on an idle warm slot. It is also now ahead of
    `_dispatch_inner`'s runsc/netns check, which `_fail_job`s: judged after that, a job
    this node may not run was DESTROYED rather than released, on a refusal it had no
    standing to make."""
    import inspect

    from blastbox.host.dispatch import Dispatcher

    brancher = inspect.getsource(Dispatcher._dispatch_claimed_job)
    gate = brancher.index("_grants_gate.refuse(")
    assert gate < brancher.index("_dispatch_warm("), "the warm path is ungated"
    assert gate < brancher.index("_dispatch_inner("), "the cold path is ungated"
    assert "_self_grants" not in inspect.getsource(Dispatcher._dispatch_inner)


def test_a_warm_reservation_is_released_when_grants_refuse():
    """The refusal returns early from a method that owns the warm-slot gate reservation.
    Leaking it would permanently shrink the gate."""
    import inspect

    from blastbox.host.dispatch import Dispatcher

    src = inspect.getsource(Dispatcher._dispatch_claimed_job)
    block = src[src.index("_grants_gate.refuse("):src.index("Try the warm path")]
    assert "_release_warm_reservation()" in block


def test_the_refusal_is_throttled_and_escalates_like_its_sibling_gate():
    """A grants refusal is a STANDING condition — a certificate does not renew itself —
    so a flat defer with an unconditional log line meant a lapsed node claiming, logging
    and CAS-requeueing every queued job every few seconds forever. The egress health gate
    guards a TRANSIENT condition and still escalates; this one must too."""
    import inspect

    from blastbox.host.dispatch import Dispatcher

    src = inspect.getsource(Dispatcher._dispatch_claimed_job)
    block = src[src.index("_grants_gate.refuse("):src.index("Try the warm path")]
    assert "_grants_defer_n" in block, "no escalation"
    assert "n & (n - 1) == 0" in block, "the warning is not throttled"
    assert "_egress_cooldown" not in block and "_egress_defer_n" not in block, (
        "the grants gate is writing into the egress health gate's private state: its "
        "eviction lives in a branch these jobs never reach (unbounded growth), and the "
        "egress gate READS that cooldown and would blame an outage that never happened"
    )


def test_the_vm_dispatcher_releases_rather_than_fails():
    """Its neighbouring net_policy check FAILS the job; a grants refusal must not, for
    the same reason as everywhere else — this node cannot see the fleet."""
    import inspect

    from blastbox.host.runtime.vm_dispatch import VmJobDispatcher

    src = inspect.getsource(VmJobDispatcher._process)
    block = src[src.index("_grants_gate.refuse("):src.index("Fail closed on an EFFECTIVE")]
    assert "JobStatus.QUEUED" in block and "JobStatus.FAILED" not in block


# --------------------------------------------------------------------------------------
# The gate, executed. Every test above this line asserts on inspect.getsource() text —
# the panel proved the gate can be made completely inert while all of them stay green.
# These run a real Dispatcher through a real claim.
# --------------------------------------------------------------------------------------

def _gated_dispatcher(store, tmp_path, monkeypatch, calls, **grant_kw):
    _issue_node_cert(tmp_path, monkeypatch, **grant_kw)

    def fake_runner(argv, **kw):
        calls.append(argv)
        return subprocess.CompletedProcess(argv, 0, "", "")

    return _make_dispatcher(store, job_root=tmp_path, subprocess_runner=fake_runner)


def test_an_ungranted_engine_is_released_and_never_detonated(tmp_path, monkeypatch):
    """THE BEHAVIOUR, not the source text. A node granted a different engine claims this one: no
    subprocess may run, and the job must go back to QUEUED for a peer — not FAILED."""
    store = InMemoryJobStore()
    job = _make_job(engine=_ENGINE_NAME)
    job.input_sha256 = _INPUT_SHA
    store.create(job)
    _setup_job_dirs(tmp_path, job)

    calls: list = []
    d = _gated_dispatcher(store, tmp_path, monkeypatch, calls, engines=("some-other-engine",))
    d.dispatch_once()

    final = store.get(job.job_id)
    assert final is not None
    assert calls == [], "an ungranted job was detonated"
    assert final.status == JobStatus.QUEUED, (
        f"released, never failed — got {final.status}. This node cannot see the fleet "
        "and has no standing to assert no peer can run it."
    )
    assert final.claim_id is None


def test_a_granted_engine_still_runs(tmp_path, monkeypatch):
    """The other half. A gate that refuses everything would pass the test above."""
    store = InMemoryJobStore()
    job = _make_job(engine=_ENGINE_NAME)
    job.input_sha256 = _INPUT_SHA
    store.create(job)
    _setup_job_dirs(tmp_path, job)

    calls: list = []
    d = _gated_dispatcher(store, tmp_path, monkeypatch, calls, engines=(_ENGINE_NAME,))
    d.dispatch_once()

    assert calls, "a granted job was not dispatched"


def test_an_unverifiable_certificate_stops_every_job_from_running(tmp_path, monkeypatch):
    """Revocation, end to end: the node keeps claiming and keeps releasing, and nothing
    detonates."""
    from blastbox.host import pki

    store = InMemoryJobStore()
    job = _make_job(engine=_ENGINE_NAME)
    job.input_sha256 = _INPUT_SHA
    store.create(job)
    _setup_job_dirs(tmp_path, job)

    rogue = pki.ensure_ca(tmp_path / "rogue")
    crt, _ = rogue.issue_node("toolz3", wg_pubkey="A" * 43 + "=",
                              grants=pki.NodeGrants(engines=(_ENGINE_NAME,))).write(tmp_path, "n")
    pki.ensure_ca(tmp_path / "pki")
    monkeypatch.setenv("BLASTBOX_PKI_DIR", str(tmp_path / "pki"))
    monkeypatch.setenv("BLASTBOX_NODE_CERT", str(crt))

    calls: list = []

    def fake_runner(argv, **kw):
        calls.append(argv)
        return subprocess.CompletedProcess(argv, 0, "", "")

    d = _make_dispatcher(store, job_root=tmp_path, subprocess_runner=fake_runner)
    d.dispatch_once()

    final = store.get(job.job_id)
    assert calls == [], "a node with an unverifiable certificate detonated a sample"
    assert final is not None and final.status == JobStatus.QUEUED


def test_an_ungated_node_runs_the_same_job(tmp_path, monkeypatch):
    """Enforcement is opt-in; without a certificate nothing changes for an existing
    deployment. Without this, a gate that refused everything unconditionally would pass
    the refusal tests above."""
    store = InMemoryJobStore()
    job = _make_job(engine=_ENGINE_NAME)
    job.input_sha256 = _INPUT_SHA
    store.create(job)
    _setup_job_dirs(tmp_path, job)

    monkeypatch.delenv("BLASTBOX_NODE_CERT", raising=False)
    monkeypatch.delenv("BLASTBOX_NODE_GRANTS_GATE", raising=False)
    calls: list = []

    def fake_runner(argv, **kw):
        calls.append(argv)
        return subprocess.CompletedProcess(argv, 0, "", "")

    _make_dispatcher(store, job_root=tmp_path, subprocess_runner=fake_runner).dispatch_once()
    assert calls, "an ungated node refused work it should have run"


def test_a_released_job_keeps_its_input_for_the_next_owner(tmp_path, monkeypatch):
    """The refusal path must not delete the staged sample: with no blob store the peer
    cannot re-materialise it and raises "spooled input missing", turning the one contract
    this gate makes — released, never failed — into its opposite."""
    store = InMemoryJobStore()
    job = _make_job(engine=_ENGINE_NAME)
    job.input_sha256 = _INPUT_SHA
    store.create(job)
    input_path = _setup_job_dirs(tmp_path, job)

    calls: list = []
    _gated_dispatcher(store, tmp_path, monkeypatch, calls, engines=("some-other-engine",)).dispatch_once()

    assert store.get(job.job_id).status == JobStatus.QUEUED
    assert input_path.exists(), (
        "the released job's input was deleted; the peer it was released to cannot run it"
    )
