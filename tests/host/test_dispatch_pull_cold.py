"""The cold path in PULL mode: the dispatcher's store is an `HttpJobStore`.

The node fetches the input from the ingress (never the blob store), runs the worker exactly as
before, tars the RAW output and PUTs it with a node-signed observation. It never runs the trust
gate, never seals, never signs a receipt and never writes DONE: the node-finalizer owns all of
that. Release and fail writes stay the node's.

Driven against the REAL node routes through a FastAPI TestClient (both transport seams), with
a fake docker runner, so the two halves of the wire are proved to agree.
"""
from __future__ import annotations

import contextlib
import hashlib
import io
import subprocess
import tarfile
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from blastbox.host import node_results as nr
from blastbox.host import pki
from blastbox.host.dispatch import Dispatcher, EngineSpec
from blastbox.host.ingress.node_claim import register_node_claim_routes
from blastbox.host.jobs.base import Job, JobStatus
from blastbox.host.jobs.http_store import HttpJobStore
from blastbox.host.jobs.memory import InMemoryJobStore
from blastbox.host.netwire import FILTER_REPORT_LABEL, write_filter_report
from blastbox.host.node_observation import VerifiedObservation, verify_observation
from blastbox.limits import Limits
from tests.host.test_dispatch import _fake_runtime, _make_valid_output_dir

WG = "A" * 42 + "B="
ENGINE = "test-engine"
IMAGE = "registry.example.com/test-worker:latest"
SAMPLE = b"pull-mode-sample-bytes"
SAMPLE_SHA = hashlib.sha256(SAMPLE).hexdigest()
RAW_META = b'{"not": "an envelope"}'
FILTERED = "exit=wireguard,gateway=172.30.9.1,egress_ports=443 80 443,block_internal=1"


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
    # The ingress refuses a node's DONE write outright, as production requires.
    monkeypatch.setenv("BLASTBOX_NODE_TERMINAL_WRITES", "finalizer-only")


@pytest.fixture
def fleet(tmp_path):
    d = tmp_path / "pki"
    ca = pki.ensure_ca(d)
    ca.issue_node("alpha", wg_pubkey=WG, grants=pki.NodeGrants(
        engines=(ENGINE,), tiers=("wireguard",), runtimes=("cold",))).write(d, "node-alpha")
    return d


class _BlobsMustNotBeTouched:
    """A blob store that fails the test if the pull path reaches for it."""

    touched: list[str]

    def __init__(self) -> None:
        self.touched = []

    def __getattr__(self, name: str):
        def _refuse(*a, **kw):
            self.touched.append(name)
            raise AssertionError(f"pull mode touched the blob store: {name}")
        return _refuse


class Rig(SimpleNamespace):
    backing: InMemoryJobStore
    store: HttpJobStore
    dispatcher: Dispatcher
    job: Job
    node_root: Path
    blobs: _BlobsMustNotBeTouched
    runs: list
    puts: list
    streams: list
    at_launch: dict


def _rig(tmp_path, fleet, monkeypatch, *, policy: str = "none", decl: str | None = None,
         worker=None, limits: Limits | None = None, put_status: int | None = None,
         internal: dict | None = None, hook=None, runtime_selector=None,
         after_run=None) -> Rig:
    if decl is not None:
        monkeypatch.setenv("BLASTBOX_NETPOLICY_P", decl)
    backing = InMemoryJobStore()
    job = Job(job_id="job-pull-1", engine=ENGINE, filename="sample.bin",
              status=JobStatus.QUEUED, created_at=time.time(), input_sha256=SAMPLE_SHA)
    backing.create(job)
    ingress_root = tmp_path / "ingress"
    (ingress_root / job.job_id / "input").mkdir(parents=True)
    (ingress_root / job.job_id / "input" / "sample.bin").write_bytes(SAMPLE)
    app = FastAPI()
    assert register_node_claim_routes(app, job_store=backing, pki_dir=fleet,
                                      job_root=ingress_root) is True
    client = TestClient(app)
    streams: list = []

    def transport(method, path, *, json=None, params=None, headers=None):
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
        streams.append((method, path))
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
    runs: list = []
    at_launch: dict = {}

    def run(argv, **kw):
        if argv[:3] == ["docker", "network", "inspect"]:
            val = (internal or {}).get(argv[-1])
            if val is None:
                return subprocess.CompletedProcess(argv, 1, "", "Error: No such network")
            return subprocess.CompletedProcess(argv, 0, val + "\n", "")
        if argv[:2] == ["docker", "run"]:
            runs.append(list(argv))
            jd = node_root / job.job_id
            at_launch.update(
                sandboxed=(jd / ".sandboxed").is_file(),
                netd=(jd / "netd").is_dir(),
                input=(jd / "input" / "sample.bin").read_bytes()
                if (jd / "input" / "sample.bin").is_file() else None)
            labels = _labels(argv)
            if FILTER_REPORT_LABEL in labels:
                write_filter_report(str(node_root), labels)
            out = jd / "output"
            (worker or _raw_worker)(out)
            if after_run is not None:
                after_run(backing, job)
        return subprocess.CompletedProcess(argv, 0, "", "")

    eng = EngineSpec(name=ENGINE, image=IMAGE, worker_argv=["worker", "run"],
                     net_policy=policy)
    blobs = _BlobsMustNotBeTouched()
    d = Dispatcher(job_store=store, engines={ENGINE: eng}, limits=limits or Limits(),
                   job_root=node_root, runtime_selector=runtime_selector or _fake_runtime,
                   subprocess_runner=run, worker_timeout_s=30, blob_store=blobs,
                   attest_key=None)
    d._pull_fail_backoff_s = 0.0
    return Rig(backing=backing, store=store, dispatcher=d, job=job, node_root=node_root,
               blobs=blobs, runs=runs, puts=puts, streams=streams, at_launch=at_launch)


def _raw_worker(out: Path) -> None:
    """RAW, unvalidated output: a metadata.json that is no envelope. A local trust gate would
    fail this; the pull node must upload it untouched and let the finalizer judge."""
    out.mkdir(parents=True, exist_ok=True)
    (out / "metadata.json").write_bytes(RAW_META)
    (out / "notes.txt").write_bytes(b"worker wrote this")
    (out / "sub").mkdir(exist_ok=True)
    (out / "sub" / "blob.bin").write_bytes(b"\x00\x01\x02")


def _labels(argv) -> dict[str, str]:
    out = {}
    for i, a in enumerate(argv):
        if a == "--label":
            k, _, val = argv[i + 1].partition("=")
            out[k] = val
        elif a.startswith("--label="):
            k, _, val = a[len("--label="):].partition("=")
            out[k] = val
    return out


def _tar_members(raw: bytes) -> dict[str, bytes]:
    with tarfile.open(fileobj=io.BytesIO(raw)) as tf:
        return {m.name: tf.extractfile(m).read() for m in tf.getmembers()}  # type: ignore[union-attr]


def _verified(rig: Rig, put: dict) -> VerifiedObservation:
    claim_id = rig.backing.get(rig.job.job_id).claim_id
    v = verify_observation(put["observation"], (rig.store.cert_path).read_bytes(),
                           job_id=rig.job.job_id, claim_id=claim_id,
                           node_id=rig.store.node_id, input_sha256=SAMPLE_SHA,
                           output_tar_sha256=hashlib.sha256(put["tar_bytes"]).hexdigest())
    assert isinstance(v, VerifiedObservation), v
    return v


# --------------------------------------------------------------------------------- tests

def test_pull_cold_uploads_raw_tree_and_writes_no_done(tmp_path, fleet, monkeypatch):
    rig = _rig(tmp_path, fleet, monkeypatch)
    assert rig.dispatcher.dispatch_once() is True
    assert len(rig.runs) == 1
    assert len(rig.puts) == 1
    put = rig.puts[0]
    assert _tar_members(put["tar_bytes"]) == {"metadata.json": RAW_META,
                                              "notes.txt": b"worker wrote this",
                                              "sub/blob.bin": b"\x00\x01\x02"}
    assert put["worker_runtime"] == "runc"
    assert put["started_at_ms"] <= put["finished_at_ms"]
    v = _verified(rig, put)
    assert v.doc["sandbox"] == "cold" and v.doc["worker_runtime"] == "runc"
    # The finalizer's job: the row is still RUNNING, never DONE, and the upload is spooled.
    row = rig.backing.get(rig.job.job_id)
    assert row.status == JobStatus.RUNNING
    spool = nr.spool_dir(nr.results_root(tmp_path / "ingress"), rig.job.job_id, row.claim_id)
    assert (spool / nr.MARKER).is_file() and (spool / nr.OBSERVATION).is_file()
    # The node purged its tree and forgot the claim file.
    assert not (rig.node_root / rig.job.job_id).exists()
    assert not list((tmp_path / "claims").glob("*.json"))
    # The sandbox marker existed at launch.
    assert rig.at_launch["sandboxed"] is True


def test_pull_cold_never_calls_finalise_output_or_seal(tmp_path, fleet, monkeypatch):
    rig = _rig(tmp_path, fleet, monkeypatch)
    d = rig.dispatcher
    called: list[str] = []
    for name in ("finalise_output", "_seal_receipt", "_upload_output", "_write_sealed_metadata",
                 "_seal_network_capture"):
        monkeypatch.setattr(d, name, lambda *a, _n=name, **k: called.append(_n))
    import blastbox.host.dispatch as dispatch_mod
    monkeypatch.setattr(dispatch_mod, "validate_worker_output",
                        lambda *a, **k: called.append("validate_worker_output"))
    assert d.dispatch_once() is True
    assert called == []
    assert len(rig.puts) == 1


def test_pull_cold_input_fetched_from_ingress_not_blobs(tmp_path, fleet, monkeypatch):
    rig = _rig(tmp_path, fleet, monkeypatch)
    assert rig.dispatcher.dispatch_once() is True
    assert rig.blobs.touched == []
    assert ("GET", f"/v1/nodes/jobs/{rig.job.job_id}/input") in rig.streams
    assert rig.at_launch["input"] == SAMPLE
    assert len(rig.puts) == 1


def test_pull_cold_observation_carries_net_claim(tmp_path, fleet, monkeypatch):
    from blastbox.host.egress import Health

    rig = _rig(tmp_path, fleet, monkeypatch, policy="p", decl=FILTERED,
               internal={"bb-vpn": "true"})
    monkeypatch.setattr(rig.dispatcher, "_node_egress_health", lambda: Health(True, "ok"))
    assert rig.dispatcher.dispatch_once() is True
    assert len(rig.puts) == 1, rig.backing.get(rig.job.job_id).error
    net = _verified(rig, rig.puts[0]).doc["net"]
    assert net["net_exit"] == "wireguard"
    assert net["net_filters"] == {"egress_ports": [80, 443], "block_internal": True}


def test_pull_cold_netd_dir_created(tmp_path, fleet, monkeypatch):
    from blastbox.host.egress import Health

    rig = _rig(tmp_path, fleet, monkeypatch, policy="p", decl=FILTERED,
               internal={"bb-vpn": "true"})
    monkeypatch.setattr(rig.dispatcher, "_node_egress_health", lambda: Health(True, "ok"))
    assert rig.dispatcher.dispatch_once() is True
    assert rig.at_launch["netd"] is True


def test_pull_cold_oversize_output_fails_job(tmp_path, fleet, monkeypatch):
    def big(out: Path) -> None:
        out.mkdir(parents=True, exist_ok=True)
        (out / "pad.bin").write_bytes(b"x" * 4096)

    rig = _rig(tmp_path, fleet, monkeypatch, worker=big,
               limits=Limits(max_total_artifact_bytes=1024))
    assert rig.dispatcher.dispatch_once() is True
    row = rig.backing.get(rig.job.job_id)
    assert row.status == JobStatus.FAILED
    assert "output too large" in (row.error or "")
    assert rig.puts == []
    assert not (rig.node_root / rig.job.job_id).exists()


def test_pull_cold_upload_exhausted_fails_job(tmp_path, fleet, monkeypatch):
    rig = _rig(tmp_path, fleet, monkeypatch, put_status=503)
    assert rig.dispatcher.dispatch_once() is True
    assert len(rig.puts) == 1
    row = rig.backing.get(rig.job.job_id)
    assert row.status == JobStatus.FAILED
    assert "result upload failed" in (row.error or "")
    assert not (rig.node_root / rig.job.job_id).exists()
    assert not list((tmp_path / "claims").glob("*.json"))


def test_pull_cold_refused_result_fails_job(tmp_path, fleet, monkeypatch):
    """The ingress refuses the tar (422: no metadata.json): the node's fail write, nothing else."""
    def no_meta(out: Path) -> None:
        out.mkdir(parents=True, exist_ok=True)
        (out / "notes.txt").write_bytes(b"x")

    rig = _rig(tmp_path, fleet, monkeypatch, worker=no_meta)
    assert rig.dispatcher.dispatch_once() is True
    assert len(rig.puts) == 1
    row = rig.backing.get(rig.job.job_id)
    assert row.status == JobStatus.FAILED
    assert "result upload refused" in (row.error or "")
    assert not (rig.node_root / rig.job.job_id).exists()


def test_pull_cold_lost_claim_writes_nothing(tmp_path, fleet, monkeypatch):
    rig = _rig(tmp_path, fleet, monkeypatch, put_status=409)
    assert rig.dispatcher.dispatch_once() is True
    assert len(rig.puts) == 1
    row = rig.backing.get(rig.job.job_id)
    assert row.status == JobStatus.RUNNING and not row.error
    assert not list((tmp_path / "claims").glob("*.json"))


def test_pull_cold_fetch_failure_releases_unsandboxed_claim(tmp_path, fleet, monkeypatch):
    """An input that cannot be fetched never reached a sandbox: released, in the node's
    release shape (the finalizer-only ingress refuses anything wider)."""
    rig = _rig(tmp_path, fleet, monkeypatch)
    (tmp_path / "ingress" / rig.job.job_id / "input" / "sample.bin").write_bytes(b"swapped")
    assert rig.dispatcher.dispatch_once() is True
    assert rig.runs == []
    row = rig.backing.get(rig.job.job_id)
    assert row.status == JobStatus.QUEUED and row.claim_id is None
    assert rig.blobs.touched == []


def test_pull_cold_symlink_output_fails_job(tmp_path, fleet, monkeypatch):
    def linky(out: Path) -> None:
        out.mkdir(parents=True, exist_ok=True)
        (out / "evil").symlink_to("/etc/passwd")

    rig = _rig(tmp_path, fleet, monkeypatch, worker=linky)
    assert rig.dispatcher.dispatch_once() is True
    row = rig.backing.get(rig.job.job_id)
    assert row.status == JobStatus.FAILED
    assert rig.puts == []


def test_pull_cold_sandboxed_sample_is_failed_never_released(tmp_path, fleet, monkeypatch):
    """A worker timeout after launch FAILS the job: a sandboxed sample is never released."""
    def boom(out: Path) -> None:
        raise subprocess.TimeoutExpired(["docker", "run"], 30)

    rig = _rig(tmp_path, fleet, monkeypatch, worker=boom)
    assert rig.dispatcher.dispatch_once() is True
    row = rig.backing.get(rig.job.job_id)
    assert row.status == JobStatus.FAILED
    assert rig.at_launch["sandboxed"] is True
    assert rig.puts == []


def test_db_mode_unchanged(tmp_path, monkeypatch):
    """No `_pull_store`: the trust gate, seal and DONE run exactly as before, and nothing of
    pull mode (the sandbox marker, an ingress fetch, a result PUT) happens."""
    from tests.host.test_attest_dispatch import _blobs
    from tests.host.test_dispatch import _limits, _make_job, _setup_job_dirs

    store = InMemoryJobStore()
    job = _make_job(engine=ENGINE)
    job.input_sha256 = "a" * 64
    store.create(job)
    _setup_job_dirs(tmp_path / "jobs", job)
    seen: dict = {}

    def run(argv, **kw):
        if argv[:2] == ["docker", "run"]:
            seen["sandboxed"] = (tmp_path / "jobs" / job.job_id / ".sandboxed").exists()
            _make_valid_output_dir(tmp_path / "jobs" / job.job_id / "output", engine=ENGINE)
        return subprocess.CompletedProcess(argv, 0, "", "")

    eng = EngineSpec(name=ENGINE, image=IMAGE, worker_argv=["worker", "run"])
    d = Dispatcher(job_store=store, engines={ENGINE: eng}, limits=_limits(),
                   job_root=tmp_path / "jobs", runtime_selector=_fake_runtime,
                   subprocess_runner=run, worker_timeout_s=30, blob_store=_blobs(tmp_path),
                   put_output_max_attempts=1, put_output_retry_backoff_s=0.0,
                   attest_key=None)
    assert d._pull_store is None
    finalised: list = []
    real = d.finalise_output
    monkeypatch.setattr(d, "finalise_output",
                        lambda *a, **k: finalised.append(a) or real(*a, **k))
    pull_finish: list = []
    monkeypatch.setattr(d, "_pull_finish", lambda *a, **k: pull_finish.append(a) or "accepted")
    assert d.dispatch_once() is True
    assert len(finalised) == 1
    assert pull_finish == []
    assert seen["sandboxed"] is False
    row = store.get(job.job_id)
    assert row.status == JobStatus.DONE
    assert row.worker_runtime == "runc"          # the pre-launch narration write, unchanged
    assert finalised[0][2] is None               # keyless: no observation, as before


def test_db_mode_keyed_observation_reaches_finalise_output(tmp_path, monkeypatch):
    from blastbox.host import attest
    from tests.host.test_attest_dispatch import _blobs
    from tests.host.test_dispatch import _limits, _make_job, _setup_job_dirs

    key = attest.load_or_create_key(tmp_path / "keys" / "attest.key")
    store = InMemoryJobStore()
    job = _make_job(engine=ENGINE)
    job.input_sha256 = "a" * 64
    store.create(job)
    _setup_job_dirs(tmp_path / "jobs", job)

    def run(argv, **kw):
        if argv[:2] == ["docker", "run"]:
            _make_valid_output_dir(tmp_path / "jobs" / job.job_id / "output", engine=ENGINE)
        return subprocess.CompletedProcess(argv, 0, "", "")

    eng = EngineSpec(name=ENGINE, image=IMAGE, worker_argv=["worker", "run"])
    d = Dispatcher(job_store=store, engines={ENGINE: eng}, limits=_limits(),
                   job_root=tmp_path / "jobs", runtime_selector=_fake_runtime,
                   subprocess_runner=run, worker_timeout_s=30, blob_store=_blobs(tmp_path),
                   put_output_max_attempts=1, put_output_retry_backoff_s=0.0, attest_key=key)
    seen: list = []
    real = d.finalise_output
    monkeypatch.setattr(d, "finalise_output",
                        lambda j, o, obs, **k: seen.append(obs) or real(j, o, obs, **k))
    assert d.dispatch_once() is True
    assert len(seen) == 1 and seen[0] is not None
    assert seen[0].worker_runtime == "runc"
    assert seen[0].input_sha256 == hashlib.sha256(b"malware").hexdigest()
    assert store.get(job.job_id).status == JobStatus.DONE


def test_db_mode_fail_still_carries_expires_at(tmp_path):
    from tests.host.test_attest_dispatch import _blobs
    from tests.host.test_dispatch import _limits, _make_job, _setup_job_dirs

    store = InMemoryJobStore()
    job = _make_job(engine=ENGINE)
    store.create(job)
    _setup_job_dirs(tmp_path / "jobs", job)

    def run(argv, **kw):
        if argv[:2] == ["docker", "run"]:
            raise subprocess.TimeoutExpired(argv, 30)
        return subprocess.CompletedProcess(argv, 0, "", "")

    eng = EngineSpec(name=ENGINE, image=IMAGE, worker_argv=["worker", "run"])
    d = Dispatcher(job_store=store, engines={ENGINE: eng}, limits=_limits(),
                   job_root=tmp_path / "jobs", runtime_selector=_fake_runtime,
                   subprocess_runner=run, worker_timeout_s=30, blob_store=_blobs(tmp_path),
                   job_retention_seconds=3600, attest_key=None)
    assert d.dispatch_once() is True
    row = store.get(job.job_id)
    assert row.status == JobStatus.FAILED and row.expires_at is not None


def test_pull_store_detected(tmp_path, fleet, monkeypatch):
    rig = _rig(tmp_path, fleet, monkeypatch)
    assert rig.dispatcher._pull_store is rig.store


def test_observation_header_never_logged(tmp_path, fleet, monkeypatch, caplog):
    import logging

    caplog.set_level(logging.DEBUG)
    rig = _rig(tmp_path, fleet, monkeypatch, put_status=503)
    assert rig.dispatcher.dispatch_once() is True
    obs = rig.puts[0]["observation"]
    assert obs and obs not in caplog.text
    assert obs.split(".")[1] not in caplog.text


# ------------------------------------------------- review round 1: sandboxed claim is the truth

def _claim_files(tmp_path) -> list[dict]:
    import json as _json
    return [_json.loads(f.read_text()) for f in sorted((tmp_path / "claims").glob("*.json"))]


def _assert_persisted_claims_sandboxed(tmp_path) -> None:
    """THE invariant: once a sample ran, any claim file that survives says so."""
    for doc in _claim_files(tmp_path):
        assert doc["sandboxed"] is True, doc


def _fail_writes(status: int, *, times: int = 10**9):
    """A transport hook answering a node FAIL write with *status*, *times* times."""
    left = [times]

    def hook(method, path, body):
        if (method == "POST" and path.startswith("/v1/nodes/jobs/") and body
                and body.get("fields", {}).get("status") == "failed" and left[0] > 0):
            left[0] -= 1
            return status, None
        return None
    return hook


def _timeout(out: Path) -> None:
    raise subprocess.TimeoutExpired(["docker", "run"], 30)


def test_timeout_whose_fail_write_503s_leaves_a_sandboxed_claim(tmp_path, fleet, monkeypatch):
    """Reviewer repro 1: the purge removed .sandboxed while the claim file survived, so a
    restart would have RELEASED a sample that already ran."""
    rig = _rig(tmp_path, fleet, monkeypatch, worker=_timeout, hook=_fail_writes(503))
    assert rig.dispatcher.dispatch_once() is True          # contained, not raised
    assert not (rig.node_root / rig.job.job_id / ".sandboxed").exists()
    docs = _claim_files(tmp_path)
    assert len(docs) == 1
    _assert_persisted_claims_sandboxed(tmp_path)
    assert rig.backing.get(rig.job.job_id).status == JobStatus.RUNNING
    assert rig.job.job_id not in rig.store.leased_job_ids()     # abandoned to the reclaim


def test_net_claim_raising_is_contained_and_failed(tmp_path, fleet, monkeypatch):
    """Reviewer repro 2: an exception between launch and upload."""
    rig = _rig(tmp_path, fleet, monkeypatch)

    def boom(*a, **k):
        raise RuntimeError("inspect exploded")

    monkeypatch.setattr(rig.dispatcher, "_net_claim_for", boom)
    assert rig.dispatcher.dispatch_once() is True
    row = rig.backing.get(rig.job.job_id)
    assert row.status == JobStatus.FAILED
    assert rig.puts == []
    _assert_persisted_claims_sandboxed(tmp_path)


def test_net_claim_raising_with_failing_fail_write_keeps_sandboxed_claim(tmp_path, fleet,
                                                                         monkeypatch):
    rig = _rig(tmp_path, fleet, monkeypatch, hook=_fail_writes(503))
    monkeypatch.setattr(rig.dispatcher, "_net_claim_for",
                        lambda *a, **k: (_ for _ in ()).throw(RuntimeError("x")))
    assert rig.dispatcher.dispatch_once() is True
    assert len(_claim_files(tmp_path)) == 1
    _assert_persisted_claims_sandboxed(tmp_path)


def test_the_claim_is_marked_sandboxed_before_launch(tmp_path, fleet, monkeypatch):
    seen: dict = {}
    rig = _rig(tmp_path, fleet, monkeypatch,
               after_run=lambda b, j: seen.update(docs=_claim_files(tmp_path)))
    assert rig.dispatcher.dispatch_once() is True
    assert [d["sandboxed"] for d in seen["docs"]] == [True]


def test_a_failed_fail_write_is_retried(tmp_path, fleet, monkeypatch):
    rig = _rig(tmp_path, fleet, monkeypatch, put_status=503, hook=_fail_writes(503, times=1))
    assert rig.dispatcher.dispatch_once() is True
    row = rig.backing.get(rig.job.job_id)
    assert row.status == JobStatus.FAILED and "result upload failed" in (row.error or "")
    assert _claim_files(tmp_path) == []


def test_upload_given_up_and_fail_write_lost_is_abandoned(tmp_path, fleet, monkeypatch):
    rig = _rig(tmp_path, fleet, monkeypatch, put_status=503, hook=_fail_writes(503))
    assert rig.dispatcher.dispatch_once() is True
    assert rig.job.job_id not in rig.store.leased_job_ids()
    _assert_persisted_claims_sandboxed(tmp_path)
    assert len(_claim_files(tmp_path)) == 1


def test_accepted_upload_leaves_the_lease_set(tmp_path, fleet, monkeypatch):
    rig = _rig(tmp_path, fleet, monkeypatch)
    assert rig.dispatcher.dispatch_once() is True
    assert rig.job.job_id not in rig.store.leased_job_ids()
    assert _claim_files(tmp_path) == []


def test_store_mark_failure_blocks_launch(tmp_path, fleet, monkeypatch):
    rig = _rig(tmp_path, fleet, monkeypatch)
    monkeypatch.setattr(rig.store, "mark_sandboxed", lambda *a, **k: False)
    assert rig.dispatcher.dispatch_once() is True
    assert rig.runs == []
    assert rig.backing.get(rig.job.job_id).status == JobStatus.FAILED


def test_marker_file_failure_blocks_launch(tmp_path, fleet, monkeypatch):
    holder: dict = {}

    def selector():
        # after the input fetch, before launch: make the marker path unwritable
        (holder["rig"].node_root / holder["rig"].job.job_id / ".sandboxed").mkdir()
        return _fake_runtime()

    rig = _rig(tmp_path, fleet, monkeypatch, runtime_selector=selector)
    holder["rig"] = rig
    assert rig.dispatcher.dispatch_once() is True
    assert rig.runs == []
    assert rig.backing.get(rig.job.job_id).status == JobStatus.FAILED


def test_pre_launch_claim_not_held_forgets_and_launches_nothing(tmp_path, fleet, monkeypatch):
    def hook(method, path, body):
        if method == "GET" and path == "/v1/nodes/jobs/job-pull-1":
            return 403, {"detail": "refused"}
        return None

    rig = _rig(tmp_path, fleet, monkeypatch, hook=hook)
    assert rig.dispatcher.dispatch_once() is True
    assert rig.runs == []
    assert _claim_files(tmp_path) == []
    assert rig.backing.get(rig.job.job_id).status == JobStatus.RUNNING   # nothing written


def test_pre_launch_transient_error_releases_the_unsandboxed_claim(tmp_path, fleet,
                                                                   monkeypatch):
    calls = [0]

    def hook(method, path, body):
        if method == "GET" and path == "/v1/nodes/jobs/job-pull-1" and calls[0] == 0:
            calls[0] += 1
            return 500, None
        return None

    rig = _rig(tmp_path, fleet, monkeypatch, hook=hook)
    assert rig.dispatcher.dispatch_once() is True
    assert rig.runs == []
    row = rig.backing.get(rig.job.job_id)
    assert row.status == JobStatus.QUEUED and row.claim_id is None
    assert row.node_releases == 1
    assert not (rig.node_root / rig.job.job_id / ".sandboxed").exists()


def test_fetch_failure_release_carries_claimable_after_and_no_marker(tmp_path, fleet,
                                                                     monkeypatch):
    rig = _rig(tmp_path, fleet, monkeypatch)
    (tmp_path / "ingress" / rig.job.job_id / "input" / "sample.bin").write_bytes(b"swapped")
    stale = rig.node_root / rig.job.job_id / ".sandboxed"
    stale.parent.mkdir(parents=True)
    stale.write_text("old")
    before = time.time()
    assert rig.dispatcher.dispatch_once() is True
    row = rig.backing.get(rig.job.job_id)
    assert row.status == JobStatus.QUEUED
    assert row.claimable_after is not None and row.claimable_after >= before + 25
    assert not stale.exists()
    assert _claim_files(tmp_path) == []


def test_lost_claim_purge_is_ownership_gated_through_the_ingress(tmp_path, fleet, monkeypatch):
    def reclaimed(backing, job):
        backing.update(job.job_id, claim_id="node:someone-else")

    rig = _rig(tmp_path, fleet, monkeypatch, after_run=reclaimed)
    assert rig.dispatcher.dispatch_once() is True
    assert len(rig.puts) == 1
    assert (rig.node_root / rig.job.job_id).exists()        # not provably ours: left alone
    row = rig.backing.get(rig.job.job_id)
    assert row.status == JobStatus.RUNNING and not row.error
    assert _claim_files(tmp_path) == []


def test_capture_evidence_dropped_in_pull_mode_is_logged(tmp_path, fleet, monkeypatch, caplog):
    import logging

    from blastbox.host.egress import Health

    caplog.set_level(logging.WARNING, logger="blastbox.host.dispatch")
    rig = _rig(tmp_path, fleet, monkeypatch, policy="p", decl=FILTERED,
               internal={"bb-vpn": "true"})
    monkeypatch.setattr(rig.dispatcher, "_node_egress_health", lambda: Health(True, "ok"))
    rig.dispatcher._net_capture = True
    assert rig.dispatcher.dispatch_once() is True
    assert "capture" in caplog.text and "pull mode" in caplog.text


# ------------------------------------------------- review round 2

def test_exception_before_the_mark_releases_not_fails(tmp_path, fleet, monkeypatch):
    rig = _rig(tmp_path, fleet, monkeypatch)

    def boom(*a, **k):
        raise RuntimeError("before the mark")

    monkeypatch.setattr(rig.dispatcher, "_receipt_input_sha256", boom)
    assert rig.dispatcher.dispatch_once() is True
    assert rig.runs == []
    row = rig.backing.get(rig.job.job_id)
    assert row.status == JobStatus.QUEUED and row.claim_id is None
    assert row.node_releases == 1                       # an error release counts
    assert not [d for d in _claim_files(tmp_path) if d.get("sandboxed")]


def test_exception_before_the_mark_with_failing_release_is_abandoned(tmp_path, fleet,
                                                                      monkeypatch):
    def hook(method, path, body):
        if (method == "POST" and path.startswith("/v1/nodes/jobs/") and body
                and body.get("fields", {}).get("status") == "queued"):
            return 503, None
        return None

    rig = _rig(tmp_path, fleet, monkeypatch, hook=hook)
    monkeypatch.setattr(rig.dispatcher, "_receipt_input_sha256",
                        lambda *a, **k: (_ for _ in ()).throw(RuntimeError("x")))
    assert rig.dispatcher.dispatch_once() is True
    assert rig.backing.get(rig.job.job_id).status == JobStatus.RUNNING
    assert rig.job.job_id not in rig.store.leased_job_ids()
    assert not [d for d in _claim_files(tmp_path) if d.get("sandboxed")]


def test_no_headroom_bounce_is_a_capacity_release(tmp_path, fleet, monkeypatch):
    rig = _rig(tmp_path, fleet, monkeypatch)

    class _NoRoom:
        def acquire(self, timeout=0.0):
            return False

        def release(self):
            pass

    rig.dispatcher._concurrency_gate = _NoRoom()
    sent: list = []
    real = rig.store._write

    def spy(job_id, fields, **kw):
        sent.append(dict(fields))
        return real(job_id, fields, **kw)

    monkeypatch.setattr(rig.store, "_write", spy)
    assert rig.dispatcher.dispatch_once() is True
    row = rig.backing.get(rig.job.job_id)
    assert row.status == JobStatus.QUEUED and row.node_releases == 0
    assert sent and sent[-1].get("release_reason") == "capacity"


def test_fetch_failure_is_an_error_release(tmp_path, fleet, monkeypatch):
    rig = _rig(tmp_path, fleet, monkeypatch)
    (tmp_path / "ingress" / rig.job.job_id / "input" / "sample.bin").write_bytes(b"swapped")
    assert rig.dispatcher.dispatch_once() is True
    row = rig.backing.get(rig.job.job_id)
    assert row.status == JobStatus.QUEUED and row.node_releases == 1


def test_db_mode_release_carries_no_reason(tmp_path):
    """The release reason is a pull-wire detail: a DB store never sees it."""
    from tests.host.test_attest_dispatch import _blobs
    from tests.host.test_dispatch import _limits, _make_job, _setup_job_dirs

    class _NoRoom:
        def acquire(self, timeout=0.0):
            return False

        def release(self):
            pass

    store = InMemoryJobStore()
    job = _make_job(engine=ENGINE)
    store.create(job)
    _setup_job_dirs(tmp_path / "jobs", job)
    seen: list = []
    real = store.update_if_status

    def spy(job_id, expect, **kw):
        seen.append(kw)
        return real(job_id, expect, **kw)

    store.update_if_status = spy  # type: ignore[method-assign]
    eng = EngineSpec(name=ENGINE, image=IMAGE, worker_argv=["worker", "run"])
    d = Dispatcher(job_store=store, engines={ENGINE: eng}, limits=_limits(),
                   job_root=tmp_path / "jobs", runtime_selector=_fake_runtime,
                   subprocess_runner=lambda *a, **k: None, worker_timeout_s=30,
                   blob_store=_blobs(tmp_path), concurrency_gate=_NoRoom(), attest_key=None,
                   warm_requeue_backoff_s=0.0)
    assert d.dispatch_once() is True
    assert store.get(job.job_id).status == JobStatus.QUEUED
    assert seen and all("release_reason" not in kw for kw in seen)


# ------------------------------------------------- codex P-findings (PR #256)

def test_retry_upload_on_a_reclaimed_claim_keeps_the_new_owners_dir(tmp_path, fleet,
                                                                    monkeypatch):
    """P1: an exhausted upload whose fail write then finds the job reclaimed must not purge
    the (shared) job dir: the new owner's staged files live there."""
    def reclaimed(backing, job):
        backing.update(job.job_id, claim_id="node:new-owner")
        peer = rig_holder["rig"].node_root / job.job_id / "input" / "peer-staged.bin"
        peer.parent.mkdir(parents=True, exist_ok=True)
        peer.write_bytes(b"new owner's sample")

    rig_holder: dict = {}
    rig = _rig(tmp_path, fleet, monkeypatch, put_status=503, after_run=reclaimed)
    rig_holder["rig"] = rig
    assert rig.dispatcher.dispatch_once() is True
    assert (rig.node_root / rig.job.job_id / "input" / "peer-staged.bin").read_bytes() \
        == b"new owner's sample"
    row = rig.backing.get(rig.job.job_id)
    assert row.status == JobStatus.RUNNING and row.claim_id == "node:new-owner"


def test_six_engine_not_here_bounces_do_not_fail_the_job(tmp_path, fleet, monkeypatch):
    """P2: routing bounces are capacity releases; the ingress cap never sees them."""
    rig = _rig(tmp_path, fleet, monkeypatch)
    d = rig.dispatcher
    d._engines = {}                                         # granted, but not on this node
    monkeypatch.setattr(d._grants_gate, "grants", lambda: object())   # an armed node
    monkeypatch.setattr(d, "_warm_requeue_backoff_s", 0.0)
    for _ in range(7):
        d._grants_cooldown.clear()
        rig.backing.update(rig.job.job_id, claimable_after=None)
        assert d.dispatch_once() is True
        row = rig.backing.get(rig.job.job_id)
        assert row.status == JobStatus.QUEUED, row.error
    assert rig.backing.get(rig.job.job_id).node_releases == 0
    assert rig.runs == []


def test_engine_not_here_cooldown_bounce_is_capacity(tmp_path, fleet, monkeypatch):
    rig = _rig(tmp_path, fleet, monkeypatch)
    d = rig.dispatcher
    monkeypatch.setattr(d, "_warm_requeue_backoff_s", 0.0)
    for _ in range(7):
        d._grants_cooldown[rig.job.job_id] = time.monotonic() + 3600
        rig.backing.update(rig.job.job_id, claimable_after=None)
        assert d.dispatch_once() is True
    row = rig.backing.get(rig.job.job_id)
    assert row.status == JobStatus.QUEUED and row.node_releases == 0


def test_failed_pre_launch_release_is_abandoned_and_retried(tmp_path, fleet, monkeypatch):
    """P3: GET fails and the release fails too: stop leasing, keep the file, retry later."""
    from blastbox.host import pull_node

    broken = {"on": True}

    def hook(method, path, body):
        if not broken["on"]:
            return None
        if method == "GET" and path == "/v1/nodes/jobs/job-pull-1":
            return 500, None
        if (method == "POST" and path == "/v1/nodes/jobs/job-pull-1" and body
                and body.get("fields", {}).get("status") == "queued"):
            return 503, None
        return None

    rig = _rig(tmp_path, fleet, monkeypatch, hook=hook)
    d = rig.dispatcher
    assert d.dispatch_once() is True
    assert rig.runs == []
    assert rig.job.job_id not in rig.store.leased_job_ids()
    assert [doc["sandboxed"] for doc in _claim_files(tmp_path)] == [False]
    assert rig.job.job_id in d._pull_orphans
    broken["on"] = False
    released, failed = pull_node.retry_orphaned_claims(d, rig.store)
    assert (released, failed) == (1, 0)
    row = rig.backing.get(rig.job.job_id)
    assert row.status == JobStatus.QUEUED and row.claim_id is None
    assert _claim_files(tmp_path) == []
    assert d._pull_orphans == {}


# ------------------------------------------------- follow-ups (re-review)

def _queued_release_503(method, path, body):
    if (method == "POST" and path == "/v1/nodes/jobs/job-pull-1" and body
            and body.get("fields", {}).get("status") == "queued"):
        return 503, None
    return None


def test_pre_launch_exception_with_failed_release_goes_to_orphan_retry(tmp_path, fleet,
                                                                      monkeypatch):
    from blastbox.host import pull_node

    broken = {"on": True}
    rig = _rig(tmp_path, fleet, monkeypatch,
               hook=lambda m, p, b: _queued_release_503(m, p, b) if broken["on"] else None)
    d = rig.dispatcher
    monkeypatch.setattr(d, "_receipt_input_sha256",
                        lambda *a, **k: (_ for _ in ()).throw(RuntimeError("x")))
    assert d.dispatch_once() is True
    assert rig.job.job_id not in rig.store.leased_job_ids()
    assert rig.job.job_id in d._pull_orphans
    broken["on"] = False
    assert pull_node.retry_orphaned_claims(d, rig.store) == (1, 0)
    assert rig.backing.get(rig.job.job_id).status == JobStatus.QUEUED


def _orphan_with_file(tmp_path, fleet, monkeypatch, mutate):
    """A live claim queued as an UNSANDBOXED orphan, whose claim file then says otherwise."""
    from blastbox.host import pull_node
    from blastbox.host.jobs.http_store import PersistedClaim

    rig = _rig(tmp_path, fleet, monkeypatch)
    d = rig.dispatcher
    job = rig.store.claim_next(claimant_tier="cold")
    assert job is not None
    gen = rig.store.claim_generation(job.job_id)
    mutate(rig, gen)
    pull_node.queue_orphan(d, PersistedClaim(job_id=job.job_id, claim_id=gen[0],
                                             receipt=gen[1], claimed_at=time.time(),
                                             sandboxed=False))
    return rig, pull_node.retry_orphaned_claims(d, rig.store)


def test_orphan_settle_trusts_the_files_sandboxed_flag(tmp_path, fleet, monkeypatch):
    rig, (released, failed) = _orphan_with_file(
        tmp_path, fleet, monkeypatch, lambda rig, gen: rig.store.mark_sandboxed(
            rig.job.job_id, gen))
    assert (released, failed) == (0, 1)
    assert rig.backing.get(rig.job.job_id).status == JobStatus.FAILED


def test_orphan_settle_with_an_unreadable_file_fails_never_releases(tmp_path, fleet,
                                                                     monkeypatch):
    def corrupt(rig, gen):
        (tmp_path / "claims" / f"{rig.job.job_id}.json").write_text("{not json")

    rig, (released, failed) = _orphan_with_file(tmp_path, fleet, monkeypatch, corrupt)
    assert released == 0 and failed == 1
    assert rig.backing.get(rig.job.job_id).status == JobStatus.FAILED
