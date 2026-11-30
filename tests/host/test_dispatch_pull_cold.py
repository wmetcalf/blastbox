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
         internal: dict | None = None) -> Rig:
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
        return subprocess.CompletedProcess(argv, 0, "", "")

    eng = EngineSpec(name=ENGINE, image=IMAGE, worker_argv=["worker", "run"],
                     net_policy=policy)
    blobs = _BlobsMustNotBeTouched()
    d = Dispatcher(job_store=store, engines={ENGINE: eng}, limits=limits or Limits(),
                   job_root=node_root, runtime_selector=_fake_runtime,
                   subprocess_runner=run, worker_timeout_s=30, blob_store=blobs,
                   attest_key=None)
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
    assert store.get(job.job_id).status == JobStatus.DONE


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
