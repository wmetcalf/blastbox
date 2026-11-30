"""Codex findings on PR #256 (pull mode): claims-dir isolation, a bounded claim map, the
no-headroom release, host-I/O vs tree-shape tar refusals, and no blob probes in pull mode."""
from __future__ import annotations

import errno
import json
import logging
import os
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from blastbox.host import pki
from blastbox.host.jobs.base import JobStatus
from blastbox.host.jobs.http_store import HttpJobStore
from tests.host.test_http_store_data_plane import _plane, fleet  # noqa: F401  (fixture)
from tests.host.test_pull_node import _dispatcher


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    monkeypatch.delenv("BLASTBOX_ATTEST_KEY", raising=False)
    monkeypatch.setenv("BLASTBOX_NODE_TERMINAL_WRITES", "finalizer-only")


def _two_nodes(fleet: Path) -> None:  # noqa: F811
    ca = pki.load_ca(fleet)
    ca.issue_node("beta", wg_pubkey="C" * 42 + "D=", grants=pki.NodeGrants(
        engines=("clamav",), tiers=("socks",), runtimes=("cold",))).write(fleet, "node-beta")


def _store(p, fleet, base: Path, name: str = "alpha") -> HttpJobStore:  # noqa: F811
    return HttpJobStore("http://control-plane", cert_path=fleet / f"node-{name}.crt",
                        transport=p.store._transport, stream_transport=p.store._stream_transport,
                        claims_dir=base, claims_dir_per_node=True, env_only=False)


# -- 1. claims dir per node identity, locked for the process lifetime ------------------------
def test_factory_namespaces_the_default_claims_dir_by_node(tmp_path, fleet):  # noqa: F811
    from blastbox.host.jobs.factory import build_job_store_from_env

    base = {"BLASTBOX_DATABASE_URL": "https://cp.example",
            "BLASTBOX_NODE_CERT": str(fleet / "node-alpha.crt"),
            "BLASTBOX_JOB_ROOT": str(tmp_path / "jr")}
    s = build_job_store_from_env(base)
    assert isinstance(s, HttpJobStore)
    assert s.claims_dir == tmp_path / "jr" / ".node-claims" / "alpha"
    s = build_job_store_from_env({**base, "BLASTBOX_NODE_CLAIMS_DIR": str(tmp_path / "c")})
    assert isinstance(s, HttpJobStore) and s.claims_dir == tmp_path / "c"


def test_two_identities_on_one_job_root_never_see_each_others_claims(
        tmp_path, fleet):  # noqa: F811
    from blastbox.host.pull_node import release_orphaned_claims

    _two_nodes(fleet)
    p = _plane(tmp_path, fleet)
    base = tmp_path / "jr" / ".node-claims"
    alpha = _store(p, fleet, base, "alpha")
    assert alpha.claim_next(engine="clamav") is not None          # alpha holds job-1 live
    assert (base / "alpha" / "job-1.json").exists()
    beta = _store(p, fleet, base, "beta")                          # beta restarts
    assert beta.load_persisted_claims() == []
    assert release_orphaned_claims(_dispatcher(beta, tmp_path / "jr"), beta) == (0, 0)
    assert p.backing.get("job-1").status == JobStatus.RUNNING       # alpha's live claim untouched
    assert (base / "alpha" / "job-1.json").exists()


def test_a_second_process_with_the_same_identity_refuses_to_start(tmp_path, fleet):  # noqa: F811
    from blastbox.host.jobs.http_store import ClaimsDirLocked
    from blastbox.host.pull_node import prepare_pull_identity

    p = _plane(tmp_path, fleet)
    base = tmp_path / "jr" / ".node-claims"
    first = _store(p, fleet, base)
    first.lock_claims_dir()
    second = _store(p, fleet, base)

    class R:
        def __init__(self, s, **kw):
            pass

        def recover_pair(self):
            pass

        def is_paired(self):
            return True

    with pytest.raises(ClaimsDirLocked, match="another"):
        prepare_pull_identity(second, renewer_cls=R)
    first.release_claims_lock()
    prepare_pull_identity(second, renewer_cls=R)                   # free again: starts


def test_the_lock_is_held_across_processes(tmp_path, fleet):  # noqa: F811
    """A real second process (flock is per open file, so this is the deployment shape)."""
    import subprocess
    import sys

    p = _plane(tmp_path, fleet)
    base = tmp_path / "jr" / ".node-claims"
    _store(p, fleet, base).lock_claims_dir()
    code = (
        "import sys\n"
        "from blastbox.host.jobs.http_store import HttpJobStore, ClaimsDirLocked\n"
        f"s = HttpJobStore('http://x', cert_path={str(fleet / 'node-alpha.crt')!r},"
        f" claims_dir={str(base)!r}, claims_dir_per_node=True, env_only=False)\n"
        "try:\n    s.lock_claims_dir()\nexcept ClaimsDirLocked:\n    sys.exit(7)\n"
    )
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, timeout=60)
    assert r.returncode == 7, r.stderr.decode()[-500:]


def test_new_claim_files_record_the_node(tmp_path, fleet):  # noqa: F811
    p = _plane(tmp_path, fleet)
    s = _store(p, fleet, tmp_path / "jr" / ".node-claims")
    assert s.claim_next(engine="clamav") is not None
    doc = json.loads((tmp_path / "jr" / ".node-claims" / "alpha" / "job-1.json").read_text())
    assert doc["node_id"] == "alpha"


def test_legacy_claim_files_are_logged_once_and_never_settled(
        tmp_path, fleet, caplog):  # noqa: F811
    from blastbox.host.pull_node import release_orphaned_claims

    p = _plane(tmp_path, fleet)
    base = tmp_path / "jr" / ".node-claims"
    # A claim file in the un-namespaced parent dir: no node id, so nobody can tell whose.
    legacy = HttpJobStore("http://control-plane", cert_path=fleet / "node-alpha.crt",
                          transport=p.store._transport, claims_dir=base, env_only=False)
    assert legacy.claim_next(engine="clamav") is not None
    alpha = _store(p, fleet, base, "alpha")
    log: list[str] = []
    real = alpha._transport

    def spy(method, path, **kw):
        log.append(f"{method} {path}")
        return real(method, path, **kw)

    alpha._transport = spy  # type: ignore[method-assign]
    with caplog.at_level(logging.WARNING):
        alpha.lock_claims_dir()
    said = [r.getMessage() for r in caplog.records if "ignored legacy claim file" in r.getMessage()]
    assert len(said) == 1 and "job-1.json" in said[0] and "remove them" in said[0]
    assert (base / "job-1.json").exists()                    # left exactly where it was
    assert not (base / "alpha" / "job-1.json").exists()
    assert release_orphaned_claims(_dispatcher(alpha, tmp_path / "jr"), alpha) == (0, 0)
    assert p.backing.get("job-1").status == JobStatus.RUNNING  # never settled
    assert log == []                                         # nothing asked of the ingress


# -- 2. the claim map stays bounded on the settlement path -----------------------------------
def test_settled_claims_are_evicted_on_the_abandon_and_forget_path(tmp_path, fleet):  # noqa: F811
    from blastbox.host.jobs import http_store as hs

    p = _plane(tmp_path, fleet)
    # No claims dir: the map is under test, not 1024 fsync'd claim files.
    s = HttpJobStore("http://control-plane", cert_path=p.store.cert_path,
                     transport=p.store._transport, env_only=False)
    for i in range(1024):
        jid = f"job-{i:04d}"
        s._record_claim(jid, f"cid-{i}", f"rcpt-{i}")
        gen = s.claim_generation(jid)
        s.abandon(jid, gen)
        s.forget_claim(jid, gen)
    assert len(s._claims) <= hs._MAX_TRACKED_CLAIMS
    assert len(s._claim_inputs) <= hs._MAX_TRACKED_CLAIMS
    assert len(s._settled) <= hs._MAX_TRACKED_CLAIMS
    # the read-back window: the most recent settled claims are still there
    assert s.claim_generation("job-1023") == ("cid-1023", "rcpt-1023")


def test_an_evicted_pending_orphan_is_restored_and_settled(tmp_path, fleet):  # noqa: F811
    from blastbox.host.pull_node import release_orphaned_claims, retry_orphaned_claims

    p = _plane(tmp_path, fleet)
    assert p.store.claim_next(engine="clamav") is not None
    s = HttpJobStore("http://control-plane", cert_path=p.store.cert_path,
                     transport=p.store._transport, claims_dir=tmp_path / "claims",
                     env_only=False)
    real = s._transport
    down = [True]

    def flaky(method, path, **kw):
        if down[0] and method == "POST" and path == "/v1/nodes/jobs/job-1":
            return 503, None
        return real(method, path, **kw)

    s._transport = flaky  # type: ignore[method-assign]
    d = _dispatcher(s, tmp_path / "node")
    release_orphaned_claims(d, s)
    assert "job-1" in d._pull_orphans
    with s._lock:                         # evicted by a flood of newer, settled claims
        s._claims.pop("job-1")
    down[0] = False
    assert retry_orphaned_claims(d, s) == (1, 0)
    assert p.backing.get("job-1").status == JobStatus.QUEUED


# -- 3. the no-headroom capacity release goes to the orphan retry when it raises -------------
def test_no_headroom_release_that_raises_becomes_an_orphan(tmp_path, monkeypatch):
    from tests.host import test_dispatch_pull_cold as cold

    fl = tmp_path / "cpki"
    pki.ensure_ca(fl).issue_node("alpha", wg_pubkey=cold.WG, grants=pki.NodeGrants(
        engines=(cold.ENGINE,), tiers=("wireguard",), runtimes=("cold",))).write(
        fl, "node-alpha")

    def hook(method, path, body):
        if (method == "POST" and path == "/v1/nodes/jobs/job-pull-1"
                and (body or {}).get("fields", {}).get("status") == "queued"):
            return 503, None
        return None

    rig = cold._rig(tmp_path, fl, monkeypatch, hook=hook)
    rig.dispatcher._concurrency_gate = SimpleNamespace(
        acquire=lambda timeout=0.0: False, release=lambda: None, in_flight=0, limit=1)
    rig.dispatcher.dispatch_once()                 # must not raise
    assert "job-pull-1" in rig.dispatcher._pull_orphans
    assert "job-pull-1" not in rig.store.leased_job_ids()
    assert rig.runs == []
    assert rig.backing.get("job-pull-1").status == JobStatus.RUNNING


# -- 4. host-I/O failures while tarring are ours, not the worker's ---------------------------
def test_node_tar_tells_host_io_from_tree_shape(tmp_path, monkeypatch):
    from blastbox.host import node_tar

    tree = tmp_path / "out"
    tree.mkdir()
    (tree / "a.txt").write_bytes(b"x")
    (tree / "evil").symlink_to("/etc/passwd")
    with pytest.raises(node_tar.NodeTarRefused) as ei, open(tmp_path / "t.tar", "wb") as f:
        node_tar.write_result_tar(tree, f)
    assert ei.value.host_io is False
    (tree / "evil").unlink()

    real_open = os.open

    def emfile(path, flags, *a, dir_fd=None, **k):
        if dir_fd is not None and flags == node_tar._FILE_FLAGS:
            raise OSError(errno.EMFILE, "Too many open files")
        return real_open(path, flags, *a, dir_fd=dir_fd, **k)

    monkeypatch.setattr(node_tar.os, "open", emfile)
    with pytest.raises(node_tar.NodeTarRefused) as ei, open(tmp_path / "t2.tar", "wb") as f:
        node_tar.write_result_tar(tree, f)
    assert ei.value.host_io is True


def test_pull_warm_emfile_while_tarring_is_ours(tmp_path, monkeypatch):
    from blastbox.host import node_tar
    from tests.host import test_dispatch_pull_warm as warm

    d = tmp_path / "wpki"
    pki.ensure_ca(d).issue_node("alpha", wg_pubkey=warm.WG, grants=pki.NodeGrants(
        engines=(warm.ENGINE,), tiers=("tor", "wireguard"),
        runtimes=("firecracker",))).write(d, "node-alpha")
    real_open = os.open

    def emfile(path, flags, *a, dir_fd=None, **k):
        if dir_fd is not None and flags == node_tar._FILE_FLAGS:
            raise OSError(errno.EMFILE, "Too many open files")
        return real_open(path, flags, *a, dir_fd=dir_fd, **k)

    rig = warm._rig(tmp_path, d, monkeypatch)
    monkeypatch.setattr(node_tar.os, "open", emfile)
    assert rig.dispatcher.dispatch_once() is True
    assert rig.backing.get(rig.job.job_id).status == JobStatus.FAILED
    assert rig.pool.release_fault == ["job"]


# -- 5. no direct blob probes in pull mode ---------------------------------------------------
def _uncredentialed_s3(monkeypatch, tmp_path):
    from blastbox.host.blobs.factory import build_blob_store_from_env

    for k in list(os.environ):
        if k.startswith("AWS_"):
            monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "no-creds"))
    monkeypatch.setenv("AWS_CONFIG_FILE", str(tmp_path / "no-config"))
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")
    return build_blob_store_from_env({"BLASTBOX_BLOB_URL": "s3://nobody-bucket/results",
                                      "BLASTBOX_BLOB_ENDPOINT_URL": "http://127.0.0.1:9"})


@pytest.mark.parametrize("concurrency", [1, 2])
def test_a_pull_node_with_an_unusable_blob_store_still_starts(tmp_path, fleet,  # noqa: F811
                                                              monkeypatch, concurrency):
    from blastbox.host.dispatch import Dispatcher, EngineSpec
    from blastbox.limits import Limits
    from tests.host.test_dispatch import _fake_runtime

    p = _plane(tmp_path, fleet)
    log: list[str] = []
    real = p.store._transport

    def spy(method, path, **kw):
        log.append(f"{method} {path}")
        return real(method, path, **kw)

    p.store._transport = spy  # type: ignore[method-assign]
    blobs = _uncredentialed_s3(monkeypatch, tmp_path)
    eng = EngineSpec(name="clamav", image="registry.example.com/clamav:latest",
                     worker_argv=["worker", "run"], net_policy="none")
    d = Dispatcher(job_store=p.store, engines={"clamav": eng}, limits=Limits(),
                   job_root=tmp_path / "node", runtime_selector=_fake_runtime,
                   subprocess_runner=lambda *a, **k: None, worker_timeout_s=30,
                   blob_store=blobs, attest_key=None)

    started = time.monotonic()
    d.run_forever(poll_interval_s=0.01, stop=lambda: "POST /v1/nodes/heartbeat" in log,
                  maintenance_interval_s=0, concurrency=concurrency, canary=True,
                  canary_interval_s=0)
    assert time.monotonic() - started < 30
    assert "GET /v1/nodes/challenge" in log
    assert "POST /v1/nodes/session" in log           # the data-plane handshake ran


def test_a_pull_node_whose_ingress_is_down_refuses_to_start(tmp_path, fleet,  # noqa: F811
                                                            monkeypatch):
    from blastbox.host.canary import CanaryFailure

    p = _plane(tmp_path, fleet)
    d = _dispatcher(p.store, tmp_path / "node")
    monkeypatch.setattr(p.store, "challenge_status", lambda: 0)
    with pytest.raises(CanaryFailure):
        d.self_test(gate=True)
    assert d.self_test(gate=False) is False            # periodic: logged, never raised


def test_the_periodic_pull_canary_forces_a_fresh_handshake(tmp_path, fleet):  # noqa: F811
    p = _plane(tmp_path, fleet)
    d = _dispatcher(p.store, tmp_path / "node")
    sessions: list[int] = []
    real = p.store._transport

    def spy(method, path, **kw):
        if path == "/v1/nodes/session":
            sessions.append(1)
        return real(method, path, **kw)

    p.store._transport = spy  # type: ignore[method-assign]
    assert d.self_test(gate=True) is True
    assert d.self_test(gate=True) is True        # startup gate: the cached session is fine
    assert len(sessions) == 1
    assert d.self_test(gate=False) is True       # periodic: a NEW handshake every time
    assert d.self_test(gate=False) is True
    assert len(sessions) == 3
