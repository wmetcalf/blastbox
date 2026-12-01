"""Codex round 8 on PR #256: a peer's claim protects its dir from this reaper, a refused
pre-launch claim check leaves the lease set, and an accepted handoff is never counted as
failed."""
from __future__ import annotations

import os
import time
from pathlib import Path

import pytest

from blastbox.host import pki
from blastbox.host.jobs.base import Job, JobStatus
from blastbox.host.jobs.http_store import HttpJobStore
from tests.host.test_http_store_data_plane import _plane, fleet  # noqa: F401  (fixture)
from tests.host.test_pull_node import _dispatcher

JOB = "55555555-5555-4555-8555-555555555555"


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    monkeypatch.delenv("BLASTBOX_ATTEST_KEY", raising=False)
    monkeypatch.setenv("BLASTBOX_NODE_TERMINAL_WRITES", "finalizer-only")


def _age(d: Path) -> None:
    old = time.time() - 7200
    for p in sorted(d.rglob("*"), reverse=True) + [d]:
        os.utime(p, (old, old))


# -- 1. a PEER's claim on a shared job_root protects its dir ---------------------------------
def test_a_peers_live_claim_protects_its_dir_from_this_reaper(tmp_path, fleet):  # noqa: F811
    pki.load_ca(fleet).issue_node("beta", wg_pubkey="C" * 42 + "D=", grants=pki.NodeGrants(
        engines=("clamav",), tiers=("socks",), runtimes=("cold",))).write(fleet, "node-beta")
    p = _plane(tmp_path, fleet)
    job_root = tmp_path / "jr"
    base = job_root / ".node-claims"

    def store(name: str) -> HttpJobStore:
        return HttpJobStore("http://control-plane", cert_path=fleet / f"node-{name}.crt",
                            transport=p.store._transport, claims_dir=base,
                            claims_dir_per_node=True, env_only=False)

    a, b = store("alpha"), store("beta")
    b._record_claim(JOB, "cid-b", "rcpt-b")            # B holds a LIVE claim on JOB
    assert (base / "beta" / f"{JOB}.json").exists()
    tree = job_root / JOB
    (tree / "output").mkdir(parents=True)
    (tree / "output" / "x").write_text("B's run")
    _age(tree)
    da = _dispatcher(a, job_root)
    da._scratch_max_age_s = 1.0                         # A's reaper, short max age
    assert da._reap_stale_scratch() == 0
    assert tree.exists(), "dispatcher A reaped the tree of peer B's live claim"
    # B's claim settles and its file goes: now nobody holds it, and A may reap it
    b.forget_claim(JOB)
    assert da._reap_stale_scratch() == 1
    assert not tree.exists()


def test_a_legacy_unnamespaced_claim_and_a_pending_upload_also_protect(
        tmp_path, fleet):  # noqa: F811
    from blastbox.host.jobs.retention import PENDING_UPLOAD_SENTINEL

    p = _plane(tmp_path, fleet)
    job_root = tmp_path / "jr"
    a = HttpJobStore("http://control-plane", cert_path=fleet / "node-alpha.crt",
                     transport=p.store._transport, claims_dir=job_root / ".node-claims",
                     claims_dir_per_node=True, env_only=False)
    da = _dispatcher(a, job_root)
    da._scratch_max_age_s = 1.0
    legacy = job_root / JOB
    (legacy / "output").mkdir(parents=True)
    (job_root / ".node-claims").mkdir(parents=True, exist_ok=True)
    (job_root / ".node-claims" / f"{JOB}.json").write_text("{}")
    other = "66666666-6666-4666-8666-666666666666"
    sealed = job_root / other
    (sealed / "output").mkdir(parents=True)
    (sealed / PENDING_UPLOAD_SENTINEL).write_text("claim")    # a DB-mode peer's last copy
    _age(legacy)
    _age(sealed)
    assert da._reap_stale_scratch() == 0
    assert legacy.exists() and sealed.exists()


# -- 2. a refused pre-launch claim check leaves the lease set --------------------------------
def test_a_refused_claim_check_abandons_the_generation(tmp_path, monkeypatch):
    from tests.host import test_dispatch_pull_cold as cold

    fl = tmp_path / "cpki"
    pki.ensure_ca(fl).issue_node("alpha", wg_pubkey=cold.WG, grants=pki.NodeGrants(
        engines=(cold.ENGINE,), tiers=("wireguard",), runtimes=("cold",))).write(
        fl, "node-alpha")

    def hook(method, path, body):
        if method == "GET" and path == "/v1/nodes/jobs/job-pull-1":
            return 403, {"detail": "refused"}            # the ingress will not confirm it
        return None

    rig = cold._rig(tmp_path, fl, monkeypatch, hook=hook)
    rig.dispatcher.dispatch_once()
    assert rig.runs == [], "launched on a claim the ingress refused"
    assert "job-pull-1" not in rig.store.leased_job_ids()
    assert rig.store.claim_held("job-pull-1") is False
    assert not (tmp_path / "claims" / "job-pull-1.json").exists()


def test_a_reclaimed_claim_check_abandons_the_generation(tmp_path, fleet):  # noqa: F811
    p = _plane(tmp_path, fleet)
    assert p.store.claim_next(engine="clamav") is not None
    d = _dispatcher(p.store, tmp_path / "node")
    job = p.backing.get("job-1")
    p.store.get = lambda jid: Job(job_id=jid, engine="clamav", filename="s",  # type: ignore
                                  status=JobStatus.RUNNING, created_at=0.0,
                                  claim_id="someone-else")
    assert d._pull_claim_check(job) is False
    assert "job-1" not in p.store.leased_job_ids()
    assert p.store.claim_held("job-1") is False


def test_every_forget_claim_call_in_dispatch_is_paired_with_abandon():
    """Sweep guard: forgetting a claim FILE without abandoning its generation leaves it in
    the lease set (heartbeated for ever) and `claim_held` True (its scratch never reaped)."""
    import ast

    src = (Path(__file__).resolve().parents[2] / "src/blastbox/host/dispatch.py").read_text()
    tree = ast.parse(src)
    bad = []
    for fn in ast.walk(tree):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        calls = [c.func.attr for c in ast.walk(fn)
                 if isinstance(c, ast.Call) and isinstance(c.func, ast.Attribute)]
        if "forget_claim" in calls and "abandon" not in calls:
            bad.append(fn.name)
    assert not bad, bad


# -- 3. an accepted pull handoff is never counted as failed ----------------------------------
def test_an_accepted_handoff_is_recorded_as_handed_off(tmp_path, monkeypatch):
    from blastbox.observability import metrics as m
    from tests.host import test_dispatch_pull_cold as cold

    fl = tmp_path / "cpki"
    pki.ensure_ca(fl).issue_node("alpha", wg_pubkey=cold.WG, grants=pki.NodeGrants(
        engines=(cold.ENGINE,), tiers=("wireguard",), runtimes=("cold",))).write(
        fl, "node-alpha")
    rig = cold._rig(tmp_path, fl, monkeypatch)

    def val(outcome: str) -> float:
        return m.JOBS_DISPATCHED_TOTAL.labels(path="cold", outcome=outcome)._value.get()

    before = {o: val(o) for o in ("done", "failed", "handed_off")}
    assert rig.dispatcher.dispatch_once() is True
    assert rig.backing.get(rig.job.job_id).status == JobStatus.RUNNING   # finalizer's turn
    assert val("failed") == before["failed"], "an accepted handoff was counted as failed"
    assert val("handed_off") == before["handed_off"] + 1
    assert val("done") == before["done"]


def test_a_failed_pull_run_is_still_counted_failed(tmp_path, monkeypatch):
    from blastbox.observability import metrics as m
    from tests.host import test_dispatch_pull_cold as cold

    fl = tmp_path / "cpki"
    pki.ensure_ca(fl).issue_node("alpha", wg_pubkey=cold.WG, grants=pki.NodeGrants(
        engines=(cold.ENGINE,), tiers=("wireguard",), runtimes=("cold",))).write(
        fl, "node-alpha")
    rig = cold._rig(tmp_path, fl, monkeypatch, put_status=422)

    def val(outcome: str) -> float:
        return m.JOBS_DISPATCHED_TOTAL.labels(path="cold", outcome=outcome)._value.get()

    b_failed, b_handed = val("failed"), val("handed_off")
    rig.dispatcher.dispatch_once()
    assert val("handed_off") == b_handed
    assert val("failed") == b_failed + 1
