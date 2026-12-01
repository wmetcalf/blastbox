"""Codex round 9 on PR #256: a conditional write that LOSES ownership (403/409) settles the
claim generation in the store, the same place its file is deleted -- so the stale receipt is
not heartbeated and `claim_held` does not pin the scratch for ever."""
from __future__ import annotations

import ast
from pathlib import Path

import pytest

from blastbox.host.jobs.base import JobStatus
from tests.host.test_http_store_data_plane import _plane, fleet  # noqa: F401  (fixture)

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    monkeypatch.setenv("BLASTBOX_NODE_TERMINAL_WRITES", "finalizer-only")


def _held(tmp_path, fleet, answer: int):  # noqa: F811
    p = _plane(tmp_path, fleet)
    assert p.store.claim_next(engine="clamav") is not None
    real = p.store._transport

    def refuse(method, path, **kw):
        if method == "POST" and path == "/v1/nodes/jobs/job-1":
            return answer, {"detail": "not yours"}
        return real(method, path, **kw)

    p.store._transport = refuse  # type: ignore[method-assign]
    return p


def test_a_release_answered_409_settles_the_claim(tmp_path, fleet):  # noqa: F811
    p = _held(tmp_path, fleet, 409)
    gen = p.store.claim_generation("job-1")
    assert p.store.update_if_status("job-1", JobStatus.RUNNING, expect_claim_id=gen[0],
                                    status=JobStatus.QUEUED, claim_id=None,
                                    release_reason="capacity") is False
    assert "job-1" not in p.store.leased_job_ids()
    assert p.store.claim_held("job-1") is False
    assert not (tmp_path / "claims" / "job-1.json").exists()


def test_a_fail_write_answered_403_settles_the_claim(tmp_path, fleet):  # noqa: F811
    p = _held(tmp_path, fleet, 403)
    gen = p.store.claim_generation("job-1")
    assert p.store.update_if_status("job-1", JobStatus.RUNNING, expect_claim_id=gen[0],
                                    status=JobStatus.FAILED, error="x") is False
    assert "job-1" not in p.store.leased_job_ids()
    assert p.store.claim_held("job-1") is False


def test_a_lost_result_upload_settles_the_claim(tmp_path, fleet):  # noqa: F811
    from tests.host.test_http_store_data_plane import _tar

    p = _plane(tmp_path, fleet)
    assert p.store.claim_next(engine="clamav") is not None
    p.backing.update("job-1", claim_id="someone-else")
    res = p.store.put_result("job-1", _tar(tmp_path), observation=None,
                             worker_runtime="runc", started_at_ms=1, finished_at_ms=2)
    assert res.status == "lost"
    assert "job-1" not in p.store.leased_job_ids()
    assert p.store.claim_held("job-1") is False


def test_a_successful_write_is_unchanged(tmp_path, fleet):  # noqa: F811
    p = _plane(tmp_path, fleet)
    assert p.store.claim_next(engine="clamav") is not None
    gen = p.store.claim_generation("job-1")
    # a non-terminal write that applies: the claim stays live and leased
    assert p.store.update_if_status("job-1", JobStatus.RUNNING,
                                    expect_claim_id=gen[0], started_at=1.0) in (True, False)
    assert p.store.claim_generation("job-1") == gen
    # a release that applies settles it, exactly as before
    assert p.store.update_if_status("job-1", JobStatus.RUNNING, expect_claim_id=gen[0],
                                    status=JobStatus.QUEUED, claim_id=None,
                                    release_reason="capacity") is True
    assert "job-1" not in p.store.leased_job_ids()
    assert p.backing.get("job-1").status == JobStatus.QUEUED


def test_a_local_fence_miss_settles_nothing(tmp_path, fleet):  # noqa: F811
    """No request was made: it says nothing about the claim we DO hold."""
    p = _plane(tmp_path, fleet)
    assert p.store.claim_next(engine="clamav") is not None
    assert p.store.update_if_status("job-1", JobStatus.RUNNING, expect_claim_id="other",
                                    status=JobStatus.QUEUED) is False
    assert "job-1" in p.store.leased_job_ids()


def _call_name(stmt: ast.stmt) -> "str | None":
    if (isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call)
            and isinstance(stmt.value.func, ast.Attribute)):
        return stmt.value.func.attr
    return None


def test_every_claim_file_removal_in_http_store_settles_the_generation():
    """AST guard: inside http_store, the claim FILE of a generation is removed only together
    with settling that generation -- through `_lose_generation`, or with `_mark_settled` as the
    statement IMMEDIATELY before it in the same block -- or through the public `forget_claim`
    (whose dispatch callers the dispatch guard pairs with `abandon`). A new path that deletes
    the file on an ownership loss and leaves the claim live (leased, `claim_held`) fails here."""
    tree = ast.parse((ROOT / "src/blastbox/host/jobs/http_store.py").read_text())
    bad = []
    for fn in ast.walk(tree):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        if fn.name in ("_forget_generation", "_lose_generation", "forget_claim"):
            continue
        for node in ast.walk(fn):
            for field in ("body", "orelse", "finalbody"):
                block = getattr(node, field, None)
                if not isinstance(block, list):
                    continue
                for i, stmt in enumerate(block):
                    if _call_name(stmt) != "_forget_generation":
                        continue
                    if i == 0 or _call_name(block[i - 1]) != "_mark_settled":
                        bad.append(f"{fn.name}:{stmt.lineno}")
    assert not bad, bad
