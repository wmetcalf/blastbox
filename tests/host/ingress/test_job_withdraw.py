"""POST /v1/jobs/{id}/withdraw: the submitter takes back a job no node has claimed."""
from __future__ import annotations

import io
import threading
import time
import uuid
from pathlib import Path

from fastapi.testclient import TestClient

from blastbox.host.ingress.app import build_app
from blastbox.host.jobs.base import JobStatus
from blastbox.host.jobs.memory import InMemoryJobStore
from blastbox.host.jobs.sql_store import SqlJobStore
from blastbox.limits import Limits


def _client(tmp_path: Path, store=None, api_key: str | None = None):
    store = store if store is not None else InMemoryJobStore()
    app = build_app(job_store=store, job_root=tmp_path / "jobs",
                    allowed_engines={"clippyshot"}, limits=Limits(), api_key=api_key,
                    zip_password="")
    return TestClient(app, raise_server_exceptions=False), store


def _submit(client, headers=None) -> str:
    r = client.post("/v1/jobs", data={"engine": "clippyshot"}, headers=headers or {},
                    files={"file": ("f.docx", io.BytesIO(b"payload"), "application/octet-stream")})
    assert r.status_code == 202, r.text
    return r.json()["job_id"]


def test_withdraw_queued_removes_job_and_input(tmp_path):
    client, store = _client(tmp_path)
    jid = _submit(client)
    assert (tmp_path / "jobs" / jid).exists()
    r = client.post(f"/v1/jobs/{jid}/withdraw")
    assert r.status_code == 200
    assert r.json() == {"job_id": jid, "status": "withdrawn"}
    assert store.get(jid) is None
    assert not (tmp_path / "jobs" / jid).exists()


def test_withdraw_released_job(tmp_path):
    client, store = _client(tmp_path)
    jid = _submit(client)
    claimed = store.claim_next()
    assert claimed is not None and claimed.job_id == jid
    store.update(jid, status=JobStatus.QUEUED, claim_id=None)
    r = client.post(f"/v1/jobs/{jid}/withdraw")
    assert r.status_code == 200
    assert store.get(jid) is None


def test_withdraw_running_409(tmp_path):
    client, store = _client(tmp_path)
    jid = _submit(client)
    assert store.claim_next() is not None
    r = client.post(f"/v1/jobs/{jid}/withdraw")
    assert r.status_code == 409
    assert r.json() == {"detail": "job already claimed or finished", "status": "running"}
    assert store.get(jid).status == JobStatus.RUNNING
    assert (tmp_path / "jobs" / jid).exists()


def test_withdraw_done_409(tmp_path):
    client, store = _client(tmp_path)
    jid = _submit(client)
    store.update(jid, status=JobStatus.DONE, finished_at=time.time())
    r = client.post(f"/v1/jobs/{jid}/withdraw")
    assert r.status_code == 409
    assert r.json()["status"] == "done"
    assert store.get(jid) is not None


def test_withdraw_unknown_404(tmp_path):
    client, _ = _client(tmp_path)
    assert client.post(f"/v1/jobs/{uuid.uuid4()}/withdraw").status_code == 404


def test_withdraw_requires_same_auth_as_delete(tmp_path):
    client, store = _client(tmp_path, api_key="secret123")
    auth = {"Authorization": "Bearer secret123"}
    jid = _submit(client, auth)
    d = client.delete(f"/v1/jobs/{jid}")
    w = client.post(f"/v1/jobs/{jid}/withdraw")
    assert d.status_code == w.status_code == 401
    bad = {"Authorization": "Bearer nope"}
    assert client.post(f"/v1/jobs/{jid}/withdraw", headers=bad).status_code == \
        client.delete(f"/v1/jobs/{jid}", headers=bad).status_code
    assert store.get(jid).status == JobStatus.QUEUED
    assert client.post(f"/v1/jobs/{jid}/withdraw", headers=auth).status_code == 200


def test_withdrawn_job_never_claimed(tmp_path):
    client, store = _client(tmp_path)
    jid = _submit(client)
    assert client.post(f"/v1/jobs/{jid}/withdraw").status_code == 200
    assert store.claim_next() is None


def test_withdraw_row_delete_failure_still_200_and_unclaimable(tmp_path):
    client, store = _client(tmp_path)
    jid = _submit(client)

    def boom(_jid):
        raise RuntimeError("db down")
    store.delete = boom  # type: ignore[method-assign]
    r = client.post(f"/v1/jobs/{jid}/withdraw")
    assert r.status_code == 200
    row = store.get(jid)
    assert row.status == JobStatus.FAILED and row.error == "withdrawn by submitter"
    assert store.claim_next() is None


def test_withdraw_stamps_expiry_when_retention_on(tmp_path, monkeypatch):
    monkeypatch.setenv("BLASTBOX_JOB_RETENTION_SECONDS", "3600")
    client, store = _client(tmp_path)
    jid = _submit(client)
    seen = {}
    real = store.update_if_status

    def spy(job_id, expect, **kw):
        seen.update(kw)
        return real(job_id, expect, **kw)
    store.update_if_status = spy  # type: ignore[method-assign]
    assert client.post(f"/v1/jobs/{jid}/withdraw").status_code == 200
    assert seen["error"] == "withdrawn by submitter"
    assert seen["status"] == JobStatus.FAILED
    assert seen["expires_at"] - seen["finished_at"] == 3600


class _ClaimBeforeCas:
    """Store wrapper: a node claims the job immediately before withdraw's CAS runs."""

    def __init__(self, inner):
        self._inner = inner
        self.claimed = None

    def __getattr__(self, name):
        return getattr(self._inner, name)

    def update_if_status(self, job_id, expect_status, **kw):
        if self.claimed is None:
            self.claimed = self._inner.claim_next()
        return self._inner.update_if_status(job_id, expect_status, **kw)


def test_claim_between_check_and_removal_wins_409(tmp_path):
    wrapped = _ClaimBeforeCas(InMemoryJobStore())
    client, _ = _client(tmp_path, store=wrapped)
    jid = _submit(client)
    r = client.post(f"/v1/jobs/{jid}/withdraw")
    assert r.status_code == 409
    assert wrapped.claimed is not None
    row = wrapped.get(jid)
    assert row.status == JobStatus.RUNNING
    assert row.claim_id == wrapped.claimed.claim_id
    assert (tmp_path / "jobs" / jid / "input").exists()
    assert any((tmp_path / "jobs" / jid / "input").iterdir())


def test_concurrent_withdraw_and_node_claim_exactly_one_wins(tmp_path):
    store = SqlJobStore(f"sqlite:///{tmp_path / 'jobs.db'}")
    client, _ = _client(tmp_path, store=store)
    # Outcome counts are collected for diagnosis only. Which side wins is scheduler-dependent,
    # so we do not assert both branches occurred (flaky); the deterministic test above
    # (test_claim_between_check_and_removal_wins_409) is what proves the interleaving.
    wins = {"withdraw": 0, "claim": 0}
    for i in range(50):
        jid = _submit(client)
        out: dict = {}
        barrier = threading.Barrier(2)

        def do_withdraw():
            barrier.wait()
            out["w"] = client.post(f"/v1/jobs/{jid}/withdraw").status_code

        def do_claim():
            barrier.wait()
            out["c"] = store.claim_next()

        ts = [threading.Thread(target=do_withdraw), threading.Thread(target=do_claim)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        if out["w"] == 200:
            assert out["c"] is None, f"iter {i}: withdrawn AND claimed"
            assert store.get(jid) is None
            wins["withdraw"] += 1
        else:
            assert out["w"] == 409, f"iter {i}: {out}"
            assert out["c"] is not None and out["c"].job_id == jid, f"iter {i}: neither won"
            assert store.get(jid).status == JobStatus.RUNNING
            store.update(jid, status=JobStatus.DONE, finished_at=time.time())
            wins["claim"] += 1
    assert sum(wins.values()) == 50, wins
