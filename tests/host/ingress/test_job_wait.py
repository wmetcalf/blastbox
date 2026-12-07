"""GET /v1/jobs/{id}?wait= -- the bounded long-poll.

A caller that needs a short job's answer now (Loadout's seal-time rule match) waits on the
job instead of sleeping between polls. These tests pin: the default is unchanged (an
immediate answer); a terminal job answers at once whatever ``wait`` says; a job that turns
terminal mid-wait answers promptly; ``wait`` is capped; nonsense values mean "no wait"; an
unknown job is still 404; and past the waiter bound the answer is immediate.
"""
from __future__ import annotations

import threading
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from blastbox.host.ingress import app as ingress_app
from blastbox.host.ingress.app import _clamp_wait, build_app
from blastbox.host.jobs.base import Job, JobStatus
from blastbox.host.jobs.memory import InMemoryJobStore
from blastbox.limits import Limits


def _client(tmp_path: Path) -> tuple[TestClient, InMemoryJobStore]:
    store = InMemoryJobStore()
    app = build_app(job_store=store, job_root=tmp_path / "jobs", allowed_engines={"argon-match"},
                    limits=Limits(), api_workers=4, zip_password="")
    return TestClient(app), store


def _job(store: InMemoryJobStore, status: JobStatus = JobStatus.QUEUED) -> Job:
    job = Job.new(engine="argon-match", filename="match.json")
    job.status = status
    store.create(job)
    return job


def _set_status(store: InMemoryJobStore, job_id: str, status: JobStatus) -> None:
    store.update(job_id, status=status)


def test_default_answers_at_once(tmp_path):
    client, store = _client(tmp_path)
    job = _job(store)
    t = time.monotonic()
    r = client.get(f"/v1/jobs/{job.job_id}")
    assert r.status_code == 200 and r.json()["status"] == "queued"
    assert time.monotonic() - t < 0.5


@pytest.mark.parametrize("status", [JobStatus.DONE, JobStatus.FAILED, JobStatus.EXPIRED])
def test_a_terminal_job_never_waits(tmp_path, status):
    client, store = _client(tmp_path)
    job = _job(store, status)
    t = time.monotonic()
    r = client.get(f"/v1/jobs/{job.job_id}?wait=5")
    assert r.status_code == 200 and r.json()["status"] == status.value
    assert time.monotonic() - t < 0.5


def test_a_job_that_finishes_mid_wait_answers_promptly(tmp_path):
    client, store = _client(tmp_path)
    job = _job(store, JobStatus.RUNNING)
    threading.Timer(0.3, _set_status, args=(store, job.job_id, JobStatus.DONE)).start()
    t = time.monotonic()
    r = client.get(f"/v1/jobs/{job.job_id}?wait=8")
    took = time.monotonic() - t
    assert r.json()["status"] == "done"
    assert 0.25 <= took < 1.5, took


def test_a_wait_that_runs_out_returns_the_live_state(tmp_path):
    client, store = _client(tmp_path)
    job = _job(store, JobStatus.RUNNING)
    t = time.monotonic()
    r = client.get(f"/v1/jobs/{job.job_id}?wait=0.4")
    took = time.monotonic() - t
    assert r.json()["status"] == "running"
    assert 0.35 <= took < 1.5, took


def test_an_unknown_job_is_404_with_or_without_wait(tmp_path):
    client, _store = _client(tmp_path)
    missing = "00000000-0000-4000-8000-000000000000"
    assert client.get(f"/v1/jobs/{missing}?wait=1").status_code == 404
    assert client.get("/v1/jobs/not-a-uuid?wait=1").status_code == 404


def test_a_job_deleted_mid_wait_is_404(tmp_path):
    client, store = _client(tmp_path)
    job = _job(store, JobStatus.RUNNING)
    threading.Timer(0.2, store.delete, args=(job.job_id,)).start()
    assert client.get(f"/v1/jobs/{job.job_id}?wait=3").status_code == 404


@pytest.mark.parametrize("raw,expect", [
    (0, 0.0), (-3, 0.0), (float("nan"), 0.0), (0.5, 0.5), (10, 10.0),
    (3600, ingress_app._MAX_JOB_WAIT_S), (float("inf"), ingress_app._MAX_JOB_WAIT_S),
])
def test_wait_is_clamped(raw, expect):
    assert _clamp_wait(raw) == expect


def test_wait_is_capped_on_the_wire(tmp_path, monkeypatch):
    monkeypatch.setattr(ingress_app, "_MAX_JOB_WAIT_S", 0.3)
    client, store = _client(tmp_path)
    job = _job(store, JobStatus.RUNNING)
    t = time.monotonic()
    r = client.get(f"/v1/jobs/{job.job_id}?wait=3600")
    assert r.json()["status"] == "running"
    assert time.monotonic() - t < 1.5


def test_a_non_numeric_wait_is_refused(tmp_path):
    client, store = _client(tmp_path)
    job = _job(store)
    assert client.get(f"/v1/jobs/{job.job_id}?wait=soon").status_code == 422


def test_past_the_waiter_bound_the_answer_is_immediate(tmp_path, monkeypatch):
    monkeypatch.setattr(ingress_app, "_MAX_JOB_WAITERS", 1)
    client, store = _client(tmp_path)
    slow, quick = _job(store, JobStatus.RUNNING), _job(store, JobStatus.RUNNING)
    holder = threading.Thread(target=client.get, args=(f"/v1/jobs/{slow.job_id}?wait=1.5",))
    holder.start()
    time.sleep(0.3)
    t = time.monotonic()
    r = client.get(f"/v1/jobs/{quick.job_id}?wait=5")
    took = time.monotonic() - t
    holder.join()
    assert r.json()["status"] == "running"
    assert took < 0.8, took
