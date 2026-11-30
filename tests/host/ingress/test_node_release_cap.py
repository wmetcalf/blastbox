"""Node releases (ruling, Task 15 review): a pull node's release may carry `claimable_after`
(clamped by the server to [now, now+900]), and the ingress COUNTS node releases per job in a
field no node can write. The (cap+1)th release FAILS the job instead of re-queueing it."""
from __future__ import annotations

import time

import pytest

from blastbox.host.ingress import node_claim
from blastbox.host.jobs.base import Job, JobStatus

from .test_node_claim import _claim, auth, pki_dir, token_for  # noqa: F401  (fixture)
from .test_node_data_plane import _results_dir, _setup  # noqa: F401  (fixtures)

ENV = node_claim.TERMINAL_WRITES_ENV


def _post(c, hdr, fields, *, expect="running", reason=None):
    body = {"claim_id": hdr["x-blastbox-claim-id"], "receipt": hdr["x-blastbox-receipt"],
            "fields": fields}
    if expect is not None:
        body["expect_status"] = expect
    if reason is not None:
        body["reason"] = reason
    return c.post("/v1/nodes/jobs/job-1", headers=hdr, json=body)


def _reclaim(store, c, pki_dir):  # noqa: F811
    store.update("job-1", claimable_after=None)
    r = _claim(c, pki_dir, "alpha", engine="clamav")
    assert r.status_code == 200, r.text
    body = r.json()
    return {**auth(token_for(c, pki_dir, "alpha")),
            "x-blastbox-claim-id": body["job"]["claim_id"],
            "x-blastbox-receipt": body["receipt"]}


@pytest.fixture(params=["finalizer-only", "direct"])
def mode(request, monkeypatch):
    monkeypatch.setenv(ENV, request.param)
    monkeypatch.delenv("BLASTBOX_NODE_MAX_RELEASES", raising=False)
    return request.param


def test_release_claimable_after_is_clamped_to_900s(tmp_path, pki_dir, monkeypatch):  # noqa: F811
    monkeypatch.setenv(ENV, "finalizer-only")
    store, c, hdr = _setup(tmp_path, pki_dir)
    r = _post(c, hdr, {"status": "queued", "claim_id": None,
                       "claimable_after": time.time() + 86400})
    assert r.status_code == 200, r.text
    row = store.get("job-1")
    assert row.status == JobStatus.QUEUED
    assert row.claimable_after <= time.time() + 900 + 1
    assert row.claimable_after >= time.time() + 900 - 30


def test_release_claimable_after_in_the_past_is_now(tmp_path, pki_dir, monkeypatch):  # noqa: F811
    monkeypatch.setenv(ENV, "finalizer-only")
    store, c, hdr = _setup(tmp_path, pki_dir)
    before = time.time()
    r = _post(c, hdr, {"status": "queued", "claim_id": None, "claimable_after": 1.0})
    assert r.status_code == 200, r.text
    row = store.get("job-1")
    assert before - 1 <= row.claimable_after <= time.time() + 1


def test_the_sixth_node_release_fails_the_job(tmp_path, pki_dir, mode):  # noqa: F811
    store, c, hdr = _setup(tmp_path, pki_dir)
    for n in range(1, 6):
        r = _post(c, hdr, {"status": "queued", "claim_id": None})
        assert r.status_code == 200, r.text
        row = store.get("job-1")
        assert row.status == JobStatus.QUEUED and row.node_releases == n
        hdr = _reclaim(store, c, pki_dir)
    r = _post(c, hdr, {"status": "queued", "claim_id": None})
    assert r.status_code == 200, r.text
    row = store.get("job-1")
    assert row.status == JobStatus.FAILED
    assert row.error == "released too many times by nodes"
    assert row.finished_at is not None


def test_the_release_cap_is_configurable(tmp_path, pki_dir, monkeypatch):  # noqa: F811
    monkeypatch.setenv(ENV, "finalizer-only")
    monkeypatch.setenv("BLASTBOX_NODE_MAX_RELEASES", "1")
    store, c, hdr = _setup(tmp_path, pki_dir)
    assert _post(c, hdr, {"status": "queued", "claim_id": None}).status_code == 200
    hdr = _reclaim(store, c, pki_dir)
    assert _post(c, hdr, {"status": "queued", "claim_id": None}).status_code == 200
    assert store.get("job-1").status == JobStatus.FAILED


def test_a_node_cannot_write_the_release_counter(tmp_path, pki_dir, mode):  # noqa: F811
    store, c, hdr = _setup(tmp_path, pki_dir)
    for fields in ({"node_releases": 0},
                   {"status": "queued", "claim_id": None, "node_releases": 0}):
        r = _post(c, hdr, fields)
        assert r.status_code == 400, r.text
    assert store.get("job-1").node_releases == 0


def test_the_counter_is_not_on_the_node_or_public_wire():
    job = Job(job_id="j", engine="e", filename="f", status=JobStatus.QUEUED,
              created_at=1.0, node_releases=3)
    assert "node_releases" not in job.to_node_dict()
    assert "node_releases" not in job.to_public_dict()
    assert Job.from_dict(job.to_dict()).node_releases == 3


def test_capacity_releases_never_count(tmp_path, pki_dir, mode):  # noqa: F811
    store, c, hdr = _setup(tmp_path, pki_dir)
    for _ in range(10):
        r = _post(c, hdr, {"status": "queued", "claim_id": None}, reason="capacity")
        assert r.status_code == 200, r.text
        row = store.get("job-1")
        assert row.status == JobStatus.QUEUED and row.node_releases == 0
        hdr = _reclaim(store, c, pki_dir)


def test_the_sixth_explicit_error_release_fails_the_job(tmp_path, pki_dir, mode):  # noqa: F811
    store, c, hdr = _setup(tmp_path, pki_dir)
    for _ in range(5):
        assert _post(c, hdr, {"status": "queued", "claim_id": None},
                     reason="error").status_code == 200
        hdr = _reclaim(store, c, pki_dir)
    assert _post(c, hdr, {"status": "queued", "claim_id": None},
                 reason="error").status_code == 200
    assert store.get("job-1").status == JobStatus.FAILED


@pytest.mark.parametrize("reason", ["", "Capacity", "other", 5, True])
def test_an_unknown_release_reason_is_a_400(tmp_path, pki_dir, mode, reason):  # noqa: F811
    store, c, hdr = _setup(tmp_path, pki_dir)
    r = _post(c, hdr, {"status": "queued", "claim_id": None}, reason=reason)
    assert r.status_code == 400, r.text
    assert store.get("job-1").status == JobStatus.RUNNING


def test_a_reason_on_a_non_release_write_is_a_400(tmp_path, pki_dir, mode):  # noqa: F811
    store, c, hdr = _setup(tmp_path, pki_dir)
    r = _post(c, hdr, {"status": "failed", "error": "x", "finished_at": time.time()},
              reason="capacity")
    assert r.status_code == 400, r.text
