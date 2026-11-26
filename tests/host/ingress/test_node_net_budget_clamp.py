"""The pre-GO network budget a node writes back is CLAMPED by the server: it never decreases.

A node reads ``net_setup_attempts`` / ``net_refused`` from the claim body and writes them back
(the persisted budget, as ``materialise_attempts``). Taken as-is, a node could write 0 and
dodge the 4-attempt cap, or clear ``net_refused`` and escape a base conviction. The node route
stores ``max(stored, reported)`` and ``stored or reported`` -- on every server store.
"""
from __future__ import annotations

import time

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from blastbox.host import node_auth, pki
from blastbox.host.ingress.node_claim import register_node_claim_routes
from blastbox.host.jobs.base import Job, JobStatus
from blastbox.host.jobs.http_store import HttpJobStore
from blastbox.host.jobs.memory import InMemoryJobStore

WG = "A" * 42 + "B="


def _store(kind, tmp_path):
    if kind == "memory":
        return InMemoryJobStore()
    if kind == "sql":
        from blastbox.host.jobs.sql_store import SqlJobStore
        return SqlJobStore(f"sqlite:///{tmp_path / 'jobs.db'}")
    import fakeredis

    from blastbox.host.jobs.redis_store import RedisJobStore
    return RedisJobStore(fakeredis.FakeRedis(), ttl_seconds=3600)


@pytest.fixture(params=["memory", "sql", "redis"])
def rig(request, tmp_path, monkeypatch):
    monkeypatch.delenv(node_auth.SECRET_FILE_ENV, raising=False)
    d = tmp_path / "pki"
    ca = pki.ensure_ca(d)
    ca.issue_node("n", wg_pubkey=WG, grants=pki.NodeGrants(engines=("clamav",))).write(
        d, "node-n")
    store = _store(request.param, tmp_path)
    app = FastAPI()
    assert register_node_claim_routes(app, job_store=store, pki_dir=d)
    c = TestClient(app)

    def transport(method, path, *, json=None, params=None, headers=None):
        r = c.request(method, path, json=json, params=params, headers=headers or {})
        return r.status_code, (r.json() if r.content else None)

    node = HttpJobStore("https://cp", cert_path=d / "node-n.crt", transport=transport)
    store.create(Job(job_id="j", engine="clamav", filename="f", status=JobStatus.QUEUED,
                     created_at=time.time(), net_setup_attempts=2, net_refused=True))
    job = node.claim_next(engine="clamav")
    assert job is not None and job.job_id == "j"
    return store, node, job


def test_the_claim_carries_the_budget(rig):
    _store_, _node, job = rig
    assert (job.net_setup_attempts, job.net_refused) == (2, True)


def test_a_node_writing_a_lower_budget_is_ignored(rig):
    store, node, job = rig
    assert node.update_if_status("j", JobStatus.RUNNING, expect_claim_id=job.claim_id,
                                 net_setup_attempts=0, net_refused=False)
    got = store.get("j")
    assert (got.net_setup_attempts, got.net_refused) == (2, True)


def test_a_node_writing_a_higher_budget_is_kept(rig):
    store, node, job = rig
    assert node.update_if_status("j", JobStatus.RUNNING, expect_claim_id=job.claim_id,
                                 net_setup_attempts=3)
    assert store.get("j").net_setup_attempts == 3


def test_a_release_cannot_reset_the_budget(rig):
    """The requeue itself (status queued, claim cleared) is where a node would reset it."""
    store, node, job = rig
    assert node.update_if_status("j", JobStatus.RUNNING, expect_claim_id=job.claim_id,
                                 status=JobStatus.QUEUED, claim_id=None,
                                 net_setup_attempts=0, net_refused=False)
    got = store.get("j")
    assert got.status == JobStatus.QUEUED
    assert (got.net_setup_attempts, got.net_refused) == (2, True)
