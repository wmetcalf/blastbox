"""Heartbeat leases: a node lists the jobs it is running and each valid lease pushes back that
job's reclaim clock, up to BLASTBOX_NODE_LEASE_MAX_S measured from created_at."""
from __future__ import annotations

import json
import time

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from blastbox.host.ingress.node_claim import lease_max_s, register_node_claim_routes
from blastbox.host.ingress.node_reclaim import MIN_RECLAIM_AFTER_S, reclaim_stale_claims
from blastbox.host.jobs.base import JobStatus
from blastbox.host.jobs.memory import InMemoryJobStore

from . import test_node_claim as _tnc
from .test_node_claim import _claim, auth, queued, token_for

pki_dir = _tnc.pki_dir

HB = "/v1/nodes/heartbeat"


@pytest.fixture
def rig(pki_dir):
    store = InMemoryJobStore()
    app = FastAPI()
    assert register_node_claim_routes(app, job_store=store, pki_dir=pki_dir) is True
    return store, TestClient(app)


def _held(store, c, pki_dir, who="alpha", job_id="job-1"):
    queued(store, job_id=job_id)
    r = _claim(c, pki_dir, who, engine="clamav")
    assert r.status_code == 200, r.text
    body = r.json()
    return body["job"]["claim_id"], body["receipt"], token_for(c, pki_dir, who)


def _lease(job_id, claim_id, receipt):
    return {"job_id": job_id, "claim_id": claim_id, "receipt": receipt}


def _age(store, job_id, *, started_ago, created_ago=None):
    now = time.time()
    store.update(job_id, started_at=now - started_ago,
                 **({"created_at": now - created_ago} if created_ago else {}))


def test_lease_survives_reclaim_cutoff(rig, pki_dir):
    store, c = rig
    cid, rcpt, tok = _held(store, c, pki_dir)
    _age(store, "job-1", started_ago=MIN_RECLAIM_AFTER_S + 100)
    r = c.post(HB, json={"leases": [_lease("job-1", cid, rcpt)]}, headers=auth(tok))
    assert r.status_code == 200, r.text
    assert r.json()["leases"] == [{"job_id": "job-1", "extended": True}]
    assert reclaim_stale_claims(store, after_s=MIN_RECLAIM_AFTER_S) == 0
    assert store.get("job-1").status is JobStatus.RUNNING


def test_wrong_receipt_not_extended(rig, pki_dir):
    store, c = rig
    cid, rcpt, tok = _held(store, c, pki_dir)
    _age(store, "job-1", started_ago=MIN_RECLAIM_AFTER_S + 100)
    before = store.get("job-1").started_at
    r = c.post(HB, json={"leases": [_lease("job-1", cid, "x" * 40)]}, headers=auth(tok))
    assert r.status_code == 200
    assert r.json()["leases"] == [{"job_id": "job-1", "extended": False}]
    assert store.get("job-1").started_at == before


def test_other_nodes_claim_not_extended(rig, pki_dir):
    store, c = rig
    cid, rcpt, _ = _held(store, c, pki_dir, who="alpha")
    other = token_for(c, pki_dir, "beta")
    _age(store, "job-1", started_ago=MIN_RECLAIM_AFTER_S + 100)
    before = store.get("job-1").started_at
    r = c.post(HB, json={"leases": [_lease("job-1", cid, rcpt)]}, headers=auth(other))
    assert r.status_code == 200
    assert r.json()["leases"] == [{"job_id": "job-1", "extended": False}]
    assert store.get("job-1").started_at == before


def test_past_lease_max_not_extended_then_reclaimed(rig, pki_dir, monkeypatch):
    monkeypatch.setenv("BLASTBOX_NODE_LEASE_MAX_S", "3600")
    store, c = rig
    cid, rcpt, tok = _held(store, c, pki_dir)
    _age(store, "job-1", started_ago=MIN_RECLAIM_AFTER_S + 100, created_ago=3700)
    r = c.post(HB, json={"leases": [_lease("job-1", cid, rcpt)]}, headers=auth(tok))
    assert r.json()["leases"] == [{"job_id": "job-1", "extended": False}]
    assert reclaim_stale_claims(store, after_s=MIN_RECLAIM_AFTER_S) == 1
    assert store.get("job-1").status is JobStatus.FAILED


def test_no_leases_response_has_empty_list(rig, pki_dir):
    _, c = rig
    r = c.post(HB, json={}, headers=auth(token_for(c, pki_dir, "alpha")))
    assert r.status_code == 200
    assert r.json()["leases"] == []


def test_lease_receipt_not_persisted(rig, pki_dir):
    store, c = rig
    cid, rcpt, tok = _held(store, c, pki_dir)
    c.post(HB, json={"leases": [_lease("job-1", cid, rcpt)]}, headers=auth(tok))
    stored = json.dumps(c.app.state.node_liveness.snapshot()["alpha"].body)
    assert rcpt not in stored and cid not in stored and "leases" not in stored


def test_lease_throttled(rig, pki_dir):
    store, c = rig
    cid, rcpt, tok = _held(store, c, pki_dir)
    body = {"leases": [_lease("job-1", cid, rcpt)]}
    _age(store, "job-1", started_ago=MIN_RECLAIM_AFTER_S + 100)
    c.post(HB, json=body, headers=auth(tok))
    first = store.get("job-1").started_at
    time.sleep(0.05)
    r = c.post(HB, json=body, headers=auth(tok))
    assert r.json()["leases"] == [{"job_id": "job-1", "extended": True}]
    assert store.get("job-1").started_at == first


def test_leases_truncated_to_64_not_refused(rig, pki_dir):
    _, c = rig
    leases = [_lease(f"j{i}", "c", "r") for i in range(100)]
    r = c.post(HB, json={"leases": leases}, headers=auth(token_for(c, pki_dir, "alpha")))
    assert r.status_code == 200
    assert len(r.json()["leases"]) == 64


def test_lease_max_default_and_floor():
    assert lease_max_s({}) == 21600.0
    assert lease_max_s({"BLASTBOX_NODE_LEASE_MAX_S": "10",
                        "BLASTBOX_NODE_CLAIM_RECLAIM_AFTER_S": "1800"}) == 1800.0
    assert lease_max_s({"BLASTBOX_NODE_LEASE_MAX_S": "junk"}) == 21600.0


def test_engine_no_longer_granted_not_extended_then_reclaimed(rig, pki_dir):
    """alpha is granted clamav only; a job whose engine is outside the grant is refused exactly
    as a write would be, so the lease is not extended and the sweep fails it."""
    store, c = rig
    cid, rcpt, tok = _held(store, c, pki_dir)
    store.update("job-1", engine="boxjs")
    _age(store, "job-1", started_ago=MIN_RECLAIM_AFTER_S + 100)
    r = c.post(HB, json={"leases": [_lease("job-1", cid, rcpt)]}, headers=auth(tok))
    assert r.json()["leases"] == [{"job_id": "job-1", "extended": False}]
    assert reclaim_stale_claims(store, after_s=MIN_RECLAIM_AFTER_S) == 1


def test_node_cannot_write_future_started_at(rig, pki_dir):
    store, c = rig
    cid, rcpt, tok = _held(store, c, pki_dir)
    for delta in (1e9, 120):
        r = c.post("/v1/nodes/jobs/job-1", headers=auth(tok),
                   json={"claim_id": cid, "receipt": rcpt,
                         "fields": {"started_at": time.time() + delta}})
        assert r.status_code == 400, (delta, r.text)
    ok = c.post("/v1/nodes/jobs/job-1", headers=auth(tok),
                json={"claim_id": cid, "receipt": rcpt,
                      "fields": {"started_at": time.time() + 10}})
    assert ok.status_code == 200, ok.text


def test_sweep_fails_past_hard_cap_whatever_started_at(rig, pki_dir, monkeypatch):
    monkeypatch.setenv("BLASTBOX_NODE_LEASE_MAX_S", "3600")
    store, c = rig
    _held(store, c, pki_dir)
    now = time.time()
    store.update("job-1", created_at=now - 3600 - MIN_RECLAIM_AFTER_S - 10,
                 started_at=now + 1e9)
    assert reclaim_stale_claims(store, after_s=MIN_RECLAIM_AFTER_S) == 1
    assert store.get("job-1").status is JobStatus.FAILED
    assert "lease cap of 3600s exceeded" in store.get("job-1").error


def test_sweep_leaves_job_inside_hard_cap(rig, pki_dir, monkeypatch):
    monkeypatch.setenv("BLASTBOX_NODE_LEASE_MAX_S", "3600")
    store, c = rig
    _held(store, c, pki_dir)
    store.update("job-1", created_at=time.time() - 3600)
    assert reclaim_stale_claims(store, after_s=MIN_RECLAIM_AFTER_S) == 0


def test_invalid_lease_does_not_burn_the_throttle(rig, pki_dir):
    store, c = rig
    cid, rcpt, tok = _held(store, c, pki_dir, who="alpha")
    beta = token_for(c, pki_dir, "beta")
    _age(store, "job-1", started_ago=MIN_RECLAIM_AFTER_S + 100)
    old = store.get("job-1").started_at
    c.post(HB, json={"leases": [_lease("job-1", cid, rcpt)]}, headers=auth(beta))
    r = c.post(HB, json={"leases": [_lease("job-1", cid, rcpt)]}, headers=auth(tok))
    assert r.json()["leases"] == [{"job_id": "job-1", "extended": True}]
    assert store.get("job-1").started_at > old + MIN_RECLAIM_AFTER_S


def test_failed_write_resets_throttle(rig, pki_dir, monkeypatch):
    store, c = rig
    cid, rcpt, tok = _held(store, c, pki_dir)
    _age(store, "job-1", started_ago=MIN_RECLAIM_AFTER_S + 100)
    real = store.update_if_status
    monkeypatch.setattr(store, "update_if_status", lambda *a, **k: False)
    body = {"leases": [_lease("job-1", cid, rcpt)]}
    assert c.post(HB, json=body, headers=auth(tok)).json()["leases"][0]["extended"] is False
    monkeypatch.setattr(store, "update_if_status", real)
    assert c.post(HB, json=body, headers=auth(tok)).json()["leases"][0]["extended"] is True
    assert store.get("job-1").started_at > time.time() - 5


def test_truncation_is_reported(rig, pki_dir):
    _, c = rig
    tok = token_for(c, pki_dir, "alpha")
    few = c.post(HB, json={"leases": [_lease(f"j{i}", "c", "r") for i in range(64)]},
                 headers=auth(tok)).json()
    many = c.post(HB, json={"leases": [_lease(f"j{i}", "c", "r") for i in range(65)]},
                  headers=auth(tok)).json()
    assert few["leases_truncated"] is False and many["leases_truncated"] is True
    assert len(many["leases"]) == 64


def _refused(rig, pki_dir, mutate):
    store, c = rig
    cid, rcpt, tok = _held(store, c, pki_dir)
    _age(store, "job-1", started_ago=MIN_RECLAIM_AFTER_S + 100)
    before = store.get("job-1").started_at
    lease = mutate(store, cid, rcpt)
    r = c.post(HB, json={"leases": [lease]}, headers=auth(tok))
    assert r.json()["leases"] == [{"job_id": "job-1", "extended": False}]
    assert store.get("job-1").started_at == before


def test_cross_org_receipt_not_extended(rig, pki_dir, monkeypatch):
    """A receipt minted with the REAL secret but for another org is refused: the org is the
    verified session org, not anything the lease says."""
    from blastbox.host import node_auth

    seen = {}
    real = node_auth.check_claim_receipt

    def spy(receipt, job_id, claim_id, node_id, *, org, secret):
        seen["secret"] = secret
        return real(receipt, job_id, claim_id, node_id, org=org, secret=secret)

    monkeypatch.setattr(node_auth, "check_claim_receipt", spy)
    store, c = rig
    cid, rcpt, tok = _held(store, c, pki_dir)
    c.post(HB, json={"leases": [_lease("job-1", cid, rcpt)]}, headers=auth(tok))
    forged = node_auth.claim_receipt("job-1", cid, "alpha", org="acme", secret=seen["secret"])
    _age(store, "job-1", started_ago=MIN_RECLAIM_AFTER_S + 100)
    before = store.get("job-1").started_at
    r = c.post(HB, json={"leases": [_lease("job-1", cid, forged)]}, headers=auth(tok))
    assert r.json()["leases"] == [{"job_id": "job-1", "extended": False}]
    assert store.get("job-1").started_at == before


def test_finished_job_not_extended(rig, pki_dir):
    _refused(rig, pki_dir, lambda s, cid, r: (s.update("job-1", status=JobStatus.DONE),
                                              _lease("job-1", cid, r))[1])


def test_reclaimed_claim_not_extended(rig, pki_dir):
    _refused(rig, pki_dir, lambda s, cid, r: (s.update("job-1", claim_id="node:other"),
                                              _lease("job-1", cid, r))[1])
