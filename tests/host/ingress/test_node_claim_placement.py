"""A job's placement is enforced AT the hand-over, over HTTP (pull-everywhere Task 7).

``placement.orgs`` names whose hardware may run the submitter's sample; ``placement.nodes``
narrows that to named nodes. Absent placement is ``{"orgs": ["loadout"]}`` -- fail closed. The
org judged is the one the session was VERIFIED under, never one read back from the fleet.
"""
from __future__ import annotations

import time

import pytest

from blastbox.host import pki
from blastbox.host.jobs.base import Job, JobStatus
from blastbox.host.jobs.memory import InMemoryJobStore
from tests.host.ingress.test_node_claim import _claim, client

G = pki.NodeGrants(engines=("clamav",))


@pytest.fixture
def store():
    return InMemoryJobStore()


def _rig(tmp_path, loadout_nodes=("toolz2-fc", "toolz3-fc"), acme_nodes=("a1",)):
    d = tmp_path / "pki"
    loadout = pki.ensure_ca(d)
    for n in loadout_nodes:
        loadout.issue_node(n, grants=G).write(d, f"node-{n}")
    if acme_nodes:
        acme = pki.ensure_ca(tmp_path / "acme")
        pki.add_anchor(d, "acme", acme.cert_pem)
        for n in acme_nodes:
            acme.issue_node(n, grants=G).write(d, f"node-{n}")
    return d


def _queued(store, job_id="job-1", placement=None):
    store.create(Job(job_id=job_id, engine="clamav", filename="sample.bin",
                     status=JobStatus.QUEUED, created_at=time.time(), placement=placement))
    return job_id


def _untouched(store, job_id="job-1"):
    """Refused and released: QUEUED, unclaimed, not started. The release defers it briefly
    (_REFUSAL_DEFER_S); clear that so the entitled node's claim that follows is immediate."""
    j = store.get(job_id)
    assert j.status == JobStatus.QUEUED, "the job was handed over"
    assert j.claim_id is None and j.started_at is None
    store.update(job_id, claimable_after=None)


def test_no_placement_only_loadout_node_claims(tmp_path, store):
    d = _rig(tmp_path)
    c = client(store, d)
    _queued(store)
    r = _claim(c, d, "a1", engine="clamav")
    assert r.status_code == 204, r.text
    _untouched(store)
    r = _claim(c, d, "toolz2-fc", engine="clamav")
    assert r.status_code == 200, r.text
    assert r.json()["job"]["job_id"] == "job-1"
    assert "node_org" not in r.json()               # default org: the v1 shape, unchanged


def test_placement_acme_refused_to_loadout_node(tmp_path, store):
    d = _rig(tmp_path)
    c = client(store, d)
    _queued(store, placement={"orgs": ["acme"]})
    r = _claim(c, d, "toolz2-fc", engine="clamav")
    assert r.status_code == 204, r.text
    _untouched(store)
    r = _claim(c, d, "a1", engine="clamav")
    assert r.status_code == 200, r.text
    assert r.json()["node_org"] == "acme"


def test_placement_nodes_refuses_denied_pool_in_allowed_org(tmp_path, store):
    d = _rig(tmp_path)
    c = client(store, d)
    _queued(store, placement={"orgs": ["loadout"], "nodes": ["toolz2-fc"]})
    r = _claim(c, d, "toolz3-fc", engine="clamav")
    assert r.status_code == 204, r.text
    _untouched(store)
    r = _claim(c, d, "toolz2-fc", engine="clamav")
    assert r.status_code == 200, r.text
    assert r.json()["node_id"] == "toolz2-fc"


def test_placement_nodes_empty_is_org_only(tmp_path, store):
    d = _rig(tmp_path)
    c = client(store, d)
    _queued(store, placement={"orgs": ["loadout"]})
    assert _claim(c, d, "toolz3-fc", engine="clamav").status_code == 200


def test_placement_node_listed_but_org_not_allowed_refused(tmp_path, store):
    """A node id in `nodes` does not widen `orgs`: both must admit the caller."""
    d = _rig(tmp_path)
    c = client(store, d)
    _queued(store, placement={"orgs": ["loadout"], "nodes": ["a1"]})
    r = _claim(c, d, "a1", engine="clamav")
    assert r.status_code == 204, r.text
    _untouched(store)


def _fleet_excludes(c, d, store, monkeypatch, who):
    """Is job-1 in the exclusion a DIFFERENT node's claim passes to the store? That node has no
    refusal memo of its own, so job-1 is there only if it went into the fleet-wide set."""
    seen: list[tuple] = []
    real = store.claim_next

    def watching(**k):
        seen.append(tuple(k.get("exclude") or ()))
        return real(**k)

    monkeypatch.setattr(store, "claim_next", watching)
    _claim(c, d, who, engine="clamav")
    monkeypatch.setattr(store, "claim_next", real)
    return bool(seen) and "job-1" in seen[0]


def test_unrunnable_when_no_org_enrolled(tmp_path, store, monkeypatch):
    d = _rig(tmp_path)
    c = client(store, d)
    _queued(store, placement={"orgs": ["globex"]})
    assert _claim(c, d, "toolz2-fc", engine="clamav").status_code == 204
    assert _fleet_excludes(c, d, store, monkeypatch, "a1")
    _untouched(store)


def test_unrunnable_when_no_listed_node_enrolled(tmp_path, store, monkeypatch):
    d = _rig(tmp_path)
    c = client(store, d)
    _queued(store, placement={"orgs": ["loadout"], "nodes": ["toolz9-fc"]})
    assert _claim(c, d, "toolz2-fc", engine="clamav").status_code == 204
    assert _fleet_excludes(c, d, store, monkeypatch, "toolz3-fc")
    _untouched(store)


def test_a_peer_that_may_run_it_keeps_it_off_the_unrunnable_set(tmp_path, store, monkeypatch):
    """Refused for THIS node, runnable by a peer: released, not excluded fleet-wide."""
    d = _rig(tmp_path)
    c = client(store, d)
    _queued(store, placement={"orgs": ["loadout"], "nodes": ["toolz2-fc"]})
    assert _claim(c, d, "a1", engine="clamav").status_code == 204
    assert not _fleet_excludes(c, d, store, monkeypatch, "toolz3-fc")
    store.update("job-1", claimable_after=None)
    assert _claim(c, d, "toolz2-fc", engine="clamav").status_code == 200

