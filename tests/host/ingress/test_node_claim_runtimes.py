"""A node claims ``target_tier``-pinned work only for runtimes its certificate grants (Task 8).

``NodeGrants.runtimes`` is the authority; the request's ``claimant_tier`` is still refused.
``NodeGrants.tiers`` is network exit drivers and is unrelated.
"""
from __future__ import annotations

import time

import pytest

from blastbox.host import pki
from blastbox.host.jobs.base import Job, JobStatus
from blastbox.host.jobs.memory import InMemoryJobStore
from tests.host.ingress.test_node_claim import _claim, client


@pytest.fixture
def store():
    return InMemoryJobStore()


def _rig(tmp_path, **nodes):
    d = tmp_path / "pki"
    ca = pki.ensure_ca(d)
    for name, runtimes in nodes.items():
        ca.issue_node(name, grants=pki.NodeGrants(engines=("clamav",), runtimes=runtimes)
                      ).write(d, f"node-{name}")
    return d


def _queued(store, job_id="job-1", target_tier=None):
    store.create(Job(job_id=job_id, engine="clamav", filename="s.bin", status=JobStatus.QUEUED,
                     created_at=time.time(), target_tier=target_tier))


def test_firecracker_grant_gets_firecracker_pinned_job(tmp_path, store):
    d = _rig(tmp_path, fc=("firecracker",))
    c = client(store, d)
    _queued(store, target_tier="firecracker")
    r = _claim(c, d, "fc", engine="clamav")
    assert r.status_code == 200, r.text
    assert r.json()["job"]["job_id"] == "job-1"


def test_no_runtimes_never_gets_pinned_job(tmp_path, store):
    d = _rig(tmp_path, plain=())
    c = client(store, d)
    _queued(store, target_tier="firecracker")
    assert _claim(c, d, "plain", engine="clamav").status_code == 204
    assert store.get("job-1").status == JobStatus.QUEUED


def test_firecracker_only_node_not_given_gvisor_pinned(tmp_path, store):
    d = _rig(tmp_path, fc=("firecracker",))
    c = client(store, d)
    _queued(store, target_tier="gvisor")
    assert _claim(c, d, "fc", engine="clamav").status_code == 204
    j = store.get("job-1")
    assert j.status == JobStatus.QUEUED and j.claim_id is None


def test_untargeted_still_flows_to_runtime_granted_node(tmp_path, store):
    d = _rig(tmp_path, fc=("firecracker", "gvisor"))
    c = client(store, d)
    _queued(store)
    r = _claim(c, d, "fc", engine="clamav")
    assert r.status_code == 200, r.text


def test_second_granted_runtime_is_walked(tmp_path, store):
    d = _rig(tmp_path, both=("firecracker", "gvisor"))
    c = client(store, d)
    _queued(store, target_tier="gvisor")
    assert _claim(c, d, "both", engine="clamav").status_code == 200


def test_pinned_job_no_node_granted_is_unrunnable(tmp_path, store, monkeypatch):
    """fc is offered the firecracker pin and refused on placement (listed node is gv); gv passes
    placement but is not granted firecracker. Nobody can run it, so it joins the fleet wall."""
    d = _rig(tmp_path, fc=("firecracker",), gv=("gvisor",))
    c = client(store, d)
    store.create(Job(job_id="job-1", engine="clamav", filename="s.bin", status=JobStatus.QUEUED,
                     created_at=time.time(), target_tier="firecracker",
                     placement={"orgs": ["loadout"], "nodes": ["gv"]}))
    assert _claim(c, d, "fc", engine="clamav").status_code == 204
    seen: list = []
    real = store.claim_next

    def spy(**kw):
        seen.append(tuple(kw.get("exclude") or ()))
        return real(**kw)
    monkeypatch.setattr(store, "claim_next", spy)
    _claim(c, d, "gv", engine="clamav")
    assert seen and "job-1" in seen[0], "fleet-unrunnable job was not excluded"


def test_pinned_job_a_peer_is_granted_is_not_unrunnable(tmp_path, store, monkeypatch):
    d = _rig(tmp_path, fc=("firecracker",), gv=("gvisor",))
    c = client(store, d)
    _queued(store, target_tier="gvisor")
    assert _claim(c, d, "fc", engine="clamav").status_code == 204
    store.update("job-1", claimable_after=None)
    assert _claim(c, d, "gv", engine="clamav").status_code == 200


def test_claimant_tier_in_body_still_400(tmp_path, store):
    d = _rig(tmp_path, fc=("firecracker",))
    c = client(store, d)
    _queued(store, target_tier="firecracker")
    r = _claim(c, d, "fc", engine="clamav", claimant_tier="firecracker")
    assert r.status_code == 400
    assert "runtimes" in r.json()["detail"]


def test_old_pinned_job_not_starved_by_fresh_untargeted(tmp_path, store):
    """An older gvisor-pinned job is reached oldest-first by a (firecracker, gvisor) node while
    fresh untargeted jobs keep arriving on every poll."""
    d = _rig(tmp_path, both=("firecracker", "gvisor"))
    c = client(store, d)
    store.create(Job(job_id="old-gv", engine="clamav", filename="s.bin", status=JobStatus.QUEUED,
                     created_at=time.time() - 1000, target_tier="gvisor"))
    got = []
    for i in range(3):
        _queued(store, job_id=f"fresh-{i}")
        r = _claim(c, d, "both", engine="clamav")
        assert r.status_code == 200, r.text
        got.append(r.json()["job"]["job_id"])
    assert got[0] == "old-gv", got


def test_walk_refuses_pinned_job_the_store_hands_over(tmp_path, store, monkeypatch):
    """Pins the in-walk refusal(target_tier=): a store that returns a gvisor-pinned job to a
    firecracker-only node must not result in a hand-over."""
    d = _rig(tmp_path, fc=("firecracker",))
    c = client(store, d)
    _queued(store, target_tier="gvisor")
    real = store.claim_next
    calls = []

    def lying(**kw):
        calls.append(kw)
        kw.pop("claimant_tier", None)
        kw.pop("claimant_tiers", None)
        if len(calls) > 1:
            return None
        return real(claimant_tier="gvisor", **kw)
    monkeypatch.setattr(store, "claim_next", lying)
    r = _claim(c, d, "fc", engine="clamav")
    assert r.status_code == 204, r.text
    j = store.get("job-1")
    assert j.status == JobStatus.QUEUED and j.claim_id is None


# --- `runtimes` in the claim body: the polling dispatcher's own runtimes, narrowing only -------

def _claim_rt(c, d, who, runtimes):
    from tests.host.ingress.test_node_claim import auth, token_for

    return c.post("/v1/nodes/claim", json={"engine": "clamav", "runtimes": runtimes},
                  headers=auth(token_for(c, d, who)))


def test_runtimes_narrow_to_the_polling_dispatchers_own(tmp_path, store):
    """A node granted cold+firecracker whose COLD dispatcher polls must not be handed the
    firecracker-pinned job; its firecracker dispatcher must."""
    d = _rig(tmp_path, n=("cold", "firecracker"))
    c = client(store, d)
    _queued(store, target_tier="firecracker")
    r = _claim_rt(c, d, "n", ["cold"])
    assert r.status_code == 204, r.text
    j = store.get("job-1")
    assert j.status == JobStatus.QUEUED and j.claim_id is None
    r = _claim_rt(c, d, "n", ["firecracker"])
    assert r.status_code == 200, r.text
    assert r.json()["job"]["job_id"] == "job-1"


def test_runtimes_cannot_widen_past_the_grant(tmp_path, store):
    d = _rig(tmp_path, fc=("firecracker",))
    c = client(store, d)
    _queued(store, "g", target_tier="gvisor")
    _queued(store, "f", target_tier="firecracker")
    r = _claim_rt(c, d, "fc", ["gvisor"])          # intersects to nothing: untargeted only
    assert r.status_code == 204, r.text
    assert store.get("g").claim_id is None and store.get("f").claim_id is None


def test_runtimes_still_take_untargeted_work(tmp_path, store):
    d = _rig(tmp_path, fc=("firecracker",))
    c = client(store, d)
    _queued(store)
    assert _claim_rt(c, d, "fc", ["cold"]).status_code == 200


@pytest.mark.parametrize("bad", [["bogus"], ["FIRECRACKER"], ["cold"] * 9, ["cold", ""]])
def test_invalid_runtimes_are_a_400(tmp_path, store, bad):
    d = _rig(tmp_path, fc=("firecracker",))
    c = client(store, d)
    _queued(store, target_tier="firecracker")
    assert _claim_rt(c, d, "fc", bad).status_code == 400
    assert store.get("job-1").claim_id is None


def test_http_store_sends_its_runtimes(tmp_path, store):
    """`HttpJobStore.claim_next(claimant_tiers=...)` (and the singular `claimant_tier` every
    Dispatcher passes) reach the control plane as `runtimes`, so a cold dispatcher on a node
    granted firecracker is not handed firecracker-pinned work."""
    from blastbox.host.jobs.http_store import HttpJobStore

    d = _rig(tmp_path, n=("cold", "firecracker"))
    c = client(store, d)

    def transport(method, path, *, json=None, params=None, headers=None):
        r = c.request(method, path, json=json, params=params, headers=headers or {})
        return r.status_code, (r.json() if r.content else None)

    s = HttpJobStore("http://cp", cert_path=d / "node-n.crt", transport=transport)
    _queued(store, target_tier="firecracker")
    assert s.claim_next(claimant_tier="cold", engine="clamav") is None
    assert s.claim_next(claimant_tiers=("cold",), engine="clamav") is None
    assert store.get("job-1").claim_id is None
    got = s.claim_next(claimant_tiers=("firecracker",), engine="clamav")
    assert got is not None and got.job_id == "job-1"
