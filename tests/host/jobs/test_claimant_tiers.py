"""`claim_next(claimant_tiers=...)`: ONE ordered pass over several runtimes (Task 8 fix).

A pass per runtime starved the later ones: untargeted work always satisfied the first pass.
"""
from __future__ import annotations

import time
import uuid

import pytest

from blastbox.host.jobs.base import Job, JobStatus
from blastbox.host.jobs.memory import InMemoryJobStore
from tests.host.jobs.test_claim_exclude import _stores


def _mk(store, tag, jid, tier, age):
    store.create(Job(job_id=f"{tag}-{jid}", engine=f"eng-{tag}", filename="f",
                     status=JobStatus.QUEUED, created_at=time.time() - age, target_tier=tier))


def _each(tmp_path):
    return list(_stores(tmp_path))


def test_claimant_tiers_oldest_first_across_granted_and_untargeted(tmp_path):
    for name, store in _each(tmp_path):
        tag = uuid.uuid4().hex[:8]
        _mk(store, tag, "a-fc", "firecracker", 50)
        _mk(store, tag, "b-none", None, 40)
        _mk(store, tag, "c-gv", "gvisor", 30)
        _mk(store, tag, "d-other", "ec2", 100)       # oldest, not granted
        got = []
        for _ in range(4):
            j = store.claim_next(claimant_tiers=("firecracker", "gvisor"), engine=f"eng-{tag}")
            if j is None:
                break
            got.append(j.job_id.split("-", 1)[1])
        assert got == ["a-fc", "b-none", "c-gv"], name


def test_claimant_tiers_empty_means_untargeted_only(tmp_path):
    for name, store in _each(tmp_path):
        tag = uuid.uuid4().hex[:8]
        _mk(store, tag, "a", "gvisor", 50)
        _mk(store, tag, "b", None, 10)
        j = store.claim_next(claimant_tiers=(), engine=f"eng-{tag}")
        assert j is not None and j.job_id.endswith("-b"), name
        assert store.claim_next(claimant_tiers=(), engine=f"eng-{tag}") is None, name


def test_claimant_tiers_exclusive_with_claimant_tier():
    with pytest.raises(ValueError):
        InMemoryJobStore().claim_next(claimant_tier="x", claimant_tiers=("y",))
