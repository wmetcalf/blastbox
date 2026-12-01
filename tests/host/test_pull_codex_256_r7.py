"""Codex round 7 on PR #256: in PULL mode the scratch reaper never consults the (unused)
local blob store; a job dir is reapable once this node holds no claim file (and no live
in-memory claim) for it, on the same age rule. DB mode is unchanged."""
from __future__ import annotations

import os
import time
from pathlib import Path

import pytest

from blastbox.host.jobs.base import Job, JobStatus
from blastbox.host.jobs.memory import InMemoryJobStore
from tests.host.test_http_store_data_plane import _plane, fleet  # noqa: F401  (fixture)
from tests.host.test_pull_node import _dispatcher

LEFTOVER = "11111111-1111-4111-8111-111111111111"
SANDBOXED = "22222222-2222-4222-8222-222222222222"
ORPHAN = "33333333-3333-4333-8333-333333333333"
LIVE_NO_FILE = "44444444-4444-4444-8444-444444444444"


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    monkeypatch.delenv("BLASTBOX_ATTEST_KEY", raising=False)
    monkeypatch.setenv("BLASTBOX_NODE_TERMINAL_WRITES", "finalizer-only")


class _BlobsMustNotBeAsked:
    """A local blob store a PULL node must never consult."""

    local_root = None

    def has_output(self, job_id):
        raise AssertionError(f"pull-mode reaper consulted the blob store for {job_id}")


def _aged_tree(root: Path, name: str) -> Path:
    d = root / name
    (d / "output").mkdir(parents=True)
    (d / "output" / "metadata.json").write_text("{}")      # looks like a sealed DONE result
    old = time.time() - 7200
    for p in (d / "output" / "metadata.json", d / "output", d):
        os.utime(p, (old, old))
    return d


def test_pull_reaper_reaps_a_leftover_dir_with_no_claim_file(tmp_path, fleet):  # noqa: F811
    p = _plane(tmp_path, fleet)
    # The job is DONE on the ingress: its durable result lives THERE, never in this node's
    # local blob store (Codex: has_output() was False, so the tree was held for ever).
    p.backing.create(Job(job_id=LEFTOVER, engine="clamav", filename="s.bin",
                         status=JobStatus.DONE, created_at=time.time()))
    root = tmp_path / "node"
    d = _dispatcher(p.store, root)
    d._blobs = _BlobsMustNotBeAsked()
    d._scratch_max_age_s = 60.0
    left = _aged_tree(root, LEFTOVER)
    assert d._reap_stale_scratch() == 1
    assert not left.exists(), "a DONE leftover whose durable copy is on the ingress was held"


def test_pull_reaper_never_reaps_a_dir_whose_claim_is_held(tmp_path, fleet):  # noqa: F811
    p = _plane(tmp_path, fleet)
    s = p.store
    root = tmp_path / "node"
    d = _dispatcher(s, root)
    d._blobs = _BlobsMustNotBeAsked()
    d._scratch_max_age_s = 60.0
    # a sandboxed claim (its file says so): a restart must FAIL it -- never reaped from under
    s._record_claim(SANDBOXED, "cid-s", "rcpt-s")
    assert s.mark_sandboxed(SANDBOXED, s.claim_generation(SANDBOXED))
    # an orphan: the file exists, the in-memory claim was evicted
    s._record_claim(ORPHAN, "cid-o", "rcpt-o")
    with s._lock:
        s._claims.pop(ORPHAN)
    # a live claim whose claim-time persist failed: no file, but held in memory
    with s._lock:
        s._claims[LIVE_NO_FILE] = ("cid-l", "rcpt-l")
    trees = [_aged_tree(root, j) for j in (SANDBOXED, ORPHAN, LIVE_NO_FILE)]
    assert (s.claims_dir / f"{SANDBOXED}.json").exists()
    assert (s.claims_dir / f"{ORPHAN}.json").exists()
    assert d._reap_stale_scratch() == 0
    for t in trees:
        assert t.exists(), f"{t.name} was reaped while this node still holds its claim"
    # and once the claim is gone, the same dir goes
    s.forget_claim(ORPHAN)
    assert d._reap_stale_scratch() == 1
    assert not (root / ORPHAN).exists()


def test_pull_reaper_keeps_the_age_rule(tmp_path, fleet):  # noqa: F811
    p = _plane(tmp_path, fleet)
    root = tmp_path / "node"
    d = _dispatcher(p.store, root)
    d._blobs = _BlobsMustNotBeAsked()
    d._scratch_max_age_s = 60.0
    fresh = root / LEFTOVER
    (fresh / "output").mkdir(parents=True)
    assert d._reap_stale_scratch() == 0
    assert fresh.exists()


def test_db_mode_reaper_still_consults_the_blob_store(tmp_path):
    """DB mode is unchanged: a DONE tree is reaped only once the blob store holds its result,
    and a sealed one whose result is not durable is retained as the last copy."""
    asked: list[str] = []

    class Blobs:
        local_root = None

        def __init__(self, durable: bool) -> None:
            self.durable = durable

        def has_output(self, job_id):
            asked.append(job_id)
            return self.durable

    store = InMemoryJobStore()
    store.create(Job(job_id=LEFTOVER, engine="clamav", filename="s.bin",
                     status=JobStatus.DONE, created_at=time.time()))
    root = tmp_path / "node"
    d = _dispatcher(store, root)
    d._scratch_max_age_s = 60.0
    tree = _aged_tree(root, LEFTOVER)
    d._blobs = Blobs(durable=False)
    assert d._reap_stale_scratch() == 0
    assert tree.exists() and asked == [LEFTOVER], "the last copy must be retained in DB mode"
    d._blobs = Blobs(durable=True)
    assert d._reap_stale_scratch() == 1
    assert not tree.exists()
