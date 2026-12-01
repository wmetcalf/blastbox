"""`HttpJobStore.mark_sandboxed` / `abandon` / generation-scoped `forget_claim` (Task 15 review).

The persisted claim file is the source of truth for "this sample reached a sandbox": a
restarted node FAILS such a claim and never releases it (no re-detonation)."""
from __future__ import annotations

import json

from tests.host.test_http_store_data_plane import _plane, fleet  # noqa: F401  (fixture)


def _claimed(tmp_path, fleet):  # noqa: F811
    p = _plane(tmp_path, fleet)
    assert p.store.claim_next(engine="clamav") is not None
    return p


def test_a_fresh_claim_is_not_sandboxed(tmp_path, fleet):  # noqa: F811
    p = _claimed(tmp_path, fleet)
    [pc] = p.store.load_persisted_claims()
    assert pc.sandboxed is False


def test_mark_sandboxed_rewrites_the_claim_file(tmp_path, fleet):  # noqa: F811
    p = _claimed(tmp_path, fleet)
    gen = p.store.claim_generation("job-1")
    assert gen is not None
    assert p.store.mark_sandboxed("job-1", gen) is True
    doc = json.loads((tmp_path / "claims" / "job-1.json").read_text())
    assert doc["sandboxed"] is True and doc["claim_id"] == gen[0]
    [pc] = p.store.load_persisted_claims()
    assert pc.sandboxed is True
    assert not [f for f in (tmp_path / "claims").iterdir() if f.name != "job-1.json"]


def test_mark_sandboxed_refuses_a_superseded_generation(tmp_path, fleet):  # noqa: F811
    p = _claimed(tmp_path, fleet)
    assert p.store.mark_sandboxed("job-1", ("other-claim", "other-receipt")) is False
    assert p.store.load_persisted_claims()[0].sandboxed is False


def test_mark_sandboxed_fails_when_the_file_cannot_be_written(tmp_path, fleet,  # noqa: F811
                                                              monkeypatch):
    import blastbox.host.jobs.http_store as hs

    p = _claimed(tmp_path, fleet)
    gen = p.store.claim_generation("job-1")

    def enospc(*a, **k):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(hs.tempfile, "mkstemp", enospc)
    assert p.store.mark_sandboxed("job-1", gen) is False
    monkeypatch.undo()
    assert p.store.load_persisted_claims()[0].sandboxed is False


def test_mark_sandboxed_without_a_claim_file_writes_it_whole(tmp_path, fleet):  # noqa: F811
    """The claim-time persist only logs on failure; before a launch the claim must be on disk."""
    p = _claimed(tmp_path, fleet)
    gen = p.store.claim_generation("job-1")
    (tmp_path / "claims" / "job-1.json").unlink()
    assert p.store.mark_sandboxed("job-1", gen) is True
    [pc] = p.store.load_persisted_claims()
    assert pc.sandboxed is True and (pc.claim_id, pc.receipt) == gen


def test_mark_sandboxed_refuses_a_foreign_claim_file(tmp_path, fleet):  # noqa: F811
    p = _claimed(tmp_path, fleet)
    gen = p.store.claim_generation("job-1")
    f = tmp_path / "claims" / "job-1.json"
    doc = json.loads(f.read_text())
    doc["claim_id"] = "someone-else"
    f.write_text(json.dumps(doc))
    assert p.store.mark_sandboxed("job-1", gen) is False


def test_a_mangled_sandboxed_flag_reads_as_sandboxed(tmp_path, fleet):  # noqa: F811
    p = _claimed(tmp_path, fleet)
    f = tmp_path / "claims" / "job-1.json"
    doc = json.loads(f.read_text())
    doc["sandboxed"] = "no"
    f.write_text(json.dumps(doc))
    assert p.store.load_persisted_claims()[0].sandboxed is True


def test_forget_claim_is_generation_scoped(tmp_path, fleet):  # noqa: F811
    p = _claimed(tmp_path, fleet)
    p.store.forget_claim("job-1", ("stale", "stale"))
    assert (tmp_path / "claims" / "job-1.json").exists()
    p.store.forget_claim("job-1", p.store.claim_generation("job-1"))
    assert not (tmp_path / "claims" / "job-1.json").exists()


def test_abandon_drops_the_claim_from_the_lease_set_but_keeps_its_file(tmp_path, fleet):  # noqa: F811
    p = _claimed(tmp_path, fleet)
    gen = p.store.claim_generation("job-1")
    assert "job-1" in p.store.leased_job_ids()
    p.store.abandon("job-1", gen)
    assert "job-1" not in p.store.leased_job_ids()
    assert (tmp_path / "claims" / "job-1.json").exists()
