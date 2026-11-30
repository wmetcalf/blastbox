"""``PUT /jobs/{id}/result`` with a node-signed observation: hashed, persisted, never fatal."""
from __future__ import annotations

import hashlib
import json
import logging

import pytest

from blastbox.host import node_results, pki
from blastbox.host.node_observation import (
    MAX_HEADER_BYTES,
    OBSERVATION_HEADER,
    VerifiedObservation,
    observation_doc,
    sign_observation,
    verify_observation,
)

from ..test_node_observation import assert_receipt_accepts
from .test_node_claim import pki_dir  # noqa: F401  (fixture)
from .test_node_data_plane import DATA, _results_dir, _setup, make_tar, put, spool_dirs  # noqa: F401

IN_SHA = hashlib.sha256(DATA).hexdigest()


def _signed(pki_dir, hdr, body, **over):  # noqa: F811
    kw = dict(job_id="job-1", claim_id=hdr["x-blastbox-claim-id"], node_id="alpha",
              input_sha256=IN_SHA, output_tar_sha256=hashlib.sha256(body).hexdigest(),
              sandbox="nsjail", worker_runtime="nsjail", started_at_ms=1, finished_at_ms=2,
              net=None)
    kw.update(over)
    return sign_observation((pki_dir / "node-alpha.key").read_bytes(), observation_doc(**kw))


def test_put_records_tar_sha256(tmp_path, pki_dir):  # noqa: F811
    _, c, hdr = _setup(tmp_path, pki_dir)
    body = make_tar([("out/a.txt", b"hi")])
    assert put(c, hdr, body).status_code == 202
    (d,) = spool_dirs(tmp_path)
    m = node_results.read_marker(d)
    assert m is not None and m.tar_sha256 == hashlib.sha256(body).hexdigest()


def test_put_persists_observation_and_cert(tmp_path, pki_dir):  # noqa: F811
    _, c, hdr = _setup(tmp_path, pki_dir)
    body = make_tar([("out/a.txt", b"hi")])
    h = _signed(pki_dir, hdr, body)
    assert put(c, hdr, body, **{OBSERVATION_HEADER: h}).status_code == 202
    (d,) = spool_dirs(tmp_path)
    p = d / node_results.OBSERVATION
    assert node_results.OBSERVATION == "observation.json"
    assert oct(p.stat().st_mode & 0o777) == "0o600"
    stored = json.loads(p.read_text())
    info = node_results.node_cert_info(pki_dir, "alpha")
    assert info is not None
    assert stored == {"header": h, "cert_pem": info.pem.decode("ascii")}
    m = node_results.read_marker(d)
    assert m is not None
    got = verify_observation(stored["header"], stored["cert_pem"].encode(), job_id="job-1",
                             claim_id=m.claim_id, node_id=m.node_id, input_sha256=IN_SHA,
                             output_tar_sha256=m.tar_sha256)
    assert isinstance(got, VerifiedObservation)
    assert_receipt_accepts(got)
    assert [p for p in (tmp_path / "results").rglob("*") if "partial" in p.name] == []


def test_put_without_header_no_file(tmp_path, pki_dir):  # noqa: F811
    _, c, hdr = _setup(tmp_path, pki_dir)
    assert put(c, hdr, make_tar([])).status_code == 202
    (d,) = spool_dirs(tmp_path)
    assert not (d / node_results.OBSERVATION).exists()


def test_oversized_header_still_202(tmp_path, pki_dir):  # noqa: F811
    _, c, hdr = _setup(tmp_path, pki_dir)
    big = "A" * (MAX_HEADER_BYTES + 1)
    assert put(c, hdr, make_tar([]), **{OBSERVATION_HEADER: big}).status_code == 202
    (d,) = spool_dirs(tmp_path)
    stored = json.loads((d / node_results.OBSERVATION).read_text())
    assert stored["header"] is None and stored["cert_pem"].startswith("-----BEGIN CERTIFICATE")


def test_garbage_header_still_202_and_stored(tmp_path, pki_dir):  # noqa: F811
    _, c, hdr = _setup(tmp_path, pki_dir)
    assert put(c, hdr, make_tar([]), **{OBSERVATION_HEADER: "not.signed"}).status_code == 202
    (d,) = spool_dirs(tmp_path)
    assert json.loads((d / node_results.OBSERVATION).read_text())["header"] == "not.signed"


def test_observation_write_failure_is_retry_not_no_observation(tmp_path, pki_dir, monkeypatch,  # noqa: F811
                                                                caplog):
    """OUR disk failing is not the node's data failing: nothing is published (so the result is
    never recorded as "no observation sent"), the node is told to retry, and the header --
    echoed back by the OSError -- never reaches a log."""
    caplog.set_level(logging.DEBUG)
    _, c, hdr = _setup(tmp_path, pki_dir)
    body = make_tar([])
    h = _signed(pki_dir, hdr, body)

    def boom(d, header, cert_pem):
        raise OSError(28, f"No space left on device writing {header}")

    monkeypatch.setattr(node_results, "write_observation", boom)
    r = put(c, hdr, body, **{OBSERVATION_HEADER: h})
    assert r.status_code == 503 and r.json() == {"status": "retry"}
    assert r.headers["retry-after"] == "30"
    assert spool_dirs(tmp_path) == []
    assert [p for p in (tmp_path / "results").rglob("*") if "partial" in p.name] == []
    payload, sig = h.split(".")
    assert payload not in caplog.text and sig not in caplog.text
    # the retry, with the disk back, lands the observation
    monkeypatch.undo()
    monkeypatch.setenv("BLASTBOX_NODE_RESULTS_DIR", str(tmp_path / "results"))
    assert put(c, hdr, body, **{OBSERVATION_HEADER: h}).status_code == 202
    (d,) = spool_dirs(tmp_path)
    assert (d / node_results.OBSERVATION).is_file()


def test_marker_carries_org_and_anchor(tmp_path, pki_dir):  # noqa: F811
    _, c, hdr = _setup(tmp_path, pki_dir)
    assert put(c, hdr, make_tar([])).status_code == 202
    (d,) = spool_dirs(tmp_path)
    m = node_results.read_marker(d)
    info = node_results.node_cert_info(pki_dir, "alpha")
    assert m is not None and info is not None
    assert (m.node_org, m.node_anchor_sha256, m.node_cert_sha256) \
        == (info.org, info.anchor_sha256, info.sha256)
    assert m.node_org == "loadout"


@pytest.fixture
def pki_runtimes(pki_dir):  # noqa: F811
    """alpha re-issued (same files) granted the tiers behind the warm/runsc/runc labels."""
    return _regrant(pki_dir, ("cold", "firecracker", "gvisor"))


def _regrant(pki_dir, runtimes):  # noqa: F811
    ca = pki.ensure_ca(pki_dir)
    ca.issue_node("alpha", grants=pki.NodeGrants(
        engines=("clamav",), tiers=("socks",), credentials=True,
        runtimes=runtimes)).write(pki_dir, "node-alpha")
    return pki_dir


@pytest.mark.parametrize("rt", ["warm", "runsc", "runc", "seatbelt", "nsjail"])
def test_warm_runtime_header_accepted(tmp_path, pki_runtimes, rt):
    _, c, hdr = _setup(tmp_path, pki_runtimes)
    assert put(c, hdr, make_tar([]), **{"x-blastbox-worker-runtime": rt}).status_code == 202
    (d,) = spool_dirs(tmp_path)
    m = node_results.read_marker(d)
    assert m is not None and m.worker_runtime == rt


@pytest.mark.parametrize("rt", ["warm", "runsc", "runc"])
def test_ungranted_runtime_label_refused(tmp_path, pki_dir, rt):  # noqa: F811
    """alpha's cert grants no runtimes: it may only say seatbelt or nsjail."""
    _, c, hdr = _setup(tmp_path, pki_dir)
    assert put(c, hdr, make_tar([]), **{"x-blastbox-worker-runtime": rt}).status_code == 400
    assert spool_dirs(tmp_path) == []
    assert put(c, hdr, make_tar([]), **{"x-blastbox-worker-runtime": "nsjail"}).status_code == 202


def test_runtime_label_needs_the_tier_that_produces_it(tmp_path, pki_dir):  # noqa: F811
    """Granted only the cold tier: runc is a cold label, warm is not."""
    _setup_dir = _regrant(pki_dir, ("cold",))
    _, c, hdr = _setup(tmp_path, _setup_dir)
    assert put(c, hdr, make_tar([]), **{"x-blastbox-worker-runtime": "warm"}).status_code == 400
    assert spool_dirs(tmp_path) == []
    assert put(c, hdr, make_tar([]), **{"x-blastbox-worker-runtime": "runc"}).status_code == 202


def test_unknown_runtime_still_refused(tmp_path, pki_dir):  # noqa: F811
    _, c, hdr = _setup(tmp_path, pki_dir)
    assert put(c, hdr, make_tar([]), **{"x-blastbox-worker-runtime": "docker"}).status_code == 400
    assert spool_dirs(tmp_path) == []


def test_old_marker_without_new_keys_reads(tmp_path):
    d = tmp_path / "spool"
    d.mkdir()
    (d / node_results.MARKER).write_text(json.dumps({
        "job_id": "j", "claim_id": "c", "node_id": "n", "node_cert_sha256": "a" * 64,
        "worker_runtime": None, "received_at": 1.0, "started_at_ms": None,
        "finished_at_ms": None}))
    m = node_results.read_marker(d)
    assert m is not None and m.job_id == "j"
    assert (m.tar_sha256, m.node_org, m.node_anchor_sha256) == (None, None, None)


def test_header_never_logged(tmp_path, pki_dir, caplog):  # noqa: F811
    caplog.set_level(logging.DEBUG)
    _, c, hdr = _setup(tmp_path, pki_dir)
    body = make_tar([])
    h = _signed(pki_dir, hdr, body)
    assert put(c, hdr, body, **{OBSERVATION_HEADER: h}).status_code == 202
    payload, sig = h.split(".")
    assert payload not in caplog.text and sig not in caplog.text


def test_warm_label_admitted_for_every_warm_tier():
    """The dispatcher stamps "warm" on every warm tier (static and cascade included), so a
    node granted ANY of them may say so. Tied to WARM_TIERS, not a copy of it."""
    from blastbox.host.ingress.node_claim import RUNTIME_LABEL_TIERS
    from blastbox.host.jobs.base import WARM_TIERS

    assert RUNTIME_LABEL_TIERS["warm"] == frozenset(WARM_TIERS)
    assert {"static", "cascade"} <= RUNTIME_LABEL_TIERS["warm"]


@pytest.mark.parametrize("tier", ["static", "cascade"])
def test_warm_label_from_a_network_endpoint_tier(tmp_path, pki_dir, tier):  # noqa: F811
    _, c, hdr = _setup(tmp_path, _regrant(pki_dir, (tier,)))
    assert put(c, hdr, make_tar([]), **{"x-blastbox-worker-runtime": "warm"}).status_code == 202
