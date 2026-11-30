"""``PUT /jobs/{id}/result`` with a node-signed observation: hashed, persisted, never fatal."""
from __future__ import annotations

import hashlib
import json
import logging

import pytest

from blastbox.host import node_results
from blastbox.host.node_observation import (
    MAX_HEADER_BYTES,
    OBSERVATION_HEADER,
    VerifiedObservation,
    observation_doc,
    sign_observation,
    verify_observation,
)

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


def test_observation_write_failure_never_fails_upload(tmp_path, pki_dir, monkeypatch):  # noqa: F811
    _, c, hdr = _setup(tmp_path, pki_dir)
    body = make_tar([])

    def boom(*a, **k):
        raise OSError("disk says no")

    monkeypatch.setattr(node_results, "write_observation", boom)
    r = put(c, hdr, body, **{OBSERVATION_HEADER: _signed(pki_dir, hdr, body)})
    assert r.status_code == 202
    (d,) = spool_dirs(tmp_path)
    assert node_results.read_marker(d) is not None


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


@pytest.mark.parametrize("rt", ["warm", "runsc", "runc", "seatbelt", "nsjail"])
def test_warm_runtime_header_accepted(tmp_path, pki_dir, rt):  # noqa: F811
    _, c, hdr = _setup(tmp_path, pki_dir)
    assert put(c, hdr, make_tar([]), **{"x-blastbox-worker-runtime": rt}).status_code == 202
    (d,) = spool_dirs(tmp_path)
    m = node_results.read_marker(d)
    assert m is not None and m.worker_runtime == rt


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
