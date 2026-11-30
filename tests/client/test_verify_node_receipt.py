"""A node-agent receipt -- the node-finalizer's, carrying node_id/node_cert_sha256 -- verifies.

The node-finalizer (ea08add6) signs node_id and node_cert_sha256 for a credential-less pull node's
result, but the client verifier refused every unknown field, so `blastbox attest verify` and SDK
consumers could not verify a single node-agent receipt: the signer shipped before the verifier
knew the fields. The receipts here are built by the finalizer's OWN observation
(NodeFinalizer._observation, node_finalizer.py) from an UploadMarker, so the shape is exactly
what it signs."""
from __future__ import annotations

import hashlib
import json

import pytest

from blastbox.client import verify as v
from blastbox.client.cli import _print_human
from blastbox.host import attest
from blastbox.host import node_results as nr
from blastbox.host.jobs.base import Job, JobStatus
from blastbox.host.node_finalizer import NODE_TIER, NodeFinalizer

JOB = "0b9d6a0e-6c1d-4f43-9d55-0f6a3c1c7e21"
INPUT_SHA = hashlib.sha256(b"sample").hexdigest()
METADATA = b'{"engine":"e","records":[]}'
CERT = hashlib.sha256(b"node-cert-der").hexdigest()


@pytest.fixture
def key(tmp_path):
    return attest.load_or_create_key(tmp_path / "k" / "attest.key")


@pytest.fixture
def pinned(key):
    return v.load_pinned_keys(key.public_key_pem)


def _node_doc(key, **over) -> dict:
    job = Job(job_id=JOB, engine="e", filename="f", status=JobStatus.RUNNING, created_at=0.0,
              input_sha256=INPUT_SHA)
    now = attest.now_ms()
    marker = nr.UploadMarker(job_id=JOB, claim_id="c", node_id="alpha", node_cert_sha256=CERT,
                             worker_runtime="nsjail", received_at=0.0,
                             started_at_ms=now - 5, finished_at_ms=now)
    obs = NodeFinalizer._observation(job, marker)
    doc = attest.build_receipt(obs, key_id=key.key_id,
                               metadata_sha256=hashlib.sha256(METADATA).hexdigest())
    doc.update(over)
    return doc


def _verify(key, doc, pinned):
    body = attest.canonical({"attestation": doc, "signature": key.sign(doc)})
    return v.verify_receipt(body, keys=pinned, expect_job_id=JOB,
                            expect_input_sha256=INPUT_SHA, metadata_bytes=METADATA)


def test_a_node_agent_receipt_verifies_and_reports_the_node(key, pinned):
    doc = _node_doc(key)
    assert doc["worker_tier"] == NODE_TIER and doc["node_id"] == "alpha"
    assert doc["node_cert_sha256"] == CERT and "net_policy_effective" not in doc
    r = _verify(key, doc, pinned)
    assert (r.node_id, r.node_cert_sha256) == ("alpha", CERT)
    d = r.as_dict()
    assert d["node_id"] == "alpha" and d["node_cert_sha256"] == CERT
    json.dumps(d)


def test_an_ordinary_receipt_renders_no_node_fields(key, pinned):
    doc = _node_doc(key)
    del doc["node_id"], doc["node_cert_sha256"]
    r = _verify(key, doc, pinned)
    assert r.node_id is None and r.node_cert_sha256 is None
    assert "node_id" not in r.as_dict() and "node_cert_sha256" not in r.as_dict()


def test_the_cli_prints_the_node(key, pinned, capsys):
    _print_human(_verify(key, _node_doc(key), pinned))
    out = capsys.readouterr().out
    assert '"alpha"' in out and CERT in out


@pytest.mark.parametrize("name,value", [("node_id", "beta"),
                                        ("node_cert_sha256", "d" * 64)])
def test_tampering_with_a_node_field_breaks_the_signature(key, pinned, name, value):
    doc = _node_doc(key)
    sig = key.sign(doc)
    forged = {**doc, name: value}
    with pytest.raises(v.BadSignature):
        v.verify_receipt(attest.canonical({"attestation": forged, "signature": sig}),
                         keys=pinned, expect_job_id=JOB)


@pytest.mark.parametrize("name,value", [
    ("node_id", 1), ("node_id", ""), ("node_id", None), ("node_id", ["alpha"]),
    ("node_cert_sha256", CERT.upper()), ("node_cert_sha256", CERT[:-1]),
    ("node_cert_sha256", None), ("node_cert_sha256", 1),
])
def test_a_malformed_node_field_is_refused(key, pinned, name, value):
    with pytest.raises(v.ReceiptMalformed, match=name):
        _verify(key, _node_doc(key, **{name: value}), pinned)


def test_an_unknown_field_next_to_the_node_fields_is_still_refused(key, pinned):
    with pytest.raises(v.ReceiptMalformed, match="unknown field"):
        _verify(key, _node_doc(key, node_name="alpha"), pinned)
