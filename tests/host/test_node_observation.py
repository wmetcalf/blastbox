"""The node-signed run observation (v2): sign, then verify bound to the job, claim and hashes."""
from __future__ import annotations

import base64
import hashlib
import json
import logging

import pytest

from blastbox import attest_wire
from blastbox.client import verify
from blastbox.host import pki
from blastbox.host.node_observation import (
    BOUND_FIELDS,
    DOMAIN,
    MAX_HEADER_BYTES,
    OBSERVATION_HEADER,
    DroppedObservation,
    VerifiedObservation,
    observation_doc,
    sign_observation,
    verify_observation,
)

IN_SHA = hashlib.sha256(b"input").hexdigest()
TAR_SHA = hashlib.sha256(b"tar").hexdigest()
BOUND = dict(job_id="job-1", claim_id="claim-1", node_id="alpha",
             input_sha256=IN_SHA, output_tar_sha256=TAR_SHA)


@pytest.fixture(scope="module")
def ca(tmp_path_factory):
    return pki.ensure_ca(tmp_path_factory.mktemp("pki"))


@pytest.fixture(scope="module")
def alpha(ca):
    return ca.issue_node("alpha", grants=pki.NodeGrants(engines=("clamav",)))


def _doc(**over):
    kw = dict(BOUND, sandbox="nsjail", worker_runtime="nsjail",
              started_at_ms=1000, finished_at_ms=2000, net=None)
    kw.update(over)
    return observation_doc(**kw)


def assert_receipt_accepts(got: VerifiedObservation) -> None:
    """The receipt verifier must accept whatever the ingress-side verifier accepted, or a
    node could sign an observation that makes its own receipt unverifiable."""
    facts = {k: v for k, v in got.doc.items() if k not in BOUND_FIELDS}
    facts["sha256"] = got.sha256
    verify._check_node_observed(facts)


def _b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def test_constants():
    assert OBSERVATION_HEADER == "x-blastbox-node-observation"
    assert DOMAIN == b"blastbox/node-observation/v2"
    assert MAX_HEADER_BYTES == 8192


def test_doc_shape_omits_empty_net():
    d = _doc()
    assert d["v"] == 2 and "net" not in d
    assert "net" not in _doc(net={})
    net = {"net_policy_effective": "none", "net_exit": None}
    assert _doc(net=net)["net"] == net


def test_header_wire_format(alpha):
    doc = _doc()
    h = sign_observation(alpha.key_pem, doc)
    payload, sig = h.split(".")
    assert "=" not in h
    assert payload == _b64(attest_wire.canonical(doc))
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    pub = x509.load_pem_x509_certificate(alpha.cert_pem).public_key()
    raw = base64.urlsafe_b64decode(sig + "=" * (-len(sig) % 4))
    pub.verify(raw, DOMAIN + b"\x00" + attest_wire.canonical(doc), ec.ECDSA(hashes.SHA256()))


def test_round_trip_verifies(alpha):
    doc = _doc(net={"net_policy_effective": "none", "net_exit": None})
    got = verify_observation(sign_observation(alpha.key_pem, doc), alpha.cert_pem, **BOUND)
    assert isinstance(got, VerifiedObservation)
    assert got.doc == doc
    assert got.sha256 == hashlib.sha256(attest_wire.canonical(doc)).hexdigest()
    assert_receipt_accepts(got)


@pytest.mark.parametrize("net", [
    None,
    {"net_policy_effective": "none", "net_exit": None},
    {"net_policy_effective": "egress", "net_exit": "socks", "net_downgraded": True,
     "net_inspect": True},
])
def test_positive_observations_pass_the_receipt_checker(alpha, net):
    got = verify_observation(sign_observation(alpha.key_pem, _doc(net=net)), alpha.cert_pem,
                             **BOUND)
    assert isinstance(got, VerifiedObservation)
    assert_receipt_accepts(got)


@pytest.mark.parametrize("over", [
    {"net": {"net_policy_effective": "none", "net_exit": None, "evil": 1}},
    {"net": {"foo": 1}},
    {"sandbox": ""},
    {"worker_runtime": "x" * 3000},
])
def test_what_the_receipt_rejects_is_malformed(alpha, over):
    doc = dict(_doc(), **over)
    h = sign_observation(alpha.key_pem, doc)
    assert verify_observation(h, alpha.cert_pem, **BOUND) == DroppedObservation("malformed")


@pytest.mark.parametrize("field", sorted(BOUND))
def test_each_bound_field_tampered_is_unbound(alpha, field):
    h = sign_observation(alpha.key_pem, _doc())
    expect = dict(BOUND, **{field: "0" * 64 if field.endswith("sha256") else "other"})
    assert verify_observation(h, alpha.cert_pem, **expect) == DroppedObservation("unbound")


def test_other_cert_is_bad_signature(ca, alpha):
    beta = ca.issue_node("alpha", grants=pki.NodeGrants(engines=("clamav",)))
    h = sign_observation(alpha.key_pem, _doc())
    assert verify_observation(h, beta.cert_pem, **BOUND) == DroppedObservation("bad_signature")
    # a payload swapped under a valid signature is bad_signature too
    payload, sig = h.split(".")
    other = _b64(attest_wire.canonical(_doc(sandbox="seatbelt")))
    assert verify_observation(f"{other}.{sig}", alpha.cert_pem, **BOUND) \
        == DroppedObservation("bad_signature")


@pytest.mark.parametrize("header", [
    "", "garbage", "a.b.c", "!!!.!!!", _b64(b"not json") + "." + _b64(b"sig"),
    _b64(b"[1,2]") + "." + _b64(b"sig"), "x" * (MAX_HEADER_BYTES + 1), None, 5,
])
def test_garbage_is_malformed(alpha, header):
    assert verify_observation(header, alpha.cert_pem, **BOUND) == DroppedObservation("malformed")


def test_non_canonical_payload_is_malformed(alpha):
    doc = _doc()
    loose = json.dumps(doc).encode()          # spaces, unsorted: not the signed bytes
    _, sig = sign_observation(alpha.key_pem, doc).split(".")
    assert verify_observation(f"{_b64(loose)}.{sig}", alpha.cert_pem, **BOUND) \
        == DroppedObservation("malformed")


def test_v1_doc_is_unknown_version(alpha):
    doc = dict(_doc(), v=1)
    h = sign_observation(alpha.key_pem, doc)
    assert verify_observation(h, alpha.cert_pem, **BOUND) == DroppedObservation("unknown_version")


@pytest.mark.parametrize("net", [
    {"net_exit": None},                                          # net_* without the policy
    {"net_policy_effective": 3, "net_exit": None},
    {"net_policy_effective": "none"},                            # no net_exit
    {"net_policy_effective": "none", "net_exit": None, "net_downgraded": False},
    [1],
])
def test_bad_net_is_malformed(alpha, net):
    doc = dict(_doc(), net=net)
    h = sign_observation(alpha.key_pem, doc)
    assert verify_observation(h, alpha.cert_pem, **BOUND) == DroppedObservation("malformed")


@pytest.mark.parametrize("over", [
    {"sandbox": 7}, {"worker_runtime": None}, {"started_at_ms": "1"}, {"finished_at_ms": -1},
    {"started_at_ms": True}, {"extra": "x"},
])
def test_bad_field_types_are_malformed(alpha, over):
    doc = dict(_doc(), **over)
    h = sign_observation(alpha.key_pem, doc)
    assert verify_observation(h, alpha.cert_pem, **BOUND) == DroppedObservation("malformed")


def test_unloadable_cert_never_raises(alpha):
    h = sign_observation(alpha.key_pem, _doc())
    got = verify_observation(h, b"not a cert", **BOUND)
    assert isinstance(got, DroppedObservation) and got.reason in verify.DROPPED_REASONS


def test_header_never_logged(alpha, caplog):
    caplog.set_level(logging.DEBUG)
    h = sign_observation(alpha.key_pem, _doc())
    verify_observation(h, alpha.cert_pem, **BOUND)
    verify_observation(h, alpha.cert_pem, **dict(BOUND, job_id="x"))
    verify_observation(h[:-3], alpha.cert_pem, **BOUND)
    payload, sig = h.split(".")
    assert payload not in caplog.text and sig[:-3] not in caplog.text
