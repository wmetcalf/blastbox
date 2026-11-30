"""The verifier accepts the optional pull-node receipt fields (node_org, node_anchor_sha256,
node_observed, signer_cert) ahead of any producer emitting them. Receipts stay v1; a receipt
without them verifies exactly as before."""
from __future__ import annotations

import base64
import hashlib
import json

import pytest

from blastbox.client import verify as v
from blastbox.host import attest

JOB = "0b9d6a0e-6c1d-4f43-9d55-0f6a3c1c7e21"
INPUT_SHA = hashlib.sha256(b"sample").hexdigest()
METADATA = b'{"engine":"e","records":[]}'
HEX = hashlib.sha256(b"x").hexdigest()
CERT_B64 = base64.b64encode(b"der-bytes").decode()


@pytest.fixture
def key(tmp_path):
    return attest.load_or_create_key(tmp_path / "k" / "attest.key")


@pytest.fixture
def pinned(key):
    return v.load_pinned_keys(key.public_key_pem)


def _observed(**over) -> dict:
    obs = {"sha256": HEX, "v": 2, "sandbox": "nsjail", "worker_runtime": "nsjail",
           "started_at_ms": 10, "finished_at_ms": 20}
    obs.update(over)
    return obs


def _doc(key, **over) -> dict:
    now = attest.now_ms()
    doc = {"v": 1, "alg": "ES256", "key_id": key.key_id, "host": "h", "job_id": JOB,
           "engine": "e", "status": "done", "executor": "x", "input_sha256": INPUT_SHA,
           "metadata_sha256": hashlib.sha256(METADATA).hexdigest(), "worker_runtime": None,
           "worker_tier": "node-agent", "started_at_ms": now - 5, "finished_at_ms": now,
           "issued_at_ms": now, "node_id": "alpha"}
    doc.update(over)
    return doc


def _verify(key, pinned, **over):
    doc = _doc(key, **over)
    for k in [k for k, val in over.items() if val is _DEL]:
        del doc[k]
    body = attest.canonical({"attestation": doc, "signature": key.sign(doc)})
    return v.verify_receipt(body, keys=pinned, expect_job_id=JOB)


_DEL = object()


def test_pinned_receipt_with_node_org_and_anchor_verifies(key, pinned):
    r = _verify(key, pinned, node_org="acme", node_anchor_sha256=HEX)
    assert (r.node_org, r.node_anchor_sha256) == ("acme", HEX)
    d = r.as_dict()
    assert d["node_org"] == "acme" and d["node_anchor_sha256"] == HEX
    json.dumps(d)


def test_node_org_without_node_id_refused(key, pinned):
    with pytest.raises(v.ReceiptMalformed, match="node_id"):
        _verify(key, pinned, node_id=_DEL, node_org="acme", node_anchor_sha256=HEX)


@pytest.mark.parametrize("bad", ["Acme", "a b", "", "-a", "a" * 64, 5])
def test_node_org_not_a_slug_refused(key, pinned, bad):
    with pytest.raises(v.ReceiptMalformed, match="node_org"):
        _verify(key, pinned, node_org=bad, node_anchor_sha256=HEX)


def test_node_org_without_anchor_refused(key, pinned):
    with pytest.raises(v.ReceiptMalformed, match="node_anchor_sha256"):
        _verify(key, pinned, node_org="acme")
    with pytest.raises(v.ReceiptMalformed, match="node_org"):
        _verify(key, pinned, node_anchor_sha256=HEX)


@pytest.mark.parametrize("bad", ["A" * 64, "a" * 63, 5, None])
def test_node_anchor_not_hex_refused(key, pinned, bad):
    with pytest.raises(v.ReceiptMalformed, match="node_anchor_sha256"):
        _verify(key, pinned, node_org="acme", node_anchor_sha256=bad)


def test_node_observed_facts_verify(key, pinned):
    net = {"net_policy_effective": "none", "net_exit": "none",
           "net_filters": {"egress_ports": [], "block_internal": False}}
    r = _verify(key, pinned, node_observed=_observed(net=net))
    o = r.node_observed
    assert o is not None and r.node_observation_dropped is None
    assert (o.sha256, o.sandbox, o.worker_runtime) == (HEX, "nsjail", "nsjail")
    assert (o.started_at_ms, o.finished_at_ms) == (10, 20)
    assert o.network is not None and o.network.exit == "none"
    assert o.network.filters is not None and o.network.filters.egress_ports == ()
    d = r.as_dict()
    assert d["node_observed"]["network"]["exit"] == "none"
    json.dumps(d)


def test_node_observed_without_net_verifies(key, pinned):
    r = _verify(key, pinned, node_observed=_observed())
    assert r.node_observed is not None and r.node_observed.network is None


def test_node_observed_dropped_reason(key, pinned):
    r = _verify(key, pinned, node_observed={"dropped": "bad_signature"})
    assert r.node_observation_dropped == "bad_signature" and r.node_observed is None
    assert r.as_dict()["node_observation_dropped"] == "bad_signature"


def test_node_observed_unknown_dropped_reason_refused(key, pinned):
    with pytest.raises(v.ReceiptMalformed, match="node_observed"):
        _verify(key, pinned, node_observed={"dropped": "because"})


def test_node_observed_requires_node_id(key, pinned):
    with pytest.raises(v.ReceiptMalformed, match="node_id"):
        _verify(key, pinned, node_id=_DEL, node_observed=_observed())


@pytest.mark.parametrize("over", [
    {"extra": 1}, {"v": 1}, {"sha256": "A" * 64}, {"sandbox": ""}, {"sandbox": "s" * 65},
    {"worker_runtime": 3}, {"started_at_ms": -1}, {"finished_at_ms": True},
    {"started_at_ms": 1 << 63},
])
def test_node_observed_malformed_refused(key, pinned, over):
    with pytest.raises(v.ReceiptMalformed, match="node_observed"):
        _verify(key, pinned, node_observed=_observed(**over))


def test_node_observed_missing_key_refused(key, pinned):
    obs = _observed()
    del obs["sandbox"]
    with pytest.raises(v.ReceiptMalformed, match="node_observed"):
        _verify(key, pinned, node_observed=obs)


def test_node_observed_extra_key_refused(key, pinned):
    with pytest.raises(v.ReceiptMalformed, match="node_observed"):
        _verify(key, pinned, node_observed={"dropped": "malformed", "sha256": HEX})


def test_node_observed_net_without_exit_refused(key, pinned):
    with pytest.raises(v.ReceiptMalformed, match="net_exit"):
        _verify(key, pinned, node_observed=_observed(net={"net_policy_effective": "none"}))


def test_node_observed_net_stray_field_refused(key, pinned):
    with pytest.raises(v.ReceiptMalformed, match="net_policy_effective"):
        _verify(key, pinned, node_observed=_observed(net={"net_exit": "none"}))


def test_signer_cert_shape_accepted_under_pinned_key(key, pinned):
    r = _verify(key, pinned, signer_cert=CERT_B64)
    assert r.signer_cert == CERT_B64 and r.as_dict()["signer_cert"] == CERT_B64
    assert r.signer_anchor_sha256 is None


@pytest.mark.parametrize("bad", ["not base64!!", 5, "A" * 8196, ""])
def test_signer_cert_not_base64_refused(key, pinned, bad):
    with pytest.raises(v.ReceiptMalformed, match="signer_cert"):
        _verify(key, pinned, signer_cert=bad)


def test_legacy_receipt_as_dict_unchanged(key, pinned):
    r = _verify(key, pinned)
    new = {"node_org", "node_anchor_sha256", "node_observed", "node_observation_dropped",
           "signer_cert", "signer_anchor_sha256"}
    assert not new & set(r.as_dict())
    assert r.node_org is None and r.node_observed is None and r.signer_cert is None
