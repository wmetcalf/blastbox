"""A node's signed observation of its own run (v2), carried on ``PUT /jobs/{id}/result``.

The node signs a canonical document bound to the job, the claim, the input it was handed and
the exact tar it uploaded. The ingress only stores the header beside the node's cert; the
node-finalizer verifies it later and records the outcome on the receipt (``node_observed``).

Wire format (header ``x-blastbox-node-observation``)::

    b64url(canonical(doc)) "." b64url(DER ECDSA-P256-SHA256 over DOMAIN 0x00 canonical(doc))

both unpadded. ``canonical`` is ``attest_wire.canonical``; the payload must be exactly those
bytes, so there is one encoding per document.

``verify_observation`` never raises and never logs: a node's header is attacker-shaped input
and is not worth a line in anybody's log.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from blastbox import attest_wire

OBSERVATION_HEADER = "x-blastbox-node-observation"
DOMAIN = b"blastbox/node-observation/v2"
MAX_HEADER_BYTES = 8192
VERSION = 2

#: The fields a verifier compares with what IT knows about the run.
BOUND_FIELDS = ("job_id", "claim_id", "node_id", "input_sha256", "output_tar_sha256")


@dataclass(frozen=True)
class VerifiedObservation:
    doc: dict[str, Any]
    sha256: str                 #: sha256 (hex) of canonical(doc)


@dataclass(frozen=True)
class DroppedObservation:
    reason: str                 #: one of ``blastbox.client.verify.DROPPED_REASONS``


def observation_doc(*, job_id: str, claim_id: str, node_id: str, input_sha256: str,
                    output_tar_sha256: str, sandbox: str, worker_runtime: str,
                    started_at_ms: int, finished_at_ms: int,
                    net: Mapping[str, Any] | None) -> dict[str, Any]:
    doc: dict[str, Any] = {
        "v": VERSION, "job_id": job_id, "claim_id": claim_id, "node_id": node_id,
        "input_sha256": input_sha256, "output_tar_sha256": output_tar_sha256,
        "sandbox": sandbox, "worker_runtime": worker_runtime,
        "started_at_ms": started_at_ms, "finished_at_ms": finished_at_ms,
    }
    if net:
        doc["net"] = dict(net)
    return doc


def _b64e(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def _b64d(s: str) -> bytes:
    if not s or "=" in s:
        raise ValueError("not unpadded base64url")
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _signed_bytes(payload: bytes) -> bytes:
    return DOMAIN + b"\x00" + payload


def sign_observation(key_pem: bytes, doc: dict[str, Any]) -> str:
    key = serialization.load_pem_private_key(key_pem, password=None)
    if not isinstance(key, ec.EllipticCurvePrivateKey) or key.curve.name != "secp256r1":
        raise ValueError("node observation key must be ECDSA P-256")
    payload = attest_wire.canonical(doc)
    sig = key.sign(_signed_bytes(payload), ec.ECDSA(hashes.SHA256()))
    return _b64e(payload) + "." + _b64e(sig)


def _parse(header: object) -> tuple[dict[str, Any], bytes, bytes] | None:
    if not isinstance(header, str) or len(header.encode("utf-8", "replace")) > MAX_HEADER_BYTES:
        return None
    parts = header.split(".")
    if len(parts) != 2:
        return None
    try:
        payload, sig = _b64d(parts[0]), _b64d(parts[1])
        doc = json.loads(payload)
    except (ValueError, binascii.Error, UnicodeDecodeError):
        return None
    if not isinstance(doc, dict):
        return None
    try:
        if attest_wire.canonical(doc) != payload:
            return None                 # one encoding per document
    except (ValueError, TypeError):
        return None
    return doc, payload, sig


def observed_facts(doc: Mapping[str, Any], sha256: str) -> dict[str, Any]:
    """What a receipt's ``node_observed`` carries for a verified observation: the doc minus the
    fields bound to the run (the receipt already states those), plus the doc's sha256."""
    facts = {k: v for k, v in doc.items() if k not in BOUND_FIELDS}
    facts["sha256"] = sha256
    return facts


def _well_formed(doc: Mapping[str, Any], sha256: str) -> bool:
    """ONE source of truth: accepted here only if the receipt verifier accepts what it becomes.
    Anything looser would let a node sign an observation that makes its own receipt
    unverifiable."""
    from blastbox.client.verify import _check_node_observed

    try:
        _check_node_observed(observed_facts(doc, sha256))
    except Exception:                   # noqa: BLE001 - any refusal is "malformed"
        return False
    return True


def verify_observation(header: str, cert_pem: bytes, *, job_id: str, claim_id: str,
                       node_id: str, input_sha256: str,
                       output_tar_sha256: str) -> VerifiedObservation | DroppedObservation:
    """Check ``header`` against ``cert_pem`` and the run the verifier knows. Never raises."""
    try:
        parsed = _parse(header)
        if parsed is None:
            return DroppedObservation("malformed")
        doc, payload, sig = parsed
        if type(doc.get("v")) is not int or doc["v"] != VERSION:
            return DroppedObservation("unknown_version")
        try:
            pub = x509.load_pem_x509_certificate(cert_pem).public_key()
        except Exception:               # noqa: BLE001 - no usable key verifies nothing
            return DroppedObservation("bad_signature")
        if not attest_wire.is_p256_public_key(pub):
            return DroppedObservation("bad_signature")
        try:
            pub.verify(sig, _signed_bytes(payload), ec.ECDSA(hashes.SHA256()))
        except Exception:               # noqa: BLE001 - anything short of a clean verify
            return DroppedObservation("bad_signature")
        expect = {"job_id": job_id, "claim_id": claim_id, "node_id": node_id,
                  "input_sha256": input_sha256, "output_tar_sha256": output_tar_sha256}
        if any(doc.get(k) != v for k, v in expect.items()):
            return DroppedObservation("unbound")
        sha = hashlib.sha256(payload).hexdigest()
        if not _well_formed(doc, sha):
            return DroppedObservation("malformed")
        return VerifiedObservation(doc=doc, sha256=sha)
    except Exception:                   # noqa: BLE001 - verification never raises
        return DroppedObservation("malformed")
