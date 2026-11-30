"""The verifier trusts a receipt-signer certificate that chains to a CA anchor, judged at the
receipt's signing time. A pinned key_id keeps today's path exactly."""
from __future__ import annotations

import base64
import datetime as dt
import hashlib
import json
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from blastbox import receipt_signer as rs
from blastbox.attest_wire import canonical, spki_key_id
from blastbox.client import verify as v
from blastbox.client.cli import main as cli_main

JOB = "0b9d6a0e-6c1d-4f43-9d55-0f6a3c1c7e21"
INPUT_SHA = hashlib.sha256(b"sample").hexdigest()
METADATA = b'{"engine":"e","records":[]}'
T0 = dt.datetime(2026, 6, 1, tzinfo=dt.timezone.utc)
DAY = dt.timedelta(days=1)


def _ms(t: dt.datetime) -> int:
    return int(t.timestamp() * 1000)


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def make_ca(cn="test-ca"):
    k = ec.generate_private_key(ec.SECP256R1())
    cert = (x509.CertificateBuilder().subject_name(_name(cn)).issuer_name(_name(cn))
            .public_key(k.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(T0 - 365 * DAY).not_valid_after(T0 + 3650 * DAY)
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .sign(k, hashes.SHA256()))
    return k, cert


def make_leaf(ca_key, ca_cert, *, ekus=(rs.OID_RECEIPT_SIGNER,), critical=True,
              nb=T0 - DAY, na=T0 + DAY, leaf_key=None, is_ca=False, with_bc=True):
    k = leaf_key or ec.generate_private_key(ec.SECP256R1())
    b = (x509.CertificateBuilder().subject_name(_name("signer"))
         .issuer_name(ca_cert.subject).public_key(k.public_key())
         .serial_number(x509.random_serial_number()).not_valid_before(nb).not_valid_after(na))
    if ekus is not None:
        b = b.add_extension(x509.ExtendedKeyUsage(list(ekus)), critical=critical)
    if with_bc:
        b = b.add_extension(x509.BasicConstraints(ca=is_ca, path_length=None if not is_ca else 0),
                            critical=True)
    return k, b.sign(ca_key, hashes.SHA256())


def der(cert) -> bytes:
    return cert.public_bytes(serialization.Encoding.DER)


def pem(cert) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


def _sign(k, doc) -> str:
    return base64.urlsafe_b64encode(k.sign(canonical(doc), ec.ECDSA(hashes.SHA256()))).decode()


def receipt(leaf_key, cert, *, key_id=None, issued=None, **over) -> bytes:
    issued = _ms(T0) if issued is None else issued
    doc = {"v": 1, "alg": "ES256", "key_id": key_id or spki_key_id(leaf_key.public_key()),
           "host": "h", "job_id": JOB, "engine": "e", "status": "done", "executor": "x",
           "input_sha256": INPUT_SHA, "metadata_sha256": hashlib.sha256(METADATA).hexdigest(),
           "worker_runtime": None, "worker_tier": "node-agent", "started_at_ms": issued - 5,
           "finished_at_ms": issued, "issued_at_ms": issued,
           "signer_cert": base64.b64encode(der(cert)).decode()}
    doc.update(over)
    return canonical({"attestation": doc, "signature": _sign(leaf_key, doc)})


@pytest.fixture
def ca():
    return make_ca()


@pytest.fixture
def anchors(ca):
    return rs.ReceiptAnchors.from_pems(pem(ca[1]))


def _verify(body, anchors, **kw):
    return v.verify_receipt(body, keys=(), anchors=anchors, expect_job_id=JOB, **kw)


def test_anchor_only_verifies_signer_cert_receipt(ca, anchors):
    lk, cert = make_leaf(*ca)
    r = _verify(receipt(lk, cert), anchors)
    assert r.signer_anchor_sha256 == hashlib.sha256(der(ca[1])).hexdigest()
    assert r.key_id == spki_key_id(lk.public_key())


def test_signer_cert_expired_now_but_valid_at_issued_accepted(ca, anchors):
    lk, cert = make_leaf(*ca)
    now = _ms(T0 + 400 * DAY)
    r = _verify(receipt(lk, cert), anchors, now_ms=now)
    assert r.signer_anchor_sha256


@pytest.mark.parametrize("when", [T0 - 2 * DAY, T0 + 2 * DAY])
def test_issued_outside_validity_refused(ca, anchors, when):
    lk, cert = make_leaf(*ca)
    with pytest.raises(v.UnknownSigningKey, match="validity"):
        _verify(receipt(lk, cert, issued=_ms(when)), anchors)


def test_node_eku_cert_refused_as_signer(ca, anchors):
    lk, cert = make_leaf(*ca, ekus=(rs.OID_NODE_AUTH,))
    with pytest.raises(v.UnknownSigningKey, match="EKU"):
        _verify(receipt(lk, cert), anchors)


def test_signer_plus_node_eku_refused(ca, anchors):
    lk, cert = make_leaf(*ca, ekus=(rs.OID_RECEIPT_SIGNER, rs.OID_NODE_AUTH))
    with pytest.raises(v.UnknownSigningKey, match="EKU"):
        _verify(receipt(lk, cert), anchors)


def test_signer_eku_not_critical_refused(ca, anchors):
    lk, cert = make_leaf(*ca, critical=False)
    with pytest.raises(v.UnknownSigningKey, match="critical"):
        _verify(receipt(lk, cert), anchors)


def test_missing_eku_refused(ca, anchors):
    lk, cert = make_leaf(*ca, ekus=None)
    with pytest.raises(v.UnknownSigningKey, match="EKU"):
        _verify(receipt(lk, cert), anchors)


def test_ca_cert_refused_as_signer(ca, anchors):
    lk, cert = make_leaf(*ca, is_ca=True)
    with pytest.raises(v.UnknownSigningKey, match="CA"):
        _verify(receipt(lk, cert), anchors)


def test_foreign_anchor_refused(ca):
    lk, cert = make_leaf(*ca)
    other = rs.ReceiptAnchors.from_pems(pem(make_ca("other")[1]))
    with pytest.raises(v.UnknownSigningKey, match="anchor"):
        _verify(receipt(lk, cert), other)


def test_same_name_different_key_anchor_refused(ca):
    """Trust is the issuer SIGNATURE, never the issuer name."""
    lk, cert = make_leaf(*ca)
    impostor = rs.ReceiptAnchors.from_pems(pem(make_ca("test-ca")[1]))
    with pytest.raises(v.UnknownSigningKey, match="anchor"):
        _verify(receipt(lk, cert), impostor)


def test_non_p256_signer_key_refused(ca, anchors):
    k = ec.generate_private_key(ec.SECP384R1())
    _, cert = make_leaf(*ca, leaf_key=k)
    with pytest.raises(v.UnknownSigningKey, match="P-256"):
        _verify(receipt(ec.generate_private_key(ec.SECP256R1()), cert, key_id="a" * 16), anchors)


def test_garbage_signer_cert_refused(ca, anchors):
    lk, cert = make_leaf(*ca)
    body = json.loads(receipt(lk, cert))
    body["attestation"]["signer_cert"] = base64.b64encode(b"nonsense").decode()
    with pytest.raises(v.UnknownSigningKey):
        _verify(json.dumps(body).encode(), anchors)


def test_key_id_not_cert_key_refused(ca, anchors):
    lk, cert = make_leaf(*ca)
    with pytest.raises(v.UnknownSigningKey, match="key_id"):
        _verify(receipt(lk, cert, key_id="0" * 16), anchors)


def test_signature_by_another_key_refused(ca, anchors):
    lk, cert = make_leaf(*ca)
    other = ec.generate_private_key(ec.SECP256R1())
    doc = json.loads(receipt(lk, cert))["attestation"]
    body = canonical({"attestation": doc, "signature": _sign(other, doc)})
    with pytest.raises(v.BadSignature):
        _verify(body, anchors)


def test_no_anchors_and_unpinned_is_unknown_key(ca):
    lk, cert = make_leaf(*ca)
    with pytest.raises(v.UnknownSigningKey):
        v.verify_receipt(receipt(lk, cert), keys=[v.VerifyKey(ec.generate_private_key(
            ec.SECP256R1()).public_key())], expect_job_id=JOB)


def test_receipt_without_signer_cert_and_unpinned_refused_with_anchors(ca, anchors):
    lk, cert = make_leaf(*ca)
    body = json.loads(receipt(lk, cert))
    del body["attestation"]["signer_cert"]
    doc = body["attestation"]
    body = canonical({"attestation": doc, "signature": _sign(lk, doc)})
    with pytest.raises(v.UnknownSigningKey):
        _verify(body, anchors)


def test_pinned_key_wins_over_signer_cert(ca):
    lk, cert = make_leaf(*ca)
    foreign = rs.ReceiptAnchors.from_pems(pem(make_ca("other")[1]))
    pinned = [v.VerifyKey(lk.public_key())]
    r = v.verify_receipt(receipt(lk, cert), keys=pinned, anchors=foreign, expect_job_id=JOB)
    assert r.signer_anchor_sha256 is None


def test_anchors_must_be_ca_certs_and_nonempty(ca):
    lk, cert = make_leaf(*ca)
    with pytest.raises(ValueError):
        rs.ReceiptAnchors.from_pems()
    with pytest.raises(ValueError):
        rs.ReceiptAnchors.from_pems(pem(cert))  # a leaf is no anchor
    with pytest.raises(ValueError):
        rs.ReceiptAnchors.from_pems(b"not a pem")


def test_anchors_argument_type_checked(ca):
    lk, cert = make_leaf(*ca)
    with pytest.raises(TypeError):
        v.verify_receipt(receipt(lk, cert), keys=(), anchors=[ca[1]], expect_job_id=JOB)


def test_from_files_and_second_anchor(ca, tmp_path):
    p1, p2 = tmp_path / "a.pem", tmp_path / "b.pem"
    p1.write_bytes(pem(make_ca("x")[1]))
    p2.write_bytes(pem(ca[1]))
    a = rs.ReceiptAnchors.from_files(p1, p2)
    lk, cert = make_leaf(*ca)
    assert _verify(receipt(lk, cert), a).signer_anchor_sha256


# --- CLI ------------------------------------------------------------------------------------


def test_cli_verify_with_anchor_only(ca, tmp_path, capsys, monkeypatch):
    lk, cert = make_leaf(*ca)
    body = receipt(lk, cert, issued=_ms(T0))
    (tmp_path / "ca.pem").write_bytes(pem(ca[1]))

    def fake(url, job, *, keys, anchors=None, **kw):
        receipt_ = v.verify_receipt(body, keys=keys, anchors=anchors, expect_job_id=job)
        return v.VerifiedResult(receipt=receipt_, metadata=METADATA)

    monkeypatch.setattr(v, "fetch_and_verify", fake)
    rc = cli_main(["attest", "verify", "--url", "http://127.0.0.1:9", "--job", JOB,
                   "--anchor", str(tmp_path / "ca.pem"), "--json"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["signer_anchor_sha256"] == hashlib.sha256(der(ca[1])).hexdigest()


def test_cli_needs_key_or_anchor(capsys):
    rc = cli_main(["attest", "verify", "--url", "http://127.0.0.1:9", "--job", JOB])
    assert rc == 2


def test_cli_bad_anchor_is_usage_error(tmp_path):
    (tmp_path / "bad.pem").write_text("nope")
    rc = cli_main(["attest", "verify", "--url", "http://127.0.0.1:9", "--job", JOB,
                   "--anchor", str(tmp_path / "bad.pem")])
    assert rc == 2


def test_receipt_signer_module_imports_no_host_stack():
    src = Path(__file__).resolve().parents[2] / "src"
    code = textwrap.dedent(f"""
        import sys
        sys.path.insert(0, {str(src)!r})
        import blastbox.receipt_signer
        bad = sorted(m for m in sys.modules if m.startswith("blastbox.host")
                     or m.split(".")[0] in ("fastapi", "starlette", "psycopg", "redis"))
        assert not bad, bad
    """)
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr


# --- hardening ------------------------------------------------------------------------------


def test_unknown_signature_algorithm_oid_refused(ca, anchors):
    lk, cert = make_leaf(*ca)
    raw = bytearray(der(cert))
    ecdsa_sha256 = bytes.fromhex("2a8648ce3d040302")  # 1.2.840.10045.4.3.2
    assert raw.count(ecdsa_sha256) == 2  # tbs.signature and outer signatureAlgorithm
    patched = bytes(raw).replace(ecdsa_sha256, bytes.fromhex("2a8648ce3d040309"))
    x509_cert = x509.load_der_x509_certificate(patched)  # loads lazily
    with pytest.raises(v.UnknownSigningKey):
        _verify(receipt(lk, x509_cert), anchors)


@pytest.mark.parametrize("h", [hashes.SHA224()])  # the library cannot sign with SHA1
def test_weak_signature_hash_refused(ca, anchors, h):
    lk = ec.generate_private_key(ec.SECP256R1())
    b = (x509.CertificateBuilder().subject_name(_name("signer")).issuer_name(ca[1].subject)
         .public_key(lk.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(T0 - DAY).not_valid_after(T0 + DAY)
         .add_extension(x509.ExtendedKeyUsage([rs.OID_RECEIPT_SIGNER]), critical=True))
    cert = b.sign(ca[0], h)
    with pytest.raises(v.UnknownSigningKey, match="hash"):
        _verify(receipt(lk, cert), anchors)


def test_non_string_signer_cert_is_malformed(ca, anchors):
    lk, cert = make_leaf(*ca)
    with pytest.raises(v.ReceiptMalformed):
        _verify(receipt(lk, cert, signer_cert=5), anchors)



def test_anchor_constructor_applies_the_same_checks(ca):
    _, leaf = make_leaf(*ca)
    with pytest.raises(ValueError):
        rs.ReceiptAnchors([leaf])
    assert len(rs.ReceiptAnchors([ca[1]])) == 1


def _tlv(raw: bytes, i: int):
    tag, n = raw[i], raw[i + 1]
    if n < 0x80:
        return tag, i + 2, n
    k = n & 0x7F
    return tag, i + 2 + k, int.from_bytes(raw[i + 2:i + 2 + k], "big")


def _enc(tag: int, body: bytes) -> bytes:
    n = len(body)
    if n < 0x80:
        return bytes([tag, n]) + body
    lb = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(lb)]) + lb + body


def _children(body: bytes):
    i = 0
    while i < len(body):
        _, start, n = _tlv(body, i)
        yield body[i:start + n]
        i = start + n


def _with_duplicate_extension(ca_key, cert) -> x509.Certificate:
    """Re-encode ``cert`` with its first extension repeated, and re-sign it with the CA key."""
    raw = der(cert)
    _, s, n = _tlv(raw, 0)
    tbs_tlv, _, _ = list(_children(raw[s:s + n]))
    _, ts, tn = _tlv(tbs_tlv, 0)
    parts = list(_children(tbs_tlv[ts:ts + tn]))
    ext_wrap = parts[-1]  # [3] EXPLICIT Extensions
    _, ws, wn = _tlv(ext_wrap, 0)
    _, es, en = _tlv(ext_wrap[ws:], 0)
    exts = list(_children(ext_wrap[ws + es:ws + es + en]))
    new_exts = _enc(0x30, b"".join(exts + [exts[0]]))
    parts[-1] = _enc(0xA3, new_exts)
    tbs = _enc(0x30, b"".join(parts))
    sig_alg = list(_children(raw[s:s + n]))[1]
    sig = ca_key.sign(tbs, ec.ECDSA(hashes.SHA256()))
    sig_bits = _enc(0x03, b"\x00" + sig)
    return x509.load_der_x509_certificate(_enc(0x30, tbs + sig_alg + sig_bits))


def test_duplicate_extension_signer_cert_refused(ca, anchors):
    lk, cert = make_leaf(*ca)
    dup = _with_duplicate_extension(ca[0], cert)
    with pytest.raises(x509.DuplicateExtension):
        dup.extensions  # noqa: B018 - the fixture really is a duplicate-extension cert
    with pytest.raises(v.UnknownSigningKey):
        _verify(receipt(lk, dup), anchors)


def test_duplicate_extension_anchor_is_valueerror(ca):
    dup = _with_duplicate_extension(ca[0], ca[1])
    with pytest.raises(ValueError):
        rs.ReceiptAnchors([dup])
