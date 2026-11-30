"""Receipt-signer certificates: issued and renewed under a dedicated EKU, never a node identity."""
from __future__ import annotations

import time

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from blastbox.host import pki
from blastbox.host.cli import main
from blastbox.host.node_renew import renew_receipt_signer
from blastbox.receipt_signer import OID_RECEIPT_SIGNER, ReceiptAnchors


def _pub_pem(key) -> bytes:
    return key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)


@pytest.fixture()
def ca(tmp_path):
    return pki.ensure_ca(tmp_path / "pki")


@pytest.fixture()
def key():
    return ec.generate_private_key(ec.SECP256R1())


def _der(pem: bytes) -> bytes:
    return x509.load_pem_x509_certificate(pem).public_bytes(serialization.Encoding.DER)


def test_issued_signer_passes_receipt_signer_verify(ca, key):
    pem = ca.issue_receipt_signer(_pub_pem(key))
    anchors = ReceiptAnchors.from_pems(ca.cert_pem)
    pub, _ = anchors.verify_signer(_der(pem), at_ms=int(time.time() * 1000))
    assert pub.public_numbers() == key.public_key().public_numbers()
    cert = x509.load_pem_x509_certificate(pem)
    assert cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).critical
    with pytest.raises(x509.ExtensionNotFound):
        cert.extensions.get_extension_for_oid(pki.OID_NODE_INFO)


def test_signer_cert_cannot_open_node_session(ca, key):
    pem = ca.issue_receipt_signer(_pub_pem(key))
    with pytest.raises(ValueError, match="receipt-signer"):
        pki.node_identity(ca, pem)


def test_node_cert_is_not_a_receipt_signer(ca):
    node = ca.issue_node("n1")
    anchors = ReceiptAnchors.from_pems(ca.cert_pem)
    from blastbox.receipt_signer import SignerCertRefused
    with pytest.raises(SignerCertRefused):
        anchors.verify_signer(_der(node.cert_pem), at_ms=int(time.time() * 1000))


def test_rsa_pubkey_refused(ca):
    rk = rsa.generate_private_key(65537, 2048)
    with pytest.raises(ValueError, match="P-256"):
        ca.issue_receipt_signer(_pub_pem(rk))


def test_other_curve_refused(ca):
    with pytest.raises(ValueError, match="P-256"):
        ca.issue_receipt_signer(_pub_pem(ec.generate_private_key(ec.SECP384R1())))


@pytest.mark.parametrize("days", [0, -1, pki.MAX_NODE_CERT_DAYS + 1])
def test_days_out_of_range_refused(ca, key, days):
    with pytest.raises(ValueError, match="lifetime"):
        ca.issue_receipt_signer(_pub_pem(key), days=days)


def test_renew_receipt_signer_same_key_new_window(ca, key, tmp_path, monkeypatch):
    p = tmp_path / "signer.crt"
    p.write_bytes(ca.issue_receipt_signer(_pub_pem(key), cn="sig-a", days=7))
    old = x509.load_pem_x509_certificate(p.read_bytes())
    later = time.time() + 5 * 86400
    import datetime
    monkeypatch.setattr(pki, "_now", lambda: datetime.datetime.fromtimestamp(
        later, datetime.timezone.utc))
    assert renew_receipt_signer(ca, p, days=7, now=later) == "renewed"
    new = x509.load_pem_x509_certificate(p.read_bytes())
    assert new.public_key().public_numbers() == key.public_key().public_numbers()
    assert new.subject == old.subject
    assert new.not_valid_after_utc > old.not_valid_after_utc
    assert new.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value[0] \
        == OID_RECEIPT_SIGNER
    assert (p.stat().st_mode & 0o777) == 0o644
    assert not list(tmp_path.glob("*.tmp"))


def test_renew_receipt_signer_fresh_untouched(ca, key, tmp_path):
    p = tmp_path / "signer.crt"
    p.write_bytes(ca.issue_receipt_signer(_pub_pem(key)))
    before = p.read_bytes()
    assert renew_receipt_signer(ca, p) == "fresh"
    assert p.read_bytes() == before


def test_renew_refuses_node_foreign_and_garbage(ca, key, tmp_path):
    n = tmp_path / "node.crt"
    n.write_bytes(ca.issue_node("n1").cert_pem)
    with pytest.raises(ValueError):
        renew_receipt_signer(ca, n, now=time.time() + 6 * 86400)
    other = pki.ensure_ca(tmp_path / "other")
    f = tmp_path / "foreign.crt"
    f.write_bytes(other.issue_receipt_signer(_pub_pem(key)))
    with pytest.raises(ValueError, match="this CA"):
        renew_receipt_signer(ca, f)
    g = tmp_path / "junk.crt"
    g.write_bytes(b"nope")
    with pytest.raises(ValueError):
        renew_receipt_signer(ca, g)



def test_cli_issue_receipt_signer(tmp_path, key, capsys):
    d = tmp_path / "pki"
    pki.ensure_ca(d)
    pub = tmp_path / "s.pub"
    pub.write_bytes(_pub_pem(key))
    out = tmp_path / "s.crt"
    assert main(["pki", "--dir", str(d), "issue-receipt-signer", "--pubkey", str(pub),
                 "--out", str(out)]) == 0
    text = capsys.readouterr().out
    assert str(out) in text and "not_after" in text
    assert out.exists() and not list(tmp_path.glob("**/*.tmp"))
    # a mistyped --dir must not mint a CA
    assert main(["pki", "--dir", str(tmp_path / "nope"), "issue-receipt-signer",
                 "--pubkey", str(pub), "--out", str(tmp_path / "x.crt")]) == 1
    assert not (tmp_path / "nope" / "ca.key").exists()


def test_cli_renew_pending_receipt_signer(tmp_path, key, capsys, monkeypatch):
    d = tmp_path / "pki"
    ca = pki.ensure_ca(d)
    p = tmp_path / "s.crt"
    p.write_bytes(ca.issue_receipt_signer(_pub_pem(key), days=7))
    before = p.read_bytes()
    assert main(["pki", "--dir", str(d), "renew-pending", "--receipt-signer", str(p)]) == 0
    assert capsys.readouterr().out.strip() == f"receipt-signer {p}: fresh"
    assert p.read_bytes() == before
    real = time.time
    monkeypatch.setattr(time, "time", lambda: real() + 5 * 86400)
    assert main(["pki", "--dir", str(d), "renew-pending", "--receipt-signer", str(p)]) == 0
    assert capsys.readouterr().out.strip() == f"receipt-signer {p}: renewed"
    assert p.read_bytes() != before
    assert not [f for f in tmp_path.iterdir() if f.name.endswith(".tmp")]


def test_renew_receipt_signer_expired_refused(ca, key, tmp_path):
    p = tmp_path / "signer.crt"
    p.write_bytes(ca.issue_receipt_signer(_pub_pem(key), days=7))
    before = p.read_bytes()
    with pytest.raises(ValueError, match="expired.*issue-receipt-signer"):
        renew_receipt_signer(ca, p, now=time.time() + 8 * 86400)
    assert p.read_bytes() == before


def test_node_identity_refuses_dual_eku(ca, key):
    import datetime
    from cryptography.hazmat.primitives import hashes
    from cryptography.x509.oid import NameOID
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "n1")]))
            .issuer_name(x509.load_pem_x509_certificate(ca.cert_pem).subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.ExtendedKeyUsage(
                [pki.OID_NODE_AUTH, OID_RECEIPT_SIGNER]), critical=True)
            .add_extension(x509.UnrecognizedExtension(
                pki.OID_NODE_INFO, pki._node_info_bytes("n1", None, pki.NodeGrants())),
                critical=False)
            .sign(ca._key, hashes.SHA256()))
    with pytest.raises(ValueError, match="receipt-signer"):
        pki.node_identity(ca, cert.public_bytes(serialization.Encoding.PEM))


def test_renew_replace_failure_leaves_original_and_no_tmp(ca, key, tmp_path, monkeypatch):
    import os
    p = tmp_path / "signer.crt"
    p.write_bytes(ca.issue_receipt_signer(_pub_pem(key), days=7))
    before = p.read_bytes()

    def boom(*a, **k):
        raise OSError("disk gone")
    monkeypatch.setattr(os, "replace", boom)
    with pytest.raises(OSError):
        renew_receipt_signer(ca, p, now=time.time() + 5 * 86400)
    assert p.read_bytes() == before
    assert not [f for f in tmp_path.iterdir() if f.name.endswith(".tmp")]


def test_cli_receipt_signer_renewed_even_if_sign_pending_fails(tmp_path, key, capsys, monkeypatch):
    d = tmp_path / "pki"
    ca = pki.ensure_ca(d)
    p = tmp_path / "s.crt"
    p.write_bytes(ca.issue_receipt_signer(_pub_pem(key), days=7))
    real = time.time
    monkeypatch.setattr(time, "time", lambda: real() + 5 * 86400)
    from blastbox.host import node_renew
    def bad(*a, **k):
        raise OSError("unreachable mount")
    monkeypatch.setattr(node_renew, "sign_pending", bad)
    before = p.read_bytes()
    assert main(["pki", "--dir", str(d), "renew-pending", "--receipt-signer", str(p)]) == 1
    assert f"receipt-signer {p}: renewed" in capsys.readouterr().out
    assert p.read_bytes() != before


def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def test_renew_duplicate_extension_is_valueerror(ca, key, tmp_path):
    import datetime
    from cryptography.hazmat.primitives import hashes
    from cryptography.x509.oid import NameOID
    now = datetime.datetime.now(datetime.timezone.utc)
    dummy = x509.ObjectIdentifier("2.5.29.99")     # same encoded length as EKU 2.5.29.37
    cert = (x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "s")]))
            .issuer_name(x509.load_pem_x509_certificate(ca.cert_pem).subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.ExtendedKeyUsage([OID_RECEIPT_SIGNER]), critical=True)
            .add_extension(x509.UnrecognizedExtension(dummy, b"\x04\x00"), critical=False)
            .sign(ca._key, hashes.SHA256()))
    raw = cert.public_bytes(serialization.Encoding.DER)
    needle = bytes.fromhex("0603551d63")
    assert raw.count(needle) == 1
    patched = raw.replace(needle, bytes.fromhex("0603551d25"))
    tbs = x509.load_der_x509_certificate(patched).tbs_certificate_bytes
    sig = ca._key.sign(tbs, ec.ECDSA(hashes.SHA256()))
    bitstr = b"\x03" + _der_len(len(sig) + 1) + b"\x00" + sig
    sigalg = bytes.fromhex("300a06082a8648ce3d040302")
    body = tbs + sigalg + bitstr
    final = b"\x30" + _der_len(len(body)) + body
    p = tmp_path / "dup.crt"
    p.write_bytes(x509.load_der_x509_certificate(final).public_bytes(
        serialization.Encoding.PEM))
    with pytest.raises(x509.DuplicateExtension):
        x509.load_der_x509_certificate(final).extensions   # the fixture really is duplicate
    with pytest.raises(ValueError):
        renew_receipt_signer(ca, p)
