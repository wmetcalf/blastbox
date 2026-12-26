"""The Mac recovery helper is run by an operator outside all ingress processes."""
import datetime
import runpy
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from blastbox.host import node_renew, pki

enroll = runpy.run_path(str(Path(__file__).resolve().parents[2] /
                            "deploy/macos/managed_enrollment.py"))["enroll"]
NODE = "test-mac"
CERT = f"node-{NODE}.crt"
POLICY = f"recover-{NODE}.enabled"
GRANTS = pki.NodeGrants(engines=("test",), tiers=("none",))


def request_for(node=NODE):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, node)])
    return (x509.CertificateSigningRequestBuilder().subject_name(name)
            .sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM))


@pytest.fixture
def offline(tmp_path, monkeypatch):
    authority, ingress = tmp_path / "authority", tmp_path / "ingress"
    ingress.mkdir()
    ca = pki.ensure_ca(authority)
    (ingress / "ca.crt").write_bytes(ca.cert_pem)
    (authority / POLICY).write_text("test\n")
    with monkeypatch.context() as m:
        past = pki._now() - datetime.timedelta(days=30)
        m.setattr(pki, "_now", lambda: past)
        expired = ca.sign_node_csr(request_for(), node_id=NODE, grants=GRANTS)
    for d in (authority, ingress):
        (d / CERT).write_bytes(expired)
    return authority, ingress, ca


def test_recovery_and_retry(offline):
    a, b, ca = offline
    old = (a / CERT).read_bytes()
    with pytest.raises(ValueError):
        pki.node_identity(ca, old)
    csr = request_for()
    fresh = enroll(a, b, NODE, csr)
    assert fresh != old and (a / CERT).read_bytes() == (b / CERT).read_bytes() == fresh
    assert pki.node_identity(ca, fresh).grants == GRANTS
    assert enroll(a, b, NODE, csr) == fresh
    with pytest.raises(ValueError, match="active"):
        enroll(a, b, NODE, request_for())


@pytest.mark.parametrize("removed", ["authority", "ingress", "policy"])
def test_revocation_or_disablement_stops_enrollment(offline, removed):
    a, b, _ = offline
    path = {"authority": a / CERT, "ingress": b / CERT, "policy": a / POLICY}[removed]
    path.unlink()
    with pytest.raises(FileNotFoundError):
        enroll(a, b, NODE, request_for())
    assert not path.exists()


def test_wrong_identity_or_grants(offline):
    a, b, _ = offline
    with pytest.raises(ValueError, match="common name"):
        enroll(a, b, NODE, request_for("other"))
    (a / POLICY).write_text("another")
    with pytest.raises(ValueError, match="policy"):
        enroll(a, b, NODE, request_for())


def test_interrupted_publication(offline, monkeypatch):
    a, b, _ = offline
    write = node_renew._replace_file

    def interrupt(path, data):
        if path.parent == a:
            raise OSError("interrupted")
        write(path, data)

    csr = request_for()
    with monkeypatch.context() as m:
        m.setattr(node_renew, "_replace_file", interrupt)
        with pytest.raises(OSError, match="interrupted"):
            enroll(a, b, NODE, csr)
    with pytest.raises(ValueError):
        enroll(a, b, NODE, request_for())
    assert enroll(a, b, NODE, csr) == (b / CERT).read_bytes() == (a / CERT).read_bytes()


@pytest.mark.parametrize("partial", [True, False])
def test_lost_response_followed_by_another_long_sleep(offline, monkeypatch, partial):
    a, b, ca = offline
    csr = request_for()
    with monkeypatch.context() as m:
        past = pki._now() - datetime.timedelta(days=20)
        m.setattr(pki, "_now", lambda: past)
        stale = ca.sign_node_csr(csr, node_id=NODE, grants=GRANTS, days=7)
    (b / CERT).write_bytes(stale)
    if not partial:
        (a / CERT).write_bytes(stale)
    with pytest.raises(ValueError, match="fresh Mac key"):
        enroll(a, b, NODE, csr)
    assert pki.node_identity(ca, enroll(a, b, NODE, request_for())).grants == GRANTS
