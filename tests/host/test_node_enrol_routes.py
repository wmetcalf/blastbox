"""POST /v1/nodes/enrol and GET /v1/nodes/ca on the ingress, then a session with the result."""
from __future__ import annotations

import base64
import shutil

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from fastapi import FastAPI
from fastapi.testclient import TestClient

from blastbox.host import node_auth, node_enrol, node_renew, pki
from blastbox.host.ingress.middleware import BearerAuthMiddleware
from blastbox.host.ingress.node_claim import register_node_claim_routes
from blastbox.host.jobs.memory import InMemoryJobStore


def _csr(key, cn):
    return (x509.CertificateSigningRequestBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
            .sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM).decode())


@pytest.fixture
def rig(tmp_path, monkeypatch):
    monkeypatch.delenv(node_auth.SECRET_FILE_ENV, raising=False)
    ca_dir, ing = tmp_path / "ca", tmp_path / "ing"
    ca = pki.ensure_ca(ca_dir)
    ing.mkdir()
    shutil.copy(ca_dir / "ca.crt", ing / "ca.crt")
    app = FastAPI()
    assert register_node_claim_routes(app, job_store=InMemoryJobStore(), pki_dir=ing)
    return ca, ca_dir, ing, TestClient(app)


def test_ca_route_serves_the_pinned_anchor(rig):
    ca, _, _, c = rig
    pin = node_enrol.ca_sha256(ca.cert_pem)
    r = c.get(f"/v1/nodes/ca?sha256={pin}")
    assert r.status_code == 200 and r.json()["ca_pem"] == ca.cert_pem.decode()
    assert c.get(f"/v1/nodes/ca?sha256={'0' * 64}").status_code == 404
    assert c.get("/v1/nodes/ca?sha256=nothex").status_code == 422


def test_enrol_then_session(rig):
    ca, ca_dir, ing, c = rig
    token, _ = node_enrol.create_token(ca, ca_dir, kind="node", sub="mac1",
                                       grants=pki.NodeGrants(engines=("wtqr",)))
    k = ec.generate_private_key(ec.SECP256R1())
    body = {"token": token, "csr_pem": _csr(k, "mac1")}
    r = c.post("/v1/nodes/enrol", json=body)
    assert r.status_code == 202 and r.headers["Retry-After"] == "15"
    node_renew.sign_pending(ca, ca_dir, node_dirs=[ing])
    r = c.post("/v1/nodes/enrol", json=body)
    assert r.status_code == 200, r.text
    cert_pem = r.json()["cert_pem"]
    assert r.json()["ca_pem"] == ca.cert_pem.decode()
    # the enrolled node opens a session like any other
    ch = c.get("/v1/nodes/challenge").json()["challenge"]
    key_pem = k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                              serialization.NoEncryption())
    sig = base64.b64encode(node_auth.sign_claim(key_pem, ch, node_auth.SCOPE_CLAIM_NEXT,
                                                "mac1")).decode()
    s = c.post("/v1/nodes/session", json={"cert_pem": cert_pem, "challenge": ch,
                                          "signature": sig})
    assert s.status_code == 200 and s.json()["node_id"] == "mac1"


@pytest.mark.parametrize("token,status", [("bbjt1.x.y", 400), ("nonsense", 400)])
def test_enrol_bad_token(rig, token, status):
    *_, c = rig
    r = c.post("/v1/nodes/enrol", json={"token": token, "csr_pem": "x"})
    assert r.status_code == status


def test_enrol_foreign_token_is_403(rig, tmp_path):
    *_, c = rig
    other = pki.ensure_ca(tmp_path / "other")
    token, _ = node_enrol.mint_token(other, kind="node", sub="mac1")
    r = c.post("/v1/nodes/enrol", json={
        "token": token, "csr_pem": _csr(ec.generate_private_key(ec.SECP256R1()), "mac1")})
    assert r.status_code == 403


def test_enrol_is_exempt_from_the_api_key(rig):
    """/v1/nodes/ is self-authenticating; enrol must work for a node holding no API key."""
    ca, ca_dir, ing, _ = rig
    app = FastAPI()
    app.add_middleware(BearerAuthMiddleware, api_key="sekrit")
    assert register_node_claim_routes(app, job_store=InMemoryJobStore(), pki_dir=ing)
    c = TestClient(app)
    token, _ = node_enrol.create_token(ca, ca_dir, kind="node", sub="mac1")
    r = c.post("/v1/nodes/enrol", json={
        "token": token, "csr_pem": _csr(ec.generate_private_key(ec.SECP256R1()), "mac1")})
    assert r.status_code == 202
