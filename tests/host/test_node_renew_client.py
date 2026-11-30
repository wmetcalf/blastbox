"""`NodeRenewer`: a Python pull node renews its own certificate online.

Driven against the REAL ``/v1/nodes/renew`` and ``/v1/nodes/cert`` routes through a FastAPI
TestClient wired into `HttpJobStore`'s transport seam, with the CA host's
`node_renew.sign_pending` run in-process between polls -- the whole loop a node walks.

The node's key and cert live in their own dir (as on a real node), never in the PKI dir the
CA host rewrites in place.
"""
from __future__ import annotations

import datetime
import os
import shutil
import stat
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from fastapi import FastAPI
from fastapi.testclient import TestClient

from blastbox.host import node_auth, node_renew, node_renew_client, pki
from blastbox.host.ingress.node_claim import register_node_claim_routes
from blastbox.host.jobs.http_store import HttpJobStore
from blastbox.host.jobs.memory import InMemoryJobStore
from blastbox.host.node_renew_client import NodeCertExpired, NodeRenewer, RenewRefusedError

WG = "A" * 42 + "B="
GRANTS = pki.NodeGrants(engines=("clamav",), tiers=("socks",), runtimes=("cold",))


class Rig(SimpleNamespace):
    pki: Path
    ca: pki.CertAuthority
    cert: Path
    key: Path
    store: HttpJobStore
    calls: list


def _rig(tmp_path, monkeypatch) -> Rig:
    monkeypatch.delenv(node_auth.SECRET_FILE_ENV, raising=False)
    d = tmp_path / "pki"
    ca = pki.ensure_ca(d)
    ca.issue_node("alpha", wg_pubkey=WG, grants=GRANTS).write(d, "node-alpha")
    nd = tmp_path / "node"
    nd.mkdir()
    cert, key = nd / "node.crt", nd / "node.key"
    shutil.copy(d / "node-alpha.crt", cert)
    shutil.copy(d / "node-alpha.key", key)
    os.chmod(key, 0o600)
    app = FastAPI()
    assert register_node_claim_routes(app, job_store=InMemoryJobStore(), pki_dir=d) is True
    client = TestClient(app)
    calls: list = []

    def transport(method, path, *, json=None, params=None, headers=None):
        calls.append((method, path))
        r = client.request(method, path, json=json, params=params, headers=headers or {})
        try:
            return r.status_code, (r.json() if r.content else None)
        except ValueError:
            return r.status_code, None

    store = HttpJobStore("http://control-plane", cert_path=cert, key_path=key,
                         ca_path=d / "ca.crt", transport=transport, env_only=False)
    return Rig(pki=d, ca=ca, cert=cert, key=key, store=store, calls=calls)


def _renewer(r: Rig) -> NodeRenewer:
    return NodeRenewer(r.store, cert_path=r.cert, key_path=r.key)


def _window(cert: Path) -> tuple[float, float]:
    c = x509.load_pem_x509_certificate(cert.read_bytes())
    return c.not_valid_before_utc.timestamp(), c.not_valid_after_utc.timestamp()


def _due(cert: Path) -> float:
    nb, na = _window(cert)
    return nb + 0.6 * (na - nb)


def _spki_of_cert(path: Path) -> bytes:
    return x509.load_pem_x509_certificate(path.read_bytes()).public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def _spki_of_key(path: Path) -> bytes:
    k = serialization.load_pem_private_key(path.read_bytes(), password=None)
    return k.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def _matching(cert: Path, key: Path) -> bool:
    return _spki_of_cert(cert) == _spki_of_key(key)


def _side(p: Path, suffix: str) -> Path:
    return p.with_name(p.name + suffix)


def _queue_and_sign(r: Rig) -> NodeRenewer:
    """A renewer with a queued CSR the CA host has now signed (not yet fetched)."""
    rn = _renewer(r)
    assert rn.renew_if_due(now=_due(r.cert)) == "queued"
    assert node_renew.sign_pending(r.ca, r.pki) == [("alpha", "renewed")]
    return rn


# ---------------------------------------------------------------- the loop

def test_fresh_cert_noop(tmp_path, monkeypatch):
    r = _rig(tmp_path, monkeypatch)
    before = (r.cert.read_bytes(), r.key.read_bytes())
    assert _renewer(r).renew_if_due(now=time.time()) == "fresh"
    assert (r.cert.read_bytes(), r.key.read_bytes()) == before
    assert not _side(r.key, ".next").exists()
    assert not (r.pki / "renew" / "alpha.csr").exists()
    assert r.calls == [], "a fresh cert must not touch the network"


def test_due_cert_queues_then_renews_after_sign_pending(tmp_path, monkeypatch):
    r = _rig(tmp_path, monkeypatch)
    old_cert, old_key = r.cert.read_bytes(), r.key.read_bytes()
    rn = _renewer(r)
    now = _due(r.cert)

    assert rn.renew_if_due(now=now) == "queued"
    assert (r.pki / "renew" / "alpha.csr").exists()
    nxt = _side(r.key, ".next")
    assert nxt.exists()
    # not signed yet: /cert still serves the old cert, so nothing is swapped
    assert rn.renew_if_due(now=now) == "waiting"
    assert (r.cert.read_bytes(), r.key.read_bytes()) == (old_cert, old_key)

    assert node_renew.sign_pending(r.ca, r.pki) == [("alpha", "renewed")]
    new_spki = _spki_of_key(nxt)
    assert rn.renew_if_due(now=now) == "renewed"

    assert _matching(r.cert, r.key)
    assert _spki_of_cert(r.cert) == new_spki
    assert r.cert.read_bytes() == (r.pki / "node-alpha.crt").read_bytes()
    assert _side(r.key, ".prev").read_bytes() == old_key
    for leftover in (nxt, _side(r.key, ".next.csr"), _side(r.cert, ".next")):
        assert not leftover.exists(), leftover
    # the store's session re-handshakes with the NEW pair
    status, body = r.store.node_call("GET", "/v1/nodes/cert")
    assert status == 200 and body is not None
    assert body["cert_pem"].encode() == r.cert.read_bytes()
    assert rn.renew_if_due(now=time.time()) == "fresh"


def test_pending_csr_is_resent_unchanged(tmp_path, monkeypatch):
    """A retry (a later run) re-sends the SAME persisted CSR, not a new key."""
    r = _rig(tmp_path, monkeypatch)
    assert _renewer(r).renew_if_due(now=_due(r.cert)) == "queued"
    key1 = _side(r.key, ".next").read_bytes()
    csr1 = _side(r.key, ".next.csr").read_bytes()
    assert NodeRenewer(r.store, cert_path=r.cert, key_path=r.key).renew_if_due(
        now=_due(r.cert)) == "queued"
    assert _side(r.key, ".next").read_bytes() == key1
    assert _side(r.key, ".next.csr").read_bytes() == csr1


def test_second_renewal_replaces_prev(tmp_path, monkeypatch):
    r = _rig(tmp_path, monkeypatch)
    rn = _queue_and_sign(r)
    assert rn.renew_if_due(now=_due(r.cert)) == "renewed"
    first_new = r.key.read_bytes()
    assert rn.renew_if_due(now=_due(r.cert)) == "queued"
    assert node_renew.sign_pending(r.ca, r.pki) == [("alpha", "renewed")]
    assert rn.renew_if_due(now=_due(r.cert)) == "renewed"
    assert _side(r.key, ".prev").read_bytes() == first_new
    assert _matching(r.cert, r.key)


# ---------------------------------------------------------------- crash safety

class _Crash(BaseException):
    """A process death: nothing after it runs, no except-Exception catches it."""


def _crash_on_replace(monkeypatch, dst: Path) -> None:
    real = os.replace

    def replace(src, target, *a, **kw):
        if Path(target) == dst:
            raise _Crash(str(target))
        return real(src, target, *a, **kw)
    monkeypatch.setattr(node_renew_client.os, "replace", replace)


@pytest.mark.parametrize("point", ["before_key_rename", "between_renames",
                                   "between_renames_cert_next_lost"])
def test_crash_between_renames_recovers_matching_pair(tmp_path, monkeypatch, point):
    r = _rig(tmp_path, monkeypatch)
    old_cert, old_key = r.cert.read_bytes(), r.key.read_bytes()
    rn = _queue_and_sign(r)
    issued = (r.pki / "node-alpha.crt").read_bytes()
    with monkeypatch.context() as m:
        _crash_on_replace(m, r.key if point == "before_key_rename" else r.cert)
        with pytest.raises(_Crash):
            rn.renew_if_due(now=_due(r.cert))
    if point == "before_key_rename":
        assert r.key.read_bytes() == old_key and _matching(r.cert, r.key)
    else:
        assert not _matching(r.cert, r.key), "the crash left the mismatched pair"
    if point == "between_renames_cert_next_lost":
        _side(r.cert, ".next").unlink()

    NodeRenewer(r.store, cert_path=r.cert, key_path=r.key).recover_pair()

    assert _matching(r.cert, r.key)
    assert stat.S_IMODE(r.key.stat().st_mode) == 0o600
    if point == "between_renames_cert_next_lost":
        assert (r.cert.read_bytes(), r.key.read_bytes()) == (old_cert, old_key)
        # the displaced new key was kept as the pending key, so the issued cert installs
        r.store._token = None
        assert NodeRenewer(r.store, cert_path=r.cert, key_path=r.key).renew_if_due(
            now=_due(r.cert)) == "renewed"
        assert r.cert.read_bytes() == issued and _matching(r.cert, r.key)
    else:
        assert r.cert.read_bytes() == issued
        assert not _side(r.cert, ".next").exists()
    # the recovered pair opens a session
    r.store._token = None
    assert r.store.node_call("GET", "/v1/nodes/cert")[0] == 200


def test_recover_pair_is_a_noop_on_a_matching_pair(tmp_path, monkeypatch):
    r = _rig(tmp_path, monkeypatch)
    before = (r.cert.read_bytes(), r.key.read_bytes())
    _renewer(r).recover_pair()
    assert (r.cert.read_bytes(), r.key.read_bytes()) == before


def test_recover_pair_ignores_a_next_cert_the_ca_did_not_sign(tmp_path, monkeypatch):
    r = _rig(tmp_path, monkeypatch)
    rn = _renewer(r)
    assert rn.renew_if_due(now=_due(r.cert)) == "queued"
    nxt = serialization.load_pem_private_key(_side(r.key, ".next").read_bytes(), password=None)
    _side(r.cert, ".next").write_bytes(_self_signed(nxt))
    before = (r.cert.read_bytes(), r.key.read_bytes())
    rn.recover_pair()
    assert (r.cert.read_bytes(), r.key.read_bytes()) == before


# ---------------------------------------------------------------- file modes

def test_key_files_0600(tmp_path, monkeypatch):
    r = _rig(tmp_path, monkeypatch)
    old = os.umask(0)                       # modes must not depend on the caller's umask
    try:
        rn = _renewer(r)
        assert rn.renew_if_due(now=_due(r.cert)) == "queued"
        for p in (_side(r.key, ".next"), _side(r.key, ".next.csr")):
            assert stat.S_IMODE(p.stat().st_mode) == 0o600, p
        assert node_renew.sign_pending(r.ca, r.pki) == [("alpha", "renewed")]
        assert rn.renew_if_due(now=_due(r.cert)) == "renewed"
        for p in (r.key, _side(r.key, ".prev")):
            assert stat.S_IMODE(p.stat().st_mode) == 0o600, p
    finally:
        os.umask(old)
    leftovers = [p.name for p in r.key.parent.iterdir() if ".tmp" in p.name]
    assert leftovers == []


def test_key_material_is_never_logged(tmp_path, monkeypatch, caplog):
    r = _rig(tmp_path, monkeypatch)
    caplog.set_level("DEBUG")
    rn = _queue_and_sign(r)
    assert rn.renew_if_due(now=_due(r.cert)) == "renewed"
    for k in (r.key, _side(r.key, ".prev")):
        body = b"".join(k.read_bytes().splitlines()[1:-1]).decode()
        assert body[:40] not in caplog.text


# ---------------------------------------------------------------- refusals

def test_renew_refused_keeps_old_pair(tmp_path, monkeypatch):
    r = _rig(tmp_path, monkeypatch)
    before = (r.cert.read_bytes(), r.key.read_bytes())
    # the node is no longer in the fleet: the ingress refuses the renewal
    (r.pki / "node-alpha.crt").unlink()
    with pytest.raises(RenewRefusedError):
        _renewer(r).renew_if_due(now=_due(r.cert))
    assert (r.cert.read_bytes(), r.key.read_bytes()) == before
    assert _matching(r.cert, r.key)
    assert not _side(r.cert, ".next").exists()


def test_expired_current_cert_cannot_renew(tmp_path, monkeypatch):
    r = _rig(tmp_path, monkeypatch)
    before = (r.cert.read_bytes(), r.key.read_bytes())
    _, na = _window(r.cert)
    with pytest.raises(NodeCertExpired):
        _renewer(r).renew_if_due(now=na + 1)
    assert (r.cert.read_bytes(), r.key.read_bytes()) == before
    assert r.calls == [], "an expired cert must not even ask"
    assert issubclass(NodeCertExpired, RenewRefusedError)


def _self_signed(key) -> bytes:
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "alpha")])
    now = datetime.datetime.now(datetime.timezone.utc)
    c = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
         .public_key(key.public_key()).serial_number(1)
         .not_valid_before(now - datetime.timedelta(minutes=1))
         .not_valid_after(now + datetime.timedelta(days=7))
         .sign(key, hashes.SHA256()))
    return c.public_bytes(serialization.Encoding.PEM)


def test_served_cert_not_signed_by_the_ca_is_refused(tmp_path, monkeypatch):
    """A hostile ingress serving a cert for our new key that the CA never signed."""
    r = _rig(tmp_path, monkeypatch)
    rn = _renewer(r)
    assert rn.renew_if_due(now=_due(r.cert)) == "queued"
    nxt = serialization.load_pem_private_key(_side(r.key, ".next").read_bytes(), password=None)
    assert isinstance(nxt, ec.EllipticCurvePrivateKey)
    forged = _self_signed(nxt).decode()
    real = r.store._transport

    def transport(method, path, **kw):
        if path == "/v1/nodes/cert":
            return 200, {"cert_pem": forged, "not_after": "x"}
        return real(method, path, **kw)
    r.store._transport = transport
    before = (r.cert.read_bytes(), r.key.read_bytes())
    with pytest.raises(RenewRefusedError):
        rn.renew_if_due(now=_due(r.cert))
    assert (r.cert.read_bytes(), r.key.read_bytes()) == before
    assert not _side(r.cert, ".next").exists()
    assert _side(r.key, ".next").exists(), "the pending key is kept for the real cert"


def test_paths_must_be_the_stores_identity(tmp_path, monkeypatch):
    r = _rig(tmp_path, monkeypatch)
    with pytest.raises(ValueError):
        NodeRenewer(r.store, cert_path=tmp_path / "other.crt", key_path=r.key)
