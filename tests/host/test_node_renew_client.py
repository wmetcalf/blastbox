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
from blastbox.host.node_renew_client import (
    NodeCertExpired,
    NodeRenewError,
    NodeRenewer,
    RenewRefusedError,
)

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
        mid = len(body) // 2
        assert body[mid - 20:mid + 20] not in caplog.text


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


# ---------------------------------------------------------------- review fixes

def _signed_for_next(r: Rig, *, node_id: str = "alpha", back: datetime.timedelta | None = None,
                     days: int = 7, monkeypatch=None) -> bytes:
    """A CA-signed node cert for key.next's public key (optionally issued in the past)."""
    nxt = serialization.load_pem_private_key(_side(r.key, ".next").read_bytes(), password=None)
    csr = (x509.CertificateSigningRequestBuilder()
           .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, node_id)]))
           .sign(nxt, hashes.SHA256()).public_bytes(serialization.Encoding.PEM))
    if back is None:
        return r.ca.sign_node_csr(csr, node_id=node_id, grants=GRANTS, days=days)
    real = pki._now
    assert monkeypatch is not None
    with monkeypatch.context() as m:
        m.setattr(pki, "_now", lambda: real() - back)
        return r.ca.sign_node_csr(csr, node_id=node_id, grants=GRANTS, days=days)


def _serve_cert(r: Rig, pem: bytes) -> None:
    real = r.store._transport

    def transport(method, path, **kw):
        if path == "/v1/nodes/cert":
            return 200, {"cert_pem": pem.decode(), "not_after": "x"}
        return real(method, path, **kw)
    r.store._transport = transport


def _files(d: Path) -> dict[str, bytes]:
    return {p.name: p.read_bytes() for p in d.iterdir() if p.is_file()
            and not p.name.endswith(".lock")}


def test_unreadable_key_in_recovery_is_not_destructive(tmp_path, monkeypatch):
    """I1: a transient EACCES on the (new) key must not let recovery overwrite it."""
    r = _rig(tmp_path, monkeypatch)
    rn = _queue_and_sign(r)
    new_spki = _spki_of_key(_side(r.key, ".next"))
    with monkeypatch.context() as m:
        _crash_on_replace(m, r.cert)
        with pytest.raises(_Crash):
            rn.renew_if_due(now=_due(r.cert))
    assert _spki_of_key(r.key) == new_spki
    os.chmod(r.key, 0)
    try:
        before = {p.name: p.stat().st_mtime_ns for p in r.key.parent.iterdir()}
        with pytest.raises(NodeRenewError):
            NodeRenewer(r.store, cert_path=r.cert, key_path=r.key).recover_pair()
        after = {p.name: p.stat().st_mtime_ns for p in r.key.parent.iterdir()}
        assert after == before, "recovery changed files it could not read"
    finally:
        os.chmod(r.key, 0o600)
    assert _spki_of_key(r.key) == new_spki
    NodeRenewer(r.store, cert_path=r.cert, key_path=r.key).recover_pair()
    assert _matching(r.cert, r.key) and _spki_of_key(r.key) == new_spki


def test_restoring_prev_never_drops_a_key_that_differs_from_key_next(tmp_path, monkeypatch):
    r = _rig(tmp_path, monkeypatch)
    rn = _queue_and_sign(r)
    new_spki = _spki_of_key(_side(r.key, ".next"))
    with monkeypatch.context() as m:
        _crash_on_replace(m, r.cert)
        with pytest.raises(_Crash):
            rn.renew_if_due(now=_due(r.cert))
    _side(r.cert, ".next").unlink()
    # an unrelated key.next appeared (a later attempt): neither key may be lost
    other = ec.generate_private_key(ec.SECP256R1())
    other_pem = other.private_bytes(serialization.Encoding.PEM,
                                    serialization.PrivateFormat.PKCS8,
                                    serialization.NoEncryption())
    _side(r.key, ".next").write_bytes(other_pem)
    NodeRenewer(r.store, cert_path=r.cert, key_path=r.key).recover_pair()
    assert _matching(r.cert, r.key)
    assert _side(r.key, ".next").read_bytes() == other_pem
    assert _spki_of_key(_side(r.key, ".displaced")) == new_spki
    assert stat.S_IMODE(_side(r.key, ".displaced").stat().st_mode) == 0o600


def test_wrong_node_ca_refuses_before_queueing(tmp_path, monkeypatch):
    """I2: a store CA that is not the node's org CA is caught before anything is sent."""
    r = _rig(tmp_path, monkeypatch)
    other = tmp_path / "other-ca"
    pki.ensure_ca(other)
    store = HttpJobStore("http://control-plane", cert_path=r.cert, key_path=r.key,
                         ca_path=other / "ca.crt", transport=r.store._transport,
                         env_only=False)
    with pytest.raises(RenewRefusedError, match="node_ca_path"):
        NodeRenewer(store, cert_path=r.cert, key_path=r.key).renew_if_due(now=_due(r.cert))
    assert r.calls == []
    assert not (r.pki / "renew" / "alpha.csr").exists()
    # the right CA, passed explicitly, works
    assert NodeRenewer(store, cert_path=r.cert, key_path=r.key,
                       node_ca_path=r.pki / "ca.crt").renew_if_due(now=_due(r.cert)) == "queued"


def test_transport_fault_is_a_node_renew_error(tmp_path, monkeypatch):
    """I3: an OSError from the transport surfaces as NodeRenewError; the pair is kept."""
    r = _rig(tmp_path, monkeypatch)

    def broken(method, path, **kw):
        raise OSError("connection refused")
    r.store._transport = broken
    before = (r.cert.read_bytes(), r.key.read_bytes())
    with pytest.raises(NodeRenewError) as ei:
        _renewer(r).renew_if_due(now=_due(r.cert))
    assert not isinstance(ei.value, RenewRefusedError)
    assert (r.cert.read_bytes(), r.key.read_bytes()) == before


def test_handshake_refusal_is_renew_refused(tmp_path, monkeypatch):
    r = _rig(tmp_path, monkeypatch)
    real = r.store._transport

    def transport(method, path, **kw):
        if path == "/v1/nodes/session":
            return 403, {"detail": "refused"}
        return real(method, path, **kw)
    r.store._transport = transport
    with pytest.raises(RenewRefusedError):
        _renewer(r).renew_if_due(now=_due(r.cert))


def test_lock_timeout_and_unreadable_cert_are_node_renew_errors(tmp_path, monkeypatch):
    import fcntl
    r = _rig(tmp_path, monkeypatch)
    monkeypatch.setattr(node_renew_client, "LOCK_WAIT_S", 0.1)
    lock = _side(r.key, ".lock")
    fd = os.open(lock, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        with pytest.raises(NodeRenewError):
            _renewer(r).renew_if_due(now=_due(r.cert))
    finally:
        os.close(fd)
    r.cert.write_bytes(b"not a cert")
    with pytest.raises(NodeRenewError):
        _renewer(r).renew_if_due(now=time.time())


def test_recovery_renewed_resets_the_resubmit_clock(tmp_path, monkeypatch):
    r = _rig(tmp_path, monkeypatch)
    rn = _queue_and_sign(r)
    assert rn._submitted is not None
    with monkeypatch.context() as m:
        _crash_on_replace(m, r.cert)
        with pytest.raises(_Crash):
            rn.renew_if_due(now=_due(r.cert))
    assert rn.renew_if_due(now=_due(r.cert)) == "renewed"   # recovery finished the swap
    assert rn._submitted is None


def test_stale_cert_next_does_not_override_a_hand_reenrolment(tmp_path, monkeypatch):
    """Minor 6: a leftover cert.next older than a matching, re-enrolled pair stays put."""
    r = _rig(tmp_path, monkeypatch)
    assert _renewer(r).renew_if_due(now=_due(r.cert)) == "queued"
    stale = _signed_for_next(r, back=datetime.timedelta(hours=1), monkeypatch=monkeypatch)
    _side(r.cert, ".next").write_bytes(stale)
    issued = r.ca.issue_node("alpha", wg_pubkey=WG, grants=GRANTS)  # operator re-enrols
    r.cert.write_bytes(issued.cert_pem)
    r.key.write_bytes(issued.key_pem)
    _renewer(r).recover_pair()
    assert (r.cert.read_bytes(), r.key.read_bytes()) == (issued.cert_pem, issued.key_pem)


def test_ca_signed_cert_for_another_node_is_refused(tmp_path, monkeypatch):
    r = _rig(tmp_path, monkeypatch)
    rn = _renewer(r)
    assert rn.renew_if_due(now=_due(r.cert)) == "queued"
    _serve_cert(r, _signed_for_next(r, node_id="beta"))
    before = (r.cert.read_bytes(), r.key.read_bytes())
    with pytest.raises(RenewRefusedError):
        rn.renew_if_due(now=_due(r.cert))
    assert (r.cert.read_bytes(), r.key.read_bytes()) == before


def test_expired_issued_cert_is_refused(tmp_path, monkeypatch):
    r = _rig(tmp_path, monkeypatch)
    rn = _renewer(r)
    assert rn.renew_if_due(now=_due(r.cert)) == "queued"
    _serve_cert(r, _signed_for_next(r, back=datetime.timedelta(days=2), days=1,
                                    monkeypatch=monkeypatch))
    before = (r.cert.read_bytes(), r.key.read_bytes())
    with pytest.raises(RenewRefusedError):
        rn.renew_if_due(now=_due(r.cert))
    assert (r.cert.read_bytes(), r.key.read_bytes()) == before


def test_403_after_queued_adopts_the_issued_cert(tmp_path, monkeypatch):
    r = _rig(tmp_path, monkeypatch)
    _queue_and_sign(r)
    real = r.store._transport
    seen: list = []

    def transport(method, path, **kw):
        if path == "/v1/nodes/cert" and not seen:
            seen.append(path)
            return 404, {"detail": "no current certificate"}   # not visible yet
        return real(method, path, **kw)
    r.store._transport = transport
    # a new process: nothing submitted in memory, but the persisted CSR says it was queued
    rn = NodeRenewer(r.store, cert_path=r.cert, key_path=r.key)
    mark = len(r.calls)
    assert rn.renew_if_due(now=_due(r.cert)) == "renewed"
    after = [c for c in r.calls[mark:] if c[1] != "/v1/nodes/challenge"
             and c[1] != "/v1/nodes/session"]
    # 404 on the first fetch, the resend refused (old key no longer current), then adopt
    # (the faked 404 never reaches the recording transport)
    assert seen == ["/v1/nodes/cert"]
    assert after == [("POST", "/v1/nodes/renew"), ("GET", "/v1/nodes/cert")]
    assert _matching(r.cert, r.key)
    assert r.cert.read_bytes() == (r.pki / "node-alpha.crt").read_bytes()


def test_corrupt_pending_key_is_dropped(tmp_path, monkeypatch):
    r = _rig(tmp_path, monkeypatch)
    _side(r.key, ".next").write_bytes(b"garbage")
    _side(r.key, ".next.csr").write_bytes(b"garbage")
    assert _renewer(r).renew_if_due(now=time.time()) == "fresh"
    assert not _side(r.key, ".next").exists()
    assert not _side(r.key, ".next.csr").exists()


def test_key_next_matching_the_cert_is_promoted(tmp_path, monkeypatch):
    """The cert already moved to the new cert but the key did not: roll forward."""
    r = _rig(tmp_path, monkeypatch)
    old_key = r.key.read_bytes()
    _queue_and_sign(r)
    new_spki = _spki_of_key(_side(r.key, ".next"))
    r.cert.write_bytes((r.pki / "node-alpha.crt").read_bytes())
    _renewer(r).recover_pair()
    assert _matching(r.cert, r.key) and _spki_of_key(r.key) == new_spki
    assert not _side(r.key, ".next").exists()
    assert _side(r.key, ".displaced").read_bytes() == old_key


def test_unreadable_prev_key_does_not_block_steady_state(tmp_path, monkeypatch):
    """key.prev is only read when a rollback needs it."""
    r = _rig(tmp_path, monkeypatch)
    rn = _queue_and_sign(r)
    assert rn.renew_if_due(now=_due(r.cert)) == "renewed"
    os.chmod(_side(r.key, ".prev"), 0)
    try:
        assert rn.renew_if_due(now=time.time()) == "fresh"
        rn.recover_pair()
        assert rn.renew_if_due(now=_due(r.cert)) == "queued"
    finally:
        os.chmod(_side(r.key, ".prev"), 0o600)


@pytest.mark.parametrize("body", [{"no_token": 1}, {"token": "t", "expires_in": None}])
def test_malformed_handshake_body_is_a_node_renew_error(tmp_path, monkeypatch, body):
    r = _rig(tmp_path, monkeypatch)
    real = r.store._transport

    def transport(method, path, **kw):
        if path == "/v1/nodes/session":
            return 200, body
        return real(method, path, **kw)
    r.store._transport = transport
    with pytest.raises(NodeRenewError) as ei:
        _renewer(r).renew_if_due(now=_due(r.cert))
    assert not isinstance(ei.value, RenewRefusedError)
