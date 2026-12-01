"""Online self-renewal of a Python pull node's certificate.

The node half of :mod:`blastbox.host.node_renew`, and the Python twin of the Go agent's
``Renewer`` (``agent/internal/agent/cert.go``), with the same crash-safety semantics:

* A fresh P-256 key is created at ``<key>.next`` (0600, exclusively) and its CSR (CN = the
  node id) is persisted at ``<key>.next.csr`` before it is ever sent, so a retry -- in this
  run or the next -- re-sends the SAME CSR rather than orphaning a queued one.
* The renewal is proved with the CURRENT key (:func:`node_renew.sign_renew_proof`) and
  ``POST /v1/nodes/renew`` queues it; later calls poll ``GET /v1/nodes/cert`` until the
  served cert carries ``<key>.next``'s public key AND verifies against the node CA for this
  node id. Until then the old key and cert stay current and untouched.
* The swap: write ``<cert>.next`` durably, save the working key as ``<key>.prev``, rename
  ``<key>.next`` -> key, then ``<cert>.next`` -> cert, fsyncing the directory between
  steps. A crash anywhere leaves either the old pair, or the new key with ``<cert>.next``
  beside it, or (if ``<cert>.next`` were lost) ``<key>.prev`` matching the old cert --
  :meth:`NodeRenewer.recover_pair` turns each of those back into a matching pair.

WHAT IT WILL NOT DO. It never renews an expired cert: the server stops renewing to revoke,
so an expired node must be re-enrolled, not resurrected. A refused renewal keeps the old
pair. Key material is never logged.

All network traffic goes through the node's :class:`HttpJobStore` (its session, its
no-redirect transport, its private-CA TLS): this module opens no HTTP stack of its own.
"""
from __future__ import annotations

import contextlib
import errno
import fcntl
import http.client
import logging
import os
import secrets
import stat
import time
from pathlib import Path
from typing import TYPE_CHECKING, Iterator, Literal

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from blastbox.host import node_renew, pki

if TYPE_CHECKING:                       # pragma: no cover - typing only
    from blastbox.host.jobs.http_store import HttpJobStore

_log = logging.getLogger("blastbox.host.node_renew_client")

RenewState = Literal["fresh", "queued", "renewed", "waiting"]

#: A queued CSR is not re-sent sooner than this (the CA host's timer signs the queue).
RESUBMIT_AFTER_S = 3600.0
#: How long a renewal step waits for another process's step on the same identity.
LOCK_WAIT_S = 60.0
_MAX_PEM = 64 * 1024
_READ_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC


class NodeRenewError(RuntimeError):
    """A renewal step could not complete (transport, server fault); retry later."""


class RenewRefusedError(NodeRenewError):
    """The control plane (or the CA check here) refused; the old pair is kept."""


class NodeCertExpired(RenewRefusedError):
    """The current cert has expired. Expiry is revocation: re-enrol, do not renew."""


class _Corrupt(ValueError):
    """A file whose CONTENT is bad (or is not a regular file): a removable leftover."""


def _side(p: Path, suffix: str) -> Path:
    return p.with_name(p.name + suffix)


def _fsync_dir(d: Path) -> None:
    fd = os.open(d, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _read_regular(path: Path) -> bytes:
    """Read a small regular file, never through a symlink. OSError = could not read it
    (permissions, EIO: NOT proof of corruption); `_Corrupt` = it is not a usable file."""
    try:
        fd = os.open(path, _READ_FLAGS)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise _Corrupt(f"{path} is a symlink") from None
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise _Corrupt(f"{path} is not a regular file")
        if st.st_size > _MAX_PEM:
            raise _Corrupt(f"{path} is larger than {_MAX_PEM} bytes")
        chunks = []
        while chunk := os.read(fd, _MAX_PEM + 1):
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _load_key(path: Path) -> ec.EllipticCurvePrivateKey:
    raw = _read_regular(path)
    try:
        k = serialization.load_pem_private_key(raw, password=None)
    except (ValueError, TypeError):
        raise _Corrupt(f"{path} is not a PEM private key") from None
    if not isinstance(k, ec.EllipticCurvePrivateKey) or not isinstance(k.curve, ec.SECP256R1):
        raise _Corrupt(f"{path} is not an EC P-256 key")
    return k


def _spki(pub: object) -> bytes:
    return node_renew._spki(pub)


def _cert_spki(pem: bytes) -> bytes | None:
    try:
        return _spki(x509.load_pem_x509_certificate(pem).public_key())
    except ValueError:
        return None


def _key_pem(k: ec.EllipticCurvePrivateKey) -> bytes:
    return k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                           serialization.NoEncryption())


def _tmp_for(path: Path) -> Path:
    return path.with_name(f".{path.name}.tmp-{os.getpid()}-{secrets.token_hex(6)}")


def _write_tmp(path: Path, data: bytes, mode: int) -> Path:
    """A durable temp file beside ``path`` with exactly ``mode`` (whatever the umask)."""
    tmp = _tmp_for(path)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                 mode)
    try:
        os.fchmod(fd, mode)
        view = memoryview(data)
        while view:
            view = view[os.write(fd, view):]
        os.fsync(fd)
    except BaseException:
        os.close(fd)
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise
    os.close(fd)
    return tmp


def _write_atomic(path: Path, data: bytes, mode: int) -> None:
    """Replace ``path`` with ``data`` durably: temp file, fsync, rename, directory fsync."""
    tmp = _write_tmp(path, data, mode)
    try:
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise
    _fsync_dir(path.parent)


def _write_key_excl(path: Path, k: ec.EllipticCurvePrivateKey) -> None:
    """Create ``path`` (0600) only if absent, never truncated: linked from a synced temp."""
    tmp = _write_tmp(path, _key_pem(k), 0o600)
    try:
        os.link(tmp, path)
    finally:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
    _fsync_dir(path.parent)


def _probe(path: Path) -> bytes | None:
    """A small file's bytes; None ONLY when it is absent or not a usable file (`_Corrupt`).

    Any other read failure (EACCES, EIO, fd exhaustion) is NOT evidence about the file, so
    it raises `NodeRenewError` and the caller changes nothing.
    """
    try:
        return _read_regular(path)
    except FileNotFoundError:
        return None
    except _Corrupt:
        return None
    except OSError as exc:
        raise NodeRenewError(f"cannot read {path}: {exc.strerror or exc}") from None


def _probe_key(path: Path) -> bytes | None:
    """SPKI of the key at ``path``; None when absent or corrupt, raises when unreadable."""
    raw = _probe(path)
    if raw is None:
        return None
    try:
        k = serialization.load_pem_private_key(raw, password=None)
    except (ValueError, TypeError):
        return None
    if not isinstance(k, ec.EllipticCurvePrivateKey) or not isinstance(k.curve, ec.SECP256R1):
        return None
    return _spki(k.public_key())


def _probe_cert(path: Path) -> x509.Certificate | None:
    raw = _probe(path)
    if raw is None:
        return None
    try:
        return x509.load_pem_x509_certificate(raw)
    except ValueError:
        return None


class NodeRenewer:
    """Drives one node's online certificate renewal through its `HttpJobStore`.

    ``cert_path``/``key_path`` must be the store's own identity files: the store opens its
    sessions from them, so a renewal that swapped other files would never be used.
    ``node_ca_path`` (default: the store's CA) is the node's ORG CA: the current cert must
    verify against it before anything is sent, and an issued cert must verify against it
    before it is installed. Where the control plane's TLS CA is not the org CA, pass it.

    ONE PROCESS PER IDENTITY. Steps are serialised with an flock on ``<key>.lock``; that
    lock does NOT interlock with the Go agent's ``<state_dir>/cert.lock``, so a Python node
    and a Go agent must never share one key/cert pair. Several Python processes sharing an
    identity are not supported either: the flock only keeps their swaps from interleaving,
    each one's in-memory resubmit clock is its own.

    Exceptions: :class:`NodeCertExpired` (expired current cert, nothing sent),
    :class:`RenewRefusedError` (the control plane or the CA check refused), and
    :class:`NodeRenewError` for everything transient (transport, lock wait, unreadable or
    unparsable files). The old pair is kept in every case.
    """

    def __init__(self, store: "HttpJobStore", *, cert_path: Path, key_path: Path,
                 renew_at_fraction: float = 0.5, node_ca_path: Path | None = None) -> None:
        if not 0.0 < renew_at_fraction < 1.0:
            raise ValueError(f"renew_at_fraction must be in (0, 1), got {renew_at_fraction}")
        cert_path, key_path = Path(cert_path), Path(key_path)
        if (os.path.abspath(cert_path) != os.path.abspath(store.cert_path)
                or os.path.abspath(key_path) != os.path.abspath(store.key_path)):
            raise ValueError(
                "NodeRenewer must renew the store's own identity: cert_path/key_path differ "
                "from the HttpJobStore's, whose sessions would keep using the old pair")
        self._store = store
        self._cert = cert_path
        self._key = key_path
        self._fraction = renew_at_fraction
        self._ca = Path(node_ca_path) if node_ca_path is not None else store.ca_path
        self._next_key = _side(key_path, ".next")
        self._csr = _side(key_path, ".next.csr")
        self._prev_key = _side(key_path, ".prev")
        self._displaced = _side(key_path, ".displaced")
        self._next_cert = _side(cert_path, ".next")
        self._lock_path = _side(key_path, ".lock")
        #: monotonic time of the last accepted POST in this process (None: none yet).
        self._submitted: float | None = None

    # -- locking and the exception contract -----------------------------------------
    @contextlib.contextmanager
    def _locked(self) -> Iterator[None]:
        """One renewal step at a time per identity (flock; see the class docstring)."""
        fd = os.open(self._lock_path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC,
                     0o600)
        try:
            deadline = time.monotonic() + LOCK_WAIT_S
            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        raise NodeRenewError(
                            f"certificate lock {self._lock_path} is held") from None
                    time.sleep(0.05)
            yield
        finally:
            os.close(fd)

    @contextlib.contextmanager
    def _contract(self) -> Iterator[None]:
        """Map stray faults onto the documented exceptions (never with key material)."""
        try:
            with self._locked():
                yield
        except NodeRenewError:
            raise
        except (OSError, ValueError) as exc:
            raise NodeRenewError(
                f"certificate renewal step failed: {type(exc).__name__}: {exc}") from None

    def _request(self, method: str, path: str, *, json: dict | None = None
                 ) -> tuple[int, dict | None]:
        try:
            return self._store.node_call(method, path, json=json)
        except NodeRenewError:
            raise
        except PermissionError as exc:
            from blastbox.host.jobs.http_store import NodeIdentityRefused

            # ONLY a 401/403 on the session is a refusal. A 5xx/429 from the session route is
            # a RuntimeError below (retried next hour), an EACCES on a file is transient too.
            if isinstance(exc, NodeIdentityRefused):
                raise RenewRefusedError(f"control plane refused this node: {exc}") from None
            raise NodeRenewError(f"{method} {path}: {exc}") from None
        except (OSError, RuntimeError, ValueError, KeyError, TypeError,
                http.client.HTTPException) as exc:
            raise NodeRenewError(f"{method} {path} failed: {type(exc).__name__}: {exc}") from None

    # -- verification ----------------------------------------------------------------
    def _anchor(self) -> pki.TrustAnchor:
        """The node CA. Unreadable -> OSError (transient); unparsable -> refused."""
        raw = self._ca.read_bytes()
        try:
            return pki.TrustAnchor(x509.load_pem_x509_certificate(raw))
        except ValueError:
            raise RenewRefusedError(
                f"node CA {self._ca} is not a PEM certificate (set node_ca_path)") from None

    def _verified(self, pem: bytes) -> bool:
        """Does ``pem`` verify against the node CA, unexpired, as THIS node's cert?"""
        anchor = self._anchor()
        try:
            return pki.node_identity(anchor, pem).node_id == self._store.node_id
        except ValueError:
            return False

    def _check_current(self, cert_pem: bytes) -> None:
        """The current cert must be this node's under ``self._ca`` before anything is sent:
        otherwise every issued cert would be refused after the CSR was queued."""
        anchor = self._anchor()
        try:
            ident = pki.node_identity(anchor, cert_pem, allow_expired=True)
        except ValueError as exc:
            raise RenewRefusedError(
                f"the current certificate does not verify against the node CA {self._ca} "
                f"({exc}); pass node_ca_path= the node's org CA") from None
        if ident.node_id != self._store.node_id:
            raise RenewRefusedError(
                f"the current certificate is for node {ident.node_id!r} under {self._ca}; "
                "pass node_ca_path= the node's org CA")

    # -- recovery --------------------------------------------------------------------
    def recover_pair(self) -> None:
        """Finish or undo a key/cert swap a crash interrupted, leaving a MATCHING pair.

        Run at startup (and at the top of every renewal step). A no-op on a matching pair.
        It never overwrites a key whose bytes are not durably saved elsewhere first, and a
        key it cannot READ (as opposed to one that is absent or corrupt) stops it with
        :class:`NodeRenewError` before anything changes.
        """
        with self._contract():
            self._recover()

    def _displace(self, raw: bytes) -> None:
        """Durably keep a key that is about to be overwritten and is saved nowhere else."""
        target = self._displaced
        existing = _probe(target)
        if existing is not None and existing != raw:
            target = _side(self._key, f".displaced-{time.time_ns()}")
        _write_atomic(target, raw, 0o600)

    def _recover(self) -> bool:
        """Returns True when a renewed pair was promoted (rolled forward)."""
        cert = _probe_cert(self._cert)
        cert_spki = _spki(cert.public_key()) if cert is not None else None
        key_spki = _probe_key(self._key)
        next_spki = _probe_key(self._next_key)
        paired = cert_spki is not None and key_spki == cert_spki
        nxt_raw = _probe(self._next_cert)
        nxt = _probe_cert(self._next_cert) if nxt_raw is not None else None
        # 1. Roll forward: a verified <cert>.next for key.next (crash before the key rename)
        #    or for the current key (crash between the renames) finishes the swap.
        if nxt is not None and nxt_raw is not None and self._verified(nxt_raw):
            nspki = _spki(nxt.public_key())
            if paired and cert is not None and \
                    cert.not_valid_before_utc > nxt.not_valid_before_utc:
                # The working pair is NEWER than the leftover (an operator re-enrolled
                # by hand): never replace it with an older renewal.
                _log.warning("node_renew: ignoring a leftover %s older than the current "
                             "matching pair", self._next_cert)
            elif next_spki == nspki:
                self._install(paired)
                _log.warning("node_renew: completed an interrupted certificate swap")
                return True
            elif key_spki == nspki:
                with self._store.identity_swap():
                    os.replace(self._next_cert, self._cert)
                    _fsync_dir(self._cert.parent)
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(self._csr)
                _log.warning("node_renew: completed an interrupted certificate swap")
                return True
        if cert_spki is None or paired:
            return False
        # 2. The key does not match the cert. Roll forward first: key.next IS the cert's.
        key_raw = _probe(self._key)
        if next_spki == cert_spki:
            with self._store.identity_swap():
                if key_raw is not None:
                    self._displace(key_raw)
                os.replace(self._next_key, self._key)
                _fsync_dir(self._key.parent)
            _log.warning("node_renew: promoted the pending key that matches the current cert")
            return False
        # 3. Roll back to the working old pair from key.prev, keeping the displaced key:
        #    as key.next when free (so its issued cert can still be fetched and installed),
        #    else in <key>.displaced -- durably, BEFORE the key is overwritten.
        # key.prev is read only here: an unreadable one must not fail steady-state steps.
        prev_raw = _probe(self._prev_key) if _probe_key(self._prev_key) == cert_spki else None
        if prev_raw is not None:
            with self._store.identity_swap():
                if key_raw is not None:
                    next_raw = _probe(self._next_key)
                    if next_raw is None:
                        if os.path.lexists(self._next_key):
                            os.unlink(self._next_key)          # a corrupt leftover
                        _write_atomic(self._next_key, key_raw, 0o600)
                    elif next_raw != key_raw:
                        self._displace(key_raw)
                _write_atomic(self._key, prev_raw, 0o600)
            _log.warning("node_renew: restored the previous key to match the current cert")
            return False
        _log.error("node_renew: key %s does not match cert %s and no saved key does; "
                   "re-enrol this node", self._key, self._cert)
        return False

    def _install(self, paired: bool) -> None:
        """Swap in key.next + <cert>.next (both present, verified, matching)."""
        key_raw = _probe(self._key)
        with self._store.identity_swap():
            if key_raw is not None:
                if paired:
                    # The working pair's key, kept until the next success replaces it.
                    _write_atomic(self._prev_key, key_raw, 0o600)
                else:
                    self._displace(key_raw)
            os.replace(self._next_key, self._key)
            # Durable before the cert rename: a power loss must never keep the new cert
            # while restoring the old key with <cert>.next gone.
            _fsync_dir(self._key.parent)
            os.replace(self._next_cert, self._cert)
            _fsync_dir(self._cert.parent)
        with contextlib.suppress(FileNotFoundError):
            os.unlink(self._csr)
        self._submitted = None

    def is_paired(self) -> bool:
        """Does the key on disk match the certificate on disk? (Read-only; no lock.)"""
        return self._paired()

    def _paired(self) -> bool:
        cert = _probe_cert(self._cert)
        return cert is not None and _probe_key(self._key) == _spki(cert.public_key())

    # -- the renewal step ------------------------------------------------------------
    def renew_if_due(self, now: float | None = None) -> RenewState:
        """One renewal step: ``fresh``, ``queued``, ``renewed`` or ``waiting``.

        ``now`` (unix seconds; default the wall clock) decides whether the cert is due or
        expired. The proof's ``issued_at`` always uses the wall clock, which the ingress
        checks against its own. Exceptions: see the class docstring.
        """
        with self._contract():
            return self._step(time.time() if now is None else now)

    def _step(self, now: float) -> RenewState:
        if self._recover():
            self._submitted = None
            return "renewed"
        cert_pem = _read_regular(self._cert)
        cur = x509.load_pem_x509_certificate(cert_pem)
        nb = cur.not_valid_before_utc.timestamp()
        na = cur.not_valid_after_utc.timestamp()
        if now >= na:
            raise NodeCertExpired(
                f"node certificate {self._cert} expired; expiry is revocation -- re-enrol "
                "this node (`blastbox pki issue-node`), it cannot renew")
        due = now >= nb + self._fraction * (na - nb)
        pending = self._pending_key()
        if not due and not pending:
            return "fresh"
        self._check_current(cert_pem)
        if pending and self._try_install():
            return "renewed"
        if not due:
            return "waiting"
        if self._submitted is not None and \
                time.monotonic() - self._submitted < RESUBMIT_AFTER_S:
            return "waiting"
        key = self._ensure_next_key()
        queued_before = self._submitted is not None or self._csr.exists()
        csr_pem = self._ensure_csr(key)
        status, body = self._post_renew(cert_pem, csr_pem)
        if status == 202:
            self._submitted = time.monotonic()
            _log.info("node_renew: renewal queued for node=%s; waiting for the CA host",
                      self._store.node_id)
            return "queued"
        if status == 403 and queued_before:
            # The CA host may have signed it already, so the old key is no longer current
            # (which is why the proof was refused). Adopt the cert if it is ours.
            if self._try_install():
                return "renewed"
            self._submitted = time.monotonic()
            return "waiting"
        detail = body.get("detail") if isinstance(body, dict) else None
        if status in (400, 401, 403, 404, 422):
            raise RenewRefusedError(f"renewal refused (HTTP {status}): {detail}")
        raise NodeRenewError(f"renewal not queued (HTTP {status}): {detail}")

    def _pending_key(self) -> bool:
        """Is a pending key.next present? A corrupt leftover is dropped (it can never
        match an issued cert); an unreadable one is kept and the step fails."""
        if not os.path.lexists(self._next_key):
            return False
        if _probe_key(self._next_key) is not None:     # raises NodeRenewError if unreadable
            return True
        os.unlink(self._next_key)
        with contextlib.suppress(FileNotFoundError):
            os.unlink(self._csr)
        self._submitted = None
        _log.warning("node_renew: dropped a corrupt pending key %s", self._next_key)
        return False

    def _ensure_next_key(self) -> ec.EllipticCurvePrivateKey:
        try:
            return _load_key(self._next_key)
        except FileNotFoundError:
            pass
        except _Corrupt:
            os.unlink(self._next_key)
        k = ec.generate_private_key(ec.SECP256R1())
        try:
            _write_key_excl(self._next_key, k)
        except FileExistsError:          # lost a race: use theirs
            return _load_key(self._next_key)
        return k

    def _ensure_csr(self, key: ec.EllipticCurvePrivateKey) -> bytes:
        """The CSR persisted for ``key`` (re-sent unchanged), or a new one written first."""
        node_id = self._store.node_id
        want = _spki(key.public_key())
        with contextlib.suppress(OSError, ValueError):
            raw = _read_regular(self._csr)
            req = x509.load_pem_x509_csr(raw)
            cn = req.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
            if (req.is_signature_valid and _spki(req.public_key()) == want
                    and len(cn) == 1 and cn[0].value == node_id):
                return raw
        req = (x509.CertificateSigningRequestBuilder()
               .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, node_id)]))
               .sign(key, hashes.SHA256()))
        pem = req.public_bytes(serialization.Encoding.PEM)
        _write_atomic(self._csr, pem, 0o600)
        return pem

    def _post_renew(self, cert_pem: bytes, csr_pem: bytes) -> tuple[int, dict | None]:
        current = _load_key(self._key)
        at = int(time.time())
        csr = csr_pem.decode()
        sig = node_renew.sign_renew_proof(current, self._store.node_id, csr, at)
        return self._request("POST", "/v1/nodes/renew", json={
            "csr_pem": csr, "cert_pem": cert_pem.decode(), "issued_at": at, "signature": sig})

    def _try_install(self) -> bool:
        """Fetch the served cert; install it if it is for key.next and the CA signed it."""
        status, body = self._request("GET", "/v1/nodes/cert")
        if status == 404:
            return False
        if status == 403:
            raise RenewRefusedError("control plane refused the cert fetch (HTTP 403)")
        if status != 200 or not isinstance(body, dict) or not isinstance(
                body.get("cert_pem"), str):
            raise NodeRenewError(f"cert fetch failed (HTTP {status})")
        pem = body["cert_pem"].encode()
        served = _cert_spki(pem)
        if served is None or served != _probe_key(self._next_key):
            return False                     # still the old certificate
        if not self._verified(pem):
            raise RenewRefusedError(
                "issued certificate refused: it does not verify against the node CA as "
                "this node's unexpired certificate")
        _write_atomic(self._next_cert, pem, 0o644)
        self._install(self._paired())
        _log.info("node_renew: renewed certificate installed for node=%s",
                  self._store.node_id)
        return True
