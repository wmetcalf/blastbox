"""Join-token enrolment: a node (or an engine host's ingress) gets its certificate with one
command, and its private key never leaves it.

See ``docs/superpowers/specs/2026-12-16-join-token-enrolment.md`` for the design. In short:

* The CA host MINTS a token (:func:`create_token`): a payload naming the node, the exact grants
  (or, for a server certificate, the exact SANs), an expiry and a random ``jti``, signed by the
  CA key under a private domain prefix. The jti is recorded in the CA host's own ledger
  (``<pki>/join-tokens/<jti>.json``); the token itself is printed once and never stored.
* The ingress VALIDATES and QUEUES (:func:`present`): the token must verify under one of its
  trust anchors, the CSR must be EC P-256 and name the token's subject. The entry is created
  exclusively per jti under ``enrol/`` (``enrol/<org>/`` for another org). No CA key here.
* The CA host SIGNS from the renewal timer (:func:`drain`, called by ``renew-pending``): it
  verifies everything AGAIN against its own CA (the queue is the ingress's to write), checks the
  ledger, marks the jti used BEFORE publishing, signs with the token's grants, and leaves a
  ``<jti>.done`` outcome for the holder's next poll.

Single use is the CA host's ledger, not the ingress: a hostile ingress can replay a queue entry,
but the second one finds the jti used (or the node already enrolled) and is refused.

No FastAPI in here, so the CA-host CLI and the ingress share one implementation.
"""
from __future__ import annotations

import base64
import binascii
import contextlib
import dataclasses
import errno
import getpass
import hashlib
import ipaddress
import json
import os
import re
import secrets
import stat
import tempfile
import time
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from blastbox.host import node_renew
from blastbox.host.node_renew import (
    _BOUND,
    _DIR_FLAGS,
    MAX_CERT_BYTES,
    _org_binding,
    _read_capped,
    _replace_file,
    _Unreadable,
)
from blastbox.host.pki import (
    _NODE_ID_RE,
    DEFAULT_ORG,
    MAX_NODE_CERT_DAYS,
    RUNTIME_GRANT_NAMES,
    AnchorSet,
    CertAuthority,
    NodeGrants,
    TrustAnchor,
    _valid_org,
    node_identity,
)

TOKEN_PREFIX = "bbjt1"
#: The signed message is ``TOKEN_DOMAIN || 0x00 || payload bytes``. The CA key otherwise signs
#: only DER TBSCertificates (first byte 0x30), which this ASCII prefix can never be.
TOKEN_DOMAIN = b"blastbox/join-token/v1"
KINDS = ("node", "server")
MIN_TTL_S = 60
MAX_TTL_S = 24 * 3600
DEFAULT_TTL_S = 3600
MAX_TOKEN_CHARS = 4096
MAX_SANS = 16
MAX_CSR_BYTES = node_renew.MAX_CSR_BYTES
#: One queue entry: the token plus the CSR plus a little JSON.
MAX_ENTRY_BYTES = 32 * 1024
#: Bound on pending entries per queue, so unauthenticated-but-valid-looking traffic cannot fill
#: the ingress disk (every entry also needs a CA-signed, unexpired token).
MAX_QUEUED = 256
#: How long a ``<jti>.done`` outcome is kept for the holder to read. Longer than any token's
#: life, so a holder that polls late still learns what happened.
DONE_TTL_S = MAX_TTL_S + 3600

ENROL_DIR = "enrol"
LEDGER_DIR = "join-tokens"

_JTI_RE = re.compile(r"^[0-9a-f]{32}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
#: Engine and tier names in a token. Stricter than sign-node-csr (which takes any string):
#: a token travels, so its grant names are kept to the shape every engine name already has.
_GRANT_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_DNS_RE = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)"
                     r"(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")


class EnrolRefused(Exception):
    """An enrolment the caller may not have. ``status`` is the HTTP status the ingress answers
    with; the message is safe to show the token's holder."""

    def __init__(self, msg: str, *, status: int = 403) -> None:
        super().__init__(msg)
        self.status = status


class TokenInvalid(EnrolRefused):
    """The token itself is malformed or does not verify."""


@dataclasses.dataclass(frozen=True)
class Token:
    """A token whose signature verified. Produced only by :func:`verify_token`."""

    payload: dict[str, Any]
    #: The org whose anchor verified it (DEFAULT_ORG for an explicit CA / anchor).
    org: str

    @property
    def jti(self) -> str:
        return str(self.payload["jti"])

    @property
    def kind(self) -> str:
        return str(self.payload["kind"])

    @property
    def sub(self) -> str:
        return str(self.payload["sub"])

    @property
    def exp(self) -> int:
        return int(self.payload["exp"])

    @property
    def days(self) -> int:
        return int(self.payload["days"])

    @property
    def grants(self) -> NodeGrants:
        g = self.payload.get("grants") or {}
        return NodeGrants(engines=tuple(g.get("engines", ())), tiers=tuple(g.get("tiers", ())),
                          credentials=bool(g.get("credentials", False)),
                          runtimes=tuple(g.get("runtimes", ())))

    @property
    def sans(self) -> tuple[str, ...]:
        return tuple(self.payload.get("sans") or ())


# ---------------------------------------------------------------------------------------
# Token format
# ---------------------------------------------------------------------------------------


def _b64e(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def _b64d(s: str) -> bytes:
    if not re.fullmatch(r"[A-Za-z0-9_-]*", s):
        raise ValueError("not base64url")
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _is_int(v: object) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _names(v: object, what: str, *, allowed: tuple[str, ...] | None = None) -> list[str]:
    if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
        raise ValueError(f"{what} must be a list of strings")
    if len(set(v)) != len(v):
        raise ValueError(f"{what} has duplicates")
    for x in v:
        if allowed is not None:
            if x not in allowed:
                raise ValueError(f"{what}: unknown name {x!r}")
        elif not _GRANT_NAME_RE.fullmatch(x):
            raise ValueError(f"{what}: invalid name {x!r}")
    return list(v)


def _valid_san(s: str) -> bool:
    try:
        # Canonical form only: the issued certificate holds the parsed address, and the
        # enrollee compares its SANs with the token's as strings.
        return "%" not in s and str(ipaddress.ip_address(s)) == s   # no scope id: not encodable
    except ValueError:
        return bool(_DNS_RE.fullmatch(s))


def _bare_https(url: str) -> bool:
    """https://host[:port] and nothing else: what the agent's ``ingress`` accepts."""
    from urllib.parse import urlsplit
    if any(c.isspace() or ord(c) < 0x20 or c in "#?@\\" for c in url):
        return False
    try:
        u = urlsplit(url)
        _ = u.port
    except ValueError:
        return False
    return u.scheme == "https" and bool(u.hostname) and u.path == ""


def check_payload(p: object) -> dict[str, Any]:
    """Validate a payload's SHAPE (not its signature, not its expiry). Raises ValueError."""
    if not isinstance(p, dict):
        raise ValueError("payload is not an object")
    kind = p.get("kind")
    if kind not in KINDS:
        raise ValueError(f"kind must be one of {KINDS}")
    common = {"v", "kind", "jti", "sub", "iat", "exp", "days", "ca"}
    extra = {"grants"} if kind == "node" else {"sans"}
    required = common | extra
    unknown = set(p) - required - {"url"}
    if unknown:
        raise ValueError(f"unknown payload field(s) {sorted(unknown)}")
    missing = required - set(p)
    if missing:
        raise ValueError(f"missing payload field(s) {sorted(missing)}")
    if p["v"] != 1 or not _is_int(p["v"]):
        raise ValueError("unsupported token version")
    if not isinstance(p["jti"], str) or not _JTI_RE.fullmatch(p["jti"]):
        raise ValueError("jti must be 32 lowercase hex characters")
    if not isinstance(p["sub"], str) or not _NODE_ID_RE.fullmatch(p["sub"]):
        raise ValueError("sub must be a node id (lowercase letters, digits, . _ -; 1-63)")
    iat, exp = p["iat"], p["exp"]
    if not (_is_int(iat) and _is_int(exp) and 0 < iat < exp < 2 ** 63):
        raise ValueError("iat/exp must be integers with 0 < iat < exp")
    if not MIN_TTL_S <= exp - iat <= MAX_TTL_S:
        raise ValueError(f"token lifetime must be {MIN_TTL_S}..{MAX_TTL_S} s")
    if not _is_int(p["days"]) or not 1 <= p["days"] <= MAX_NODE_CERT_DAYS:
        raise ValueError(f"days must be 1..{MAX_NODE_CERT_DAYS}")
    if not isinstance(p["ca"], str) or not _SHA256_RE.fullmatch(p["ca"]):
        raise ValueError("ca must be a lowercase sha256 hex digest")
    if "url" in p:
        url = p["url"]
        if not isinstance(url, str) or len(url) > 512 or not _bare_https(url):
            raise ValueError("url must be a bare https://host[:port] URL")
    if kind == "node":
        g = p["grants"]
        if not isinstance(g, dict) or set(g) != {"engines", "tiers", "runtimes", "credentials"}:
            raise ValueError("grants must have exactly engines, tiers, runtimes, credentials")
        _names(g["engines"], "grants.engines")
        _names(g["tiers"], "grants.tiers")
        _names(g["runtimes"], "grants.runtimes", allowed=RUNTIME_GRANT_NAMES)
        if not isinstance(g["credentials"], bool):
            raise ValueError("grants.credentials must be a boolean")
    else:
        sans = p["sans"]
        if (not isinstance(sans, list) or not 1 <= len(sans) <= MAX_SANS
                or not all(isinstance(s, str) and _valid_san(s) for s in sans)
                or len(set(sans)) != len(sans)):
            raise ValueError(f"sans must be 1..{MAX_SANS} distinct DNS names or IP addresses")
    return p


def ca_sha256(cert_pem: bytes) -> str:
    """sha256 hex of a CA certificate's DER: the token's ``ca`` pin."""
    der = x509.load_pem_x509_certificate(cert_pem).public_bytes(serialization.Encoding.DER)
    return hashlib.sha256(der).hexdigest()


def _signed_message(payload_bytes: bytes) -> bytes:
    return TOKEN_DOMAIN + b"\x00" + payload_bytes


def mint_token(ca: CertAuthority, *, kind: str, sub: str, days: int = 7,
               grants: NodeGrants | None = None, sans: list[str] | None = None,
               ttl_s: int = DEFAULT_TTL_S, url: str | None = None,
               now: float | None = None) -> tuple[str, dict[str, Any]]:
    """(token, payload). Pure: records nothing (see :func:`create_token`)."""
    iat = int(time.time() if now is None else now)
    p: dict[str, Any] = {"v": 1, "kind": kind, "jti": secrets.token_hex(16), "sub": sub,
                         "iat": iat, "exp": iat + int(ttl_s), "days": int(days),
                         "ca": ca_sha256(ca.cert_pem)}
    if kind == "node":
        g = grants or NodeGrants()
        p["grants"] = {"engines": list(g.engines), "tiers": list(g.tiers),
                       "runtimes": list(g.runtimes), "credentials": bool(g.credentials)}
        if sans:
            raise ValueError("a node token carries grants, not SANs")
    elif kind == "server":
        if grants is not None:
            raise ValueError("a server token carries SANs, not grants")
        p["sans"] = list(sans or [])
    if url is not None:
        p["url"] = url.rstrip("/")
    check_payload(p)
    raw = json.dumps(p, separators=(",", ":"), sort_keys=True).encode()
    key = ca._key
    sig = key.sign(_signed_message(raw), ec.ECDSA(hashes.SHA256()))
    token = f"{TOKEN_PREFIX}.{_b64e(raw)}.{_b64e(sig)}"
    if len(token) > MAX_TOKEN_CHARS:        # refuse at mint, not at the ingress, unrecorded
        raise ValueError(f"the token would be {len(token)} characters, over the "
                         f"{MAX_TOKEN_CHARS} every parser accepts; use fewer or shorter "
                         "SANs/grants")
    return token, p


def split_token(token: str) -> tuple[bytes, dict[str, Any], bytes]:
    """(payload bytes, payload, signature) WITHOUT verifying. Raises :class:`TokenInvalid`."""
    if not isinstance(token, str) or len(token) > MAX_TOKEN_CHARS:
        raise TokenInvalid("token is too long", status=400)
    parts = token.strip().split(".")
    if len(parts) != 3 or parts[0] != TOKEN_PREFIX:
        raise TokenInvalid(f"not a join token (expected {TOKEN_PREFIX}.<payload>.<signature>)",
                           status=400)
    try:
        raw, sig = _b64d(parts[1]), _b64d(parts[2])
        payload = check_payload(json.loads(raw))
    except (ValueError, binascii.Error, RecursionError) as exc:
        raise TokenInvalid(f"malformed join token: {exc}", status=400) from None
    return raw, payload, sig


def _ecdsa_ok(cert: x509.Certificate, sig: bytes, msg: bytes) -> bool:
    pub = cert.public_key()
    if not isinstance(pub, ec.EllipticCurvePublicKey):
        return False
    try:
        pub.verify(sig, msg, ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, ValueError):
        return False
    return True


def verify_token(anchor: "CertAuthority | TrustAnchor | AnchorSet", token: str, *,
                 now: float | None = None, check_exp: bool = True) -> Token:
    """Verify a token's signature (and, by default, expiry). Raises :class:`TokenInvalid`.

    With an :class:`AnchorSet` the token must verify under exactly one anchor, and the org is
    that anchor's -- never a field of the token. The payload's ``ca`` pin must name the anchor
    that verified it, so a token cannot point a holder at a different CA than its signer.
    """
    raw, payload, sig = split_token(token)
    msg = _signed_message(raw)
    candidates: list[tuple[str, x509.Certificate]]
    if isinstance(anchor, AnchorSet):
        candidates = [(o, c) for o in anchor.orgs()
                      if (c := anchor.anchor_cert(o)) is not None]
    else:
        candidates = [(DEFAULT_ORG, x509.load_pem_x509_certificate(anchor.cert_pem))]
    signers = [(o, c) for o, c in candidates if _ecdsa_ok(c, sig, msg)]
    if len(signers) != 1:
        raise TokenInvalid("join token does not verify under this host's trust anchors"
                           if not signers else
                           "join token verifies under more than one trust anchor; refused")
    org, cert = signers[0]
    if hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest() != payload["ca"]:
        raise TokenInvalid("join token's ca pin does not name the CA that signed it")
    t = time.time() if now is None else now
    if check_exp and t > payload["exp"]:
        raise TokenInvalid("join token has expired; mint a new one on the CA host")
    return Token(payload=payload, org=org)


# ---------------------------------------------------------------------------------------
# CSR checks
# ---------------------------------------------------------------------------------------


def _spki_der(pub: object) -> bytes:
    return pub.public_bytes(serialization.Encoding.DER,  # type: ignore[attr-defined]
                            serialization.PublicFormat.SubjectPublicKeyInfo)


def key_fingerprint(pub: object) -> str:
    """sha256 hex of a public key's SubjectPublicKeyInfo DER."""
    return hashlib.sha256(_spki_der(pub)).hexdigest()


def check_csr(csr_pem: bytes, sub: str) -> ec.EllipticCurvePublicKey:
    """The CSR's public key if it is a well-signed EC P-256 CSR whose only CN is ``sub``."""
    if len(csr_pem) > MAX_CSR_BYTES:
        raise EnrolRefused("CSR too large", status=400)
    try:
        csr = x509.load_pem_x509_csr(csr_pem)
        ok = csr.is_signature_valid
        pub = csr.public_key()
    except Exception:                                   # noqa: BLE001 - any parse failure
        raise EnrolRefused("CSR is not a valid PEM certificate request", status=400) from None
    if not ok:
        raise EnrolRefused("CSR signature is invalid", status=400)
    if not isinstance(pub, ec.EllipticCurvePublicKey) or not isinstance(pub.curve, ec.SECP256R1):
        raise EnrolRefused("CSR key must be EC P-256", status=400)
    cns = csr.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    if len(cns) != 1 or str(cns[0].value) != sub:
        raise EnrolRefused("CSR common name does not match the token's subject", status=400)
    return pub


# ---------------------------------------------------------------------------------------
# CA-host ledger
# ---------------------------------------------------------------------------------------


def _ledger_dir(pki_dir: Path, *, create: bool = False) -> Path:
    d = Path(pki_dir) / LEDGER_DIR
    if create:
        d.mkdir(mode=0o700, exist_ok=True)
        os.chmod(d, 0o700)
    return d


def _ledger_path(pki_dir: Path, jti: str) -> Path:
    if not _JTI_RE.fullmatch(jti):
        raise ValueError("invalid jti")
    return _ledger_dir(pki_dir) / f"{jti}.json"


def _write_private_atomic(path: Path, data: bytes) -> None:
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    finally:
        Path(tmp).unlink(missing_ok=True)


def _whoami() -> str:
    try:
        return getpass.getuser()
    except Exception:                                   # noqa: BLE001 - no passwd entry
        return f"uid:{os.getuid()}"


def read_ledger(pki_dir: Path, jti: str) -> dict[str, Any] | None:
    """The ledger record of ``jti``, or None. Damage is a fault (OSError), not "unknown"."""
    path = _ledger_path(pki_dir, jti)
    try:
        raw = _read_capped(path, MAX_ENTRY_BYTES)
    except FileNotFoundError:
        return None
    except _Unreadable as exc:
        raise OSError(errno.EINVAL, f"{path}: {exc}") from None
    try:
        rec = json.loads(raw)
        if not isinstance(rec, dict) or rec.get("jti") != jti or rec.get("state") not in (
                "issued", "used", "revoked"):
            raise ValueError
    except (ValueError, RecursionError):
        raise OSError(errno.EINVAL, f"{path} is not a join-token record") from None
    return rec


def _write_ledger(pki_dir: Path, rec: dict[str, Any]) -> None:
    _write_private_atomic(_ledger_path(pki_dir, rec["jti"]),
                          json.dumps(rec, sort_keys=True, indent=1).encode())


def create_token(ca: CertAuthority, pki_dir: Path, **kw: Any) -> tuple[str, dict[str, Any]]:
    """Mint a token (see :func:`mint_token`) and record its jti in ``pki_dir``'s ledger.

    The record is written create-only before the token is returned: a token the ledger does
    not know enrols nothing, so a failed write must not hand one out.
    """
    token, payload = mint_token(ca, **kw)
    d = _ledger_dir(pki_dir, create=True)
    rec = {"jti": payload["jti"], "state": "issued", "payload": payload,
           "minted_at": payload["iat"], "minted_by": _whoami()}
    path = d / f"{payload['jti']}.json"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(json.dumps(rec, sort_keys=True, indent=1).encode())
        fh.flush()
        os.fsync(fh.fileno())
    return token, payload


def list_ledger(pki_dir: Path, *, strict: bool = False) -> list[dict[str, Any]]:
    """Every ledger record, oldest first. Unreadable records are skipped, or with ``strict``
    raise (a revocation must not pass over a record it could not read)."""
    d = _ledger_dir(pki_dir)
    out: list[dict[str, Any]] = []
    try:
        names = sorted(os.listdir(d))
    except FileNotFoundError:
        return out
    for n in names:
        if n.startswith(".") or not n.endswith(".json") or not _JTI_RE.fullmatch(n[:-5]):
            continue
        try:
            rec = read_ledger(pki_dir, n[:-5])
        except OSError:
            if strict:
                raise
            continue
        if rec is not None:
            out.append(rec)
    out.sort(key=lambda r: (r.get("minted_at", 0), r["jti"]))
    return out


def revoke_token(pki_dir: Path, jti: str) -> dict[str, Any]:
    """Mark an unused token revoked, under the renewal lock so it cannot race a drain.

    A used token cannot be revoked (its certificate exists; that is ``revoke-node``).
    Raises ValueError for an unknown or used jti."""
    with node_renew._locked([Path(pki_dir)]):
        rec = read_ledger(pki_dir, jti)
        if rec is None:
            raise ValueError(f"no join token {jti} in this CA host's ledger")
        if rec["state"] == "used":
            if rec["payload"].get("kind") == "server":
                raise ValueError(
                    f"join token {jti} was already used; its server certificate "
                    f"(serial {(rec.get('used') or {}).get('serial', '?')}) is valid until it "
                    "expires -- there is no server-certificate revocation list, so remove it "
                    "from the engine host and keep server tokens' --days short")
            raise ValueError(f"join token {jti} was already used; revoke the node instead "
                             f"(blastbox pki revoke-node --node-id {rec['payload']['sub']})")
        if rec["state"] == "issued":
            rec["state"] = "revoked"
            rec["revoked"] = {"at": int(time.time()), "by": _whoami()}
            _write_ledger(pki_dir, rec)
        return rec


def revoke_tokens_for(pki_dir: Path, sub: str) -> list[str]:
    """Revoke every node token for ``sub`` that could still sign -- unused, or used but not
    finished (a crash-window resume). ``revoke-node`` calls this BEFORE deleting certificates,
    so neither a partial revoke nor a drain in between leaves one able to enrol the node."""
    out: list[str] = []
    if not _ledger_dir(pki_dir).is_dir():
        return out                          # never minted a token here: nothing to lock for
    with node_renew._locked([Path(pki_dir)]):
        for rec in list_ledger(pki_dir, strict=True):
            p = rec.get("payload") or {}
            unfinished = (rec.get("state") == "issued"
                          or (rec.get("state") == "used"            # the crash window:
                              and "serial" not in (rec.get("used") or {})))   # would resume
            if unfinished and p.get("kind") == "node" and p.get("sub") == sub:
                rec["state"] = "revoked"
                rec["revoked"] = {"at": int(time.time()), "by": _whoami(), "via": "revoke-node"}
                _write_ledger(pki_dir, rec)
                out.append(rec["jti"])
    return out


# ---------------------------------------------------------------------------------------
# Ingress: present a token + CSR
# ---------------------------------------------------------------------------------------


def _check_org(org: str) -> None:
    if org != DEFAULT_ORG and not _valid_org(org):
        raise ValueError(f"invalid org {org!r}")


def _enrol_dir(pki_dir: Path, *, org: str = DEFAULT_ORG, create: bool = False) -> Path:
    _check_org(org)
    d = Path(pki_dir) / ENROL_DIR
    dirs = [d] if org == DEFAULT_ORG else [d, d / org]
    if create:
        for x in dirs:
            x.mkdir(mode=0o700, exist_ok=True)
            os.chmod(x, 0o700)
    return dirs[-1]


@dataclasses.dataclass(frozen=True)
class EnrolResult:
    status: str                    #: "issued" | "pending"
    cert_pem: str | None = None
    not_after: str | None = None
    ca_pem: str | None = None


def _read_json_capped(path: Path, limit: int = MAX_ENTRY_BYTES) -> dict[str, Any] | None:
    """A small JSON object from a dir someone else may write: None when absent; an
    unreadable or malformed file is treated as absent too (the caller refuses or re-queues)."""
    try:
        raw = _read_capped(path, limit)
    except FileNotFoundError:
        return None
    except _Unreadable:
        return None
    try:
        doc = json.loads(raw)
    except (ValueError, RecursionError):
        return None
    return doc if isinstance(doc, dict) else None


def _cert_key_fp(cert_pem: str) -> str | None:
    try:
        return key_fingerprint(x509.load_pem_x509_certificate(cert_pem.encode()).public_key())
    except Exception:                                   # noqa: BLE001
        return None


def present(pki_dir: Path, token: str, csr_pem: bytes, *,
            now: float | None = None, _raced: bool = False) -> EnrolResult:
    """The ingress half: verify, then answer from what is already known, else queue.

    Idempotent for the holder of the token AND its key: presenting again is the poll. Raises
    :class:`EnrolRefused` (403 does-not-verify / refused / expired, 400 malformed, 409 the token
    or the node is taken by a different key, 503 queue full) and OSError (store unavailable).
    """
    from blastbox.host.pki import load_anchors

    t_now = time.time() if now is None else now
    d = Path(pki_dir)
    try:
        anchors = load_anchors(d)
    except OSError:
        raise
    except Exception:                                   # noqa: BLE001 - garbled anchor
        raise OSError(errno.EIO, f"{d}: a trust anchor is not usable") from None
    tok = verify_token(anchors, token, now=t_now, check_exp=False)
    pub = check_csr(csr_pem, tok.sub)
    fp = key_fingerprint(pub)
    ca_cert = anchors.anchor_cert(tok.org)
    ca_pem = ca_cert.public_bytes(serialization.Encoding.PEM).decode() if ca_cert else None
    qdir = _enrol_dir(d, org=tok.org)
    done = _read_json_capped(qdir / f"{tok.jti}.done")

    if tok.kind == "node":
        cur = node_renew._find_current(d, tok.sub)          # NonRegularEntries -> caller 503
        if cur is not None:
            if cur.org == tok.org:
                for path, pem in [(cur.path, cur.pem), *cur.others]:
                    if _cert_key_fp(pem.decode()) == fp:
                        ident = node_identity(TrustAnchor(ca_cert), pem) if ca_cert else None
                        if ident is None or ident.grants != tok.grants:
                            raise EnrolRefused(
                                f"node {tok.sub} is already enrolled with this key under "
                                "different grants; revoke it on the CA host first",
                                status=409)
                        return EnrolResult("issued", pem.decode(),
                                           ident.not_after.isoformat() if ident else None,
                                           ca_pem)
            raise EnrolRefused(f"node {tok.sub} is already enrolled with a different key; "
                               "revoke it on the CA host first", status=409)
        if done is not None and done.get("outcome") == "issued":
            raise EnrolRefused("a certificate was issued for this token but is no longer "
                               "current here (revoked or expired)")
    elif done is not None and done.get("outcome") == "issued":
        cert = done.get("cert_pem")
        if isinstance(cert, str) and _cert_key_fp(cert) == fp:
            return EnrolResult("issued", cert, str(done.get("not_after") or "") or None, ca_pem)
        raise EnrolRefused("this token was already used with a different key", status=409)
    if done is not None and done.get("outcome") == "refused":
        raise EnrolRefused(f"refused by the CA host: {done.get('reason') or 'no reason given'}")

    entry_path = qdir / f"{tok.jti}.json"
    entry = _read_json_capped(entry_path)
    if entry is not None:
        queued_csr = entry.get("csr_pem")
        try:
            same = isinstance(queued_csr, str) and key_fingerprint(
                x509.load_pem_x509_csr(queued_csr.encode()).public_key()) == fp
        except Exception:                               # noqa: BLE001
            same = False
        if same:
            return EnrolResult("pending")
        raise EnrolRefused("this token was already presented with a different key", status=409)
    if t_now > tok.exp:
        raise EnrolRefused("join token has expired; mint a new one on the CA host")

    qdir = _enrol_dir(d, org=tok.org, create=True)
    try:
        n = sum(1 for x in os.listdir(qdir) if x.endswith(".json") and not x.startswith("."))
    except OSError:
        n = 0
    if n >= MAX_QUEUED:
        raise EnrolRefused("enrolment queue is full", status=503)
    body = json.dumps({"token": token.strip(), "csr_pem": csr_pem.decode("utf-8"),
                       "received_at": int(t_now)}, sort_keys=True).encode()
    fd, tmp = tempfile.mkstemp(dir=qdir, prefix=f".{tok.jti}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(body)
        os.chmod(tmp, 0o600)
        try:
            os.link(tmp, entry_path)        # create-only: the first presentation wins
        except FileExistsError:
            # A concurrent presentation got there first: answer as if we had read it -- once.
            # An entry that exists yet does not read back (a link, a FIFO, garbage) would
            # otherwise recurse forever.
            if _raced:
                raise OSError(errno.EIO, f"{entry_path}: queue entry exists but is unreadable"
                              ) from None
            return present(pki_dir, token, csr_pem, now=now, _raced=True)
    finally:
        Path(tmp).unlink(missing_ok=True)
    return EnrolResult("pending")


# ---------------------------------------------------------------------------------------
# CA host: drain the enrolment queues
# ---------------------------------------------------------------------------------------


def _open_enrol_queue(qdir: Path, org: str) -> int | None:
    """Pin ``qdir``'s enrol queue for ``org`` without following links; None if absent."""
    try:
        fd = os.open(Path(qdir) / ENROL_DIR, _DIR_FLAGS)
        if org == DEFAULT_ORG:
            return fd
        try:
            return os.open(org, _DIR_FLAGS, dir_fd=fd)
        finally:
            os.close(fd)
    except FileNotFoundError:
        return None
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            return None
        raise


def _write_at(dfd: int, name: str, data: bytes) -> None:
    tmp = f".{name}.{secrets.token_hex(6)}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                 0o644, dir_fd=dfd)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.replace(tmp, name, src_dir_fd=dfd, dst_dir_fd=dfd)
    finally:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp, dir_fd=dfd)


def _cert_grants(ca: CertAuthority, pem: bytes) -> Any:
    try:
        ident = node_identity(ca, pem, allow_expired=True)
    except Exception:                                   # noqa: BLE001
        return None
    return ident.grants if ident is not None else None


def _cert_slot(ca: CertAuthority, d: Path, sub: str) -> tuple[Path | None, str | None]:
    """Where to write ``sub``'s new certificate in ``d``: ``node-<sub>.crt`` unless it holds
    something that is not one of this CA's certificates for ``sub`` (then a reason)."""
    path = Path(d) / f"node-{sub}.crt"
    try:
        pem = _read_capped(path, MAX_CERT_BYTES)
    except FileNotFoundError:
        return path, None
    except (_Unreadable, OSError) as exc:
        return None, f"{path} cannot be checked: {exc}"
    try:
        ident = node_identity(ca, pem, allow_expired=True)
    except Exception:                                   # noqa: BLE001
        ident = None
    if ident is None or ident.node_id != sub:
        return None, f"{path} holds a certificate that is not this CA's for {sub}"
    return path, None


def _done(dfd: int, jti: str, doc: dict[str, Any]) -> None:
    """Record the outcome. A refusal never replaces an ``issued`` outcome: a re-queued entry
    for a used jti (another key) must not take the certificate away from its holder."""
    if doc.get("outcome") != "issued":
        try:
            prior = json.loads(_read_capped(Path(f"{jti}.done"), MAX_ENTRY_BYTES * 2,
                                            dir_fd=dfd))
        except (OSError, _Unreadable, ValueError, RecursionError):
            prior = None
        if isinstance(prior, dict) and prior.get("outcome") == "issued":
            return
    _write_at(dfd, f"{jti}.done", json.dumps(doc, sort_keys=True).encode())


def _gc_done(dfd: int, now: float) -> None:
    for n in os.listdir(dfd):
        if not n.endswith(".done"):
            continue
        with contextlib.suppress(OSError):
            st = os.lstat(n, dir_fd=dfd)
            if not stat.S_ISREG(st.st_mode) or now - st.st_mtime > DONE_TTL_S:
                os.unlink(n, dir_fd=dfd)


def drain(ca: CertAuthority, qdir: Path, every: list[Path], bad: frozenset[Path], *,
          ledger: Path, org: str = DEFAULT_ORG,
          now: float | None = None) -> list[tuple[str, str]]:
    """Sign what ``qdir``'s ingress queued under ``enrol/`` for ``org``. Called by
    :func:`node_renew.sign_pending` under the renewal lock of every dir (``ledger`` -- the
    PKI dir holding the CA key -- included). Returns (label, outcome) pairs."""
    t_now = time.time() if now is None else now
    out: list[tuple[str, str]] = []
    dfd = _open_enrol_queue(qdir, org)
    if dfd is None:
        return out
    try:
        _gc_done(dfd, t_now)
        for name in sorted(os.listdir(dfd)):
            if name.startswith(".") or not name.endswith(".json"):
                continue
            jti = name[:-len(".json")]
            label = f"enrol {jti}"
            with contextlib.suppress(OSError):
                if stat.S_ISDIR(os.lstat(name, dir_fd=dfd).st_mode):
                    continue                    # another org's queue (enrol/<org>/), not ours
            if not _JTI_RE.fullmatch(jti):
                node_renew._discard(name, dfd)
                out.append((label, "refused: not a join-token queue entry"))
                continue
            try:
                raw = _read_capped(Path(name), MAX_ENTRY_BYTES, dir_fd=dfd)
            except _Unreadable as exc:
                node_renew._discard(name, dfd)
                out.append((label, f"refused: {exc}"))
                continue
            except OSError as exc:
                out.append((label, f"deferred: cannot read the queued enrolment: {exc}"))
                continue
            try:
                (label, outcome), keep, done = _enrol_one(ca, qdir, every, bad, jti, raw,
                                                          ledger=ledger, org=org, now=t_now)
            except OSError as exc:
                out.append((label, f"deferred: {exc}"))
                continue
            if done is not None:
                try:
                    _done(dfd, jti, done)
                except OSError as exc:
                    out.append((label, f"deferred: cannot record the outcome: {exc}"))
                    continue
            if not keep:
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(name, dir_fd=dfd)
            out.append((label, outcome))
    finally:
        os.close(dfd)
    return out


def _refuse(label: str, why: str) -> tuple[tuple[str, str], bool, dict[str, Any]]:
    return (label, f"refused: {why}"), False, {"outcome": "refused", "reason": why}


def _enrol_one(ca: CertAuthority, qdir: Path, every: list[Path], bad: frozenset[Path],
               jti: str, raw: bytes, *, ledger: Path, org: str, now: float
               ) -> tuple[tuple[str, str], bool, dict[str, Any] | None]:
    """((label, outcome), keep the entry, the ``.done`` document or None)."""
    label = f"enrol {jti}"
    try:
        doc = json.loads(raw)
        token, csr_text = doc["token"], doc["csr_pem"]
        if not isinstance(token, str) or not isinstance(csr_text, str):
            raise TypeError
        token.encode("ascii")
        csr_text.encode("utf-8")                # a lone surrogate must not abort the run
    except (ValueError, KeyError, TypeError, RecursionError):
        return _refuse(label, "malformed queue entry")
    try:
        # AGAINST THIS CA, never the dir's anchors: the queue is the ingress's to write.
        tok = verify_token(ca, token, now=now, check_exp=False)
    except TokenInvalid as exc:
        return _refuse(label, str(exc))
    if tok.jti != jti:
        return _refuse(label, "queue entry name does not match the token's jti")
    label = f"enrol {jti} ({tok.kind} {tok.sub})"
    rec = read_ledger(ledger, jti)                     # OSError -> deferred
    if rec is None:
        return _refuse(label, "this CA host has no record of minting this token")
    if rec["state"] == "revoked":
        return _refuse(label, "join token was revoked")
    try:
        pub = check_csr(csr_text.encode("utf-8"), tok.sub)
    except EnrolRefused as exc:
        return _refuse(label, str(exc))
    fp = key_fingerprint(pub)
    resume = rec["state"] == "used"
    used = rec.get("used") or {}
    if resume and used.get("key_sha256") != fp:
        return _refuse(label, "join token was already used")
    # A FINISHED token (a serial recorded) never signs again: re-presenting it -- by anyone
    # who saw it and the CSR, e.g. a hostile ingress, after `revoke-node` or expiry -- would
    # otherwise mint a fresh certificate with the original grants. Only the crash window
    # (marked used, nothing recorded) resumes.
    finished = resume and "serial" in used
    if not resume and now > tok.exp:
        return _refuse(label, "join token expired before the CA host signed it")

    if tok.kind == "node":
        bound = [d for d in every if _org_binding(ca.cert_pem, d, org) == _BOUND]
        if qdir not in bound:
            return (label, "deferred: the queueing dir does not trust this CA"), True, None
        bad_bound = [d for d in bound if d in bad]
        if bad_bound:
            return ((label, f"deferred: {bad_bound[0]} {node_renew.LINKS_REFUSED}"),
                    True, None)
        targets: list[Path] = []
        published: bytes | None = None          # this enrolment's cert, already in some dir
        for d in bound:
            cur = node_renew._find_current(d, tok.sub, anchor=ca)   # OSError -> deferred
            if cur is not None:
                mine = [p for _, p in [(cur.path, cur.pem), *cur.others]
                        if _cert_key_fp(p.decode()) == fp]
                if mine and any(_cert_grants(ca, p) != tok.grants for p in mine):
                    # Same key, other grants: not this enrolment's certificate (an older one,
                    # or one a hostile ingress restored). Never propagate it.
                    return _refuse(label, f"node {tok.sub} holds a certificate for this key "
                                          "under other grants; revoke-node first")
                if mine:
                    published = published or mine[0]
                    continue                                    # already published here
                return _refuse(label, f"node {tok.sub} is already enrolled; revoke-node first")
            if finished:
                return _refuse(label, f"join token already issued certificate serial "
                                      f"{used['serial']}; it has since been revoked or "
                                      f"removed: mint a new token")
            slot, why = _cert_slot(ca, d, tok.sub)
            if slot is None:
                return (label, f"deferred: {why}"), True, None
            targets.append(slot)
        if not resume and published is not None:
            # Current with this very key already, from outside this token: refuse BEFORE
            # spending it, as for any already-enrolled node.
            return _refuse(label, f"node {tok.sub} is already enrolled; revoke-node first")
        if not resume:
            _mark_used(ledger, rec, fp, qdir, now)
        if resume and published is not None:
            # A resumed run whose certificate reached some dirs: publish THAT one to the rest
            # and record it -- never a second serial, and never leave the token unfinished.
            cert_pem = published
        else:
            try:
                cert_pem = ca.sign_node_csr(csr_text.encode("utf-8"), node_id=tok.sub,
                                            grants=tok.grants, days=tok.days)
            except ValueError as exc:   # never abort the run: refuse this one (token stays used)
                return _refuse(label, f"cannot sign: {exc}")
        for slot in targets:
            _replace_file(slot, cert_pem)
        _finish(ledger, jti, cert_pem)
        return (label, "issued"), False, {"outcome": "issued", "kind": "node"}

    # kind == "server"
    if not resume:
        _mark_used(ledger, rec, fp, qdir, now)
        rec = read_ledger(ledger, jti) or rec
    cert_pem_s = (rec.get("used") or {}).get("cert_pem")
    if not isinstance(cert_pem_s, str) or _cert_key_fp(cert_pem_s) != fp:
        if finished:
            return _refuse(label, "join token already issued its certificate: mint a new token")
        try:
            cert = ca.sign_server_csr(csr_text.encode("utf-8"), cn=tok.sub,
                                      sans=list(tok.sans), days=tok.days)
        except ValueError as exc:
            return _refuse(label, f"cannot sign: {exc}")
        _finish(ledger, jti, cert, keep_cert=True)
        cert_pem_s = cert.decode()
    not_after = x509.load_pem_x509_certificate(cert_pem_s.encode()).not_valid_after_utc
    return ((label, "issued"), False,
            {"outcome": "issued", "kind": "server", "cert_pem": cert_pem_s,
             "not_after": not_after.isoformat()})


def _mark_used(ledger: Path, rec: dict[str, Any], fp: str, qdir: Path, now: float) -> None:
    """issued -> used, BEFORE anything is signed: single use outranks a lost certificate."""
    rec = dict(rec)
    rec["state"] = "used"
    rec["used"] = {"at": int(now), "key_sha256": fp, "via": str(qdir)}
    _write_ledger(ledger, rec)


def _finish(ledger: Path, jti: str, cert_pem: bytes, *, keep_cert: bool = False) -> None:
    rec = read_ledger(ledger, jti)
    if rec is None:
        return
    cert = x509.load_pem_x509_certificate(cert_pem)
    used = dict(rec.get("used") or {})
    used.update({"serial": format(cert.serial_number, "x"),
                 "not_after": cert.not_valid_after_utc.isoformat()})
    if keep_cert:
        used["cert_pem"] = cert_pem.decode()
    rec["used"] = used
    _write_ledger(ledger, rec)
