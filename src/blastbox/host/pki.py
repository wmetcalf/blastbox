"""In-process PKI for worker mTLS: a private CA that issues server certs (for workers) and client
certs (for the dispatcher), so the HTTP transport can run over mutually-authenticated TLS without
anyone hand-rolling openssl.

The dispatcher owns a long-lived CA (``ensure_ca`` -> ``BLASTBOX_PKI_DIR/ca.{crt,key}``). Workers get
a short-lived **server** cert SAN-pinned to their address; the dispatcher gets a **client** cert. Both
sides trust only the CA, so:
  * a worker will only complete a handshake for a client presenting a CA-signed cert (the dispatcher) --
    an "allowed caller" list enforced by cryptography, not a firewall guess;
  * the dispatcher will only talk to a worker whose server cert the CA signed and whose SAN matches.

For disposable workers the private key must never ride a channel in the clear: the worker generates its
own keypair at boot and sends a CSR; the dispatcher ``sign_csr``-s it (Phase 2). Everything here is
pure ``cryptography`` -- no shelling to openssl.
"""

from __future__ import annotations

import datetime
import ipaddress
import json
import os
import re
from dataclasses import dataclass
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from blastbox.receipt_signer import OID_ARC, OID_NODE_AUTH, OID_RECEIPT_SIGNER

_CA_CN = "blastbox-worker-ca"

# ---------------------------------------------------------------------------------------
# Node identity (federation)
# ---------------------------------------------------------------------------------------
#
# A NODE certificate is a third leaf kind alongside server/client. It names a machine
# rather than a process, and carries two things the transport certs do not: the node's
# WireGuard public key, and its GRANTS — which engines and which netpolicy tiers that
# node may be assigned.
#
# WHY THE WIREGUARD KEY LIVES IN THE CERT. Today an operator reads a public key off one
# host and pastes it into a command on another. That is an unauthenticated channel doing
# authorisation: nothing ties the key to a node identity, nothing stops a typo, and
# nothing revokes it. Binding the key into a CA-signed cert makes peer registration a
# signature check instead of an act of faith, and makes revocation "stop renewing".
#
# WHY GRANTS ARE IN THE CERT RATHER THAN A SIDE TABLE. The grant travels with the
# identity and is signed by the same authority, so a node cannot present a valid identity
# and a forged capability. The cost — noted in the design spec as an open question — is
# that changing a grant requires reissuance. With short-lived certs that is a renewal,
# not an outage.
#
# THE OID ARC BELOW IS A PLACEHOLDER AND IS NOT REGISTERED. 1.3.6.1.4.1.99999 is not an
# IANA Private Enterprise Number. It is fine for certificates that never leave this
# organisation's own CA, which is the current design, but it MUST be replaced with a real
# PEN arc before these certs are trusted by anything outside it. The extension is
# non-critical so any standard tool simply ignores it.
_OID_ARC = OID_ARC
OID_NODE_INFO = x509.ObjectIdentifier(f"{_OID_ARC}.1.1")
#: A DISTINCT extended key usage for node certs.
#:
#: They must NOT carry ``clientAuth``. The dispatcher's mTLS client cert carries exactly
#: that, and ``tls.py`` verifies the CA chain only — no EKU check, no CN check — so a
#: node cert with ``clientAuth`` is accepted by every worker as the dispatcher's. On a
#: federated fleet that is privilege escalation: any registered third party could drive
#: workers directly. A private EKU keeps node identity positively identifiable and
#: unusable anywhere a client cert is expected. When the control plane learns to
#: authenticate nodes, it checks for THIS.
# OID_NODE_AUTH is defined in blastbox.receipt_signer (lean-client safe) and re-exported here;
# it is imported at the top of this module.

#: Upper bound on a node cert's life: revocation is "stop renewing", so it must be short.
MAX_NODE_CERT_DAYS = 30
_NODE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,62}$")
def _is_wg_key(value: str) -> bool:
    """Exactly 32 bytes of canonically-padded base64 — a real Curve25519 public key.

    A regex on the CHARACTER shape accepts a 43-character unpadded value, or 44 unpadded
    characters that decode to 33 bytes. Such a key passed issuance, was SIGNED into a
    node certificate, and then passed the duplicate check on the way into the WireGuard
    config, where it poisons the interface instead of producing an immediate CLI error.
    """
    import base64

    try:
        return len(base64.b64decode(value.strip(), validate=True)) == 32
    except (ValueError, TypeError):
        return False


@dataclass(frozen=True)
class NodeGrants:
    """What a node is permitted to be assigned. Absent/empty means "nothing", not "all".

    Fail-closed by construction: a cert issued without grants authorises no work, so
    forgetting to set them produces an idle node rather than an unrestricted one.
    """

    engines: tuple[str, ...] = ()
    tiers: tuple[str, ...] = ()
    #: May this node hold provider credentials (a local VPN/proxy sidecar)? A
    #: global-mode worker node should be issued False — it forwards over the overlay and
    #: has no business holding a profile.
    credentials: bool = False
    #: Execution runtimes (target_tier values, plus nsjail/seatbelt) this node may claim
    #: target_tier-pinned jobs for. NOT ``tiers`` (network exit drivers). Empty = none.
    runtimes: tuple[str, ...] = ()

    def allows_runtime(self, rt: str) -> bool:
        return rt in self.runtimes

    def intersect(self, other: "NodeGrants") -> "NodeGrants":
        """What BOTH grant sets permit. Never widens; every field is covered."""
        return NodeGrants(
            engines=tuple(sorted(set(self.engines) & set(other.engines))),
            tiers=tuple(sorted(set(self.tiers) & set(other.tiers))),
            credentials=self.credentials and other.credentials,
            runtimes=tuple(sorted(set(self.runtimes) & set(other.runtimes))),
        )

    def allows_engine(self, engine: str) -> bool:
        return engine in self.engines

    def allows_tier(self, tier: str) -> bool:
        return tier in self.tiers


@dataclass(frozen=True)
class NodeIdentity:
    """A verified node cert, parsed. Produced only by :func:`node_identity`."""

    node_id: str
    #: None for a v2 cert issued without one — a node enrolled by CSR (the pull worker
    #: agent) never joins the WireGuard overlay, so it has no key to certify. Every
    #: consumer that needs a key must skip or refuse such an identity.
    wg_pubkey: str | None
    grants: NodeGrants
    not_after: datetime.datetime
    #: The certificate's own start of validity. Carried because (not_after - not_before)
    #: is the one bound on a certificate's life that a WRONG HOST CLOCK cannot inflate —
    #: both instants come from the signed payload. `placement.SelfGrants` uses it to cap
    #: the monotonic validity deadline, so a rolled-back clock cannot manufacture
    #: validity the CA never granted.
    not_before: datetime.datetime
    #: node-info schema version (1 = WireGuard key mandatory, 2 = optional, 3 = + runtimes grant).
    info_version: int = 1

    @property
    def expired(self) -> bool:
        return _now() >= self.not_after


def _runtime_grant_names() -> tuple[str, ...]:
    from blastbox.host.jobs.base import VALID_TIERS
    return (*VALID_TIERS, "nsjail", "seatbelt")


RUNTIME_GRANT_NAMES = _runtime_grant_names()


def _node_info_bytes(node_id: str, wg_pubkey: str | None, grants: NodeGrants) -> bytes:
    # A key keeps the original v1 encoding byte-for-byte, so certs (and anything that
    # pinned their bytes) are unchanged. Only a key-less cert needs the v2 marker; "wg"
    # is omitted rather than null so a v1-only reader fails on the version, not on a
    # confusing null key.
    info: dict[str, object] = {
        "v": 3 if grants.runtimes else (1 if wg_pubkey is not None else 2),
        "node_id": node_id,
        "engines": list(grants.engines),
        "tiers": list(grants.tiers),
        "credentials": grants.credentials,
    }
    if wg_pubkey is not None:
        info["wg"] = wg_pubkey
    if grants.runtimes:
        # v3 only when granted, so a cert without runtimes keeps its v1/v2 bytes.
        info["runtimes"] = list(grants.runtimes)
    return json.dumps(info, separators=(",", ":"), sort_keys=True).encode()
_UTC = datetime.timezone.utc


def _now() -> datetime.datetime:
    return datetime.datetime.now(_UTC)


def _san_list(sans: list[str]) -> list[x509.GeneralName]:
    out: list[x509.GeneralName] = []
    for s in sans:
        try:
            out.append(x509.IPAddress(ipaddress.ip_address(s)))
        except ValueError:
            out.append(x509.DNSName(s))
    return out


def _write_private(path: Path, data: bytes) -> None:
    """Write a private key at 0600 -- enforced via fchmod so an EXISTING (possibly looser-perm) file
    being overwritten is also tightened (the O_CREAT mode only applies on creation)."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:   # closes fd on any error below
        os.fchmod(fd, 0o600)
        fh.write(data)


@dataclass
class IssuedCert:
    """A leaf cert + its private key, both PEM. ``write`` drops them next to each other."""

    cert_pem: bytes
    key_pem: bytes

    def write(self, dir: Path, name: str) -> tuple[Path, Path]:
        dir = Path(dir)
        dir.mkdir(parents=True, exist_ok=True)
        crt, key = dir / f"{name}.crt", dir / f"{name}.key"
        crt.write_bytes(self.cert_pem)
        _write_private(key, self.key_pem)
        return crt, key


class CertAuthority:
    """A CA that signs short-lived worker/dispatcher leaf certs. Hold the key only on the dispatcher."""

    def __init__(self, cert: x509.Certificate, key: ec.EllipticCurvePrivateKey) -> None:
        self._cert = cert
        self._key = key

    @property
    def cert_pem(self) -> bytes:
        return self._cert.public_bytes(serialization.Encoding.PEM)

    @property
    def key_pem(self) -> bytes:
        return self._key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )

    def _sign(self, subject_cn: str, pub_key, sans: list[str], *,
              server: bool, client: bool, days: int) -> x509.Certificate:
        eku = []
        if server:
            eku.append(ExtendedKeyUsageOID.SERVER_AUTH)
        if client:
            eku.append(ExtendedKeyUsageOID.CLIENT_AUTH)
        builder = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject_cn)]))
            .issuer_name(self._cert.subject)
            .public_key(pub_key)
            .serial_number(x509.random_serial_number())
            .not_valid_before(_now() - datetime.timedelta(minutes=5))
            .not_valid_after(_now() + datetime.timedelta(days=days))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage(eku), critical=False)
        )
        san = _san_list(sans)
        if san:
            builder = builder.add_extension(x509.SubjectAlternativeName(san), critical=False)
        return builder.sign(self._key, hashes.SHA256())

    def issue_server(self, sans: list[str], *, cn: str | None = None, days: int = 30) -> IssuedCert:
        """A worker's server cert, SAN-pinned to its IP/host(s)."""
        key = ec.generate_private_key(ec.SECP256R1())
        cert = self._sign(cn or (sans[0] if sans else "worker"), key.public_key(), sans,
                          server=True, client=False, days=days)
        return IssuedCert(cert.public_bytes(serialization.Encoding.PEM), _key_pem(key))

    def issue_client(self, cn: str = "dispatcher", *, days: int = 30) -> IssuedCert:
        """The dispatcher's client cert (presented for mTLS)."""
        key = ec.generate_private_key(ec.SECP256R1())
        cert = self._sign(cn, key.public_key(), [], server=False, client=True, days=days)
        return IssuedCert(cert.public_bytes(serialization.Encoding.PEM), _key_pem(key))

    def _build_node_cert(self, node_id: str, public_key: ec.EllipticCurvePublicKey,
                         wg_pubkey: str | None, grants: NodeGrants | None,
                         days: int) -> x509.Certificate:
        """Validate and sign a node cert for ``public_key``.

        Split from :meth:`issue_node` so a CSR-enrolment path can reuse the exact same
        extension set and checks with a node-supplied key instead of a generated one.
        """
        if not 1 <= days <= MAX_NODE_CERT_DAYS:
            raise ValueError(
                f"node cert lifetime must be 1..{MAX_NODE_CERT_DAYS} days, got {days}")
        if not _NODE_ID_RE.match(node_id):
            raise ValueError(
                f"invalid node id {node_id!r}: lowercase letters, digits, dot, dash, "
                "underscore; 1-63 chars")
        if wg_pubkey is not None:
            if not _is_wg_key(wg_pubkey):
                raise ValueError(
                    "wg_pubkey is not a 32-byte base64 WireGuard public key")
            wg_pubkey = wg_pubkey.strip()
        grants = grants or NodeGrants()
        if len(set(grants.runtimes)) != len(grants.runtimes):
            raise ValueError(f"duplicate runtime grant(s) in {list(grants.runtimes)}")
        bad = sorted(set(grants.runtimes) - set(RUNTIME_GRANT_NAMES))
        if bad:
            raise ValueError(
                f"unknown runtime grant(s) {bad}; valid: {'/'.join(RUNTIME_GRANT_NAMES)}")
        builder = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, node_id)]))
            .issuer_name(self._cert.subject)
            .public_key(public_key)
            .serial_number(x509.random_serial_number())
            .not_valid_before(_now() - datetime.timedelta(minutes=5))
            .not_valid_after(_now() + datetime.timedelta(days=days))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            # NOT clientAuth — see OID_NODE_AUTH. Critical, so a verifier that does not
            # understand it refuses the cert outright rather than treating it as a
            # general-purpose leaf.
            .add_extension(x509.ExtendedKeyUsage([OID_NODE_AUTH]), critical=True)
            .add_extension(
                x509.UnrecognizedExtension(
                    OID_NODE_INFO, _node_info_bytes(node_id, wg_pubkey, grants)),
                critical=False)
        )
        return builder.sign(self._key, hashes.SHA256())

    def issue_receipt_signer(self, public_key_pem: bytes, *,
                             cn: str = "blastbox-receipt-signer", days: int = 7) -> bytes:
        """A RECEIPT-SIGNER cert for a key the caller holds (the private key never reaches
        the CA). EC P-256 only; the sole EKU is the critical :data:`OID_RECEIPT_SIGNER`, so
        it is neither a node identity nor a transport cert, and it carries no node-info
        extension. Returns PEM."""
        try:
            pub = serialization.load_pem_public_key(public_key_pem)
        except Exception as exc:  # noqa: BLE001 - any parse failure is a refusal
            raise ValueError("receipt-signer public key is not a readable PEM public key") from exc
        if not isinstance(pub, ec.EllipticCurvePublicKey) or not isinstance(
                pub.curve, ec.SECP256R1):
            raise ValueError("receipt-signer key must be EC P-256")
        if not 1 <= days <= MAX_NODE_CERT_DAYS:
            raise ValueError(
                f"receipt-signer cert lifetime must be 1..{MAX_NODE_CERT_DAYS} days, got {days}")
        if not cn or len(cn) > 64:
            raise ValueError("receipt-signer CN must be 1..64 characters")
        cert = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
            .issuer_name(self._cert.subject)
            .public_key(pub)
            .serial_number(x509.random_serial_number())
            .not_valid_before(_now() - datetime.timedelta(minutes=5))
            .not_valid_after(_now() + datetime.timedelta(days=days))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([OID_RECEIPT_SIGNER]), critical=True)
            .sign(self._key, hashes.SHA256())
        )
        return cert.public_bytes(serialization.Encoding.PEM)

    def issue_node(self, node_id: str, *, wg_pubkey: str | None = None,
                   grants: NodeGrants | None = None, days: int = 7) -> IssuedCert:
        """A NODE cert: identity + (optionally) its WireGuard public key + its grants.

        ``wg_pubkey=None`` issues a v2 cert with no key, for nodes that never join the
        WireGuard overlay.

        ``days`` is short on purpose. Revocation for federation is "stop renewing", which
        needs no CRL distribution and no online check on the hot path — but that only
        bounds exposure if the lifetime is short. A week is the upper end of sensible.

        The cert carries a PRIVATE extended key usage, never ``clientAuth`` — see
        :data:`OID_NODE_AUTH` for why that distinction is load-bearing. It is not a
        server cert and carries no SANs.
        """
        key = ec.generate_private_key(ec.SECP256R1())
        cert = self._build_node_cert(node_id, key.public_key(), wg_pubkey, grants, days)
        return IssuedCert(cert.public_bytes(serialization.Encoding.PEM), _key_pem(key))

    def sign_node_csr(self, csr_pem: bytes, *, node_id: str, grants: NodeGrants,
                      days: int = 7, wg_pubkey: str | None = None) -> bytes:
        """Sign a node-generated CSR into a NODE cert.

        Only the public key and proof-of-possession are taken from the CSR. Every CSR
        extension and attribute (requested EKU, node-info, SANs...) is ignored: grants
        come from ``grants`` and the EKU is always the critical node one. The key must
        be EC P-256 and the CSR CN must equal ``node_id``.

        ``wg_pubkey`` comes from the CA side too, never the CSR. None (enrolment of a
        node that never joins the overlay) issues a v2 cert with no key; renewal of an
        overlay node passes its current cert's key so the renewed cert stays v1.
        """
        csr = x509.load_pem_x509_csr(csr_pem)
        if not csr.is_signature_valid:
            raise ValueError("CSR signature is invalid")
        pub = csr.public_key()
        if not isinstance(pub, ec.EllipticCurvePublicKey) or not isinstance(
                pub.curve, ec.SECP256R1):
            raise ValueError("CSR key must be EC P-256")
        cns = csr.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        if len(cns) != 1 or str(cns[0].value) != node_id:
            raise ValueError(f"CSR common name does not match node id {node_id!r}")
        cert = self._build_node_cert(node_id, pub, wg_pubkey, grants, days)
        return cert.public_bytes(serialization.Encoding.PEM)

    def sign_server_csr(self, csr_pem: bytes, *, cn: str, sans: list[str],
                        days: int = 30) -> bytes:
        """Sign a CSR into a SERVER cert whose CN and SANs come from the caller, never the CSR.

        The join-token path (:mod:`blastbox.host.node_enrol`): the CA side decided the names
        when it minted the token, and the CSR only proves possession of the key. EC P-256
        only; ``serverAuth`` only, never ``clientAuth`` (a server key must not pose as the
        dispatcher to a worker). Returns PEM."""
        csr = x509.load_pem_x509_csr(csr_pem)
        if not csr.is_signature_valid:
            raise ValueError("CSR signature is invalid")
        pub = csr.public_key()
        if not isinstance(pub, ec.EllipticCurvePublicKey) or not isinstance(
                pub.curve, ec.SECP256R1):
            raise ValueError("CSR key must be EC P-256")
        if not sans:
            raise ValueError("a server certificate needs at least one SAN")
        if not 1 <= days <= MAX_NODE_CERT_DAYS:
            raise ValueError(f"server cert lifetime must be 1..{MAX_NODE_CERT_DAYS} days")
        cert = self._sign(cn, pub, list(sans), server=True, client=False, days=days)
        return cert.public_bytes(serialization.Encoding.PEM)

    def sign_csr(self, csr_pem: bytes, *, days: int = 2) -> bytes:
        """Sign a worker-generated CSR (Phase 2: the worker's key never leaves the box). SANs are taken
        from the CSR; a bad signature is rejected. Returns the server cert PEM."""
        csr = x509.load_pem_x509_csr(csr_pem)
        if not csr.is_signature_valid:
            raise ValueError("CSR signature is invalid")
        cn = "worker"
        for attr in csr.subject:
            if attr.oid == NameOID.COMMON_NAME:
                cn = str(attr.value)
        sans: list[str] = []
        try:
            ext = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName)
            sans = [str(g.value) for g in ext.value]
        except x509.ExtensionNotFound:
            pass
        if not sans:
            # a SAN-less server cert passes signing but fails TLS hostname/IP verification later --
            # reject at signing time (workers are reached by IP/URL through client_ssl_context).
            raise ValueError("server CSR has no SubjectAlternativeName; refusing to issue a SAN-less server cert")
        cert = self._sign(cn, csr.public_key(), sans, server=True, client=False, days=days)
        return cert.public_bytes(serialization.Encoding.PEM)

    def sign_csr_for_ip(self, csr_pem: bytes, ip: str, *, cn: str, days: int = 30) -> bytes:
        """Sign a worker CSR whose ONLY subjectAltName is exactly ``ip``. Returns the cert PEM.

        :meth:`sign_csr` copies whatever SANs the CSR asks for, which is right for an
        operator signing a CSR they built themselves and wrong for ``worker-link add``,
        where the CSR arrives from the worker being enrolled. The dispatcher verifies a
        worker by hostname == the address it dialled (``remote_http``), so a CSR that also
        asked for a second overlay address -- or a DNS name, or nothing at all -- would mint
        a certificate that lets this worker answer for ANOTHER worker's address: the link
        delivers by WireGuard key, but TLS is the layer that says who answered. So the
        rule is equality, not inclusion: one SAN, an IP, the allocated one.

        The subject CN is ours (``cn``), not the CSR's, for the same reason: the worker
        names nothing in its own certificate. ``serverAuth`` only -- never ``clientAuth``,
        or a worker's key could present itself to OTHER workers as the dispatcher (the
        agent's mTLS checks the chain, not the EKU's holder).
        """
        want = ipaddress.ip_address(str(ip).strip())
        csr = x509.load_pem_x509_csr(csr_pem)
        if not csr.is_signature_valid:
            raise ValueError("CSR signature is invalid")
        pub = csr.public_key()
        if isinstance(pub, ec.EllipticCurvePublicKey):
            if pub.curve.key_size < 256:
                raise ValueError(f"CSR key is a {pub.curve.key_size}-bit EC key; need >= 256")
        else:
            from cryptography.hazmat.primitives.asymmetric import rsa
            if not isinstance(pub, rsa.RSAPublicKey) or pub.key_size < 2048:
                raise ValueError("CSR key must be EC (>= P-256) or RSA (>= 2048 bits)")
        try:
            ext = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        except x509.ExtensionNotFound:
            raise ValueError(
                f"CSR has no subjectAltName; it must name exactly IP:{want}") from None
        names = list(ext.value)
        got = [g.value for g in names if isinstance(g, x509.IPAddress)]
        if len(names) != 1 or got != [want]:
            shown = ", ".join(
                f"IP:{g.value}" if isinstance(g, x509.IPAddress) else f"{type(g).__name__}:{g.value}"
                for g in names) or "nothing"
            raise ValueError(
                f"CSR subjectAltName must be exactly IP:{want} (the allocated overlay address); "
                f"it asks for {shown}")
        cert = self._sign(cn, pub, [str(want)], server=True, client=False, days=days)
        return cert.public_bytes(serialization.Encoding.PEM)


class TrustAnchor:
    """A CA's PUBLIC half only — enough to VERIFY, not to issue.

    Verification needs the CA certificate and nothing else, but the only loader was
    `load_ca`, which reads `ca.key` too and raises without it. That made `egress
    peer-add --cert` — an operation whose entire job is checking a signature — require
    the CA PRIVATE KEY to be present on the exit host, contradicting `CertAuthority`'s
    own docstring ("Hold the key only on the dispatcher") and putting the key that mints
    every node identity onto the machine that carries every peer's traffic.
    """

    def __init__(self, cert: x509.Certificate) -> None:
        self._cert = cert

    @property
    def cert_pem(self) -> bytes:
        return self._cert.public_bytes(serialization.Encoding.PEM)


def load_trust_anchor(pki_dir: Path) -> TrustAnchor:
    """Load ca.crt alone. Use this wherever the operation only VERIFIES."""
    return TrustAnchor(x509.load_pem_x509_certificate((Path(pki_dir) / "ca.crt").read_bytes()))


def node_identity(ca: "CertAuthority | TrustAnchor", cert_pem: bytes,
                  *, allow_expired: bool = False) -> NodeIdentity:
    """Verify a node cert against ``ca`` and return its identity, or raise.

    ``ca`` may be a full :class:`CertAuthority` or a verify-only
    :class:`TrustAnchor`; only its public certificate is read.

    THIS IS THE AUTHORISATION CHECK, so it does the whole job rather than parsing
    hopefully:

    * the CA's signature is verified — an unsigned or foreign cert is rejected, which is
      the entire point of replacing a pasted public key;
    * expiry is enforced, because "stop renewing" is the revocation mechanism and an
      unchecked expiry silently disables it;
    * the CN and the extension's ``node_id`` must agree, so the human-readable subject
      cannot say one thing while the authorising payload says another.
    """
    cert = x509.load_pem_x509_certificate(cert_pem)
    ca_pub = x509.load_pem_x509_certificate(ca.cert_pem).public_key()
    if not isinstance(ca_pub, ec.EllipticCurvePublicKey):
        # This CA only ever generates P-256 (`_generate_ca`), but `import_ca` accepts an
        # externally-produced one. Say so rather than fall through to a confusing
        # attribute error at verification time.
        raise ValueError(
            f"this CA's key is {type(ca_pub).__name__}, not EC; node-cert verification "
            "here only implements ECDSA")
    algo = cert.signature_hash_algorithm
    if algo is None:
        raise ValueError("node certificate has no signature hash algorithm")
    try:
        ca_pub.verify(cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(algo))
    except Exception as exc:
        raise ValueError(f"node certificate is not signed by this CA: {exc}") from exc

    not_after = cert.not_valid_after_utc
    not_before = cert.not_valid_before_utc
    if not allow_expired and _now() >= not_after:
        raise ValueError(f"node certificate expired at {not_after.isoformat()}")

    try:
        eku_ext = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage)
    except x509.ExtensionNotFound:
        eku_ext = None
    if eku_ext is not None and OID_RECEIPT_SIGNER in list(eku_ext.value):
        raise ValueError(
            "certificate carries the receipt-signer extended key usage — it is a receipt "
            "signer, never a node identity")
    if eku_ext is None or OID_NODE_AUTH not in list(eku_ext.value):
        raise ValueError(
            "certificate does not carry the node extended key usage — it is a transport "
            "cert, not a node identity")
    if not eku_ext.critical:
        raise ValueError("node extended key usage must be critical")
    transport = {ExtendedKeyUsageOID.CLIENT_AUTH, ExtendedKeyUsageOID.SERVER_AUTH,
                 ExtendedKeyUsageOID.ANY_EXTENDED_KEY_USAGE}
    if transport & set(eku_ext.value):
        raise ValueError(
            "node certificate also carries a transport extended key usage "
            "(clientAuth/serverAuth/anyExtendedKeyUsage); a node cert must never double "
            "as a transport cert")
    try:
        raw = cert.extensions.get_extension_for_oid(OID_NODE_INFO).value.public_bytes()
    except x509.ExtensionNotFound as exc:
        raise ValueError("certificate carries no node-info extension — not a node cert") from exc
    try:
        info = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f"node-info extension is not valid JSON: {exc}") from exc
    version = info.get("v")
    if version not in (1, 2, 3):
        raise ValueError(f"unsupported node-info version {version!r}")

    cn = next((str(a.value) for a in cert.subject
               if a.oid == NameOID.COMMON_NAME), None)
    node_id = str(info.get("node_id", ""))
    if cn != node_id:
        raise ValueError(
            f"subject CN {cn!r} does not match the node id {node_id!r} in the extension")
    wg: str | None
    if version in (2, 3) and "wg" not in info:
        wg = None          # v2 may omit the key; if present it is still validated
    else:
        wg = str(info.get("wg", ""))
        if not _is_wg_key(wg):
            raise ValueError("node-info extension carries no valid WireGuard public key")
    runtimes: tuple[str, ...] = ()
    if version == 3:
        raw_rt = info.get("runtimes")
        if (not isinstance(raw_rt, list) or not raw_rt
                or not all(isinstance(r, str) and r in RUNTIME_GRANT_NAMES for r in raw_rt)
                or len(set(raw_rt)) != len(raw_rt)):
            raise ValueError(
                "node-info v3 runtimes must be a non-empty list of distinct valid "
                f"runtime names, got {raw_rt!r}")
        runtimes = tuple(raw_rt)
    return NodeIdentity(
        node_id=node_id, wg_pubkey=wg, info_version=version,
        not_after=not_after, not_before=not_before,
        grants=NodeGrants(
            engines=tuple(info.get("engines") or ()),
            tiers=tuple(info.get("tiers") or ()),
            credentials=bool(info.get("credentials", False)),
            runtimes=runtimes,
        ),
    )


def _key_pem(key: ec.EllipticCurvePrivateKey) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def _generate_ca(cn: str = _CA_CN, days: int = 3650) -> CertAuthority:
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(_now() - datetime.timedelta(minutes=5))
        .not_valid_after(_now() + datetime.timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, key_cert_sign=True, crl_sign=True,
                content_commitment=False, key_encipherment=False, data_encipherment=False,
                key_agreement=False, encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .sign(key, hashes.SHA256())
    )
    return CertAuthority(cert, key)


def load_ca(pki_dir: Path) -> CertAuthority:
    pki_dir = Path(pki_dir)
    cert = x509.load_pem_x509_certificate((pki_dir / "ca.crt").read_bytes())
    key = serialization.load_pem_private_key((pki_dir / "ca.key").read_bytes(), password=None)
    assert isinstance(key, ec.EllipticCurvePrivateKey)
    # guard against a partial restore / interrupted rotation: a key that doesn't match ca.crt would mint
    # leaf certs signed by the wrong CA (fail TLS against the published ca.crt).
    spki = serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    if key.public_key().public_bytes(*spki) != cert.public_key().public_bytes(*spki):
        raise RuntimeError(f"CA key does not match ca.crt in {pki_dir} (partial/mismatched CA state)")
    return CertAuthority(cert, key)


def ensure_ca(pki_dir: Path) -> CertAuthority:
    """Load the CA from ``pki_dir`` (``ca.crt`` + ``ca.key``) or generate + persist a new one (key 0600).
    Refuses a **partial** state (only one of the two present) rather than silently rotating the CA --
    a fresh CA would invalidate every cert it already signed."""
    pki_dir = Path(pki_dir)
    crt, key = pki_dir / "ca.crt", pki_dir / "ca.key"
    if crt.exists() and key.exists():
        return load_ca(pki_dir)
    if crt.exists() or key.exists():
        raise RuntimeError(
            f"partial CA state in {pki_dir} (have {'ca.crt' if crt.exists() else 'ca.key'}, "
            "missing the other) -- refusing to rotate the CA; restore or clear both files"
        )
    pki_dir.mkdir(parents=True, exist_ok=True)
    ca = _generate_ca()
    crt.write_bytes(ca.cert_pem)
    _write_private(key, ca.key_pem)
    return ca


def import_ca(pki_dir: Path, cert_pem: bytes, key_pem: bytes) -> CertAuthority:
    """Install an EXTERNALLY-generated CA (``cert_pem`` + ``key_pem``) into ``pki_dir``, so several
    hosts / a shared worker pool issue and trust leaves under **one** root -- the failover / multi-
    dispatcher case, where each host's own ``ensure_ca`` would mint a *different* CA and the servers
    would not trust each other's certs. Generate the CA once (e.g. ``_generate_ca`` on an offline box),
    then ``import_ca`` it wherever certs are issued or verified.

    Validates that the key matches the cert and that it IS a CA cert, writes ``ca.key`` 0600, and
    **refuses to overwrite a *different* CA** already in ``pki_dir`` (a silent rotation would invalidate
    every cert the old CA signed -- same stance as ``ensure_ca``'s partial-state refusal). Re-importing
    the SAME CA is idempotent."""
    pki_dir = Path(pki_dir)
    cert = x509.load_pem_x509_certificate(cert_pem)
    key = serialization.load_pem_private_key(key_pem, password=None)
    if not isinstance(key, ec.EllipticCurvePrivateKey):
        raise ValueError("CA key must be an EC private key")
    # the key must match the cert -- else every leaf we sign would fail TLS against the published ca.crt
    spki = serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    if key.public_key().public_bytes(*spki) != cert.public_key().public_bytes(*spki):
        raise ValueError("CA key does not match the CA cert")
    try:
        is_ca = cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except x509.ExtensionNotFound:
        is_ca = False
    if not is_ca:
        raise ValueError("imported cert is not a CA (BasicConstraints ca=True required)")
    crt_path, key_path = pki_dir / "ca.crt", pki_dir / "ca.key"
    have_crt, have_key = crt_path.exists(), key_path.exists()
    if have_crt != have_key:
        # mirror ensure_ca: refuse a partial CA state rather than silently completing it
        raise RuntimeError(
            f"partial CA state in {pki_dir} (have {'ca.crt' if have_crt else 'ca.key'}, missing the "
            "other) -- clear both before importing")
    if have_crt:  # both present: only the SAME CA may be re-imported (never a silent rotation)
        existing = x509.load_pem_x509_certificate(crt_path.read_bytes())
        if existing.fingerprint(hashes.SHA256()) != cert.fingerprint(hashes.SHA256()):
            raise RuntimeError(
                f"a different CA already exists in {pki_dir} -- refusing to overwrite it (would "
                "invalidate every cert it signed); clear ca.crt/ca.key first to replace it")
    pki_dir.mkdir(parents=True, exist_ok=True)
    ca = CertAuthority(cert, key)
    crt_path.write_bytes(ca.cert_pem)          # normalize to the CA's own canonical PEM
    _write_private(key_path, ca.key_pem)       # (re)writes the validated pair -- heals a tampered key
    return ca


# ---------------------------------------------------------------------------------------
# Multiple trust anchors, each tagged with an org
# ---------------------------------------------------------------------------------------
#
# ``ca.crt`` is org :data:`DEFAULT_ORG`. Every regular ``anchors/<org>.crt`` adds one more
# org whose CA may enrol nodes on this host. The anchor set is the only thing that says
# which org a node belongs to: the org comes from WHICH anchor verified the cert, never from
# anything inside it.
#
# AMBIGUITY IS REFUSED. A cert that verifies under two anchors (the same CA key registered
# twice, or a CA re-issued under a second name) has no single org, and choosing one by
# file order would make directory listing an authorisation decision -- so it is refused.

DEFAULT_ORG = "loadout"
ANCHORS_DIR = "anchors"
#: Anchor files are a CA certificate; anything near this is not one.
_MAX_ANCHOR_BYTES = 64 * 1024


def _valid_org(org: str) -> bool:
    # The node-id shape, minus the queue-file suffixes: an org names a directory under
    # ``renew/``, beside ``<node>.csr`` / ``<node>.csr.signing`` entries, and must never be
    # mistaken for one by a drain of the default queue.
    return (bool(_NODE_ID_RE.match(org))
            and not org.endswith((".csr", ".signing", ".tmp")))


@dataclass(frozen=True)
class AnchoredIdentity:
    """A node identity plus the org whose anchor verified it."""

    ident: NodeIdentity
    org: str
    #: sha256 (hex) of the anchor certificate's DER.
    anchor_sha256: str


def _cert_sha256(cert: x509.Certificate) -> str:
    import hashlib
    return hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()


def _signed_by(anchor: x509.Certificate, cert: x509.Certificate) -> bool:
    pub = anchor.public_key()
    algo = cert.signature_hash_algorithm
    if not isinstance(pub, ec.EllipticCurvePublicKey) or algo is None:
        return False
    try:
        pub.verify(cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(algo))
    except Exception:  # noqa: BLE001 - any failure is "not this anchor"
        return False
    return True


class AnchorSet:
    """The trust anchors of one PKI dir, by org. Built by :func:`load_anchors`.

    ``unusable`` maps an org whose anchor file could not be used to the reason: that org
    is failed closed (its nodes verify under nothing), the others are unaffected.
    """

    def __init__(self, anchors: "dict[str, x509.Certificate]",
                 unusable: "dict[str, str] | None" = None) -> None:
        self._anchors = dict(anchors)
        self._unusable = dict(unusable or {})

    def orgs(self) -> tuple[str, ...]:
        """The USABLE orgs: :data:`DEFAULT_ORG` first, then the others sorted."""
        rest = sorted(o for o in self._anchors if o != DEFAULT_ORG)
        return ((DEFAULT_ORG,) if DEFAULT_ORG in self._anchors else ()) + tuple(rest)

    def unusable(self) -> dict[str, str]:
        """Org -> why its anchor file was skipped."""
        return dict(self._unusable)

    def anchor_sha256(self, org: str) -> str:
        return _cert_sha256(self._anchors[org])

    def anchor_cert(self, org: str) -> x509.Certificate | None:
        return self._anchors.get(org)

    def identify(self, cert_pem: bytes, *, allow_expired: bool = False) -> AnchoredIdentity:
        """Verify a node cert against exactly one anchor; raise ValueError otherwise."""
        if len(self._anchors) == 1:
            # The single-CA case is exactly :func:`node_identity`, errors included.
            (org, anchor), = self._anchors.items()
            ident = node_identity(TrustAnchor(anchor), cert_pem, allow_expired=allow_expired)
            return AnchoredIdentity(ident, org, _cert_sha256(anchor))
        cert = x509.load_pem_x509_certificate(cert_pem)
        signers = [o for o in self.orgs() if _signed_by(self._anchors[o], cert)]
        if len(signers) > 1:
            raise ValueError(
                f"node certificate verifies under more than one trust anchor "
                f"(orgs {', '.join(signers)}); refused rather than resolved by order")
        if not signers:
            raise ValueError("node certificate is not signed by any trusted anchor")
        org = signers[0]
        anchor = self._anchors[org]
        ident = node_identity(TrustAnchor(anchor), cert_pem, allow_expired=allow_expired)
        return AnchoredIdentity(ident, org, _cert_sha256(anchor))


class _Tampered(ValueError):
    """A structural problem with an anchor entry (a link, a non-regular file): global."""


def _read_anchor(name: str, dir_fd: int) -> bytes:
    """A REGULAR anchor file in the pinned anchors dir, never through a link, never
    blocking on a FIFO. A link or non-regular entry raises :class:`_Tampered`; an oversize
    file raises a plain ValueError (a per-org content problem)."""
    import errno
    import stat
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY
                     | os.O_CLOEXEC, dir_fd=dir_fd)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise _Tampered(f"anchors/{name} is a symlink; anchors must be regular "
                            "files") from None
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise _Tampered(f"anchors/{name} is not a regular file")
        if st.st_size > _MAX_ANCHOR_BYTES:
            raise ValueError(f"over {_MAX_ANCHOR_BYTES} bytes")
        chunks, total = [], 0
        while chunk := os.read(fd, _MAX_ANCHOR_BYTES + 1 - total):
            chunks.append(chunk)
            total += len(chunk)
            if total > _MAX_ANCHOR_BYTES:
                raise ValueError(f"over {_MAX_ANCHOR_BYTES} bytes")
        return b"".join(chunks)
    finally:
        os.close(fd)


def _parse_anchor(raw: bytes, where: object) -> x509.Certificate:
    try:
        cert = x509.load_pem_x509_certificate(raw)
    except Exception as exc:  # noqa: BLE001 - unparsable is refused, loudly
        raise ValueError(f"{where} is not a PEM certificate") from exc
    try:
        is_ca = cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except x509.ExtensionNotFound:
        is_ca = False
    if not is_ca:
        raise ValueError(f"{where} is not a CA certificate (BasicConstraints ca=True)")
    if not isinstance(cert.public_key(), ec.EllipticCurvePublicKey):
        raise ValueError(f"{where}: only EC CA keys can verify node certificates")
    return cert


#: (pki dir, org, reason) already logged as unusable by this process.
_LOGGED_UNUSABLE: set[tuple[str, str, str]] = set()


def _spki_der(cert: x509.Certificate) -> bytes:
    return cert.public_key().public_bytes(serialization.Encoding.DER,
                                          serialization.PublicFormat.SubjectPublicKeyInfo)


def load_anchors(pki_dir: Path) -> AnchorSet:
    """``ca.crt`` as org :data:`DEFAULT_ORG`, plus every usable ``anchors/<org>.crt``.

    GLOBAL fail-closed (raises) for ``ca.crt`` problems and structural tampering: an
    ``anchors`` that is not a real directory (a symlink included), ``anchors/loadout.crt``,
    a ``*.crt`` entry that is a symlink or not a regular file, or an org name outside the
    node-id shape -- the same stance as ``resolve_pki_dir``.

    PER-ORG fail-closed for one org's anchor CONTENT: unparsable, not a CA, not EC,
    oversize, or sharing its key with ``ca.crt`` or another anchor. That org is skipped
    (its nodes verify under nothing), logged once, and listed in ``unusable()``; every
    other org is unaffected. Hidden entries and non-``.crt`` names are ignored.
    """
    import errno
    import logging
    import stat
    d = Path(pki_dir)
    ca = x509.load_pem_x509_certificate((d / "ca.crt").read_bytes())
    anchors: dict[str, x509.Certificate] = {DEFAULT_ORG: ca}
    unusable: dict[str, str] = {}
    try:
        dfd = os.open(d / ANCHORS_DIR, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
                      | os.O_CLOEXEC)
    except FileNotFoundError:
        return AnchorSet(anchors)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise ValueError(f"{d / ANCHORS_DIR} is not a directory (a symlink is "
                             "refused)") from None
        raise
    try:
        if not stat.S_ISDIR(os.fstat(dfd).st_mode):
            raise ValueError(f"{d / ANCHORS_DIR} is not a directory")
        extra: dict[str, x509.Certificate] = {}
        for name in sorted(os.listdir(dfd)):
            if name.startswith(".") or not name.endswith(".crt"):
                continue
            org = name[:-len(".crt")]
            where = f"{d / ANCHORS_DIR / name}"
            if org == DEFAULT_ORG:
                raise ValueError(
                    f"{where}: the {DEFAULT_ORG!r} org is ca.crt and cannot be an extra "
                    "anchor")
            if not _valid_org(org):
                raise ValueError(f"{where}: invalid org name {org!r}")
            try:
                extra[org] = _parse_anchor(_read_anchor(name, dfd), "anchor")
            except _Tampered:
                raise
            except ValueError as exc:
                unusable[org] = str(exc)
    finally:
        os.close(dfd)
    # Key sharing: an anchor whose key is ca.crt's, or another anchor's, is ambiguous.
    keys: dict[bytes, list[str]] = {}
    for org, cert in extra.items():
        keys.setdefault(_spki_der(cert), []).append(org)
    ca_key = _spki_der(ca)
    for key, orgs in keys.items():
        for org in orgs:
            if key == ca_key:
                unusable[org] = "shares its key with ca.crt"
            elif len(orgs) > 1:
                unusable[org] = f"shares its key with anchor(s) {sorted(set(orgs) - {org})}"
            else:
                anchors[org] = extra[org]
    log = logging.getLogger(__name__)
    for org, why in sorted(unusable.items()):
        k = (str(d), org, why)
        if k not in _LOGGED_UNUSABLE:
            _LOGGED_UNUSABLE.add(k)
            log.warning("pki: anchor for org %s in %s is unusable (%s); its nodes are "
                        "refused", org, d, why)
    return AnchorSet(anchors, unusable)


def add_anchor(pki_dir: Path, org: str, cert_pem: bytes) -> Path:
    """Register ``cert_pem`` as the CA of ``org`` (atomic write, mode 0644).

    Refuses the default org, an invalid org name, a non-CA cert, and a CA key already
    registered under a DIFFERENT org (including ``ca.crt``): that would make every one of
    its nodes verify under two anchors, and so be refused. Replacing an org's own anchor
    (rotation) is allowed.
    """
    import tempfile
    if org == DEFAULT_ORG:
        raise ValueError(f"the {DEFAULT_ORG!r} org is ca.crt; it cannot be added as an anchor")
    if not _valid_org(org):
        raise ValueError(f"invalid org name {org!r}: the node-id shape (lowercase letters, "
                         "digits, dot, dash, underscore; 1-63 chars)")
    cert = _parse_anchor(cert_pem, "anchor certificate")
    d = Path(pki_dir)
    spki = serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    mine = cert.public_key().public_bytes(*spki)
    current = load_anchors(d)
    for other in current.orgs():
        if other != org and current._anchors[other].public_key().public_bytes(*spki) == mine:
            raise ValueError(f"this CA key is already the anchor of org {other!r}")
    adir = d / ANCHORS_DIR
    adir.mkdir(mode=0o755, exist_ok=True)
    target = adir / f"{org}.crt"
    fd, tmp = tempfile.mkstemp(dir=adir, prefix=f".{org}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(cert.public_bytes(serialization.Encoding.PEM))
        os.chmod(tmp, 0o644)
        os.replace(tmp, target)
    finally:
        Path(tmp).unlink(missing_ok=True)
    return target


# SSL context builders moved to ``blastbox.tls`` (stdlib-only, so the worker can use them without
# pulling ``cryptography``). Re-exported here for callers that already import from ``pki``.
from blastbox.tls import client_ssl_context, server_ssl_context  # noqa: E402,F401
