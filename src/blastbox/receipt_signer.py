"""Receipt-signer certificates: who may sign a receipt, judged against CA anchors.

A receipt may carry the DER of a short-lived *receipt-signer* certificate. A verifier that holds
an anchor (a CA certificate) trusts the signer when the certificate chains to that anchor by a
real signature check, carries the private receipt-signer EKU and nothing else, and was valid when
the receipt was SIGNED (not when it is verified). Standard library + ``cryptography`` only: it is
imported by the lean client and must never reach the host stack.
"""
from __future__ import annotations

import datetime
import hashlib
from collections.abc import Sequence
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

#: PLACEHOLDER arc (not an IANA PEN); see ``blastbox.host.pki``.
OID_ARC = "1.3.6.1.4.1.99999"
#: Node identity EKU (moved here from ``blastbox.host.pki``, which re-exports it).
OID_NODE_AUTH = x509.ObjectIdentifier(f"{OID_ARC}.1.2")
#: The ONLY EKU a receipt-signer certificate may carry.
OID_RECEIPT_SIGNER = x509.ObjectIdentifier(f"{OID_ARC}.1.3")

_ALLOWED_HASHES = (hashes.SHA256, hashes.SHA384, hashes.SHA512)
_EPOCH = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)


#: Everything a lazily-parsed certificate field can raise (DuplicateExtension and friends are
#: plain ``Exception`` subclasses, not ``ValueError``).
_PARSE_ERRORS = (UnsupportedAlgorithm, ValueError, TypeError, x509.DuplicateExtension,
                 x509.UnsupportedGeneralNameType)


class SignerCertRefused(ValueError):
    """The receipt-signer certificate is not trusted; the message says why."""


def _ms(t: datetime.datetime) -> int:
    return (t - _EPOCH) // datetime.timedelta(milliseconds=1)


def _anchor_cert(der: bytes, source: str) -> x509.Certificate:
    try:
        cert = x509.load_der_x509_certificate(der)
    except Exception as exc:  # noqa: BLE001 - any parse failure is a refusal
        raise ValueError(f"{source}: not a readable X.509 certificate") from exc
    try:
        akey = cert.public_key()
        exts = cert.extensions
    except _PARSE_ERRORS as exc:
        raise ValueError(f"{source}: unsupported or malformed certificate") from exc
    try:
        bc = exts.get_extension_for_class(x509.BasicConstraints).value
    except x509.ExtensionNotFound:
        bc = None
    if not isinstance(akey, ec.EllipticCurvePublicKey):
        raise ValueError(f"{source}: anchor key is not an EC key")
    if bc is None or not bc.ca:
        raise ValueError(f"{source}: anchor is not a CA certificate")
    return cert


def check_signer_eku(exts: x509.Extensions) -> None:
    """Raise :class:`SignerCertRefused` unless the EKU is critical and exactly
    :data:`OID_RECEIPT_SIGNER` -- one rule for the verifier and the signer that embeds it."""
    try:
        eku = exts.get_extension_for_class(x509.ExtendedKeyUsage)
    except x509.ExtensionNotFound:
        raise SignerCertRefused("signer certificate has no EKU") from None
    if not eku.critical:
        raise SignerCertRefused("signer certificate EKU is not critical")
    if list(eku.value) != [OID_RECEIPT_SIGNER]:
        raise SignerCertRefused("signer certificate EKU is not exactly the receipt-signer "
                                "usage")


class ReceiptAnchors:
    """An immutable, non-empty set of CA anchors that receipt-signer certs must chain to.

    Anchors are OPERATOR-PINNED trust roots: they are required to be EC CA certificates but get no
    validity-window, keyUsage or path validation. Only the signer leaf is judged (at signing
    time)."""

    __slots__ = ("_anchors",)

    def __init__(self, certs: Sequence[x509.Certificate]) -> None:
        by_der: dict[bytes, x509.Certificate] = {}
        for i, c in enumerate(certs):
            raw = c.public_bytes(serialization.Encoding.DER)
            _anchor_cert(raw, f"anchor {i}")  # the same EC + CA checks as from_pems
            by_der[raw] = c
        if not by_der:
            raise ValueError("no receipt anchors given")
        self._anchors = tuple(by_der.items())

    @classmethod
    def from_pems(cls, *pems: bytes) -> ReceiptAnchors:
        """Each argument is a PEM holding one or more CA certificates."""
        certs: list[x509.Certificate] = []
        for i, data in enumerate(pems):
            try:
                found = x509.load_pem_x509_certificates(data)
            except Exception as exc:  # noqa: BLE001
                raise ValueError(f"anchor {i}: no PEM certificate found") from exc
            for c in found:
                certs.append(_anchor_cert(c.public_bytes(serialization.Encoding.DER),
                                          f"anchor {i}"))
        return cls(certs)

    @classmethod
    def from_files(cls, *paths: Path) -> ReceiptAnchors:
        datas = []
        for p in paths:
            try:
                datas.append(Path(p).read_bytes())
            except OSError as exc:
                raise ValueError(f"anchor {p}: {exc.strerror or exc}") from exc
        return cls.from_pems(*datas)

    def __len__(self) -> int:
        return len(self._anchors)

    def verify_signer(self, cert_der: bytes, *, at_ms: int) -> tuple[ec.EllipticCurvePublicKey, str]:
        """Return ``(public key, sha256 hex of the anchor DER)`` for a trusted signer cert, or
        raise :class:`SignerCertRefused`."""
        if type(at_ms) is not int:
            raise SignerCertRefused("signing time is not an integer")
        try:
            cert = x509.load_der_x509_certificate(bytes(cert_der))
        except Exception as exc:  # noqa: BLE001
            raise SignerCertRefused("signer_cert is not a readable X.509 certificate") from exc

        try:
            exts = cert.extensions
            anchor_sha = self._issuer_anchor(cert)
            pub = cert.public_key()
            nb, na = cert.not_valid_before_utc, cert.not_valid_after_utc
        except SignerCertRefused:
            raise
        except _PARSE_ERRORS as exc:
            raise SignerCertRefused("signer certificate is unsupported or malformed") from exc
        if not (isinstance(pub, ec.EllipticCurvePublicKey)
                and isinstance(pub.curve, ec.SECP256R1)):
            raise SignerCertRefused("signer certificate key is not EC P-256")
        check_signer_eku(exts)
        try:
            bc = exts.get_extension_for_class(x509.BasicConstraints).value
        except x509.ExtensionNotFound:
            bc = None
        except _PARSE_ERRORS as exc:
            raise SignerCertRefused("signer certificate is unsupported or malformed") from exc
        if bc is not None and bc.ca:
            raise SignerCertRefused("signer certificate is a CA certificate")
        if not _ms(nb) <= at_ms <= _ms(na):
            raise SignerCertRefused("receipt was signed outside the signer certificate's "
                                    "validity window")
        return pub, anchor_sha

    def _issuer_anchor(self, cert: x509.Certificate) -> str:
        """The sha256 of the anchor whose KEY verifies ``cert``'s signature. Names are never
        consulted: only a cryptographic verification counts."""
        algo = cert.signature_hash_algorithm
        if algo is None or not isinstance(algo, _ALLOWED_HASHES):
            raise SignerCertRefused("signer certificate uses an unsupported signature hash")
        for der, anchor in self._anchors:
            apub = anchor.public_key()
            if not isinstance(apub, ec.EllipticCurvePublicKey):  # pragma: no cover - guarded
                continue
            try:
                apub.verify(cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(algo))
            except (InvalidSignature, ValueError, TypeError):
                continue
            return hashlib.sha256(der).hexdigest()
        raise SignerCertRefused("signer certificate does not chain to any trusted anchor")
