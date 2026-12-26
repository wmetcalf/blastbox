"""CA-side operator helper for one managed Mac. Never expose this as a worker API.

The caller is independently authenticated through an existing administrative
SSH connection. The CA operator must explicitly enable an individual node.
The expired certificate only identifies the record being replaced.
"""
import re
import sys
import time
from pathlib import Path

from cryptography import x509

from blastbox.host import node_renew as renewal
from blastbox.host import pki


class StaleRequest(ValueError):
    """An earlier issuance expired before the Mac could install it."""


def enroll(authority: Path, ingress: Path, node: str, csr: bytes) -> bytes:
    if not re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,62}", node):
        raise ValueError("invalid node")
    request = x509.load_pem_x509_csr(csr)
    if not request.is_signature_valid:
        raise ValueError("invalid request")
    dirs = renewal._dirs(authority, [ingress])
    if len(dirs) != 2:
        raise ValueError("separate CA and ingress directories required")
    with renewal._locked(dirs):
        ca = pki.load_ca(authority)
        policy = authority / f"recover-{node}.enabled"
        engine = renewal._read_capped(policy, 256).decode("ascii").strip()
        if not engine or renewal._read_capped(ingress / "ca.crt", 16384) != ca.cert_pem:
            raise ValueError("missing policy or unexpected ingress CA")
        grants = pki.NodeGrants(engines=(engine,), tiers=("none",))
        paths = [d / f"node-{node}.crt" for d in dirs]
        records = [renewal._read_capped(path, 16384) for path in paths]
        identities = [pki.node_identity(ca, pem, allow_expired=True) for pem in records]
        for identity in identities:
            if identity.node_id != node or identity.grants != grants or identity.wg_pubkey:
                raise ValueError("enrollment does not match operator policy")

        now = time.time()
        old, published = records
        target = request.public_key()
        if identities[0].not_after.timestamp() > now:
            # A response was lost, or normal renewal already signed key.next.
            if old != published or x509.load_pem_x509_certificate(old).public_key() != target:
                raise ValueError("another enrollment is active")
            pki.node_identity(ca, old)
            return old

        if old == published:
            if x509.load_pem_x509_certificate(old).public_key() == target:
                raise StaleRequest("use a fresh Mac key")
            issued = ca.sign_node_csr(csr, node_id=node, grants=grants, days=7)
        else:
            # Crash between writes. Never overwrite a different enrollment.
            if x509.load_pem_x509_certificate(published).public_key() != target:
                raise ValueError("ingress has a different certificate")
            if identities[1].not_after.timestamp() <= now:
                renewal._replace_file(paths[0], published)
                raise StaleRequest("use a fresh Mac key")
            issued = published
        pki.node_identity(ca, issued)
        # Publish to ingress first. Check both records again under the same
        # locks used by renew-pending and revoke-node. Never restore a missing row.
        for path, before in reversed(list(zip(paths, records))):
            if renewal._read_capped(path, 16384) != before:
                raise ValueError("enrollment changed")
            if before != issued:
                renewal._replace_file(path, issued)
        return issued


if __name__ == "__main__":
    data = sys.stdin.buffer.read(8193)
    if len(data) > 8192:
        raise SystemExit("CSR too large")
    try:
        sys.stdout.buffer.write(enroll(Path("/authority"), Path("/ingress"), sys.argv[1], data))
    except StaleRequest:
        print("expired-staged-key")
        raise SystemExit(42) from None
