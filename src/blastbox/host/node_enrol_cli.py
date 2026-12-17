"""CLI for join-token enrolment: ``blastbox pki join-token {create,list,revoke}`` on the CA host
and ``blastbox pki enrol-server`` on an engine host. See :mod:`blastbox.host.node_enrol`."""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

_TTL_RE = re.compile(r"^(\d+)([smh]?)$")


def parse_ttl(text: str) -> int:
    m = _TTL_RE.match(text.strip())
    if not m:
        raise argparse.ArgumentTypeError("TTL is N, Ns, Nm or Nh")
    return int(m.group(1)) * {"": 1, "s": 1, "m": 60, "h": 3600}[m.group(2)]


def add_parsers(pks: Any) -> None:
    jt = pks.add_parser(
        "join-token",
        help="mint / list / revoke single-use join tokens (CA host only; see "
             "docs/superpowers/specs/2026-12-16-join-token-enrolment.md)")
    jts = jt.add_subparsers(dest="jt_action", required=True)
    c = jts.add_parser(
        "create",
        help="print a single-use, short-lived token that buys ONE certificate: a node cert "
             "with exactly the grants given here, or (--server) an ingress TLS cert with "
             "exactly the SANs given here")
    c.add_argument("--node-id", help="the node id (kind node)")
    c.add_argument("--server", action="store_true",
                   help="a server (ingress TLS) certificate instead of a node certificate")
    c.add_argument("--name", help="--server: the certificate's CN")
    c.add_argument("--san", action="append", default=[],
                   help="--server: a DNS name or IP address (repeatable, at least one)")
    c.add_argument("--engine", action="append", default=[],
                   help="engine the node may be assigned (repeatable; NONE by default)")
    c.add_argument("--tier", action="append", default=[],
                   help="netpolicy tier the node may be assigned (repeatable)")
    c.add_argument("--runtime", action="append", default=[],
                   help="execution runtime the node may claim pinned jobs for (repeatable)")
    c.add_argument("--credentials", action="store_true",
                   help="the node may hold provider credentials")
    c.add_argument("--days", type=int, default=None,
                   help="certificate lifetime (default 7 for a node, 30 for a server; max 30)")
    c.add_argument("--ttl", type=parse_ttl, default="1h",
                   help="how long the token can be presented: 60s..24h (default 1h). Keep it "
                        "longer than the renew-pending timer period")
    c.add_argument("--url", default=None,
                   help="the ingress base URL the holder should enrol through (https://...); "
                        "carried in the token so the holder needs no --url")
    jts.add_parser("list", help="the ledger: every token's jti, kind, subject, state and "
                                "expiry (never the token)")
    r = jts.add_parser("revoke", help="revoke an UNUSED token")
    r.add_argument("--jti", required=True)

    es = pks.add_parser(
        "enrol-server",
        help="get this host's ingress TLS certificate from the coordinator CA with a "
             "--server join token. The key is generated here and never leaves")
    es.add_argument("--token-file", required=True,
                    help="file holding the token, or - for stdin (never pass it in argv)")
    es.add_argument("--url", default=None,
                    help="the coordinator ingress base URL (default: the token's)")
    es.add_argument("--out-dir", default="/etc/blastbox/tls",
                    help="writes server.key (0600), server.crt and ca.crt here")
    es.add_argument("--ca-file", default=None,
                    help="CA that verifies the coordinator's TLS certificate (default: the "
                         "token's pinned CA, fetched and checked against the pin)")
    es.add_argument("--wait", type=parse_ttl, default="10m",
                    help="how long to wait for the CA host to sign (default 10m); re-running "
                         "the same command resumes")


def _read_token(src: str) -> str:
    data = sys.stdin.read() if src == "-" else Path(src).read_text()
    return data.strip()


def join_token_cmd(args: argparse.Namespace, pki_dir: Path) -> int:
    from blastbox.host import node_enrol
    from blastbox.host.pki import NodeGrants, load_ca

    if args.jt_action == "list":
        for rec in node_enrol.list_ledger(pki_dir):
            p = rec["payload"]
            exp = datetime.datetime.fromtimestamp(p["exp"], datetime.timezone.utc).isoformat()
            line = (f"{rec['jti']}\t{p['kind']}\t{p['sub']}\t{rec['state']}\texp={exp}"
                    f"\tminted_by={rec.get('minted_by', '?')}")
            used = rec.get("used") or {}
            if used:
                line += (f"\tkey_sha256={used.get('key_sha256')}\tserial={used.get('serial')}"
                         f"\tvia={used.get('via')}")
            print(line)
        return 0
    if args.jt_action == "revoke":
        try:
            rec = node_enrol.revoke_token(pki_dir, args.jti)
        except (ValueError, OSError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
        print(f"{rec['jti']}: {rec['state']}")
        return 0
    # create: LOAD the CA, never generate one (a mistyped --dir must not mint a rogue CA)
    try:
        ca = load_ca(pki_dir)
    except Exception as exc:  # noqa: BLE001 - no CA here is an operator error
        print(f"error: cannot load the CA from {pki_dir} (this needs the CA key): {exc}",
              file=sys.stderr)
        return 1
    kw: dict[str, Any] = {"ttl_s": args.ttl, "url": args.url}
    if args.server:
        if args.node_id or args.engine or args.tier or args.runtime or args.credentials:
            print("error: --server takes --name and --san, not node grants", file=sys.stderr)
            return 2
        if not args.name or not args.san:
            print("error: --server needs --name and at least one --san", file=sys.stderr)
            return 2
        kw.update(kind="server", sub=args.name, sans=list(args.san),
                  days=args.days if args.days is not None else 30)
    else:
        if not args.node_id or args.name or args.san:
            print("error: a node token needs --node-id (and takes no --name/--san)",
                  file=sys.stderr)
            return 2
        grants = NodeGrants(engines=tuple(args.engine), tiers=tuple(args.tier),
                            runtimes=tuple(args.runtime), credentials=bool(args.credentials))
        kw.update(kind="node", sub=args.node_id, grants=grants,
                  days=args.days if args.days is not None else 7)
    try:
        token, p = node_enrol.create_token(ca, pki_dir, **kw)
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    exp = datetime.datetime.fromtimestamp(p["exp"], datetime.timezone.utc).isoformat()
    err = sys.stderr
    print(f"join token {p['jti']} ({p['kind']} {p['sub']}, {p['days']}d cert), single use, "
          f"expires {exp}. It is a SECRET until used: hand it over a private channel.",
          file=err)
    if p["kind"] == "node":
        g = p["grants"]
        print(f"  grants: engines={g['engines']} tiers={g['tiers']} runtimes={g['runtimes']} "
              f"credentials={g['credentials']}", file=err)
        if not (g["engines"] or g["tiers"] or g["runtimes"]):
            print("  NOTE: no --engine/--tier/--runtime: this node will be authorised for "
                  "nothing. Grants are never added automatically.", file=err)
        print("  on the node: blastbox-agent enrol --token-file -   (paste the token)", file=err)
    else:
        print(f"  sans: {p['sans']}", file=err)
        print("  on the engine host: blastbox pki enrol-server --token-file -", file=err)
    if "url" not in p:
        print("  (no --url: the holder must pass the ingress URL)", file=err)
    print("  signed by the next `blastbox pki renew-pending` run on this host.", file=err)
    print(token)
    return 0


# ---------------------------------------------------------------------------------------
# enrol-server (engine host; no CA key here)
# ---------------------------------------------------------------------------------------


def _http_json(method: str, url: str, ctx: ssl.SSLContext, body: dict | None = None,
               timeout: float = 30.0) -> tuple[int, dict[str, Any]]:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method,
                                 headers={"Content-Type": "application/json",
                                          "User-Agent": "blastbox-enrol-server"})
    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *a: Any, **k: Any) -> None:
            return None                     # never follow: the token goes nowhere else
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx), _NoRedirect)
    try:
        with opener.open(req, timeout=timeout) as r:  # noqa: S310
            return r.status, json.loads(r.read(1 << 20) or b"{}")
    except urllib.error.HTTPError as e:
        try:
            doc = json.loads(e.read(1 << 16) or b"{}")
        except ValueError:
            doc = {}
        return e.code, doc if isinstance(doc, dict) else {}
    except urllib.error.URLError as e:
        # urllib hides the TLS failure in .reason; surface it so callers can tell "not the
        # pinned CA's ingress" (never retried) from "unreachable" (retried).
        if isinstance(e.reason, ssl.SSLCertVerificationError):
            raise e.reason from e
        raise


def _single_cert(raw: bytes) -> bytes:
    """``raw`` re-serialised, refusing anything but exactly one certificate: the pin covers one,
    so an extra one appended by an interposer must not be trusted or written to ca.crt."""
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization

    certs = x509.load_pem_x509_certificates(raw)
    if len(certs) != 1:
        raise RuntimeError(f"expected exactly one CA certificate, got {len(certs)}")
    return certs[0].public_bytes(serialization.Encoding.PEM)


def _pinned_ca(url: str, pin: str, ca_file: str | None) -> tuple[bytes, ssl.SSLContext]:
    """(node-CA PEM, TLS context for the coordinator). The CA is accepted only if its DER
    hashes to ``pin``; an interposer can serve it but cannot then complete the verified
    handshake every later request makes."""
    from blastbox.host.node_enrol import ca_sha256

    if ca_file:
        tls = ssl.create_default_context(cafile=ca_file)
        local = Path(ca_file).read_bytes()
        try:
            single = _single_cert(local)
            if ca_sha256(single) == pin:
                return single, tls
        except (ValueError, RuntimeError):
            pass
        fetch_ctx = tls
    else:
        fetch_ctx = ssl.create_default_context()
        fetch_ctx.check_hostname = False
        fetch_ctx.verify_mode = ssl.CERT_NONE          # verified by the pin below
    status, doc = _http_json("GET", f"{url}/v1/nodes/ca?sha256={pin}", fetch_ctx)
    pem = doc.get("ca_pem") if status == 200 else None
    if not isinstance(pem, str):
        raise RuntimeError(f"the ingress has no trust anchor matching the token's pin "
                           f"(HTTP {status})")
    raw = _single_cert(pem.encode())
    if ca_sha256(raw) != pin:
        raise RuntimeError("the CA the ingress served does not match the token's pin; "
                           "refusing (wrong URL, or something is interposing)")
    if ca_file:
        return raw, fetch_ctx
    return raw, ssl.create_default_context(cadata=raw.decode())


def _check_server_cert(cert_pem: bytes, ca_pem: bytes, key_pub: Any, sub: str,
                       sans: list[str]) -> None:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    import datetime as _dt

    cert = x509.load_pem_x509_certificate(cert_pem)
    if cert.not_valid_after_utc <= _dt.datetime.now(_dt.timezone.utc):
        raise ValueError(f"it expired at {cert.not_valid_after_utc.isoformat()}; mint a new "
                         "token")
    ca = x509.load_pem_x509_certificate(ca_pem)
    pub = ca.public_key()
    assert isinstance(pub, ec.EllipticCurvePublicKey)
    algo = cert.signature_hash_algorithm or hashes.SHA256()
    pub.verify(cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(algo))
    from blastbox.host.node_enrol import key_fingerprint
    if key_fingerprint(cert.public_key()) != key_fingerprint(key_pub):
        raise ValueError("the issued certificate is not for this host's key")
    cn = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    if [str(a.value) for a in cn] != [sub]:
        raise ValueError("the issued certificate's CN is not the token's")
    got = sorted(str(v.value) for v in
                 cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value)
    if got != sorted(sans):
        raise ValueError(f"the issued certificate's SANs {got} are not the token's {sans}")
    eku = list(cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value)
    if eku != [ExtendedKeyUsageOID.SERVER_AUTH]:
        raise ValueError("the issued certificate is not serverAuth-only")


def enrol_server_cmd(args: argparse.Namespace) -> int:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    from blastbox.host import node_enrol
    from blastbox.host.pki import TrustAnchor, _write_private

    try:
        token = _read_token(args.token_file)
        _, p, _ = node_enrol.split_token(token)
    except (OSError, node_enrol.EnrolRefused) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if p["kind"] != "server":
        print("error: this is a node token; use `blastbox-agent enrol` on the node",
              file=sys.stderr)
        return 1
    url = (args.url or p.get("url") or "").rstrip("/")
    if not node_enrol._bare_https(url):
        print("error: no bare https://host[:port] ingress URL (pass --url or mint the token "
              "with --url)", file=sys.stderr)
        return 1
    out = Path(args.out_dir)
    try:
        ca_pem, tls = _pinned_ca(url, p["ca"], args.ca_file)
        node_enrol.verify_token(TrustAnchor(x509.load_pem_x509_certificate(ca_pem)), token,
                                check_exp=False)
    except (OSError, RuntimeError, ValueError, ssl.SSLError, node_enrol.EnrolRefused) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    out.mkdir(parents=True, exist_ok=True)
    existing_ca = out / "ca.crt"
    try:
        differs = existing_ca.exists() and node_enrol.ca_sha256(existing_ca.read_bytes()) != p["ca"]
    except (OSError, ValueError) as exc:
        print(f"error: {existing_ca} is not a readable certificate ({exc}); move it aside",
              file=sys.stderr)
        return 1
    if differs:
        print(f"error: {existing_ca} is a different CA; refusing to replace it",
              file=sys.stderr)
        return 1
    key_next = out / "server.key.next"
    try:
        key = serialization.load_pem_private_key(key_next.read_bytes(), password=None)
        if not isinstance(key, ec.EllipticCurvePrivateKey):
            raise ValueError
    except FileNotFoundError:
        key = ec.generate_private_key(ec.SECP256R1())
        _write_private(key_next, key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()))
    except ValueError:
        print(f"error: {key_next} is not an EC key; remove it and re-run", file=sys.stderr)
        return 1
    csr = (x509.CertificateSigningRequestBuilder()
           .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, p["sub"])]))
           .sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM).decode())
    deadline = time.monotonic() + args.wait
    queued = False
    while True:
        try:
            status, doc = _http_json("POST", f"{url}/v1/nodes/enrol", tls,
                                     {"token": token, "csr_pem": csr})
        except ssl.SSLCertVerificationError as exc:   # not the pinned CA's ingress: never retry
            print(f"error: the ingress failed TLS verification against the pinned CA: {exc}",
                  file=sys.stderr)
            return 1
        except (OSError, ssl.SSLError) as exc:
            status, doc = 0, {"detail": str(exc)}
        if status == 200:
            break
        queued = queued or status == 202
        if status not in (202, 0, 502, 503, 504):
            print(f"error: enrolment refused (HTTP {status}): {doc.get('detail')}",
                  file=sys.stderr)
            return 1
        if time.monotonic() >= deadline:
            if not queued:                              # never queued: not "pending"
                why = (f"cannot reach the ingress: {doc.get('detail')}" if status == 0 else
                       f"the ingress is unavailable (HTTP {status}): {doc.get('detail')}")
                print(f"error: {why}", file=sys.stderr)
                return 1
            print("still pending: the CA host signs on its next `renew-pending` run. Re-run "
                  "this command to resume (the same key is reused).", file=sys.stderr)
            return 3
        time.sleep(min(15.0, max(1.0, float(doc.get("retry_after") or 15))))
    cert_pem = str(doc.get("cert_pem") or "").encode()
    try:
        _check_server_cert(cert_pem, ca_pem, key.public_key(), p["sub"], p["sans"])
    except Exception as exc:  # noqa: BLE001 - anything wrong with it is a refusal
        print(f"error: the ingress returned an unusable certificate: {exc}", file=sys.stderr)
        return 1
    if not existing_ca.exists():
        existing_ca.write_bytes(ca_pem)
    crt_next = out / "server.crt.next"
    crt_next.write_bytes(cert_pem)
    os.chmod(crt_next, 0o644)
    # Certificate FIRST, key last: a crash between the two leaves server.key.next in place, so
    # re-running reuses that key, re-fetches the same certificate and finishes. Key first
    # would consume server.key.next and a re-run would present a new key to a used token.
    os.replace(crt_next, out / "server.crt")
    os.replace(key_next, out / "server.key")
    fp = hashlib.sha256(x509.load_pem_x509_certificate(cert_pem).public_bytes(
        serialization.Encoding.DER)).hexdigest()
    print(f"server certificate for {p['sub']} ({', '.join(p['sans'])}) -> {out / 'server.crt'}")
    print(f"  key {out / 'server.key'} (0600, generated here); CA {existing_ca}")
    print(f"  sha256 {fp}; not_after {doc.get('not_after')}")
    print(f"  serve with: blastbox serve --tls-cert {out / 'server.crt'} "
          f"--tls-key {out / 'server.key'}  (restart serve to pick up a renewed one)")
    return 0
