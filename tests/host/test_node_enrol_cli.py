"""`blastbox pki join-token` (CA host) and `blastbox pki enrol-server` (engine host)."""
from __future__ import annotations

import io
import json
import shutil
import ssl
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from fastapi import FastAPI
from fastapi.testclient import TestClient

from blastbox.host import node_auth, node_enrol, node_enrol_cli, node_renew, pki
from blastbox.host.cli import main
from blastbox.host.ingress.node_claim import register_node_claim_routes
from blastbox.host.jobs.memory import InMemoryJobStore


def _create(ca_dir: Path, capsys, *extra: str) -> tuple[int, str, str]:
    rc = main(["pki", "--dir", str(ca_dir), "join-token", "create", *extra])
    out = capsys.readouterr()
    return rc, out.out.strip(), out.err


def test_create_prints_only_the_token_on_stdout(tmp_path, capsys):
    ca = pki.ensure_ca(tmp_path / "ca")
    rc, out, err = _create(tmp_path / "ca", capsys, "--node-id", "mac1", "--engine", "wtqr",
                           "--ttl", "15m", "--url", "https://coord:8443/")
    assert rc == 0
    tok = node_enrol.verify_token(ca, out)
    assert tok.grants.engines == ("wtqr",) and tok.payload["url"] == "https://coord:8443"
    assert tok.payload["exp"] - tok.payload["iat"] == 900
    assert "SECRET" in err and out not in err


def test_create_without_grants_says_so(tmp_path, capsys):
    pki.ensure_ca(tmp_path / "ca")
    rc, _, err = _create(tmp_path / "ca", capsys, "--node-id", "mac1")
    assert rc == 0 and "authorised for nothing" in err


def test_create_never_generates_a_ca(tmp_path, capsys):
    rc, out, err = _create(tmp_path / "nope", capsys, "--node-id", "mac1")
    assert rc == 1 and not out and "cannot load the CA" in err
    assert not (tmp_path / "nope" / "ca.key").exists()


@pytest.mark.parametrize("args", [
    ["--server", "--name", "x"],                       # no SAN
    ["--server", "--name", "x", "--san", "h", "--engine", "e"],
    ["--node-id", "n", "--san", "h"],
    [],
])
def test_create_rejects_mixed_kinds(tmp_path, capsys, args):
    pki.ensure_ca(tmp_path / "ca")
    assert _create(tmp_path / "ca", capsys, *args)[0] == 2


def test_list_and_revoke(tmp_path, capsys):
    pki.ensure_ca(tmp_path / "ca")
    _, token, _ = _create(tmp_path / "ca", capsys, "--node-id", "mac1")
    jti = node_enrol.split_token(token)[1]["jti"]
    assert main(["pki", "--dir", str(tmp_path / "ca"), "join-token", "list"]) == 0
    listed = capsys.readouterr().out
    assert jti in listed and "issued" in listed and token not in listed
    assert main(["pki", "--dir", str(tmp_path / "ca"), "join-token", "revoke",
                 "--jti", jti]) == 0
    assert "revoked" in capsys.readouterr().out


# ---------------------------------------------------------------- enrol-server


@pytest.fixture
def coord(tmp_path, monkeypatch):
    """A coordinator ingress (TestClient) and its CA host; enrol-server's HTTP goes to it,
    and each 202 runs the CA host's timer once."""
    monkeypatch.delenv(node_auth.SECRET_FILE_ENV, raising=False)
    ca_dir, ing = tmp_path / "ca", tmp_path / "ing"
    ca = pki.ensure_ca(ca_dir)
    ing.mkdir()
    shutil.copy(ca_dir / "ca.crt", ing / "ca.crt")
    app = FastAPI()
    register_node_claim_routes(app, job_store=InMemoryJobStore(), pki_dir=ing)
    c = TestClient(app)
    calls: list[tuple[str, str]] = []

    def http_json(method, url, ctx, body=None, timeout=30.0):
        path = url.split("://", 1)[1].split("/", 1)[1]
        calls.append((method, path))
        r = c.request(method, "/" + path, json=body)
        if r.status_code == 202:
            node_renew.sign_pending(ca, ca_dir, node_dirs=[ing])
        return r.status_code, r.json()
    monkeypatch.setattr(node_enrol_cli, "_http_json", http_json)
    monkeypatch.setattr(node_enrol_cli.time, "sleep", lambda s: None)
    return ca, ca_dir, ing, calls


def _server_token(ca, ca_dir, **kw):
    kw.setdefault("sans", ["127.0.0.1", "toolz2.lan"])
    return node_enrol.create_token(ca, ca_dir, kind="server", sub="toolz2",
                                   url="https://coord.lan:8443", **kw)[0]


def test_enrol_server_one_command(coord, tmp_path, monkeypatch, capsys):
    ca, ca_dir, _, calls = coord
    token = _server_token(ca, ca_dir)
    monkeypatch.setattr("sys.stdin", io.StringIO(token + "\n"))
    out = tmp_path / "tls"
    assert main(["pki", "enrol-server", "--token-file", "-", "--out-dir", str(out)]) == 0
    assert calls[0][1].startswith("v1/nodes/ca?sha256=")
    key = serialization.load_pem_private_key((out / "server.key").read_bytes(), None)
    leaf = x509.load_pem_x509_certificate((out / "server.crt").read_bytes())
    assert leaf.public_key().public_numbers() == key.public_key().public_numbers()
    assert (out / "server.key").stat().st_mode & 0o777 == 0o600
    assert (out / "ca.crt").read_bytes() == ca.cert_pem
    assert not (out / "server.key.next").exists()
    # usable as-is by the stdlib TLS server path serve uses
    ssl.create_default_context(ssl.Purpose.CLIENT_AUTH).load_cert_chain(
        out / "server.crt", out / "server.key")
    assert "--tls-cert" in capsys.readouterr().out


def test_enrol_server_refuses_a_node_token(coord, tmp_path, monkeypatch, capsys):
    ca, ca_dir, *_ = coord
    token, _ = node_enrol.create_token(ca, ca_dir, kind="node", sub="n",
                                       url="https://coord.lan")
    (tmp_path / "t").write_text(token)
    assert main(["pki", "enrol-server", "--token-file", str(tmp_path / "t"),
                 "--out-dir", str(tmp_path / "tls")]) == 1
    assert "node token" in capsys.readouterr().err


def test_enrol_server_refuses_a_ca_that_misses_the_pin(coord, tmp_path, monkeypatch, capsys):
    ca, ca_dir, _, _ = coord
    token = _server_token(ca, ca_dir)
    other = pki.ensure_ca(tmp_path / "other")
    monkeypatch.setattr(node_enrol_cli, "_http_json",
                        lambda *a, **k: (200, {"ca_pem": other.cert_pem.decode()}))
    (tmp_path / "t").write_text(token)
    assert main(["pki", "enrol-server", "--token-file", str(tmp_path / "t"),
                 "--out-dir", str(tmp_path / "tls")]) == 1
    assert "does not match the token's pin" in capsys.readouterr().err
    assert not (tmp_path / "tls" / "server.key").exists()


def test_enrol_server_refuses_to_replace_a_different_ca(coord, tmp_path, capsys):
    ca, ca_dir, _, _ = coord
    out = tmp_path / "tls"
    out.mkdir()
    (out / "ca.crt").write_bytes(pki.ensure_ca(tmp_path / "other").cert_pem)
    (tmp_path / "t").write_text(_server_token(ca, ca_dir))
    assert main(["pki", "enrol-server", "--token-file", str(tmp_path / "t"),
                 "--out-dir", str(out)]) == 1
    assert "different CA" in capsys.readouterr().err


def test_enrol_server_pending_then_resume_reuses_the_key(coord, tmp_path, monkeypatch):
    ca, ca_dir, ing, _ = coord
    token = _server_token(ca, ca_dir)
    (tmp_path / "t").write_text(token)
    real = node_enrol_cli._http_json
    pending = {"on": True}

    def no_timer(method, url, ctx, body=None, timeout=30.0):
        if pending["on"] and method == "POST":
            from blastbox.host import node_enrol as ne
            res = ne.present(ing, body["token"], body["csr_pem"].encode())
            return (202 if res.status == "pending" else 200), {"status": res.status}
        return real(method, url, ctx, body, timeout)
    monkeypatch.setattr(node_enrol_cli, "_http_json", no_timer)
    out = tmp_path / "tls"
    args = ["pki", "enrol-server", "--token-file", str(tmp_path / "t"), "--out-dir",
            str(out), "--wait", "0"]
    assert main(args) == 3
    first = (out / "server.key.next").read_bytes()
    pending["on"] = False
    assert main(args[:-1] + ["60"]) == 0
    assert (out / "server.key").read_bytes() == first


def test_pinned_ca_over_real_tls(tmp_path):
    """The discovery fetch is unverified, the pin is what makes it safe, and the context it
    returns verifies the ingress's real TLS certificate."""
    ca = pki.ensure_ca(tmp_path / "ca")
    crt, key = ca.issue_server(["127.0.0.1"]).write(tmp_path, "srv")
    pin = node_enrol.ca_sha256(ca.cert_pem)

    class H(BaseHTTPRequestHandler):
        def do_GET(self):                               # noqa: N802
            body = json.dumps({"ca_pem": ca.cert_pem.decode()}).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass
    srv = HTTPServer(("127.0.0.1", 0), H)
    sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    sctx.load_cert_chain(crt, key)
    srv.socket = sctx.wrap_socket(srv.socket, server_side=True)
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        url = f"https://127.0.0.1:{srv.server_address[1]}"
        pem, tls = node_enrol_cli._pinned_ca(url, pin, None)
        assert pem == ca.cert_pem
        status, _ = node_enrol_cli._http_json("GET", url + "/x", tls)   # verified handshake
        assert status == 200
        with pytest.raises(RuntimeError, match="pin"):
            node_enrol_cli._pinned_ca(url, "0" * 64, None)
    finally:
        srv.shutdown()


def test_enrol_server_refuses_a_pinned_ca_with_an_appended_cert(coord, tmp_path, monkeypatch,
                                                                capsys):
    """The pin covers ONE certificate: an interposer appending its own CA after the pinned one
    must not have it trusted for the handshake or written to ca.crt."""
    ca, ca_dir, _, _ = coord
    token = _server_token(ca, ca_dir)
    evil = pki.ensure_ca(tmp_path / "evil")
    bundle = (ca.cert_pem + evil.cert_pem).decode()
    monkeypatch.setattr(node_enrol_cli, "_http_json", lambda *a, **k: (200, {"ca_pem": bundle}))
    (tmp_path / "t").write_text(token)
    assert main(["pki", "enrol-server", "--token-file", str(tmp_path / "t"),
                 "--out-dir", str(tmp_path / "tls")]) == 1
    assert "exactly one CA certificate" in capsys.readouterr().err
    assert not (tmp_path / "tls" / "ca.crt").exists()


def test_enrol_server_unreachable_ingress_is_an_error_not_pending(coord, tmp_path,
                                                                 monkeypatch, capsys):
    ca, ca_dir, _, _ = coord
    token = _server_token(ca, ca_dir)
    real = node_enrol_cli._http_json

    def down(method, url, ctx, body=None, timeout=30.0):
        if method == "POST":
            raise ConnectionRefusedError(111, "Connection refused")
        return real(method, url, ctx, body, timeout)
    monkeypatch.setattr(node_enrol_cli, "_http_json", down)
    (tmp_path / "t").write_text(token)
    assert main(["pki", "enrol-server", "--token-file", str(tmp_path / "t"),
                 "--out-dir", str(tmp_path / "tls"), "--wait", "0"]) == 1
    assert "cannot reach the ingress" in capsys.readouterr().err


def test_enrol_server_tls_verification_failure_is_never_retried(coord, tmp_path, monkeypatch,
                                                               capsys):
    ca, ca_dir, _, _ = coord
    token = _server_token(ca, ca_dir)
    real = node_enrol_cli._http_json
    posts = []

    def mitm(method, url, ctx, body=None, timeout=30.0):
        if method == "POST":
            posts.append(1)
            raise ssl.SSLCertVerificationError("certificate verify failed")
        return real(method, url, ctx, body, timeout)
    monkeypatch.setattr(node_enrol_cli, "_http_json", mitm)
    (tmp_path / "t").write_text(token)
    assert main(["pki", "enrol-server", "--token-file", str(tmp_path / "t"),
                 "--out-dir", str(tmp_path / "tls"), "--wait", "600"]) == 1
    assert len(posts) == 1 and "TLS verification" in capsys.readouterr().err


def test_check_server_cert_refuses_an_expired_certificate(tmp_path):
    import datetime as dt

    from cryptography.hazmat.primitives.asymmetric import ec
    ca = pki.ensure_ca(tmp_path / "ca")
    k = ec.generate_private_key(ec.SECP256R1())
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "s")]))
            .issuer_name(x509.load_pem_x509_certificate(ca.cert_pem).subject)
            .public_key(k.public_key()).serial_number(1)
            .not_valid_before(now - dt.timedelta(days=3))
            .not_valid_after(now - dt.timedelta(days=1))
            .sign(ca._key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM))
    with pytest.raises(ValueError, match="expired"):
        node_enrol_cli._check_server_cert(cert, ca.cert_pem, k.public_key(), "s", ["s"])


def test_enrol_server_crash_between_installs_recovers_on_rerun(coord, tmp_path, monkeypatch):
    ca, ca_dir, _, _ = coord
    (tmp_path / "t").write_text(_server_token(ca, ca_dir))
    out = tmp_path / "tls"
    real = node_enrol_cli.os.replace
    def crash_second(src, dst, *a, **kw):
        if str(dst).endswith("server.key"):           # after server.crt was installed
            raise OSError(5, "power cut")
        return real(src, dst, *a, **kw)
    monkeypatch.setattr(node_enrol_cli.os, "replace", crash_second)
    with pytest.raises(OSError):
        main(["pki", "enrol-server", "--token-file", str(tmp_path / "t"), "--out-dir", str(out)])
    monkeypatch.setattr(node_enrol_cli.os, "replace", real)
    assert main(["pki", "enrol-server", "--token-file", str(tmp_path / "t"),
                 "--out-dir", str(out)]) == 0
    ssl.create_default_context(ssl.Purpose.CLIENT_AUTH).load_cert_chain(
        out / "server.crt", out / "server.key")


def test_enrol_server_forged_token_is_an_error_not_a_traceback(coord, tmp_path, capsys):
    ca, ca_dir, _, _ = coord
    token = _server_token(ca, ca_dir)
    head, body, sig = token.split(".")
    forged = ".".join([head, body, sig[:-4] + ("AAAA" if sig[-4:] != "AAAA" else "BBBB")])
    (tmp_path / "t").write_text(forged)
    assert main(["pki", "enrol-server", "--token-file", str(tmp_path / "t"),
                 "--out-dir", str(tmp_path / "tls")]) == 1
    assert "error:" in capsys.readouterr().err


def test_http_json_surfaces_a_tls_verification_failure(tmp_path):
    """urllib wraps it in URLError; enrol-server must see the SSL error to stop retrying."""
    import socket

    other = pki.ensure_ca(tmp_path / "other")
    issued = other.issue_server(["127.0.0.1"]).write(tmp_path, "srv")
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    sctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    sctx.load_cert_chain(*issued)

    def serve():
        c, _ = srv.accept()
        try:
            sctx.wrap_socket(c, server_side=True)
        except OSError:
            pass
    threading.Thread(target=serve, daemon=True).start()
    ca = pki.ensure_ca(tmp_path / "ca")
    ctx = ssl.create_default_context(cadata=ca.cert_pem.decode())
    with pytest.raises(ssl.SSLCertVerificationError):
        node_enrol_cli._http_json("GET", f"https://127.0.0.1:{srv.getsockname()[1]}/x", ctx)


def test_enrol_server_persistent_503_is_an_error_not_pending(coord, tmp_path, monkeypatch,
                                                             capsys):
    ca, ca_dir, _, _ = coord
    token = _server_token(ca, ca_dir)
    real = node_enrol_cli._http_json

    def full(method, url, ctx, body=None, timeout=30.0):
        if method == "POST":
            return 503, {"detail": "enrolment queue is full"}
        return real(method, url, ctx, body, timeout)
    monkeypatch.setattr(node_enrol_cli, "_http_json", full)
    (tmp_path / "t").write_text(token)
    assert main(["pki", "enrol-server", "--token-file", str(tmp_path / "t"),
                 "--out-dir", str(tmp_path / "tls"), "--wait", "0"]) == 1
    assert "unavailable (HTTP 503)" in capsys.readouterr().err


def test_enrol_server_refuses_a_url_with_a_path(coord, tmp_path, capsys):
    ca, ca_dir, _, _ = coord
    token, _ = node_enrol.create_token(ca, ca_dir, kind="server", sub="toolz2", sans=["a.lan"])
    (tmp_path / "t").write_text(token)
    assert main(["pki", "enrol-server", "--token-file", str(tmp_path / "t"),
                 "--url", "https://coord.lan/evil", "--out-dir", str(tmp_path / "tls")]) == 1
    assert "bare https" in capsys.readouterr().err


def test_http_json_never_follows_a_redirect(tmp_path):
    ca = pki.ensure_ca(tmp_path / "ca")
    crt, key = ca.issue_server(["127.0.0.1"]).write(tmp_path, "srv")
    hits = []

    class H(BaseHTTPRequestHandler):
        def do_GET(self):                               # noqa: N802
            hits.append(self.path)
            self.send_response(302)
            self.send_header("Location", "/elsewhere")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *a):
            pass
    srv = HTTPServer(("127.0.0.1", 0), H)
    sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    sctx.load_cert_chain(crt, key)
    srv.socket = sctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        ctx = ssl.create_default_context(cadata=ca.cert_pem.decode())
        status, _ = node_enrol_cli._http_json(
            "GET", f"https://127.0.0.1:{srv.server_address[1]}/x", ctx)
        assert status == 302 and hits == ["/x"]
    finally:
        srv.shutdown()
