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
from cryptography.hazmat.primitives import serialization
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
