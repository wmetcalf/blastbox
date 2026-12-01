"""`HttpJobStore`'s data plane: input, results, heartbeats and claims that survive a restart.

Driven against the REAL node routes through a FastAPI TestClient (the JSON and the streaming
transport seams are both wired to it), so the two halves of the wire are proved to agree.
The one exception is the redirect test, which needs the real urllib transport, so it runs a
tiny local HTTP server that answers with a redirect.
"""
from __future__ import annotations

import contextlib
import hashlib
import http.server
import io
import json
import logging
import os
import socket
import stat
import tarfile
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from blastbox.host import node_results, pki
from blastbox.host.blobs.base import BlobFetchError
from blastbox.host.ingress.node_claim import register_node_claim_routes
from blastbox.host.jobs.base import Job, JobStatus
from blastbox.host.jobs.http_store import HttpJobStore, PersistedClaim, PutResult
from blastbox.host.jobs.memory import InMemoryJobStore

WG = "A" * 42 + "B="
DATA = b"sample-bytes-for-the-data-plane"


@pytest.fixture(autouse=True)
def _results_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("BLASTBOX_NODE_RESULTS_DIR", str(tmp_path / "results"))


@pytest.fixture
def fleet(tmp_path):
    d = tmp_path / "pki"
    ca = pki.ensure_ca(d)
    ca.issue_node("alpha", wg_pubkey=WG, grants=pki.NodeGrants(
        engines=("clamav",), tiers=("socks",), runtimes=("cold",))).write(d, "node-alpha")
    return d


class Plane(SimpleNamespace):
    backing: InMemoryJobStore
    client: TestClient
    store: HttpJobStore
    root: Path
    streams: list


def _plane(tmp_path, fleet, *, spool=DATA, input_sha256=None, claims_dir=None) -> Plane:
    backing = InMemoryJobStore()
    backing.create(Job(job_id="job-1", engine="clamav", filename="sample.bin",
                       status=JobStatus.QUEUED, created_at=time.time(),
                       input_sha256=input_sha256 or hashlib.sha256(DATA).hexdigest()))
    root = tmp_path / "jobs"
    (root / "job-1" / "input").mkdir(parents=True)
    (root / "job-1" / "input" / "sample.bin").write_bytes(spool)
    app = FastAPI()
    assert register_node_claim_routes(app, job_store=backing, pki_dir=fleet,
                                      job_root=root) is True
    client = TestClient(app)
    streams: list = []

    def transport(method, path, *, json=None, params=None, headers=None):
        r = client.request(method, path, json=json, params=params, headers=headers or {})
        try:
            return r.status_code, (r.json() if r.content else None)
        except ValueError:
            return r.status_code, None

    @contextlib.contextmanager
    def stream(method, path, *, headers=None, body=None, content_length=None, **_kw):
        streams.append((method, path))
        content = body.read() if body is not None else None
        with client.stream(method, path, headers=headers or {}, content=content) as r:
            yield SimpleNamespace(status=r.status_code, headers=r.headers,
                                  chunks=r.iter_raw)

    store = HttpJobStore("http://control-plane", cert_path=fleet / "node-alpha.crt",
                         transport=transport, stream_transport=stream,
                         claims_dir=claims_dir if claims_dir is not None
                         else tmp_path / "claims", env_only=False)
    store._sleep = lambda s: None
    return Plane(backing=backing, client=client, store=store, root=root, streams=streams)


def _tar(tmp_path) -> Path:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, content in (("metadata.json", b"{}"), ("out.txt", b"hello")):
            ti = tarfile.TarInfo(name)
            ti.size = len(content)
            tf.addfile(ti, io.BytesIO(content))
    p = tmp_path / "result.tar"
    p.write_bytes(buf.getvalue())
    return p


def _put(store, job_id, tar):
    return store.put_result(job_id, tar, observation=None, worker_runtime="runc",
                            started_at_ms=1, finished_at_ms=2)


# ---------------------------------------------------------------- input

def test_fetch_input_streams_and_hashes(tmp_path, fleet):
    p = _plane(tmp_path, fleet)
    job = p.store.claim_next(engine="clamav")
    assert job is not None
    dest = tmp_path / "node" / "job-1" / "input" / "sample.bin"
    sha = p.store.fetch_input("job-1", dest, max_bytes=1 << 20)
    assert sha == hashlib.sha256(DATA).hexdigest()
    assert dest.read_bytes() == DATA
    assert stat.S_IMODE(dest.stat().st_mode) == 0o600
    # streamed, not via the JSON transport
    assert p.streams == [("GET", "/v1/nodes/jobs/job-1/input")]


def test_fetch_input_hash_mismatch_raises(tmp_path, fleet):
    # The control plane advertises the job's recorded hash; the spooled bytes differ.
    p = _plane(tmp_path, fleet, spool=b"substituted bytes")
    assert p.store.claim_next(engine="clamav") is not None
    dest = tmp_path / "node" / "sample.bin"
    with pytest.raises(BlobFetchError):
        p.store.fetch_input("job-1", dest, max_bytes=1 << 20)
    assert not dest.exists()
    assert list(dest.parent.iterdir()) == [], "a partial input was left behind"


def test_fetch_input_over_max_bytes_raises(tmp_path, fleet):
    p = _plane(tmp_path, fleet)
    assert p.store.claim_next(engine="clamav") is not None
    dest = tmp_path / "node" / "sample.bin"
    with pytest.raises(BlobFetchError):
        p.store.fetch_input("job-1", dest, max_bytes=len(DATA) - 1)
    assert not dest.exists()


def test_fetch_input_without_a_claim_raises(tmp_path, fleet):
    p = _plane(tmp_path, fleet)
    with pytest.raises(BlobFetchError):
        p.store.fetch_input("job-1", tmp_path / "x", max_bytes=1 << 20)


class _Redirector(http.server.BaseHTTPRequestHandler):
    hits: list = []

    def do_GET(self):  # noqa: N802 - http.server API
        type(self).hits.append(self.path)
        if self.path.startswith("/elsewhere"):
            body = b"followed"
            self.send_response(200)
            self.send_header("content-length", str(len(body)))
            self.send_header("x-blastbox-input-sha256", hashlib.sha256(body).hexdigest())
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(302)
        self.send_header("location", "/elsewhere")
        self.send_header("content-length", "0")
        self.end_headers()

    def log_message(self, *a):
        pass


def test_fetch_input_redirect_refused(tmp_path, fleet):
    _Redirector.hits = []
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Redirector)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        store = HttpJobStore(f"http://127.0.0.1:{srv.server_address[1]}",
                             cert_path=fleet / "node-alpha.crt", env_only=False,
                             claims_dir=tmp_path / "claims")
        # A live session and a held claim, so the request goes straight to the input route.
        store._token, store._token_expires_at = "tok", time.time() + 600
        store._claims["job-1"] = ("cid", "rcpt")
        dest = tmp_path / "node" / "sample.bin"
        with pytest.raises(BlobFetchError, match="redirect"):
            store.fetch_input("job-1", dest, max_bytes=1 << 20)
        assert not dest.exists()
        # and the JSON transport refuses to follow one too: the receipt headers would go along
        status, _ = store._urllib_transport("GET", "/v1/nodes/jobs/job-1",
                                            headers={"x-blastbox-receipt": "rcpt"})
        assert status == 302
        assert not [h for h in _Redirector.hits if h.startswith("/elsewhere")]
    finally:
        srv.shutdown()
        srv.server_close()


# ---------------------------------------------------------------- results

def test_put_result_accepted_then_replay_done(tmp_path, fleet):
    p = _plane(tmp_path, fleet)
    job = p.store.claim_next(engine="clamav")
    assert job is not None
    tar = _tar(tmp_path)
    assert _put(p.store, "job-1", tar) == PutResult(status="accepted", reason=None)
    (d,) = list((tmp_path / "results").glob("job-1/*"))
    marker = node_results.read_marker(d)
    assert marker is not None and marker.worker_runtime == "runc"
    assert marker.started_at_ms == 1 and marker.finished_at_ms == 2
    # the finalizer settles it; a replay of the same upload now reports done
    node_results.write_outcome(d, "done", None)
    assert _put(p.store, "job-1", tar) == PutResult(status="done", reason=None)
    node_results.write_outcome(d, "failed", "bad evidence")
    assert _put(p.store, "job-1", tar) == PutResult(status="failed", reason="bad evidence")


def test_put_result_sends_observation_header(tmp_path, fleet):
    p = _plane(tmp_path, fleet)
    assert p.store.claim_next(engine="clamav") is not None
    assert p.store.put_result("job-1", _tar(tmp_path), observation="obs-header",
                              worker_runtime="runc", started_at_ms=1,
                              finished_at_ms=2).status == "accepted"
    (d,) = list((tmp_path / "results").glob("job-1/*"))
    assert node_results.read_observation(d)["header"] == "obs-header"


def test_put_result_lost_claim(tmp_path, fleet):
    p = _plane(tmp_path, fleet)
    job = p.store.claim_next(engine="clamav")
    assert job is not None
    # the control plane reclaimed it and handed it to someone else
    p.backing.update("job-1", claim_id="someone-else")
    sleeps: list = []
    p.store._sleep = sleeps.append
    assert _put(p.store, "job-1", _tar(tmp_path)).status == "lost"
    assert [s for s in p.streams if s[1].endswith("/result")] == [
        ("PUT", "/v1/nodes/jobs/job-1/result")], "a lost claim was retried"
    assert sleeps == []


def test_put_result_retries_503(tmp_path, fleet, monkeypatch):
    p = _plane(tmp_path, fleet)
    assert p.store.claim_next(engine="clamav") is not None
    real = node_results.fsync_dir
    fails = {"n": 2}

    def flaky(d):
        if ".partial-" in Path(d).name and fails["n"] > 0:
            fails["n"] -= 1
            raise OSError(5, "io")
        return real(d)

    monkeypatch.setattr(node_results, "fsync_dir", flaky)
    sleeps: list = []
    p.store._sleep = sleeps.append
    assert _put(p.store, "job-1", _tar(tmp_path)).status == "accepted"
    assert sleeps == [30.0, 30.0]

    # exhausted: the first try plus five retries, each Retry-After honoured and capped
    p2 = _plane(tmp_path / "b", fleet)
    assert p2.store.claim_next(engine="clamav") is not None
    fails["n"] = 100
    sleeps.clear()
    p2.store._sleep = sleeps.append
    out = _put(p2.store, "job-1", _tar(tmp_path))
    assert out.status == "retry"
    assert sleeps == [30.0] * 5
    assert len([s for s in p2.streams if s[1].endswith("/result")]) == 6


def test_retry_after_is_capped():
    from blastbox.host.jobs.http_store import _retry_after_s

    assert _retry_after_s("2") == 2.0
    assert _retry_after_s("3600") == 30.0
    assert _retry_after_s("-4") == 0.0
    assert _retry_after_s(None) > 0
    assert _retry_after_s("Wed, 21 Oct 2015 07:28:00 GMT") > 0


def test_put_result_rehandshakes_on_401(tmp_path, fleet):
    p = _plane(tmp_path, fleet)
    assert p.store.claim_next(engine="clamav") is not None
    p.store._token = "not-a-session"            # stale: the server answers 401
    assert _put(p.store, "job-1", _tar(tmp_path)).status == "accepted"
    assert len([s for s in p.streams if s[1].endswith("/result")]) == 2


# ---------------------------------------------------------------- heartbeat, identity

def test_heartbeat_extends_leases_and_identity(tmp_path, fleet):
    p = _plane(tmp_path, fleet)
    job = p.store.claim_next(engine="clamav")
    assert job is not None
    receipt = p.store._claims["job-1"][1]
    out = p.store.heartbeat({"agent_version": "py", "leases": [
        {"job_id": "job-1", "claim_id": job.claim_id, "receipt": receipt}]})
    assert out["leases"] == [{"job_id": "job-1", "extended": True}]
    assert p.store.node_id == "alpha"
    assert p.store.node_key_pem() == (fleet / "node-alpha.key").read_bytes()


# ---------------------------------------------------------------- persisted claims

def test_claim_persisted_0600_and_forgotten_on_release(tmp_path, fleet):
    claims = tmp_path / "claims"
    p = _plane(tmp_path, fleet, claims_dir=claims)
    job = p.store.claim_next(engine="clamav")
    assert job is not None
    f = claims / "job-1.json"
    assert stat.S_IMODE(f.stat().st_mode) == 0o600
    assert stat.S_IMODE(claims.stat().st_mode) == 0o700
    doc = json.loads(f.read_text())
    assert doc["job_id"] == "job-1" and doc["claim_id"] == job.claim_id
    assert doc["receipt"] == p.store._claims["job-1"][1]
    assert isinstance(doc["claimed_at"], float)
    assert [x.name for x in claims.iterdir()] == ["job-1.json"], "a temp file was left"

    # a fresh process (same claims_dir) recovers it and can write with it
    again = HttpJobStore("http://control-plane", cert_path=fleet / "node-alpha.crt",
                         transport=p.store._transport, claims_dir=claims, env_only=False)
    (pc,) = again.load_persisted_claims()
    assert pc == PersistedClaim(job_id="job-1", claim_id=job.claim_id or "",
                                receipt=doc["receipt"], claimed_at=doc["claimed_at"],
                                input_sha256=hashlib.sha256(DATA).hexdigest(),
                                input_bytes=len(DATA), node_id="alpha")
    # the release goes through on the recovered receipt, and the file goes with it
    assert again.update_if_status("job-1", JobStatus.RUNNING, expect_claim_id=job.claim_id,
                                  status=JobStatus.QUEUED, claim_id=None) is True
    assert p.backing.get("job-1").status == JobStatus.QUEUED
    assert not f.exists()


def test_claim_forgotten_on_terminal_write_and_explicitly(tmp_path, fleet):
    claims = tmp_path / "claims"
    p = _plane(tmp_path, fleet, claims_dir=claims)
    job = p.store.claim_next(engine="clamav")
    assert job is not None
    p.store.update("job-1", status=JobStatus.FAILED, error="x")
    assert not (claims / "job-1.json").exists()
    # forget_claim on its own, and on a job with no file, is quiet
    p.store.forget_claim("job-1")
    p.store.forget_claim("never-claimed")


def test_a_non_terminal_write_keeps_the_claim_file(tmp_path, fleet):
    claims = tmp_path / "claims"
    p = _plane(tmp_path, fleet, claims_dir=claims)
    job = p.store.claim_next(engine="clamav")
    assert job is not None
    assert p.store.update_if_status("job-1", JobStatus.RUNNING, expect_claim_id=job.claim_id,
                                    worker_runtime="runc") is True
    assert (claims / "job-1.json").exists()


def test_load_persisted_claims_skips_garbage(tmp_path, fleet, caplog):
    claims = tmp_path / "claims"
    claims.mkdir(mode=0o700)
    good = {"job_id": "job-ok", "claim_id": "c1", "receipt": "r-secret-1", "claimed_at": 5.0}
    (claims / "job-ok.json").write_text(json.dumps(good))
    (claims / "not-json.json").write_text("{nope r-secret-2")
    (claims / "wrong-shape.json").write_text(json.dumps(["r-secret-3"]))
    (claims / "missing.json").write_text(json.dumps({"job_id": "missing", "claim_id": "c"}))
    (claims / "mismatch.json").write_text(json.dumps({**good, "job_id": "other"}))
    (claims / "badtype.json").write_text(json.dumps({**good, "job_id": "badtype",
                                                    "claimed_at": "yesterday"}))
    (claims / "dir.json").mkdir()
    os.symlink(claims / "job-ok.json", claims / "link.json")
    (claims / "README").write_text("not a claim")
    store = HttpJobStore("http://control-plane", cert_path=fleet / "node-alpha.crt",
                         transport=lambda *a, **k: (500, None), claims_dir=claims,
                         env_only=False)
    with caplog.at_level(logging.DEBUG):
        out = store.load_persisted_claims()
    assert out == [PersistedClaim(job_id="job-ok", claim_id="c1", receipt="r-secret-1",
                                  claimed_at=5.0)]
    assert store._claims["job-ok"] == ("c1", "r-secret-1")
    for name in ("not-json.json", "wrong-shape.json", "missing.json", "mismatch.json",
                 "badtype.json", "dir.json", "link.json"):
        assert name in caplog.text, f"{name} was skipped silently"
    assert "r-secret" not in caplog.text


def test_load_persisted_claims_without_a_dir(tmp_path, fleet):
    store = HttpJobStore("http://control-plane", cert_path=fleet / "node-alpha.crt",
                         transport=lambda *a, **k: (500, None),
                         claims_dir=tmp_path / "absent", env_only=False)
    assert store.load_persisted_claims() == []


def test_factory_passes_claims_dir(tmp_path, fleet):
    from blastbox.host.jobs.factory import build_job_store_from_env

    base = {"BLASTBOX_DATABASE_URL": "https://cp.example",
            "BLASTBOX_NODE_CERT": str(fleet / "node-alpha.crt")}
    s = build_job_store_from_env({**base, "BLASTBOX_JOB_ROOT": str(tmp_path / "jr")})
    assert isinstance(s, HttpJobStore)
    # the default is namespaced by node identity (two dispatchers on one job_root, PR #256)
    assert s.claims_dir == tmp_path / "jr" / ".node-claims" / "alpha"
    assert not s.claims_dir.exists(), "constructing the store must not touch the disk"
    s = build_job_store_from_env({**base, "BLASTBOX_NODE_CLAIMS_DIR": str(tmp_path / "c")})
    assert isinstance(s, HttpJobStore) and s.claims_dir == tmp_path / "c"
    s = build_job_store_from_env(base)
    assert isinstance(s, HttpJobStore)
    assert s.claims_dir == Path("/var/lib/blastbox/jobs/.node-claims/alpha")


# ---------------------------------------------------------------- secrecy

def test_receipt_never_logged(tmp_path, fleet, caplog, monkeypatch):
    caplog.set_level(logging.DEBUG)
    claims = tmp_path / "claims"
    p = _plane(tmp_path, fleet, claims_dir=claims)
    job = p.store.claim_next(engine="clamav")
    assert job is not None
    claim_id, receipt = p.store._claims["job-1"]
    token = p.store._token
    assert token
    p.store.fetch_input("job-1", tmp_path / "in" / "s", max_bytes=1 << 20)
    with pytest.raises(BlobFetchError):
        p.store.fetch_input("job-1", tmp_path / "in2" / "s", max_bytes=1)
    p.store.heartbeat({"leases": [{"job_id": "job-1", "claim_id": claim_id,
                                   "receipt": receipt}]})
    assert _put(p.store, "job-1", _tar(tmp_path)).status == "accepted"
    p.store.load_persisted_claims()
    # a persistence failure is logged -- without the receipt
    monkeypatch.setattr(p.store, "_claims_dir", tmp_path / "file-not-dir")
    (tmp_path / "file-not-dir").write_text("x")
    p.store._record_claim("job-2", "c2", receipt)
    # a lost upload
    p.backing.update("job-1", claim_id="someone-else")
    assert _put(p.store, "job-1", _tar(tmp_path)).status == "lost"
    text = caplog.text + "".join(repr(r.args) for r in caplog.records)
    assert receipt not in text
    assert token not in text
    assert "file-not-dir" in text or "job-2" in text, "the persistence failure was silent"


# ---------------------------------------------------------------- real sockets (review fixes)

class RawServer:
    """A real TCP server answering each request with *handler(conn, head)*. `head` is the
    request line and headers only: the body is NEVER read unless the handler reads it."""

    def __init__(self, handler, tls=None):
        self.handler = handler
        self.tls = tls
        self.paths: list[str] = []
        self.heads: list[bytes] = []
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self._t = threading.Thread(target=self._loop, daemon=True)
        self._t.start()

    @property
    def base(self):
        return f"{'https' if self.tls else 'http'}://127.0.0.1:{self.port}"

    def _loop(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._one, args=(conn,), daemon=True).start()

    def _one(self, conn):
        if self.tls is not None:
            try:
                conn = self.tls.wrap_socket(conn, server_side=True)
            except OSError:
                conn.close()
                return
        with conn:
            head = b""
            while b"\r\n\r\n" not in head:
                got = conn.recv(4096)
                if not got:
                    return
                head += got
            line = head.split(b"\r\n", 1)[0].decode()
            self.heads.append(head)
            self.paths.append(line.split(" ")[1])
            self.handler(conn, line)

    def close(self):
        self.sock.close()


def _respond(conn, status, body=b"", headers=()):
    hdr = [f"HTTP/1.1 {status} X", f"content-length: {len(body)}", "connection: close",
           *headers]
    conn.sendall(("\r\n".join(hdr) + "\r\n\r\n").encode() + body)


def _real_store(base, fleet, tmp_path, **kw):
    store = HttpJobStore(base, cert_path=fleet / "node-alpha.crt", env_only=False,
                         claims_dir=tmp_path / "claims", **kw)
    store._token, store._token_expires_at = "tok", time.time() + 600
    store._sleep = lambda s: None
    store._claims["job-1"] = ("cid", "rcpt")
    return store


@pytest.fixture
def big_tar(tmp_path):
    p = tmp_path / "big.tar"
    with open(p, "wb") as f:
        f.truncate(64 << 20)                    # 64 MiB: far past any socket buffer
    return p


@pytest.mark.parametrize("status,want", [(403, "lost"), (409, "lost"), (413, "failed")])
def test_put_result_reads_an_early_answer_without_draining_the_body(
        tmp_path, fleet, big_tar, status, want):
    """The ingress answers 403/413 before reading the body. The node must see that answer,
    not an EPIPE/ECONNRESET it then retries into `retry`."""
    def handler(conn, _line):
        _respond(conn, status, json.dumps({"detail": "nope"}).encode())
        time.sleep(1.5)                          # hold the socket open, body unread

    srv = RawServer(handler)
    try:
        store = _real_store(srv.base, fleet, tmp_path)
        t0 = time.monotonic()
        out = _put(store, "job-1", big_tar)
        assert out.status == want, out
        assert srv.paths == ["/v1/nodes/jobs/job-1/result"], "retried"
        assert time.monotonic() - t0 < 10
    finally:
        srv.close()


def test_put_result_early_answer_even_when_the_server_resets(tmp_path, fleet, big_tar):
    def handler(conn, _line):
        _respond(conn, 403, b"{}")
        time.sleep(0.3)
        conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b"\x01\x00\x00\x00\x00\x00\x00\x00")

    srv = RawServer(handler)
    try:
        store = _real_store(srv.base, fleet, tmp_path)
        assert _put(store, "job-1", big_tar).status == "lost"
        assert len(srv.paths) == 1
    finally:
        srv.close()


@pytest.mark.parametrize("code", [301, 302, 307, 308])
def test_put_result_redirect_refused(tmp_path, fleet, code):
    def handler(conn, line):
        if " /elsewhere" in line:
            _respond(conn, 202, b'{"status":"accepted"}')
        else:
            _respond(conn, code, b"", ("location: /elsewhere",))

    srv = RawServer(handler)
    try:
        store = _real_store(srv.base, fleet, tmp_path)
        out = _put(store, "job-1", _tar(tmp_path))
        assert out.status == "failed" and "redirect" in (out.reason or "")
        assert srv.paths == ["/v1/nodes/jobs/job-1/result"]
    finally:
        srv.close()


@pytest.mark.parametrize("code", [307, 308])
def test_json_post_redirect_refused(tmp_path, fleet, code):
    def handler(conn, line):
        _respond(conn, code, b"", ("location: /elsewhere",))

    srv = RawServer(handler)
    try:
        store = _real_store(srv.base, fleet, tmp_path)
        status, _ = store._urllib_transport("POST", "/v1/nodes/jobs/job-1",
                                            json={"receipt": "rcpt"},
                                            headers={"x-blastbox-receipt": "rcpt"})
        assert status == code
        assert srv.paths == ["/v1/nodes/jobs/job-1"]
    finally:
        srv.close()


def test_fetch_input_oversized_without_content_length(tmp_path, fleet):
    body = b"x" * 100_000

    def handler(conn, _line):
        hdr = ("HTTP/1.1 200 OK\r\nconnection: close\r\nx-blastbox-input-sha256: "
               + hashlib.sha256(body).hexdigest() + "\r\n\r\n")
        conn.sendall(hdr.encode() + body)       # close-delimited: no Content-Length

    srv = RawServer(handler)
    try:
        store = _real_store(srv.base, fleet, tmp_path)
        dest = tmp_path / "node" / "s"
        with pytest.raises(BlobFetchError, match="limit"):
            store.fetch_input("job-1", dest, max_bytes=50_000)
        assert not dest.exists() and list(dest.parent.iterdir()) == []
        # and within the limit the same close-delimited body is fine
        assert store.fetch_input("job-1", dest, max_bytes=200_000) == hashlib.sha256(
            body).hexdigest()
    finally:
        srv.close()


def test_fetch_input_deadline_bounds_a_trickling_server(tmp_path, fleet):
    body = b"y" * 50

    def handler(conn, _line):
        hdr = (f"HTTP/1.1 200 OK\r\ncontent-length: {len(body)}\r\nconnection: close\r\n"
               f"x-blastbox-input-sha256: {hashlib.sha256(body).hexdigest()}\r\n\r\n")
        conn.sendall(hdr.encode())
        with contextlib.suppress(OSError):
            for b in body:
                conn.sendall(bytes([b]))
                time.sleep(0.2)

    srv = RawServer(handler)
    try:
        store = _real_store(srv.base, fleet, tmp_path)
        t0 = time.monotonic()
        with pytest.raises(BlobFetchError):
            store.fetch_input("job-1", tmp_path / "n" / "s", max_bytes=1 << 20,
                              deadline_s=1.0)
        assert time.monotonic() - t0 < 3.0
    finally:
        srv.close()


def test_put_result_deadline_bounds_a_stalled_server(tmp_path, fleet):
    def handler(conn, _line):
        time.sleep(4)                            # never answers in time

    srv = RawServer(handler)
    try:
        store = _real_store(srv.base, fleet, tmp_path)
        t0 = time.monotonic()
        out = store.put_result("job-1", _tar(tmp_path), observation=None,
                               worker_runtime="runc", started_at_ms=1, finished_at_ms=2,
                               deadline_s=1.0)
        assert out.status == "retry"
        assert time.monotonic() - t0 < 3.0
    finally:
        srv.close()


def test_put_result_deadline_clamps_retry_sleeps(tmp_path, fleet, monkeypatch):
    p = _plane(tmp_path, fleet)
    assert p.store.claim_next(engine="clamav") is not None
    monkeypatch.setattr(node_results, "fsync_dir", lambda d: (_ for _ in ()).throw(
        OSError(5, "io")) if ".partial-" in Path(d).name else None)
    now = {"t": 1000.0}
    sleeps: list = []
    p.store._clock = lambda: now["t"]

    def sleep(s):
        sleeps.append(s)
        now["t"] += s

    p.store._sleep = sleep
    out = p.store.put_result("job-1", _tar(tmp_path), observation=None, worker_runtime="runc",
                             started_at_ms=1, finished_at_ms=2, deadline_s=45.0)
    assert out.status == "retry"
    assert sleeps == [30.0, 15.0]


# ---------------------------------------------------------------- claim-bound input

def test_claim_records_the_run_input(tmp_path, fleet):
    p = _plane(tmp_path, fleet)
    assert p.store.claim_next(engine="clamav") is not None
    assert p.store._claim_inputs["job-1"] == (hashlib.sha256(DATA).hexdigest(), len(DATA))
    doc = json.loads((tmp_path / "claims" / "job-1.json").read_text())
    assert doc["input"] == {"sha256": hashlib.sha256(DATA).hexdigest(), "bytes": len(DATA)}
    again = HttpJobStore("http://control-plane", cert_path=fleet / "node-alpha.crt",
                         transport=p.store._transport, claims_dir=tmp_path / "claims",
                         env_only=False)
    (pc,) = again.load_persisted_claims()
    assert (pc.input_sha256, pc.input_bytes) == (hashlib.sha256(DATA).hexdigest(), len(DATA))
    assert again._claim_inputs["job-1"] == (pc.input_sha256, pc.input_bytes)


def test_fetch_input_refuses_bytes_the_claim_did_not_name(tmp_path, fleet):
    """Header and content agree with each other -- but not with what the claim said."""
    p = _plane(tmp_path, fleet)
    assert p.store.claim_next(engine="clamav") is not None
    p.store._claim_inputs["job-1"] = ("0" * 64, len(DATA))
    dest = tmp_path / "node" / "s"
    with pytest.raises(BlobFetchError, match="claim"):
        p.store.fetch_input("job-1", dest, max_bytes=1 << 20)
    assert not dest.exists()
    p.store._claim_inputs["job-1"] = (hashlib.sha256(DATA).hexdigest(), len(DATA) + 1)
    with pytest.raises(BlobFetchError, match="claim"):
        p.store.fetch_input("job-1", dest, max_bytes=1 << 20)
    assert not dest.exists()


def test_fetch_input_refuses_an_existing_dest(tmp_path, fleet):
    p = _plane(tmp_path, fleet)
    assert p.store.claim_next(engine="clamav") is not None
    dest = tmp_path / "node" / "s"
    dest.parent.mkdir()
    dest.write_bytes(b"already here")
    with pytest.raises(BlobFetchError, match="exists"):
        p.store.fetch_input("job-1", dest, max_bytes=1 << 20)
    assert dest.read_bytes() == b"already here"
    assert sorted(x.name for x in dest.parent.iterdir()) == ["s"]


# ---------------------------------------------------------------- minors

def test_put_result_422_without_failed_status_is_failed(tmp_path, fleet):
    def handler(conn, _line):
        _respond(conn, 422, b'{"detail": [{"msg": "bad header"}]}')

    srv = RawServer(handler)
    try:
        out = _put(_real_store(srv.base, fleet, tmp_path), "job-1", _tar(tmp_path))
        assert out.status == "failed"
        assert len(srv.paths) == 1
    finally:
        srv.close()


def test_put_result_lost_forgets_the_claim_file(tmp_path, fleet):
    p = _plane(tmp_path, fleet)
    assert p.store.claim_next(engine="clamav") is not None
    assert (tmp_path / "claims" / "job-1.json").exists()
    p.backing.update("job-1", claim_id="someone-else")
    assert _put(p.store, "job-1", _tar(tmp_path)).status == "lost"
    assert not (tmp_path / "claims" / "job-1.json").exists()


def test_put_result_handshake_errors(tmp_path, fleet):
    """A transient handshake error (502) is retried; a REAL refusal is terminal. A real 403
    from the session route is `NodeIdentityRefused` (Codex round 4: only 401/403 are a
    refusal) -- a bare PermissionError is an EACCES on a local file, which is transient and
    covered below, so it no longer stands in for a refusal here."""
    from blastbox.host.jobs.http_store import NodeIdentityRefused

    p = _plane(tmp_path, fleet)
    assert p.store.claim_next(engine="clamav") is not None
    calls = {"n": 0}

    def flaky_handshake(deadline=None):
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("control plane did not issue a challenge (HTTP 502)")
        raise NodeIdentityRefused("control plane refused this node's identity (HTTP 403)")

    p.store._token = None
    p.store._handshake = flaky_handshake
    out = _put(p.store, "job-1", _tar(tmp_path))
    assert calls["n"] == 2, "a RuntimeError from the handshake must be retried"
    assert out.status == "failed" and "refused" in (out.reason or "")


def test_put_result_retries_a_local_permission_error(tmp_path, fleet):
    """EACCES reading the key during the handshake is not the control plane's refusal: it is
    retried, then the upload succeeds."""
    p = _plane(tmp_path, fleet)
    assert p.store.claim_next(engine="clamav") is not None
    real = p.store._handshake
    calls = {"n": 0}

    def eacces_once(deadline=None):
        calls["n"] += 1
        if calls["n"] == 1:
            raise PermissionError(13, "Permission denied", str(p.store.key_path))
        return real(deadline)

    p.store._token = None
    p.store._handshake = eacces_once
    out = _put(p.store, "job-1", _tar(tmp_path))
    assert calls["n"] == 2 and out.status == "accepted"


def test_dot_leading_job_ids_are_never_claim_files(tmp_path, fleet):
    store = HttpJobStore("http://cp", cert_path=fleet / "node-alpha.crt", env_only=False,
                         transport=lambda *a, **k: (500, None), claims_dir=tmp_path / "c")
    store._record_claim(".claim-x", "c", "r")
    store._record_claim(".hidden", "c", "r")
    assert not (tmp_path / "c").exists() or list((tmp_path / "c").iterdir()) == []


def test_generation_fence_interleaving(tmp_path, fleet):
    """G1 is released AFTER the same job was re-claimed as G2: G2's file must survive, and a
    G1 persist landing late must not overwrite it."""
    claims = tmp_path / "claims"
    store = HttpJobStore("http://cp", cert_path=fleet / "node-alpha.crt", env_only=False,
                         transport=lambda *a, **k: (500, None), claims_dir=claims)
    store._record_claim("job-1", "c1", "r1")
    g1 = store._claims["job-1"]
    store._record_claim("job-1", "c2", "r2")            # the re-claim
    store._forget_generation("job-1", g1)               # G1's release lands late
    assert json.loads((claims / "job-1.json").read_text())["claim_id"] == "c2"
    store._persist_claim("job-1", "c1", "r1")           # G1's persist lands late
    assert json.loads((claims / "job-1.json").read_text())["claim_id"] == "c2"
    store._forget_generation("job-1", store._claims["job-1"])
    assert not (claims / "job-1.json").exists()


# ---------------------------------------------------------------- TLS (re-review)

@pytest.fixture
def tls_server_ctx(fleet, tmp_path):
    import ssl

    ca = pki.ensure_ca(fleet)                       # the same CA the node trusts (ca.crt)
    crt, key = ca.issue_server(["127.0.0.1"]).write(tmp_path / "srv", "server")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3    # with its default session tickets
    ctx.load_cert_chain(str(crt), str(key))
    assert ctx.num_tickets > 0
    return ctx


def test_put_result_over_tls13_with_session_tickets_is_not_stalled(
        tmp_path, fleet, tls_server_ctx):
    """TLS 1.3 NewSessionTicket records make the raw socket readable mid-upload. That is not
    the server answering; an upload that took it for one stalled until its deadline."""
    big = tmp_path / "big.tar"
    with open(big, "wb") as f:
        f.truncate(32 << 20)

    def handler(conn, _line):
        head = srv.heads[-1]
        want = int([h.split(b":", 1)[1] for h in head.split(b"\r\n")
                    if h.lower().startswith(b"content-length:")][0])
        got = len(head.split(b"\r\n\r\n", 1)[1])
        while got < want:
            chunk = conn.recv(1 << 20)
            if not chunk:
                return
            got += len(chunk)
        _respond(conn, 202, b'{"status":"accepted"}')

    srv = RawServer(handler, tls=tls_server_ctx)
    try:
        store = _real_store(srv.base, fleet, tmp_path)
        t0 = time.monotonic()
        out = store.put_result("job-1", big, observation=None, worker_runtime="runc",
                               started_at_ms=1, finished_at_ms=2, deadline_s=8.0)
        assert out.status == "accepted", out
        assert time.monotonic() - t0 < 5.0
        assert len(srv.paths) == 1
    finally:
        srv.close()


def test_put_result_early_403_over_tls_is_lost_in_one_attempt(
        tmp_path, fleet, big_tar, tls_server_ctx):
    def handler(conn, _line):
        _respond(conn, 403, b'{"detail":"refused"}')
        time.sleep(0.5)                              # then close, body unread

    srv = RawServer(handler, tls=tls_server_ctx)
    try:
        store = _real_store(srv.base, fleet, tmp_path)
        out = store.put_result("job-1", big_tar, observation=None, worker_runtime="runc",
                               started_at_ms=1, finished_at_ms=2, deadline_s=8.0)
        assert out.status == "lost", out
        assert srv.paths == ["/v1/nodes/jobs/job-1/result"]
    finally:
        srv.close()


def test_update_if_status_lost_forgets_the_claim_file(tmp_path, fleet):
    p = _plane(tmp_path, fleet)
    job = p.store.claim_next(engine="clamav")
    assert job is not None
    f = tmp_path / "claims" / "job-1.json"
    assert f.exists()
    p.backing.update("job-1", claim_id="someone-else")       # reclaimed: our writes are 403
    assert p.store.update_if_status("job-1", JobStatus.RUNNING, expect_claim_id=job.claim_id,
                                    status=JobStatus.FAILED) is False
    assert not f.exists()


def test_update_if_status_local_fence_mismatch_keeps_the_claim_file(tmp_path, fleet):
    """A caller fencing on a claim id we do not hold is a LOCAL 409 -- nothing was asked of
    the control plane, so it says nothing about the claim we do hold."""
    p = _plane(tmp_path, fleet)
    assert p.store.claim_next(engine="clamav") is not None
    assert p.store.update_if_status("job-1", JobStatus.RUNNING, expect_claim_id="other",
                                    status=JobStatus.FAILED) is False
    assert (tmp_path / "claims" / "job-1.json").exists()
