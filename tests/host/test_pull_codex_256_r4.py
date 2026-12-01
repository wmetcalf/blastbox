"""Codex round 4 on PR #256: wall-clock deadlines on every response read, doctor never
tracebacks on a bad cert, only 401/403 are identity refusals, claim-file removal independent of
the in-memory map, and every pull-reachable release protected."""
from __future__ import annotations

import argparse
import ast
import contextlib
import http.server
import json
import os
import threading
import time
from pathlib import Path

import pytest

from blastbox.host.jobs.http_store import HttpJobStore, PutResult
from tests.host.test_http_store_data_plane import _plane, _tar, fleet  # noqa: F401  (fixture)

ROOT = Path(__file__).resolve().parents[2]


# -- 1. every response read honours the wall-clock deadline ----------------------------------
class _Trickle(http.server.BaseHTTPRequestHandler):
    """HTTP/1.0 (Connection: close): getresponse() drops conn.sock, which is the bypass."""

    protocol_version = "HTTP/1.0"
    mode = "body"

    def _drain(self) -> None:
        n = int(self.headers.get("content-length") or 0)
        while n > 0:
            got = self.rfile.read(min(n, 65536))
            if not got:
                break
            n -= len(got)

    def _answer(self) -> None:
        self._drain()
        try:
            if type(self).mode == "headers":
                for b in b"HTTP/1.0 202 Accepted\r\n":
                    self.wfile.write(bytes([b]))
                    self.wfile.flush()
                    time.sleep(0.05)
                return
            self.send_response(202)
            self.send_header("content-type", "application/json")
            self.end_headers()
            for b in b'{"status": "accepted", "pad": "' + b"x" * 200 + b'"}':
                self.wfile.write(bytes([b]))
                self.wfile.flush()
                time.sleep(0.05)
        except (BrokenPipeError, ConnectionResetError):
            pass

    do_PUT = do_POST = do_GET = _answer  # noqa: N815

    def log_message(self, *a):
        pass


@contextlib.contextmanager
def _server(mode: str):
    _Trickle.mode = mode
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Trickle)
    srv.daemon_threads = True
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        yield f"http://127.0.0.1:{srv.server_address[1]}"
    finally:
        srv.shutdown()
        srv.server_close()


def _held_store(url: str, fleet: Path, tmp_path: Path) -> HttpJobStore:  # noqa: F811
    s = HttpJobStore(url, cert_path=fleet / "node-alpha.crt", env_only=False,
                     claims_dir=tmp_path / "claims")
    s._token, s._token_expires_at = "tok", time.time() + 600
    s._claims["job-1"] = ("cid", "rcpt")
    s._sleep = lambda _s: None
    return s


@pytest.mark.parametrize("mode", ["body", "headers"])
def test_a_trickled_http10_answer_cannot_outrun_the_upload_deadline(tmp_path, fleet,  # noqa: F811
                                                                     mode):
    with _server(mode) as url:
        s = _held_store(url, fleet, tmp_path)
        t0 = time.monotonic()
        res = s.put_result("job-1", _tar(tmp_path), observation=None, worker_runtime="runc",
                           started_at_ms=1, finished_at_ms=2, deadline_s=0.15)
        took = time.monotonic() - t0
    assert res.status == "retry", res
    assert took < 1.5, f"the deadline was 0.15 s, the upload took {took:.2f} s"


def test_a_trickled_json_answer_is_bounded_by_the_call_timeout(tmp_path, fleet):  # noqa: F811
    with _server("body") as url:
        s = _held_store(url, fleet, tmp_path)
        s._timeout = 0.3
        t0 = time.monotonic()
        with pytest.raises(OSError):
            s._urllib_transport("POST", "/v1/nodes/heartbeat", json={})
        took = time.monotonic() - t0
    assert took < 2.0, took


def test_the_json_transport_still_refuses_to_follow_a_redirect(tmp_path, fleet):  # noqa: F811
    from tests.host.test_http_store_data_plane import _Redirector

    _Redirector.hits = []
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Redirector)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        s = _held_store(f"http://127.0.0.1:{srv.server_address[1]}", fleet, tmp_path)
        status, _ = s._urllib_transport("GET", "/v1/nodes/jobs/job-1",
                                        headers={"x-blastbox-receipt": "rcpt"})
    finally:
        srv.shutdown()
        srv.server_close()
    assert status == 302
    assert _Redirector.hits == ["/v1/nodes/jobs/job-1"]


# -- 2. doctor never tracebacks on a bad identity -------------------------------------------
def _bad_cert(tmp_path: Path, fleet: Path, kind: str) -> Path:  # noqa: F811
    if kind == "missing":
        return tmp_path / "nope" / "node.crt"
    p = tmp_path / f"{kind}.crt"
    if kind == "malformed":
        p.write_text("-----BEGIN CERTIFICATE-----\nnot base64\n-----END CERTIFICATE-----\n")
    else:
        p.write_bytes((fleet / "node-alpha.crt").read_bytes())
        p.chmod(0)
    return p


@pytest.mark.parametrize("kind", ["missing", "unreadable", "malformed"])
def test_doctor_check_reports_a_bad_cert_as_a_problem(tmp_path, fleet, kind):  # noqa: F811
    from blastbox.host.doctor import check_pull_node

    if kind == "unreadable" and os.geteuid() == 0:
        pytest.skip("root reads a mode-0 file")
    cert = _bad_cert(tmp_path, fleet, kind)
    s = HttpJobStore("http://127.0.0.1:9", cert_path=cert, env_only=False,
                     transport=lambda *a, **k: (503, None),
                     claims_dir=tmp_path / "jr" / ".node-claims", claims_dir_per_node=True)
    rep = check_pull_node(s)
    assert rep.problems and rep.cert_days_left is None
    assert rep.claims_dir_writable is False
    assert any("claims dir" in x for x in rep.problems)


@pytest.mark.parametrize("kind", ["missing", "unreadable", "malformed"])
@pytest.mark.parametrize("as_json", [False, True])
def test_doctor_cmd_never_tracebacks_on_a_bad_cert(tmp_path, fleet, monkeypatch, capsys,  # noqa: F811
                                                   kind, as_json):
    import blastbox.host.doctor as doctor
    from blastbox.host.cli import _doctor_cmd

    if kind == "unreadable" and os.geteuid() == 0:
        pytest.skip("root reads a mode-0 file")
    cert = _bad_cert(tmp_path, fleet, kind)
    monkeypatch.setenv("BLASTBOX_DATABASE_URL", "http://127.0.0.1:9")
    monkeypatch.setenv("BLASTBOX_NODE_CERT", str(cert))
    monkeypatch.setenv("BLASTBOX_JOB_ROOT", str(tmp_path / "jr"))
    monkeypatch.delenv("BLASTBOX_NODE_CLAIMS_DIR", raising=False)
    monkeypatch.setattr(doctor, "survey", lambda runner=None: [])
    rc = _doctor_cmd(argparse.Namespace(expect=None, allow_mixed=False, rootfs=[],
                                        json=as_json))
    out = capsys.readouterr().out
    assert rc == 1
    if as_json:
        report = json.loads(out)
        assert report["ok"] is False and report["pull_node"]["problems"]
    else:
        assert "PROBLEM" in out


# -- 3. only 401/403 from the session route are an identity refusal -------------------------
@pytest.mark.parametrize("code", [502, 503, 429])
def test_a_transient_session_answer_is_retryable(tmp_path, fleet, code):  # noqa: F811
    from blastbox.host.jobs.http_store import NodeIdentityRefused

    p = _plane(tmp_path, fleet)
    real = p.store._transport
    p.store._transport = (lambda m, path, **kw: (code, None) if path == "/v1/nodes/session"
                          else real(m, path, **kw))
    with pytest.raises(RuntimeError) as ei:
        p.store.open_session(fresh=True)
    assert not isinstance(ei.value, PermissionError)
    p.store._transport = (lambda m, path, **kw: (403, {"detail": "no"})
                          if path == "/v1/nodes/session" else real(m, path, **kw))
    with pytest.raises(NodeIdentityRefused):
        p.store.open_session(fresh=True)


def test_a_503_session_during_upload_is_retried_then_succeeds(tmp_path, fleet):  # noqa: F811
    p = _plane(tmp_path, fleet)
    assert p.store.claim_next(engine="clamav") is not None
    real = p.store._transport
    sessions: list[int] = []

    def flaky(method, path, **kw):
        if path == "/v1/nodes/session":
            sessions.append(1)
            if len(sessions) == 1:
                return 503, None
        return real(method, path, **kw)

    p.store._transport = flaky  # type: ignore[method-assign]
    with p.store._lock:
        p.store._token = None                     # the next request must handshake
    res = p.store.put_result("job-1", _tar(tmp_path), observation=None,
                             worker_runtime="runc", started_at_ms=1, finished_at_ms=2)
    assert res == PutResult("accepted")
    assert len(sessions) == 2


def test_the_renewer_treats_a_transient_session_as_retryable(tmp_path, fleet):  # noqa: F811
    from blastbox.host.node_renew_client import NodeRenewer, NodeRenewError, RenewRefusedError

    p = _plane(tmp_path, fleet)
    real = p.store._transport
    p.store._transport = (lambda m, path, **kw: (503, None) if path == "/v1/nodes/session"
                          else real(m, path, **kw))
    r = NodeRenewer(p.store, cert_path=p.store.cert_path, key_path=p.store.key_path)
    with pytest.raises(NodeRenewError) as ei:
        r._request("GET", "/v1/nodes/cert")
    assert not isinstance(ei.value, RenewRefusedError)


def test_the_canary_retries_a_transient_session_then_passes(tmp_path, fleet):  # noqa: F811
    from tests.host.test_pull_node import _dispatcher

    p = _plane(tmp_path, fleet)
    real = p.store._transport
    sessions: list[int] = []

    def flaky(method, path, **kw):
        if path == "/v1/nodes/session":
            sessions.append(1)
            if len(sessions) == 1:
                return 503, None
        return real(method, path, **kw)

    p.store._transport = flaky  # type: ignore[method-assign]
    d = _dispatcher(p.store, tmp_path / "node")
    d._pull_canary_backoff_s = 0.0
    assert d.self_test(gate=True) is True
    assert len(sessions) == 2


def test_the_canary_fails_at_once_on_a_real_refusal(tmp_path, fleet):  # noqa: F811
    from blastbox.host.canary import CanaryFailure
    from tests.host.test_pull_node import _dispatcher

    p = _plane(tmp_path, fleet)
    real = p.store._transport
    sessions: list[int] = []

    def refuse(method, path, **kw):
        if path == "/v1/nodes/session":
            sessions.append(1)
            return 403, {"detail": "refused"}
        return real(method, path, **kw)

    p.store._transport = refuse  # type: ignore[method-assign]
    d = _dispatcher(p.store, tmp_path / "node")
    d._pull_canary_backoff_s = 0.0
    with pytest.raises(CanaryFailure):
        d.self_test(gate=True)
    assert len(sessions) == 1


# -- 4. claim-file removal does not depend on the in-memory map ------------------------------
def test_forget_removes_the_file_of_an_evicted_generation(tmp_path, fleet,  # noqa: F811
                                                          monkeypatch):
    from blastbox.host.jobs import http_store as hs

    monkeypatch.setattr(hs.os, "fsync", lambda fd: None)     # 513 claim files, quickly
    p = _plane(tmp_path, fleet)
    s = p.store
    s._record_claim("job-a", "cid-a", "rcpt-a")
    gen_a = s.claim_generation("job-a")
    assert s.mark_sandboxed("job-a", gen_a)
    s.abandon("job-a", gen_a)                    # delivered; forget not yet run ...
    for i in range(512):                         # ... while 512 more settle: 513 tracked
        jid = f"job-{i:04d}"
        s._record_claim(jid, f"cid-{i}", f"rcpt-{i}")
        g = s.claim_generation(jid)
        s.abandon(jid, g)
    assert s.claim_generation("job-a") is None   # evicted
    s.forget_claim("job-a", gen_a)
    assert not (tmp_path / "claims" / "job-a.json").exists(), \
        "a delivered, sandboxed claim file survived: a restart would FAIL a delivered job"


def test_forget_never_removes_a_newer_claims_file(tmp_path, fleet):  # noqa: F811
    p = _plane(tmp_path, fleet)
    s = p.store
    s._record_claim("job-b", "cid-new", "rcpt-new")     # re-claimed since
    with s._lock:
        s._claims.pop("job-b")                          # and then evicted
    s.forget_claim("job-b", ("cid-old", "rcpt-old"))
    assert (tmp_path / "claims" / "job-b.json").exists()


# -- 5. every pull-reachable release is protected --------------------------------------------
def _is_queued(node: ast.AST) -> bool:
    """``JobStatus.QUEUED`` or the string ``"queued"``."""
    if (isinstance(node, ast.Attribute) and node.attr == "QUEUED"
            and isinstance(node.value, ast.Name) and node.value.id == "JobStatus"):
        return True
    return isinstance(node, ast.Constant) and node.value == "queued"


def _carries_queued_status(call: ast.Call) -> bool:
    for sub in ast.walk(call):
        if isinstance(sub, ast.keyword) and sub.arg == "status" and _is_queued(sub.value):
            return True
        if isinstance(sub, ast.Dict):
            for k, v in zip(sub.keys, sub.values):
                if isinstance(k, ast.Constant) and k.value == "status" and _is_queued(v):
                    return True
    return False


#: Receivers whose ``.update(...)`` is a job-store write (``dict.update`` etc. are not).
_STORE_RECEIVERS = {"_job_store", "job_store", "store", "_store", "_pull_store"}


def _is_store_write(call: ast.Call) -> bool:
    f = call.func
    if not isinstance(f, ast.Attribute):
        return False
    if f.attr == "update_if_status":
        return True
    if f.attr != "update":
        return False
    recv = f.value
    name = (recv.attr if isinstance(recv, ast.Attribute)
            else recv.id if isinstance(recv, ast.Name) else None)
    return name in _STORE_RECEIVERS


def _scopes(tree: ast.Module):
    """Every function in the module: methods of every class AND module-level helpers."""
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            yield node.name, node
        elif isinstance(node, ast.ClassDef):
            for fn in node.body:
                if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    yield f"{node.name}.{fn.name}", fn


#: The release primitive, and the DB-only list() sweep that pull mode replaces.
_ALLOWED_RELEASE_WRITERS = {"Dispatcher._requeue_claimed", "Dispatcher.requeue_orphaned_jobs"}


def _unguarded_releases(source: str) -> list[str]:
    tree = ast.parse(source)
    bad: list[str] = []
    for scope, fn in _scopes(tree):
        guarded: set[int] = set()
        for call in ast.walk(fn):
            if (isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)
                    and call.func.attr == "_pull_guarded"):
                for arg in call.args[1:]:
                    guarded.update(id(x) for x in ast.walk(arg))
        for call in ast.walk(fn):
            if not (isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)):
                continue
            if (call.func.attr == "_requeue_claimed"
                    and scope != "Dispatcher._pull_safe_release"):
                bad.append(f"{scope}:{call.lineno} calls _requeue_claimed directly")
            if (_is_store_write(call) and _carries_queued_status(call)
                    and scope not in _ALLOWED_RELEASE_WRITERS and id(call) not in guarded):
                bad.append(f"{scope}:{call.lineno} releases outside _pull_guarded")
    return bad


def test_every_pull_reachable_release_goes_through_the_guard():
    """`_requeue_claimed` is called only by `_pull_safe_release`, and every other job-store
    write that releases a claim (``update_if_status`` or ``store.update`` setting status to
    ``JobStatus.QUEUED`` or ``"queued"``) -- in any class or module-level helper of
    dispatch.py -- is the release primitive itself, the DB-only list() sweep, or runs inside
    `_pull_guarded`. A new release site that bypasses the guard fails here."""
    bad = _unguarded_releases((ROOT / "src/blastbox/host/dispatch.py").read_text())
    assert not bad, bad


def test_the_release_guard_flags_every_bypass_shape():
    """The guard itself: each shape it must catch is caught, and the guarded and the
    non-store shapes are not."""
    src = '''
def helper(store, job):
    store.update_if_status(job.job_id, JobStatus.RUNNING, status="queued")

class Dispatcher:
    def a(self, job):
        self._job_store.update(job.job_id, status=JobStatus.QUEUED)
    def b(self, job):
        self._job_store.update_if_status(job.job_id, JobStatus.RUNNING,
                                         **self._node_write({"status": "queued"}))
    def c(self, job):
        self._requeue_claimed(job, reason="x")
    def ok_guarded(self, job):
        self._pull_guarded(job, lambda: self._job_store.update_if_status(
            job.job_id, JobStatus.RUNNING, status=JobStatus.QUEUED), "x")
    def ok_not_a_store(self, fields):
        fields.update(status=JobStatus.QUEUED)
    def ok_fail(self, job):
        self._job_store.update_if_status(job.job_id, JobStatus.QUEUED, status="failed")
'''
    bad = _unguarded_releases(src)
    assert sorted(b.split(":")[0] for b in bad) == [
        "Dispatcher.a", "Dispatcher.b", "Dispatcher.c", "helper"], bad


def test_the_warm_only_release_that_raises_becomes_an_orphan(tmp_path, monkeypatch):
    from blastbox.host import pki
    from tests.host import test_dispatch_pull_warm as warm

    d = tmp_path / "wpki"
    pki.ensure_ca(d).issue_node("alpha", wg_pubkey=warm.WG, grants=pki.NodeGrants(
        engines=(warm.ENGINE,), tiers=("tor", "wireguard"),
        runtimes=("firecracker",))).write(d, "node-alpha")

    def hook(method, path, body):
        if (method == "POST" and path.startswith("/v1/nodes/jobs/")
                and (body or {}).get("fields", {}).get("status") == "queued"):
            return 503, None
        return None

    rig = warm._rig(tmp_path, d, monkeypatch, hook=hook)
    rig.dispatcher._warm_only = True
    rig.pool.claim = lambda **k: None            # no warm slot: warm-only releases the claim
    rig.dispatcher.dispatch_once()               # must not raise
    jid = rig.job.job_id
    assert jid in rig.dispatcher._pull_orphans
    assert jid not in rig.store.leased_job_ids()


def test_a_materialise_release_that_raises_becomes_an_orphan(tmp_path, monkeypatch):
    from blastbox.host import pki
    from tests.host import test_dispatch_pull_cold as cold

    fl = tmp_path / "cpki"
    pki.ensure_ca(fl).issue_node("alpha", wg_pubkey=cold.WG, grants=pki.NodeGrants(
        engines=(cold.ENGINE,), tiers=("wireguard",), runtimes=("cold",))).write(
        fl, "node-alpha")

    def hook(method, path, body):
        if method == "GET" and path.endswith("/input"):
            return 503, None
        if (method == "POST" and path == "/v1/nodes/jobs/job-pull-1"
                and (body or {}).get("fields", {}).get("status") == "queued"):
            return 503, None
        return None

    rig = cold._rig(tmp_path, fl, monkeypatch, hook=hook)

    def no_input(*a, **k):
        from blastbox.host.blobs.base import BlobFetchError
        raise BlobFetchError("ingress input route down")

    monkeypatch.setattr(rig.store, "fetch_input", no_input)
    rig.dispatcher.dispatch_once()               # must not raise
    assert "job-pull-1" in rig.dispatcher._pull_orphans
    assert rig.runs == []


