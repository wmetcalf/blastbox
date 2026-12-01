"""Codex round 6 on PR #256: authentication honours the caller's deadline, and an observation
signed by the OLD key during a renewal overlap still verifies."""
from __future__ import annotations

import contextlib
import hashlib
import http.server
import json
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization

from blastbox.host import node_results as nr
from blastbox.host import pki
from blastbox.host.jobs.http_store import HttpJobStore
from tests.host.test_http_store_data_plane import _tar, fleet  # noqa: F401  (fixture)


def _sha(pem: bytes) -> str:
    der = x509.load_pem_x509_certificate(pem).public_bytes(serialization.Encoding.DER)
    return hashlib.sha256(der).hexdigest()


# -- 1. the session handshake runs inside the caller's deadline ------------------------------
class _SlowChallenge(http.server.BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        time.sleep(3.0)
        body = b'{"challenge": "x"}'
        self.send_response(200)
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        with contextlib.suppress(OSError):
            self.wfile.write(body)

    def log_message(self, *a):
        pass


def test_a_slow_challenge_cannot_outrun_the_upload_deadline(tmp_path, fleet):  # noqa: F811
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _SlowChallenge)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        s = HttpJobStore(f"http://127.0.0.1:{srv.server_address[1]}",
                         cert_path=fleet / "node-alpha.crt", env_only=False,
                         claims_dir=tmp_path / "claims")
        s._claims["job-1"] = ("cid", "rcpt")          # held; NO session: must handshake
        s._sleep = lambda _s: None
        t0 = time.monotonic()
        res = s.put_result("job-1", _tar(tmp_path), observation=None, worker_runtime="runc",
                           started_at_ms=1, finished_at_ms=2, deadline_s=0.3)
        took = time.monotonic() - t0
    finally:
        srv.shutdown()
        srv.server_close()
    assert res.status == "retry", res
    assert took < 1.5, f"the deadline was 0.3 s; the handshake held the upload {took:.2f} s"


def test_waiting_for_the_session_lock_is_bounded_by_the_deadline(tmp_path, fleet):  # noqa: F811
    s = HttpJobStore("http://127.0.0.1:9", cert_path=fleet / "node-alpha.crt",
                     env_only=False)
    s._token, s._token_expires_at = "tok", time.time() + 600
    with s._lock:                               # another thread is mid-handshake
        t0 = time.monotonic()
        with pytest.raises(TimeoutError):
            s._auth(deadline=time.monotonic() + 0.2)
        assert time.monotonic() - t0 < 1.0


# -- 2. the node names the cert that signed its observation ----------------------------------
def _renewed(fleet: Path) -> bytes:  # noqa: F811
    """A renewed cert for alpha with a LATER not_after: the ingress's 'latest'."""
    ca = pki.load_ca(fleet)
    ca.issue_node("alpha", wg_pubkey="A" * 42 + "B=", grants=pki.NodeGrants(
        engines=("clamav",), tiers=("socks",), runtimes=("cold",)), days=7).write(
        fleet, "node-alpha-renewed")
    return (fleet / "node-alpha-renewed.crt").read_bytes()


def test_node_cert_info_selects_the_named_enrolled_cert(tmp_path, fleet):  # noqa: F811
    old = (fleet / "node-alpha.crt").read_bytes()
    time.sleep(1.1)                             # a strictly later not_after
    new = _renewed(fleet)
    assert nr.node_cert_info(fleet, "alpha").sha256 == _sha(new)
    got = nr.node_cert_info(fleet, "alpha", prefer_sha256=_sha(old))
    assert got is not None and got.sha256 == _sha(old) and got.pem == old


def test_the_selector_never_introduces_a_cert(tmp_path, fleet):  # noqa: F811
    latest = nr.node_cert_info(fleet, "alpha")
    assert latest is not None
    # another node's cert, enrolled under the same anchor
    pki.load_ca(fleet).issue_node("beta", wg_pubkey="C" * 42 + "D=").write(fleet, "node-beta")
    beta = (fleet / "node-beta.crt").read_bytes()
    # a cert for "alpha" from a FOREIGN anchor, dropped into the dir
    foreign = tmp_path / "foreign"
    pki.ensure_ca(foreign).issue_node("alpha", wg_pubkey="E" * 42 + "F=").write(
        foreign, "node-alpha")
    evil = (foreign / "node-alpha.crt").read_bytes()
    (fleet / "zz-evil-alpha.crt").write_bytes(evil)
    for name, sha in (("another node's", _sha(beta)), ("a foreign anchor's", _sha(evil)),
                      ("an unknown", "ab" * 32), ("a malformed", "not-hex")):
        got = nr.node_cert_info(fleet, "alpha", prefer_sha256=sha)
        assert got is not None and got.sha256 == latest.sha256, f"{name} cert was selected"


def test_an_old_key_signed_observation_verifies_during_the_overlap(tmp_path, monkeypatch):
    """The node signs with key 1 while the ingress already holds a renewed cert 2 (the
    'latest'). The node names cert 1; the ingress records cert 1, so the finalizer verifies
    the observation instead of dropping it as bad_signature."""
    from blastbox.host.node_observation import VerifiedObservation, verify_observation
    from tests.host import test_dispatch_pull_cold as cold

    fl = tmp_path / "cpki"
    grants = pki.NodeGrants(engines=(cold.ENGINE,), tiers=("wireguard",), runtimes=("cold",))
    pki.ensure_ca(fl).issue_node("alpha", wg_pubkey=cold.WG, grants=grants).write(
        fl, "node-alpha")
    old = (fl / "node-alpha.crt").read_bytes()
    rig = cold._rig(tmp_path, fl, monkeypatch)
    time.sleep(1.1)
    pki.load_ca(fl).issue_node("alpha", wg_pubkey=cold.WG, grants=grants).write(
        fl, "node-alpha-renewed")                # the ingress now prefers this one
    assert nr.node_cert_info(fl, "alpha").sha256 != _sha(old)
    assert rig.dispatcher.dispatch_once() is True
    [obs_file] = list(tmp_path.rglob(nr.OBSERVATION))
    stored = json.loads(obs_file.read_text())
    assert stored["cert_pem"].encode() == old
    marker = nr.read_marker(obs_file.parent)
    assert marker is not None and marker.node_cert_sha256 == _sha(old)
    put = rig.puts[0]
    v = verify_observation(stored["header"], old, job_id=rig.job.job_id,
                           claim_id=marker.claim_id, node_id="alpha",
                           input_sha256=cold.SAMPLE_SHA,
                           output_tar_sha256=hashlib.sha256(put["tar_bytes"]).hexdigest())
    assert isinstance(v, VerifiedObservation), v


def test_the_node_names_the_cert_matching_its_signing_key(tmp_path, fleet):  # noqa: F811
    s = HttpJobStore("http://cp", cert_path=fleet / "node-alpha.crt", env_only=False)
    key, sha = s.signing_identity()
    assert key == s.node_key_pem()
    assert sha == _sha((fleet / "node-alpha.crt").read_bytes())
    # a torn pair (key does not match the cert) names no cert at all
    other = tmp_path / "o"
    pki.ensure_ca(other).issue_node("x", wg_pubkey="G" * 42 + "H=").write(other, "node-x")
    s2 = HttpJobStore("http://cp", cert_path=fleet / "node-alpha.crt",
                      key_path=other / "node-x.key", env_only=False)
    assert s2.signing_identity()[1] is None


# -- renewal is checked often while a CSR is queued ------------------------------------------
@pytest.mark.parametrize("state,expect", [("queued", 3), ("waiting", 3), ("fresh", 1)])
def test_upkeep_rechecks_renewal_often_while_pending(state, expect):
    from blastbox.host.pull_node import RENEW_PENDING_EVERY_S, PullNodeLoop

    now = [1000.0]
    calls: list[float] = []

    def renew():
        calls.append(now[0])
        return state

    loop = PullNodeLoop(SimpleNamespace(_engines={}), SimpleNamespace(),  # type: ignore[arg-type]
                        SimpleNamespace(renew_if_due=renew), clock=lambda: now[0])
    for _ in range(3):
        loop._maybe_renew()
        now[0] += RENEW_PENDING_EVERY_S + 1
    assert RENEW_PENDING_EVERY_S < 3600
    assert len(calls) == expect
