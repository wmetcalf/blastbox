"""Task 12: the node-finalizer stamps node_org, node_anchor_sha256, the verified node_observed
block and the signer cert into receipts -- only behind BLASTBOX_RECEIPT_EMIT_PULL_FIELDS.

Flag OFF, every receipt path (dispatcher cold, dispatcher warm, finalizer) signs exactly the
bytes it signed before this change (golden documents captured from the pre-change code). Flag
ON, a finalizer receipt verifies with anchors alone (``verify_receipt(keys=[], anchors=...)``).
"""
from __future__ import annotations

import base64
import datetime
import hashlib
import json
import logging
import os
import subprocess
import time

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from blastbox.client.verify import verify_receipt
from blastbox.host import attest, pki
from blastbox.host import node_results as nr
from blastbox.host.blobs.local import LocalBlobStore
from blastbox.host.jobs.base import Job, JobStatus
from blastbox.host.jobs.memory import InMemoryJobStore
from blastbox.host.node_finalizer import NodeFinalizer
from blastbox.host.node_observation import observation_doc, sign_observation
from blastbox.limits import Limits
from blastbox.receipt_signer import ReceiptAnchors

SAMPLE = b"sample-bytes"
SHA = hashlib.sha256(SAMPLE).hexdigest()
TAR_SHA = hashlib.sha256(b"the uploaded tar").hexdigest()
NOW = 1_764_000_000_000
ORG = "acme"
FLAG = "BLASTBOX_RECEIPT_EMIT_PULL_FIELDS"
CERT_ENV = "BLASTBOX_ATTEST_CERT"
NET = {"net_policy_effective": "none", "net_exit": "none"}


@pytest.fixture(autouse=True)
def _env(tmp_path, monkeypatch):
    for k in list(os.environ):
        if k.startswith("BLASTBOX_NETPOLICY_") or k in (
                "BLASTBOX_ATTEST_KEY", "BLASTBOX_PKI_DIR", "BLASTBOX_ALLOW_NETPOLICY_OVERRIDE",
                FLAG, CERT_ENV):
            monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("BLASTBOX_NODE_RESULTS_DIR", str(tmp_path / "results"))
    monkeypatch.setenv("BLASTBOX_HOST_ID", "fin-host")
    attest._SIGNER_CERT_CACHE.clear()
    attest._SIGNER_CERT_LOGGED.clear()


@pytest.fixture(scope="module")
def ca(tmp_path_factory):
    return pki.ensure_ca(tmp_path_factory.mktemp("pki"))


@pytest.fixture(scope="module")
def node(ca):
    return ca.issue_node("alpha", grants=pki.NodeGrants(engines=("clamav",)))


def _der(pem: bytes) -> bytes:
    return x509.load_pem_x509_certificate(pem).public_bytes(serialization.Encoding.DER)


def _anchor_sha(ca) -> str:
    return hashlib.sha256(_der(ca.cert_pem)).hexdigest()


def _fixed_key() -> attest.AttestKey:
    return attest.AttestKey(ec.derive_private_key(0x5EED_1234_ABCD, ec.SECP256R1()))


def _signer_cert(tmp_path, ca, key: attest.AttestKey, name="signer.crt") -> str:
    pem = ca.issue_receipt_signer(key.public_key_pem.encode())
    tmp_path.mkdir(parents=True, exist_ok=True)
    p = tmp_path / name
    p.write_bytes(pem)
    return str(p)


def envelope(sha=SHA):
    return {"engine": "clamav", "status": "ok", "input_sha256": sha,
            "detected": {"label": "bin", "mime": "application/octet-stream",
                         "confidence": 0.9, "source": "magika"},
            "artifacts": [], "warnings": [],
            "payload": {"_type": "extracted_text", "text": "hi", "char_count": 2}}


def build(tmp_path, key):
    store = InMemoryJobStore()
    store.create(Job(job_id="job-1", engine="clamav", filename="s.bin", status=JobStatus.QUEUED,
                     created_at=time.time(), input_sha256=SHA))
    job = store.claim_next()
    assert job is not None
    blobs = LocalBlobStore(tmp_path / "jobs", blob_root=tmp_path / "blobs")
    fin = NodeFinalizer(job_store=store, blob_store=blobs, limits=Limits(),
                        job_root=tmp_path / "jobs", attest_key=key)
    return store, job, fin


def spool(tmp_path, job, node, ca, *, observe=True, header=None, tar_sha256=TAR_SHA,
          obs_tar_sha256=TAR_SHA, started=NOW - 5000, finished=NOW - 10, org=ORG,
          anchor=None, cert_sha256=None):
    d = nr.spool_dir(nr.results_root(tmp_path / "jobs"), job.job_id, job.claim_id)
    (d / "out").mkdir(parents=True)
    (d / "out" / "metadata.json").write_bytes(json.dumps(envelope()).encode())
    if observe:
        if header is None:
            header = sign_observation(node.key_pem, observation_doc(
                job_id=job.job_id, claim_id=job.claim_id, node_id="alpha", input_sha256=SHA,
                output_tar_sha256=obs_tar_sha256, sandbox="nsjail", worker_runtime="nsjail",
                started_at_ms=started, finished_at_ms=finished, net=NET))
        nr.write_observation(d, header, node.cert_pem)
    nr.write_marker(d, nr.UploadMarker(
        job_id=job.job_id, claim_id=job.claim_id, node_id="alpha",
        node_cert_sha256=cert_sha256 or hashlib.sha256(_der(node.cert_pem)).hexdigest(),
        worker_runtime="nsjail", received_at=time.time(), started_at_ms=started,
        finished_at_ms=finished, tar_sha256=tar_sha256, node_org=org,
        node_anchor_sha256=_anchor_sha(ca) if anchor is None else anchor))
    return d


def receipt_bytes(tmp_path, jid="job-1") -> bytes:
    return (tmp_path / "blobs" / "results" / jid / attest.RECEIPT_NAME).read_bytes()


def metadata_bytes(tmp_path, jid="job-1") -> bytes:
    return (tmp_path / "blobs" / "results" / jid / "metadata.json").read_bytes()


def _finalise(tmp_path, ca, node, key, monkeypatch, *, flag, cert=True, **spool_kw):
    if flag:
        monkeypatch.setenv(FLAG, "1")
    if cert:
        monkeypatch.setenv(CERT_ENV, _signer_cert(tmp_path, ca, key))
    store, job, fin = build(tmp_path, key)
    spool(tmp_path, job, node, ca, **spool_kw)
    assert fin.run_once() == 1
    assert store.get("job-1").status == JobStatus.DONE
    return json.loads(receipt_bytes(tmp_path))


# ---------------------------------------------------------------------------
# Flag OFF: byte-identical on every path
# ---------------------------------------------------------------------------

#: canonical(attestation) of each path, captured from the code BEFORE this change, under a
#: fixed clock (NOW), a fixed key and a fixed host id.
GOLDEN = {
    "finalizer": (
        '{"alg":"ES256","engine":"clamav","executor":"local","finished_at_ms":1763999999990,"'
        'host":"fin-host","input_sha256":"2acaaedc811f129ef98fad1e21ac5519b15cbe7f1f5930fedfc'
        'abfb1c2b55e27","issued_at_ms":1764000000000,"job_id":"job-1","key_id":"5987d8fa88bfa'
        '0d1","metadata_sha256":"1a07997ac24e77bd8f937199258490ad58704e44d3d6102ca531cf399c9a'
        'ed6b","node_cert_sha256":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccc'
        'cccccc","node_id":"alpha","started_at_ms":1763999995000,"status":"done","v":1,"worke'
        'r_runtime":"nsjail","worker_tier":"node-agent"}'),
    "cold": (
        '{"alg":"ES256","engine":"test-engine","executor":"local","finished_at_ms":1764000000'
        '000,"host":"fin-host","input_sha256":"2f293f67aa33f2ce247b28d6fb2fef2623cfde731f96b3'
        'd7f84ae74e9e192bdd","issued_at_ms":1764000000000,"job_id":"golden-cold","key_id":"59'
        '87d8fa88bfa0d1","metadata_sha256":"a3eb2734e1dd862a746ea5eccc2619e0072f0b8e66eb06a3d'
        '5058af672019c9d","net_exit":"none","net_filters":{"block_internal":false,"egress_por'
        'ts":[]},"net_policy_effective":"none","started_at_ms":1764000000000,"status":"done",'
        '"v":1,"worker_runtime":"runc","worker_tier":null}'),
    "warm": (
        '{"alg":"ES256","engine":"test-engine","executor":"local","finished_at_ms":1764000000'
        '000,"host":"fin-host","input_sha256":"2f293f67aa33f2ce247b28d6fb2fef2623cfde731f96b3'
        'd7f84ae74e9e192bdd","issued_at_ms":1764000000000,"job_id":"golden-warm","key_id":"59'
        '87d8fa88bfa0d1","metadata_sha256":"58d85b10b6a6b3c7565efcad6595b57c453effa93119c3003'
        'd763bd96a3d1659","net_exit":"none","net_filters":{"block_internal":false,"egress_por'
        'ts":[]},"net_policy_effective":"none","started_at_ms":1764000000000,"status":"done",'
        '"v":1,"worker_runtime":"warm","worker_tier":"gvisor"}'),
}


def _cold_doc(tmp_path) -> dict:
    from tests.host.test_attest_dispatch import _dispatcher, _queue, _runner

    store = InMemoryJobStore()
    job = _queue(tmp_path, store, job_id="golden-cold")
    d = _dispatcher(tmp_path, store, attest_key=_fixed_key(), runner=_runner(tmp_path, job))
    assert d.dispatch_once() is True
    assert store.get(job.job_id).status == JobStatus.DONE
    return json.loads(receipt_bytes(tmp_path, job.job_id))["attestation"]


def _warm_doc(tmp_path) -> dict:
    from blastbox.host.dispatch import Dispatcher
    from tests.host.test_attest_dispatch import _INPUT_SHA, _blobs, _limits, _queue
    from tests.host.test_dispatch import _ENGINE_NAME
    from tests.host.test_dispatch_warm import FakeWarmPool, _make_slot, _start_fake_worker
    from tests.host.test_dispatch_warm import _engine_spec as _warm_engine
    from tests.host.test_dispatch_warm import _fake_runtime as _warm_runtime
    from tests.host.test_dispatch_warm import _make_valid_output_dir as _warm_out

    store = InMemoryJobStore()
    job = _queue(tmp_path, store, job_id="golden-warm", net_policy="undeclared")
    slot = _make_slot(tmp_path, "slot-golden")
    _start_fake_worker(slot, output_fn=lambda o: _warm_out(o, input_sha256=_INPUT_SHA))
    d = Dispatcher(
        job_store=store, engines={_ENGINE_NAME: _warm_engine()}, limits=_limits(),
        job_root=tmp_path / "jobs", runtime_selector=_warm_runtime,
        subprocess_runner=lambda *a, **kw: subprocess.CompletedProcess(a[0], 0, "", ""),
        worker_timeout_s=10, pool=FakeWarmPool(slot), tier="gvisor",
        warm_claim_timeout_s=0.5, warm_requeue_backoff_s=0.0, blob_store=_blobs(tmp_path),
        attest_key=_fixed_key(),
    )
    assert d.dispatch_once() is True
    assert store.get(job.job_id).status == JobStatus.DONE
    return json.loads(receipt_bytes(tmp_path, job.job_id))["attestation"]


def _flag_off_docs(tmp_path, ca, node, monkeypatch) -> dict[str, dict]:
    """Every path under flag OFF, with every new input present: a valid signer cert for the
    attest key, a verified observation, and a marker carrying org/anchor/tar hash."""
    monkeypatch.setattr(attest, "now_ms", lambda: NOW)
    key = _fixed_key()
    monkeypatch.setenv(CERT_ENV, _signer_cert(tmp_path, ca, key))
    docs = {}
    store, job, fin = build(tmp_path / "fin", key)
    # The node cert is minted per session: pin the hash the marker carries.
    spool(tmp_path / "fin", job, node, ca, cert_sha256="c" * 64)
    assert fin.run_once() == 1
    docs["finalizer"] = json.loads(receipt_bytes(tmp_path / "fin"))["attestation"]
    docs["cold"] = _cold_doc(tmp_path / "cold")
    docs["warm"] = _warm_doc(tmp_path / "warm")
    return docs


@pytest.mark.parametrize("flag", [None, "", "0", "false", "no", "off", "garbage"])
def test_flag_off_receipt_byte_identical(tmp_path, ca, node, monkeypatch, flag):
    if flag is not None:
        monkeypatch.setenv(FLAG, flag)
    docs = _flag_off_docs(tmp_path, ca, node, monkeypatch)
    for path, doc in docs.items():
        assert attest.canonical(doc).decode() == GOLDEN[path], path


#: The v1 _check_doc field set as it was before node_org/node_anchor_sha256/node_observed/
#: signer_cert were accepted (vendored: a verifier still running that release).
_V1_REQUIRED = {"v", "alg", "key_id", "host", "job_id", "engine", "status", "executor",
                "input_sha256", "metadata_sha256", "worker_runtime", "worker_tier",
                "started_at_ms", "finished_at_ms", "issued_at_ms"}
_V1_ALLOWED = _V1_REQUIRED | {"net_policy_effective", "net_exit", "net_downgraded",
                              "net_inspect", "net_filters", "net_up", "node_id",
                              "node_cert_sha256", "confinement"}


def _pre_change_check_doc(doc: dict) -> None:
    unknown = set(doc) - _V1_ALLOWED
    assert not unknown, f"a pre-change verifier refuses unknown field(s) {sorted(unknown)}"
    assert _V1_REQUIRED <= set(doc)


def test_flag_off_receipt_passes_pre_change_check_doc(tmp_path, ca, node, monkeypatch):
    for doc in _flag_off_docs(tmp_path, ca, node, monkeypatch).values():
        _pre_change_check_doc(doc)


# ---------------------------------------------------------------------------
# Flag ON
# ---------------------------------------------------------------------------


def test_flag_on_receipt_verifies_with_anchor_only(tmp_path, ca, node, monkeypatch):
    key = attest.load_or_create_key(tmp_path / "keys" / "a.key")
    body = _finalise(tmp_path, ca, node, key, monkeypatch, flag=True)
    doc = body["attestation"]
    assert doc["worker_tier"] == "node-agent"
    assert base64.b64decode(doc["signer_cert"]) == _der(
        (tmp_path / "signer.crt").read_bytes())
    got = verify_receipt(receipt_bytes(tmp_path), keys=[],
                         anchors=ReceiptAnchors.from_pems(ca.cert_pem),
                         expect_job_id="job-1", expect_input_sha256=SHA,
                         metadata_bytes=metadata_bytes(tmp_path))
    assert got.node_org == ORG
    assert got.node_anchor_sha256 == _anchor_sha(ca)
    assert got.signer_anchor_sha256 == _anchor_sha(ca)
    assert got.node_observed is not None and got.node_observation_dropped is None
    assert got.node_observed.network is not None
    assert got.node_observed.network.policy_effective == "none"
    assert got.node_observed.sandbox == "nsjail"
    assert doc["node_observed"]["v"] == 2
    assert set(doc["node_observed"]) == {"sha256", "v", "sandbox", "worker_runtime",
                                         "started_at_ms", "finished_at_ms", "net"}


def test_tampered_observation_dropped_job_done(tmp_path, ca, node, monkeypatch):
    key = attest.load_or_create_key(tmp_path / "keys" / "a.key")
    good = sign_observation(node.key_pem, observation_doc(
        job_id="job-1", claim_id="x", node_id="alpha", input_sha256=SHA,
        output_tar_sha256=TAR_SHA, sandbox="nsjail", worker_runtime="nsjail",
        started_at_ms=1, finished_at_ms=2, net=None))
    payload, sig = good.split(".")
    doc = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    doc["sandbox"] = "none"         # re-encoded under the node's signature over other bytes
    forged = base64.urlsafe_b64encode(attest.canonical(doc)).rstrip(b"=").decode() + "." + sig
    body = _finalise(tmp_path, ca, node, key, monkeypatch, flag=True, header=forged)
    assert body["attestation"]["node_observed"] == {"dropped": "bad_signature"}
    got = verify_receipt(receipt_bytes(tmp_path), keys=[],
                         anchors=ReceiptAnchors.from_pems(ca.cert_pem), expect_job_id="job-1")
    assert got.node_observed is None and got.node_observation_dropped == "bad_signature"


def test_tar_mismatch_is_unbound(tmp_path, ca, node, monkeypatch):
    key = attest.load_or_create_key(tmp_path / "keys" / "a.key")
    body = _finalise(tmp_path, ca, node, key, monkeypatch, flag=True,
                     obs_tar_sha256="e" * 64)
    assert body["attestation"]["node_observed"] == {"dropped": "unbound"}


def test_observation_without_marker_tar_hash_is_unbound(tmp_path, ca, node, monkeypatch):
    key = attest.load_or_create_key(tmp_path / "keys" / "a.key")
    body = _finalise(tmp_path, ca, node, key, monkeypatch, flag=True, tar_sha256=None)
    assert body["attestation"]["node_observed"] == {"dropped": "unbound"}


def test_over_cap_observation_is_malformed(tmp_path, ca, node, monkeypatch):
    """The ingress stores a null header for one over its size cap."""
    key = attest.load_or_create_key(tmp_path / "keys" / "a.key")
    monkeypatch.setenv(FLAG, "1")
    monkeypatch.setenv(CERT_ENV, _signer_cert(tmp_path, ca, key))
    store, job, fin = build(tmp_path, key)
    d = spool(tmp_path, job, node, ca, observe=False)
    nr.write_observation(d, None, node.cert_pem)
    assert fin.run_once() == 1
    assert store.get("job-1").status == JobStatus.DONE
    doc = json.loads(receipt_bytes(tmp_path))["attestation"]
    assert doc["node_observed"] == {"dropped": "malformed"}


def test_no_observation_no_block(tmp_path, ca, node, monkeypatch):
    key = attest.load_or_create_key(tmp_path / "keys" / "a.key")
    body = _finalise(tmp_path, ca, node, key, monkeypatch, flag=True, observe=False)
    doc = body["attestation"]
    assert "node_observed" not in doc
    assert doc["node_org"] == ORG and doc["node_anchor_sha256"] == _anchor_sha(ca)


@pytest.mark.parametrize("org,anchor", [(None, "valid"), (ORG, None), ("Not A Slug", "valid"),
                                        (ORG, "zz")])
def test_missing_or_bad_org_anchor_omits_both(tmp_path, ca, node, monkeypatch, org, anchor):
    """Both or neither, and only in a shape the verifier accepts: never an unverifiable
    receipt."""
    key = attest.load_or_create_key(tmp_path / "keys" / "a.key")
    monkeypatch.setenv(FLAG, "1")
    monkeypatch.setenv(CERT_ENV, _signer_cert(tmp_path, ca, key))
    store, job, fin = build(tmp_path, key)
    d = spool(tmp_path, job, node, ca, org=org)
    marker = nr.read_marker(d)
    assert marker is not None
    marker.node_anchor_sha256 = _anchor_sha(ca) if anchor == "valid" else anchor
    nr.write_marker(d, marker)
    assert fin.run_once() == 1
    assert store.get("job-1").status == JobStatus.DONE
    doc = json.loads(receipt_bytes(tmp_path))["attestation"]
    assert "node_org" not in doc and "node_anchor_sha256" not in doc
    verify_receipt(receipt_bytes(tmp_path), keys=[],
                   anchors=ReceiptAnchors.from_pems(ca.cert_pem), expect_job_id="job-1")


def _assert_no_cert_in_log(caplog, pem: bytes) -> None:
    text = caplog.text
    assert "BEGIN CERTIFICATE" not in text
    assert base64.b64encode(_der(pem)).decode()[:40] not in text


def test_signer_cert_for_other_key_not_embedded(tmp_path, ca, node, monkeypatch, caplog):
    key = attest.load_or_create_key(tmp_path / "keys" / "a.key")
    other = attest.load_or_create_key(tmp_path / "keys" / "other.key")
    monkeypatch.setenv(CERT_ENV, _signer_cert(tmp_path, ca, other, "other.crt"))
    caplog.set_level(logging.ERROR, logger="blastbox.host.attest")
    body = _finalise(tmp_path, ca, node, key, monkeypatch, flag=True, cert=False)
    doc = body["attestation"]
    assert "signer_cert" not in doc
    assert "does not match" in caplog.text
    _assert_no_cert_in_log(caplog, (tmp_path / "other.crt").read_bytes())
    # Still verifies under a pinned key (legacy pins keep working).
    got = verify_receipt(receipt_bytes(tmp_path), keys=[attest.VerifyKey.parse(
        key.public_key_pem.encode(), "pin")], expect_job_id="job-1")
    assert got.node_org == ORG


def test_signer_cert_expired_not_embedded(tmp_path, ca, node, monkeypatch, caplog):
    key = attest.load_or_create_key(tmp_path / "keys" / "a.key")
    monkeypatch.setenv(CERT_ENV, _signer_cert(tmp_path, ca, key))
    eight_days = int(datetime.timedelta(days=8).total_seconds() * 1000)
    later = attest.now_ms() + eight_days
    monkeypatch.setattr(attest, "now_ms", lambda: later)
    caplog.set_level(logging.ERROR, logger="blastbox.host.attest")
    monkeypatch.setenv(FLAG, "1")
    store, job, fin = build(tmp_path, key)
    spool(tmp_path, job, node, ca, started=later - 5000, finished=later - 10)
    assert fin.run_once() == 1
    assert store.get("job-1").status == JobStatus.DONE
    doc = json.loads(receipt_bytes(tmp_path))["attestation"]
    assert "signer_cert" not in doc
    assert "not valid now" in caplog.text
    _assert_no_cert_in_log(caplog, (tmp_path / "signer.crt").read_bytes())


# ---------------------------------------------------------------------------
# Units: the flag, the cert loader, the dispatcher
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("value,want", [
    (None, False), ("", False), ("0", False), ("off", False), ("nope", False),
    ("1", True), ("true", True), ("YES", True), (" on ", True)])
def test_emit_pull_fields_parsing(value, want):
    env = {} if value is None else {FLAG: value}
    assert attest.emit_pull_fields(env) is want


def test_load_signer_cert_rereads_on_mtime_change(tmp_path, ca):
    key = attest.load_or_create_key(tmp_path / "keys" / "a.key")
    other = attest.load_or_create_key(tmp_path / "keys" / "b.key")
    path = _signer_cert(tmp_path, ca, key)
    env = {CERT_ENV: path}
    first = attest.load_signer_cert(key, env)
    assert first == _der((tmp_path / "signer.crt").read_bytes())
    # Replaced by a cert for another key: the next load sees it (mtime moved).
    (tmp_path / "signer.crt").write_bytes(ca.issue_receipt_signer(other.public_key_pem.encode()))
    st = os.stat(path)
    os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000_000))
    assert attest.load_signer_cert(key, env) is None
    assert attest.load_signer_cert(other, env) == _der((tmp_path / "signer.crt").read_bytes())


@pytest.mark.parametrize("content", [b"", b"not a pem", None])
def test_load_signer_cert_unusable_file_is_none(tmp_path, content, caplog):
    key = attest.load_or_create_key(tmp_path / "keys" / "a.key")
    path = tmp_path / "signer.crt"
    if content is not None:
        path.write_bytes(content)
    caplog.set_level(logging.ERROR, logger="blastbox.host.attest")
    assert attest.load_signer_cert(key, {CERT_ENV: str(path)}) is None
    assert caplog.text


def test_load_signer_cert_unset_is_none_and_quiet(tmp_path, caplog):
    key = attest.load_or_create_key(tmp_path / "keys" / "a.key")
    caplog.set_level(logging.ERROR, logger="blastbox.host.attest")
    assert attest.load_signer_cert(key, {}) is None
    assert not caplog.text


def test_dispatcher_cold_flag_on_embeds_signer_cert(tmp_path, ca, monkeypatch):
    from tests.host.test_attest_dispatch import _dispatcher, _queue, _runner

    key = attest.load_or_create_key(tmp_path / "keys" / "a.key")
    monkeypatch.setenv(FLAG, "true")
    monkeypatch.setenv(CERT_ENV, _signer_cert(tmp_path, ca, key))
    store = InMemoryJobStore()
    job = _queue(tmp_path, store)
    d = _dispatcher(tmp_path, store, attest_key=key, runner=_runner(tmp_path, job))
    assert d.dispatch_once() is True
    got = verify_receipt(receipt_bytes(tmp_path, job.job_id), keys=[],
                         anchors=ReceiptAnchors.from_pems(ca.cert_pem),
                         expect_job_id=job.job_id)
    assert got.signer_anchor_sha256 == _anchor_sha(ca)
    assert "node_org" not in got.signed and "node_observed" not in got.signed


def test_seal_drops_a_cert_not_valid_at_issue_time(tmp_path, ca, monkeypatch):
    """The receipt's issued_at_ms is what a verifier judges the cert at: a cert that expired
    between load and seal is not embedded."""
    key = attest.load_or_create_key(tmp_path / "keys" / "a.key")
    der = _der(ca.issue_receipt_signer(key.public_key_pem.encode(), days=1))
    out = tmp_path / "out"
    out.mkdir()
    (out / "metadata.json").write_bytes(b"{}")
    two_days = int(datetime.timedelta(days=2).total_seconds() * 1000)
    later = attest.now_ms() + two_days
    monkeypatch.setattr(attest, "now_ms", lambda: later)
    obs = attest.RunObservation(job_id="j", engine="e", input_sha256=SHA, worker_runtime=None,
                                worker_tier=None, started_at_ms=1, finished_at_ms=2)
    body = attest.seal_receipt(out, key=key, observation=obs, signer_cert_der=der)
    assert body is not None and "signer_cert" not in body["attestation"]


# ---------------------------------------------------------------------------
# Review fixes: VM tier, observation binding, EKU, renewal, pinned-key verify
# ---------------------------------------------------------------------------

GOLDEN_VM = (
    '{"alg":"ES256","engine":"authenticode","executor":"local","finished_at_ms":176400000'
    '0000,"host":"fin-host","input_sha256":"80ee0afeab3aff35845dfc4fe4329209dc5cb02e102ed'
    'e488713f546412108eb","issued_at_ms":1764000000000,"job_id":"golden-vm","key_id":"598'
    '7d8fa88bfa0d1","metadata_sha256":"d884a79b91f3ef2cbdeea879081edd3424a8f347f3eb7ed6f2'
    'cbd7662268683d","started_at_ms":1764000000000,"status":"done","v":1,"worker_runtime"'
    ':"warm","worker_tier":"libvirt-vm"}')


def _vm_doc(tmp_path, key) -> tuple[dict, bytes]:
    from blastbox.host.runtime.vm_dispatch import VmJobDispatcher

    store = InMemoryJobStore()
    job = Job.new(engine="authenticode", filename="evil.dll")
    job.job_id = "golden-vm"
    root = tmp_path / "jobs" / job.job_id
    (root / "input").mkdir(parents=True)
    (root / "input" / "evil.dll").write_bytes(b"MZ-real-bytes")
    job.result_dir = str(root)
    store.create(job)
    d = VmJobDispatcher(store, str(tmp_path / "jobs"), lambda p: ({"verdict": "ok"}, True),
                        worker_tier="libvirt-vm",
                        blob_store=LocalBlobStore(tmp_path / "jobs",
                                                  blob_root=tmp_path / "blobs"),
                        attest_key=key)
    d._process(store.claim_next())
    assert store.get(job.job_id).status is JobStatus.DONE
    raw = receipt_bytes(tmp_path, job.job_id)
    return json.loads(raw)["attestation"], raw


@pytest.mark.parametrize("flag", [None, "0", "garbage"])
def test_vm_flag_off_receipt_byte_identical(tmp_path, ca, monkeypatch, flag):
    if flag is not None:
        monkeypatch.setenv(FLAG, flag)
    monkeypatch.setattr(attest, "now_ms", lambda: NOW)
    key = _fixed_key()
    monkeypatch.setenv(CERT_ENV, _signer_cert(tmp_path, ca, key))
    doc, _ = _vm_doc(tmp_path, key)
    assert attest.canonical(doc).decode() == GOLDEN_VM
    _pre_change_check_doc(doc)


def test_vm_flag_on_receipt_verifies_with_anchor_only(tmp_path, ca, monkeypatch):
    key = attest.load_or_create_key(tmp_path / "keys" / "a.key")
    monkeypatch.setenv(FLAG, "1")
    monkeypatch.setenv(CERT_ENV, _signer_cert(tmp_path, ca, key))
    doc, raw = _vm_doc(tmp_path, key)
    got = verify_receipt(raw, keys=[], anchors=ReceiptAnchors.from_pems(ca.cert_pem),
                         expect_job_id="golden-vm")
    assert got.signer_anchor_sha256 == _anchor_sha(ca)
    assert got.worker_tier == "libvirt-vm"


@pytest.mark.parametrize("tar", ["", "E" * 64, "e" * 63, "zz"])
def test_malformed_marker_tar_hash_is_unbound(tmp_path, ca, node, monkeypatch, tar):
    key = attest.load_or_create_key(tmp_path / "keys" / "a.key")
    body = _finalise(tmp_path, ca, node, key, monkeypatch, flag=True, tar_sha256=tar,
                     obs_tar_sha256=tar)
    assert body["attestation"]["node_observed"] == {"dropped": "unbound"}


def test_stored_cert_not_the_markers_cert_is_bad_signature(tmp_path, ca, node, monkeypatch):
    """The observation must verify under the cert whose hash the receipt signs."""
    key = attest.load_or_create_key(tmp_path / "keys" / "a.key")
    body = _finalise(tmp_path, ca, node, key, monkeypatch, flag=True, cert_sha256="d" * 64)
    assert body["attestation"]["node_observed"] == {"dropped": "bad_signature"}


@pytest.mark.parametrize("field,value", [("input_sha256", "f" * 64), ("claim_id", "other"),
                                         ("node_id", "beta")])
def test_bound_field_mismatch_is_unbound(tmp_path, ca, node, monkeypatch, field, value):
    key = attest.load_or_create_key(tmp_path / "keys" / "a.key")
    monkeypatch.setenv(FLAG, "1")
    monkeypatch.setenv(CERT_ENV, _signer_cert(tmp_path, ca, key))
    store, job, fin = build(tmp_path, key)
    kw = dict(job_id=job.job_id, claim_id=job.claim_id, node_id="alpha", input_sha256=SHA,
              output_tar_sha256=TAR_SHA, sandbox="nsjail", worker_runtime="nsjail",
              started_at_ms=NOW - 5000, finished_at_ms=NOW - 10, net=NET)
    kw[field] = value
    spool(tmp_path, job, node, ca, header=sign_observation(node.key_pem, observation_doc(**kw)))
    assert fin.run_once() == 1
    assert store.get("job-1").status == JobStatus.DONE
    doc = json.loads(receipt_bytes(tmp_path))["attestation"]
    assert doc["node_observed"] == {"dropped": "unbound"}


def test_receipt_with_signer_cert_verifies_under_pinned_key(tmp_path, ca, node, monkeypatch):
    key = attest.load_or_create_key(tmp_path / "keys" / "a.key")
    body = _finalise(tmp_path, ca, node, key, monkeypatch, flag=True)
    assert "signer_cert" in body["attestation"]
    got = verify_receipt(receipt_bytes(tmp_path), keys=[attest.VerifyKey.parse(
        key.public_key_pem.encode(), "pin")], expect_job_id="job-1")
    assert got.signer_cert == body["attestation"]["signer_cert"]
    assert got.signer_anchor_sha256 is None        # pinned path: the cert is shape-checked only


def _bump_mtime(path) -> None:
    st = os.stat(path)
    os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000_000))


def test_running_dispatcher_picks_up_a_renewed_cert(tmp_path, ca, monkeypatch):
    from tests.host.test_attest_dispatch import _dispatcher, _queue, _runner

    key = attest.load_or_create_key(tmp_path / "keys" / "a.key")
    other = attest.load_or_create_key(tmp_path / "keys" / "b.key")
    monkeypatch.setenv(FLAG, "1")
    path = _signer_cert(tmp_path, ca, other)          # wrong key at startup: nothing embedded
    monkeypatch.setenv(CERT_ENV, path)
    store = InMemoryJobStore()
    job1 = _queue(tmp_path, store, job_id="renew-1")
    d = _dispatcher(tmp_path, store, attest_key=key, runner=_runner(tmp_path, job1))
    assert d.dispatch_once() is True
    assert "signer_cert" not in json.loads(receipt_bytes(tmp_path, "renew-1"))["attestation"]
    renewed = ca.issue_receipt_signer(key.public_key_pem.encode())
    (tmp_path / "signer.crt").write_bytes(renewed)
    _bump_mtime(path)
    job2 = _queue(tmp_path, store, job_id="renew-2")
    d._subprocess_runner = _runner(tmp_path, job2)
    assert d.dispatch_once() is True
    doc = json.loads(receipt_bytes(tmp_path, "renew-2"))["attestation"]
    assert base64.b64decode(doc["signer_cert"]) == _der(renewed)


def _cert_with_eku(ca, key: attest.AttestKey, eku, *, critical=True) -> bytes:
    from cryptography.hazmat.primitives import hashes
    from cryptography.x509.oid import NameOID

    now = datetime.datetime.now(datetime.timezone.utc)
    b = (x509.CertificateBuilder()
         .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "s")]))
         .issuer_name(x509.load_pem_x509_certificate(ca.cert_pem).subject)
         .public_key(key.private_key.public_key())
         .serial_number(x509.random_serial_number())
         .not_valid_before(now - datetime.timedelta(minutes=5))
         .not_valid_after(now + datetime.timedelta(days=1))
         .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True))
    if eku is not None:
        b = b.add_extension(x509.ExtendedKeyUsage(eku), critical=critical)
    ca_key = serialization.load_pem_private_key(ca.key_pem, password=None)
    return b.sign(ca_key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM)


@pytest.mark.parametrize("case", ["none", "non_critical", "extra", "server"])
def test_load_signer_cert_requires_exactly_the_receipt_signer_eku(tmp_path, ca, caplog, case):
    from cryptography.x509.oid import ExtendedKeyUsageOID

    from blastbox.receipt_signer import OID_RECEIPT_SIGNER

    key = attest.load_or_create_key(tmp_path / "keys" / "a.key")
    eku, crit = {"none": (None, True), "non_critical": ([OID_RECEIPT_SIGNER], False),
                 "extra": ([OID_RECEIPT_SIGNER, ExtendedKeyUsageOID.SERVER_AUTH], True),
                 "server": ([ExtendedKeyUsageOID.SERVER_AUTH], True)}[case]
    pem = _cert_with_eku(ca, key, eku, critical=crit)
    p = tmp_path / "signer.crt"
    p.write_bytes(pem)
    caplog.set_level(logging.ERROR, logger="blastbox.host.attest")
    assert attest.load_signer_cert(key, {CERT_ENV: str(p)}) is None
    assert "EKU" in caplog.text
    _assert_no_cert_in_log(caplog, pem)
