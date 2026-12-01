"""The pre-GO network budget end to end on a CERT NODE that claims through the control plane.

A cert node is a PULL node (its store is an HttpJobStore), and a pull node sends only the two
write shapes a finalizer-only ingress takes -- release and fail -- so the pre-GO counters
(net_setup_attempts / net_refused) never ride its writes. The node remembers them itself
(`Dispatcher._pull_net_budget`): the cap still fires on the 4th failure, the row's counters
stay as the server had them, and fleet-wide the ingress's release cap bounds the job.
"""
from __future__ import annotations

import time

from fastapi import FastAPI
from fastapi.testclient import TestClient

from blastbox.host import node_auth, pki
from blastbox.host.ingress.node_claim import register_node_claim_routes
from blastbox.host.jobs.base import Job, JobStatus
from blastbox.host.jobs.http_store import HttpJobStore
from blastbox.host.jobs.memory import InMemoryJobStore
from blastbox.host.runtime.fc_guest_net import GuestNetworkRefused

from .test_dispatch_warm import (_ENGINE_NAME, FakeWarmPool, _FakeVsockRuntime,
                                 _make_dispatcher_with_pool, _make_slot)

WG = "A" * 42 + "B="


def test_the_cap_fires_on_a_cert_node_through_the_claim_route(tmp_path, monkeypatch):
    monkeypatch.delenv(node_auth.SECRET_FILE_ENV, raising=False)
    monkeypatch.setenv("BLASTBOX_NETPOLICY_MAILTOR", "exit=tor,fc_uplink=mailtor")
    monkeypatch.setenv("BLASTBOX_ALLOW_NETPOLICY_OVERRIDE", "1")
    d = tmp_path / "pki"
    ca = pki.ensure_ca(d)
    crt, _key = ca.issue_node("n", wg_pubkey=WG, grants=pki.NodeGrants(
        engines=(_ENGINE_NAME,), tiers=("tor",))).write(d, "node-n")
    monkeypatch.setenv("BLASTBOX_PKI_DIR", str(d))
    monkeypatch.setenv("BLASTBOX_NODE_CERT", str(crt))          # a cert node: grants gate on

    server = InMemoryJobStore()
    app = FastAPI()
    assert register_node_claim_routes(app, job_store=server, pki_dir=d)
    c = TestClient(app)
    writes: list[dict] = []

    def transport(method, path, *, json=None, params=None, headers=None):
        if method == "POST" and path.startswith("/v1/nodes/jobs/") and json:
            writes.append(dict((json or {}).get("fields") or {}))
        r = c.request(method, path, json=json, params=params, headers=headers or {})
        return r.status_code, (r.json() if r.content else None)

    node_store = HttpJobStore("https://cp", cert_path=crt, transport=transport)
    server.create(Job(job_id="j", engine=_ENGINE_NAME, filename="f", status=JobStatus.QUEUED,
                      created_at=time.time(), net_policy="mailtor"))

    attempts: list[int] = []

    class Pool(FakeWarmPool):
        def supports_net_policy(self, p):
            return True

        def configure_network(self, slot, p, route=None):
            attempts.append(1)
            raise GuestNetworkRefused("guest did not acknowledge")

    pool = Pool(_make_slot(tmp_path), _FakeVsockRuntime())
    disp = _make_dispatcher_with_pool(node_store, job_root=tmp_path / "jobs", pool=pool)
    disp._NET_REQUEUE_BACKOFF_S = (0.0, 0.0, 0.0)
    seen: list[int] = []
    for _ in range(10):
        row = server.get("j")
        if row.status is not JobStatus.QUEUED:
            break
        seen.append(row.net_setup_attempts)
        if row.claimable_after is not None:
            # A node release is deferred server-side (the claim route's own deferral); stand
            # in for that time passing without sleeping.
            server.update("j", claimable_after=None)
        disp.dispatch_once()
    row = server.get("j")
    assert len(attempts) == 4, attempts                   # the cap fired, on the 4th failure
    assert row.status is JobStatus.FAILED and "network setup failed before GO" in (row.error or "")
    # A pull node's writes carry no counters (finalizer-only refuses them): the row keeps its
    # own, and the node's memory is what fired the cap.
    assert seen == [0, 0, 0, 0]
    assert row.net_setup_attempts == 0 and not row.net_refused
    assert len(writes) == 4
    assert not [w for w in writes if "net_setup_attempts" in w or "net_refused" in w], writes
    assert disp._pull_net_budget["j"] == (4, True)


# --------------------------------------------------------------------------- LIFETIME budget
#: fail, ok (the sample fetch then fails -> released), fail, fail, fail: never more than three
#: CONSECUTIVE pre-GO failures, but four in the job's lifetime.
_SEQ = ["fail", "ok", "fail", "fail", "fail", "fail", "fail"]


class _UnreachableBlobs:
    def put_sample(self, sha256, src): ...

    def get_sample(self, sha256, dest):
        from blastbox.host.blobs.base import BlobFetchError
        raise BlobFetchError("object store unreachable")

    def put_output(self, job_id, out_dir): ...

    def open_output(self, job_id, name): ...

    def delete_job(self, job_id): ...


def _seq_pool(tmp_path, log):
    class Pool(FakeWarmPool):
        def supports_net_policy(self, p):
            return True

        def configure_network(self, slot, p, route=None):
            step = _SEQ[len(log)]
            log.append(step)
            if step == "fail":
                raise RuntimeError("gateway did not answer")
            return {"exit": "tor"}
    return Pool(_make_slot(tmp_path), _FakeVsockRuntime())


def _drive(server, disp):
    for _ in range(12):
        row = server.get("j")
        if row.status is not JobStatus.QUEUED:
            break
        if row.claimable_after is not None:
            server.update("j", claimable_after=None)
        disp.dispatch_once()
    return server.get("j")


def _seq_job():
    return Job(job_id="j", engine=_ENGINE_NAME, filename="f", status=JobStatus.QUEUED,
               created_at=time.time(), net_policy="mailtor", input_sha256="a" * 64)


def _cert_node(tmp_path, monkeypatch):
    monkeypatch.delenv(node_auth.SECRET_FILE_ENV, raising=False)
    d = tmp_path / "pki"
    ca = pki.ensure_ca(d)
    crt, _key = ca.issue_node("n", wg_pubkey=WG, grants=pki.NodeGrants(
        engines=(_ENGINE_NAME,), tiers=("tor",))).write(d, "node-n")
    monkeypatch.setenv("BLASTBOX_PKI_DIR", str(d))
    monkeypatch.setenv("BLASTBOX_NODE_CERT", str(crt))
    server = InMemoryJobStore()
    app = FastAPI()
    assert register_node_claim_routes(app, job_store=server, pki_dir=d)
    c = TestClient(app)

    def transport(method, path, *, json=None, params=None, headers=None):
        r = c.request(method, path, json=json, params=params, headers=headers or {})
        return r.status_code, (r.json() if r.content else None)
    return server, HttpJobStore("https://cp", cert_path=crt, transport=transport)


def test_the_cap_counts_lifetime_failures_on_every_store(tmp_path, monkeypatch):
    """A good configuration does NOT reset the budget. One rule on every store: four pre-GO
    failures in the job's lifetime FAIL it, here with a success in between. A direct store
    keeps the count on the row; a cert (pull) node keeps it in its own memory, since a
    finalizer-only ingress takes no counters from a node."""
    monkeypatch.setenv("BLASTBOX_NETPOLICY_MAILTOR", "exit=tor,fc_uplink=mailtor")
    monkeypatch.setenv("BLASTBOX_ALLOW_NETPOLICY_OVERRIDE", "1")
    finals = {}
    for kind in ("direct", "cert-node"):
        sub = tmp_path / kind
        sub.mkdir()
        if kind == "direct":
            server = InMemoryJobStore()
            store = server
        else:
            server, store = _cert_node(sub, monkeypatch)
        server.create(_seq_job())
        log: list[str] = []
        disp = _make_dispatcher_with_pool(store, job_root=sub / "jobs",
                                          pool=_seq_pool(sub, log),
                                          blob_store=_UnreachableBlobs())
        disp._NET_REQUEUE_BACKOFF_S = (0.0, 0.0, 0.0)
        row = _drive(server, disp)
        remembered = disp._pull_net_budget.get("j", (0, False))[0]
        finals[kind] = (row.status, max(row.net_setup_attempts, remembered), log,
                        row.net_setup_attempts)
    for kind, (status, attempts, log, _) in finals.items():
        assert status is JobStatus.FAILED, (kind, finals)
        assert attempts == 4 and log == ["fail", "ok", "fail", "fail", "fail"], (kind, finals)
    assert finals["direct"][3] == 4 and finals["cert-node"][3] == 0
