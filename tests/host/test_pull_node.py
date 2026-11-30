"""Task 17: a Python pull node's lease heartbeats, its restart orphans, and the doctor check.

The persisted claim file's ``sandboxed: true`` is the source of truth for "this sample reached
a sandbox": a restart FAILS such a claim and never releases it. The ``<job>/.sandboxed`` file
is only a backup, and any disagreement fails safe.
"""
from __future__ import annotations

import json
import logging
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from blastbox.host.dispatch import Dispatcher, EngineSpec
from blastbox.host.jobs.base import JobStatus
from blastbox.host.jobs.http_store import HttpJobStore
from blastbox.host.jobs.memory import InMemoryJobStore
from blastbox.limits import Limits
from tests.host.test_dispatch import _fake_runtime
from tests.host.test_http_store_data_plane import _plane, fleet  # noqa: F401  (fixture)


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    monkeypatch.delenv("BLASTBOX_ATTEST_KEY", raising=False)
    monkeypatch.setenv("BLASTBOX_NODE_TERMINAL_WRITES", "finalizer-only")


def _dispatcher(store, job_root: Path) -> Dispatcher:
    eng = EngineSpec(name="clamav", image="registry.example.com/clamav:latest",
                     worker_argv=["worker", "run"], net_policy="none")
    d = Dispatcher(job_store=store, engines={"clamav": eng}, limits=Limits(),
                   job_root=job_root, runtime_selector=_fake_runtime,
                   subprocess_runner=lambda *a, **k: None, worker_timeout_s=30,
                   blob_store=None, attest_key=None)
    d._pull_fail_backoff_s = 0.0
    return d


def _restarted(p, tmp_path) -> HttpJobStore:
    """A fresh store over the same claims dir and transport: the node after a restart."""
    return HttpJobStore("http://control-plane", cert_path=p.store.cert_path,
                        transport=p.store._transport, stream_transport=p.store._stream_transport,
                        claims_dir=tmp_path / "claims", env_only=False)


def _claimed(tmp_path, fleet):  # noqa: F811
    p = _plane(tmp_path, fleet)
    assert p.store.claim_next(engine="clamav") is not None
    return p


# -- heartbeats ----------------------------------------------------------------------------
def _spy_heartbeats(store: HttpJobStore) -> list[dict]:
    sent: list[dict] = []
    real = store.heartbeat

    def spy(body):
        sent.append(json.loads(json.dumps(body)))
        return real(body)

    store.heartbeat = spy  # type: ignore[method-assign]
    return sent


def test_heartbeat_sends_leases_for_tracked_claims(tmp_path, fleet):  # noqa: F811
    from blastbox.host.pull_node import PullNodeLoop

    p = _claimed(tmp_path, fleet)
    gen = p.store.claim_generation("job-1")
    assert gen is not None
    sent = _spy_heartbeats(p.store)
    loop = PullNodeLoop(_dispatcher(p.store, tmp_path / "node"), p.store,
                        SimpleNamespace(renew_if_due=lambda: "fresh"))
    wait = loop.beat_once()
    [body] = sent
    assert body["leases"] == [{"job_id": "job-1", "claim_id": gen[0], "receipt": gen[1]}]
    assert [e["job_id"] for e in body["in_flight"]] == ["job-1"]
    # the real ingress route extended the lease: the job's reclaim clock moved
    assert loop.last_response is not None
    assert loop.last_response["leases"] == [{"job_id": "job-1", "extended": True}]
    assert wait == 30.0                   # the route's heartbeat_s (default)


def test_heartbeat_skips_settled_and_abandoned_claims(tmp_path, fleet):  # noqa: F811
    from blastbox.host.pull_node import PullNodeLoop

    p = _claimed(tmp_path, fleet)
    p.store.abandon("job-1", p.store.claim_generation("job-1"))
    sent = _spy_heartbeats(p.store)
    PullNodeLoop(_dispatcher(p.store, tmp_path / "node"), p.store,
                 SimpleNamespace(renew_if_due=lambda: "fresh")).beat_once()
    assert sent[0]["leases"] == []


class _FakeStore:
    """Just the surface PullNodeLoop needs, holding *n* claims."""

    def __init__(self, n: int, *, fail: int = 0, interval: int = 30) -> None:
        self.claims = {f"job-{i:03d}": (f"cid-{i}", f"rcpt-{i}") for i in range(n)}
        self.bodies: list[dict] = []
        self.fail = fail
        self.interval = interval
        self.cert_path = Path("/nonexistent/node.crt")

    def leased_job_ids(self):
        return list(self.claims)

    def claim_generation(self, job_id):
        return self.claims.get(job_id)

    def heartbeat(self, body):
        self.bodies.append(body)
        if self.fail:
            self.fail -= 1
            raise RuntimeError("control plane heartbeat failed (HTTP 503)")
        return {"heartbeat_s": self.interval, "leases": [], "leases_truncated": False}


def _loop(store, renewer=None, **kw):
    from blastbox.host.pull_node import PullNodeLoop

    return PullNodeLoop(SimpleNamespace(_engines={"clamav": None}), store,  # type: ignore[arg-type]
                        renewer or SimpleNamespace(renew_if_due=lambda: "fresh"), **kw)


def test_heartbeat_rotates_leases_past_64(tmp_path):
    store = _FakeStore(150)
    loop = _loop(store)
    for _ in range(3):
        loop.beat_once()
    for b in store.bodies:
        assert len(b["leases"]) == 64
        assert len(b["in_flight"]) <= 64
    covered = {lease["job_id"] for b in store.bodies for lease in b["leases"]}
    assert covered == set(store.claims), "every held claim is leased within a rotation"


def test_heartbeat_interval_is_clamped(tmp_path):
    assert _loop(_FakeStore(1, interval=1)).beat_once() == 10.0
    assert _loop(_FakeStore(1, interval=100000)).beat_once() == 300.0
    assert _loop(_FakeStore(1, interval=0)).beat_once() == 30.0


def test_heartbeat_failure_does_not_stop_dispatch(tmp_path, caplog):
    """A failing heartbeat is logged and retried with back-off; the loop never dies and never
    logs a receipt."""
    store = _FakeStore(2, fail=4)
    waits: list[float] = []
    stop = threading.Event()

    def fake_wait(s: float) -> bool:
        waits.append(s)
        if len(store.bodies) >= 6:
            stop.set()
        return stop.is_set()

    loop = _loop(store, wait=fake_wait)
    with caplog.at_level(logging.DEBUG):
        loop.run()
    assert len(store.bodies) >= 6, "it kept heartbeating after failures"
    assert waits[:4] == [1.0, 2.0, 4.0, 8.0], waits     # backed off, capped below
    assert waits[4] == 30.0                              # recovered: back to the interval
    assert any("heartbeat failed" in r.getMessage() for r in caplog.records)
    assert not any("rcpt-" in r.getMessage() for r in caplog.records)


def test_heartbeat_backoff_never_exceeds_the_interval(tmp_path):
    store = _FakeStore(1, fail=100, interval=10)
    loop = _loop(store)
    loop.beat_once()                     # learn nothing: the default interval stands
    waits = [loop.beat_once() for _ in range(10)]
    assert max(waits) <= 30.0


def test_loop_thread_keeps_the_dispatcher_running_when_the_store_raises(tmp_path):
    """The thread itself survives a heartbeat that raises anything at all."""
    class Boom(_FakeStore):
        def heartbeat(self, body):
            self.bodies.append(body)
            raise ValueError("unexpected")

    store = Boom(1)
    loop = _loop(store, backoff_base_s=0.001)
    loop._interval_s = 0.001
    loop.start()
    deadline = time.monotonic() + 5
    while len(store.bodies) < 3 and time.monotonic() < deadline:
        time.sleep(0.01)
    assert loop.is_alive()
    loop.stop()
    loop.join(timeout=5)
    assert not loop.is_alive()
    assert len(store.bodies) >= 3


def test_renewal_runs_at_start_and_then_hourly(tmp_path):
    calls: list[float] = []
    now = [1000.0]

    def renew():
        calls.append(now[0])
        return "fresh"

    loop = _loop(_FakeStore(1), SimpleNamespace(renew_if_due=renew), clock=lambda: now[0])
    loop.beat_once()
    now[0] += 1800
    loop.beat_once()
    assert calls == [1000.0]
    now[0] += 1800
    loop.beat_once()
    assert calls == [1000.0, 4600.0]


def test_a_failed_renewal_does_not_stop_heartbeats(tmp_path, caplog):
    from blastbox.host.node_renew_client import NodeCertExpired

    def renew():
        raise NodeCertExpired("expired")

    store = _FakeStore(1)
    loop = _loop(store, SimpleNamespace(renew_if_due=renew))
    loop.beat_once()
    assert len(store.bodies) == 1
    assert any(r.levelno >= logging.ERROR for r in caplog.records)


# -- restart orphans -----------------------------------------------------------------------
def test_restart_fails_sandboxed_claim_never_releases_it(tmp_path, fleet):  # noqa: F811
    from blastbox.host.pull_node import release_orphaned_claims

    p = _claimed(tmp_path, fleet)
    assert p.store.mark_sandboxed("job-1", p.store.claim_generation("job-1"))
    store = _restarted(p, tmp_path)
    d = _dispatcher(store, tmp_path / "node")
    assert release_orphaned_claims(d, store) == (0, 1)
    row = p.backing.get("job-1")
    assert row.status == JobStatus.FAILED
    assert "node restarted mid-run" in (row.error or "")
    assert not (tmp_path / "claims" / "job-1.json").exists()
    assert store.leased_job_ids() == []


def test_restart_fails_when_only_the_marker_says_sandboxed(tmp_path, fleet):  # noqa: F811
    """The claim file says not sandboxed, but the job dir's backup marker exists: fail safe."""
    from blastbox.host.pull_node import release_orphaned_claims

    p = _claimed(tmp_path, fleet)
    jd = tmp_path / "node" / "job-1"
    jd.mkdir(parents=True)
    (jd / Dispatcher.SANDBOXED_MARKER).write_text("x")
    store = _restarted(p, tmp_path)
    assert release_orphaned_claims(_dispatcher(store, tmp_path / "node"), store) == (0, 1)
    assert p.backing.get("job-1").status == JobStatus.FAILED


def test_restart_releases_unsandboxed_claim(tmp_path, fleet):  # noqa: F811
    from blastbox.host.pull_node import release_orphaned_claims

    p = _claimed(tmp_path, fleet)
    store = _restarted(p, tmp_path)
    sent: list[dict] = []
    real = store._transport

    def spy(method, path, **kw):
        if method == "POST" and path == "/v1/nodes/jobs/job-1":
            sent.append(kw["json"])
        return real(method, path, **kw)

    store._transport = spy  # type: ignore[method-assign]
    assert release_orphaned_claims(_dispatcher(store, tmp_path / "node"), store) == (1, 0)
    row = p.backing.get("job-1")
    assert row.status == JobStatus.QUEUED and row.claim_id is None
    [w] = sent
    assert w["fields"]["status"] == "queued" and w["reason"] == "error"
    assert not (tmp_path / "claims" / "job-1.json").exists()
    assert store.leased_job_ids() == []


def test_restart_ignores_lost_claims(tmp_path, fleet):  # noqa: F811
    """The ingress reclaimed the job while the node was down: the write comes back lost, which
    is ignored, and the claim is forgotten."""
    from blastbox.host.pull_node import release_orphaned_claims

    p = _claimed(tmp_path, fleet)
    p.backing.update("job-1", status=JobStatus.FAILED, claim_id=None,
                     error="reclaimed by the control plane")
    store = _restarted(p, tmp_path)
    assert release_orphaned_claims(_dispatcher(store, tmp_path / "node"), store) == (0, 0)
    assert p.backing.get("job-1").error == "reclaimed by the control plane"
    assert not (tmp_path / "claims" / "job-1.json").exists()
    assert store.leased_job_ids() == []


def test_restart_keeps_a_claim_whose_write_failed_and_retries_it(tmp_path, fleet):  # noqa: F811
    """A transient error: the claim file stays (a later restart can still settle it), the claim
    is not leased (the ingress's reclaim bounds it), and maintenance retries it."""
    from blastbox.host.pull_node import release_orphaned_claims

    p = _claimed(tmp_path, fleet)
    assert p.store.mark_sandboxed("job-1", p.store.claim_generation("job-1"))
    store = _restarted(p, tmp_path)
    real = store._transport
    down = [True]

    def flaky(method, path, **kw):
        if down[0] and method == "POST" and path == "/v1/nodes/jobs/job-1":
            return 503, None
        return real(method, path, **kw)

    store._transport = flaky  # type: ignore[method-assign]
    d = _dispatcher(store, tmp_path / "node")
    assert release_orphaned_claims(d, store) == (0, 0)
    assert (tmp_path / "claims" / "job-1.json").exists()
    assert store.leased_job_ids() == []
    assert p.backing.get("job-1").status == JobStatus.RUNNING
    down[0] = False
    d._run_maintenance()
    row = p.backing.get("job-1")
    assert row.status == JobStatus.FAILED and "node restarted mid-run" in (row.error or "")
    assert not (tmp_path / "claims" / "job-1.json").exists()


def test_pull_maintenance_runs_no_list_based_sweep(tmp_path, fleet, caplog):  # noqa: F811
    p = _plane(tmp_path, fleet)
    d = _dispatcher(p.store, tmp_path / "node")

    def boom(*a, **k):
        raise AssertionError("a list()-based sweep ran in pull mode")

    d.requeue_orphaned_jobs = boom  # type: ignore[method-assign]
    d._fail_stale_queued_jobs = boom  # type: ignore[method-assign]
    with caplog.at_level(logging.INFO):
        d._run_maintenance()
    assert not [r for r in caplog.records if r.levelno >= logging.ERROR]


def test_db_mode_maintenance_still_requeues(tmp_path):
    store = InMemoryJobStore()
    d = _dispatcher(store, tmp_path / "node")
    ran: list[str] = []
    d.requeue_orphaned_jobs = lambda **k: ran.append("requeue") or 0  # type: ignore[method-assign]
    d._fail_stale_queued_jobs = lambda: ran.append("stale") or 0  # type: ignore[method-assign]
    d._run_maintenance()
    assert ran == ["requeue", "stale"]


def test_start_recovers_the_pair_before_any_request(tmp_path, fleet):  # noqa: F811
    """recover_pair runs BEFORE the first handshake; orphans are settled before the loop."""
    from blastbox.host import pull_node

    p = _claimed(tmp_path, fleet)
    store = _restarted(p, tmp_path)
    order: list[str] = []
    real = store._transport

    def spy(method, path, **kw):
        order.append(f"{method} {path}")
        return real(method, path, **kw)

    store._transport = spy  # type: ignore[method-assign]

    class Renewer:
        def __init__(self, s, **kw):
            assert kw["cert_path"] == s.cert_path and kw["key_path"] == s.key_path

        def recover_pair(self):
            order.append("recover_pair")

        def renew_if_due(self):
            return "fresh"

    d = _dispatcher(store, tmp_path / "node")
    loop = pull_node.start_pull_node(d, store, renewer_cls=Renewer)
    try:
        assert order[0] == "recover_pair"
        assert order[1] == "GET /v1/nodes/challenge"
        assert p.backing.get("job-1").status == JobStatus.QUEUED
        assert loop.is_alive()
    finally:
        loop.stop()
        loop.join(timeout=5)


# -- CLI -----------------------------------------------------------------------------------
def test_dispatch_warns_that_the_attest_key_is_unused_in_pull_mode(tmp_path, fleet,  # noqa: F811
                                                                   monkeypatch, caplog):
    from blastbox.host.cli import _warn_unused_attest_key

    p = _plane(tmp_path, fleet)
    monkeypatch.setenv("BLASTBOX_ATTEST_KEY", str(tmp_path / "attest.key"))
    with caplog.at_level(logging.WARNING):
        assert _warn_unused_attest_key(p.store) is True
    assert any("BLASTBOX_ATTEST_KEY" in r.getMessage() for r in caplog.records)
    assert _warn_unused_attest_key(InMemoryJobStore()) is False
    monkeypatch.delenv("BLASTBOX_ATTEST_KEY")
    assert _warn_unused_attest_key(p.store) is False


# -- doctor --------------------------------------------------------------------------------
def test_doctor_pull_node_check(tmp_path, fleet):  # noqa: F811
    from blastbox.host.doctor import check_pull_node

    p = _plane(tmp_path, fleet)
    rep = check_pull_node(p.store)
    assert rep.cert_days_left is not None and rep.cert_days_left > 1
    assert rep.challenge_ok is True
    assert rep.claims_dir_writable is True
    assert rep.problems == []
    # nothing left behind by the writability probe
    assert not list((tmp_path / "claims").iterdir()) if (tmp_path / "claims").exists() else True

    # an unreachable challenge, an expired cert and an unwritable claims dir are all problems
    def down(method, path, **kw):
        return 503, None

    blocked = tmp_path / "blocked"
    blocked.write_text("a file, not a directory")
    bad = HttpJobStore("http://control-plane", cert_path=p.store.cert_path, transport=down,
                       claims_dir=blocked / "claims", env_only=False)
    far_future = time.time() + 100 * 365 * 86400
    rep = check_pull_node(bad, now=far_future)
    assert rep.challenge_ok is False
    assert rep.claims_dir_writable is False
    assert rep.cert_days_left is not None and rep.cert_days_left < 0
    assert len(rep.problems) == 3


def test_doctor_cmd_runs_the_pull_node_check_only_in_pull_mode(tmp_path, monkeypatch):
    from blastbox.host.cli import _doctor_pull_node

    monkeypatch.setenv("BLASTBOX_DATABASE_URL", "sqlite:///" + str(tmp_path / "db"))
    assert _doctor_pull_node() is None
    monkeypatch.setenv("BLASTBOX_DATABASE_URL", "https://ingress.example:8443")
    monkeypatch.delenv("BLASTBOX_NODE_CERT", raising=False)
    rep = _doctor_pull_node()               # no node cert: could not look, which is a problem
    assert rep is not None and rep.problems and rep.challenge_ok is False
