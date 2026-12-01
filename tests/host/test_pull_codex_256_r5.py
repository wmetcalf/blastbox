"""Codex round 5 on PR #256: no direct-blob topology gate in pull mode, and orphan settlement
never starving the lease heartbeat."""
from __future__ import annotations

import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from blastbox.host.jobs.base import JobStatus
from blastbox.host.jobs.http_store import PersistedClaim
from tests.host.test_http_store_data_plane import _plane, fleet  # noqa: F401  (fixture)


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    monkeypatch.delenv("BLASTBOX_ATTEST_KEY", raising=False)
    monkeypatch.delenv("BLASTBOX_BLOB_URL", raising=False)
    monkeypatch.setenv("BLASTBOX_NODE_TERMINAL_WRITES", "finalizer-only")


# -- 2. BLASTBOX_REQUIRE_SHARED_BLOB_STORE does not gate a pull node -------------------------
@pytest.mark.parametrize("concurrency", [1, 2])
def test_a_pull_node_requiring_a_shared_blob_store_with_none_set_still_starts(
        tmp_path, fleet, monkeypatch, concurrency):  # noqa: F811
    from blastbox.host.blobs.local import LocalBlobStore
    from blastbox.host.dispatch import Dispatcher, EngineSpec
    from blastbox.limits import Limits
    from tests.host.test_dispatch import _fake_runtime

    monkeypatch.setenv("BLASTBOX_REQUIRE_SHARED_BLOB_STORE", "1")
    p = _plane(tmp_path, fleet)
    log: list[str] = []
    real = p.store._transport

    def spy(method, path, **kw):
        log.append(f"{method} {path}")
        return real(method, path, **kw)

    p.store._transport = spy  # type: ignore[method-assign]
    eng = EngineSpec(name="clamav", image="registry.example.com/clamav:latest",
                     worker_argv=["worker", "run"], net_policy="none")
    d = Dispatcher(job_store=p.store, engines={"clamav": eng}, limits=Limits(),
                   job_root=tmp_path / "node", runtime_selector=_fake_runtime,
                   subprocess_runner=lambda *a, **k: None, worker_timeout_s=30,
                   blob_store=LocalBlobStore(tmp_path / "blobs"), attest_key=None,
                   require_shared_blob_store=True)
    d.run_forever(poll_interval_s=0.01, stop=lambda: "POST /v1/nodes/heartbeat" in log,
                  maintenance_interval_s=0, concurrency=concurrency, canary=True,
                  canary_interval_s=0)
    assert "POST /v1/nodes/heartbeat" in log


def test_db_mode_still_refuses_a_private_blob_store_when_shared_is_required(tmp_path):
    from blastbox.host.blobs.local import LocalBlobStore
    from blastbox.host.canary import CanaryFailure
    from blastbox.host.dispatch import Dispatcher, EngineSpec
    from blastbox.limits import Limits
    from tests.host.test_dispatch import _fake_runtime

    from blastbox.host.jobs.memory import InMemoryJobStore

    # a SHARED queue (classified by name, as `is_shared_job_store` does), without a database
    store = type("RedisJobStore", (InMemoryJobStore,), {})()
    eng = EngineSpec(name="clamav", image="registry.example.com/clamav:latest",
                     worker_argv=["worker", "run"], net_policy="none")
    d = Dispatcher(job_store=store, engines={"clamav": eng}, limits=Limits(),
                   job_root=tmp_path / "node", runtime_selector=_fake_runtime,
                   subprocess_runner=lambda *a, **k: None, worker_timeout_s=30,
                   blob_store=LocalBlobStore(tmp_path / "blobs"), attest_key=None,
                   require_shared_blob_store=True)
    with pytest.raises(CanaryFailure):
        d.run_forever(poll_interval_s=0.01, stop=lambda: True, maintenance_interval_s=0,
                      canary=False)


# -- 3. orphan settlement runs beside the heartbeat, never on it ----------------------------
class _SlowOrphanStore:
    """Holds 31 orphan claims whose settle writes each block, then fail transiently."""

    def __init__(self, n: int) -> None:
        self.claims = {f"job-{i:03d}": (f"cid-{i}", f"rcpt-{i}") for i in range(n)}
        self.beats: list[float] = []
        self.cert_path = Path("/nonexistent/node.crt")

    # the heartbeat surface
    def leased_job_ids(self):
        return []

    def claim_generation(self, job_id):
        return self.claims.get(job_id)

    def heartbeat(self, body):
        self.beats.append(time.monotonic())
        return {"heartbeat_s": 10, "leases": []}

    # the settle surface
    def restore_claim(self, job_id, generation):
        return True

    def persisted_sandboxed(self, job_id):
        return False

    def abandon(self, job_id, generation):
        pass

    def forget_claim(self, job_id, generation=None):
        pass


def test_31_blocking_orphans_do_not_delay_the_heartbeat(tmp_path):
    from blastbox.host.pull_node import PullNodeLoop

    store = _SlowOrphanStore(31)
    write_s = 0.2

    class BlockingJobStore:
        def update_if_status(self, *a, **k):
            time.sleep(write_s)              # a write that blocks until its timeout ...
            raise TimeoutError("deadline exceeded")   # ... and then fails transiently

    dispatcher = SimpleNamespace(
        _engines={"clamav": None}, _job_root=tmp_path, _job_store=BlockingJobStore(),
        _node_write=lambda fields, release_reason="error": fields,
        _fail_job=lambda job, reason: BlockingJobStore().update_if_status(),
        _pull_orphans={jid: PersistedClaim(job_id=jid, claim_id=g[0], receipt=g[1],
                                           claimed_at=0.0)
                       for jid, g in store.claims.items()})
    stop = threading.Event()
    interval = 0.05

    def wait(_s: float) -> bool:
        return stop.wait(interval)          # heartbeat every `interval` when not held up

    loop = PullNodeLoop(dispatcher, store,  # type: ignore[arg-type]
                        SimpleNamespace(renew_if_due=lambda: "fresh"),
                        wait=wait, orphan_every_s=0.01)
    loop.start()
    time.sleep(1.5)                          # 31 x 0.2 s of orphan writes would be 6.2 s
    stop.set()
    loop.stop()
    loop.join(timeout=10)
    gaps = [b - a for a, b in zip(store.beats, store.beats[1:])]
    assert len(store.beats) >= 10, store.beats
    assert max(gaps) <= interval + 0.25, f"a heartbeat waited {max(gaps):.2f} s"


def test_the_orphan_pass_settles_pending_orphans_off_the_heartbeat(tmp_path, fleet):  # noqa: F811
    from blastbox.host.pull_node import PullNodeLoop, release_orphaned_claims
    from tests.host.test_pull_node import _dispatcher, _restarted

    p = _plane(tmp_path, fleet)
    assert p.store.claim_next(engine="clamav") is not None
    store = _restarted(p, tmp_path)
    real = store._transport
    down = [True]

    def flaky(method, path, **kw):
        if down[0] and method == "POST" and path == "/v1/nodes/jobs/job-1":
            return 503, None
        return real(method, path, **kw)

    store._transport = flaky  # type: ignore[method-assign]
    d = _dispatcher(store, tmp_path / "node")
    release_orphaned_claims(d, store)
    assert "job-1" in d._pull_orphans
    down[0] = False
    loop = PullNodeLoop(d, store, SimpleNamespace(renew_if_due=lambda: "fresh"))
    loop.beat_once()                                   # a heartbeat settles nothing ...
    assert p.backing.get("job-1").status == JobStatus.RUNNING
    loop.orphan_pass()                                 # ... the orphan pass does
    assert p.backing.get("job-1").status == JobStatus.QUEUED
    assert d._pull_orphans == {}
