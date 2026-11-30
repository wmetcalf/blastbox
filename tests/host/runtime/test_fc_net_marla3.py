"""Networked warm restores: multi-model review round 3 (S1, S3, S4, S5, S8, S9)."""
from __future__ import annotations

import socket
import time

import pytest

from blastbox.host.jobs.base import Job, JobStatus
from blastbox.host.jobs.memory import InMemoryJobStore
from blastbox.host.runtime.fc_jail import JailError, JailNet

from ..test_dispatch_warm import (FakeWarmPool, _FakeVsockRuntime, _make_dispatcher_with_pool,
                                  _make_job, _make_slot, _setup_job_dirs)
from .test_fc_net_marla2 import _pool, _refusing_dispatcher
from .test_fc_net_restore import NET, TOR, _GuestHelper, _handle, _NetJail, _runtime


def _drive(store, job, dispatchers, limit=20):
    """dispatch_once across ``dispatchers`` in turn until the job leaves QUEUED, clearing any
    deferral so the test does not sleep through the backoff."""
    for i in range(limit):
        j = store.get(job.job_id)
        if j.status is not JobStatus.QUEUED:
            return
        if j.claimable_after:
            store.update_if_status(job.job_id, JobStatus.QUEUED, claimable_after=None)
        dispatchers[i % len(dispatchers)].dispatch_once()


# --------------------------------------------------------------------------- S1
def test_the_job_persists_its_pre_go_network_counters():
    job = Job.new(engine="e", filename="f")
    job.net_setup_attempts, job.net_refused = 2, True
    back = Job.from_dict(job.to_dict())
    assert (back.net_setup_attempts, back.net_refused) == (2, True)
    public = job.to_public_dict()
    assert "net_setup_attempts" not in public and "net_refused" not in public


def _shared(tmp_path, monkeypatch):
    from blastbox.host.runtime.fc_guest_net import GuestNetworkRefused

    monkeypatch.setenv("BLASTBOX_NETPOLICY_MAILTOR", "exit=tor,fc_uplink=mailtor")
    monkeypatch.setenv("BLASTBOX_ALLOW_NETPOLICY_OVERRIDE", "1")
    attempts: list[int] = []
    faults: list[str | None] = []

    class Pool(FakeWarmPool):
        def supports_net_policy(self, p):
            return True

        def configure_network(self, slot, p, route=None):
            attempts.append(1)
            raise GuestNetworkRefused("guest did not acknowledge")

        def release(self, slot, *, dirty=False, fault=None):
            super().release(slot, dirty=dirty, fault=fault)
            faults.append(fault)

    store = InMemoryJobStore()
    job = _make_job()
    job.net_policy = "mailtor"
    store.create(job)
    _setup_job_dirs(tmp_path / "jobs", job)

    def make():
        d = _make_dispatcher_with_pool(store, job_root=tmp_path / "jobs",
                                       pool=Pool(_make_slot(tmp_path), _FakeVsockRuntime()))
        d._NET_REQUEUE_BACKOFF_S = (0.0, 0.0, 0.0)
        return d
    return store, job, make, attempts, faults


def test_two_dispatchers_share_one_cap_and_one_conviction(tmp_path, monkeypatch):
    store, job, make, attempts, faults = _shared(tmp_path, monkeypatch)
    _drive(store, job, [make(), make()])
    assert store.get(job.job_id).status is JobStatus.FAILED and len(attempts) == 4
    assert faults.count("worker") == 1


def test_a_restarted_dispatcher_does_not_reset_the_count(tmp_path, monkeypatch):
    store, job, make, attempts, faults = _shared(tmp_path, monkeypatch)
    for _ in range(10):
        if store.get(job.job_id).status is not JobStatus.QUEUED:
            break
        make().dispatch_once()                    # a fresh process every attempt
    assert store.get(job.job_id).status is JobStatus.FAILED and len(attempts) == 4
    assert faults.count("worker") == 1


def test_a_successful_configure_keeps_the_lifetime_budget(tmp_path, monkeypatch):
    """The budget counts LIFETIME pre-GO failures: a good configuration does not reset it
    (the node route clamps it never-decreasing, so a reset would hold on a direct store only)."""
    from blastbox.host.runtime.fc_guest_net import GuestNetworkRefused

    d, store, job, pool, attempts = _refusing_dispatcher(tmp_path, monkeypatch, RuntimeError())
    seq = [GuestNetworkRefused("x")]

    def configure(slot, p, route=None):
        attempts.append(1)
        if len(attempts) <= len(seq):
            raise seq[len(attempts) - 1]
        return {"uplink": "mailtor"}
    pool.configure_network = configure
    d._NET_REQUEUE_BACKOFF_S = (0.0, 0.0, 0.0)
    d.dispatch_once()
    assert store.get(job.job_id).net_setup_attempts == 1
    d.dispatch_once()
    j = store.get(job.job_id)
    assert j.net_setup_attempts == 1 and j.net_refused is True


# --------------------------------------------------------------------------- S8
def test_the_three_requeues_back_off_five_fifteen_fortyfive(tmp_path, monkeypatch):
    d, store, job, pool, attempts = _refusing_dispatcher(
        tmp_path, monkeypatch, JailError("uplink_unavailable", "down"))
    deferrals = []
    for _ in range(3):
        t0 = time.time()
        d.dispatch_once()
        j = store.get(job.job_id)
        assert j.status is JobStatus.QUEUED
        deferrals.append(j.claimable_after - t0)
        store.update_if_status(job.job_id, JobStatus.QUEUED, claimable_after=None)
    assert [round(x) for x in deferrals] == [5, 15, 45], deferrals


# --------------------------------------------------------------------------- S9
def test_a_first_refusal_on_the_terminal_attempt_is_not_a_worker_fault(tmp_path, monkeypatch):
    from blastbox.host.runtime.fc_guest_net import GuestNetworkRefused

    seq = [TimeoutError("t"), JailError("uplink_unavailable", "x"), TimeoutError("t"),
           GuestNetworkRefused("guest did not acknowledge")]
    d, store, job, pool, attempts = _refusing_dispatcher(tmp_path, monkeypatch, RuntimeError())

    def configure(slot, p, route=None):
        attempts.append(1)
        raise seq[len(attempts) - 1]
    pool.configure_network = configure
    d._NET_REQUEUE_BACKOFF_S = (0.0, 0.0, 0.0)
    _drive(store, job, [d])
    assert store.get(job.job_id).status is JobStatus.FAILED and len(attempts) == 4
    assert pool.release_fault == ["unknown"] * 4


# --------------------------------------------------------------------------- S4 (dispatcher)
def test_a_replaced_gateway_does_not_spend_the_jobs_budget(tmp_path, monkeypatch):
    d, store, job, pool, attempts = _refusing_dispatcher(
        tmp_path, monkeypatch, JailError("uplink_replaced", "gateway gen 555 -> 556"))
    d._NET_REQUEUE_BACKOFF_S = (0.0, 0.0, 0.0)
    for _ in range(6):
        d.dispatch_once()
        store.update_if_status(job.job_id, JobStatus.QUEUED, claimable_after=None)
    j = store.get(job.job_id)
    assert j.status is JobStatus.QUEUED and j.net_setup_attempts == 0
    assert set(pool.release_fault) == {"unknown"}


# --------------------------------------------------------------------------- S4 (runtime)
def test_a_replaced_gateway_invalidates_every_slot_of_its_generation(tmp_path):
    jail = _NetJail(tmp_path)
    handles = [_handle(jail, _GuestHelper(), f"j{i}") for i in range(3)]
    gen = JailNet(**{**NET.__dict__, "uplink_gen": 555})
    for hd in handles:
        hd.jail_net = gen

    def net_up(jail_id):
        exc = JailError("uplink_replaced", "gateway gen 555 -> 556")
        exc.info = {"current_gen": 556}       # round 5: only a gen mismatch names one
        raise exc
    jail.net_up = net_up  # type: ignore[method-assign]
    rt = _runtime(tmp_path, handles)
    slots = [rt.spawn() for _ in handles]
    for s in slots:
        assert rt.is_ready(s)
    assert rt.slot_net_capable(slots[1])
    with pytest.raises(JailError):
        rt.configure_network(slots[0], TOR)
    assert not rt.slot_net_capable(slots[1]) and not rt.supports_net_policy(TOR)
    assert rt.maintain_idle(slots[2]) is False         # recycled, without blame


# --------------------------------------------------------------------------- S3
class _NoHelperMgr:
    """Every restore yields a guest with no net helper: a good OFFLINE slot."""

    def __init__(self, jail):
        self.jail, self.restored = jail, []

    def build(self):
        return object()

    def pinned_epoch(self, slot_id):
        return 7          # one real base generation (T4: the mark never keys on None)

    def restore(self, slot_id):
        self.restored.append(slot_id)
        hd = _handle(self.jail, _GuestHelper(capable=False), f"j{len(self.restored)}")
        hd.kill = lambda: None
        return hd


def test_a_base_whose_guests_never_answer_stops_churning_and_serves_offline(tmp_path):
    jail = _NetJail(tmp_path)
    rt = _runtime(tmp_path, [])
    rt._manager = _NoHelperMgr(jail)
    rt._net_probe_backoff_s = 0.0
    pool = _pool(rt, 2)
    for _ in range(300):
        pool._promote_warming()
        pool.tick()
    assert len(rt._manager.restored) <= 2 + 3
    assert pool.idle_count == 2
    assert not rt.supports_net_policy(TOR)
    assert rt.net_incapable_generations() == {7}


def test_a_probe_timeout_is_unknown_not_a_failure():
    from blastbox.host.runtime.fc_guest_net import probe_guest_network

    def slow(timeout_s=None):
        raise socket.timeout("timed out")
    assert probe_guest_network(slow) is None

    def refused(timeout_s=None):
        raise ConnectionRefusedError(111, "refused")
    assert probe_guest_network(refused) is False


# --------------------------------------------------------------------------- S5
def test_a_networked_claim_never_waits_for_a_slot_taken_meanwhile(tmp_path):
    from blastbox.host.pool import WarmPool

    jail = _NetJail(tmp_path)
    hd = _handle(jail, _GuestHelper(), "j0")
    hd.kill = lambda: None
    rt = _runtime(tmp_path, [hd])
    pool = WarmPool(runtime=rt, warm_size=1, spawn_rate_limit=1000.0)
    pool._spawn_to_deficit(ready=True)
    for _ in range(5):
        pool._promote_warming()
    real_scan = pool._try_claim_one
    calls = []

    def take_first(*a, **kw):
        # An offline job takes the only capable slot between the routing hint and the scan.
        if not calls:
            calls.append(None)
            calls[0] = real_scan(None, None, {})     # the offline claim's own scan
        return real_scan(*a, **kw)
    pool._try_claim_one = take_first  # type: ignore[method-assign]
    t0 = time.monotonic()
    assert pool.claim_networked(timeout_s=5, personality=TOR) is None
    assert calls[0] is not None and time.monotonic() - t0 < 0.2
