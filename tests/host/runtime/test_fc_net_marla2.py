"""Networked warm restores: fixes for multi-model review round 2 (R1-R3, R5, R7, R8).

DQ1 (Will): pre-GO network requeues are capped at 3 per job with backoff 5 s / 15 s / 45 s; the
4th failure is a terminal FAILED ("network setup failed before GO"), not a worker fault. A guest
refusing a valid configuration convicts the base at most once per job. A configure TimeoutError
stays "unknown".
"""
from __future__ import annotations

import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from blastbox.host.jobs.base import JobStatus
from blastbox.host.jobs.memory import InMemoryJobStore
from blastbox.host.netpolicy import Personality, _parse_decl, parse_personalities
from blastbox.host.runtime.fc_jail import JailError

from ..test_dispatch_warm import (FakeWarmPool, _FakeVsockRuntime, _make_dispatcher_with_pool,
                                  _make_job, _make_slot, _setup_job_dirs)
from .test_fc_net_restore import GEN, TOR, UPLINK, _GuestHelper, _handle, _net_cfg, _net_launcher, \
    _NetJail, _runtime


# --------------------------------------------------------------------------- R1 / DQ1
def _refusing_dispatcher(tmp_path, monkeypatch, exc):
    monkeypatch.setenv("BLASTBOX_NETPOLICY_MAILTOR", "exit=tor,fc_uplink=mailtor")
    monkeypatch.setenv("BLASTBOX_ALLOW_NETPOLICY_OVERRIDE", "1")
    attempts = []

    class Pool(FakeWarmPool):
        def supports_net_policy(self, p):
            return True

        def configure_network(self, slot, p, route=None):
            attempts.append(1)
            raise exc

    store = InMemoryJobStore()
    job = _make_job()
    job.net_policy = "mailtor"
    store.create(job)
    _setup_job_dirs(tmp_path / "jobs", job)
    pool = Pool(_make_slot(tmp_path), _FakeVsockRuntime())
    d = _make_dispatcher_with_pool(store, job_root=tmp_path / "jobs", pool=pool)
    return d, store, job, pool, attempts


def test_a_deterministic_refusal_fails_the_job_after_three_requeues(tmp_path, monkeypatch):
    from blastbox.host.runtime.fc_guest_net import GuestNetworkRefused

    d, store, job, pool, attempts = _refusing_dispatcher(
        tmp_path, monkeypatch, GuestNetworkRefused("guest did not acknowledge"))
    d._NET_REQUEUE_BACKOFF_S = (0.0, 0.0, 0.0)
    for _ in range(10):
        if store.get(job.job_id).status is not JobStatus.QUEUED:
            break
        d.dispatch_once()
    j = store.get(job.job_id)
    assert len(attempts) == 4 and j.status is JobStatus.FAILED
    assert "network setup failed before GO" in (j.error or "")
    # the guest refusal convicts the base ONCE per job, not per attempt
    assert pool.release_fault == ["worker", "unknown", "unknown", "unknown"]


def test_each_pre_go_requeue_is_deferred_with_a_growing_backoff(tmp_path, monkeypatch):
    d, store, job, pool, _ = _refusing_dispatcher(
        tmp_path, monkeypatch, JailError("uplink_unavailable", "gateway replaced"))
    assert d._NET_REQUEUE_BACKOFF_S == (5.0, 15.0, 45.0)
    t0 = time.time()
    assert d.dispatch_once()
    j = store.get(job.job_id)
    assert j.status is JobStatus.QUEUED and j.claimable_after is not None
    assert 4.0 <= j.claimable_after - t0 <= 7.0
    assert pool.release_fault == ["unknown"]          # capacity/uplink: never the base


def test_a_configure_timeout_is_unknown_not_worker(tmp_path, monkeypatch):
    d, store, job, pool, _ = _refusing_dispatcher(
        tmp_path, monkeypatch, TimeoutError("guest network configuration timed out"))
    assert d.dispatch_once()
    assert pool.release_fault == ["unknown"]


# --------------------------------------------------------------------------- R2
def _pool(rt, n=1):
    from blastbox.host.pool import WarmPool

    pool = WarmPool(runtime=rt, warm_size=n, spawn_rate_limit=100.0)
    pool._maintain_interval_s = 0.0
    pool._spawn_to_deficit(ready=True)
    return pool


def test_an_unknown_probe_is_re_probed_on_a_later_maintenance_tick(tmp_path):
    jail, guest = _NetJail(tmp_path), _GuestHelper()
    h = _handle(jail, guest, "j1")
    calls = []

    def connect(timeout_s=None):
        calls.append(1)
        if len(calls) == 1:
            raise JailError("timeout", "helper busy")
        return guest.connect(timeout_s)
    h.connect_vsock = connect
    rt = _runtime(tmp_path, [h])
    pool = _pool(rt)
    for _ in range(6):
        pool._promote_warming()
        rt._net_probe_backoff_s = 0.0
        pool.tick()
        if h.network_capable:
            break
    assert h.network_capable is True and len(calls) >= 2
    assert pool.claim_networked(timeout_s=0.2, personality=TOR) is not None


def test_a_slot_that_fails_three_probes_is_recycled(tmp_path):
    jail = _NetJail(tmp_path)
    h = _handle(jail, _GuestHelper(capable=False), "j1")
    rt = _runtime(tmp_path, [h, _handle(jail, _GuestHelper(), "j2")])
    pool = _pool(rt)
    sid = None
    for _ in range(10):
        pool._promote_warming()
        rt._net_probe_backoff_s = 0.0
        sid = sid or next(iter(pool._slots), None)
        pool.tick()
        if sid not in pool._slots or pool._slots[sid].state.name not in ("IDLE", "WARMING",
                                                                          "ASSIGNED"):
            break
    assert sid is not None and (sid not in pool._slots
                                or pool._slots[sid].state.name not in ("IDLE", "ASSIGNED"))


# --------------------------------------------------------------------------- R3
@pytest.mark.parametrize("code", ["exhausted", "uplink_unavailable"])
def test_a_cap_refusal_reaches_the_pool_as_capacity(tmp_path, code):
    """C4 through the PRODUCTION chain: WarmPool -> SnapshotSlotRuntime -> SnapshotManager ->
    FcSnapshotBackend -> launcher. Nothing is counted against the base."""
    from blastbox.host.pool import RuntimeAtCapacity, WarmPool
    from blastbox.host.runtime.fc_snapshot import SnapshotManager
    from blastbox.host.runtime.fc_snapshot_backend import FcSnapshotArtifact, FcSnapshotBackend
    from blastbox.host.runtime.fc_snapshot_runtime import SnapshotSlotRuntime

    jail = _NetJail(tmp_path)

    def spawn(jail_id, **kw):
        raise JailError(code, "uplink mailtor: max=16 networked jails")
    jail.spawn = spawn  # type: ignore[method-assign]
    launcher, _ = _net_launcher(tmp_path, jail)
    backend = FcSnapshotBackend(tmp_path / "base", launcher)
    backend._rootfs_pin = lambda: None  # type: ignore[method-assign]
    mgr = SnapshotManager(tmp_path / "mgr", backend)
    mgr._artifact = FcSnapshotArtifact(snapshot_path=Path("/x"), mem_path=Path("/y"),
                                       jail_gen=GEN)
    with pytest.raises(RuntimeAtCapacity):
        mgr.restore("slot1")
    rt = SnapshotSlotRuntime(_net_cfg(tmp_path), mgr, settle_s=0.0, jailed=True)
    pool = WarmPool(runtime=rt, warm_size=1, spawn_rate_limit=100.0)
    pool._spawn_to_deficit(ready=True)
    assert pool._spawn_consecutive_failures == 0 and pool._restore_failure_streak == 0


# --------------------------------------------------------------------------- R5
def test_egress_is_not_routed_warm_while_the_only_capable_slot_is_busy(tmp_path):
    jail = _NetJail(tmp_path)
    rt = _runtime(tmp_path, [_handle(jail, _GuestHelper(), "j1"),
                             _handle(jail, _GuestHelper(capable=False), "j2")])
    pool = _pool(rt, 2)
    for _ in range(3):
        pool._promote_warming()
    first = pool.claim_networked(timeout_s=1.0, personality=TOR)
    assert first is not None
    assert pool.supports_net_policy(TOR) is False     # nothing idle can take another egress job
    t0 = time.monotonic()
    assert pool.claim_networked(timeout_s=1.5, personality=TOR) is None
    assert time.monotonic() - t0 < 0.5                # never waits on the busy one


# --------------------------------------------------------------------------- R7 / R8
@pytest.mark.parametrize("suffix", ["MAIL.TOR", "X" * 65])
def test_a_policy_name_the_guest_refuses_never_routes_warm(suffix):
    from blastbox.host.runtime.fc_guest_net import personality_ok

    reg = parse_personalities({"BLASTBOX_NETPOLICY_" + suffix: "exit=tor,fc_uplink=mailtor"})
    assert personality_ok(reg[suffix.lower()], "mailtor", "tor") is False


def test_personality_ok_is_exactly_the_guests_own_check():
    """One validator: whatever personality_ok admits, the guest's checker accepts."""
    from blastbox.host.runtime.fc_guest_net import guest_config, personality_ok
    from blastbox.worker.fc_network import check_configuration

    for p in (TOR, Personality(name="vpn_1", exit_driver="wireguard",
                               config={"fc_uplink": UPLINK, "dns": "1.1.1.1 9.9.9.9"})):
        assert personality_ok(p, UPLINK, p.exit_driver)
        check_configuration(guest_config(SimpleNamespace(guest_cidr="10.250.0.6/30",
                                                         gateway_ipv4="10.250.0.5"),
                                         p, realtime=1.8e9))


def test_the_cold_resolver_list_grammar_works_warm():
    from blastbox.host.netapply import worker_resolv_conf
    from blastbox.host.runtime.fc_guest_net import _resolvers, personality_ok

    p = _parse_decl("mailtor", "exit=tor,fc_uplink=mailtor,dns=1.1.1.1 9.9.9.9")
    assert worker_resolv_conf(p).startswith("nameserver 1.1.1.1\nnameserver 9.9.9.9\n")
    assert personality_ok(p, "mailtor", "tor") and _resolvers(p) == ["1.1.1.1", "9.9.9.9"]
