"""Networked warm restores: multi-model review round 5 (U2, U3, U4, U5, U8)."""
from __future__ import annotations

import logging

import pytest

from blastbox.host.jobs.base import JobStatus
from blastbox.host.runtime.fc_jail import JailError

from .test_fc_net_marla2 import _pool, _refusing_dispatcher
from .test_fc_net_marla3 import _drive
from .test_fc_net_marla4 import _gen, _GwMgr, _refuse, _run
from .test_fc_net_restore import NET, TOR, _GuestHelper, _handle, _NetJail, _runtime, _select


def _vanish(jail):
    """This jail's veth is gone: uplink_replaced WITHOUT current_gen (ruling C)."""
    def net_up(jail_id):
        raise JailError("uplink_replaced", "up0 is gone")
    jail.net_up = net_up


class _Mgr:
    """restore() runs ``during`` (another observation completing meanwhile) before returning."""

    def __init__(self, handles, during=None):
        self.handles, self.during = list(handles), during or {}

    def build(self):
        return object()

    def pinned_epoch(self, slot_id):
        return 7

    def restore(self, slot_id):
        hd = self.handles.pop(0)
        hd.kill = lambda: None
        hook = self.during.pop(id(hd), None)
        if hook:
            hook()
        return hd


# --------------------------------------------------------------------------- U2
def test_a_spawn_verified_before_a_refusal_never_rewinds_the_current_gateway(tmp_path):
    """U2: a restore that STARTED (was verified on A, 555) before a refusal named B (556) but
    completed after it must not rewind current: B's slots stay capable, the A slot is stale."""
    jail = _NetJail(tmp_path)
    a_old = _handle(jail, _GuestHelper(), "a_old", net=_gen(555))
    b_new = _handle(jail, _GuestHelper(), "b_new", net=_gen(556))
    a_late = _handle(jail, _GuestHelper(), "a_late", net=_gen(555))
    rt = _runtime(tmp_path, [])
    slots = {}

    def refusal_meanwhile():
        _refuse(jail, 556)
        with pytest.raises(JailError):
            rt.configure_network(slots["old"], TOR)
    rt._manager = _Mgr([a_old, b_new, a_late])
    slots["old"], slots["new"] = rt.spawn(), rt.spawn()
    assert rt.is_ready(slots["old"]) and rt.is_ready(slots["new"])
    rt._manager.during[id(a_late)] = refusal_meanwhile
    late = rt.spawn()                         # its seq was taken before the refusal's
    assert rt.is_ready(late)
    assert rt.current_gen(NET.uplink) == 556
    assert rt.slot_net_capable(slots["new"])
    assert rt.maintain_idle(slots["new"]) is True
    assert not rt.slot_net_capable(late)


def test_a_refusal_whose_net_up_began_before_a_spawn_completed_is_ignored(tmp_path):
    """U2: net_up started (seq n), a spawn started later reports 556, THEN the old net_up's
    refusal names 555: the later-started observation wins."""
    jail = _NetJail(tmp_path)
    a = _handle(jail, _GuestHelper(), "a", net=_gen(556))
    b = _handle(jail, _GuestHelper(), "b", net=_gen(556))
    rt = _runtime(tmp_path, [a])
    first = rt.spawn()
    assert rt.is_ready(first)
    rt._manager = _Mgr([b])

    def net_up(jail_id):
        nxt = rt.spawn()                      # completes while this net_up is in flight
        assert rt.is_ready(nxt)
        exc = JailError("uplink_replaced", "stale view")
        exc.info = {"current_gen": 555}
        raise exc
    jail.net_up = net_up
    with pytest.raises(JailError):
        rt.configure_network(first, TOR)
    assert rt.current_gen(NET.uplink) == 556


def test_a_refusal_and_a_spawn_each_record_their_generation(tmp_path):
    """U8 #3: ``spawn_no_current`` and ``rt_sentinel_always`` mutations go red."""
    jail = _NetJail(tmp_path)
    rt = _runtime(tmp_path, [_handle(jail, _GuestHelper(), "a", net=_gen(555)),
                             _handle(jail, _GuestHelper(), "b", net=_gen(556))])
    s = rt.spawn()
    assert rt.current_gen(NET.uplink) == 555
    assert rt.is_ready(s)
    _refuse(jail, 556)
    with pytest.raises(JailError):
        rt.configure_network(s, TOR)
    assert rt.current_gen(NET.uplink) == 556
    rt.spawn()
    assert rt.current_gen(NET.uplink) == 556


def test_a_vanished_veth_retires_only_its_own_slot(tmp_path):
    """Ruling C: an uplink_replaced without current_gen proves only THIS jail's path is gone;
    its siblings on the same (unchanged) gateway stay capable and are kept."""
    jail = _NetJail(tmp_path)
    rt = _runtime(tmp_path, [_handle(jail, _GuestHelper(), f"s{i}", net=_gen(555))
                             for i in range(2)])
    one, two = rt.spawn(), rt.spawn()
    assert rt.is_ready(one) and rt.is_ready(two)
    _vanish(jail)
    with pytest.raises(JailError):
        rt.configure_network(one, TOR)
    assert rt.current_gen(NET.uplink) == 555
    assert not rt.slot_net_capable(one)                       # one-use: net_evidence={}
    assert rt.slot_net_capable(two) and rt.maintain_idle(two) is True


def test_dead_generation_slots_never_fail_the_egress_job(tmp_path, monkeypatch):
    """U8 #5 (the round-4 T1 dispatcher case): 4 idle slots whose veths died with the gateway
    -- each net_up is uplink_replaced; the egress job is never FAILED and spends no budget."""
    jail = _NetJail(tmp_path)
    rt = _runtime(tmp_path, [_handle(jail, _GuestHelper(), f"d{i}", net=_gen(555))
                             for i in range(4)])
    rt_slots = [rt.spawn() for _ in range(4)]
    assert all(rt.is_ready(s) for s in rt_slots)
    _vanish(jail)
    d, store, job, pool, attempts = _refusing_dispatcher(tmp_path, monkeypatch, RuntimeError())

    def configure(slot, p, route=None):
        attempts.append(1)
        return rt.configure_network(rt_slots.pop(0), p)
    pool.configure_network = configure
    d._NET_REQUEUE_BACKOFF_S = (0.0, 0.0, 0.0)
    _drive(store, job, [d], limit=4)
    j = store.get(job.job_id)
    assert len(attempts) == 4
    assert j.status is JobStatus.QUEUED and j.net_setup_attempts == 0


# --------------------------------------------------------------------------- U3
def test_a_weak_identity_helper_gets_an_offline_tier(monkeypatch, tmp_path):
    """Ruling B: with only the inode the helper offers no uplink; the FC tier builds and serves
    OFFLINE (no networked base, never refused) and egress goes cold."""
    jail = _NetJail(tmp_path)
    jail.identity = "inode"
    rt = _select(monkeypatch, tmp_path, jail)
    assert rt is not None and rt._jailed and rt._net_uplink() == ""
    assert not rt.supports_net_policy(TOR)
    (tmp_path / "s").mkdir()
    strong = _NetJail(tmp_path / "s")
    strong.identity = "nsid"
    assert _select(monkeypatch, tmp_path, strong)._net_uplink() == "mailtor"


# --------------------------------------------------------------------------- U4
def test_a_verified_slot_is_not_hidden_by_a_later_mark(tmp_path):
    """U4: the base is marked AFTER guest #1 answered; that verified idle slot still serves
    egress (claim_networked returns a slot whenever a capable idle slot exists)."""
    logging.disable(logging.CRITICAL)
    try:
        jail = _NetJail(tmp_path)
        rt = _runtime(tmp_path, [])
        rt._manager = _GwMgr(jail, {"gen": 555}, capable=lambda n: n == 1)
        rt._net_probe_backoff_s = 0.0
        pool = _pool(rt, 2)
        _run(pool, 400)
        assert rt.net_incapable_generations() == {7}
        verified = [s for s in pool._slots.values() if s.state.name == "IDLE"
                    and rt._get(s.slot_id).network_capable is True]
        assert verified
        assert rt.supports_net_policy(TOR)
        assert pool.claim_networked(timeout_s=0, personality=TOR) is not None
    finally:
        logging.disable(logging.NOTSET)


# --------------------------------------------------------------------------- U5
def _sample(name):
    from prometheus_client import REGISTRY
    return REGISTRY.get_sample_value(name) or 0.0


def _mark_and_lift(rt, jail):
    rt._net_probe_backoff_s = 0.0
    rt.NET_PROBE_FAILURES = 1
    rt.NET_BASE_RECYCLES = 0
    bad = _handle(jail, _GuestHelper(capable=False), "bad", net=_gen(555))
    good = _handle(jail, _GuestHelper(), "good", net=_gen(555))
    rt._manager = _Mgr([bad, good])
    s1 = rt.spawn()
    rt.is_ready(s1)
    rt.maintain_idle(s1)
    assert rt.net_incapable_generations() == {7}
    s2 = rt.spawn()
    rt.is_ready(s2)
    assert rt.net_incapable_generations() == set()


@pytest.mark.parametrize("cascade", [False, True])
def test_marking_and_lifting_a_base_are_counted_at_the_source(tmp_path, cascade):
    """U5: blastbox_fc_net_base_{marked,unmarked}_total move where the mark is set and lifted
    -- also behind a CascadingRuntime (nothing to forward)."""
    jail = _NetJail(tmp_path)
    rt = _runtime(tmp_path, [])
    if cascade:
        from blastbox.host.runtime.cascade import CascadingRuntime, Tier
        CascadingRuntime([Tier("firecracker", rt, 1)])
    m0 = _sample("blastbox_fc_net_base_marked_total")
    u0 = _sample("blastbox_fc_net_base_unmarked_total")
    _mark_and_lift(rt, jail)
    assert _sample("blastbox_fc_net_base_marked_total") == m0 + 1
    assert _sample("blastbox_fc_net_base_unmarked_total") == u0 + 1


def test_the_pool_has_no_net_health_surface():
    from blastbox.host.pool import WarmPool
    assert not hasattr(WarmPool, "net_health")


# --------------------------------------------------------------------------- marla round 7 (W3)
def test_a_pending_helper_that_stays_pending_gets_an_offline_tier(monkeypatch, tmp_path):
    """Ruling M: pending is re-asked a bounded number of times; still pending is treated like
    inode for this dispatcher -- the warm tier builds OFFLINE (never a NIC base the helper
    will refuse), egress runs cold."""
    from blastbox.host.runtime import fc_snapshot_runtime as sr

    monkeypatch.setattr(sr, "_PENDING_HELLO_WAIT_S", 0.0)
    jail = _NetJail(tmp_path)
    jail.identity = "pending"
    asked = []
    jail.hello = lambda: asked.append(1)
    rt = _select(monkeypatch, tmp_path, jail)
    assert rt is not None and rt._net_uplink() == ""
    assert len(asked) == sr._PENDING_HELLO_TRIES


def test_a_pending_helper_that_latches_strong_keeps_the_networked_tier(monkeypatch, tmp_path):
    from blastbox.host.runtime import fc_snapshot_runtime as sr

    monkeypatch.setattr(sr, "_PENDING_HELLO_WAIT_S", 0.0)
    jail = _NetJail(tmp_path)
    jail.identity = "pending"

    def hello():
        jail.identity = "cookie"
    jail.hello = hello
    rt = _select(monkeypatch, tmp_path, jail)
    assert rt is not None and rt._net_uplink() == "mailtor"
