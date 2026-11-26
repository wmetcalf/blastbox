"""Networked warm restores: multi-model review round 4 (T2, T3, T4)."""
from __future__ import annotations

import logging

import pytest

from blastbox.host.runtime.fc_jail import JailError, JailNet

from .test_fc_net_marla2 import _pool
from .test_fc_net_restore import NET, TOR, _GuestHelper, _handle, _NetJail, _runtime


def _gen(n):
    return JailNet(**{**NET.__dict__, "uplink_gen": n})


class _GwMgr:
    """Restores slots on whatever gateway generation is current, base epoch ``epoch``."""

    def __init__(self, jail, gw, *, capable=lambda n: True, epoch=7):
        self.jail, self.gw, self.capable, self.epoch, self.restored = jail, gw, capable, epoch, []

    def build(self):
        return object()

    def pinned_epoch(self, slot_id):
        return self.epoch["v"] if isinstance(self.epoch, dict) else self.epoch

    def restore(self, slot_id):
        self.restored.append(slot_id)
        n = len(self.restored)
        hd = _handle(self.jail, _GuestHelper(capable=self.capable(n)), f"j{n}",
                     net=_gen(self.gw["gen"]))
        hd.kill = lambda: None
        return hd


def _run(pool, n=1):
    for _ in range(n):
        pool._promote_warming()
        pool.tick()


def _refuse(jail, current):
    def net_up(jail_id):
        exc = JailError("uplink_replaced", "gateway replaced")
        exc.info = {"current_gen": current}
        raise exc
    jail.net_up = net_up


# --------------------------------------------------------------------------- T2
def test_a_generation_that_becomes_current_again_is_usable(tmp_path):
    """A->B->A failback: no add-only denylist -- stale means "differs from the gateway the
    helper reports NOW"."""
    jail, gw = _NetJail(tmp_path), {"gen": 555}
    rt = _runtime(tmp_path, [])
    rt._manager = _GwMgr(jail, gw)
    rt._net_probe_backoff_s = 0.0
    pool = _pool(rt, 2)
    _run(pool, 5)
    orig = jail.net_up
    # B becomes current: a job on an A slot learns it
    gw["gen"] = 556
    _refuse(jail, 556)
    slot = pool.claim_networked(timeout_s=0, personality=TOR)
    with pytest.raises(JailError):
        rt.configure_network(slot, TOR)
    pool.release(slot, dirty=True, fault="unknown")
    jail.net_up = orig
    _run(pool, 20)
    # A again (the inode or id of the original comes back as current)
    gw["gen"] = 555
    _refuse(jail, 555)
    slot = pool.claim_networked(timeout_s=0, personality=TOR)
    if slot is not None:
        with pytest.raises(JailError):
            rt.configure_network(slot, TOR)
        pool.release(slot, dirty=True, fault="unknown")
    jail.net_up = orig
    before = len(rt._manager.restored)
    _run(pool, 300)
    assert len(rt._manager.restored) - before <= 2 + 2          # no restore churn
    assert rt.supports_net_policy(TOR)
    assert any(rt.slot_net_capable(s) for s in pool._slots.values())
    assert not hasattr(rt, "_stale_uplink_gens") and "_stale_uplink_gens" not in rt.__dict__


def test_only_slots_of_a_non_current_gateway_are_stale(tmp_path):
    jail = _NetJail(tmp_path)
    old = [_handle(jail, _GuestHelper(), f"o{i}", net=_gen(555)) for i in range(2)]
    rt = _runtime(tmp_path, old)
    slots = [rt.spawn() for _ in old]
    for s in slots:
        assert rt.is_ready(s)
    _refuse(jail, 556)
    with pytest.raises(JailError):
        rt.configure_network(slots[0], TOR)
    assert not rt.slot_net_capable(slots[1])
    assert rt.maintain_idle(slots[1]) is False                  # recycled, no blame
    rt._current_gen[NET.uplink] = 555                           # A is current again
    assert rt.slot_net_capable(slots[1])


# --------------------------------------------------------------------------- T3
def test_a_mostly_healthy_base_is_never_condemned(tmp_path):
    """2 of every 3 guests answer at readiness: each success resets the base's count."""
    logging.disable(logging.CRITICAL)
    try:
        jail = _NetJail(tmp_path)
        rt = _runtime(tmp_path, [])
        rt._manager = _GwMgr(jail, {"gen": 555}, capable=lambda n: n % 3 != 0)
        rt._net_probe_backoff_s = 0.0
        pool = _pool(rt, 3)
        for _ in range(200):
            _run(pool, 3)
            capable_idle = any(rt.slot_net_capable(s) for s in pool._slots.values()
                               if s.state.name == "IDLE")
            s = pool.claim_networked(timeout_s=0, personality=TOR)
            assert (s is not None) == capable_idle
            if s is not None:
                pool.release(s, dirty=True)
        assert rt.net_incapable_generations() == set()
    finally:
        logging.disable(logging.NOTSET)


def test_a_successful_probe_lifts_a_bases_mark(tmp_path):
    jail = _NetJail(tmp_path)
    rt = _runtime(tmp_path, [_handle(jail, _GuestHelper(), "j1", net=_gen(555))])
    rt._manager.pinned_epoch = lambda sid: 7  # type: ignore[attr-defined]
    _, incapable, *_ = rt._gen_state()
    incapable.add(7)
    assert rt.net_incapable_generations() == {7}
    slot = rt.spawn()
    assert rt.is_ready(slot)                  # its readiness probe answers: the mark lifts
    assert rt.net_incapable_generations() == set()
    assert rt.supports_net_policy(TOR)


# --------------------------------------------------------------------------- T4
def test_the_mark_is_per_generation_and_a_rebuild_starts_clean(tmp_path):
    jail = _NetJail(tmp_path)
    epoch = {"v": 7}
    rt = _runtime(tmp_path, [])
    rt._manager = _GwMgr(jail, {"gen": 555}, capable=lambda n: epoch["v"] == 8, epoch=epoch)
    rt._net_probe_backoff_s = 0.0
    pool = _pool(rt, 2)
    for _ in range(300):
        _run(pool)
    assert rt.net_incapable_generations() == {7}
    epoch["v"] = 8                            # rebuilt: a new base generation
    for s in list(pool._slots.values()):
        pool._reap_slot(s) if hasattr(pool, "_reap_slot") else None
    for h in list(rt._handles.values()):
        h.net_base_gen = 8 if h.network_capable else h.net_base_gen
    hd = _handle(jail, _GuestHelper(), "fresh", net=_gen(555))
    rt._manager.restore = lambda sid: hd  # type: ignore[method-assign]
    slot = rt.spawn()
    assert rt.is_ready(slot) and rt.slot_net_capable(slot)
    assert 8 not in rt.net_incapable_generations()


def test_a_manager_without_pinned_epoch_never_marks_none(tmp_path):
    jail = _NetJail(tmp_path)
    rt = _runtime(tmp_path, [])

    class _NoEpoch:
        def __init__(self):
            self.restored = []

        def build(self):
            return object()

        def restore(self, slot_id):
            self.restored.append(slot_id)
            hd = _handle(jail, _GuestHelper(capable=False), f"j{len(self.restored)}")
            hd.kill = lambda: None
            return hd
    rt._manager = _NoEpoch()
    rt._net_probe_backoff_s = 0.0
    pool = _pool(rt, 1)
    for _ in range(100):
        _run(pool)
    assert None not in rt.net_incapable_generations()
    assert rt.net_incapable_generations() == set()


def test_the_pool_exposes_the_mark_for_health(tmp_path):
    rt = _runtime(tmp_path, [])
    _, incapable, *_ = rt._gen_state()
    incapable.add(7)
    pool = _pool(rt, 0)
    assert pool.net_health() == {"net_incapable_generations": [7]}
