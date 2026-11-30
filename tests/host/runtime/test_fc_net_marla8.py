"""Marla round 8, X1 (ruling N): reap()'s prune (ruling K) forgets the CURRENT base. These pin the ruling-N
fix: the manager's current build_epoch (fallback: the last published base) is always live; a
SUPERSEDED base with no live slot is still forgotten on reap (W2 stays fixed)."""
import logging

import pytest

from .test_fc_net_marla2 import _pool
from .test_fc_net_marla3 import _NoHelperMgr
from .test_fc_net_restore import TOR, _NetJail, _runtime


class _EpochMgr(_NoHelperMgr):
    """Like the real SnapshotManager: pinned_epoch == build_epoch at restore time."""

    def __init__(self, jail, epoch=7):
        super().__init__(jail)
        self.build_epoch = epoch
        self._pins = {}

    def restore(self, slot_id):
        self._pins[str(slot_id)] = self.build_epoch
        return super().restore(slot_id)

    def pinned_epoch(self, slot_id):
        return self._pins.get(str(slot_id))


@pytest.fixture(autouse=True)
def _quiet():
    logging.disable(logging.CRITICAL)
    yield
    logging.disable(logging.NOTSET)


@pytest.mark.parametrize("mgr", [_EpochMgr, _NoHelperMgr], ids=["build_epoch", "fallback"])
def test_a_one_slot_pool_of_a_never_answering_base_converges(tmp_path, mgr):
    rt = _runtime(tmp_path, [])
    rt._manager = mgr(_NetJail(tmp_path))
    rt._net_probe_backoff_s = 0.0
    pool = _pool(rt, 1)
    for _ in range(300):
        pool._promote_warming()
        pool.tick()
    n = len(rt._manager.restored)
    assert rt.net_incapable_generations() == {7}
    assert n <= 1 + rt.NET_BASE_RECYCLES + 1
    assert not rt.supports_net_policy(TOR)


def test_the_current_base_keeps_its_mark_when_its_only_slot_is_reaped(tmp_path):
    rt = _runtime(tmp_path, [])
    rt._manager = _EpochMgr(_NetJail(tmp_path))
    recycles, incapable = rt._gen_state()
    recycles[7], _ = 4, incapable.add(7)
    s = rt.spawn()
    rt.reap(s)
    assert rt.net_incapable_generations() == {7} and recycles == {7: 4}


def test_a_superseded_base_is_still_forgotten_when_its_last_slot_is_reaped(tmp_path):
    """W2 must stay fixed: once the manager has moved on (invalidate -> epoch 8), reaping the
    last slot of base 7 drops its mark and count."""
    rt = _runtime(tmp_path, [])
    mgr = _EpochMgr(_NetJail(tmp_path))
    rt._manager = mgr
    recycles, incapable = rt._gen_state()
    recycles[7], _ = 4, incapable.add(7)
    s = rt.spawn()
    mgr.build_epoch = 8                         # invalidate(): the next restore is base 8
    rt.reap(s)
    assert rt.net_incapable_generations() == set() and recycles == {}


def test_a_quarantined_kill_never_prunes_its_base(tmp_path):
    """Ruling N: reap prunes only once the VM is provably gone (a kill() that raised keeps
    everything about the slot, its base's mark included)."""
    rt = _runtime(tmp_path, [])
    mgr = _EpochMgr(_NetJail(tmp_path))
    rt._manager = mgr
    recycles, incapable = rt._gen_state()
    recycles[7], _ = 4, incapable.add(7)
    s = rt.spawn()
    mgr.build_epoch = 8
    from blastbox.host.runtime.fc_snapshot import SnapshotError

    def kill():
        raise RuntimeError("kill failed")
    rt._get(s.slot_id).kill = kill
    with pytest.raises(SnapshotError, match="quarantining"):
        rt.reap(s)
    assert rt.net_incapable_generations() == {7}
