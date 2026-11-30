"""Networked warm restores: multi-model review round 6 (V2, V4).

V4 (ruling H): a base's net-incapable mark and recycle count are dropped at spawn once no live
slot is of that base, and each dropped mark counts as unmarked.

The mark is keyed on the base generation (build epoch) and lifted ONLY by a successful probe of
a slot of THAT base (_probe_net). Once the base is rebuilt (max-age rotation, invalidate_base),
no slot of it is ever probed again, so the mark is never lifted and
blastbox_fc_net_base_unmarked_total never counts it. Ruling D replaced the net_health surface
("base generations marked net-incapable") with the two counters; marked - unmarked, the only
way to read "bases marked now" from them, stays > 0 for the life of the process. The ERROR line
itself promises the condition lasts "until the base is rebuilt".
"""
import logging

from prometheus_client import REGISTRY

import pytest

from .test_fc_net_marla4 import _gen, _refuse
from .test_fc_net_restore import NET, TOR, _GuestHelper, _handle, _NetJail, _runtime


def _sample(name):
    return REGISTRY.get_sample_value(name) or 0.0


class _EpochMgr:
    """Restores slots of base ``epoch['v']``; guests of base 7 never answer, later ones do."""

    def __init__(self, jail, epoch):
        self.jail, self.epoch, self.n, self.pins = jail, epoch, 0, {}

    def build(self):
        return object()

    def pinned_epoch(self, slot_id):
        return self.pins[slot_id]

    def restore(self, slot_id):
        self.n += 1
        base = self.epoch["v"]
        self.pins[slot_id] = base
        hd = _handle(self.jail, _GuestHelper(capable=base != 7), f"j{self.n}", net=_gen(555))
        hd.kill = lambda: None
        return hd


def test_a_rebuilt_base_leaves_its_mark_and_the_counters_unbalanced(tmp_path, caplog):
    logging.disable(logging.NOTSET)
    jail = _NetJail(tmp_path)
    rt = _runtime(tmp_path, [])
    epoch = {"v": 7}
    rt._manager = _EpochMgr(jail, epoch)
    rt._net_probe_backoff_s = 0.0
    rt.NET_PROBE_FAILURES = 1
    rt.NET_BASE_RECYCLES = 0
    m0 = _sample("blastbox_fc_net_base_marked_total")
    u0 = _sample("blastbox_fc_net_base_unmarked_total")

    bad = rt.spawn()                        # a slot of base 7: its guest never answers
    rt.is_ready(bad)
    with caplog.at_level(logging.ERROR):
        rt.maintain_idle(bad)                # -> base 7 marked
    assert rt.net_incapable_generations() == {7}
    promise = [r.getMessage() for r in caplog.records if "net_base_incapable" in r.getMessage()]
    rt.reap(bad)                             # base 7's last slot is gone

    epoch["v"] = 8                           # the base is rebuilt (max-age rotation, invalidate)
    good = [rt.spawn() for _ in range(3)]
    assert all(rt.is_ready(s) for s in good)
    assert rt.supports_net_policy(TOR)       # the new base is healthy and networked

    marked = _sample("blastbox_fc_net_base_marked_total") - m0
    unmarked = _sample("blastbox_fc_net_base_unmarked_total") - u0
    live_bases = {rt._get(s.slot_id).net_base_gen for s in good}
    assert promise
    # No live slot is of a marked base, yet the mark (and the counters' imbalance) remain.
    assert 7 not in live_bases
    assert rt.net_incapable_generations() == set(), "a dead base's mark is never lifted"
    assert marked - unmarked == 0, "marked - unmarked stays 1 after the rebuild, forever"


class _NeverAnswersMgr(_EpochMgr):
    """An image whose guest network helper never answers (S3's motivating case): EVERY base."""

    def restore(self, slot_id):
        self.n += 1
        self.pins[slot_id] = self.epoch["v"]
        hd = _handle(self.jail, _GuestHelper(capable=False), f"j{self.n}", net=_gen(555))
        hd.kill = lambda: None
        return hd


def test_each_rotation_of_a_never_answering_image_adds_a_mark_nothing_removes(tmp_path):
    logging.disable(logging.CRITICAL)
    try:
        jail = _NetJail(tmp_path)
        rt = _runtime(tmp_path, [])
        epoch = {"v": 7}
        rt._manager = _NeverAnswersMgr(jail, epoch)
        rt._net_probe_backoff_s = 0.0
        rt.NET_PROBE_FAILURES = 1
        rt.NET_BASE_RECYCLES = 0
        m0 = _sample("blastbox_fc_net_base_marked_total")
        u0 = _sample("blastbox_fc_net_base_unmarked_total")
        for base in (7, 8, 9, 10):            # four max-age rotations (default every 6 h)
            epoch["v"] = base
            s = rt.spawn()
            rt.is_ready(s)
            rt.maintain_idle(s)
            rt.reap(s)                          # the previous base's slots are gone
        gauge = (_sample("blastbox_fc_net_base_marked_total") - m0
                 - (_sample("blastbox_fc_net_base_unmarked_total") - u0))
        assert gauge == len(rt.net_incapable_generations()) <= 1
        assert set(rt._gen_state()[0]) <= {10}
    finally:
        logging.disable(logging.NOTSET)


def test_a_live_slots_base_keeps_its_mark(tmp_path):
    """Pruning keeps every base a LIVE slot still restores from."""
    logging.disable(logging.CRITICAL)
    try:
        jail = _NetJail(tmp_path)
        rt = _runtime(tmp_path, [])
        epoch = {"v": 7}
        rt._manager = _NeverAnswersMgr(jail, epoch)
        rt._net_probe_backoff_s = 0.0
        rt.NET_PROBE_FAILURES = 1
        rt.NET_BASE_RECYCLES = 0
        s = rt.spawn()
        rt.is_ready(s)
        rt.maintain_idle(s)                     # base 7 marked; its slot stays (offline)
        epoch["v"] = 8
        rt.spawn()
        assert rt.net_incapable_generations() == {7}
    finally:
        logging.disable(logging.NOTSET)


# --------------------------------------------------------------------------- V2 (ruling J)
def test_a_start_order_miss_is_bounded_and_heals(tmp_path):
    """Accepted residual: a restore that STARTED earlier but verified the replacement gateway
    later loses to a later-started one; the stale verdict costs one recycled slot and one
    blame-free requeue, and the next observation heals it."""
    jail = _NetJail(tmp_path)
    b = _handle(jail, _GuestHelper(), "b", net=_gen(555))
    rt = _runtime(tmp_path, [b])
    seq_a = rt._next_gen_seq()                       # restore A starts, stalls pre-verify
    s_b = rt.spawn()                                 # B: later seq, verified on 555
    assert rt.is_ready(s_b)
    rt._observe_gen(NET.uplink, seq_a, 556)          # A verified the replacement, completes
    assert rt.current_gen(NET.uplink) == 555         # the residual: newest verification lost
    _refuse(jail, 556)
    with pytest.raises(Exception) as exc:
        rt.configure_network(s_b, TOR)
    assert getattr(exc.value, "code", None) == "uplink_replaced"   # stale: no budget charged
    assert rt.current_gen(NET.uplink) == 556         # healed by the next observation


# --------------------------------------------------------------------------- marla round 7
def test_a_concurrent_prune_waits_for_the_lock_and_counts_nothing_twice(tmp_path, monkeypatch):
    """W1 (ruling K): deterministic, not a timing race -- the first unmark starts a second
    prune on another thread. With the lock held across the scan and the removals, the second
    blocks, then finds nothing: total unmarks == marks held, and neither thread raises."""
    import threading

    from blastbox.host.runtime import fc_snapshot_runtime as sr

    rt = _runtime(tmp_path, [])
    recycles, incapable = rt._gen_state()
    for b in (7, 8):
        recycles[b] = 4
        incapable.add(b)
    real = sr.FC_NET_BASE_UNMARKED_TOTAL
    counted, errors, threads = [], [], []

    def second():
        try:
            rt._prune_base_state(10)
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)

    class Spy:
        def inc(self, n=1):
            counted.append(1)
            real.inc(n)
            if len(counted) == 1:
                t = threading.Thread(target=second)
                threads.append(t)
                t.start()
                t.join(0.3)
    monkeypatch.setattr(sr, "FC_NET_BASE_UNMARKED_TOTAL", Spy())
    rt._prune_base_state(10)
    for t in threads:
        t.join(5)
    assert not errors
    assert len(counted) == 2 and rt.net_incapable_generations() == set()
    assert rt._gen_state()[0] == {}


def test_a_published_handle_already_carries_its_base(tmp_path):
    """W1 (ruling K): net_base_gen is set BEFORE the handle is published in _handles."""
    jail = _NetJail(tmp_path)
    rt = _runtime(tmp_path, [])
    rt._manager = _EpochMgr(jail, {"v": 8})

    class Checked(dict):
        def __setitem__(self, key, value):
            assert getattr(value, "net_base_gen", None) == 8, "published without its base"
            super().__setitem__(key, value)
    rt._handles = Checked()
    rt.spawn()


def test_reaping_a_dead_bases_last_slot_drops_its_mark(tmp_path):
    """W2 (ruling K): reap() prunes too -- an idle full pool spawns nothing."""
    logging.disable(logging.CRITICAL)
    try:
        jail = _NetJail(tmp_path)
        rt = _runtime(tmp_path, [])
        epoch = {"v": 7}
        rt._manager = _NeverAnswersMgr(jail, epoch)
        rt._net_probe_backoff_s = 0.0
        rt.NET_PROBE_FAILURES = 1
        rt.NET_BASE_RECYCLES = 0
        m0 = _sample("blastbox_fc_net_base_marked_total")
        u0 = _sample("blastbox_fc_net_base_unmarked_total")
        s = rt.spawn()
        rt.is_ready(s)
        rt.maintain_idle(s)                     # base 7 marked; its slot stays (offline)
        epoch["v"] = 8
        rt.spawn()                              # replacement while base 7's slot is live
        rt.reap(s)                              # base 7's last slot
        live = {getattr(h, "net_base_gen", None) for h in rt._handles.values()}
        held = (_sample("blastbox_fc_net_base_marked_total") - m0
                - (_sample("blastbox_fc_net_base_unmarked_total") - u0))
        assert rt.net_incapable_generations() <= live
        assert held == len(rt.net_incapable_generations())
        assert 7 not in rt._gen_state()[0]
    finally:
        logging.disable(logging.NOTSET)


@pytest.mark.skipif(not __import__("os").environ.get("BLASTBOX_SOAK"),
                    reason="soak test (BLASTBOX_SOAK=1): the real spawn() raced from 2 threads")
def test_soak_concurrent_spawns_race_the_prune(tmp_path):
    import sys
    import threading
    from types import SimpleNamespace

    from blastbox.host.runtime.fc_snapshot_runtime import SnapshotSlotRuntime

    from .test_fc_net_restore import _net_cfg

    class Mgr:
        def __init__(self, tmp):
            self.tmp = tmp

        def build(self):
            return object()

        def restore(self, slot_id):
            wd = self.tmp / "slots" / slot_id
            wd.mkdir(parents=True, exist_ok=True)
            return SimpleNamespace(vsock_uds=str(wd / "vsock.sock"), jail_net=None,
                                   kill=lambda: None)

        def pinned_epoch(self, slot_id):
            return 10

        def release(self, slot_id):
            pass
    old = sys.getswitchinterval()
    sys.setswitchinterval(1e-6)
    leaked = over = 0
    errs: dict = {}
    try:
        for r in range(1500):
            rt = SnapshotSlotRuntime(_net_cfg(tmp_path, ""), Mgr(tmp_path / str(r)),
                                     settle_s=0.0)
            recycles, incapable = rt._gen_state()
            for b in (7, 8):
                recycles[b] = 4
                incapable.add(b)
            u0 = _sample("blastbox_fc_net_base_unmarked_total")
            got, bar = [], threading.Barrier(2)

            def go():
                bar.wait()
                try:
                    got.append(rt.spawn())
                except Exception as exc:  # noqa: BLE001
                    errs[type(exc).__name__] = errs.get(type(exc).__name__, 0) + 1
            ts = [threading.Thread(target=go) for _ in range(2)]
            for t in ts:
                t.start()
            for t in ts:
                t.join()
            leaked += len(rt._handles) - len(got)
            over += _sample("blastbox_fc_net_base_unmarked_total") - u0 > 2
    finally:
        sys.setswitchinterval(old)
    assert leaked == 0 and over == 0 and not errs
