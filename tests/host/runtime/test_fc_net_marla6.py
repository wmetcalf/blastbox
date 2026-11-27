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
