"""Marla round 9 pins. Y2 (PR3): the adopted OSError hardening of ruling O -- supersedes round
8's judge-only test_f2, which expected the OSError to escape op_hello. Y3 (ruling Q, accepted
residual): a zero-slot base whose epoch moved on keeps its mark only until the next successful
spawn, and the mark gates nothing meanwhile."""
import errno
import logging
import time

import pytest

from .test_fc_jail_net import NetEnv, _code
from .test_fc_net_marla3 import _NoHelperMgr
from .test_fc_net_marla8 import _EpochMgr
from .test_fc_net_restore import _NetJail, _runtime


def test_an_oserror_from_the_reprobe_stays_pending_and_fails_closed(tmp_path, caplog):
    net = NetEnv(tmp_path)
    net.gen()
    helper = net.helper
    helper.identity, helper._identity_next = "pending", 0.0
    calls = []

    def boom():
        calls.append(1)
        raise OSError(errno.EMFILE, "Too many open files")
    helper._probe = boom
    caplog.set_level(logging.WARNING)
    reply, _ = helper.op_hello(net.owner, {"op": "hello"}, [])      # never raises
    assert reply["identity"] == "pending"
    assert [(u["netns_ino"], u["error"]) for u in reply["uplinks"].values()] == [
        (None, "netns identity pending")]
    assert not helper._identity_lock.locked()
    assert helper._identity_next > time.monotonic()                   # the window is stamped
    assert any("identity_reprobe_failed" in r.getMessage() for r in caplog.records)
    helper._identity_next = 0.0
    assert _code(lambda: net.spawn_restore()) == "uplink_unavailable"  # transient, not a crash
    assert helper.identity == "pending" and len(calls) == 2


class _FallbackMgr(_NoHelperMgr):
    """No build_epoch (ruling N's fallback): the pinned epoch is whatever the base is now."""

    def __init__(self, jail):
        super().__init__(jail)
        self.base = 7

    def pinned_epoch(self, slot_id):
        return self.base


@pytest.mark.parametrize("kind", ["build_epoch", "fallback"])
def test_a_zero_slot_base_superseded_after_its_last_reap_heals_on_the_next_spawn(tmp_path, kind):
    rt = _runtime(tmp_path, [])
    mgr = _EpochMgr(_NetJail(tmp_path)) if kind == "build_epoch" else _FallbackMgr(_NetJail(tmp_path))
    rt._manager = mgr
    recycles, incapable = rt._gen_state()
    recycles[7] = 4
    incapable.add(7)
    s = rt.spawn()
    rt.reap(s)                                   # base 7 still current: kept (ruling N)
    if kind == "build_epoch":
        mgr.build_epoch = 8                      # invalidate / max-age swap / age ceiling
    else:
        mgr.base = 8
    assert rt.net_incapable_generations() == {7}  # the residual: no slot, nothing prunes yet
    assert not rt._handles                        # ... and no handle the mark could gate
    s2 = rt.spawn()                               # the first successful spawn of base 8
    assert rt.net_incapable_generations() == set() and recycles == {}
    assert rt._handle_net_usable(rt._get(s2.slot_id))
