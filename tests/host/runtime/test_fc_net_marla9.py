"""Marla round 9 pins. Y2 (PR3): the adopted OSError hardening of ruling O -- supersedes round
8's judge-only test_f2, which expected the OSError to escape op_hello. Y3 (ruling Q, accepted
residual) heal cases are added on the warm-restore branch."""
import errno
import logging
import time

from .test_fc_jail_net import NetEnv, _code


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
