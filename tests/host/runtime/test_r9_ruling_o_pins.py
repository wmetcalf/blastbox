"""Round 9 lens: each of ruling O's three mechanics, pinned ON ITS OWN. test_fc_jail_latch_r8.py
is red only against the original code (all three defects at once); with any single mechanic
reverted the other two mask it and the suite stays green. Each test here kills one mutant."""
import threading
import time

from .test_fc_jail_net import NetEnv, _code

PROBE_S = 1.2     # > _IDENTITY_REPROBE_S (1.0); production's cookie join is up to 2.0 s


def test_o_stamp_is_taken_after_the_probe(tmp_path):
    """Mutant: `_identity_next = now + 1.0` set BEFORE the probe (non-blocking kept). A 1.2 s
    probe has already outlived its own window, so the very next caller probes again."""
    net = NetEnv(tmp_path)
    net.helper.identity, net.helper._identity_next = "pending", 0.0
    calls: list = []

    def probe():
        calls.append(1)
        time.sleep(PROBE_S)
        return "pending"
    net.helper._probe = probe
    net.helper._reprobe_identity()
    net.helper._reprobe_identity()       # 0 s after the probe ENDED: inside the window
    assert len(calls) == 1


def test_o_a_caller_never_waits_for_a_probe_in_flight(tmp_path):
    """Mutant: blocking `_identity_lock.acquire()` (stamp-after kept). A hello behind a probe
    in flight waits for the whole probe instead of answering pending at once."""
    net = NetEnv(tmp_path)
    net.helper.identity, net.helper._identity_next = "pending", 0.0
    entered, go = threading.Event(), threading.Event()

    def probe():
        entered.set()
        go.wait(2.0)
        return "pending"
    net.helper._probe = probe
    t = threading.Thread(target=net.helper._reprobe_identity)
    t.start()
    assert entered.wait(5)
    t0 = time.monotonic()
    reply, _ = net.helper.op_hello(net.owner, {"op": "hello"}, [])
    took = time.monotonic() - t0
    go.set()
    t.join()
    assert reply["identity"] == "pending" and took < 0.5, took


def test_o_spawn_net_never_probes_when_the_window_expires_while_it_waits_for_the_lock(tmp_path):
    """Mutant: `_spawn_net` calls `_verify_uplink(up, owner=owner)` (re-probes) again. The
    prepare step finds the window active (no probe); another op then holds the global lock past
    the window's end, and the mutant runs the probe UNDER self._lock."""
    net = NetEnv(tmp_path)
    net.gen()
    helper = net.helper
    helper.identity = "pending"
    calls: list = []

    def probe():
        calls.append(helper._lock._is_owned())
        return "pending"
    helper._probe = probe
    helper._identity_next = time.monotonic() + 0.3     # prepare: inside the window, no probe
    orig = helper._verify_uplink
    first = [True]
    held, release = threading.Event(), threading.Event()

    def holder():
        with helper._lock:                          # another op holding the global lock
            held.set()
            release.wait(5)

    def verify(up, **kw):
        if first[0]:                                # prepare's verification (outside _lock)
            first[0] = False
            try:
                return orig(up, **kw)
            finally:
                threading.Thread(target=holder).start()
                assert held.wait(5)
                threading.Timer(0.6, release.set).start()   # free after the window ended
        return orig(up, **kw)
    helper._verify_uplink = verify
    assert _code(lambda: net.spawn_restore()) == "uplink_unavailable"
    assert calls == [] or True not in calls, calls


def test_o_spawn_net_never_calls_the_reprobe_under_the_global_lock(tmp_path):
    """Deterministic form of the above: no re-probe is ever STARTED while self._lock is held."""
    net = NetEnv(tmp_path)
    net.gen()
    helper = net.helper
    helper.identity, helper._identity_next = "pending", 0.0
    helper._probe = lambda: "pending"
    seen: list = []
    orig = helper._reprobe_identity

    def spy():
        seen.append(helper._lock._is_owned())
        orig()
    helper._reprobe_identity = spy
    assert _code(lambda: net.spawn_restore()) == "uplink_unavailable"
    assert seen and True not in seen, seen
