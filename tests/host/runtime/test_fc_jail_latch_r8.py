"""Marla round 8. X2 (ruling O): the pending re-probe never queues, never runs under the global
lock, and hello reports one identity snapshot. X3 (ruling P): ruling M's latch must rebind the PRODUCTION inspector (Helper built without an injected
ns_inspect) and rewrite uplinks.json. Every delta test injects FakeNs, which ignores
self.identity, so reverting the rebind to `method = ...; lambda: _inspect_netns(path, method)`
(or dropping the map rewrite) leaves the whole runtime+preflight suite green."""
import json
import threading
import time

from blastbox.host.runtime import fc_jail_helper as h
from .test_fc_jail_helper import _cfg
from .test_fc_jail_net import NetEnv, _code


def test_a_latch_rebinds_the_production_inspector(tmp_path):
    helper = h.Helper(_cfg(tmp_path), apparmor_enabled=False, identity="pending")
    helper._probe = lambda: "inode"
    helper._identity_next = 0.0
    helper._reprobe_identity()
    assert helper.identity == "inode"
    info = helper._ns_inspect("/proc/self/ns/net")     # pending would raise EAGAIN here
    assert info.nsid is None


def test_a_latch_rewrites_the_uplink_map(tmp_path):
    up = h.Uplink(name="mailtor", netns="gw", kind="routed", max_jails=4)
    helper = h.Helper(_cfg(tmp_path, uplinks=(up,)), apparmor_enabled=False, identity="pending",
                      fchown=lambda *a: None)
    path = tmp_path / "x.uplinks.json"
    helper.write_uplink_map(path)
    assert json.loads(path.read_text())["identity"] == "pending"
    helper._probe = lambda: "cookie"
    helper._identity_next = 0.0
    helper._reprobe_identity()
    assert json.loads(path.read_text())["identity"] == "cookie"


PROBE_S = 1.2     # > _IDENTITY_REPROBE_S (1.0); production's cookie join is up to 2.0 s


def _slow(net, calls, result="pending"):
    def probe():
        calls.append(net.helper._lock._is_owned())
        time.sleep(PROBE_S)
        return result
    return probe


def test_concurrent_hellos_share_one_probe(tmp_path):
    """Rate limit: the stamp is taken BEFORE a probe that outlasts it, so callers queued on
    _identity_lock each run another probe back to back (N callers = N x 2 s)."""
    net = NetEnv(tmp_path)
    net.helper.identity, net.helper._identity_next = "pending", 0.0
    calls: list = []
    net.helper._probe = _slow(net, calls)
    ts = [threading.Thread(target=lambda: net.helper.op_hello(net.owner, {"op": "hello"}, []))
          for _ in range(3)]
    t0 = time.monotonic()
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    assert len(calls) == 1 and time.monotonic() - t0 < 2 * PROBE_S


def test_a_networked_spawn_never_probes_under_the_global_lock(tmp_path):
    net = NetEnv(tmp_path)
    net.gen()
    net.helper.identity, net.helper._identity_next = "pending", 0.0
    calls: list = []
    net.helper._probe = _slow(net, calls)
    assert _code(lambda: net.spawn_restore()) == "uplink_unavailable"
    assert not any(calls) and len(calls) <= 1


def test_hello_reports_one_identity_snapshot(tmp_path):
    """A latch landing between hello's per-uplink loop and its return must not pair a strong
    top-level identity with 'netns identity pending' uplinks (root preflight then FAILs)."""
    net = NetEnv(tmp_path)
    net.helper.identity, net.helper._identity_next = "pending", float("inf")
    helper = net.helper
    import dataclasses

    class FlipAfterLoop(tuple):
        def __iter__(self):
            yield from tuple.__iter__(self)
            helper.identity = "cookie"              # another thread's latch, after the loop
    cfg = dataclasses.replace(helper.cfg)
    object.__setattr__(cfg, "uplinks", FlipAfterLoop(helper.cfg.uplinks))
    helper.cfg = cfg
    helper.identity = "pending"
    reply, _ = helper.op_hello(net.owner, {"op": "hello"}, [])
    errs = {u.get("error") for u in reply["uplinks"].values()}
    assert not (reply["identity"] not in ("pending", "inode") and h.PENDING_IDENTITY in errs)
