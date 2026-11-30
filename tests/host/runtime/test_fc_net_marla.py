"""Networked warm restores: fixes for the multi-model review (C1-C6, C10, C11; D4).

D4 (Will): an egress slot whose network cannot be brought up before any input is sent --
incapable slot, gateway replaced, net_up refused, bad resolver config -- is released unhealthy
and the job REQUEUED: not a terminal FAILED, not a worker fault. Egress claims take a
network-capable slot.
"""
from __future__ import annotations

import io
import json
from types import SimpleNamespace

import pytest

from blastbox.host.netpolicy import Personality
from blastbox.host.runtime.fc_jail import JailError

from .test_fc_net_restore import GEN, UPLINK, _GuestHelper, _handle, _net_launcher, _NetJail, _runtime

TOR = Personality(name="mailtor", exit_driver="tor", config={"fc_uplink": UPLINK})


# --------------------------------------------------------------------------- C1: guest helper
class _Conn:
    def __init__(self, data: bytes, *, broken: bool = False) -> None:
        self.data, self.broken, self.sent = data, broken, b""

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def settimeout(self, t):
        pass

    def makefile(self, mode):
        return io.BytesIO(self.data)

    def sendall(self, b):
        if self.broken:
            raise BrokenPipeError(32, "Broken pipe")
        self.sent += b


def _serve(monkeypatch, conns):
    import blastbox.worker.fc_network as fn

    queue = list(conns)

    class Server:
        def __init__(self, *a, **k):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def bind(self, addr):
            pass

        def listen(self, n):
            pass

        def accept(self):
            if not queue:
                raise StopIteration("no more connections")
            return queue.pop(0)

    mod = SimpleNamespace(AF_VSOCK=40, SOCK_STREAM=1, VMADDR_CID_ANY=0xFFFFFFFF,
                          VMADDR_CID_HOST=2, socket=Server)
    monkeypatch.setattr(fn, "socket", mod)
    monkeypatch.setattr(fn, "apply_configuration", lambda req: {"version": "fc-network/1",
                                                                 "digest": "d"})
    with pytest.raises(StopIteration):     # only an exhausted accept() ends this test's loop
        fn.serve()
    return queue


@pytest.mark.parametrize("first", [b"", b"{not json\n", b"x" * 5000, b'{"op":"capabilities"}'])
def test_an_aborted_or_malformed_probe_never_ends_the_guest_helper(monkeypatch, first):
    """C1: EOF / a garbled frame used to reply an error and RETURN: the next probe or config
    found no listener."""
    probe = _Conn(b'{"op":"capabilities"}\n')
    left = _serve(monkeypatch, [(_Conn(first), (2, 1)), (probe, (2, 2))])
    assert left == []
    assert b"fc-network/1" in probe.sent           # the NEXT probe got a real answer (R12)


def test_a_probe_reply_to_a_vanished_host_never_kills_the_helper(monkeypatch):
    """C1: EPIPE on the capabilities reply escaped serve()."""
    probe = _Conn(b'{"op":"capabilities"}\n')
    left = _serve(monkeypatch, [(_Conn(b'{"op":"capabilities"}\n', broken=True), (2, 1)),
                                (probe, (2, 2))])
    assert left == [] and probe.sent


def test_a_configuration_attempt_is_the_only_thing_that_ends_the_loop(monkeypatch):
    import blastbox.worker.fc_network as fn

    cfg = _Conn(json.dumps({"version": "fc-network/1"}).encode() + b"\n")
    after = _Conn(b'{"op":"capabilities"}\n')
    queue = [(cfg, (2, 1)), (after, (2, 2))]

    class Server:
        def __init__(self, *a, **k):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def bind(self, a):
            pass

        def listen(self, n):
            pass

        def accept(self):
            return queue.pop(0)
    monkeypatch.setattr(fn, "socket", SimpleNamespace(AF_VSOCK=40, SOCK_STREAM=1,
                                                      VMADDR_CID_ANY=0, VMADDR_CID_HOST=2,
                                                      socket=Server))
    monkeypatch.setattr(fn, "apply_configuration", lambda req: {"ok": 1})
    fn.serve()                                         # returns after the ONE configuration
    assert cfg.sent and queue == [(after, (2, 2))]


# --------------------------------------------------------------------------- C2: capable claims
def test_an_egress_claim_takes_only_a_network_capable_slot(tmp_path):
    jail = _NetJail(tmp_path)
    rt = _runtime(tmp_path, [_handle(jail, _GuestHelper(capable=False), "j1"),
                             _handle(jail, _GuestHelper(capable=True), "j2")])
    bad, good = rt.spawn(), rt.spawn()
    assert rt.is_ready(bad) and rt.is_ready(good)
    assert not rt.slot_net_capable(bad) and rt.slot_net_capable(good)


def test_the_pool_egress_claim_skips_incapable_idle_slots():
    from blastbox.host.pool import WarmPool

    claimed = {}

    class P(WarmPool):
        def __init__(self):
            pass

        def claim(self, *, timeout_s, accept=None):
            claimed["accept"] = accept
            return "slot"
    import threading

    from blastbox.host.pool import SlotState

    pool = P()
    pool._lock = threading.RLock()
    pool._slots = {"ok": SimpleNamespace(state=SlotState.IDLE)}
    pool._runtime = SimpleNamespace(slot_net_capable=lambda s: s == "ok" or getattr(
        s, "state", None) is SlotState.IDLE, supports_net_policy=lambda p: True)
    assert pool.claim_networked(timeout_s=1, personality=TOR) == "slot"
    assert claimed["accept"]("ok") and not claimed["accept"]("bad")


def test_claim_accept_filters_candidates(tmp_path):
    """The accept predicate is applied inside claim's scan: an incapable IDLE slot is never
    handed out, a capable one is."""
    from blastbox.host.pool import Slot, SlotState, WarmPool

    pool = WarmPool.__new__(WarmPool)
    import threading
    pool._lock = threading.RLock()
    pool._clock = __import__("time").monotonic
    pool._stop_event = threading.Event()
    pool._UNPROBEABLE_COOLDOWN_S = 0.0
    mk = lambda i: Slot(slot_id=i, control_dir=tmp_path, input_dir=tmp_path,  # noqa: E731
                        output_dir=tmp_path, state=SlotState.IDLE, spawned_at=0.0)
    pool._slots = {"a": mk("a"), "b": mk("b")}
    pool._probe_alive = lambda s, b: True
    pool._unknown_since = {}
    pool._promoted_unproven = set()
    got = pool._try_claim_one(None, None, {}, accept=lambda s: s.slot_id == "b")
    assert got is not None and got.slot_id == "b"
    assert pool._slots["a"].state is SlotState.IDLE


# --------------------------------------------------------------------------- C4: caps
@pytest.mark.parametrize("code", ["exhausted", "uplink_unavailable"])
def test_a_helper_uplink_refusal_at_restore_is_capacity_not_a_base_failure(tmp_path, code):
    from blastbox.host.pool import RuntimeAtCapacity

    jail = _NetJail(tmp_path)

    def spawn(jail_id, **kw):
        raise JailError(code, "uplink mailtor: max=16 networked jails")
    jail.spawn = spawn  # type: ignore[method-assign]
    launcher, _ = _net_launcher(tmp_path, jail)
    with pytest.raises(RuntimeAtCapacity):
        launcher.restore_in(tmp_path / "slot", jail_gen=GEN)


# --------------------------------------------------------------------------- C5: cascade
def test_a_cascade_forwards_the_network_hooks():
    from blastbox.host.runtime.cascade import CascadingRuntime

    for name in ("supports_net_policy", "configure_network", "slot_net_capable"):
        assert callable(getattr(CascadingRuntime, name, None)), name


def test_a_cascade_supports_egress_if_a_member_does_and_routes_per_slot():
    from blastbox.host.runtime.cascade import CascadingRuntime

    calls = []
    fc = SimpleNamespace(supports_net_policy=lambda p: True,
                         configure_network=lambda s, p, route=None: calls.append(("fc", s)) or {"ok": 1},
                         slot_net_capable=lambda s: True)
    gv = SimpleNamespace()
    cas = CascadingRuntime.__new__(CascadingRuntime)
    cas.tiers = [SimpleNamespace(name="firecracker", runtime=fc),
                 SimpleNamespace(name="gvisor", runtime=gv)]
    cas._tier_of = lambda s: cas.tiers[0] if s == "fcslot" else cas.tiers[1]
    assert cas.supports_net_policy(TOR)
    assert cas.configure_network("fcslot", TOR) == {"ok": 1}
    assert cas.slot_net_capable("fcslot") and not cas.slot_net_capable("gvslot")
    with pytest.raises(RuntimeError):
        cas.configure_network("gvslot", TOR)


# --------------------------------------------------------------------------- C10: probe
def test_a_helper_error_on_the_probe_connect_never_fails_readiness(tmp_path):
    jail = _NetJail(tmp_path)
    h = _handle(jail, _GuestHelper(), "j1")

    def boom(timeout_s=None):
        raise JailError("timeout", "connect")
    h.connect_vsock = boom
    rt = _runtime(tmp_path, [h])
    slot = rt.spawn()
    assert rt.is_ready(slot)                     # offline jobs are not held back
    assert h.network_capable is None             # unknown: asked again later
    assert not rt.slot_net_capable(slot)


# --------------------------------------------------------------------------- C11: dns first
@pytest.mark.parametrize("dns", ["dns.google", "1.1.1.1,2.2.2.2,3.3.3.3,4.4.4.4", "::1"])
def test_an_invalid_resolver_config_never_routes_warm_or_opens_a_jail(tmp_path, dns):
    jail = _NetJail(tmp_path)
    rt = _runtime(tmp_path, [_handle(jail, _GuestHelper(), "j1")])
    slot = rt.spawn()
    assert rt.is_ready(slot)
    bad = Personality(name="mailtor", exit_driver="tor", config={"fc_uplink": UPLINK, "dns": dns})
    assert not rt.supports_net_policy(bad)
    with pytest.raises(ValueError):
        rt.configure_network(slot, bad)
    assert jail.net_ups == []
