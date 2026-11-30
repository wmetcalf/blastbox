"""AG3 (marla full2): networked admission is re-decided at every base rebuild, never refused.

One admission holder ``(uplink, exit, why)`` is shared by the launcher and the runtime. Every
jailed base boot starts with a fresh hello (and re-hellos after ``unknown_asset``); a failed
hello keeps the current admission. A helper that cannot serve the pool's uplink builds the tier
OFFLINE with an ERROR. A slot with no NIC, or a NIC on another uplink, is never egress-claimable.
"""
from __future__ import annotations

import dataclasses
import logging
import socket
import threading
from types import SimpleNamespace

from blastbox.host.runtime import fc_jail_helper as h
from blastbox.host.runtime.fc_guest_net import NetAdmission, WarmRoute
from blastbox.host.runtime.fc_jail import JailClient, JailError
from blastbox.host.runtime.fc_snapshot_runtime import SnapshotSlotRuntime as R
from blastbox.host.runtime.fc_snapshot_runtime import admitted_uplink

from .test_fc_jail import _cfg, _launcher
from .test_fc_jail_net import UPLINK, NetEnv
from .test_fc_net_restore import TOR, _NetJail, _net_launcher, _select


def _serve(helper, path, n=32):
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    srv.bind(path)
    srv.listen(n)
    srv.settimeout(5.0)

    def loop():
        for _ in range(n):
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            helper.serve_conn(conn)
    threading.Thread(target=loop, daemon=True).start()
    return srv


def _launcher_of(rt):
    return rt._manager._backend._launcher


# --- (a) rollback: the helper restarted without the uplink; the dispatcher keeps running ------
def test_a_running_dispatcher_rebuilds_offline_after_the_uplink_is_dropped(tmp_path):
    (tmp_path / "old").mkdir()
    old = NetEnv(tmp_path / "old")
    startup_hello, _ = old.helper.op_hello(old.owner, {"op": "hello"}, [])
    assert UPLINK in startup_hello["uplinks"]
    (tmp_path / "new").mkdir()
    new = NetEnv(tmp_path / "new")
    new.helper.cfg = dataclasses.replace(new.cfg, uplinks=())
    new.helper._uplinks = {}
    path = str(tmp_path / "h.sock")
    srv = _serve(new.helper, path)
    try:
        client = JailClient(path)
        client.info = dict(startup_hello, ok=True)          # what the startup hello stored
        launcher, _ = _launcher(tmp_path, client)
        cfg = _cfg(tmp_path)
        object.__setattr__(cfg, "fc_net_uplink", UPLINK)
        launcher._cfg = cfg
        sent = []

        class _Stop(Exception):
            pass

        def spy(jail_id, **kw):
            sent.append(kw.get("net"))
            raise _Stop
        client.spawn = spy
        for _attempt in range(2):                           # every rebuild: offline, no refusal
            try:
                launcher.boot_base()
            except _Stop:
                pass
        assert sent == [None, None]
        assert launcher.net_uplink is None
    finally:
        srv.close()


# --- (b) a restarted dispatcher starts OFFLINE (ERROR), never refuses the tier ---------------
def test_a_restarted_dispatcher_starts_offline_when_the_uplink_is_gone(monkeypatch, tmp_path,
                                                                      caplog):
    jail = _NetJail(tmp_path)
    jail.uplinks = {}
    with caplog.at_level(logging.ERROR):
        rt = _select(monkeypatch, tmp_path, jail)
    assert rt is not None and rt._net_uplink() == "" and rt.warm_route(TOR) is None
    assert any(r.levelno == logging.ERROR and "offers no uplink" in r.getMessage()
               for r in caplog.records)


def test_a_helper_without_net1_starts_the_tier_offline(monkeypatch, tmp_path, caplog):
    jail = _NetJail(tmp_path, net=False)
    with caplog.at_level(logging.ERROR):
        rt = _select(monkeypatch, tmp_path, jail)
    assert rt is not None and rt._net_uplink() == ""
    assert any(r.levelno == logging.ERROR and "net/1" in r.getMessage() for r in caplog.records)


# --- (c) exit= added and the helper restarted: the NEXT rebuild admits -----------------------
def _rebuild(rt):
    handle = _launcher_of(rt).boot_base()
    handle.kill()


def test_adding_exit_then_a_rebuild_admits_the_uplink(monkeypatch, tmp_path):
    jail = _NetJail(tmp_path)
    jail.uplinks = {UPLINK: {"kind": "routed", "exit": "", "netns_ino": None,
                             "error": h.no_exit_reason(UPLINK)}}
    jail.hello = lambda: None
    rt = _select(monkeypatch, tmp_path, jail)
    assert rt is not None and rt._net_uplink() == ""
    jail.uplinks = {UPLINK: {"kind": "routed", "exit": "tor", "netns_ino": 555}}
    _rebuild(rt)
    fresh = {"supports_net": True, "identity": None, "uplinks": jail.uplinks}
    assert admitted_uplink(UPLINK, fresh)[:2] == (UPLINK, "tor")
    assert rt._net_uplink() == UPLINK
    assert rt.warm_route(TOR) == WarmRoute(UPLINK, "tor")
    assert _launcher_of(rt).net_uplink == UPLINK


# --- (d) a pending identity that latches later reaches the running dispatcher ----------------
def test_a_pending_identity_latched_later_is_admitted_at_the_next_rebuild(monkeypatch, tmp_path):
    from blastbox.host.runtime import fc_snapshot_runtime as sr

    monkeypatch.setattr(sr, "_PENDING_HELLO_WAIT_S", 0.0)
    jail = _NetJail(tmp_path)
    jail.identity = "pending"
    jail.hello = lambda: None
    rt = _select(monkeypatch, tmp_path, jail)
    assert rt is not None and rt._net_uplink() == ""
    jail.identity = "nsid"
    _rebuild(rt)
    assert rt.warm_route(TOR) == WarmRoute(UPLINK, "tor")


# --- a failed hello at rebuild keeps the admission ------------------------------------------
def test_a_failed_hello_at_rebuild_keeps_the_admission(monkeypatch, tmp_path):
    jail = _NetJail(tmp_path)
    jail.hello = lambda: None
    rt = _select(monkeypatch, tmp_path, jail)
    assert rt.warm_route(TOR) == WarmRoute(UPLINK, "tor")

    def down():
        raise JailError("unreachable", "helper restarting")
    jail.hello = down
    jail.uplinks = {}                                  # what a stale cache would say
    _rebuild(rt)
    assert rt.warm_route(TOR) == WarmRoute(UPLINK, "tor")


def test_unknown_asset_re_hellos_before_the_one_retry(tmp_path):
    jail = _NetJail(tmp_path)
    hellos = []
    jail.hello = lambda: hellos.append(1)
    real = jail.spawn
    state = {"n": 0}

    def spawn(jail_id, **kw):
        state["n"] += 1
        if state["n"] == 1:
            raise JailError("unknown_asset", "helper restarted")
        return real(jail_id, **kw)
    jail.spawn = spawn
    launcher, _ = _net_launcher(tmp_path, jail)
    launcher.boot_base().kill()
    assert len(hellos) == 2                            # at the boot, and again before the retry


# --- point 4: a NIC-less slot (or one on another uplink) is never egress-claimable -----------
class _Stub:
    _jailed = True
    _cfg = SimpleNamespace(fc_net_uplink=UPLINK)
    _admission = NetAdmission(UPLINK, "tor", "")
    _handles: dict = {}
    current_gen = R.current_gen
    current_exit = R.current_exit
    _gateway_stale = R._gateway_stale
    _handle_net_usable = R._handle_net_usable
    _net_uplink = R._net_uplink
    slot_net_capable = R.slot_net_capable

    def __init__(self):
        self.__dict__["_current_gen_map"] = {UPLINK: (1, 4026532999, "tor")}

    def _gen_state(self):
        return {}, set()

    def _get(self, slot_id):
        return self._handles.get(slot_id)


def test_a_nicless_slot_of_an_old_offline_base_is_never_egress_claimable():
    rt = _Stub()
    old = SimpleNamespace(jail_net=None, network_capable=True, net_evidence=None,
                          net_base_gen="offline-base")
    other = SimpleNamespace(jail_net=SimpleNamespace(uplink="other", uplink_gen=1,
                                                     uplink_exit="tor"),
                            network_capable=True, net_evidence=None, net_base_gen="b")
    rt._handles = {"s-old": old, "s-other": other}
    assert rt._handle_net_usable(old) is False
    assert rt.slot_net_capable(SimpleNamespace(slot_id="s-old")) is False
    assert rt._handle_net_usable(other) is False
    current = SimpleNamespace(jail_net=SimpleNamespace(uplink=UPLINK, uplink_gen=4026532999,
                                                       uplink_exit="tor"),
                              network_capable=True, net_evidence=None, net_base_gen="b")
    assert rt._handle_net_usable(current) is True


def test_the_admission_holder_swaps_one_tuple():
    adm = NetAdmission(UPLINK, "tor", "")
    assert adm.state == (UPLINK, "tor", "")
    adm.set("", "", "gone")
    assert (adm.uplink, adm.exit, adm.why) == ("", "", "gone")
