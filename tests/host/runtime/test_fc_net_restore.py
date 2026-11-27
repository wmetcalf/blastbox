"""Networked warm restores through the jail (net/1), from the dispatcher's side.

Design: docs/design/fc-network-through-jail.md, sections 3-4. The order is fixed:

    spawn(restore, net) -> load snapshot (tap0 down) -> resume -> seal -> net_up
      -> configure_guest_network (vsock 10002 ack) -> GO

and unjailed Firecracker has no networked mode at all (U3): it refuses, it never sends a job
out through a network nobody isolated.
"""
from __future__ import annotations

import json
import socket
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest

from blastbox.host.netpolicy import Personality
from blastbox.host.runtime import fc_guest_net
from blastbox.host.runtime.fc_jail import JailError, JailNet

from .test_fc_jail import _cfg, _FakeJail, _launcher

UPLINK = "mailtor"
GEN = "g" + "b" * 32
NET = JailNet(uplink=UPLINK, mac="06:00:ac:10:00:02", guest_cidr="10.250.0.6/30",
              gateway_ipv4="10.250.0.5", uplink_addr="10.251.0.2", uplink_exit="tor")
TOR = Personality(name="mailtor", exit_driver="tor",
                  config={"fc_uplink": UPLINK, "dns": "1.1.1.1"})


class _NetJail(_FakeJail):
    """A jail client whose helper speaks net/1 and offers ``mailtor``."""

    def __init__(self, tmp_path: Path, *, net: bool = True) -> None:
        super().__init__(tmp_path)
        self.supports_net = net
        self.uplinks = {UPLINK: {"kind": "routed", "exit": "tor", "netns_ino": 555}} if net else {}
        self._nets: dict[str, JailNet] = {}
        self.net_ups: list[str] = []

    def spawn(self, jail_id, **kw):
        out = super().spawn(jail_id, **kw)
        if kw.get("net"):
            self._nets[jail_id] = (NET if kw["mode"] == "restore" else JailNet(
                uplink=UPLINK, mac=NET.mac, guest_cidr=None, gateway_ipv4=None,
                uplink_addr=None))
        return out

    def last_spawn_net(self, jail_id):
        return self._nets.pop(jail_id, None)

    def net_up(self, jail_id):
        self.order.append("net_up")
        self.net_ups.append(jail_id)
        return {"uplink": UPLINK, "exit": "tor", "netns_id": 555, "uplink_addr": NET.uplink_addr,
                "state_digest": "d" * 64}


def _net_cfg(tmp_path: Path, uplink: str = UPLINK):
    cfg = _cfg(tmp_path)
    object.__setattr__(cfg, "fc_net_uplink", uplink)
    return cfg


def _net_launcher(tmp_path, jail, uplink=UPLINK):
    launcher, seen = _launcher(tmp_path, jail)
    launcher._cfg = _net_cfg(tmp_path, uplink)
    return launcher, seen


# --------------------------------------------------------------------------- config
def test_the_pool_uplink_comes_from_the_environment(monkeypatch, tmp_path):
    from blastbox.host.runtime.firecracker import FCConfig

    for name, var in (("vmlinux", "BLASTBOX_FC_KERNEL"), ("rootfs.ext4", "BLASTBOX_FC_ROOTFS")):
        (tmp_path / name).write_bytes(b"x")
        monkeypatch.setenv(var, str(tmp_path / name))
    assert FCConfig.from_env().fc_net_uplink == ""
    monkeypatch.setenv("BLASTBOX_FC_NET_UPLINK", "mailtor")
    assert FCConfig.from_env().fc_net_uplink == "mailtor"
    for bad in ("Mail", "/run/netns/x", "a,b", "x" * 17):
        monkeypatch.setenv("BLASTBOX_FC_NET_UPLINK", bad)
        with pytest.raises(ValueError):
            FCConfig.from_env()


# --------------------------------------------------------------------------- boot sequence
def test_the_boot_sequence_adds_the_nic_only_when_asked():
    from blastbox.host.runtime.fc_snapshot_launcher import api_boot_sequence

    cfg = SimpleNamespace(fc_kernel="/k", fc_rootfs="/r", fc_vcpu_count=1, fc_mem_mib=256,
                          fc_vsock_guest_cid=3)
    plain = api_boot_sequence(cfg)
    assert not [p for p, _ in plain if p.startswith("/network-interfaces")]
    calls = api_boot_sequence(cfg, network_tap="tap0", guest_mac=NET.mac)
    assert calls[-1][0] == "/actions"
    path, body = calls[-2]
    assert path == f"/network-interfaces/{fc_guest_net.IFACE_ID}"
    assert body == {"iface_id": fc_guest_net.IFACE_ID, "host_dev_name": "tap0",
                    "guest_mac": NET.mac}
    assert [p for p, _ in calls if p != path] == [p for p, _ in plain]


# --------------------------------------------------------------------------- launcher
def test_a_networked_base_boots_with_the_uplink_and_the_jails_own_tap(tmp_path):
    jail = _NetJail(tmp_path)
    launcher, _ = _net_launcher(tmp_path, jail)
    launcher.boot_base()
    spawn = next(c for c in jail.calls if c[0] == "spawn")
    assert spawn[2]["net"] == UPLINK and spawn[2]["mode"] == "boot"
    puts = {path: body for _, path, body in jail.api.calls}
    nic = puts[f"/network-interfaces/{fc_guest_net.IFACE_ID}"]
    assert nic["host_dev_name"] == "tap0" and nic["guest_mac"] == NET.mac
    assert "net_up" not in jail.order                 # a base never gets a network


def test_an_offline_pool_spawns_exactly_as_before(tmp_path):
    jail = _NetJail(tmp_path)
    launcher, _ = _net_launcher(tmp_path, jail, uplink="")
    launcher.boot_base()
    spawn = next(c for c in jail.calls if c[0] == "spawn")
    assert "net" not in spawn[2]
    assert not [c for c in jail.api.calls if c[1].startswith("/network-interfaces")]


def test_a_networked_restore_carries_the_uplink_and_learns_its_lease(tmp_path):
    from blastbox.host.runtime.fc_snapshot_backend import FcSnapshotArtifact, FcSnapshotBackend

    jail = _NetJail(tmp_path)
    launcher, _ = _net_launcher(tmp_path, jail)
    backend = FcSnapshotBackend(tmp_path / "base", launcher)
    art = FcSnapshotArtifact(Path("/h/s"), Path("/h/m"), Path("/h/o"), jail_gen=GEN)
    handle = backend.restore_in(tmp_path / "slots" / "s1", art)
    spawn = [c for c in jail.calls if c[0] == "spawn"][-1]
    assert spawn[2]["net"] == UPLINK and spawn[2]["gen"] == GEN
    assert handle.jail_net == NET
    load = [c for c in jail.api.calls if c[1] == "/snapshot/load"][0][2]
    assert "network_overrides" not in load            # tap0 in, tap0 out: nothing to override
    # sealed, and NOT opened: net_up belongs to the job, after seal
    assert jail.order[-1] == "seal" and "net_up" not in jail.order


def test_a_generation_pinned_to_another_net_is_stale_and_rebuilt(tmp_path):
    from blastbox.host.runtime.fc_snapshot import SnapshotStale
    from blastbox.host.runtime.fc_snapshot_backend import FcSnapshotArtifact, FcSnapshotBackend

    jail = _NetJail(tmp_path)

    def refuse(jail_id, **kw):
        raise JailError("bad_request", "generation net None != requested 'mailtor'")
    jail.spawn = refuse  # type: ignore[method-assign]
    launcher, _ = _net_launcher(tmp_path, jail)
    art = FcSnapshotArtifact(Path("/h/s"), Path("/h/m"), Path("/h/o"), jail_gen=GEN)
    with pytest.raises(SnapshotStale):
        FcSnapshotBackend(tmp_path / "base", launcher).restore_in(tmp_path / "slots" / "s", art)


def test_unjailed_never_builds_a_network(tmp_path):
    """U3: networked FC requires the jail helper. An unjailed launcher with an uplink set
    boots and restores exactly the offline microVM."""
    from blastbox.host.runtime.fc_snapshot_launcher import FcSnapshotLauncher

    launcher = FcSnapshotLauncher(_net_cfg(tmp_path), tmp_path / "base", jail=None)
    assert launcher.net_uplink is None


# --------------------------------------------------------------------------- runtime
class _Mgr:
    """The smallest SnapshotManager the runtime needs: restores hand back prepared handles."""

    def __init__(self, handles):
        self.handles = list(handles)
        self.restored: list[str] = []

    def build(self):
        return object()

    def restore(self, slot_id):
        self.restored.append(slot_id)
        return self.handles.pop(0)


class _GuestHelper:
    """The guest side of vsock port 10002, behind a jail's connect_vsock."""

    def __init__(self, *, capable: bool = True, ack: bool = True) -> None:
        self.capable = capable
        self.ack = ack
        self.configs: list[dict] = []
        self.order: "list[str] | None" = None

    def connect(self, timeout_s=None):
        a, b = socket.socketpair()
        threading.Thread(target=self._serve, args=(b,), daemon=True).start()
        return a

    def _serve(self, s: socket.socket) -> None:
        from blastbox.worker.fc_network import config_digest

        with s, s.makefile("rb") as f:
            assert f.readline(64) == b"CONNECT 10002\n"
            s.sendall(b"OK 1073741824\n")
            req = json.loads(f.readline(8192))
            if req == {"op": "capabilities"}:
                if self.capable:
                    s.sendall(b'{"version":"fc-network/1"}\n')
                return
            if self.order is not None:
                self.order.append("guest_config")
            self.configs.append(req)
            reply = ({"version": "fc-network/1", "digest": config_digest(req)} if self.ack
                     else {"error": "nope"})
            s.sendall(json.dumps(reply).encode() + b"\n")


def _handle(jail: _NetJail, guest: _GuestHelper, jail_id: str, *, net: "JailNet | None" = NET):
    from blastbox.host.runtime.fc_jail import JailedProcess

    jail.alive[jail_id] = True
    proc = JailedProcess(jail, jail_id)
    guest.order = jail.order
    wd = jail.tmp / "slots" / jail_id
    wd.mkdir(parents=True, exist_ok=True)
    return SimpleNamespace(proc=proc, _jail=jail, jail_net=net, vsock_uds=str(wd / "vsock.sock"),
                           vsock_present=lambda: True, connect_vsock=guest.connect,
                           net_evidence=None, network_capable=None)


def _runtime(tmp_path, handles, *, uplink=UPLINK, jailed=True):
    from blastbox.host.runtime.fc_snapshot_runtime import SnapshotSlotRuntime

    cfg = _net_cfg(tmp_path, uplink)
    rt = SnapshotSlotRuntime(cfg, _Mgr(handles), settle_s=0.0)
    rt._jailed = jailed
    rt._declared_net_exit = "tor"           # the root declared the uplink's gateway (AC-S)
    return rt


def test_supports_net_policy_matrix(tmp_path):
    jail, guest = _NetJail(tmp_path), _GuestHelper()
    rt = _runtime(tmp_path, [_handle(jail, guest, "j1")])
    slot = rt.spawn()
    assert not rt.supports_net_policy(TOR)            # no slot verified yet
    assert rt.is_ready(slot)
    assert rt.supports_net_policy(TOR)
    other = Personality(name="vpn", exit_driver="wireguard", config={"fc_uplink": "other"})
    assert not rt.supports_net_policy(other)          # another uplink than the pool's
    assert not rt.supports_net_policy(Personality(name="x", exit_driver="tor"))  # no fc_uplink
    insp = Personality(name="i", exit_driver="tor", inspect=True, config={"fc_uplink": UPLINK})
    assert not rt.supports_net_policy(insp)
    direct = Personality(name="d", exit_driver="direct", config={"fc_uplink": UPLINK})
    assert not rt.supports_net_policy(direct)         # the guest helper speaks no such exit


@pytest.mark.parametrize("why", ["unjailed", "no-uplink"])
def test_supports_net_policy_is_false_without_a_jailed_networked_pool(tmp_path, why):
    jail, guest = _NetJail(tmp_path), _GuestHelper()
    rt = _runtime(tmp_path, [_handle(jail, guest, "j1")], jailed=why != "unjailed",
                  uplink="" if why == "no-uplink" else UPLINK)
    slot = rt.spawn()
    rt.is_ready(slot)
    assert not rt.supports_net_policy(TOR)


def test_a_slot_without_a_guest_net_helper_still_serves_offline_jobs(tmp_path):
    """I2: readiness is NOT gated on the guest network helper -- a networked pool on an image
    that lacks it keeps serving offline jobs; only EGRESS claims need the helper's answer."""
    jail = _NetJail(tmp_path)
    rt = _runtime(tmp_path, [_handle(jail, _GuestHelper(capable=False), "j1")])
    slot = rt.spawn()
    assert rt.is_ready(slot)
    assert not rt.supports_net_policy(TOR)
    with pytest.raises(RuntimeError, match="guest network helper"):
        rt.configure_network(slot, TOR)
    assert jail.net_ups == []                     # never opened for a guest that cannot take it


def test_configure_network_opens_the_jail_after_seal_then_configures_the_guest(tmp_path):
    jail, guest = _NetJail(tmp_path), _GuestHelper()
    rt = _runtime(tmp_path, [_handle(jail, guest, "j1")])
    slot = rt.spawn()
    assert rt.is_ready(slot)
    jail.order.append("seal")
    evidence = rt.configure_network(slot, TOR)
    assert jail.order[-3:] == ["seal", "net_up", "guest_config"]
    cfg = guest.configs[0]
    assert cfg["guest_cidr"] == NET.guest_cidr and cfg["gateway_ipv4"] == NET.gateway_ipv4
    assert cfg["dns"] == ["1.1.1.1"] and cfg["exit_driver"] == "tor"
    assert cfg["policy"] == "mailtor" and cfg["enforced"] is True
    assert evidence["uplink"] == UPLINK and evidence["netns_id"] == 555 and evidence["exit"] == "tor"
    assert evidence["guest_cidr"] == NET.guest_cidr and evidence["policy"] == "mailtor"
    with pytest.raises(RuntimeError, match="already"):
        rt.configure_network(slot, TOR)


def test_a_failed_net_up_never_reaches_the_guest(tmp_path):
    jail, guest = _NetJail(tmp_path), _GuestHelper()

    def boom(jail_id):
        raise JailError("net_failed", "x")
    jail.net_up = boom  # type: ignore[method-assign]
    rt = _runtime(tmp_path, [_handle(jail, guest, "j1")])
    slot = rt.spawn()
    rt.is_ready(slot)
    with pytest.raises(JailError):
        rt.configure_network(slot, TOR)
    assert guest.configs == []


def test_a_guest_that_does_not_acknowledge_fails_the_configuration(tmp_path):
    jail, guest = _NetJail(tmp_path), _GuestHelper(ack=False)
    rt = _runtime(tmp_path, [_handle(jail, guest, "j1")])
    slot = rt.spawn()
    rt.is_ready(slot)
    with pytest.raises(RuntimeError, match="acknowledge"):
        rt.configure_network(slot, TOR)


def test_a_personality_for_another_uplink_is_never_configured(tmp_path):
    jail, guest = _NetJail(tmp_path), _GuestHelper()
    rt = _runtime(tmp_path, [_handle(jail, guest, "j1")])
    slot = rt.spawn()
    rt.is_ready(slot)
    other = Personality(name="vpn", exit_driver="wireguard", config={"fc_uplink": "other"})
    with pytest.raises(RuntimeError, match="uplink"):
        rt.configure_network(slot, other)
    assert jail.net_ups == [] and guest.configs == []


@pytest.mark.parametrize("dns", ["example.org", "1.1.1.1,2.2.2.2,3.3.3.3,4.4.4.4", "::1"])
def test_guest_resolvers_are_ipv4_literals_and_few(dns):
    p = Personality(name="t", exit_driver="tor", config={"fc_uplink": UPLINK, "dns": dns})
    with pytest.raises(ValueError):
        fc_guest_net.guest_config(NET, p, realtime=1792000000.0)


# --------------------------------------------------------------------------- pool
def test_the_pool_delegates_to_its_runtime():
    from blastbox.host.pool import WarmPool

    import threading

    from blastbox.host.pool import SlotState

    seen = []
    runtime = SimpleNamespace(supports_net_policy=lambda p: True, slot_net_capable=lambda s: True,
                              configure_network=lambda s, p, route=None: seen.append((s, p)) or {"ok": 1})
    pool = WarmPool.__new__(WarmPool)
    pool._runtime = runtime
    pool._lock = threading.RLock()
    pool._slots = {"s": SimpleNamespace(state=SlotState.IDLE)}
    assert pool.supports_net_policy(TOR)          # an IDLE capable slot exists
    assert pool.configure_network("slot", TOR) == {"ok": 1}
    pool._runtime = SimpleNamespace()
    assert not pool.supports_net_policy(TOR)
    with pytest.raises(RuntimeError):
        pool.configure_network("slot", TOR)


# --------------------------------------------------------------------------- tier selection
def _select(monkeypatch, tmp_path, jail, uplink=UPLINK):
    from blastbox.host.runtime import fc_snapshot_runtime as sr
    from blastbox.host.runtime import firecracker as fc

    for name, var in (("vmlinux", "BLASTBOX_FC_KERNEL"), ("rootfs.ext4", "BLASTBOX_FC_ROOTFS")):
        (tmp_path / name).write_bytes(b"x")
        monkeypatch.setenv(var, str(tmp_path / name))
    monkeypatch.setenv("BLASTBOX_FC_NET_UPLINK", uplink)
    monkeypatch.setenv("BLASTBOX_FC_SCRATCH", str(tmp_path / "s"))
    monkeypatch.setattr(fc, "firecracker_available", lambda *a, **k: True)
    monkeypatch.setattr(fc, "_jail_client", lambda: jail)
    monkeypatch.setattr(fc, "guest_kernel_version", lambda p: (6, 1))
    return sr.select_snapshot_runtime(require_available=True)


@pytest.mark.parametrize("net,uplinks", [(False, {}), (True, {"other": {"kind": "routed"}})])
def test_a_networked_pool_whose_helper_cannot_serve_it_starts_offline(monkeypatch, tmp_path,
                                                                       net, uplinks):
    """AG3 (marla full2, amends the refuse-tier rule): built OFFLINE with an ERROR, never
    refused -- an offline tier has no warm route, so egress never reaches a NIC-less slot."""
    jail = _NetJail(tmp_path, net=net)
    jail.uplinks = uplinks
    rt = _select(monkeypatch, tmp_path, jail)
    assert rt is not None and rt._net_uplink() == "" and rt.warm_route(TOR) is None


def test_a_networked_pool_on_a_capable_helper_is_selected_jailed(monkeypatch, tmp_path):
    rt = _select(monkeypatch, tmp_path, _NetJail(tmp_path))
    assert rt is not None and rt._jailed and rt._net_uplink() == UPLINK


def test_an_unjailed_networked_pool_runs_offline(monkeypatch, tmp_path):
    """U3: refused CLEARLY (a warning, supports_net_policy False), never a silent network."""
    monkeypatch.setenv("BLASTBOX_FC_JAILER", "off")
    rt = _select(monkeypatch, tmp_path, None)
    assert rt is not None and not rt._jailed and rt._net_uplink() == ""
    assert not rt.supports_net_policy(TOR)
