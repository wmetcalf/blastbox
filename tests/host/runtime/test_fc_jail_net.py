"""net/1: the jail helper builds a networked jail's tap/veth INSIDE the jail netns it owns.

Design: docs/design/fc-network-through-jail.md, sections 1-3. The helper stays policy-free: the
client names one operator-declared uplink (or none), and every interface name, address, route
and sysctl is helper-chosen. No netfilter anywhere: isolation is addresses, routes, sysctls and
the private jail netns; policy lives in the operator's gateway netns.

These tests drive a real Helper against a temp tree with ``ip``/``sysctl`` replaced by an
in-memory simulator (``FakeNet``), so they run unprivileged. The root-gated test at the bottom
builds a real netns pair.
"""
from __future__ import annotations

import ipaddress
import json
import os
import shutil
import socket
import subprocess
import sys
from dataclasses import dataclass, field
from typing import Any
from pathlib import Path

import pytest

from blastbox.host.runtime import fc_jail_helper as h

from .test_fc_jail_helper import JID, JID2, _cfg, _SameUid, spawn_fake_fc

GEN = "g" + "a" * 32
UPLINK = "mailtor"
UPNS = "bbgw-mailtor"
CLONE_NEWNET = 0x40000000
CLONE_NEWUTS = 0x04000000


# --------------------------------------------------------------------------- the simulator
@dataclass
class FakeNet:
    """``ip``/``sysctl`` over in-memory namespaces. Records every argv; fails on request."""

    netns_dir: Path
    ip: str
    sysctl: str
    links: "dict[str, dict[str, dict]]" = field(default_factory=dict)
    sysctls: "dict[tuple[str, str], str]" = field(default_factory=dict)
    addrs: "list[tuple[str, str, str]]" = field(default_factory=list)
    routes: "list[tuple[str, str, str, str]]" = field(default_factory=list)
    ran: "list[list[str]]" = field(default_factory=list)
    fail: "object" = None            # callable(argv) -> bool
    #: veth peers whose deletion the kernel finishes "later" (cleanup_net is asynchronous)
    lagging_peers: "set[str]" = field(default_factory=set)
    host_routes: "list[dict]" = field(default_factory=list)
    #: ``ip -j -4 addr show`` in the host netns (what the helper blackholes per jail)
    host_addrs: "list[dict]" = field(default_factory=list)
    #: ``ip -j -4 route show table local`` in the host netns (AG2: blackholed too)
    host_local: "list[dict]" = field(default_factory=list)
    #: routes INSIDE a named netns (``ip -n <ns> -j -4 route show table all``)
    ns_routes: "dict[str, list[dict]]" = field(default_factory=dict)

    def add_ns(self, ns: str) -> None:
        (self.netns_dir / ns).write_text("")
        self.links.setdefault(ns, {})

    def run(self, argv, **kw):
        argv = list(argv)
        self.ran.append(argv)
        if self.fail is not None and self.fail(argv):  # type: ignore[operator]
            if kw.get("check"):
                raise subprocess.CalledProcessError(2, argv, b"", b"injected")
            return subprocess.CompletedProcess(argv, 2, b"", b"injected")
        rc, out = self._apply(argv)
        if rc and kw.get("check"):
            raise subprocess.CalledProcessError(rc, argv, out, b"fail")
        return subprocess.CompletedProcess(argv, rc, out, b"")

    def _apply(self, a: "list[str]") -> "tuple[int, bytes]":
        if a[0] != self.ip:
            return 0, b""                                  # mkfs etc.
        if a[1:3] == ["netns", "add"]:
            self.add_ns(a[3])
            return 0, b""
        if a[1:3] == ["netns", "del"]:
            ns = a[3]
            if not (self.netns_dir / ns).exists():
                return 1, b""
            (self.netns_dir / ns).unlink()
            self.routes = [r for r in self.routes if r[0] != ns]
            for name, link in self.links.pop(ns, {}).items():
                peer = link.get("peer")
                if peer and peer[1] not in self.lagging_peers:
                    self.links.get(peer[0], {}).pop(peer[1], None)
                    self._drop_routes(*peer)
            return 0, b""
        if a[1:3] == ["netns", "exec"]:
            ns = a[3]
            assert a[4] == self.sysctl and a[5:7] == ["-q", "-w"], a
            for kv in a[7:]:
                k, v = kv.split("=", 1)
                self.sysctls[(ns, k)] = v
            return 0, b""
        if a[1:3] == ["-j", "-4"]:
            if "addr" in a:
                return 0, json.dumps(self.host_addrs).encode()
            if a[-2] == "type":
                return 0, json.dumps([e for e in self.host_local
                                      if e.get("type") == a[-1]]).encode()
            return 0, json.dumps(self.host_routes).encode()
        assert a[1] == "-n", a
        ns, rest = a[2], a[3:]
        if rest[:2] == ["-j", "-4"]:
            return 0, json.dumps(self.ns_routes.get(ns, [])).encode()
        links = self.links.setdefault(ns, {})
        if rest[:2] == ["tuntap", "add"]:
            links[rest[3]] = {"kind": "tap", "up": False, "user": rest[rest.index("user") + 1]}
        elif rest[:2] == ["link", "add"]:
            name, peer, peer_ns = rest[2], rest[rest.index("name") + 1], rest[-1]
            links[name] = {"kind": "veth", "up": False, "peer": (peer_ns, peer)}
            self.links.setdefault(peer_ns, {})[peer] = {"kind": "veth", "up": False,
                                                        "peer": (ns, name)}
        elif rest[:2] == ["link", "set"]:
            if rest[2] not in links:
                return 1, b""
            links[rest[2]]["up"] = rest[3] == "up"
        elif rest[:2] == ["link", "show"]:
            return (0 if rest[3] in links else 1), b""
        elif rest[:2] == ["link", "del"]:
            gone = links.pop(rest[2], None)
            if gone is None:
                return 1, b""
            self._drop_routes(ns, rest[2])
            if gone.get("peer"):
                self.links.get(gone["peer"][0], {}).pop(gone["peer"][1], None)
                self._drop_routes(*gone["peer"])
        elif rest[:3] == ["-o", "link", "show"]:
            out = "".join(f"{i + 2}: {n}@if9: <BROADCAST>\n" for i, n in enumerate(links))
            return 0, out.encode()
        elif rest[:2] == ["addr", "add"]:
            self.addrs.append((ns, rest[4], rest[2]))
        elif rest[:2] == ["route", "add"]:
            dst = rest[3] if rest[2] == "blackhole" else rest[2]
            if any(r[0] == ns and (r[2] if r[1] == "blackhole" else r[1]) == dst
                   for r in self.routes):
                return 2, b"RTNETLINK answers: File exists"      # the kernel's EEXIST
            if rest[2] == "blackhole":
                self.routes.append((ns, "blackhole", rest[3], ""))
            else:
                self.routes.append((ns, rest[2], rest[4], rest[6]))
        else:
            raise AssertionError(f"unexpected ip argv {a}")
        return 0, b""

    def _drop_routes(self, ns: str, dev: str) -> None:
        """The kernel removes a deleted link's routes with it."""
        self.routes = [r for r in self.routes if not (r[0] == ns and r[3] == dev)]

    def finish_cleanup(self) -> None:
        """The kernel's cleanup_net catching up: lagging peers of dead pairs disappear."""
        for ns, links in self.links.items():
            for name in list(links):
                if name in self.lagging_peers:
                    peer = links[name].get("peer")
                    if peer is None or peer[1] not in self.links.get(peer[0], {}):
                        del links[name]
                        self._drop_routes(ns, name)
        self.lagging_peers.clear()


#: U8 (marla round 5): a fake netns's namespace ID differs from its inode by default, as on
#: every NS_GET_ID kernel -- so no test can pass by confusing the two.
NSID_OFFSET = 900_000
_AUTO: Any = object()


def _ns(ino: int, nstype: int = 0x40000000, userns_ino: int = 7, nsid: Any = _AUTO) -> "h.NsInfo":
    if nsid is _AUTO:
        nsid = ino + NSID_OFFSET if nstype == 0x40000000 else None
    return h.NsInfo(ino=ino, nstype=nstype, userns_ino=userns_ino, nsid=nsid)


class FakeNs:
    """ns_inspect: path -> (inode, type, owning-userns inode, namespace ID)."""

    def __init__(self, netns_dir: Path) -> None:
        self.netns_dir = netns_dir
        self.info: "dict[str, h.NsInfo]" = {
            "/proc/1/ns/net": _ns(ino=1, nstype=CLONE_NEWNET, userns_ino=7),
            "/proc/self/ns/net": _ns(ino=1, nstype=CLONE_NEWNET, userns_ino=7),
            "/proc/1/ns/user": _ns(ino=7, nstype=0x10000000, userns_ino=7),
        }

    def ino(self, path: str) -> int:
        """The ns_ino seam: an inode only (no identity read)."""
        return self(path).ino

    def __call__(self, path: str) -> "h.NsInfo":
        if path in self.info:
            return self.info[path]
        p = Path(path)
        if not p.exists():
            raise FileNotFoundError(path)
        # A jail netns the helper made: a distinct inode per name.
        return _ns(ino=1000 + (hash(p.name) % 100000), nstype=CLONE_NEWNET, userns_ino=7)


class NetEnv:
    def __init__(self, tmp_path: Path, **cfg_over) -> None:
        self.tmp = tmp_path
        netns_dir = tmp_path / "netns"
        netns_dir.mkdir()
        up = h.Uplink(name=UPLINK, netns=UPNS, kind="routed", max_jails=cfg_over.pop("max", 16),
                      exit=cfg_over.pop("exit", "tor"))
        self.cfg = _cfg(tmp_path, uplinks=(up,), net_pool="10.250.0.0/28",
                        link_pool="10.251.0.0/28", **cfg_over)
        self.fake = FakeNet(netns_dir, self.cfg.ip, self.cfg.sysctl)
        self.fake.add_ns(UPNS)
        self.ns = FakeNs(netns_dir)
        self.ns.info[str(netns_dir / UPNS)] = _ns(ino=555, nstype=CLONE_NEWNET, userns_ino=7)
        (tmp_path / "cg" / self.cfg.cgroup_parent_rel).mkdir(parents=True)
        self.argvs: list[list[str]] = []
        self.helper = h.Helper(self.cfg, popen=self._popen, run=self.fake.run,
                               apparmor_enabled=False, fchown=lambda *a: None,
                               lchown=lambda *a: None, netns_dir=netns_dir,
                               ns_inspect=self.ns, ns_ino=self.ns.ino)
        self.helper._uids = _SameUid()
        for d in (self.cfg.chroot_base, self.cfg.assets_dir, self.cfg.gens_dir,
                  self.cfg.bin_dir):
            d.mkdir(parents=True, exist_ok=True)
        (self.cfg.bin_dir / "firecracker").write_bytes(b"#!fake\n")
        self.owner = self.helper.owner_for(os.getpid(), os.pidfd_open(os.getpid()))

    def _popen(self, argv, **kw):
        self.argvs.append(list(argv))
        jail_id = argv[argv.index("--id") + 1]
        root = self.cfg.chroot_base / h.exec_name(jail_id) / jail_id / "root"
        return spawn_fake_fc(root)

    def asset(self, kind: str, data: bytes) -> str:
        p = self.tmp / f"src-{kind}"
        p.write_bytes(data)
        fd = os.open(p, os.O_RDONLY)
        try:
            reply, _ = self.helper.op_asset(self.owner, {"op": "asset", "kind": kind}, [fd])
        finally:
            os.close(fd)
        return reply["asset"]

    def spawn_boot(self, jail_id: str = JID, net: "str | None" = UPLINK):
        k = self.asset("kernel", b"KERNEL")
        r = self.asset("rootfs", b"ROOTFS" * 100)
        req = {"op": "spawn", "jail": jail_id, "mode": "boot", "kernel": k, "rootfs": r,
               "gen": None, "outdisk_mib": 16, "mem_mib": 64, "vcpus": 1,
               "ready_listener": False, "net": net}
        reply, _ = self.helper.op_spawn(self.owner, h.validate_request(req, 0), [])
        return self.helper._jails[jail_id], reply

    def gen(self, net: "str | None" = UPLINK) -> str:
        """A published generation (bypassing a real boot/snapshot) with net capability ``net``."""
        r = self.asset("rootfs", b"ROOTFS" * 100)
        gdir = self.cfg.gens_dir / GEN
        gdir.mkdir(exist_ok=True)
        for name in (h.JAIL_SNAPSHOT, h.JAIL_MEM, h.JAIL_OUTDISK):
            (gdir / name).write_bytes(b"x" * 4096)
        self.helper._assets[r].refs += 1
        self.helper._gens[GEN] = h.Gen(id=GEN, owner=self.owner, dir=str(gdir), rootfs=r,
                                       mem_bytes=4096, net=net)
        self.owner.gens.add(GEN)
        return GEN

    def spawn_restore(self, jail_id: str = JID, net: "str | None" = UPLINK, gen: str = GEN):
        req = {"op": "spawn", "jail": jail_id, "mode": "restore", "kernel": None,
               "rootfs": None, "gen": gen, "outdisk_mib": 16, "mem_mib": 64, "vcpus": 1,
               "ready_listener": False}
        if net is not None:
            req["net"] = net
        reply, _ = self.helper.op_spawn(self.owner, h.validate_request(req, 0), [])
        return self.helper._jails[jail_id], reply

    def kill(self, jail: h.Jail) -> None:
        self.helper.op_signal(self.owner, {"op": "signal", "jail": jail.id, "sig": "KILL"}, [])
        jail.proc.wait(5)

    def destroy(self, jail: h.Jail) -> None:
        self.helper.op_destroy(self.owner, {"op": "destroy", "jail": jail.id}, [])


@pytest.fixture
def net(tmp_path):
    e = NetEnv(tmp_path)
    yield e
    for jail in list(e.helper._jails.values()):
        if jail.proc is not None and jail.proc.poll() is None:
            jail.proc.kill()
            jail.proc.wait(5)


# --------------------------------------------------------------------------- protocol
def _spawn(**over):
    req = {"op": "spawn", "jail": JID, "mode": "restore", "kernel": None, "rootfs": None,
           "gen": GEN, "outdisk_mib": 16, "mem_mib": 64, "vcpus": 1, "ready_listener": False}
    req.update(over)
    return req


def test_an_old_clients_spawn_without_net_is_still_accepted_and_means_offline():
    got = h.validate_request(_spawn(), 0)
    assert got["net"] is None


@pytest.mark.parametrize("value", [None, "mailtor", "a", "a" + "b" * 15, "x-1"])
def test_net_accepts_null_or_an_uplink_shaped_name(value):
    assert h.validate_request(_spawn(net=value), 0)["net"] == value


@pytest.mark.parametrize("value", [
    "", "Mailtor", "1tor", "-tor", "a" + "b" * 16, "/run/netns/x", "../x", "tor x", "tor\n",
    True, 5, ["mailtor"], {"uplink": "mailtor"}, "tor;rm",
])
def test_net_refuses_anything_but_an_uplink_name(value):
    with pytest.raises(h.ProtocolError):
        h.validate_request(_spawn(net=value), 0)


def test_only_spawns_net_key_is_optional_every_other_key_stays_exact():
    with pytest.raises(h.ProtocolError):
        h.validate_request({"op": "status", "jail": JID, "net": None}, 0)
    req = _spawn()
    del req["vcpus"]
    with pytest.raises(h.ProtocolError):
        h.validate_request(req, 0)
    h.validate_request({"op": "net_up", "jail": JID}, 0)
    for bad in ({"op": "net_up"}, {"op": "net_up", "jail": JID, "uplink": UPLINK},
                {"op": "net_up", "jail": JID, "net": UPLINK}):
        with pytest.raises(h.ProtocolError):
            h.validate_request(bad, 0)


def test_hello_advertises_net1_and_the_verified_uplinks(net):
    reply, _ = net.helper.op_hello(net.owner, {"op": "hello"}, [])
    assert reply["protocol"] == h.PROTOCOL_VERSION == 1
    assert "net/1" in reply["features"]
    assert reply["uplinks"] == {UPLINK: {"kind": "routed", "exit": "tor", "netns_ino": 555,
                                         "netns_id": 555 + NSID_OFFSET}}


def test_hello_without_uplinks_has_net1_but_no_uplinks(tmp_path):
    helper = h.Helper(_cfg(tmp_path), apparmor_enabled=False)
    reply, _ = helper.op_hello(None, {"op": "hello"}, [])  # type: ignore[arg-type]
    assert reply["features"] == ["net/1"] and reply["uplinks"] == {}


# --------------------------------------------------------------------------- config
def test_uplink_cli_spec_is_parsed_strictly():
    up = h.parse_uplink("mailtor=/run/netns/bbgw-mailtor,kind=proxy-only,max=4,exit=tor")
    assert up == h.Uplink(name="mailtor", netns="bbgw-mailtor", kind="proxy-only", max_jails=4,
                          exit="tor")
    assert h.parse_uplink("reg=/run/netns/bbgw-reg,exit=wireguard") == h.Uplink(
        name="reg", netns="bbgw-reg", kind="routed", max_jails=16, exit="wireguard")
    for bad in ("Mail=/run/netns/x", "mail=/tmp/x", "mail=/run/netns/../x", "mail=/run/netns/",
                "mail=/run/netns/bbfcj-0b4f6d1e", "mail=/run/netns/x,kind=open",
                "mail=/run/netns/x,max=0", "mail=/run/netns/x,max=99999",
                "mail=/run/netns/x,foo=1", "mail", "mail=/run/netns/a b"):
        with pytest.raises(ValueError):
            h.parse_uplink(bad)


@pytest.mark.parametrize("over", [
    {"net_pool": "8.8.0.0/16"},                    # not private
    {"net_pool": "10.0.0.0/8"},                    # too wide
    {"net_pool": "10.250.0.0/30"},                 # too narrow
    {"link_pool": "10.250.0.0/24"},                # overlaps the net pool
    {"net_pool": "not-a-net"},
])
def test_pools_must_be_private_bounded_and_disjoint(tmp_path, over):
    up = (h.Uplink(name=UPLINK, netns=UPNS, kind="routed", max_jails=16, exit="tor"),)
    kw = {"uplinks": up, "net_pool": "10.250.0.0/16", "link_pool": "10.251.0.0/16", **over}
    with pytest.raises(ValueError):
        _cfg(tmp_path, **kw)


def test_duplicate_uplinks_are_refused(tmp_path):
    a = h.Uplink(name=UPLINK, netns=UPNS, kind="routed", max_jails=16, exit="tor")
    b = h.Uplink(name=UPLINK, netns="other", kind="routed", max_jails=16)
    c = h.Uplink(name="other", netns=UPNS, kind="routed", max_jails=16)
    for ups in ((a, b), (a, c)):
        with pytest.raises(ValueError):
            _cfg(tmp_path, uplinks=ups)


def test_a_net_pool_overlapping_a_host_route_disables_networked_jails_only(net):
    net.fake.host_routes = [{"dst": "10.250.0.0/29", "dev": "eth9"}]
    net.helper.check_net_pools()                   # not fatal: offline jails keep running
    assert "overlaps" in net.helper._net_bad
    net.fake.host_routes = [{"dst": "default", "gateway": "192.0.2.1"},
                            {"dst": "10.0.0.0/24", "dev": "eth0"}]
    net.helper.check_net_pools()


# --------------------------------------------------------------------------- spawn + data plane
def test_a_networked_restore_builds_tap_and_veth_inside_its_own_netns(net):
    net.gen()
    jail, reply = net.spawn_restore()
    ns = f"bbfcj-{JID}"
    links = net.fake.links[ns]
    assert links["tap0"]["kind"] == "tap" and links["tap0"]["user"] == str(jail.uid)
    assert links["up0"]["kind"] == "veth" and links["up0"]["peer"][0] == UPNS
    peer = links["up0"]["peer"][1]
    assert h.PEER_RE.match(peer) and peer in net.fake.links[UPNS]
    # Everything DOWN and forwarding OFF until net_up: no guest packet can leave yet.
    assert not links["tap0"]["up"] and not links["up0"]["up"]
    assert net.fake.sysctls[(ns, "net.ipv4.ip_forward")] == "0"
    for k in ("net.ipv6.conf.all.disable_ipv6", "net.ipv6.conf.default.disable_ipv6",
              "net.ipv4.conf.all.rp_filter", "net.ipv4.conf.default.rp_filter",
              "net.ipv4.conf.tap0.rp_filter", "net.ipv4.conf.up0.rp_filter"):
        assert net.fake.sysctls[(ns, k)] == "1", k
    for k in ("net.ipv4.conf.all.send_redirects", "net.ipv4.conf.all.accept_redirects",
              "net.ipv4.conf.all.accept_local", "net.ipv4.conf.default.send_redirects",
              "net.ipv4.conf.default.accept_redirects", "net.ipv4.conf.default.accept_local"):
        assert net.fake.sysctls[(ns, k)] == "0", k
    # The namespace-wide sysctls are set BEFORE any interface exists (they inherit them).
    first_if = next(i for i, a in enumerate(net.fake.ran) if "tuntap" in a)
    first_sysctl = next(i for i, a in enumerate(net.fake.ran) if "exec" in a and a[3] == ns)
    assert first_sysctl < first_if
    r = reply["net"]
    lease = ipaddress.ip_network(r["guest_cidr"], strict=False)
    assert lease.prefixlen == 30 and lease.subnet_of(ipaddress.ip_network("10.250.0.0/28"))
    assert r["gateway_ipv4"] == str(lease[1]) and r["guest_cidr"] == f"{lease[2]}/30"
    assert r["uplink"] == UPLINK and r["mac"] == h.GUEST_MAC
    assert ipaddress.ip_address(r["uplink_addr"]) in ipaddress.ip_network("10.251.0.0/28")
    # Gateway side: only an address, the link up, and the route to THIS lease via THIS veth.
    assert (UPNS, peer, r["uplink_addr"] + "/31") in net.fake.addrs
    assert [x for x in net.fake.routes if x[0] == UPNS] == [
        (UPNS, str(lease), str(ipaddress.ip_address(r["uplink_addr"]) + 1), peer)]
    # Before net_up the jail routes nowhere: only blackholes (sibling/host/metadata isolation).
    assert {x[1] for x in net.fake.routes if x[0] == ns} == {"blackhole"}


def test_no_netfilter_and_no_host_netns_command_is_ever_run(net):
    net.gen()
    jail, _ = net.spawn_restore()
    jail.sealed = True
    net.helper.op_net_up(net.owner, {"op": "net_up", "jail": JID}, [])
    net.kill(jail)
    net.destroy(jail)
    for argv in net.fake.ran:
        joined = " ".join(argv)
        for banned in ("iptables", "nft", "conntrack", "ebtables", "tc "):
            assert banned not in joined, argv
        if argv[0] == net.cfg.ip and argv[1] not in ("netns",):
            # every ip command names a namespace: never the helper's (= the host's) own
            assert argv[1] == "-n" or argv[1:3] == ["-j", "-4"], argv


def test_argv_derives_only_from_config_constants_allocations_and_the_validated_ids(net):
    """Property: across a whole lifecycle, every network argv element is a helper constant, a
    configured binary or netns name, the validated jail id's netns, the helper-chosen peer, the
    jail uid, or a helper-allocated address. Nothing else from the request reaches a command."""
    net.gen()
    jail, reply = net.spawn_restore()
    jail.sealed = True
    net.helper.op_net_up(net.owner, {"op": "net_up", "jail": JID}, [])
    net.kill(jail)
    net.destroy(jail)
    lease = ipaddress.ip_network(reply["net"]["guest_cidr"], strict=False)
    a = ipaddress.ip_address(reply["net"]["uplink_addr"])
    allowed = {net.cfg.ip, net.cfg.sysctl, f"bbfcj-{JID}", UPNS, str(jail.uid), jail.net_peer,
               str(lease), f"{lease[1]}/30", str(a), str(a + 1), f"{a}/31", f"{a + 1}/31",
               net.cfg.net_pool, net.cfg.link_pool, *h.JAIL_BLACKHOLES, *h.NET_ARGV_CONSTANTS}
    for argv in net.fake.ran:
        if argv[0] != net.cfg.ip or argv[1:3] == ["netns", "add"] or argv[1:3] == ["-j", "-4"]:
            continue
        stray = [x for x in argv if x not in allowed and not h.SYSCTL_SETTING_RE.fullmatch(x)]
        assert not stray, (argv, stray)


def test_an_offline_spawn_is_exactly_todays_jail(net):
    net.gen(net=None)
    jail, reply = net.spawn_restore(net=None)
    assert "net" not in reply
    assert net.fake.links[f"bbfcj-{JID}"] == {}
    assert not [a for a in net.fake.ran if "exec" in a or "-n" in a]
    st, _ = net.helper.op_status(net.owner, {"op": "status", "jail": JID}, [])
    assert st["net"] is None


def test_a_boot_jail_gets_only_its_tap_and_no_lease(net):
    jail, reply = net.spawn_boot()
    assert set(net.fake.links[f"bbfcj-{JID}"]) == {"tap0"}
    assert reply["net"] == {"uplink": UPLINK, "mac": h.GUEST_MAC, "guest_cidr": None,
                            "gateway_ipv4": None, "uplink_addr": None, "uplink_gen": None,
                            "uplink_exit": None}
    assert net.fake.links[UPNS] == {}
    jail.sealed = True
    with pytest.raises(h.HelperError) as exc:
        net.helper.op_net_up(net.owner, {"op": "net_up", "jail": JID}, [])
    assert exc.value.code == "bad_request"


# --------------------------------------------------------------------------- refusal matrix
def _code(fn) -> str:
    with pytest.raises(h.HelperError) as exc:
        fn()
    return exc.value.code


def test_an_unconfigured_uplink_is_refused_before_anything_is_built(net):
    net.gen()
    assert _code(lambda: net.spawn_restore(net="nosuch")) == "bad_request"
    assert JID not in net.helper._jails and not net.fake.ran


def test_a_nic_gen_restored_offline_or_an_offline_gen_restored_with_net_is_refused(net):
    net.gen(net=UPLINK)
    assert _code(lambda: net.spawn_restore(net=None)) == "bad_request"
    net.helper._gens[GEN].net = None
    assert _code(lambda: net.spawn_restore(net=UPLINK)) == "bad_request"
    net.helper._gens[GEN].net = "other"
    assert _code(lambda: net.spawn_restore(net=UPLINK)) == "bad_request"
    assert not net.helper._jails and not net.fake.ran


@pytest.mark.parametrize("bad", ["missing", "host", "own", "not_net", "foreign_userns",
                                 "jail_netns"])
def test_the_uplink_netns_is_re_verified_at_every_spawn(net, bad):
    net.gen()
    path = str(net.fake.netns_dir / UPNS)
    if bad == "missing":
        (net.fake.netns_dir / UPNS).unlink()
        del net.ns.info[path]
    elif bad == "host":
        net.ns.info[path] = _ns(ino=1, nstype=CLONE_NEWNET, userns_ino=7)
    elif bad == "own":
        net.ns.info["/proc/self/ns/net"] = _ns(ino=555, nstype=CLONE_NEWNET, userns_ino=7)
    elif bad == "not_net":
        net.ns.info[path] = _ns(ino=555, nstype=CLONE_NEWUTS, userns_ino=7)
    elif bad == "foreign_userns":
        net.ns.info[path] = _ns(ino=555, nstype=CLONE_NEWNET, userns_ino=8)
    elif bad == "jail_netns":
        net.spawn_restore(jail_id=JID2)                  # a live jail ...
        jail_ino = net.ns(str(net.fake.netns_dir / f"bbfcj-{JID2}")).ino
        net.ns.info[path] = _ns(ino=jail_ino, nstype=CLONE_NEWNET, userns_ino=7)
        net.fake.ran.clear()
    assert _code(lambda: net.spawn_restore()) == "uplink_unavailable"
    assert JID not in net.helper._jails
    assert not [a for a in net.fake.ran if a[1:4] == ["netns", "add", f"bbfcj-{JID}"]]


def test_the_per_uplink_cap_and_pool_exhaustion_fail_cleanly(tmp_path):
    e = NetEnv(tmp_path, max=2)
    try:
        e.gen()
        e.spawn_restore(jail_id=JID)
        e.spawn_restore(jail_id=JID2)
        free_before = len(e.helper._guest_pool._free)
        assert _code(lambda: e.spawn_restore(jail_id="2d6b8f3a-3333-4444-8555-b66677778888")) \
            == "exhausted"
        assert len(e.helper._guest_pool._free) == free_before
    finally:
        for j in list(e.helper._jails.values()):
            j.proc.kill()
            j.proc.wait(5)


def test_guest_pool_exhaustion_releases_nothing_half_built(tmp_path):
    e = NetEnv(tmp_path, max=64)                    # a /28 holds 4 /30 leases
    ids = [f"{i}d6b8f3a-3333-4444-8555-b66677778888" for i in range(5)]
    try:
        e.gen()
        for jid in ids[:4]:
            e.spawn_restore(jail_id=jid)
        taken_before = e.helper._uids.taken
        assert _code(lambda: e.spawn_restore(jail_id=ids[4])) == "exhausted"
        assert ids[4] not in e.helper._jails
        assert e.helper._uids.taken == taken_before              # no uid was taken
        assert e.helper._gens[GEN].refs == set(ids[:4])
    finally:
        for j in list(e.helper._jails.values()):
            j.proc.kill()
            j.proc.wait(5)


def test_net_up_refusals(net):
    net.gen()
    jail, _ = net.spawn_restore()
    up = {"op": "net_up", "jail": JID}
    # not sealed
    assert _code(lambda: net.helper.op_net_up(net.owner, up, [])) == "not_sealed"
    # another owner's jail looks like no jail at all
    other = h.Owner(pid=999999, pidfd=os.pidfd_open(os.getpid()))
    assert _code(lambda: net.helper.op_net_up(other, up, [])) == "unknown_jail"
    jail.sealed = True
    reply, _ = net.helper.op_net_up(net.owner, up, [])
    assert reply["uplink"] == UPLINK and reply["netns_id"] == 555 + NSID_OFFSET
    assert "netns_ino" not in reply                   # U7: one key, one meaning
    assert len(reply["state_digest"]) == 64
    # single attempt: refused once tried, even after success
    assert _code(lambda: net.helper.op_net_up(net.owner, up, [])) == "net_up_done"
    net.kill(jail)
    # an exited jail
    assert _code(lambda: net.helper.op_net_up(net.owner, up, [])) in ("exited", "net_up_done")


def test_net_up_on_an_exited_jail_is_refused(net):
    net.gen()
    jail, _ = net.spawn_restore()
    jail.sealed = True
    jail.proc.kill()
    jail.proc.wait(5)
    assert _code(lambda: net.helper.op_net_up(net.owner, {"op": "net_up", "jail": JID}, [])) \
        == "exited"


def test_an_offline_jail_cannot_net_up(net):
    net.gen(net=None)
    jail, _ = net.spawn_restore(net=None)
    jail.sealed = True
    assert _code(lambda: net.helper.op_net_up(net.owner, {"op": "net_up", "jail": JID}, [])) \
        == "bad_request"


def test_net_up_turns_on_forwarding_links_and_the_default_route(net):
    net.gen()
    jail, reply = net.spawn_restore()
    jail.sealed = True
    ns = f"bbfcj-{JID}"
    net.helper.op_net_up(net.owner, {"op": "net_up", "jail": JID}, [])
    assert net.fake.sysctls[(ns, "net.ipv4.ip_forward")] == "1"
    assert net.fake.links[ns]["tap0"]["up"] and net.fake.links[ns]["up0"]["up"]
    a = reply["net"]["uplink_addr"]
    assert (ns, "default", a, "up0") in net.fake.routes
    st, _ = net.helper.op_status(net.owner, {"op": "status", "jail": JID}, [])
    assert st["net"] == {"uplink": UPLINK, "up": True}


def test_a_failed_net_up_isolates_and_is_never_retried(net):
    net.gen()
    jail, _ = net.spawn_restore()
    jail.sealed = True
    net.fake.fail = lambda a: "route" in a and "default" in a
    assert _code(lambda: net.helper.op_net_up(net.owner, {"op": "net_up", "jail": JID}, [])) \
        == "net_failed"
    ns = f"bbfcj-{JID}"
    assert net.fake.sysctls[(ns, "net.ipv4.ip_forward")] == "0"
    assert not net.fake.links[ns]["tap0"]["up"] and not net.fake.links[ns]["up0"]["up"]
    net.fake.fail = None
    assert _code(lambda: net.helper.op_net_up(net.owner, {"op": "net_up", "jail": JID}, [])) \
        == "net_up_done"


def test_net_up_refuses_when_the_gateway_netns_was_replaced_since_spawn(net):
    net.gen()
    jail, _ = net.spawn_restore()
    jail.sealed = True
    net.ns.info[str(net.fake.netns_dir / UPNS)] = _ns(ino=556, nstype=CLONE_NEWNET,
                                                           userns_ino=7)
    assert _code(lambda: net.helper.op_net_up(net.owner, {"op": "net_up", "jail": JID}, [])) \
        == "uplink_replaced"


# --------------------------------------------------------------------------- lifecycle
def test_stopping_a_jail_isolates_its_network_before_the_signal(net):
    net.gen()
    jail, _ = net.spawn_restore()
    jail.sealed = True
    net.helper.op_net_up(net.owner, {"op": "net_up", "jail": JID}, [])
    ns = f"bbfcj-{JID}"
    net.fake.ran.clear()
    net.helper.op_signal(net.owner, {"op": "signal", "jail": JID, "sig": "TERM"}, [])
    assert net.fake.sysctls[(ns, "net.ipv4.ip_forward")] == "0"
    assert not net.fake.links[ns]["tap0"]["up"] and not net.fake.links[ns]["up0"]["up"]
    jail.proc.wait(5)


def test_addresses_are_freed_only_after_exit_netns_gone_and_peer_absent(net):
    net.gen()
    jail, reply = net.spawn_restore()
    peer = jail.net_peer
    lease = reply["net"]["guest_cidr"]
    held = lambda: any(str(net.helper._guest_pool.net(i)) == str(  # noqa: E731
        ipaddress.ip_network(lease, strict=False)) for i in net.helper._guest_pool._free)
    assert not held()
    # alive: destroy refused, nothing freed
    assert _code(lambda: net.destroy(jail)) == "alive"
    assert not held()
    net.kill(jail)
    # the kernel has not finished tearing the pair down: the gateway end is still there
    net.fake.lagging_peers.add(peer)
    net.helper._peer_wait_s = 0.0
    assert _code(lambda: net.destroy(jail)) == "cleanup_failed"
    assert not held() and JID in net.helper._jails and jail.orphaned
    # cleanup_net catches up: the monitor finishes the job and only then frees the lease
    net.fake.finish_cleanup()
    net.helper.monitor_once()
    assert JID not in net.helper._jails and held()
    assert peer not in net.fake.links[UPNS]


def test_a_netns_that_will_not_delete_keeps_the_lease(net):
    net.gen()
    jail, reply = net.spawn_restore()
    net.kill(jail)
    net.fake.fail = lambda a: a[1:3] == ["netns", "del"]
    assert _code(lambda: net.destroy(jail)) == "cleanup_failed"
    assert JID in net.helper._jails
    n_free = len(net.helper._guest_pool._free)
    net.fake.fail = None
    net.helper.monitor_once()
    assert JID not in net.helper._jails
    assert len(net.helper._guest_pool._free) == n_free + 1


@pytest.mark.parametrize("step", ["sysctl-ns", "tuntap", "veth", "addr-tap", "addr-up0",
                                  "addr-peer", "peer-up", "route-gw", "sysctl-if"])
def test_a_spawn_failing_at_any_network_step_leaves_nothing_and_frees_the_lease(net, step):
    net.gen()
    match = {
        "sysctl-ns": lambda a: "exec" in a and "net.ipv4.ip_forward=0" in a,
        "tuntap": lambda a: "tuntap" in a,
        "veth": lambda a: "veth" in a,
        "addr-tap": lambda a: "addr" in a and "tap0" in a,
        "addr-up0": lambda a: "addr" in a and "up0" in a,
        "addr-peer": lambda a: "addr" in a and a[2] == UPNS,
        "peer-up": lambda a: a[2:3] == [UPNS] and a[3:5] == ["link", "set"],
        "route-gw": lambda a: a[3:5] == ["route", "add"] and a[2] == UPNS,
        "sysctl-if": lambda a: "exec" in a and "net.ipv4.conf.tap0.rp_filter=1" in a,
    }[step]
    free = len(net.helper._guest_pool._free), len(net.helper._link_pool._free)
    net.fake.fail = match
    with pytest.raises(h.HelperError) as exc:
        net.spawn_restore()
    assert exc.value.code == "net_failed"
    net.fake.fail = None
    assert JID not in net.helper._jails
    assert not (net.fake.netns_dir / f"bbfcj-{JID}").exists()
    assert not [n for n in net.fake.links[UPNS] if h.PEER_RE.match(n)]
    assert (len(net.helper._guest_pool._free), len(net.helper._link_pool._free)) == free
    assert not net.argvs                           # the jailer never ran


def test_a_reused_lease_is_never_handed_out_while_its_previous_holder_lives(tmp_path):
    e = NetEnv(tmp_path, max=64)
    ids = [f"{i}d6b8f3a-3333-4444-8555-b66677778888" for i in range(5)]
    try:
        e.gen()
        leases = {}
        for jid in ids[:4]:
            _, reply = e.spawn_restore(jail_id=jid)
            leases[jid] = reply["net"]["guest_cidr"]
        assert len(set(leases.values())) == 4
        # free exactly one, and only once its holder is confirmed gone
        j0 = e.helper._jails[ids[0]]
        e.kill(j0)
        e.destroy(j0)
        _, reply = e.spawn_restore(jail_id=ids[4])
        assert reply["net"]["guest_cidr"] == leases[ids[0]]
    finally:
        for j in list(e.helper._jails.values()):
            j.proc.kill()
            j.proc.wait(5)


def test_restart_sweep_deletes_orphan_peers_before_listening(net):
    net.fake.links[UPNS]["bbu0123456789a"] = {"kind": "veth", "up": True}
    net.fake.links[UPNS]["eth0"] = {"kind": "veth", "up": True}       # the gateway's own
    net.helper.sweep_uplinks()
    assert set(net.fake.links[UPNS]) == {"eth0"}


def test_a_failed_sweep_marks_the_uplink_unavailable_not_the_helper(net):
    net.fake.links[UPNS]["bbu0123456789a"] = {"kind": "veth", "up": True}
    net.fake.fail = lambda a: a[3:5] == ["link", "del"]
    net.helper._peer_wait_s = 0.0
    net.helper.sweep_uplinks()
    assert "sweep" in net.helper._uplink_bad[UPLINK]


def test_the_sweep_skips_a_missing_uplink_but_spawns_on_it_are_refused(net):
    (net.fake.netns_dir / UPNS).unlink()
    del net.ns.info[str(net.fake.netns_dir / UPNS)]
    net.helper.sweep_uplinks()                      # the gateway is not up yet: not fatal
    reply, _ = net.helper.op_hello(net.owner, {"op": "hello"}, [])
    assert reply["uplinks"][UPLINK]["netns_ino"] is None


def test_an_owner_death_isolates_then_reclaims_the_network(net):
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    try:
        owner = net.helper.owner_for(child.pid, os.pidfd_open(child.pid))
        net.owner = owner
        net.gen()
        jail, _ = net.spawn_restore()
        jail.sealed = True
        net.helper.op_net_up(owner, {"op": "net_up", "jail": JID}, [])
        child.kill()
        child.wait(5)
        net.helper.monitor_once()
        assert JID not in net.helper._jails
        assert not (net.fake.netns_dir / f"bbfcj-{JID}").exists()
        assert not [n for n in net.fake.links[UPNS] if h.PEER_RE.match(n)]
        ns = f"bbfcj-{JID}"
        down = next(i for i, a in enumerate(net.fake.ran)
                    if a[:4] == [net.cfg.ip, "netns", "exec", ns]
                    and "net.ipv4.ip_forward=0" in a and i > 0
                    and any("ip_forward=1" in x for b in net.fake.ran[:i] for x in b))
        dele = next(i for i, a in enumerate(net.fake.ran) if a[1:4] == ["netns", "del", ns])
        assert down < dele
    finally:
        if child.poll() is None:
            child.kill()


# --------------------------------------------------------------------------- AppArmor variant
def test_the_networked_profile_differs_only_by_the_tun_line(tmp_path):
    cfg = _cfg(tmp_path)
    for boot in (True, False):
        off = h.render_profile(cfg, JID, boot=boot, listener_host_path=None).splitlines()
        on = h.render_profile(cfg, JID, boot=boot, listener_host_path=None,
                              net=True).splitlines()
        assert len(off) == len(on)
        diff = [(a, b) for a, b in zip(off, on) if a != b]
        assert diff == [("  deny /dev/net/tun rw,", "  /dev/net/tun rw,")]
        for line in ("  deny network inet,", "  deny network inet6,", "  deny network netlink,",
                     "  deny network packet,", "  deny capability,", "  deny mount,"):
            assert line in on


def test_only_a_networked_jail_gets_the_tun_profile(tmp_path):
    e = NetEnv(tmp_path)
    loaded: list[str] = []
    e.helper.apparmor = True
    real = e.fake.run

    def run(argv, **kw):
        if argv[0] == e.cfg.apparmor_parser:
            loaded.append(kw["input"].decode())
            return subprocess.CompletedProcess(argv, 0, b"", b"")
        return real(argv, **kw)
    e.helper._run = run
    try:
        e.gen()
        e.spawn_restore(jail_id=JID)
        e.helper._gens[GEN].net = None
        e.spawn_restore(jail_id=JID2, net=None)
        assert "  /dev/net/tun rw," in loaded[0] and "deny /dev/net/tun" not in loaded[0]
        assert "  deny /dev/net/tun rw," in loaded[1]
    finally:
        for j in list(e.helper._jails.values()):
            j.proc.kill()
            j.proc.wait(5)


# --------------------------------------------------------------------------- generations
def test_publish_records_the_base_jails_net_on_the_generation(net):
    jail, _ = net.spawn_boot()
    net.kill(jail)
    (Path(jail.root) / "warm.snapshot").write_bytes(b"state")
    with open(Path(jail.root) / "warm.mem", "wb") as f:
        f.truncate(64 << 20)
    reply, _ = net.helper.op_publish(net.owner, {"op": "publish", "jail": JID}, [])
    assert net.helper._gens[reply["gen"]].net == UPLINK
    assert reply["net"] == UPLINK


# --------------------------------------------------------------------------- the real namespace
def test_inspect_netns_reads_a_real_namespace():
    me = h._inspect_netns("/proc/self/ns/net")
    assert me.nstype == CLONE_NEWNET and me.ino == os.stat("/proc/self/ns/net").st_ino
    assert h._inspect_netns("/proc/self/ns/uts").nstype == CLONE_NEWUTS   # nsfs, not net
    with pytest.raises(OSError):
        h._inspect_netns("/")                         # not an nsfs file at all (ENOTTY)


_ISOLATION_PROBE = Path(__file__).with_name("real_netns_isolation.py")
#: No --tmpfs /tmp: it would hide a checkout, PYTHONPATH or venv under /tmp (AA3); the probe's
#: scratch goes to the test's own tmp_path (bound read-write, TMPDIR).
_BWRAP = ["--unshare-user", "--unshare-net", "--uid", "0", "--gid", "0", "--cap-add", "ALL",
          "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/run",
          "--dev-bind", "/dev/net/tun", "/dev/net/tun"]


def _isolation_runner() -> "list[str] | None":
    """How to run the real-kernel probe: unprivileged under bwrap (a private user+net
    namespace: the host netns is never touched), else as root when explicitly allowed, else
    None (skip). The probe's first step creates a tap, so /dev/net/tun must be a char device."""
    import stat as _stat

    if not (shutil.which("ip") and shutil.which("sysctl")):
        return None
    try:
        if not _stat.S_ISCHR(os.stat("/dev/net/tun").st_mode):
            return None
    except OSError:
        return None
    bwrap = shutil.which("bwrap")
    if bwrap and subprocess.run([bwrap, *_BWRAP, "true"], capture_output=True,
                                timeout=30).returncode == 0:
        return [bwrap, *_BWRAP]
    unshare = shutil.which("unshare")
    if unshare and os.geteuid() == 0 and os.environ.get("BLASTBOX_FC_NET_ROOT_TESTS") == "1":
        # A private netns even as root: the probe reshapes its own netns as the "host" (AG2).
        return [unshare, "--net", "--"]
    return None


def test_a_real_netns_pair_isolates_the_guest_after_net_up(tmp_path):
    """Z7 (marla full sweep): the helper's OWN argvs -- plumb, then net_up -- on a real
    kernel. Every must-drop destination (siblings, metadata, RFC1918, CGNAT, multicast,
    198.18, 240/4, loopback, a host /32, Azure's WireServer) is unreachable, the positive
    control routes via the uplink, ip_forward is 1, strict rp_filter/no IPv6 hold, and teardown
    leaves no peer. AG2 (full2): the probe's netns plays the host -- a subnet broadcast (also
    one inside an allow), a lo /24, an AnyIP local route and an AnyIP SUPERNET of an allow all
    drop, read by the helper's REAL host read, while the allow's own target routes. Mutation
    gate: _jail_blackholes -> [] (or pools only), no table-local read, or overlaps -> subnet_of
    turns it red."""
    runner = _isolation_runner()
    if runner is None:
        pytest.skip("needs bwrap with user namespaces, or root + BLASTBOX_FC_NET_ROOT_TESTS=1")
    root = Path(__file__).resolve().parents[3]
    env = {**os.environ, "PYTHONPATH": f"{root / 'src'}:{root}", "PYTHONDONTWRITEBYTECODE": "1",
           "TMPDIR": str(tmp_path), "BLASTBOX_ISOLATION_PRIVATE_NETNS": "1"}
    if runner and "bwrap" in Path(runner[0]).name:
        runner = [*runner, "--bind", str(tmp_path), str(tmp_path)]
    got = subprocess.run([*runner, sys.executable, str(_ISOLATION_PROBE)], env=env,
                         capture_output=True, timeout=120)
    out = got.stdout.decode() + got.stderr.decode()
    assert got.returncode == 0 and "OK" in out, out


# --------------------------------------------------------------------------- old/new socket
def test_serve_conn_accepts_an_old_clients_spawn_bytes(net):
    """Byte-level: an old dispatcher's spawn (no "net" key) reaches op_spawn as offline."""
    net.gen(net=None)
    a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    try:
        a.send(h.encode(_spawn()))
        net.helper.serve_conn(b)
        reply = h.decode(a.recv(h.MAX_MSG))
        assert reply == {"ok": True, "jail": JID}
    finally:
        a.close()


# --------------------------------------------------------------------------- the client side
class _Recorder:
    """A JailClient whose transport records the request and answers from a script."""

    def __init__(self, hello: dict) -> None:
        from blastbox.host.runtime.fc_jail import JailClient

        self.sent: list[dict] = []
        self.client = JailClient("/nonexistent")
        self.hello = hello

        def call_once(op, *, fds=(), budget=None, **fields):
            self.sent.append({"op": op, **fields})
            if op == "hello":
                return {"ok": True, **self.hello}, []
            if op == "spawn":
                out = {"ok": True, "jail": fields["jail"]}
                if fields.get("net"):
                    out["net"] = {"uplink": fields["net"], "mac": h.GUEST_MAC,
                                  "guest_cidr": "10.250.0.2/30", "gateway_ipv4": "10.250.0.1",
                                  "uplink_addr": "10.251.0.0"}
                return out, []
            if op == "net_up":
                return {"ok": True, "uplink": UPLINK, "netns_id": 555,
                        "uplink_addr": "10.251.0.0", "state_digest": "d" * 64,
                        **({} if getattr(self, "net_up_exitless", False) else {"exit": "tor"})}, []
            return {"ok": True}, []
        self.client._call_once = call_once  # type: ignore[method-assign]


_OLD_HELLO = {"protocol": 1, "firecracker": "1.16.0", "apparmor": True, "ready_port": 10000}
_NEW_HELLO = {**_OLD_HELLO, "features": ["net/1"],
              "uplinks": {UPLINK: {"kind": "routed", "netns_ino": 555}}}


@pytest.mark.parametrize("hello", [_OLD_HELLO, _NEW_HELLO], ids=["old-helper", "new-helper"])
def test_a_new_client_sends_todays_exact_spawn_when_not_networked(hello):
    r = _Recorder(hello)
    r.client.hello()
    r.client.spawn(JID, mode="restore", gen=GEN, mem_mib=64, vcpus=1)
    old = {"op": "spawn", "jail": JID, "mode": "restore", "kernel": None, "rootfs": None,
           "gen": GEN, "outdisk_mib": 16, "mem_mib": 64, "vcpus": 1, "ready_listener": False}
    assert h.encode(r.sent[-1]) == h.encode(old)          # byte-identical to an old client's


def test_a_new_client_never_sends_net_to_a_helper_without_net1():
    from blastbox.host.runtime.fc_jail import JailError

    r = _Recorder(_OLD_HELLO)
    r.client.hello()
    assert not r.client.supports_net and r.client.uplinks == {}
    with pytest.raises(JailError) as exc:
        r.client.spawn(JID, mode="restore", gen=GEN, mem_mib=64, vcpus=1, net=UPLINK)
    assert exc.value.code == "net_unsupported" and exc.value.decided
    assert [m["op"] for m in r.sent] == ["hello"]


def test_a_new_client_refuses_an_uplink_the_helper_did_not_advertise():
    from blastbox.host.runtime.fc_jail import JailError

    r = _Recorder(_NEW_HELLO)
    r.client.hello()
    with pytest.raises(JailError) as exc:
        r.client.spawn(JID, mode="restore", gen=GEN, mem_mib=64, vcpus=1, net="other")
    assert exc.value.code == "net_unsupported"
    assert [m["op"] for m in r.sent] == ["hello"]


def test_a_networked_spawn_returns_the_jail_net_and_net_up_its_evidence():
    from blastbox.host.runtime.fc_jail import JailNet

    r = _Recorder(_NEW_HELLO)
    r.client.hello()
    assert r.client.supports_net and UPLINK in r.client.uplinks
    r.client.spawn(JID, mode="restore", gen=GEN, mem_mib=64, vcpus=1, net=UPLINK)
    assert r.sent[-1]["net"] == UPLINK
    got = r.client.last_spawn_net(JID)
    assert got == JailNet(uplink=UPLINK, mac=h.GUEST_MAC, guest_cidr="10.250.0.2/30",
                          gateway_ipv4="10.250.0.1", uplink_addr="10.251.0.0")
    ev = r.client.net_up(JID)
    assert r.sent[-1] == {"op": "net_up", "jail": JID}
    # AE1 (marla round 14): the 5-key contract -- the client passes the helper's exit through.
    assert ev == {"uplink": UPLINK, "exit": "tor", "netns_id": 555, "uplink_addr": "10.251.0.0",
                  "state_digest": "d" * 64}


def test_an_exitless_net_up_reply_gives_no_exit():
    """A pre-AD1-S helper's net_up reply has no exit: the client says None (the job is then
    unverified and the receipt omits its network posture)."""
    r = _Recorder(_NEW_HELLO)
    r.net_up_exitless = True
    r.client.hello()
    r.client.spawn(JID, mode="restore", gen=GEN, mem_mib=64, vcpus=1, net=UPLINK)
    assert r.client.net_up(JID)["exit"] is None


def test_an_old_client_reading_a_new_hello_still_accepts_it():
    """Old dispatchers check only protocol and ready_port: the added keys must not move them."""
    r = _Recorder(_NEW_HELLO)
    assert r.client.hello()["protocol"] == 1
