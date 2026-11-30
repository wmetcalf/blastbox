"""Judging networked jails (net/1): confinement's view of the helper, and preflight.

Design: docs/design/fc-network-through-jail.md, section 5. Every check runs against the
preflight FakeHost: nothing here reads the real host or spawns anything.
"""
from __future__ import annotations

import json

import pytest

from blastbox.host import confinement as cf
from blastbox.host import preflight as pf
from blastbox.host.netpolicy import fc_net_uplinks
from blastbox.host.preflight import Status
from blastbox.host.runtime import fc_jail_helper as h

from .test_preflight import FakeHost, _by_name, _healthy, _proc

JID = "0b4f6d1e-1111-4222-8333-944455556666"
_OLD = {"protocol": 1, "firecracker": "1.16.0", "apparmor": True, "ready_port": 10000}
_NEW = {**_OLD, "features": ["net/1"],
        "uplinks": {"mailtor": {"kind": "routed", "exit": "tor", "netns_ino": 555},
                    "registry": {"kind": "proxy-only", "exit": "tor", "netns_ino": 556}}}
_PERSONALITY = {"BLASTBOX_NETPOLICY_MAIL": "exit=tor,fc_uplink=mailtor"}
#: A networked POOL: its bases boot with this uplink (what fc-jailer/fc-net gate on).
_UPLINK_ENV = {**_PERSONALITY, "BLASTBOX_FC_NET_UPLINK": "mailtor"}


@pytest.fixture(autouse=True)
def _networked_runtime(monkeypatch):
    """These checks judge a pool against the networked dispatcher (PR 5), whose FC runtime
    reads BLASTBOX_FC_NET_UPLINK; without it they skip (AG6, test_fc_net_preflight_full2)."""
    monkeypatch.setattr(pf, "_runtime_reads_fc_net_uplink", lambda: True)


# --------------------------------------------------------------------------- which uplinks
def test_the_uplinks_a_dispatcher_uses_come_from_personalities_and_the_explicit_knob():
    assert fc_net_uplinks({}) == []
    assert fc_net_uplinks(_PERSONALITY) == ["mailtor"]
    env = {**_PERSONALITY, "BLASTBOX_NETPOLICY_REG": "exit=httpproxy,fc_uplink=registry",
           "BLASTBOX_FC_NET_UPLINK": " extra "}
    assert fc_net_uplinks(env) == ["extra", "mailtor", "registry"]


@pytest.mark.parametrize("raw", ["a,b", "registry, extra", "Bad", "/run/netns/x"])
def test_the_explicit_knob_names_exactly_one_uplink_as_the_runtime_reads_it(raw):
    """M7: FCConfig takes ONE uplink name; preflight must read the variable the same way."""
    with pytest.raises(ValueError):
        fc_net_uplinks({"BLASTBOX_FC_NET_UPLINK": raw})


def test_preflight_fails_a_list_in_the_explicit_knob():
    host = _healthy(env={"BLASTBOX_FC_NET_UPLINK": "a,b"})
    c = _by_name(pf.run_preflight(host, ["firecracker"]))["fc-net"]
    assert c.status is Status.FAIL and "one uplink" in c.detail


# --------------------------------------------------------------------------- confinement.py
def _probe(hello, env=None) -> cf.HostLsm:
    host = _healthy()
    host.jail = hello
    return cf.probe(host, env=dict(env or {}), kinds=["firecracker"], landlock=0)


def test_confinement_reads_net1_and_the_uplinks_from_hello():
    st = _probe((_NEW, "", ""))
    assert st.fc_jail == "apparmor"
    assert st.fc_jail_net is True and st.fc_jail_uplinks == ("mailtor", "registry")
    d = st.as_dict()
    assert d["fc_jail_net"] is True and d["fc_jail_uplinks"] == ["mailtor", "registry"]


def test_an_old_helper_offers_no_networked_fc():
    st = _probe((_OLD, "", ""))
    assert st.fc_jail_net is False and st.fc_jail_uplinks == ()


def test_unjailed_firecracker_is_told_networked_fc_needs_the_helper():
    st = _probe((_NEW, "", ""), env={"BLASTBOX_FC_JAILER": "off"})
    assert st.fc_jail == "off" and st.fc_jail_net is False


def test_the_dispatcher_summary_names_the_uplinks_only_when_offered():
    host = _healthy()
    host.jail = (_NEW, "", "")
    det = cf.detect({}, host=host, landlock=0, kinds=["firecracker"])
    assert "fc-net=mailtor,registry" in det.summary(["firecracker"])
    host.jail = (_OLD, "", "")
    det = cf.detect({}, host=host, landlock=0, kinds=["firecracker"])
    assert "fc-net" not in det.summary(["firecracker"])


@pytest.mark.parametrize("net", [False, True])
def test_both_rendered_profile_variants_pass_the_judge(net):
    text = h.render_profile(None, JID, boot=False, listener_host_path=None,  # type: ignore[arg-type]
                            net=net)
    assert cf.jail_profile_problems(text, net=net) == []


def test_a_profile_that_allows_tun_for_an_offline_jail_is_a_problem():
    text = h.render_profile(None, JID, boot=False, listener_host_path=None,  # type: ignore[arg-type]
                            net=True)
    assert any("tun" in p for p in cf.jail_profile_problems(text, net=False))


@pytest.mark.parametrize("drop", ["  deny network inet,", "  deny network inet6,",
                                  "  deny network netlink,", "  deny network packet,",
                                  "  deny capability,", "  deny mount,"])
def test_a_networked_profile_must_keep_every_deny(drop):
    text = h.render_profile(None, JID, boot=False, listener_host_path=None,  # type: ignore[arg-type]
                            net=True).replace(drop + "\n", "")
    assert any(drop.strip() in p for p in cf.jail_profile_problems(text, net=True))


def test_sandbox_confinement_fails_when_the_shipped_renderer_breaks_a_variant(monkeypatch):
    real = h.render_profile

    def broken(*a, **kw):
        return real(*a, **kw).replace("  deny network inet,\n", "")
    monkeypatch.setattr(h, "render_profile", broken)
    c = _by_name(pf.run_preflight(_healthy(), ["firecracker"]))["sandbox-confinement"]
    assert c.status is Status.FAIL and "deny network inet" in c.detail


# --------------------------------------------------------------------------- fc-jailer
def test_fc_jailer_pass_lists_the_features_and_uplinks():
    host = _healthy()
    host.jail = (_NEW, "", "")
    c = _by_name(pf.run_preflight(host, ["firecracker"]))["fc-jailer"]
    assert c.status is Status.PASS
    assert "net/1" in c.detail and "mailtor (routed)" in c.detail
    assert "registry (proxy-only)" in c.detail


@pytest.mark.parametrize("hello,why,status", [
    (_OLD, "net/1", Status.WARN),                     # AG3: the tier starts offline
    ({**_NEW, "uplinks": {"registry": {"kind": "proxy-only", "netns_ino": 556}}}, "mailtor",
     Status.WARN),
    ({**_NEW, "uplinks": {"mailtor": {"kind": "routed", "netns_ino": None}}}, "absent",
     Status.FAIL),
])
def test_fc_jailer_judges_a_networked_pool_the_helper_cannot_serve(hello, why, status):
    host = _healthy(env=_UPLINK_ENV)
    host.jail = (hello, "", "")
    c = _by_name(pf.run_preflight(host, ["firecracker"]))["fc-jailer"]
    assert c.status is status and why in c.detail


def test_an_offline_pool_is_judged_exactly_as_before_on_an_old_helper():
    host = _healthy()
    host.jail = (_OLD, "", "")
    by = _by_name(pf.run_preflight(host, ["firecracker"]))
    assert by["fc-jailer"].status is Status.PASS and "fc-net" not in by


# --------------------------------------------------------------------------- fc-net
class NetHost(FakeHost):
    ns_inodes: "dict[str, int]"

    def ns_inode(self, path: str) -> "int | None":
        return self.ns_inodes.get(path)


_MAP = "/run/blastbox-fc-jail/helper.sock.uplinks.json"
_FORBIDDEN = (None, "forbidden", "uid 0 is not allowed (--allow-uid)")


def _uplink_map(**uplinks: str) -> str:
    return json.dumps({"features": ["net/1"], "uplinks": {
        name: {"netns": f"bbgw-{name}", "kind": kind, "exit": "tor", "max": 16, "total": 64,
               "allow": []}
        for name, kind in uplinks.items()}})


def _net_host(*, snmp_forwarding: int = 1, bbu: int = 1, vmms: int = 1, ruleset: str = "",
              env: "dict[str, str] | None" = None, root: bool = True, hello=_NEW,
              **over) -> NetHost:
    """A host as the REAL helper presents it: a root preflight is refused a hello (the helper
    never answers uid 0) and reads the helper's root-readable uplink map instead; the
    dispatcher uid gets the hello but cannot inspect another container's /proc."""
    base = _healthy(env={**_UPLINK_ENV, **(env or {})}, **over)
    host = NetHost.__new__(NetHost)
    host.__dict__.update(base.__dict__)
    host.jail = _FORBIDDEN if root else (hello, "", "")
    host.euid = 0 if root else 10001
    host.files[_MAP] = _uplink_map(mailtor="routed", registry="proxy-only")
    host.paths |= {"/run/netns", "/run/netns/bbgw-mailtor", "/proc/4242"}
    host.ns_inodes = {"/run/netns/bbgw-mailtor": 555}
    host.links["/proc/4242/ns/net"] = "net:[555]"            # the gateway container's process
    host.files["/proc/4242/net/snmp"] = (
        "Ip: Forwarding DefaultTTL InReceives\n"
        f"Ip: {snmp_forwarding} 64 1000\n")
    peers = "".join(f"bbu{i:011x}: 0 0 0 0\n" for i in range(bbu))
    host.files["/proc/4242/net/dev"] = (
        "Inter-|   Receive\n face |bytes\n    lo: 0 0\n  eth0: 0 0\n" + peers)
    for i in range(vmms):
        pid = 5000 + i
        jid = f"{i}b4f6d1e-1111-4222-8333-944455556666"
        host.files.update(_proc(pid, [f"/firecracker-{jid}", "--id", jid, "--start-time-us",
                                      "1", "--api-sock", "/fc-api.sock"], uid=200001 + i,
                                aa=f"blastbox-fc-jail-{jid} (enforce)\n"))
        host.files[f"/proc/{pid}/net/dev"] = "Inter-|\n face |\n    lo: 0\n  tap0: 0\n   up0: 0\n"
    host.files["/proc/1/cmdline"] = "/sbin/init\0"
    host.executables.update({"iptables-save": "/usr/sbin/iptables-save",
                             "nft": "/usr/sbin/nft"})
    host.commands[("/usr/sbin/iptables-save",)] = (0, ruleset or "*filter\n:INPUT ACCEPT\n", "")
    host.commands[("/usr/sbin/nft", "list", "ruleset")] = (0, "table inet filter {\n}\n", "")
    host.paths |= set(host.files)                 # FakeHost derives listdir from paths
    return host


def _fc_net(host: FakeHost) -> pf.Check:
    return _by_name(pf.run_preflight(host, ["firecracker"]))["fc-net"]


def test_fc_net_passes_a_healthy_routed_uplink():
    c = _fc_net(_net_host())
    assert c.status is Status.PASS, c.detail
    assert "mailtor" in c.detail and "/run/netns/bbgw-mailtor" in c.detail


def test_fc_net_only_runs_read_only_commands():
    host = _net_host()
    pf.run_preflight(host, ["firecracker"])
    for argv in host.ran:
        assert pf.is_read_only(argv), argv
    assert ("/usr/sbin/iptables-save",) in host.ran
    assert ("/usr/sbin/nft", "list", "ruleset") in host.ran


@pytest.mark.parametrize("ruleset", [
    "-A FORWARD -i bbu0123456789a -j ACCEPT\n",
    ":BFCN_3f2a9c1d0b7e4a5f6c8d - [0:0]\n",
    "-A FORWARD -i bfc0123456789a -j BFCF_3f2a9c1d0b7e4a5f6c8d\n",
    "-A PREROUTING -j BBVM_10_250_0_2\n",
])
def test_the_host_ruleset_guard_fails_on_any_blastbox_fc_object(ruleset):
    c = _fc_net(_net_host(ruleset="*nat\n" + ruleset))
    assert c.status is Status.FAIL and "host firewall" in c.detail


def test_the_ruleset_guard_also_reads_nft():
    host = _net_host()
    host.commands[("/usr/sbin/nft", "list", "ruleset")] = (
        0, "table ip filter {\n chain BFCI_3f2a9c1d0b7e4a5f6c8d {\n }\n}\n", "")
    c = _fc_net(host)
    assert c.status is Status.FAIL and "host firewall" in c.detail


def test_the_fixture_models_a_real_root_preflight():
    host = _net_host()
    assert host.jail_hello("/run/blastbox-fc-jail/helper.sock")[1] == "forbidden"


def test_a_root_preflight_inspects_gateways_from_the_uplink_map_without_a_hello():
    """I1: the helper never answers root, so this used to WARN 'uplinks could not be learned'
    everywhere -- even a forwarding proxy-only gateway was never failed."""
    c = _fc_net(_net_host())
    assert c.status is Status.PASS and "bbgw-mailtor" in c.detail


def test_a_root_preflight_warns_an_uplink_the_helper_does_not_declare():
    """AG3: the dispatcher starts the tier offline (ERROR) -- reported, not a refusal."""
    host = _net_host()
    host.files[_MAP] = _uplink_map(registry="proxy-only")
    by = _by_name(pf.run_preflight(host, ["firecracker"]))
    assert by["fc-net"].status is Status.WARN and "mailtor" in by["fc-net"].detail
    assert by["fc-jailer"].status is Status.WARN and "mailtor" in by["fc-jailer"].detail


def test_a_root_preflight_without_an_uplink_map_says_why():
    host = _net_host()
    del host.files[_MAP]
    c = _fc_net(host)
    assert c.status is Status.WARN and "uplinks.json" in c.detail


def test_the_dispatcher_uid_verifies_the_offer_and_defers_gateways_to_root():
    host = _net_host(root=False)
    by = _by_name(pf.run_preflight(host, ["firecracker"]))
    assert by["fc-jailer"].status is Status.PASS
    c = by["fc-net"]
    assert c.status is Status.WARN and "as root" in c.detail
    assert "no live process" not in c.detail          # not a FAIL it cannot know
    assert not [a for a in host.ran if "iptables-save" in a[0]]   # root-only listing


def test_the_dispatcher_uid_warns_an_offer_without_the_uplink():
    host = _net_host(root=False, hello={**_NEW, "uplinks": {}})
    c = _fc_net(host)
    assert c.status is Status.WARN and "mailtor" in c.detail and "starts offline" in c.detail


def test_a_proxy_only_uplink_must_not_forward():
    host = _net_host(snmp_forwarding=1, env={"BLASTBOX_FC_NET_UPLINK": "registry"})
    host.paths.add("/run/netns/bbgw-registry")
    host.ns_inodes["/run/netns/bbgw-registry"] = 556
    host.links["/proc/4243/ns/net"] = "net:[556]"
    host.paths.add("/proc/4243")
    host.files["/proc/4243/net/snmp"] = "Ip: Forwarding DefaultTTL\nIp: 1 64\n"
    host.files["/proc/4243/net/dev"] = "Inter-|\n face |\n    lo: 0\n"
    host.paths |= set(host.files)
    c = _fc_net(host)
    assert c.status is Status.FAIL and "registry" in c.detail and "forward" in c.detail
    host.files["/proc/4243/net/snmp"] = "Ip: Forwarding DefaultTTL\nIp: 2 64\n"
    c = _fc_net(host)
    # Not forwarding now; only the cold-personality note (mailtor is not this pool's) remains.
    assert c.status is Status.WARN and "forward" not in c.detail and "mailtor" in c.detail


def test_an_uplink_netns_without_a_live_process_fails():
    host = _net_host()
    del host.links["/proc/4242/ns/net"]
    c = _fc_net(host)
    assert c.status is Status.FAIL and "no live process" in c.detail


def test_a_declared_uplink_whose_netns_is_not_bound_fails():
    host = _net_host()
    host.paths.discard("/run/netns/bbgw-mailtor")
    del host.ns_inodes["/run/netns/bbgw-mailtor"]
    c = _fc_net(host)
    assert c.status is Status.FAIL and "mailtor" in c.detail and "not bound" in c.detail


def test_more_gateway_peers_than_networked_jails_warns_of_orphans():
    c = _fc_net(_net_host(bbu=3, vmms=1))
    assert c.status is Status.WARN and "orphan" in c.detail


def test_from_a_container_without_run_netns_it_says_to_run_on_the_host():
    host = _net_host()
    host.paths -= {"/run/netns", "/run/netns/bbgw-mailtor"}
    c = _fc_net(host)
    assert c.status is Status.WARN and "on the host" in c.detail


def test_unjailed_networked_fc_is_skipped_with_the_reason():
    host = _net_host(env={"BLASTBOX_FC_JAILER": "off"})
    c = _fc_net(host)
    assert c.status is Status.WARN and c.detail.startswith("skipped:")
    assert "jail helper" in c.detail


def test_no_networked_pool_no_fc_net_check():
    assert "fc-net" not in _by_name(pf.run_preflight(_healthy(), ["firecracker"]))



# --------------------------------------------------------------------------- marla round 1
@pytest.mark.parametrize("line", [
    "-A INPUT -s 2001:db8::bfc3/128 -j ACCEPT",            # an IPv6 group
    "-A INPUT -s fd00:1:2:3::bfc1/128 -j DROP",
    "# keep the bfcache warm",                             # a comment
    "-A OUTPUT -m comment --comment bbuffer -j ACCEPT",
])
def test_the_ruleset_guard_matches_only_real_fc_netd_object_names(line):
    """C12: the guard matched any token starting with bfc/bbu."""
    c = _fc_net(_net_host(ruleset="*filter\n" + line + "\n"))
    assert c.status is Status.PASS, c.detail


def test_a_personality_uplink_without_a_networked_pool_only_warns():
    """C9: an offline pool sharing a personality that names an uplink is not a FAIL -- the
    runtime only ever uses BLASTBOX_FC_NET_UPLINK; those jobs run cold."""
    host = _healthy(env={"BLASTBOX_NETPOLICY_REGISTRY": "exit=httpproxy,fc_uplink=registry"})
    host.jail = (_OLD, "", "")
    by = _by_name(pf.run_preflight(host, ["firecracker"]))
    assert by["fc-jailer"].status is Status.PASS
    assert by["fc-net"].status is Status.WARN and "cold" in by["fc-net"].detail
    assert "registry" in by["fc-net"].detail


def test_a_pool_uplink_the_helper_lacks_starts_the_tier_offline():
    host = _healthy(env={"BLASTBOX_FC_NET_UPLINK": "mailtor"})
    host.jail = (_OLD, "", "")
    assert _by_name(pf.run_preflight(host, ["firecracker"]))["fc-jailer"].status is Status.WARN


def test_the_profile_self_test_says_what_it_does_and_does_not_check(monkeypatch):
    """C13: it judges the dispatcher package's render, not the installed helper's loaded
    profiles -- the message must say so."""
    real = h.render_profile
    monkeypatch.setattr(h, "render_profile",
                        lambda *a, **kw: real(*a, **kw).replace("  deny mount,\n", ""))
    c = _by_name(pf.run_preflight(_healthy(), ["firecracker"]))["sandbox-confinement"]
    assert c.status is Status.FAIL and "not the installed" in c.detail


# --------------------------------------------------------------------------- marla round 5 (U3)
_WEAK = {**_NEW, "identity": "inode",
         "uplinks": {"mailtor": {"kind": "routed", "netns_ino": None, "netns_id": None,
                                 "error": "weak netns identity (kernel lacks NS_GET_ID and "
                                          "SO_NETNS_COOKIE, needs >=5.14)"}}}


def test_a_weak_identity_helper_warns_never_fails_as_the_dispatcher():
    """Ruling B: the helper offers no uplink on a weak-identity kernel; the warm tier serves
    offline and egress goes cold -- a WARN (from the hello preflight already reads)."""
    host = _net_host(root=False, hello=_WEAK)
    by = _by_name(pf.run_preflight(host, ["firecracker"]))
    assert by["fc-net"].status is Status.WARN and "weak netns identity" in by["fc-net"].detail
    assert by["fc-jailer"].status is not Status.FAIL


def test_a_weak_identity_helper_warns_as_root_from_the_uplink_map():
    host = _net_host()
    doc = json.loads(host.files[_MAP])
    doc["identity"] = "inode"
    host.files[_MAP] = json.dumps(doc)
    c = _fc_net(host)
    assert c.status is Status.WARN and "weak netns identity" in c.detail


_DIRTY = "*filter\n:BFCN_3f2a9c1d0b7e4a5f6c8d - [0:0]\n"


def _weak_root_host(identity="inode", ruleset=""):
    host = _net_host(ruleset=ruleset)
    doc = json.loads(host.files[_MAP])
    doc["identity"] = identity
    host.files[_MAP] = json.dumps(doc)
    host.ns_inodes = {}                              # the gateway netns is not bound
    return host


@pytest.mark.parametrize("identity", ["inode", "pending"])
def test_a_weak_root_preflight_warns_without_inspecting_any_gateway(identity):
    """V5/W6 (rulings I and I'): networked warm is off on a weak (or pending) host, so a
    stopped gateway is never a FAIL -- but the host-firewall guard still runs."""
    host = _weak_root_host(identity)
    c = _fc_net(host)
    assert c.status is Status.WARN and "weak netns identity" in c.detail
    assert "gateways not inspected" in c.detail
    assert any("iptables-save" in a[0] for a in host.ran)


@pytest.mark.parametrize("identity", ["inode", "pending"])
def test_a_weak_root_preflight_still_fails_a_dirty_host_firewall(identity):
    c = _fc_net(_weak_root_host(identity, ruleset=_DIRTY))
    assert c.status is Status.FAIL and "BFCN_" in c.detail


def test_a_pending_helper_warns_as_the_dispatcher():
    pending = {**_NEW, "identity": "pending",
               "uplinks": {"mailtor": {"kind": "routed", "netns_ino": None, "netns_id": None,
                                       "error": "netns identity pending"}}}
    host = _net_host(root=False, hello=pending)
    by = _by_name(pf.run_preflight(host, ["firecracker"]))
    assert by["fc-net"].status is Status.WARN
    assert by["fc-jailer"].status is not Status.FAIL


def test_a_weak_root_preflight_still_fails_a_bad_config():
    host = _net_host(env={"BLASTBOX_FC_NET_UPLINK": "a,b"})
    doc = json.loads(host.files[_MAP])
    doc["identity"] = "inode"
    host.files[_MAP] = json.dumps(doc)
    assert _fc_net(host).status is Status.FAIL


# --------------------------------------------------------------------------- marla full sweep
_FS_HELLO = {"protocol": 1, "firecracker": "1.16.0", "apparmor": True, "ready_port": 10000,
             "features": ["net/1"], "identity": "nsid",
             "uplinks": {"other": {"kind": "routed", "netns_ino": 556, "netns_id": 9}}}
_FS_ENV = {"BLASTBOX_FC_NET_UPLINK": "mailtor",
           "BLASTBOX_NETPOLICY_MAIL": "exit=tor,fc_uplink=mailtor"}


def test_the_helpers_own_refusal_reason_reaches_the_operator():
    """Z8: an uplink the helper refuses reports the helper's `error` (a pool overlap here),
    not a guess about the gateway container."""
    info = {**_FS_HELLO, "uplinks": {"mailtor": {
        "kind": "routed", "netns_ino": None, "netns_id": None,
        "error": "--net-pool 10.252.0.0/16 overlaps host route 10.252.0.0/30"}}}
    problem, _ = pf._jail_net_offer(info, _FS_ENV)
    assert "overlaps" in problem and "gateway container up" not in problem
    bare = {**_FS_HELLO, "uplinks": {"mailtor": {"kind": "routed", "netns_ino": None,
                                                 "netns_id": None}}}
    assert "gateway container up" in pf._jail_net_offer(bare, _FS_ENV)[0]


def test_an_unselected_fc_tier_downgrades_fc_net_too():
    """Z9: with BLASTBOX_POOL_RUNTIME unset, fc-net is previewed like fc-jailer (WARN, exit 0)."""
    host = _healthy(env={**_healthy().env, **_FS_ENV})
    host.jail = (_FS_HELLO, "", "")
    checks = pf.run_preflight(host, ["docker", "gvisor", "firecracker"], explicit=False)
    c = _by_name(checks)
    assert c["fc-jailer"].status is Status.WARN and c["fc-net"].status is Status.WARN
    assert pf.exit_code(checks) == 0


def test_a_skipped_overflow_fc_tier_downgrades_fc_net_too():
    env = {**_healthy().env, **_FS_ENV, "BLASTBOX_POOL_RUNTIME": "cascade",
           "BLASTBOX_POOL_TIERS": "gvisor:2,firecracker:2"}
    host = _healthy(env=env)
    host.jail = (_FS_HELLO, "", "")
    checks = pf.run_preflight(host, ["gvisor", "firecracker"], explicit=False)
    c = _by_name(checks)
    assert c["fc-jailer"].status is Status.WARN and c["fc-net"].status is Status.WARN
    assert pf.exit_code(checks) == 0


def test_an_explicit_fc_tier_warns_fc_net_for_an_unoffered_uplink():
    """AG3: the tier starts offline -- fc-net WARNs, never FAILs, for an unoffered uplink."""
    host = _healthy(env={**_healthy().env, **_FS_ENV, "BLASTBOX_POOL_RUNTIME": "firecracker"})
    host.jail = (_FS_HELLO, "", "")
    c = _by_name(pf.run_preflight(host, ["firecracker"]))
    assert c["fc-net"].status is Status.WARN


def test_the_dead_net_blocker_is_gone():
    """Z12: HostLsm.net_blocker had no production caller."""
    assert not hasattr(cf.HostLsm, "net_blocker")



# --------------------------------------------------------------------------- marla round 12
@pytest.mark.parametrize("how", ["absent", "empty"])
def test_a_root_run_fails_the_pools_uplink_when_it_declares_no_exit(how):
    """AC-S / AD3-S: the pool's own uplink with no root-declared exit serves no egress warm
    (the helper disables it) -- a root run FAILs it, by the note's own text (AD4: no
    personality names the uplink, so warm_refusal's text cannot satisfy this)."""
    env = {"BLASTBOX_FC_NET_UPLINK": "mailtor"}
    host = _net_host(env=env)
    host.env = {k: v for k, v in host.env.items() if not k.startswith("BLASTBOX_NETPOLICY_")}
    host.env["BLASTBOX_FC_NET_UPLINK"] = "mailtor"
    doc = json.loads(host.files[_MAP])
    if how == "absent":
        doc["uplinks"]["mailtor"].pop("exit")
    else:
        doc["uplinks"]["mailtor"]["exit"] = ""
    host.files[_MAP] = json.dumps(doc)
    c = _fc_net(host)
    assert c.status is Status.FAIL and "declares no exit (--uplink ...,exit=" in c.detail


def test_the_dispatcher_uid_warns_naming_the_helpers_no_exit_error():
    """AD3-S: hello lists the disabled uplink with exit "" and its error -- the tier builds
    offline (egress cold), so it is a WARN naming that error, never a FAIL."""
    hello = {**_NEW, "identity": "nsid", "uplinks": {"mailtor": {
        "kind": "routed", "exit": "", "netns_ino": None, "netns_id": None,
        "error": "no exit= declared (--uplink mailtor=/run/netns/<ns>,exit=tor|openvpn|"
                 "wireguard); networked jails on it refused, offline jails served"}}}
    host = _net_host(root=False, hello=hello)
    by = _by_name(pf.run_preflight(host, ["firecracker"]))
    assert by["fc-net"].status is Status.WARN and "no exit= declared" in by["fc-net"].detail
    assert by["fc-jailer"].status is not Status.FAIL


def test_the_undeclared_uplink_advice_shows_the_required_exit():
    host = _net_host()
    host.files[_MAP] = _uplink_map(registry="proxy-only")
    by = _by_name(pf.run_preflight(host, ["firecracker"]))
    assert "exit=" in by["fc-jailer"].detail
