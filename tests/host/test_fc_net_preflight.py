"""Judging networked jails (net/1): confinement's view of the helper, and preflight.

Design: docs/design/fc-network-through-jail.md, section 5. Every check runs against the
preflight FakeHost: nothing here reads the real host or spawns anything.
"""
from __future__ import annotations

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
        "uplinks": {"mailtor": {"kind": "routed", "netns_ino": 555},
                    "registry": {"kind": "proxy-only", "netns_ino": 556}}}
_UPLINK_ENV = {"BLASTBOX_NETPOLICY_MAIL": "exit=tor,fc_uplink=mailtor"}


# --------------------------------------------------------------------------- which uplinks
def test_the_uplinks_a_dispatcher_uses_come_from_personalities_and_the_explicit_knob():
    assert fc_net_uplinks({}) == []
    assert fc_net_uplinks(_UPLINK_ENV) == ["mailtor"]
    env = {**_UPLINK_ENV, "BLASTBOX_NETPOLICY_REG": "exit=httpproxy,fc_uplink=registry",
           "BLASTBOX_FC_NET_UPLINK": "registry, extra"}
    assert fc_net_uplinks(env) == ["extra", "mailtor", "registry"]


# --------------------------------------------------------------------------- confinement.py
def _probe(hello, env=None) -> cf.HostLsm:
    host = _healthy()
    host.jail = hello
    return cf.probe(host, env=dict(env or {}), kinds=["firecracker"], landlock=0)


def test_confinement_reads_net1_and_the_uplinks_from_hello():
    st = _probe((_NEW, "", ""))
    assert st.fc_jail == "apparmor"
    assert st.fc_jail_net is True and st.fc_jail_uplinks == ("mailtor", "registry")
    assert st.net_blocker() is None
    d = st.as_dict()
    assert d["fc_jail_net"] is True and d["fc_jail_uplinks"] == ["mailtor", "registry"]


def test_an_old_helper_offers_no_networked_fc():
    st = _probe((_OLD, "", ""))
    assert st.fc_jail_net is False and st.fc_jail_uplinks == ()
    assert "net/1" in (st.net_blocker() or "")


def test_unjailed_firecracker_is_told_networked_fc_needs_the_helper():
    st = _probe((_NEW, "", ""), env={"BLASTBOX_FC_JAILER": "off"})
    assert st.fc_jail == "off" and st.fc_jail_net is False
    assert "jail helper" in (st.net_blocker() or "") and "net/1" in (st.net_blocker() or "")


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


@pytest.mark.parametrize("hello,why", [
    (_OLD, "net/1"),
    ({**_NEW, "uplinks": {"registry": {"kind": "proxy-only", "netns_ino": 556}}}, "mailtor"),
    ({**_NEW, "uplinks": {"mailtor": {"kind": "routed", "netns_ino": None}}}, "absent"),
])
def test_fc_jailer_fails_a_networked_pool_the_helper_cannot_serve(hello, why):
    host = _healthy(env=_UPLINK_ENV)
    host.jail = (hello, "", "")
    c = _by_name(pf.run_preflight(host, ["firecracker"]))["fc-jailer"]
    assert c.status is Status.FAIL and why in c.detail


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


def _net_host(*, snmp_forwarding: int = 1, bbu: int = 1, vmms: int = 1, ruleset: str = "",
              env: "dict[str, str] | None" = None, hello=_NEW, **over) -> NetHost:
    base = _healthy(env={**_UPLINK_ENV, **(env or {})}, **over)
    host = NetHost.__new__(NetHost)
    host.__dict__.update(base.__dict__)
    host.jail = (hello, "", "")
    host.euid = 0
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
    ":BFC-mail - [0:0]\n",
    "-A PREROUTING -j BBVM_10_250_0_2\n",
])
def test_the_host_ruleset_guard_fails_on_any_blastbox_fc_object(ruleset):
    c = _fc_net(_net_host(ruleset="*nat\n" + ruleset))
    assert c.status is Status.FAIL and "host firewall" in c.detail


def test_the_ruleset_guard_also_reads_nft():
    host = _net_host()
    host.commands[("/usr/sbin/nft", "list", "ruleset")] = (
        0, "table ip bfc_mail {\n chain x {\n }\n}\n", "")
    c = _fc_net(host)
    assert c.status is Status.FAIL and "host firewall" in c.detail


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
    assert _fc_net(host).status is Status.PASS


def test_an_uplink_netns_without_a_live_process_fails():
    host = _net_host()
    del host.links["/proc/4242/ns/net"]
    c = _fc_net(host)
    assert c.status is Status.FAIL and "no live process" in c.detail


def test_an_uplink_netns_whose_inode_disagrees_with_hello_fails():
    host = _net_host()
    host.ns_inodes["/run/netns/bbgw-mailtor"] = 999
    host.links["/proc/4242/ns/net"] = "net:[999]"
    c = _fc_net(host)
    assert c.status is Status.FAIL and "mailtor" in c.detail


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
