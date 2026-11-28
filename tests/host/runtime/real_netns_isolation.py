"""Real-kernel jail isolation probe (Z7, marla full sweep). Run as ROOT, or unprivileged inside
``bwrap --unshare-user --unshare-net`` (uid 0 in the userns): it never touches the host netns
when run that way. It applies the helper's OWN argvs -- net_plumb_argvs, then net_up_argvs --
to a real uplink netns and a real jail netns, then asks the jail's routing table, via
``ip route get``, where each destination goes. Exits non-zero naming every violation.

AG2 (marla full2): the probe's own netns plays the host. It gets interface addresses with
subnet broadcasts, an address on lo (the whole /24 is local) and AnyIP ``local`` routes, one
of them a SUPERNET of an allow; the helper's REAL host read (addresses + table local) feeds the
argvs, so every kernel-local destination must drop while the allow's own target still routes.

usage: BLASTBOX_ISOLATION_PRIVATE_NETNS=1 bwrap ... python real_netns_isolation.py
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from blastbox.host.runtime import fc_jail_helper as h

IP, SYSCTL = shutil.which("ip") or "", shutil.which("sysctl") or ""
UPNS = "bbt-uplink"
JID = "0b4f6d1e-1111-4222-8333-944455556666"
HOST_ADDR = "203.0.113.10"
#: (destination, why it must be unreachable). 10.250.0.10 is a sibling's guest address.
MUST_DROP = [("10.250.0.10", "sibling lease"), ("10.251.0.9", "sibling link"),
             ("169.254.169.254", "metadata"), ("172.17.0.1", "RFC1918 docker"),
             ("192.168.1.1", "RFC1918"), ("10.9.9.9", "RFC1918"), ("100.64.0.1", "CGNAT"),
             ("224.0.0.251", "multicast"), ("198.18.0.1", "benchmark"),
             ("240.0.0.1", "reserved"), ("127.0.0.2", "loopback"),
             (HOST_ADDR, "a host /32"), ("168.63.129.16", "Azure WireServer"),
             ("203.0.113.255", "a host subnet broadcast"),
             ("10.20.255.255", "a host subnet broadcast inside an allow"),
             ("10.20.1.15", "a host /32 inside an allow's block"),
             ("192.0.2.77", "a lo /24 (all local)"),
             ("198.51.100.7", "an AnyIP local route"),
             ("10.40.200.1", "an AnyIP local SUPERNET of an allow"),
             ("198.51.99.5", "a local route in table main (AH2)"),
             ("10.30.200.10", "an allow inside a /17 broadcast route (AH3)")]
MUST_ROUTE = "8.8.8.8"         # positive control: the uplink's default route
#: an allow's own target: routed to the gateway although its block holds a host broadcast
ALLOW_TARGET = "10.20.200.10"
ALLOW = ("10.20.128.0/17", "10.40.128.0/17", "10.30.200.0/24")
#: (argv) shaping the probe's own netns as the host
HOST_SETUP = [
    ("link", "set", "lo", "up"),
    ("addr", "add", "192.0.2.1/24", "dev", "lo"),
    ("link", "add", "bbt-h0", "type", "veth", "peer", "name", "bbt-h1"),
    ("addr", "add", f"{HOST_ADDR}/24", "brd", "+", "dev", "bbt-h0"),
    ("addr", "add", "10.20.1.15/16", "brd", "+", "dev", "bbt-h0"),
    ("link", "set", "bbt-h0", "up"),
    ("link", "set", "bbt-h1", "up"),
    ("route", "add", "local", "198.51.100.0/24", "dev", "lo"),
    ("route", "add", "local", "10.40.0.0/16", "dev", "lo"),
    # AH2: rule 32766 consults main for every packet -- a local route there is local delivery.
    ("route", "add", "local", "198.51.99.0/24", "dev", "lo", "table", "main"),
    # AH3: a broadcast route shorter than /32, with an allow inside it.
    ("route", "add", "broadcast", "10.30.128.0/17", "dev", "bbt-h0", "table", "local"),
    # AI1: TPROXY's catch-all (iproute2 prints dst "default"): skipped, never fatal -- the
    # 8.8.8.8 control must still route and every host destination above still drop.
    ("route", "add", "local", "0.0.0.0/0", "dev", "lo", "table", "100"),
]


def _run(*argv: str, check: bool = True) -> "subprocess.CompletedProcess[bytes]":
    return subprocess.run(argv, check=check, capture_output=True, timeout=10)


def _route(jns: str, dst: str) -> "tuple[int, str]":
    got = _run(IP, "-n", jns, "route", "get", dst, check=False)
    return got.returncode, got.stdout.decode().split("\n")[0].strip()


def main() -> int:
    problems: list[str] = []
    if os.environ.get("BLASTBOX_ISOLATION_PRIVATE_NETNS") != "1":
        # HOST_SETUP reshapes the netns the probe runs in: never the real host's.
        print("refusing: run inside a private network namespace (bwrap --unshare-net or "
              "unshare --net) with BLASTBOX_ISOLATION_PRIVATE_NETNS=1")
        return 2
    tmp = Path(tempfile.mkdtemp())
    from tests.host.runtime.test_fc_jail_helper import _cfg

    cfg = _cfg(tmp, ip=IP, sysctl=SYSCTL,
               uplinks=(h.Uplink(name="t", netns=UPNS, kind="routed", max_jails=4,
                                 allow=ALLOW),),
               net_pool="10.250.0.0/28", link_pool="10.251.0.0/28")
    helper = h.Helper(cfg, apparmor_enabled=False, netns_dir=Path("/run/netns"),
                      identity="nsid")
    lease = helper._allocate_lease(cfg.uplinks[0], 555)
    jns = f"bbfcj-{JID}"
    _run(IP, "netns", "add", UPNS)
    _run(IP, "netns", "add", jns)
    try:
        for argv in HOST_SETUP:
            _run(IP, *argv)
        ok, why, host = helper._read_host_addresses()     # the helper's REAL host read
        if not ok:
            problems.append(f"the helper could not read the host: {why}")
        allow = h.effective_allow(cfg.uplinks[0], host)
        for argv in h.net_plumb_argvs(cfg, jns, 0, lease, host_blackholes=host, allow=allow):
            _run(*argv)
        get = lambda k: _run(IP, "netns", "exec", jns, SYSCTL, "-n", k).stdout.strip()  # noqa: E731
        for key, want in (("net.ipv4.conf.tap0.rp_filter", b"1"),
                          ("net.ipv4.conf.all.rp_filter", b"1"),
                          ("net.ipv6.conf.all.disable_ipv6", b"1"),
                          ("net.ipv6.conf.tap0.disable_ipv6", b"1"),
                          ("net.ipv4.ip_forward", b"0")):
            if get(key) != want:
                problems.append(f"after plumbing {key} = {get(key)!r}, not {want!r}")
        for argv in h.net_up_argvs(cfg, jns, lease, allow=allow):
            _run(*argv)
        for dst, why in MUST_DROP:
            rc, line = _route(jns, dst)
            if rc == 0 and "blackhole" not in line:
                problems.append(f"{dst} ({why}) is reachable: {line}")
        rc, line = _route(jns, MUST_ROUTE)
        if rc != 0 or f"via {lease.uplink_addr} dev {h.UP_NAME}" not in line:
            problems.append(f"control {MUST_ROUTE} does not route via the uplink: rc={rc} {line}")
        rc, line = _route(jns, ALLOW_TARGET)
        if rc != 0 or f"via {lease.uplink_addr} dev {h.UP_NAME}" not in line:
            problems.append(f"the allow's target {ALLOW_TARGET} does not route via the uplink: "
                            f"rc={rc} {line}")
        # AJ1: a /0 local route in a table consulted without a rule (local here) makes the host
        # deliver EVERY destination locally: the host read -- and so every networked spawn and
        # net_up -- fails closed, naming why, and recovers once the route is gone (not latched).
        _run(IP, "route", "add", "local", "0.0.0.0/0", "dev", "lo", "table", "local")
        try:
            ok, why, _ = helper._read_host_addresses()
            if ok or h.EVERYTHING_LOCAL not in why:
                problems.append(f"local 0.0.0.0/0 in table local was not refused: ok={ok} {why}")
        finally:
            _run(IP, "route", "del", "local", "0.0.0.0/0", "dev", "lo", "table", "local")
        if not helper._read_host_addresses()[0]:
            problems.append("the host read stayed refused after the /0 local route went")
        # AL1 (supersedes AK2): a /0 local in table default ALWAYS refuses -- even behind a
        # listed main default, since a throw route there (or a default the kernel skips) falls
        # through to table default and the host would deliver the guest's packets locally.
        _run(IP, "route", "add", "local", "0.0.0.0/0", "dev", "lo", "table", "default")
        try:
            ok, why, _ = helper._read_host_addresses()
            if ok or h.EVERYTHING_LOCAL not in why:
                problems.append(f"local 0/0 in table default with no main default served: {why}")
            _run(IP, "route", "add", "default", "dev", "bbt-h0")
            _run(IP, "route", "add", "throw", "8.0.0.0/8")
            try:
                ok, why, _ = helper._read_host_addresses()
                if ok or h.EVERYTHING_LOCAL not in why:
                    problems.append("local 0/0 in table default behind a main default with a "
                                    f"throw route served: ok={ok} {why}")
            finally:
                _run(IP, "route", "del", "throw", "8.0.0.0/8", check=False)
                _run(IP, "route", "del", "default", "dev", "bbt-h0", check=False)
        finally:
            _run(IP, "route", "del", "local", "0.0.0.0/0", "dev", "lo", "table", "default")
        fwd = _run(IP, "netns", "exec", jns, SYSCTL, "-n", "net.ipv4.ip_forward").stdout.strip()
        if fwd != b"1":
            problems.append(f"ip_forward after net_up is {fwd!r}, not 1")
        _run(IP, "netns", "del", jns, check=False)
        import time
        for _ in range(100):
            if _run(IP, "-n", UPNS, "link", "show", "dev", lease.peer, check=False).returncode:
                break
            time.sleep(0.05)
        else:
            problems.append("the gateway end outlived the jail netns")
    finally:
        _run(IP, "netns", "del", jns, check=False)
        _run(IP, "netns", "del", UPNS, check=False)
        _run(IP, "link", "del", "bbt-h0", check=False)
    for p in problems:
        print("VIOLATION:", p)
    print("OK" if not problems else f"{len(problems)} violation(s)")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
