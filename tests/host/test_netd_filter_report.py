"""RC4 (option 1, the capability gate): netd reports, per job, that it is a netd which installs the
destination filters in the leak guard BEFORE it wires egress. The cold receipt signs a non-empty
net_filters only on that report; an older netd (v0.1.16: no filter labels read, the vpn route
wired anyway) writes none, so the receipt omits the record.

The report is bound to a per-attempt nonce the dispatcher puts on the container, so a report a
newer netd left for an earlier attempt of the same job never vouches for a later one."""
from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from blastbox.host import netwire
from blastbox.host.netd import CaptureDaemon

NONCE = "5f0c8a51e8b14f6c9c7d2a4b3e1f0a99"


def _inspect(job_id="W1", nonce=NONCE, ports="443", block="1"):
    labels = {"blastbox.role": "worker", "blastbox.job_id": job_id,
              "blastbox.net.wire": "vpn", "blastbox.net.leakguard": "allip"}
    if ports:
        labels[netwire.EGRESS_PORTS_LABEL] = ports
    if block:
        labels[netwire.BLOCK_INTERNAL_LABEL] = block
    if nonce is not None:
        labels[netwire.FILTER_REPORT_LABEL] = nonce
    return {"Name": f"/blastbox-worker-{job_id}", "Config": {"Labels": labels},
            "State": {"Pid": 4242, "Running": True},
            "NetworkSettings": {"Networks": {"bb-vpn": {"IPAddress": "172.30.0.5"}}}}


# What iproute2 lists for a worker on an --internal bridge: the connected subnet (scope link)
# and the kernel's local table. `ip -j -4 route show table all` / `ip -j -6 ...` / `ip -j rule`.
BASE_V4 = [
    {"dst": "172.30.0.0/16", "dev": "eth0", "protocol": "kernel", "scope": "link",
     "prefsrc": "172.30.0.5", "flags": []},
    {"type": "local", "dst": "127.0.0.0/8", "table": "local", "dev": "lo", "protocol": "kernel",
     "scope": "host", "prefsrc": "127.0.0.1", "flags": []},
    {"type": "local", "dst": "172.30.0.5", "table": "local", "dev": "eth0", "protocol": "kernel",
     "scope": "host", "prefsrc": "172.30.0.5", "flags": []},
    {"type": "broadcast", "dst": "172.30.255.255", "table": "local", "dev": "eth0",
     "protocol": "kernel", "scope": "link", "prefsrc": "172.30.0.5", "flags": []},
]
BASE_V6 = [
    {"dst": "fe80::/64", "dev": "eth0", "protocol": "kernel", "metric": 256, "flags": [],
     "pref": "medium"},
    {"type": "local", "dst": "::1", "table": "local", "dev": "lo", "protocol": "kernel",
     "metric": 0, "flags": [], "pref": "medium"},
    {"type": "multicast", "dst": "ff00::/8", "table": "local", "dev": "eth0", "protocol": "kernel",
     "metric": 256, "flags": [], "pref": "medium"},
]
RULES_V4 = [{"priority": 0, "src": "all", "table": "local"},
            {"priority": 32766, "src": "all", "table": "main"},
            {"priority": 32767, "src": "all", "table": "default"}]
RULES_V6 = [{"priority": 0, "src": "all", "table": "local"},
            {"priority": 32766, "src": "all", "table": "main"}]
DEFAULT_V4 = {"dst": "default", "gateway": "172.30.0.1", "dev": "eth0", "flags": []}
DEFAULT_V6 = {"dst": "default", "gateway": "fe80::1", "dev": "eth0", "metric": 1024,
              "flags": [], "pref": "medium"}


class FakeNetns:
    """A worker netns: separate v4/v6 route tables and policy rules, v4/v6 OUTPUT chains,
    answered like iproute2's `ip -j` and `iptables -S`. The default route netd adds when it
    wires the worker creates a v4 route out."""

    def __init__(self, *, v4_route=False, v6_route=False, out4=(), out6=(), probe_rc=None,
                 probe_raises=False, fail_guard=False, v6_disabled=False, ip6t_missing=False,
                 s_override=None, v6_route_answer=None, extra_v4=(), extra_v6=(),
                 rules4=None, rules6=None, json_override=None, extra_links=(),
                 link_addrs=None):
        self.v4_route, self.v6_route = v4_route, v6_route
        self.extra = {"-4": list(extra_v4), "-6": list(extra_v6)}
        self.rules = {"-4": RULES_V4 if rules4 is None else rules4,
                      "-6": RULES_V6 if rules6 is None else rules6}
        self.json_override = json_override or {}      # argv tuple -> (rc, stdout, stderr)
        self.links = [{"ifindex": 1, "ifname": "lo", "flags": ["LOOPBACK", "UP", "LOWER_UP"]},
                      {"ifindex": 2, "ifname": "eth0", "flags": ["BROADCAST", "UP", "LOWER_UP"],
                       "link_index": 7}] + list(extra_links)
        self.link_addrs = link_addrs or {}            # ifname -> addr_info list
        # A host booted with ipv6.disable=1 (no AF_INET6), and one without the ip6tables module
        # or filter table (a v4-only host): iproute2 / iptables' exact answers.
        self.v6_disabled, self.ip6t_missing = v6_disabled, ip6t_missing
        self.s_override = s_override or {}            # tool -> (rc, stdout, stderr) for -S
        self.v6_route_answer = v6_route_answer        # (rc, stderr) for the v6 route listing
        self.chains = {"iptables": list(out4), "ip6tables": list(out6)}
        self.probe_rc, self.probe_raises, self.fail_guard = probe_rc, probe_raises, fail_guard

    def run(self, pid, cmd):
        if cmd[:3] == ["ip", "route", "get"]:
            return 0 if self.v4_route else 2
        if cmd[:4] == ["ip", "-6", "route", "get"]:
            return 0 if self.v6_route else 2
        if cmd[:3] in (["ip", "route", "replace"], ["ip", "route", "add"]) and "default" in cmd:
            self.v4_route = True
        if cmd[:1] in (["iptables"], ["ip6tables"]) and "-A" in cmd:
            if self.fail_guard and cmd[0] == "iptables":
                return 1
            if cmd[0] == "ip6tables" and self.ip6t_missing:
                return 3
            self.chains[cmd[0]].append(" ".join(cmd[1:]))
        return 0

    def output(self, pid, cmd):
        if self.probe_raises:
            raise OSError("nsenter exploded")
        if self.probe_rc is not None:
            return self.probe_rc, "", "nsenter: failed"
        if tuple(cmd) in self.json_override:
            return self.json_override[tuple(cmd)]
        if cmd[:3] == ["ip", "-j", "-6"] and self.v6_route_answer is not None:
            rc, err = self.v6_route_answer
            return rc, "", err
        if cmd[:3] == ["ip", "-j", "-6"] and self.v6_disabled:
            # ipv6.disable=1: inet6_init bails before registering the v6 rtnetlink handlers
            return 2, "", "RTNETLINK answers: Operation not supported\n"
        if cmd[:3] in (["ip", "-j", "-4"], ["ip", "-j", "-6"]) and cmd[3:] == [
                "route", "show", "table", "all"]:
            fam = cmd[2]
            routes = list(BASE_V4 if fam == "-4" else BASE_V6) + self.extra[fam]
            if (self.v4_route if fam == "-4" else self.v6_route):
                routes.append(DEFAULT_V4 if fam == "-4" else DEFAULT_V6)
            return 0, json.dumps(routes), ""
        if cmd == ["ip", "-j", "link", "show"]:
            return 0, json.dumps(self.links), ""
        if cmd[:5] == ["ip", "-j", "addr", "show", "dev"] and len(cmd) == 6:
            link = next((ln for ln in self.links if ln["ifname"] == cmd[5]), None)
            if link is None:
                return 1, "", f'Device "{cmd[5]}" does not exist.\n'
            return 0, json.dumps([{**link, "addr_info": self.link_addrs.get(cmd[5], [])}]), ""
        if cmd[:3] in (["ip", "-j", "-4"], ["ip", "-j", "-6"]) and cmd[3:] == ["rule", "show"]:
            return 0, json.dumps(self.rules[cmd[2]]), ""
        if cmd[:1] in (["iptables"], ["ip6tables"]) and cmd[1:] == ["-S", "OUTPUT"]:
            if cmd[0] in self.s_override:
                return self.s_override[cmd[0]]
            if cmd[0] == "ip6tables" and self.v6_disabled and self.ip6t_missing:
                return 3, "", ("ip6tables v1.8.10 (legacy): can't initialize ip6tables table "
                               "`filter': Address family not supported by protocol\n"
                               "Perhaps ip6tables or your kernel needs to be upgraded.\n")
            if cmd[0] == "ip6tables" and self.ip6t_missing:
                return 3, "", ("ip6tables v1.8.10 (legacy): can't initialize ip6tables table "
                               "`filter': Table does not exist (do you need to insmod?)\n"
                               "Perhaps ip6tables or your kernel needs to be upgraded.\n")
            return 0, "-P OUTPUT ACCEPT\n" + "".join(r + "\n" for r in self.chains[cmd[0]]), ""
        return 127, "", "unknown probe"


def _prep(root, job_id="W1"):
    """What the DISPATCHER does before it starts a nonce-carrying worker: <job>/netd/, 0755,
    owned by itself. netd never creates or chowns a directory."""
    job = Path(root) / job_id
    job.mkdir(parents=True, exist_ok=True)
    assert netwire.prepare_filter_report_dir(job) is True
    return job / "netd"


def _daemon(tmp_path, inspect, *, fail_guard=False, seen=None, wired_already=False,
            running=None, netns=None, no_output_seam=False, prep=True):
    if prep:
        _prep(tmp_path)
    ns = netns or FakeNetns(v4_route=wired_already, fail_guard=fail_guard)

    def run(pid, cmd):
        if seen is not None:
            seen.append((list(cmd), os.path.exists(
                netwire.filter_report_path(str(tmp_path), "W1"))))
        return ns.run(pid, cmd)
    return CaptureDaemon(job_root=str(tmp_path), inspect_fn=lambda cid: inspect,
                         network_iface_fn=lambda: {}, spawn_fn=lambda *a, **k: None,
                         vpn_gateway_ip="172.30.0.1", nsenter_run_fn=run,
                         nsenter_output_fn=None if no_output_seam else ns.output,
                         sleep_fn=lambda s: None,
                         list_running_fn=(lambda: list(running)) if running else None)


def _report(tmp_path, job_id="W1"):
    with open(netwire.filter_report_path(str(tmp_path), job_id)) as fh:
        return json.load(fh)


def test_a_filtered_worker_gets_a_report_after_the_guard_and_before_the_route(tmp_path):
    seen: list = []
    d = _daemon(tmp_path, _inspect(), seen=seen)
    d.handle_start("c1")
    assert "c1" in d.leakguarded and "c1" in d.wired
    rep = _report(tmp_path)
    assert rep["nonce"] == NONCE
    assert netwire.FILTER_REPORT_CAPABILITY in rep["capabilities"]
    # The guard (with the port filter) ran with no report yet; the route ran with it present.
    guard = [ok for cmd, ok in seen if cmd[:1] == ["iptables"]]
    guard6 = [ok for cmd, ok in seen if cmd[:1] == ["ip6tables"]]
    route = [ok for cmd, ok in seen if cmd[:3] == ["ip", "route", "replace"]]
    # The report comes only after BOTH guards (v4 and the v6 twin) and before the route.
    assert guard and not any(guard) and guard6 and not any(guard6)
    assert route and all(route)
    assert any("--dports" in cmd and "443" in cmd for cmd, _ in seen)
    assert netwire.read_filter_report(str(tmp_path), "W1", NONCE) is True


def test_a_failed_guard_writes_no_report(tmp_path):
    d = _daemon(tmp_path, _inspect(), fail_guard=True)
    d.handle_start("c1")
    assert "c1" in d.leakguard_failed and "c1" not in d.wired
    assert not os.path.exists(netwire.filter_report_path(str(tmp_path), "W1"))
    assert netwire.read_filter_report(str(tmp_path), "W1", NONCE) is False


def test_no_nonce_label_no_report(tmp_path):
    _daemon(tmp_path, _inspect(nonce=None)).handle_start("c1")
    assert not os.path.exists(netwire.filter_report_path(str(tmp_path), "W1"))


def test_an_unsafe_job_id_or_nonce_writes_nothing_outside_the_job_root(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    for job_id, nonce in (("../escape", NONCE), (".hidden", NONCE), ("W1", "../../x"),
                          ("W1", "x" * 200)):
        d = CaptureDaemon(job_root=str(root), inspect_fn=lambda cid, j=job_id, n=nonce:
                          _inspect(job_id=j, nonce=n),
                          network_iface_fn=lambda: {}, spawn_fn=lambda *a, **k: None,
                          nsenter_run_fn=lambda pid, cmd: 0, sleep_fn=lambda s: None)
        d.handle_start("c-" + job_id)
    assert sorted(p.name for p in tmp_path.iterdir()) == ["root"]
    assert not any(p.name == "filters.json" for p in root.rglob("*"))


def test_a_stale_report_for_another_attempt_never_vouches(tmp_path):
    _daemon(tmp_path, _inspect()).handle_start("c1")
    assert netwire.read_filter_report(str(tmp_path), "W1", "0" * 32) is False


def test_the_reader_refuses_an_unsafe_report_file(tmp_path):
    _daemon(tmp_path, _inspect()).handle_start("c1")
    path = netwire.filter_report_path(str(tmp_path), "W1")
    os.chmod(path, 0o666)                          # writable by others: not netd's word
    assert netwire.read_filter_report(str(tmp_path), "W1", NONCE) is False
    os.chmod(path, 0o644)
    target = tmp_path / "elsewhere.json"
    target.write_text(open(path).read())
    os.chmod(target, 0o644)                        # a VALID report: only the link refuses it
    os.unlink(path)
    os.symlink(target, path)                       # a symlink is never followed
    assert netwire.read_filter_report(str(tmp_path), "W1", NONCE) is False
    os.unlink(path)
    with open(path, "w") as fh:                    # no capability
        json.dump({"v": 1, "nonce": NONCE, "capabilities": []}, fh)
    os.chmod(path, 0o644)
    assert netwire.read_filter_report(str(tmp_path), "W1", NONCE) is False


def test_a_reconcile_replay_over_an_already_wired_worker_never_reports(tmp_path):
    """An older netd (or this netd's previous process) already guarded and wired this worker:
    its egress existed before any filter this netd adds now. A fresh netd's reconcile replays
    handle_start, so the report must key on THIS netd guarding a netns with no route out yet."""
    d = _daemon(tmp_path, _inspect(), wired_already=True, running=["c1"])
    d._reconcile()
    assert not os.path.exists(netwire.filter_report_path(str(tmp_path), "W1"))
    assert netwire.read_filter_report(str(tmp_path), "W1", NONCE) is False


def test_a_fresh_start_through_reconcile_still_reports(tmp_path):
    d = _daemon(tmp_path, _inspect(), running=["c1"])
    d._reconcile()
    assert netwire.read_filter_report(str(tmp_path), "W1", NONCE) is True


def _write_raw(tmp_path, doc_or_bytes, mode=0o644):
    path = netwire.filter_report_path(str(tmp_path), "W1")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    data = doc_or_bytes if isinstance(doc_or_bytes, bytes) else json.dumps(doc_or_bytes).encode()
    with open(path, "wb") as fh:
        fh.write(data)
    os.chmod(path, mode)
    return path


def test_the_reader_wants_v1(tmp_path):
    _write_raw(tmp_path, {"v": 2, "nonce": NONCE, "capabilities": [netwire.FILTER_REPORT_CAPABILITY]})
    assert netwire.read_filter_report(str(tmp_path), "W1", NONCE) is False
    _write_raw(tmp_path, {"v": 1, "nonce": NONCE, "capabilities": [netwire.FILTER_REPORT_CAPABILITY]})
    assert netwire.read_filter_report(str(tmp_path), "W1", NONCE) is True


def test_the_reader_caps_the_report_size(tmp_path):
    doc = {"v": 1, "nonce": NONCE, "capabilities": [netwire.FILTER_REPORT_CAPABILITY]}
    pad = netwire.FILTER_REPORT_MAX_BYTES + 1 - len(json.dumps({**doc, "pad": ""}))
    _write_raw(tmp_path, {**doc, "pad": "x" * pad})
    assert os.path.getsize(netwire.filter_report_path(str(tmp_path), "W1")) \
        == netwire.FILTER_REPORT_MAX_BYTES + 1
    assert netwire.read_filter_report(str(tmp_path), "W1", NONCE) is False
    _write_raw(tmp_path, {**doc, "pad": "x" * (pad - 1)})
    assert netwire.read_filter_report(str(tmp_path), "W1", NONCE) is True


def test_the_reader_refuses_a_report_owned_by_another_non_root_uid(tmp_path, monkeypatch):
    if os.geteuid() == 0:
        import pytest
        pytest.skip("as root every file is root's or ours")
    _write_raw(tmp_path, {"v": 1, "nonce": NONCE,
                          "capabilities": [netwire.FILTER_REPORT_CAPABILITY]})
    assert netwire.read_filter_report(str(tmp_path), "W1", NONCE) is True
    real = os.geteuid()
    monkeypatch.setattr(netwire.os, "geteuid", lambda: real + 4242)   # the file is not ours
    assert netwire.read_filter_report(str(tmp_path), "W1", NONCE) is False


def test_the_writer_never_follows_a_symlinked_job_or_netd_dir(tmp_path):
    root, outside = tmp_path / "root", tmp_path / "outside"
    root.mkdir()
    outside.mkdir()
    labels = {"blastbox.job_id": "W1", netwire.FILTER_REPORT_LABEL: NONCE}
    (root / "W1").symlink_to(outside)                       # the job dir itself
    assert netwire.write_filter_report(str(root), labels) is False
    (root / "W1").unlink()
    (root / "W1").mkdir()
    (root / "W1" / "netd").symlink_to(outside)              # the netd dir
    assert netwire.write_filter_report(str(root), labels) is False
    assert list(outside.iterdir()) == []
    (root / "W1" / "netd").unlink()
    _prep(root)
    assert netwire.write_filter_report(str(root), labels) is True
    assert netwire.read_filter_report(str(root), "W1", NONCE) is True


# A v0.1.16 guard as an older netd left it (dns mode): accept tcp, then drop non-tcp.
OLD_GUARD = ["-A OUTPUT -o lo -j ACCEPT", "-A OUTPUT -p tcp -j ACCEPT",
             "-A OUTPUT ! -p tcp -j DROP"]


@pytest.mark.parametrize("netns", [
    # guarded by an older netd, never wired (crash, failed route, wire unconfigured)
    FakeNetns(out4=OLD_GUARD),
    FakeNetns(out6=["-A OUTPUT -j DROP"]),
    FakeNetns(v4_route=True),                     # wired: a v4 route out
    FakeNetns(v6_route=True),                     # a v6-only route out
    FakeNetns(probe_rc=1),                        # nsenter itself failed
    FakeNetns(probe_rc=126),                      # ip not executable
    FakeNetns(probe_rc=127),                      # ip not found
    FakeNetns(probe_raises=True),                 # the probe raised
], ids=["old-guard-v4", "old-guard-v6", "v4-route", "v6-route", "rc1", "rc126", "rc127",
        "raises"])
def test_a_replay_over_anything_but_a_pristine_unrouted_netns_never_reports(tmp_path, netns):
    """Report only when THIS netd guards a netns that has no route out (v4 or v6) and pristine
    OUTPUT chains (v4 and v6). Anything else -- someone else's guard, a route, an unanswerable
    probe -- means its filters may sit behind an older ACCEPT or postdate egress: no report.
    The guard itself is still installed."""
    d = _daemon(tmp_path, _inspect(), netns=netns, running=["c1"])
    d._reconcile()
    assert "c1" in d.leakguarded                  # still guarded
    assert not os.path.exists(netwire.filter_report_path(str(tmp_path), "W1"))


def test_no_output_seam_means_no_report(tmp_path):
    d = _daemon(tmp_path, _inspect(), no_output_seam=True)
    d.handle_start("c1")
    assert "c1" in d.leakguarded
    assert not os.path.exists(netwire.filter_report_path(str(tmp_path), "W1"))


def test_a_failed_v4_route_listing_is_not_proof_of_no_route(tmp_path):
    class Odd(FakeNetns):
        def output(self, pid, cmd):
            if cmd[:3] == ["ip", "-j", "-4"]:
                return 2, "", "Error: something else\n"
            return super().output(pid, cmd)
    d = _daemon(tmp_path, _inspect(), netns=Odd())
    d.handle_start("c1")
    assert not os.path.exists(netwire.filter_report_path(str(tmp_path), "W1"))


@pytest.mark.parametrize("suffix", ["", "/"])
def test_a_symlinked_job_root_is_trusted_config_and_round_trips(tmp_path, suffix):
    """BLASTBOX_JOB_ROOT is operator config (the dispatcher and capture both follow it): it is
    resolved once (realpath) on both sides, and only what lies BELOW it must not be a link."""
    real = tmp_path / "real"
    real.mkdir()
    (tmp_path / "root").symlink_to(real)
    labels = {"blastbox.job_id": "W1", netwire.FILTER_REPORT_LABEL: NONCE}
    root = str(tmp_path / "root") + suffix
    _prep(real)
    assert netwire.write_filter_report(root, labels) is True
    assert (real / "W1" / "netd" / netwire.FILTER_REPORT_NAME).is_file()
    assert netwire.read_filter_report(root, "W1", NONCE) is True
    assert netwire.read_filter_report(str(real), "W1", NONCE) is True


@pytest.mark.parametrize("fail", ["write", "replace"])
def test_a_failed_write_or_rename_leaves_no_temp_file(tmp_path, monkeypatch, fail):
    labels = {"blastbox.job_id": "W1", netwire.FILTER_REPORT_LABEL: NONCE}

    def boom(*a, **k):
        raise OSError("disk full")
    _prep(tmp_path)
    monkeypatch.setattr(netwire.os, fail, boom)
    assert netwire.write_filter_report(str(tmp_path), labels) is False
    monkeypatch.undo()
    assert sorted(p.name for p in (tmp_path / "W1" / "netd").iterdir()) == []


@pytest.mark.parametrize("netns", [
    FakeNetns(ip6t_missing=True),                 # v4-only host: no ip6tables filter table
    FakeNetns(v6_disabled=True, ip6t_missing=True),   # ipv6.disable=1: no AF_INET6 at all
    FakeNetns(v6_disabled=True),                  # ... with ip6tables still answering
], ids=["v4-only", "ipv6-disabled", "ipv6-disabled-ip6t-answers"])
def test_a_fresh_start_on_a_host_without_v6_still_reports(tmp_path, netns):
    """No v6 egress is PROVEN (unreachable, or the address family is not supported), so an
    ip6tables that has no filter table is not an unknown chain: it cannot hold an older rule."""
    d = _daemon(tmp_path, _inspect(), netns=netns)
    d.handle_start("c1")
    assert "c1" in d.leakguarded and "c1" in d.wired
    assert netwire.read_filter_report(str(tmp_path), "W1", NONCE) is True


@pytest.mark.parametrize("netns", [
    # the v6 table is missing but a v6 route EXISTS: never moot
    FakeNetns(ip6t_missing=True, v6_route=True),
    # a v6 answer that proves nothing
    FakeNetns(ip6t_missing=True, v6_route_answer=(2, "Error: something else\n")),
    FakeNetns(ip6t_missing=True, v6_route_answer=(1, "Address family not supported by protocol\n")),
    # the v6 TABLE answer must be a real "no table" error, not any failure
    FakeNetns(s_override={"ip6tables": (3, "", "ip6tables: Permission denied\n")}),
    FakeNetns(s_override={"ip6tables": (0, "", "")}),
    # the OUTPUT check's own clauses: an rc error with a policy-looking listing, a lone rule
    FakeNetns(s_override={"iptables": (1, "-P OUTPUT ACCEPT\n", "iptables: error\n")}),
    FakeNetns(s_override={"iptables": (0, "-A OUTPUT -p tcp -j ACCEPT\n", "")}),
    FakeNetns(s_override={"ip6tables": (1, "-P OUTPUT ACCEPT\n", "error\n")}),
    FakeNetns(s_override={"ip6tables": (0, "-A OUTPUT -j DROP\n", "")}),
], ids=["v6-route-table-missing", "v6-odd-text", "v6-af-wrong-rc", "ip6t-permission",
        "ip6t-empty", "v4-rc1-policy", "v4-lone-rule", "v6-rc1-policy", "v6-lone-rule"])
def test_anything_else_about_v6_or_the_chains_withholds_the_report(tmp_path, netns):
    d = _daemon(tmp_path, _inspect(), netns=netns)
    d.handle_start("c1")
    assert not os.path.exists(netwire.filter_report_path(str(tmp_path), "W1"))


def test_the_withheld_report_names_the_actual_reason(tmp_path, caplog):
    import logging
    with caplog.at_level(logging.WARNING):
        _daemon(tmp_path, _inspect(), netns=FakeNetns(out4=OLD_GUARD)).handle_start("c1")
    msg = " ".join(r.getMessage() for r in caplog.records if "filter report" in r.getMessage())
    assert "iptables OUTPUT" in msg and "route out" not in msg, msg


@pytest.mark.parametrize("v6_route_err", [
    "RTNETLINK answers: Operation not supported\n",              # ipv6.disable=1 (EOPNOTSUPP)
    "RTNETLINK answers: Address family not supported by protocol\n",   # EAFNOSUPPORT
])
@pytest.mark.parametrize("ip6t_err", [
    # each half of _no_filter_table on its own
    "ip6tables: Table does not exist (do you need to insmod?)\n",
    "ip6tables v1.8.10 (nf_tables): can't initialize ip6tables table `filter': "
    "Address family not supported by protocol\n",
])
def test_no_v6_and_no_ip6tables_table_reports(tmp_path, v6_route_err, ip6t_err):
    netns = FakeNetns(ip6t_missing=True, v6_route_answer=(2, v6_route_err),
                      s_override={"ip6tables": (3, "", ip6t_err)})
    d = _daemon(tmp_path, _inspect(), netns=netns)
    d.handle_start("c1")
    assert netwire.read_filter_report(str(tmp_path), "W1", NONCE) is True


def test_operation_not_supported_on_the_v4_probe_withholds_the_report(tmp_path):
    class V4Odd(FakeNetns):
        def output(self, pid, cmd):
            if cmd[:3] == ["ip", "-j", "-4"]:
                return 2, "", "RTNETLINK answers: Operation not supported\n"
            return super().output(pid, cmd)
    d = _daemon(tmp_path, _inspect(), netns=V4Odd())
    d.handle_start("c1")
    assert not os.path.exists(netwire.filter_report_path(str(tmp_path), "W1"))



# ------------------------------------------- prosecutor: routes are ENUMERATED, not sampled
ROUTE_PROSECUTION = {
    # a specific route elsewhere (the old single-destination probe missed it)
    "v4-host-via": dict(extra_v4=[{"dst": "8.8.8.8", "gateway": "172.30.0.1", "dev": "eth0",
                                   "flags": []}]),
    # VPN-style split default (0/1 + 128/1) that misses any one probe address
    "v4-split-default": dict(extra_v4=[
        {"dst": "0.0.0.0/1", "gateway": "172.30.0.1", "dev": "eth0", "flags": []},
        {"dst": "128.0.0.0/1", "gateway": "172.30.0.1", "dev": "eth0", "flags": []}]),
    # a universe-scope unicast route with no gateway (an on-link "route out")
    "v4-universe-onlink": dict(extra_v4=[{"dst": "10.9.0.0/16", "dev": "eth0", "flags": []}]),
    "v4-nexthops": dict(extra_v4=[{"dst": "10.9.0.0/16", "scope": "link", "nexthops": [
        {"gateway": "172.30.0.1", "dev": "eth0"}], "flags": []}]),
    "v4-scope-link-via": dict(extra_v4=[{"dst": "10.9.0.0/16", "scope": "link",
                                         "via": {"family": "inet", "host": "172.30.0.1"},
                                         "dev": "eth0", "flags": []}]),
    "v4-in-another-table": dict(extra_v4=[{"dst": "default", "gateway": "172.30.0.1",
                                           "table": "100", "dev": "eth0", "flags": []}]),
    "v6-specific": dict(extra_v6=[{"dst": "2001:db8::/32", "gateway": "fe80::1", "dev": "eth0",
                                   "flags": []}]),
    # a v6 default straight out of eth0 (no gateway): a route out, as for v4
    "v6-default-dev-eth0": dict(extra_v6=[{"dst": "default", "dev": "eth0", "metric": 1024,
                                           "flags": [], "pref": "medium"}]),
    "v6-zero-dev-eth0": dict(extra_v6=[{"dst": "::/0", "dev": "eth0", "flags": []}]),
    # a nexthop-object route (nhid) is a gatewayed route
    "v4-nhid": dict(extra_v4=[{"dst": "10.9.0.0/16", "dev": "eth0", "scope": "link", "nhid": 5,
                               "flags": []}]),
    "v6-nhid": dict(extra_v6=[{"dst": "2001:db8::/64", "dev": "eth0", "nhid": 5, "flags": []}]),
    # a non-unicast type that is not purely local (throw falls through to the next table)
    "v4-throw": dict(extra_v4=[{"type": "throw", "dst": "10.9.0.0/16", "dev": "eth0",
                                "scope": "link", "flags": []}]),
    "v6-unreachable-type": dict(extra_v6=[{"type": "unreachable", "dst": "2001:db8::/32",
                                           "dev": "eth0", "flags": []}]),
    # a gateway-less default straight out of a device (a tun/VPN interface): link scope, still out
    "v4-default-dev-link": dict(extra_v4=[{"dst": "default", "dev": "tun0", "scope": "link",
                                           "flags": []}]),
    "v4-zero-slash-zero-dev": dict(extra_v4=[{"dst": "0.0.0.0/0", "dev": "tun0",
                                              "scope": "link", "flags": []}]),
    "v6-default-dev": dict(extra_v6=[{"dst": "default", "dev": "tun0", "flags": []}]),
    # a link-scope, gateway-less route out of ANOTHER device (a tunnel): not the bridge
    "v4-link-scope-other-dev": dict(extra_v4=[{"dst": "10.0.0.0/8", "dev": "tun0",
                                               "scope": "link", "flags": []}]),
    "v4-default-onlink-eth0": dict(extra_v4=[{"dst": "default", "dev": "eth0", "scope": "link",
                                              "flags": []}]),
    "v4-local-other-dev": dict(extra_v4=[{"type": "local", "dst": "10.8.0.2", "table": "local",
                                          "dev": "wg0", "scope": "host", "flags": []}]),
    "v6-onlink-other-dev": dict(extra_v6=[{"dst": "fe80::/64", "dev": "wg0", "flags": []}]),
    "route-without-dev": dict(extra_v4=[{"dst": "10.0.0.0/8", "scope": "link", "flags": []}]),
    # an interface beyond lo and eth0 at guard time: something already wired this netns
    "extra-tun-link": dict(extra_links=[{"ifindex": 3, "ifname": "tun0", "flags": ["UP"]}]),
    "extra-wg-link-down": dict(extra_links=[{"ifindex": 3, "ifname": "wg0", "flags": []}]),
    "v4-extra-rule": dict(rules4=RULES_V4 + [{"priority": 100, "src": "all", "table": "100"}]),
    "v4-rule-selector": dict(rules4=[{"priority": 0, "src": "all", "table": "local"},
                                     {"priority": 32766, "src": "10.0.0.0", "srclen": 8,
                                      "table": "main"},
                                     {"priority": 32767, "src": "all", "table": "default"}]),
    "v6-extra-rule": dict(rules6=RULES_V6 + [{"priority": 5, "src": "all", "table": "7"}]),
    "v4-rules-missing-main": dict(rules4=[{"priority": 0, "src": "all", "table": "local"}]),
}


@pytest.mark.parametrize("kw", list(ROUTE_PROSECUTION.values()), ids=list(ROUTE_PROSECUTION))
def test_any_route_out_or_policy_rule_withholds_the_report(tmp_path, kw):
    d = _daemon(tmp_path, _inspect(), netns=FakeNetns(**kw))
    assert d._report_blocker(4242) != ""
    d.handle_start("c1")
    assert not os.path.exists(netwire.filter_report_path(str(tmp_path), "W1"))


@pytest.mark.parametrize("cmd,answer", [
    (("ip", "-j", "-4", "route", "show", "table", "all"), (0, "not json", "")),
    (("ip", "-j", "-4", "route", "show", "table", "all"), (0, '{"dst": "x"}', "")),
    (("ip", "-j", "-4", "route", "show", "table", "all"), (1, "[]", "err")),
    (("ip", "-j", "-6", "route", "show", "table", "all"), (0, "[{", "")),
    (("ip", "-j", "-4", "rule", "show"), (0, "garbage", "")),
    (("ip", "-j", "-4", "rule", "show"), (1, "[]", "err")),
    (("ip", "-j", "-6", "rule", "show"), (0, "[1]", "")),
    (("ip", "-j", "link", "show"), (1, "", "err")),
    (("ip", "-j", "link", "show"), (0, "nope", "")),
    (("ip", "-j", "link", "show"), (0, '[{"ifindex": 1}]', "")),
], ids=["v4-routes-not-json", "v4-routes-not-a-list", "v4-routes-rc1", "v6-routes-broken",
        "v4-rules-garbage", "v4-rules-rc1", "v6-rules-not-objects", "links-rc1",
        "links-not-json", "links-no-ifname"])
def test_an_unparseable_or_failed_listing_withholds_the_report(tmp_path, cmd, answer):
    d = _daemon(tmp_path, _inspect(), netns=FakeNetns(json_override={cmd: answer}))
    assert d._report_blocker(4242) != ""


def test_a_stock_internal_bridge_netns_reports(tmp_path):
    d = _daemon(tmp_path, _inspect(), netns=FakeNetns())
    assert d._report_blocker(4242) == ""


# --------------------------------------------- prosecutor: the writer's temp file and the reader
def test_a_planted_hardlink_at_the_temp_name_is_never_written_through(tmp_path):
    """netd is root: a link planted at a predictable temp name would let it truncate and
    overwrite the link's target. The temp name is random and opened O_EXCL, so a planted link
    at the old <pid> name is never touched."""
    labels = {"blastbox.job_id": "W1", netwire.FILTER_REPORT_LABEL: NONCE}
    netd_dir = _prep(tmp_path)
    sentinel = tmp_path / "sentinel"
    sentinel.write_text("precious")
    os.link(sentinel, netd_dir / f"{netwire.FILTER_REPORT_NAME}.{os.getpid()}.tmp")
    assert netwire.write_filter_report(str(tmp_path), labels) is True
    assert sentinel.read_text() == "precious"
    assert netwire.read_filter_report(str(tmp_path), "W1", NONCE) is True


def test_the_temp_name_retries_on_a_collision_and_gives_up_bounded(tmp_path, monkeypatch):
    labels = {"blastbox.job_id": "W1", netwire.FILTER_REPORT_LABEL: NONCE}
    names = iter(["aa", "aa", "bb"])
    monkeypatch.setattr(netwire.secrets, "token_hex", lambda n=16: next(names))
    _prep(tmp_path)
    (tmp_path / "W1" / "netd" / f"{netwire.FILTER_REPORT_NAME}.aa.tmp").write_text("x")
    assert netwire.write_filter_report(str(tmp_path), labels) is True       # aa, aa, then bb
    monkeypatch.setattr(netwire.secrets, "token_hex", lambda n=16: "aa")
    assert netwire.write_filter_report(str(tmp_path), labels) is False      # always taken
    assert (tmp_path / "W1" / "netd" / f"{netwire.FILTER_REPORT_NAME}.aa.tmp").read_text() == "x"


def test_a_temp_file_with_another_link_is_refused(tmp_path, monkeypatch):
    """Belt and braces: the opened temp file must have exactly one link."""
    labels = {"blastbox.job_id": "W1", netwire.FILTER_REPORT_LABEL: NONCE}
    real_fstat = os.fstat

    def fstat(fd):
        st = real_fstat(fd)
        return os.stat_result((st.st_mode, st.st_ino, st.st_dev, 2, *tuple(st)[4:]))
    _prep(tmp_path)
    monkeypatch.setattr(netwire.os, "fstat", fstat)
    assert netwire.write_filter_report(str(tmp_path), labels) is False
    monkeypatch.undo()
    assert not os.path.exists(netwire.filter_report_path(str(tmp_path), "W1"))
    assert list((tmp_path / "W1" / "netd").iterdir()) == []


@pytest.mark.parametrize("where", ["job", "netd"])
def test_the_reader_never_follows_a_symlinked_job_or_netd_dir(tmp_path, where):
    root, outside = tmp_path / "root", tmp_path / "outside"
    root.mkdir()
    labels = {"blastbox.job_id": "W1", netwire.FILTER_REPORT_LABEL: NONCE}
    assert netwire.write_filter_report(str(tmp_path / "outside_root"), labels) is False
    # a genuine report living OUTSIDE the job root
    (outside / "netd").mkdir(parents=True)
    _prep(tmp_path, "src")
    assert netwire.write_filter_report(str(tmp_path), {**labels, "blastbox.job_id": "src"})
    os.replace(tmp_path / "src" / "netd" / netwire.FILTER_REPORT_NAME,
               outside / "netd" / netwire.FILTER_REPORT_NAME)
    if where == "job":
        (root / "W1").symlink_to(outside)
    else:
        (root / "W1").mkdir()
        (root / "W1" / "netd").symlink_to(outside / "netd")
    assert netwire.read_filter_report(str(root), "W1", NONCE) is False


@pytest.mark.parametrize("where", ["job", "netd"])
def test_below_a_symlinked_job_root_a_link_is_still_refused(tmp_path, where):
    real, outside = tmp_path / "real", tmp_path / "outside"
    real.mkdir()
    (outside / "netd").mkdir(parents=True)
    (tmp_path / "root").symlink_to(real)
    labels = {"blastbox.job_id": "W1", netwire.FILTER_REPORT_LABEL: NONCE}
    if where == "job":
        (real / "W1").symlink_to(outside)
    else:
        (real / "W1").mkdir()
        (real / "W1" / "netd").symlink_to(outside / "netd")
    assert netwire.write_filter_report(str(tmp_path / "root"), labels) is False
    assert list((outside / "netd").iterdir()) == []
    assert netwire.read_filter_report(str(tmp_path / "root"), "W1", NONCE) is False


# ------------------------- netd never creates or chowns a dir (the packaged unit has no CAP_CHOWN)
def test_a_missing_netd_dir_means_no_report(tmp_path):
    labels = {"blastbox.job_id": "W1", netwire.FILTER_REPORT_LABEL: NONCE}
    (tmp_path / "W1").mkdir()
    assert netwire.write_filter_report(str(tmp_path), labels) is False
    assert sorted(p.name for p in (tmp_path / "W1").iterdir()) == []      # created nothing
    assert netwire.write_filter_report(str(tmp_path / "nope"), labels) is False


@pytest.mark.parametrize("mode", [0o775, 0o757, 0o777])
def test_a_group_or_other_writable_netd_dir_means_no_report(tmp_path, mode):
    netd = _prep(tmp_path)
    os.chmod(netd, mode)
    labels = {"blastbox.job_id": "W1", netwire.FILTER_REPORT_LABEL: NONCE}
    assert netwire.write_filter_report(str(tmp_path), labels) is False
    assert list(netd.iterdir()) == []


def test_a_foreign_owned_netd_dir_means_no_report(tmp_path, monkeypatch):
    """netd/ must be owned by root or by the <job_id> dir's owner (the dispatcher)."""
    _prep(tmp_path)
    labels = {"blastbox.job_id": "W1", netwire.FILTER_REPORT_LABEL: NONCE}
    real_fstat, netd_ino = os.fstat, (tmp_path / "W1" / "netd").stat().st_ino

    def fstat(fd):
        st = real_fstat(fd)
        if st.st_ino != netd_ino:
            return st
        uid = 4242 if st.st_uid != 4242 else 4243          # neither root nor the job owner
        return os.stat_result((*tuple(st)[:4], uid, *tuple(st)[5:]))
    monkeypatch.setattr(netwire.os, "fstat", fstat)
    assert netwire.write_filter_report(str(tmp_path), labels) is False


def test_nothing_calls_chown_so_an_eperm_on_every_chown_changes_nothing(tmp_path, monkeypatch):
    """The packaged unit (CapabilityBoundingSet without CAP_CHOWN) gets EPERM on any chown."""
    def eperm(*a, **k):
        raise PermissionError(1, "Operation not permitted")
    for name in ("chown", "fchown", "lchown"):
        monkeypatch.setattr(os, name, eperm)
    netd = _prep(tmp_path)
    old = os.umask(0o077)                               # the unit's UMask
    try:
        labels = {"blastbox.job_id": "W1", netwire.FILTER_REPORT_LABEL: NONCE}
        assert netwire.write_filter_report(str(tmp_path), labels) is True
    finally:
        os.umask(old)
    assert (netd.stat().st_mode & 0o777) == 0o755
    rep = netd / netwire.FILTER_REPORT_NAME
    assert (rep.stat().st_mode & 0o777) == 0o644
    assert netwire.read_filter_report(str(tmp_path), "W1", NONCE) is True


def test_the_dispatcher_side_prepare_is_0755_owned_by_the_caller_and_refuses_a_link(tmp_path):
    job = tmp_path / "J"
    job.mkdir()
    old = os.umask(0o077)
    try:
        assert netwire.prepare_filter_report_dir(job) is True
    finally:
        os.umask(old)
    st = (job / "netd").stat()
    assert (st.st_mode & 0o777) == 0o755 and st.st_uid == os.geteuid()
    assert netwire.prepare_filter_report_dir(job) is True              # idempotent
    (tmp_path / "K").mkdir()
    (tmp_path / "K" / "netd").symlink_to(tmp_path)
    assert netwire.prepare_filter_report_dir(tmp_path / "K") is False


# ------------------------------------------ kernel fallback tunnel devices (fb_tunnels default 0)
def _fb(name, *, up=False, operstate="DOWN"):
    return {"ifindex": 9, "ifname": name, "flags": ["NOARP", *(["UP"] if up else [])],
            "operstate": operstate, "link_type": "ipip"}


def test_a_stock_netns_with_down_fallback_tunnels_reports(tmp_path):
    """net.core.fb_tunnels_only_for_init_net defaults to 0: with ipip/sit loaded (Calico, ...)
    every netns gets tunl0/sit0, administratively down and unaddressed. They carry nothing
    (routes are restricted to lo/eth0), so they must not disable filter attestation."""
    netns = FakeNetns(extra_links=[_fb("tunl0"), _fb("sit0"), _fb("ip6tnl0")],
                      link_addrs={"ip6tnl0": [{"family": "inet6", "local": "fe80::1",
                                               "prefixlen": 64, "scope": "link"}]})
    d = _daemon(tmp_path, _inspect(), netns=netns)
    assert d._report_blocker(4242) == ""
    d.handle_start("c1")
    assert netwire.read_filter_report(str(tmp_path), "W1", NONCE) is True


@pytest.mark.parametrize("kw", [
    dict(extra_links=[_fb("tunl0", up=True)]),                           # UP flag
    dict(extra_links=[_fb("tunl0", operstate="UP")]),                    # operstate UP
    dict(extra_links=[_fb("tunl0", operstate="UNKNOWN", up=True)]),      # tunnels report UNKNOWN
    dict(extra_links=[_fb("tunl0")],                                     # an IPv4 address
         link_addrs={"tunl0": [{"family": "inet", "local": "10.9.0.1", "prefixlen": 32,
                                "scope": "global"}]}),
    dict(extra_links=[_fb("sit0")],                                      # a global v6 address
         link_addrs={"sit0": [{"family": "inet6", "local": "2001:db8::1", "prefixlen": 64,
                               "scope": "global"}]}),
    dict(extra_links=[_fb("tunl0x")]),                                   # not a fallback name
    dict(extra_links=[_fb("wg0")]),                                      # down, but not fallback
    dict(extra_links=[_fb("tunl0")], json_override={                     # addr probe fails
        ("ip", "-j", "addr", "show", "dev", "tunl0"): (1, "", "err")}),
    dict(extra_links=[_fb("tunl0")], json_override={                     # addr probe garbage
        ("ip", "-j", "addr", "show", "dev", "tunl0"): (0, "nope", "")}),
], ids=["tunl0-UP-flag", "tunl0-operstate-UP", "tunl0-up-unknown", "tunl0-v4-addr",
        "sit0-global-v6", "tunl0x", "wg0-down", "addr-probe-rc1", "addr-probe-garbage"])
def test_anything_but_a_down_unaddressed_fallback_device_withholds_the_report(tmp_path, kw):
    d = _daemon(tmp_path, _inspect(), netns=FakeNetns(**kw))
    assert d._report_blocker(4242) != ""



# Docker 29 `--internal --ipv6` (gateway_mode_ipv6=isolated) worker netns, as iproute2 prints it:
# v6 routes carry NO "scope", so the bridge's on-link ULA prefix has only dev eth0 and no gateway.
DOCKER_INTERNAL_V6 = [
    {"dst": "fd5e:9a4c:1f2b::/64", "dev": "eth0", "protocol": "kernel", "metric": 256,
     "flags": [], "pref": "medium"},
    {"dst": "fe80::/64", "dev": "eth0", "protocol": "kernel", "metric": 256, "flags": [],
     "pref": "medium"},
    {"type": "local", "dst": "::1", "table": "local", "dev": "lo", "protocol": "kernel",
     "metric": 0, "flags": [], "pref": "medium"},
    {"type": "local", "dst": "fd5e:9a4c:1f2b::2", "table": "local", "dev": "eth0",
     "protocol": "kernel", "metric": 0, "flags": [], "pref": "medium"},
    {"type": "local", "dst": "fe80::42:acff:fe1e:2", "table": "local", "dev": "eth0",
     "protocol": "kernel", "metric": 0, "flags": [], "pref": "medium"},
    {"type": "multicast", "dst": "ff00::/8", "table": "local", "dev": "eth0",
     "protocol": "kernel", "metric": 256, "flags": [], "pref": "medium"},
]


def test_a_docker_internal_ipv6_bridge_netns_reports(tmp_path):
    """The on-link ULA route of an --internal --ipv6 bridge (no scope printed for v6, no
    gateway, dev eth0) is not a route out; the worker must still get its report."""
    netns = FakeNetns(json_override={
        ("ip", "-j", "-6", "route", "show", "table", "all"): (
            0, json.dumps(DOCKER_INTERNAL_V6), "")})
    d = _daemon(tmp_path, _inspect(), netns=netns)
    assert d._report_blocker(4242) == ""
    d.handle_start("c1")
    assert netwire.read_filter_report(str(tmp_path), "W1", NONCE) is True


def test_a_fallback_tunnels_addr_answer_must_name_that_device(tmp_path):
    """The addr probe for tunl0 must answer FOR tunl0: an entry for any other device (an
    unaddressed one here) proves nothing about tunl0."""
    netns = FakeNetns(extra_links=[_fb("tunl0")], json_override={
        ("ip", "-j", "addr", "show", "dev", "tunl0"): (
            0, json.dumps([{"ifindex": 1, "ifname": "lo", "flags": ["LOOPBACK"],
                            "addr_info": []}]), "")})
    d = _daemon(tmp_path, _inspect(), netns=netns)
    assert d._report_blocker(4242) != ""
