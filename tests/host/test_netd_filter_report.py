"""RC4 (option 1, the capability gate): netd reports, per job, that it is a netd which installs the
destination filters in the leak guard BEFORE it wires egress. The cold receipt signs a non-empty
net_filters only on that report; an older netd (v0.1.16: no filter labels read, the vpn route
wired anyway) writes none, so the receipt omits the record.

The report is bound to a per-attempt nonce the dispatcher puts on the container, so a report a
newer netd left for an earlier attempt of the same job never vouches for a later one."""
from __future__ import annotations

import json
import os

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


def _daemon(tmp_path, inspect, *, fail_guard=False, seen=None, wired_already=False,
            running=None):
    """A fake worker netns: `ip route get <addr>` answers from whether a route out exists yet
    (an internal bridge has none until netd wires one); the default route netd adds creates it."""
    netns = {"route_out": wired_already}

    def run(pid, cmd):
        if seen is not None:
            seen.append((list(cmd), os.path.exists(
                netwire.filter_report_path(str(tmp_path), "W1"))))
        if cmd[:3] == ["ip", "route", "get"] or cmd[:4] == ["ip", "-6", "route", "get"]:
            return 0 if netns["route_out"] else 2
        if cmd[:3] in (["ip", "route", "replace"], ["ip", "route", "add"]) and "default" in cmd:
            netns["route_out"] = True
        if fail_guard and cmd[:1] == ["iptables"]:
            return 1
        return 0
    return CaptureDaemon(job_root=str(tmp_path), inspect_fn=lambda cid: inspect,
                         network_iface_fn=lambda: {}, spawn_fn=lambda *a, **k: None,
                         vpn_gateway_ip="172.30.0.1", nsenter_run_fn=run,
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
    assert netwire.write_filter_report(str(root), labels) is True
    assert netwire.read_filter_report(str(root), "W1", NONCE) is True
