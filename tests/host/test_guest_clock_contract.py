"""C7 (marla round 1): a warm FC image whose init does not start the guest clock service.

The host always sends host_time now, and a non-root agent with no root clock service refuses a
skewed restore (fail-closed by design: a silently skewed clock is the RedTusk outage class). An
engine repo that vendors an old init but pip-installs this wheel would therefore fail EVERY warm
job on its next rebuild -- found only at run time. The rootfs stamp now records whether the image
ships the service, and preflight FAILs a warm FC image that does not.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from blastbox.host import preflight as pf
from blastbox.host import rootfs_stamp as rs
from blastbox.host.preflight import Status

from .test_preflight import _healthy


def _tree(tmp_path: Path, *, service: bool, init_line: bool) -> Path:
    tree = tmp_path / "tree"
    (tree / "opt" / "blastbox").mkdir(parents=True)
    if service:
        (tree / "opt" / "blastbox" / "sync_clock.py").write_text("# service\n")
    body = "#!/bin/sh\n"
    if init_line:
        body += 'python3 /opt/blastbox/sync_clock.py "$DROP_USER" > /dev/console 2>&1 &\n'
    (tree / "init").write_text(body + "exec setpriv --reuid x python3 /opt/blastbox/run_guest.py\n")
    return tree


@pytest.mark.parametrize("service,init_line,want", [(True, True, "clock-sync"),
                                                     (True, False, "-"), (False, True, "-"),
                                                     (False, False, "-")])
def test_the_stamp_records_whether_the_image_ships_the_clock_service(tmp_path, service,
                                                                     init_line, want):
    tree = _tree(tmp_path, service=service, init_line=init_line)
    rs.write_into_tree(tree, rs.RootfsStamp(blastbox_version="0.1.50"))
    stamp = rs.read_from_dir(tree)
    assert stamp.guest_features == want


def test_a_symlinked_init_is_not_followed(tmp_path):
    tree = _tree(tmp_path, service=True, init_line=False)
    host_file = tmp_path / "host-init"
    host_file.write_text("python3 /opt/blastbox/sync_clock.py &\n")
    (tree / "init").unlink()
    (tree / "init").symlink_to(host_file)
    assert rs.detect_guest_features(tree) == "-"


def test_a_legacy_stamp_has_no_features_and_is_not_judged():
    stamp = rs.RootfsStamp.from_json('{"blastbox_version": "0.1.40"}')
    assert stamp.guest_features == ""
    assert rs.clock_problem_of(stamp) == ""


class _Host(type(_healthy())):  # type: ignore[misc]
    pass


def _warm(problem: str):
    host = _healthy(env={"BLASTBOX_POOL_WARM_SNAPSHOT": "1"})
    host.clock_problems = {"/var/lib/blastbox/fc/rootfs.ext4": problem}
    host.rootfs_clock_problem = lambda p: host.clock_problems.get(p, "")  # type: ignore[method-assign]
    return host


def test_preflight_fails_a_warm_image_without_the_clock_service():
    host = _warm("image lacks the guest clock service")
    c = {c.name: c for c in pf.run_preflight(host, ["firecracker"])}["fc-guest"]
    assert c.status is Status.FAIL and "clock service" in c.detail


def test_preflight_passes_a_warm_image_with_it_and_ignores_cold():
    host = _warm("")
    assert {c.name: c for c in pf.run_preflight(host, ["firecracker"])}["fc-guest"].status \
        is Status.PASS
    cold = _healthy()
    cold.rootfs_clock_problem = lambda p: "image lacks the guest clock service"  # type: ignore[method-assign]
    assert {c.name: c for c in pf.run_preflight(cold, ["firecracker"])}["fc-guest"].status \
        is Status.PASS                              # cold FC boots fresh: no restore skew


def test_the_clock_problem_names_the_fix():
    msg = rs.clock_problem_of(rs.RootfsStamp(blastbox_version="0.1.50", guest_features="-"))
    assert "sync_clock.py" in msg and "init" in msg
