"""marla final gate 3 (AM3, AM4): the shipped init's guest-network block, run under dash.

The block is cut from ``deploy/firecracker/init`` verbatim (from ``mkdir -p /run`` to the
listener's ``fi``), its absolute paths are rebased into a scratch root, and ``mount`` and
``python3`` are stubs that record their arguments. A line after the block stands in for the
agent exec: reaching it means PID 1 survived.
- AM3: a guest without ``eth0`` (an offline pool) starts no Python; with ``eth0`` the listener
  starts.
- AM4: when the ``/run`` tmpfs mount fails and ``/run`` is not writable, PID 1 must not exit
  (``:`` is a special built-in: a redirection error on it EXITS a non-interactive shell).
"""
from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

INIT = Path(__file__).resolve().parents[2] / "deploy" / "firecracker" / "init"
DASH = shutil.which("dash")
pytestmark = pytest.mark.skipif(DASH is None, reason="needs dash (Debian/Ubuntu /bin/sh)")


def _block() -> str:
    lines = INIT.read_text().splitlines()
    start = next(i for i, ln in enumerate(lines) if ln.startswith("mkdir -p /run"))
    end = next(i for i in range(start, len(lines))
               if lines[i].startswith("fi") and "fc_network" in lines[i - 1])
    return "\n".join(lines[start:end + 1]) + "\n"


def _run(tmp_path: Path, *, eth0: bool, mount_ok: bool = True, run_writable: bool = True):
    root = tmp_path / "root"
    for d in ("run", "etc", "sys/class/net", "bin"):
        (root / d).mkdir(parents=True, exist_ok=True)
    (root / "etc/resolv.conf").write_text("")
    if eth0:
        (root / "sys/class/net/eth0").mkdir()
    log = tmp_path / "calls.log"
    stubs = root / "bin"
    (stubs / "python3").write_text(f'#!/bin/sh\necho "python3 $*" >> {log}\nexit 0\n')
    (stubs / "mount").write_text(f'#!/bin/sh\necho "mount $*" >> {log}\n'
                                 f'exit {0 if mount_ok else 32}\n')
    for s in ("python3", "mount"):
        (stubs / s).chmod(0o755)
    body = _block()
    for path in ("/sys/class/net/eth0", "/etc/resolv.conf", "/run", "/dev/console"):
        body = body.replace(path, str(root) + path.replace("/dev/console", "/console"))
    script = tmp_path / "block.sh"
    script.write_text(body + 'wait\necho "AGENT-EXEC-REACHED"\n')
    if not run_writable:
        (root / "run").chmod(0o555)
    try:
        got = subprocess.run([DASH, str(script)], capture_output=True, text=True, timeout=30,
                             env={**os.environ, "PATH": f"{stubs}:{os.environ['PATH']}"})
    finally:
        (root / "run").chmod(0o755)
    calls = log.read_text().splitlines() if log.exists() else []
    return got, [c for c in calls if c.startswith("python3")]


def test_the_block_is_found_verbatim():
    assert "fc_network" in _block() and _block().startswith("mkdir -p /run")


def test_an_offline_guest_starts_no_python(tmp_path):
    """AM3: no NIC, so the listener could never apply a configuration -- and must not cost the
    import (310 modules) nor a resident 35 MB root process."""
    got, py = _run(tmp_path, eth0=False)
    assert "AGENT-EXEC-REACHED" in got.stdout, got
    assert py == []


def test_a_networked_guest_starts_the_listener(tmp_path):
    got, py = _run(tmp_path, eth0=True)
    assert "AGENT-EXEC-REACHED" in got.stdout, got
    assert any("-m blastbox.worker.fc_network" in c for c in py), py


@pytest.mark.skipif(os.geteuid() == 0, reason="root writes into a 0555 directory")
def test_an_unwritable_run_never_kills_pid1(tmp_path):
    """AM4: the tmpfs mount fails and /run is read-only -- the documented fallback is a WARNING
    and an offline boot, never PID 1 exiting (a kernel panic)."""
    got, _ = _run(tmp_path, eth0=False, mount_ok=False, run_writable=False)
    assert got.returncode == 0 and "AGENT-EXEC-REACHED" in got.stdout, (got.returncode,
                                                                       got.stdout, got.stderr)
