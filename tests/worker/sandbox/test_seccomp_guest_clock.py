"""Guest clock (and guest network) setup must never run inside the seccomp'd parser child.

A restored Firecracker snapshot needs the current UTC before TLS and document-date checks, so
three guest-side callers set the clock: `deploy/firecracker/sync_clock.py` (a one-shot root
service started by guest PID 1), `fc_warm._set_host_clock` (the guest agent), and -- once the
networked restore path lands -- the guest network helper. Every one of them is fine where it
runs today: OUTSIDE `select_sandbox()`, which wraps the parser child alone.

They are fine only for that reason. `clock_settime`, `clock_adjtime`, `settimeofday` and
`adjtimex` sit on the pre-existing `DENY_ERRNO1` list (#216 added the mount API, chroot and
fchroot next to them). A refactor that moved a clock call into the sandboxed engine would turn
every restore into an EPERM, and one that dropped the calls from the denylist would let a
hostile document move the guest clock. This module pins both halves:

1. the denylists (shared bwrap list, nsjail KAFEL, docker JSON) still deny the clock calls, and
   the bwrap BPF returns EPERM for each of their numbers;
2. under the real kernel filter, a clock call is EPERM -- with arguments chosen so an UNFILTERED
   unprivileged call does something else (``settimeofday(NULL, NULL)`` succeeds as a no-op,
   ``clock_settime`` on a bogus clock id is EINVAL), so the EPERM is the filter's;
3. the callers are structurally outside the sandbox: none of them imports or reaches the
   sandbox layer, and PID 1 starts the clock service directly, before the privilege drop.
"""
from __future__ import annotations

import ast
import errno
import json
import platform
import re
import subprocess
import sys
from pathlib import Path

import pytest

from .test_seccomp_mount_api import (
    AUDIT_ARCH_X86_64,
    SECCOMP_RET_ERRNO,
    _INSTALL,
    _run_cbpf,
)

_ROOT = Path(__file__).resolve().parents[3]
_POLICY = _ROOT / "deploy" / "seccomp" / "blastbox.seccomp.policy"

CLOCK_CALLS = ("clock_settime", "clock_adjtime", "settimeofday", "adjtimex")
# x86_64 numbers, written out so a wrong number in the product cannot also be the oracle.
CLOCK_NR_X86_64 = {"clock_settime": 227, "clock_adjtime": 305, "settimeofday": 164,
                   "adjtimex": 159}

# Every guest-side module that sets the clock or the guest network. They run as root (the clock
# service, the network helper) or as the agent, never as the sandboxed parser.
GUEST_PRIVILEGED_CALLERS: tuple[Path, ...] = (
    _ROOT / "deploy" / "firecracker" / "sync_clock.py",
    _ROOT / "src" / "blastbox" / "worker" / "fc_warm.py",
    _ROOT / "src" / "blastbox" / "worker" / "fc_network.py",
)

# Anything that would route a call through the sandbox layer.
_SANDBOX_NAMES = frozenset({"select_sandbox", "SandboxRequest", "BubblewrapSandbox",
                            "NsjailSandbox", "build_bpf_bytes"})


# --- layer 1: the lists -------------------------------------------------------------------


def test_the_shared_denylist_still_denies_the_clock_calls() -> None:
    from blastbox.worker.sandbox.seccomp_denylist import DENY_ERRNO1

    missing = [n for n in CLOCK_CALLS if n not in DENY_ERRNO1]
    assert not missing, f"bwrap BPF denylist no longer denies {missing}"


def test_the_nsjail_kafel_policy_still_denies_the_clock_calls() -> None:
    text = _POLICY.read_text()
    block = text[text.index("ERRNO(1) {"):text.index("USE ")]
    names = {tok.strip() for line in block.splitlines()
             for tok in line.partition("//")[0].split(",") if tok.strip().isidentifier()}
    missing = [n for n in CLOCK_CALLS if n not in names]
    assert not missing, f"nsjail KAFEL policy no longer denies {missing}"


def test_the_docker_profile_does_not_allow_the_clock_calls() -> None:
    prof = json.loads((_POLICY.parent / "blastbox.seccomp.json").read_text())
    assert prof["defaultAction"] == "SCMP_ACT_ERRNO"
    allowed = {n for s in prof["syscalls"] if s["action"] == "SCMP_ACT_ALLOW" for n in s["names"]}
    assert not (allowed & set(CLOCK_CALLS)), allowed & set(CLOCK_CALLS)


# --- layer 2: the BPF bytes ---------------------------------------------------------------


@pytest.fixture(scope="module")
def bpf() -> bytes:
    pytest.importorskip("seccomp")
    if platform.machine() not in ("x86_64", "amd64"):
        pytest.skip("the bwrap denylist BPF is x86_64-only")
    from blastbox.worker.sandbox.seccomp_denylist import build_bpf_bytes

    prog = build_bpf_bytes()
    assert prog is not None, "libseccomp is present but the denylist failed to build"
    return prog


@pytest.mark.parametrize("name", CLOCK_CALLS)
def test_the_bpf_returns_eperm_for_each_clock_call(bpf: bytes, name: str) -> None:
    got = _run_cbpf(bpf, CLOCK_NR_X86_64[name], AUDIT_ARCH_X86_64)
    assert got == SECCOMP_RET_ERRNO | errno.EPERM, f"{name} -> {got:#x}"


# --- layer 3: under the real kernel filter ------------------------------------------------

# Read-only queries are allowed to anyone: clock_adjtime/adjtimex with modes == 0 return the
# clock state, and clock_settime on a clock id that does not exist is EINVAL before any
# permission check. Unfiltered, none of them is EPERM. (settimeofday(NULL, NULL) is not usable:
# current kernels answer it EPERM for an unprivileged caller, so it proves nothing.)
_CLOCK_PROBE = r"""
import ctypes, json, platform
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
nr = {"x86_64": {"clock_settime": 227, "clock_adjtime": 305, "adjtimex": 159},
      "aarch64": {"clock_settime": 112, "clock_adjtime": 266, "adjtimex": 171}}[platform.machine()]
class Ts(ctypes.Structure):
    _fields_ = [("s", ctypes.c_long), ("ns", ctypes.c_long)]
timex = ctypes.create_string_buffer(512)  # struct timex, modes == 0 (query only)
calls = {
    "clock_settime": (nr["clock_settime"], 0x7FFF, ctypes.byref(Ts(0, 0))),
    "clock_adjtime": (nr["clock_adjtime"], 0, timex),
    "adjtimex": (nr["adjtimex"], timex),
}
out = {}
for name, (n, *args) in calls.items():
    r = libc.syscall(n, *args)
    out[name] = "ok" if r >= 0 else ctypes.get_errno()
print(json.dumps(out))
"""


def _probe(prefix: str, stdin: bytes | None) -> dict[str, object]:
    res = subprocess.run([sys.executable, "-I", "-c", prefix + _CLOCK_PROBE], input=stdin,
                         capture_output=True, timeout=60)
    assert res.returncode == 0, res.stderr[-400:]
    got: dict[str, object] = json.loads(res.stdout.decode().strip().splitlines()[-1])
    return got


def test_the_probe_is_not_eperm_without_the_filter() -> None:
    """Oracle self-check: without the filter the probe calls are NOT EPERM, so an EPERM under
    the filter is the filter's and not the kernel's privilege check."""
    # The sandbox conftest simulates Linux in-process; the probe subprocess runs on the real
    # kernel, and the syscall numbers are Linux's.
    if not sys.platform.startswith("linux"):
        pytest.skip("Linux syscall oracle; host kernel is not Linux")
    if platform.machine() not in ("x86_64", "aarch64"):
        pytest.skip("probe numbers known for x86_64/aarch64 only")
    got = _probe("", None)
    assert got == {"clock_settime": errno.EINVAL, "clock_adjtime": "ok", "adjtimex": "ok"}, got


def test_under_the_real_kernel_filter_the_clock_calls_are_eperm(bpf: bytes) -> None:
    got = _probe(_INSTALL, bpf)
    leaked = {k: v for k, v in got.items() if v != errno.EPERM}
    assert not leaked, f"under the filter these did not return EPERM: {leaked}"


# --- placement: the callers run outside the sandbox ---------------------------------------


def _referenced_names(tree: ast.AST) -> set[str]:
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            names.add(node.id)
        elif isinstance(node, ast.Attribute):
            names.add(node.attr)
        elif isinstance(node, ast.alias):
            names.add(node.name.rsplit(".", 1)[-1])
            names.add(node.name)
        elif isinstance(node, ast.ImportFrom) and node.module:
            names.add(node.module)
    return names


@pytest.mark.parametrize("path", GUEST_PRIVILEGED_CALLERS, ids=lambda p: p.name)
def test_guest_clock_and_network_callers_never_reach_the_sandbox(path: Path) -> None:
    names = _referenced_names(ast.parse(path.read_text(), filename=str(path)))
    reached = sorted(n for n in names
                     if n in _SANDBOX_NAMES or n.startswith("blastbox.worker.sandbox"))
    assert not reached, (
        f"{path.name} references the sandbox layer ({reached}); a clock/network call routed "
        f"into the seccomp'd child is EPERM (clock_settime is on DENY_ERRNO1)")


@pytest.mark.parametrize("path", GUEST_PRIVILEGED_CALLERS, ids=lambda p: p.name)
def test_each_guest_caller_still_sets_the_clock_itself(path: Path) -> None:
    """Keeps the placement test honest: if a caller stopped setting the clock (moved the call
    elsewhere), the guard above would pass vacuously, so the call must still be here."""
    assert "clock_settime" in _referenced_names(ast.parse(path.read_text()))


def test_the_clock_service_is_standalone() -> None:
    """sync_clock.py ships into the guest as a bare script; it imports only the stdlib, so it
    cannot pick up a sandbox wrapper through a blastbox import."""
    tree = ast.parse(GUEST_PRIVILEGED_CALLERS[0].read_text())
    mods = {a.name.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Import)
            for a in n.names}
    mods |= {n.module.split(".")[0] for n in ast.walk(tree)
             if isinstance(n, ast.ImportFrom) and n.module}
    assert not (mods - set(sys.stdlib_module_names) - {"__future__"}), mods


def test_pid1_starts_the_clock_service_directly_before_dropping_privileges() -> None:
    init = (_ROOT / "deploy" / "firecracker" / "init").read_text()
    lines = [ln.strip() for ln in init.splitlines() if ln.strip() and not ln.strip().startswith("#")]
    starts = [i for i, ln in enumerate(lines) if "sync_clock.py" in ln]
    assert len(starts) == 1, starts
    start = lines[starts[0]]
    # Launched by PID 1 as root, as itself: no sandbox wrapper, no privilege drop in front.
    assert re.match(r"^python3 /opt/blastbox/sync_clock\.py\b", start), start
    for wrapper in ("bwrap", "nsjail", "setpriv", "runuser", "su ", "unshare", "capsh"):
        assert wrapper not in start, (wrapper, start)
    drop = [i for i, ln in enumerate(lines) if ln.startswith("exec setpriv")]
    assert drop and starts[0] < drop[0], "the clock service must start before the agent drop"


def test_pid1_starts_the_guest_network_helper_as_root_before_dropping_privileges():
    """I2: a networked pool needs the fc-network/1 guest helper; it runs as root from PID 1,
    never inside the seccomp'd child, and before the agent's privilege drop."""
    init = (_ROOT / "deploy" / "firecracker" / "init").read_text()
    lines = [ln.strip() for ln in init.splitlines() if ln.strip() and not ln.strip().startswith("#")]
    starts = [i for i, ln in enumerate(lines)
              if ln.startswith("python3 -m blastbox.worker.fc_network") and ln.endswith("&")]
    assert len(starts) == 1, starts
    start = lines[starts[0]]
    assert "python3 -m blastbox.worker.fc_network" in start, start
    for wrapper in ("bwrap", "nsjail", "setpriv", "runuser", "su ", "unshare", "capsh"):
        assert wrapper not in start, (wrapper, start)
    drop = [i for i, ln in enumerate(lines) if ln.startswith("exec setpriv")]
    assert drop and starts[0] < drop[0]
    # Its state and resolver live on a private root-owned /run, mounted before it starts.
    run = [i for i, ln in enumerate(lines) if ln.startswith("mount -t tmpfs") and " /run" in ln]
    assert run and run[0] < starts[0]
