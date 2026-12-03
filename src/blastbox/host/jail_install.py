"""`blastbox install-jail-helper` / `uninstall-jail-helper`: set up the Firecracker jail helper.

One command per stack, run as root, that does what docs/HOST-PREP.md "Firecracker jail helper"
otherwise asks an operator to do by hand -- and prints every file it writes and every command it
runs, so nothing is hidden:

* a ``blastbox`` system user + group (``/etc/sysusers.d/blastbox.conf``) that the dispatcher
  containers run as. Its uid/gid are whatever this host assigns; the installer looks them up and
  writes them into the unit, so no number is copied between hosts.
* a jail uid range reserved for ``blastbox`` in ``/etc/subuid`` + ``/etc/subgid`` (first free
  1000-aligned block at or above 200000, clear of every other subordinate range and every other
  jail helper's ``--uid-min``/``--uid-max``), so it cannot collide with CAPE, rootless docker or
  another stack by construction.
* the helper (from this installed wheel) and the firecracker + jailer binaries, root-owned, in
  ``/usr/local/libexec/blastbox-jail/<stack>/``.
* ``blastbox-fc-jail-helper-<stack>.service`` whose ``ExecStartPre`` makes the socket directory
  ``root:<blastbox gid> 0750`` -- the CLIENT's group, never root's.
* the chroot base (root-owned 0700; optionally a tmpfs mount unit), the dispatcher data directory
  (owned by ``blastbox``) and ``<data-dir>/blastbox-jail.env`` with the values compose needs.
* a record of all of it in ``/etc/blastbox/jail-helpers/<stack>.json`` for
  ``uninstall-jail-helper``.

It then validates: the unit is active, the socket is listening in a directory the client can
reach, and the helper answers ``hello`` *as the blastbox user* (the uid the dispatcher will use),
reporting its firecracker version and AppArmor state.

Idempotent: a re-run that changes nothing does nothing (no restart). A re-run that changes the
helper or a binary under a RUNNING unit stages the files but does not restart it -- a restart kills
every microVM -- unless ``--restart`` is given. ``--dry-run`` changes nothing and needs no root.
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
import pwd
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from string import Template
from typing import Any, TextIO

USER = "blastbox"
MIN_FC_VERSION = (1, 15, 1)
MIN_PYTHON = (3, 9)
RANGE_FLOOR = 200000
RANGE_ALIGN = 1000
_STACK_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,30}")
_SAFE_PATH_RE = re.compile(r"/[A-Za-z0-9/_.-]*")
_MEM_RE = re.compile(r"(\d+[KMGT]?|infinity)")
_SIZE_RE = re.compile(r"\d+[kmgKMG%]?")
_UNIT_RANGE_RE = re.compile(r"--uid-min[= ](\d+).*?--uid-max[= ](\d+)", re.S)
_SYSTEM_DIRS = frozenset({
    "/", "/bin", "/boot", "/dev", "/etc", "/home", "/lib", "/lib32", "/lib64", "/media", "/mnt",
    "/opt", "/proc", "/root", "/run", "/sbin", "/srv", "/sys", "/tmp", "/usr", "/usr/local",
    "/var", "/var/lib", "/var/log", "/var/tmp",
})
#: helper flag -> (default path the helper uses, alternatives to look for)
_TOOLS = {
    "--setpriv": ("/usr/bin/setpriv", ("/bin/setpriv", "/usr/sbin/setpriv")),
    "--ip": ("/usr/sbin/ip", ("/sbin/ip", "/usr/bin/ip", "/bin/ip")),
    "--mkfs": ("/usr/sbin/mkfs.ext4", ("/sbin/mkfs.ext4", "/usr/bin/mkfs.ext4")),
    "--apparmor-parser": ("/sbin/apparmor_parser",
                          ("/usr/sbin/apparmor_parser", "/usr/bin/apparmor_parser")),
    "--sysctl": ("/usr/sbin/sysctl", ("/sbin/sysctl", "/usr/bin/sysctl")),
}
RELEASES_URL = "https://github.com/firecracker-microvm/firecracker/releases"


class UsageError(Exception):
    """Bad options: exit 2, nothing changed."""


class InstallError(Exception):
    """The host is not ready or a step failed: exit 1."""


# ----------------------------------------------------------------------------- host access
class System:
    """Everything the installer does to the host goes through here (tests use a fake root)."""

    def __init__(self, root: Path = Path("/")) -> None:
        self.root = root

    def p(self, path: "str | Path") -> Path:
        return self.root / str(path).lstrip("/")

    def is_root(self) -> bool:
        return os.geteuid() == 0

    def owner(self, path: Path) -> "tuple[int, int]":
        st = os.lstat(path)
        return st.st_uid, st.st_gid

    def chown(self, path: Path, uid: int, gid: int) -> None:
        os.lchown(path, uid, gid)

    def user(self, name: str) -> "tuple[int, int] | None":
        try:
            pw = pwd.getpwnam(name)
        except KeyError:
            return None
        return pw.pw_uid, pw.pw_gid

    def home_dirs(self) -> "set[str]":
        return {p.pw_dir.rstrip("/") or "/" for p in pwd.getpwall() if p.pw_dir}

    def run(self, argv: "list[str]", *, check: bool = True) -> "subprocess.CompletedProcess[str]":
        return subprocess.run(argv, capture_output=True, text=True, timeout=120, check=check)

    def is_socket(self, path: Path) -> bool:
        try:
            return stat.S_ISSOCK(os.stat(path).st_mode)
        except OSError:
            return False

    def sleep(self, seconds: float) -> None:
        time.sleep(seconds)

    def hello(self, uid: int, gid: int, socket_path: str) -> "dict[str, Any]":
        """Ask the helper ``hello`` as ``uid:gid`` -- the identity the dispatcher will use, which
        the helper authenticates by SO_PEERCRED. A forked child drops to it (the code it needs is
        already imported, so the child reads nothing from disk as that user)."""
        from blastbox.host.runtime.fc_jail import JailClient

        rfd, wfd = os.pipe()
        pid = os.fork()
        if pid == 0:  # pragma: no cover - exercised on a real host only
            code = 0
            try:
                os.close(rfd)
                if os.geteuid() == 0:
                    os.setgroups([])
                    os.setgid(gid)
                    os.setuid(uid)
                elif (os.getuid(), os.getgid()) != (uid, gid):
                    raise PermissionError("only root can probe as another user")
                reply = JailClient(socket_path, timeout_s=15.0).hello()
                msg = {"ok": True, "reply": reply}
            except BaseException as exc:  # noqa: BLE001 - report anything to the parent
                msg = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
                code = 1
            try:
                os.write(wfd, json.dumps(msg, default=str).encode()[:1 << 16])
            finally:
                os._exit(code)
        os.close(wfd)
        chunks = []
        with os.fdopen(rfd, "rb") as f:
            chunks.append(f.read(1 << 17))
        os.waitpid(pid, 0)
        try:
            msg = json.loads(b"".join(chunks) or b"{}")
        except ValueError as exc:
            raise InstallError(f"hello: unreadable answer from the probe: {exc}") from exc
        if not msg.get("ok"):
            raise InstallError(f"hello as uid {uid} failed: {msg.get('error', 'no answer')}")
        reply = msg.get("reply")
        return reply if isinstance(reply, dict) else {}


# ----------------------------------------------------------------------------- options/layout
@dataclass
class InstallOptions:
    stack: str
    data_dir: Path
    firecracker: "Path | None" = None
    jailer: "Path | None" = None
    chroot_base: "Path | None" = None
    chroot_tmpfs: "str | None" = None
    python: str = "/usr/bin/python3"
    apparmor: str = "require"
    memory_max: "str | None" = None
    max_jails: "int | None" = None
    jail_uids: int = 1000
    uplinks: "list[str]" = field(default_factory=list)
    restart: bool = False
    dry_run: bool = False


@dataclass(frozen=True)
class Layout:
    stack: str
    unit_name: str
    unit: str
    libexec: str
    socket_dir: str
    socket: str
    chroot_base: str
    mount_name: "str | None"
    mount_unit: "str | None"
    data_dir: str
    env_file: str
    manifest: str
    sysusers: str = "/etc/sysusers.d/blastbox.conf"

    @classmethod
    def build(cls, stack: str, data_dir: str, chroot_base: "str | None", tmpfs: bool) -> "Layout":
        base = chroot_base or f"/srv/blastbox-fc-jail-{stack}"
        mount_name = f"{systemd_escape_path(base)}.mount" if tmpfs else None
        sock_dir = f"/run/blastbox-fc-jail-{stack}"
        return cls(
            stack=stack,
            unit_name=f"blastbox-fc-jail-helper-{stack}.service",
            unit=f"/etc/systemd/system/blastbox-fc-jail-helper-{stack}.service",
            libexec=f"/usr/local/libexec/blastbox-jail/{stack}",
            socket_dir=sock_dir, socket=f"{sock_dir}/helper.sock", chroot_base=base,
            mount_name=mount_name,
            mount_unit=f"/etc/systemd/system/{mount_name}" if mount_name else None,
            data_dir=data_dir, env_file=f"{data_dir.rstrip('/')}/blastbox-jail.env",
            manifest=f"/etc/blastbox/jail-helpers/{stack}.json",
        )


def systemd_escape_path(path: str) -> str:
    """``systemd-escape --path`` (for a mount unit's name)."""
    trimmed = "/".join(part for part in path.split("/") if part)
    if not trimmed:
        return "-"
    out = []
    for i, ch in enumerate(trimmed):
        if ch == "/":
            out.append("-")
        elif (ch.isascii() and (ch.isalnum() or ch in ":_.")) and not (i == 0 and ch == "."):
            out.append(ch)
        else:
            out.extend(f"\\x{b:02x}" for b in ch.encode())
    return "".join(out)


def _template(name: str) -> Template:
    text = resources.files("blastbox.host").joinpath("templates", "jail-helper", name).read_text()
    return Template(text)


def _validate(opts: InstallOptions, sysm: System) -> None:
    if not _STACK_RE.fullmatch(opts.stack):
        raise UsageError(f"--stack {opts.stack!r}: use 1-31 of [a-z0-9-], starting alphanumeric")
    data = str(opts.data_dir)
    if not opts.data_dir.is_absolute() or os.path.normpath(data) != data or not \
            _SAFE_PATH_RE.fullmatch(data):
        raise UsageError(f"--data-dir {data!r}: must be a normalized absolute path of "
                         "[A-Za-z0-9/_.-]")
    if data in _SYSTEM_DIRS or data in sysm.home_dirs():
        raise UsageError(f"--data-dir {data}: refusing a system or home directory; give the "
                         "stack its own directory (it is chowned to the blastbox user)")
    if opts.chroot_base is not None:
        cb = str(opts.chroot_base)
        if not _SAFE_PATH_RE.fullmatch(cb) or os.path.normpath(cb) != cb or cb in _SYSTEM_DIRS:
            raise UsageError(f"--chroot-base {cb!r}: must be a normalized absolute path of "
                             "[A-Za-z0-9/_.-], not a system directory")
    if opts.chroot_tmpfs is not None and not _SIZE_RE.fullmatch(opts.chroot_tmpfs):
        raise UsageError(f"--chroot-tmpfs {opts.chroot_tmpfs!r}: a tmpfs size such as 40g")
    if opts.memory_max is not None and not _MEM_RE.fullmatch(opts.memory_max):
        raise UsageError(f"--memory-max {opts.memory_max!r}: a systemd size such as 48G")
    if opts.apparmor not in ("require", "auto", "off"):
        raise UsageError("--apparmor must be require, auto or off")
    if not 16 <= opts.jail_uids <= 65536:
        raise UsageError("--jail-uids must be 16..65536")
    if opts.max_jails is not None and not 1 <= opts.max_jails <= opts.jail_uids:
        raise UsageError("--max-jails must be 1..--jail-uids (one uid per live microVM)")
    if not opts.python.startswith("/"):
        raise UsageError("--python must be an absolute path")
    from blastbox.host.runtime.fc_jail_helper import parse_uplink

    for spec in opts.uplinks:
        try:
            parse_uplink(spec)
        except ValueError as exc:
            raise UsageError(f"--uplink {spec!r}: {exc}") from exc


# ----------------------------------------------------------------------------- ranges
def _read_ranges(path: Path) -> "list[tuple[str, int, int]]":
    out: "list[tuple[str, int, int]]" = []
    try:
        text = path.read_text()
    except FileNotFoundError:
        return out
    for line in text.splitlines():
        parts = line.strip().split(":")
        if len(parts) != 3 or not parts[1].isdigit() or not parts[2].isdigit():
            continue
        lo, n = int(parts[1]), int(parts[2])
        if n > 0:
            out.append((parts[0], lo, lo + n - 1))
    return out


def _manifests(sysm: System) -> "dict[str, dict[str, Any]]":
    found: "dict[str, dict[str, Any]]" = {}
    d = sysm.p("/etc/blastbox/jail-helpers")
    if d.is_dir():
        for f in sorted(d.glob("*.json")):
            with contextlib.suppress(OSError, ValueError):
                m = json.loads(f.read_text())
                if isinstance(m, dict):
                    found[f.stem] = m
    return found


def _unit_ranges(sysm: System, skip: str) -> "list[tuple[int, int]]":
    """Jail ranges of every other blastbox jail helper unit, installed by us or by hand."""
    out = []
    d = sysm.p("/etc/systemd/system")
    if d.is_dir():
        for f in sorted(d.glob("blastbox-fc-jail-helper*.service")):
            if f.name == skip:
                continue
            with contextlib.suppress(OSError):
                text = f.read_text().replace("\\\n", " ")
                for m in _UNIT_RANGE_RE.finditer(text):
                    out.append((int(m.group(1)), int(m.group(2))))
    return out


def _pick_range(sysm: System, lay: Layout, size: int) -> "tuple[int, int, bool]":
    """(lo, hi, already_reserved) for this stack's jails."""
    manifests = _manifests(sysm)
    mine = manifests.get(lay.stack)
    if mine and isinstance(mine.get("uid_range"), list) and len(mine["uid_range"]) == 2:
        lo, hi = (int(x) for x in mine["uid_range"])
        return lo, hi, True
    subuid = _read_ranges(sysm.p("/etc/subuid"))
    subgid = _read_ranges(sysm.p("/etc/subgid"))
    claimed = {tuple(m["uid_range"]) for s, m in manifests.items()
               if s != lay.stack and isinstance(m.get("uid_range"), list)}
    unit_ranges = _unit_ranges(sysm, lay.unit_name)
    # An unclaimed blastbox entry present in BOTH files (a reservation made by hand, or left by a
    # record that was lost) is reused rather than reserving a second one.
    gid_entries = {(lo, hi) for name, lo, hi in subgid if name == USER}
    for name, lo, hi in subuid:
        if name == USER and (lo, hi) in gid_entries and (lo, hi) not in claimed and \
                hi - lo + 1 >= size and not any(lo <= b and a <= hi for a, b in unit_ranges):
            return lo, lo + size - 1, True
    taken = [(lo, hi) for _, lo, hi in subuid + subgid] + unit_ranges + \
        [(int(a), int(b)) for a, b in claimed]
    lo = RANGE_FLOOR
    while lo + size - 1 < 2**31 - 2:
        hi = lo + size - 1
        clash = [b for a, b in taken if a <= hi and lo <= b]
        if not clash:
            return lo, hi, False
        lo = -(-(max(clash) + 1) // RANGE_ALIGN) * RANGE_ALIGN
    raise InstallError("no free uid range for the jails")  # pragma: no cover


def _subid_present(sysm: System, lo: int, hi: int) -> bool:
    want = (USER, lo, hi)
    return want in _read_ranges(sysm.p("/etc/subuid")) and \
        want in _read_ranges(sysm.p("/etc/subgid"))


# ----------------------------------------------------------------------------- the run
class _Run:
    def __init__(self, sysm: System, out: TextIO, dry: bool) -> None:
        self.sysm, self.out, self.dry = sysm, out, dry
        self.changed: "set[str]" = set()

    def say(self, msg: str = "") -> None:
        print(msg, file=self.out)

    def cmd(self, argv: "list[str]", why: str = "") -> None:
        self.say(f"  [{'would run' if self.dry else 'run'}] {shlex.join(argv)}"
                 + (f"    # {why}" if why else ""))
        if not self.dry:
            try:
                self.sysm.run(argv)
            except subprocess.CalledProcessError as exc:
                err = str(exc.stderr or exc.stdout or "").strip()
                raise InstallError(f"`{shlex.join(argv)}` failed (exit {exc.returncode})"
                                   + (f": {err}" if err else "")) from exc
            except OSError as exc:
                raise InstallError(f"`{shlex.join(argv)}`: {exc}") from exc

    def _status(self, path: Path, *, mode: int, uid: int, gid: int,
                data: "bytes | None" = None) -> str:
        if not path.exists() and not path.is_symlink():
            return "create"
        st = os.lstat(path)
        if data is not None:
            if not stat.S_ISREG(st.st_mode) or path.read_bytes() != data:
                return "update"
        elif not stat.S_ISDIR(st.st_mode):
            raise InstallError(f"{path}: exists and is not a directory")
        if stat.S_IMODE(st.st_mode) != mode or self.sysm.owner(path) != (uid, gid):
            return "fix"
        return "unchanged"

    def ensure_dir(self, dst: str, *, mode: int, uid: int = 0, gid: int = 0,
                   keep_mode: bool = False, label: str = "") -> str:
        real = self.sysm.p(dst)
        if keep_mode and real.is_dir():
            mode = stat.S_IMODE(os.lstat(real).st_mode)
        status = self._status(real, mode=mode, uid=uid, gid=gid)
        self.say(f"  [{status}] dir  {dst}  ({mode:04o} {uid}:{gid}){label}")
        if status != "unchanged" and not self.dry:
            for parent in reversed(Path(dst).parents):
                rp = self.sysm.p(parent)
                if not rp.exists():
                    rp.mkdir(mode=0o755)
            real.mkdir(mode=mode, exist_ok=True)
            os.chmod(real, mode)
            self.sysm.chown(real, uid, gid)
        if status != "unchanged":
            self.changed.add(dst)
        return status

    def ensure_file(self, dst: str, data: bytes, *, mode: int = 0o644, uid: int = 0,
                    gid: int = 0, show: bool = True, source: str = "") -> str:
        real = self.sysm.p(dst)
        status = self._status(real, mode=mode, uid=uid, gid=gid, data=data)
        desc = f"sha256 {hashlib.sha256(data).hexdigest()[:16]}…" + (
            f" from {source}" if source else "")
        self.say(f"  [{status}] file {dst}  ({mode:04o} {uid}:{gid}"
                 + ("" if show else f", {desc}") + ")")
        if self.dry and show and status != "unchanged":
            for line in data.decode().splitlines():
                self.say(f"      | {line}")
        if status != "unchanged" and not self.dry:
            for parent in reversed(Path(dst).parents):
                rp = self.sysm.p(parent)
                if not rp.exists():
                    rp.mkdir(mode=0o755)
            fd, tmp = tempfile.mkstemp(dir=real.parent, prefix=f".{real.name}.")
            try:
                with os.fdopen(fd, "wb") as f:
                    f.write(data)
                os.chmod(tmp, mode)
                self.sysm.chown(Path(tmp), uid, gid)
                os.replace(tmp, real)
            except BaseException:
                with contextlib.suppress(OSError):
                    os.unlink(tmp)
                raise
        if status != "unchanged":
            self.changed.add(dst)
        return status


def _version(sysm: System, binary: Path, name: str) -> "tuple[int, int, int] | None":
    """``<binary> --version`` -> (major, minor, patch), only if it names itself ``name``
    (``Firecracker v1.17.0`` / ``Jailer v1.17.0``): swapping the two must not pass."""
    try:
        proc = sysm.run([str(binary), "--version"], check=False)
    except OSError:
        return None
    m = re.search(rf"\b{name}\s+v?(\d+)\.(\d+)\.(\d+)",
                  (proc.stdout or "") + (proc.stderr or ""), re.I)
    return (int(m.group(1)), int(m.group(2)), int(m.group(3))) if m else None


def _find_tool(sysm: System, default: str, alts: "tuple[str, ...]") -> "str | None":
    for cand in (default, *alts):
        if sysm.p(cand).exists():
            return cand
    return None


def _memory_default(sysm: System) -> str:
    try:
        for line in sysm.p("/proc/meminfo").read_text().splitlines():
            if line.startswith("MemTotal:"):
                kib = int(line.split()[1])
                return f"{max(1, kib * 3 // 4 // (1 << 20))}G"
    except (OSError, ValueError, IndexError):
        pass
    return "16G"


def _check_root_owned_ancestors(sysm: System, path: str) -> None:
    """The helper refuses a chroot base a non-root user could swap out from above."""
    for anc in [Path(path), *Path(path).parents]:
        real = sysm.p(anc)
        if not real.exists():
            continue
        st = os.lstat(real)
        if sysm.owner(real)[0] != 0 or (stat.S_IMODE(st.st_mode) & 0o022 and
                                         not st.st_mode & stat.S_ISVTX):
            raise InstallError(
                f"--chroot-base {path}: {anc} must be root-owned and not group/other-writable "
                f"(the helper refuses a chroot base under it); pick a root-owned location, or "
                f"--chroot-tmpfs SIZE for a RAM-backed one")


def _preflight(opts: InstallOptions, lay: Layout, sysm: System, r: _Run) -> "dict[str, Any]":
    """Read-only host checks. Returns what the rest of the install needs."""
    problems: "list[str]" = []
    found: "dict[str, Any]" = {"tools": {}}
    if not sysm.p("/sys/fs/cgroup/cgroup.controllers").exists():
        problems.append("cgroup v2 (unified hierarchy) is required: /sys/fs/cgroup is not cgroup2")
    aa_file = sysm.p("/sys/module/apparmor/parameters/enabled")
    aa_on = aa_file.exists() and aa_file.read_text().strip().upper().startswith("Y")
    found["apparmor"] = aa_on
    if opts.apparmor == "require" and not aa_on:
        problems.append("AppArmor is not enabled on this kernel; every microVM gets its own "
                        "AppArmor profile when it is. Enable it, or pass --apparmor auto to run "
                        "without per-jail profiles (weaker; see docs/HOST-PREP.md)")
    if not sysm.p("/dev/kvm").exists():
        problems.append("/dev/kvm is missing (KVM is required for Firecracker)")
    needed = ["--setpriv", "--ip", "--mkfs"]
    if opts.apparmor != "off":
        needed.append("--apparmor-parser")
    if opts.uplinks:
        needed.append("--sysctl")
    for flag in needed:
        default, alts = _TOOLS[flag]
        got = _find_tool(sysm, default, alts)
        if got is None:
            problems.append(f"{Path(default).name} not found ({default}); install it "
                            f"(util-linux / iproute2 / e2fsprogs / apparmor)")
        elif got != default:
            found["tools"][flag] = got
    py = sysm.p(opts.python)
    if not py.exists():
        problems.append(f"{opts.python} not found (the helper is a stdlib-only python3 script); "
                        "pass --python")
    else:
        proc = sysm.run([str(py), "-I", "-c",
                         "import sys; print('%d.%d' % sys.version_info[:2])"], check=False)
        try:
            pv = tuple(int(x) for x in proc.stdout.strip().split("."))
        except ValueError:
            pv = ()
        if pv < MIN_PYTHON:
            problems.append(f"{opts.python} is {proc.stdout.strip() or 'unusable'}; the helper "
                            f"needs Python >= {'.'.join(map(str, MIN_PYTHON))}")
    # binaries: given paths, else the copies a previous run installed
    for name, given in (("firecracker", opts.firecracker), ("jailer", opts.jailer)):
        src = given if given is not None else sysm.p(f"{lay.libexec}/{name}")
        if given is None and not src.exists():
            problems.append(f"no {name} binary: pass --{name} PATH (the release binary, e.g. "
                            f"{name}-v1.17.0-x86_64 from {RELEASES_URL})")
            continue
        if not src.is_file():
            problems.append(f"--{name} {src}: not a file")
            continue
        ver = _version(sysm, src, name)
        if ver is None:
            problems.append(f"{src}: `--version` does not report a {name} version (is it the "
                            f"{name} binary?)")
        found[name] = (src, ver)
    fc, jl = found.get("firecracker"), found.get("jailer")
    if fc and fc[1] and fc[1] < MIN_FC_VERSION:
        problems.append(f"firecracker {'.'.join(map(str, fc[1]))} is too old: the jailed tier "
                        f"needs >= {'.'.join(map(str, MIN_FC_VERSION))} ({RELEASES_URL})")
    if fc and jl and fc[1] and jl[1] and fc[1] != jl[1]:
        problems.append(f"firecracker {'.'.join(map(str, fc[1]))} and jailer "
                        f"{'.'.join(map(str, jl[1]))} come from different releases")
    try:
        _check_root_owned_ancestors(sysm, lay.chroot_base)
    except InstallError as exc:
        problems.append(str(exc))
    if problems:
        raise InstallError("the host is not ready:\n" + "\n".join(f"  - {p}" for p in problems))
    return found


def _exec_start(opts: InstallOptions, lay: Layout, uid: str, gid: str, lo: int, hi: int,
                tools: "dict[str, str]") -> str:
    args = [opts.python, "-I", f"{lay.libexec}/fc_jail_helper.py",
            "--socket", lay.socket, "--socket-group", gid, "--allow-uid", uid,
            "--firecracker", f"{lay.libexec}/firecracker", "--jailer", f"{lay.libexec}/jailer",
            "--chroot-base", lay.chroot_base, "--uid-min", str(lo), "--uid-max", str(hi),
            "--apparmor", opts.apparmor, "--cgroup-parent", "auto"]
    for flag, path in sorted(tools.items()):
        args += [flag, path]
    if opts.max_jails is not None:
        args += ["--max-jails", str(opts.max_jails)]
    for spec in opts.uplinks:
        args += ["--uplink", spec]
    # one flag (and its value) per continuation line, for a unit a human can read
    lines, i = [shlex.join(args[:3])], 3
    while i < len(args):
        lines.append(shlex.join(args[i:i + 2]))
        i += 2
    return " \\\n    ".join(lines)


def install(opts: InstallOptions, sysm: System, out: TextIO) -> int:
    try:
        _validate(opts, sysm)
        if not opts.dry_run and not sysm.is_root():
            raise UsageError("install-jail-helper must run as root (sudo); --dry-run does not")
    except UsageError as exc:
        print(f"error: {exc}", file=out)
        return 2
    lay = Layout.build(opts.stack, str(opts.data_dir),
                       str(opts.chroot_base) if opts.chroot_base else None,
                       opts.chroot_tmpfs is not None)
    r = _Run(sysm, out, opts.dry_run)
    uninstall_cmd = f"sudo blastbox uninstall-jail-helper --stack {lay.stack}"
    r.say(f"blastbox install-jail-helper --stack {lay.stack}"
          + ("    (DRY RUN: nothing is changed; this is every file and command)"
             if opts.dry_run else ""))
    try:
        r.say("Checking the host:")
        found = _preflight(opts, lay, sysm, r)
        fc_src, fc_ver = found["firecracker"]
        jl_src, _ = found["jailer"]
        r.say(f"  ok  cgroup v2, /dev/kvm, firecracker {'.'.join(map(str, fc_ver))} + jailer, "
              f"AppArmor {'enabled' if found['apparmor'] else 'not enabled'}")

        r.say(f"The {USER} service account:")
        sysusers_text = _template("sysusers-blastbox.conf").template.encode()
        st = r.ensure_file(lay.sysusers, sysusers_text)
        ids = sysm.user(USER)
        if ids is None or st != "unchanged":
            r.cmd(["systemd-sysusers", lay.sysusers], "create the user if missing")
            ids = sysm.user(USER) if not opts.dry_run else ids
            if ids is None and not opts.dry_run:
                raise InstallError(f"systemd-sysusers did not create the {USER} user")
        if ids is not None and ids[0] == 0:
            raise InstallError(f"the {USER} user is uid 0; the helper refuses root clients")
        uid_s = str(ids[0]) if ids else f"<uid of {USER}>"
        gid_s = str(ids[1]) if ids else f"<gid of {USER}>"
        r.say(f"  {USER} = uid {uid_s}, gid {gid_s}")

        lo, hi, reserved = _pick_range(sysm, lay, opts.jail_uids)
        if ids is not None and lo <= ids[0] <= hi:
            raise InstallError(f"the {USER} uid {ids[0]} lies inside the jail range {lo}-{hi}")
        added = False
        if _subid_present(sysm, lo, hi):
            r.say(f"  jail uids {lo}-{hi}: reserved for {USER} in /etc/subuid + /etc/subgid")
        else:
            r.say(f"  jail uids {lo}-{hi}: {'re-' if reserved else ''}reserving for {USER}")
            r.cmd(["usermod", "--add-subuids", f"{lo}-{hi}", "--add-subgids", f"{lo}-{hi}",
                   USER], "one uid per live microVM; clear of every other range")
            added = True
        prev = _manifests(sysm).get(lay.stack, {})
        added = added or bool(prev.get("subids_added"))

        r.say("The helper and its binaries:")
        r.ensure_dir("/usr/local/libexec/blastbox-jail", mode=0o755)
        r.ensure_dir(lay.libexec, mode=0o755)
        from blastbox.host.runtime import fc_jail_helper

        helper_src = Path(fc_jail_helper.__file__)
        staged = {
            "fc_jail_helper.py": r.ensure_file(f"{lay.libexec}/fc_jail_helper.py",
                                               helper_src.read_bytes(), show=False,
                                               source=str(helper_src)),
            "firecracker": r.ensure_file(f"{lay.libexec}/firecracker", fc_src.read_bytes(),
                                         mode=0o755, show=False, source=str(fc_src)),
            "jailer": r.ensure_file(f"{lay.libexec}/jailer", jl_src.read_bytes(), mode=0o755,
                                    show=False, source=str(jl_src)),
        }

        r.say("The jail chroot base:")
        mount_status = "unchanged"
        r.ensure_dir(lay.chroot_base, mode=0o700)
        if lay.mount_unit and lay.mount_name:
            mount_text = _template("chroot-tmpfs.mount.in").substitute(
                stack=lay.stack, uninstall=uninstall_cmd, service=lay.unit_name,
                chroot_base=lay.chroot_base, size=opts.chroot_tmpfs)
            mount_status = r.ensure_file(lay.mount_unit, mount_text.encode())

        r.say("The systemd unit:")
        unit_text = _template("blastbox-fc-jail-helper.service.in").substitute(
            stack=lay.stack, uninstall=uninstall_cmd, user=USER, uid=uid_s, gid=gid_s,
            socket_dir=lay.socket_dir, uid_min=lo, uid_max=hi, chroot_base=lay.chroot_base,
            after_mount=f" {lay.mount_name}\nRequires={lay.mount_name}" if lay.mount_name else "",
            exec_start=_exec_start(opts, lay, uid_s, gid_s, lo, hi, found["tools"]),
            memory_max=opts.memory_max or _memory_default(sysm))
        unit_status = r.ensure_file(lay.unit, unit_text.encode())

        r.say("The dispatcher's side:")
        if ids is not None:
            r.ensure_dir(lay.data_dir, mode=0o750, uid=ids[0], gid=ids[1], keep_mode=True,
                         label=f"  owned by {USER}")
        else:
            r.say(f"  [create/fix] dir  {lay.data_dir}  (owned by {USER})")
        env_text = (
            f"# written by `blastbox install-jail-helper --stack {lay.stack}`; re-run it to "
            f"refresh.\n# Compose: `docker compose --env-file {lay.env_file} ...`, then\n"
            "#   user: \"${BLASTBOX_UID}:${BLASTBOX_GID}\"\n"
            f"#   volumes: [\"{lay.socket_dir}:{lay.socket_dir}\"]\n"
            f"BLASTBOX_UID={uid_s}\nBLASTBOX_GID={gid_s}\nBLASTBOX_FC_JAILER=on\n"
            f"BLASTBOX_FC_JAIL_SOCKET={lay.socket}\nBLASTBOX_FC_JAIL_DIR={lay.socket_dir}\n")
        r.ensure_file(lay.env_file, env_text.encode())

        files_changed = any(s != "unchanged" for s in staged.values()) or \
            unit_status != "unchanged" or mount_status != "unchanged"
        units_changed = unit_status != "unchanged" or mount_status != "unchanged"

        r.say("Starting it:")
        if units_changed:
            r.cmd(["systemctl", "daemon-reload"])
        # read-only probes: they run in a dry run too, so it shows what a real run would do
        active = sysm.run(["systemctl", "is-active", "--quiet", lay.unit_name],
                              check=False).returncode == 0
        pending = bool(prev.get("restart_pending")) and active
        if not active:
            names = ([lay.mount_name] if lay.mount_name else []) + [lay.unit_name]
            r.cmd(["systemctl", "enable", "--now", *names])
            pending = False
        else:
            enabled = sysm.run(["systemctl", "is-enabled", "--quiet", lay.unit_name],
                               check=False).returncode == 0
            if not enabled:
                r.cmd(["systemctl", "enable", lay.unit_name])
            if files_changed or pending:
                if opts.restart:
                    r.cmd(["systemctl", "restart", lay.unit_name],
                          "kills every live microVM of this stack; dispatchers rebuild")
                    pending = False
                else:
                    pending = True
                    r.say(f"  ! {lay.unit_name} is running the previous version. Restarting it "
                          "kills every live microVM of this stack (dispatchers rebuild their "
                          "warm pools); when that is acceptable, re-run with --restart.")
            else:
                r.say(f"  [unchanged] {lay.unit_name} is running")

        r.say("Recording it (for re-runs and uninstall-jail-helper):")
        manifest = {
            "stack": lay.stack, "user": USER, "unit": lay.unit, "unit_name": lay.unit_name,
            "mount_unit": lay.mount_unit, "mount_name": lay.mount_name,
            "libexec": lay.libexec, "socket": lay.socket, "socket_dir": lay.socket_dir,
            "chroot_base": lay.chroot_base, "data_dir": lay.data_dir, "env_file": lay.env_file,
            "uid_range": [lo, hi], "subids_added": added, "restart_pending": pending,
            "sysusers": lay.sysusers,
        }
        r.ensure_dir("/etc/blastbox", mode=0o755)
        r.ensure_dir("/etc/blastbox/jail-helpers", mode=0o755)
        r.ensure_file(lay.manifest, (json.dumps(manifest, indent=2, sort_keys=True) + "\n")
                      .encode(), show=opts.dry_run)

        r.say("Validating:")
        if opts.dry_run:
            r.say(f"  (would check: {lay.unit_name} active, {lay.socket} listening in "
                  f"root:{gid_s} 0750, and `hello` answered as uid {uid_s})")
        else:
            assert ids is not None
            _validate_running(sysm, r, lay, ids, opts.apparmor)
    except InstallError as exc:
        print(f"error: {exc}", file=out)
        if not opts.dry_run:
            print(f"Logs: journalctl -u {lay.unit_name} -n 50 --no-pager\n"
                  f"Undo what was done: {uninstall_cmd}", file=out)
        return 1

    r.say("")
    r.say("Done." if not opts.dry_run else "Dry run complete: nothing was changed.")
    r.say(f"In each Firecracker dispatcher service of the {lay.stack} compose file:")
    r.say(f"    user: \"{uid_s}:{gid_s}\"        # = ${{BLASTBOX_UID}}:${{BLASTBOX_GID}} "
          f"from {lay.env_file}")
    r.say("    environment:")
    r.say("      BLASTBOX_FC_JAILER: \"on\"")
    r.say(f"      BLASTBOX_FC_JAIL_SOCKET: {lay.socket}")
    r.say("    volumes:")
    r.say(f"      - {lay.socket_dir}:{lay.socket_dir}")
    r.say(f"    (its data directory is {lay.data_dir}, owned by {USER})")
    r.say(f"Undo: {uninstall_cmd}")
    return 0


def _validate_running(sysm: System, r: _Run, lay: Layout, ids: "tuple[int, int]",
                      apparmor: str) -> None:
    sock = sysm.p(lay.socket)
    for _ in range(40):
        if sysm.is_socket(sock):
            break
        sysm.sleep(0.5)
    else:
        raise InstallError(f"{lay.socket} is not listening after 20 s")
    sock_dir = sysm.p(lay.socket_dir)
    owner, mode = sysm.owner(sock_dir), stat.S_IMODE(os.lstat(sock_dir).st_mode)
    if owner != (0, ids[1]) or mode != 0o750:
        raise InstallError(f"{lay.socket_dir} is {owner[0]}:{owner[1]} {mode:04o}; the client "
                           f"needs root:{ids[1]} 0750")
    r.say(f"  ok  {lay.unit_name} active; {lay.socket} listening (dir root:{ids[1]} 0750)")
    reply = sysm.hello(ids[0], ids[1], lay.socket)
    aa = reply.get("apparmor")
    if apparmor == "require" and not aa:
        raise InstallError("the helper reports AppArmor off although --apparmor require")
    r.say(f"  ok  hello as {USER} (uid {ids[0]}): firecracker {reply.get('firecracker')}, "
          f"per-jail apparmor={'on' if aa else 'off'}")


# ----------------------------------------------------------------------------- uninstall
_REMOVABLE = {
    "libexec": re.compile(r"/usr/local/libexec/blastbox-jail/[a-z0-9][a-z0-9-]{0,30}"),
    "socket_dir": re.compile(r"/run/blastbox-fc-jail-[a-z0-9][a-z0-9-]{0,30}"),
    "unit": re.compile(r"/etc/systemd/system/blastbox-fc-jail-helper-[a-z0-9-]+\.service"),
    "mount_unit": re.compile(r"/etc/systemd/system/[A-Za-z0-9\\_.:-]+\.mount"),
}


def uninstall(stack: str, sysm: System, out: TextIO, *, dry_run: bool = False) -> int:
    if not _STACK_RE.fullmatch(stack):
        print(f"error: --stack {stack!r}: use 1-31 of [a-z0-9-]", file=out)
        return 2
    rec = f"/etc/blastbox/jail-helpers/{stack}.json"
    try:
        m = json.loads(sysm.p(rec).read_text())
        if not isinstance(m, dict):
            raise ValueError("not an object")
    except (OSError, ValueError) as exc:
        print(f"error: no install record for stack {stack!r} ({rec}: {exc}); nothing changed. "
              "A helper installed by hand is removed by hand (docs/HOST-PREP.md).", file=out)
        return 1
    if not dry_run and not sysm.is_root():
        print("error: uninstall-jail-helper must run as root (sudo); --dry-run does not",
              file=out)
        return 2
    for key, pat in _REMOVABLE.items():
        val = m.get(key)
        if val is not None and not (isinstance(val, str) and pat.fullmatch(val)):
            print(f"error: {rec}: {key}={val!r} is not a path this installer creates; "
                  "refusing to remove it", file=out)
            return 1
    cb = m.get("chroot_base")
    if not isinstance(cb, str) or not _SAFE_PATH_RE.fullmatch(cb) or cb in _SYSTEM_DIRS or \
            os.path.normpath(cb) != cb:
        print(f"error: {rec}: chroot_base={cb!r} is not removable", file=out)
        return 1
    r = _Run(sysm, out, dry_run)
    r.say(f"blastbox uninstall-jail-helper --stack {stack}"
          + ("    (DRY RUN: nothing is changed)" if dry_run else ""))

    def remove(path: "str | None", kind: str) -> None:
        if not path:
            return
        real = sysm.p(path)
        if not real.exists() and not real.is_symlink():
            r.say(f"  [absent] {kind} {path}")
            return
        r.say(f"  [{'would remove' if dry_run else 'remove'}] {kind} {path}")
        if not dry_run:
            if real.is_dir() and not real.is_symlink():
                shutil.rmtree(real)
            else:
                real.unlink()

    try:
        names = [n for n in (m.get("unit_name"), m.get("mount_name")) if isinstance(n, str)]
        r.cmd(["systemctl", "disable", "--now", *names],
              "stops the helper: kills every live microVM of this stack")
        remove(m.get("unit"), "file")
        remove(m.get("mount_unit"), "file")
        r.cmd(["systemctl", "daemon-reload"])
        remove(m.get("libexec"), "dir ")
        parent = sysm.p("/usr/local/libexec/blastbox-jail")
        if not dry_run and parent.is_dir() and not any(parent.iterdir()):
            parent.rmdir()
        remove(cb, "dir ")
        remove(m.get("socket_dir"), "dir ")
        env = m.get("env_file")
        if isinstance(env, str) and env.endswith("/blastbox-jail.env"):
            remove(env, "file")
        rng = m.get("uid_range")
        if m.get("subids_added") and isinstance(rng, list) and len(rng) == 2:
            span = f"{int(rng[0])}-{int(rng[1])}"
            r.cmd(["usermod", "--del-subuids", span, "--del-subgids", span, USER],
                  "release the jail uid range")
        remove(rec, "file")
    except InstallError as exc:
        print(f"error: {exc}", file=out)
        return 1
    r.say("")
    r.say(f"Kept: the {USER} user ({m.get('sysusers', '/etc/sysusers.d/blastbox.conf')}) and "
          f"the data directory {m.get('data_dir')} -- other stacks or their results may use "
          f"them. When nothing does: sudo userdel {USER} && sudo rm "
          f"{m.get('sysusers', '/etc/sysusers.d/blastbox.conf')}")
    return 0


# ----------------------------------------------------------------------------- CLI
def _install_cmd(args: argparse.Namespace) -> int:
    opts = InstallOptions(
        stack=args.stack, data_dir=Path(args.data_dir),
        firecracker=Path(args.firecracker) if args.firecracker else None,
        jailer=Path(args.jailer) if args.jailer else None,
        chroot_base=Path(args.chroot_base) if args.chroot_base else None,
        chroot_tmpfs=args.chroot_tmpfs, python=args.python, apparmor=args.apparmor,
        memory_max=args.memory_max, max_jails=args.max_jails, jail_uids=args.jail_uids,
        uplinks=list(args.uplink or []), restart=args.restart, dry_run=args.dry_run)
    return install(opts, System(), sys.stdout)


def _uninstall_cmd(args: argparse.Namespace) -> int:
    return uninstall(args.stack, System(), sys.stdout, dry_run=args.dry_run)


def add_parser(sub: "argparse._SubParsersAction[argparse.ArgumentParser]") -> None:
    pi = sub.add_parser(
        "install-jail-helper",
        help="install (or update) the root Firecracker jail helper for one stack",
        description="Creates the blastbox user, reserves a jail uid range in /etc/subuid, "
                    "installs the helper + firecracker/jailer and a systemd unit, starts it and "
                    "checks it answers as the blastbox user. Prints every file and command; "
                    "--dry-run shows them without changing anything. Idempotent.")
    pi.add_argument("--stack", required=True, help="stack name ([a-z0-9-]); one helper per stack")
    pi.add_argument("--data-dir", required=True,
                    help="the dispatcher's data directory (created/chowned to blastbox; the "
                         "compose env file blastbox-jail.env is written here)")
    pi.add_argument("--firecracker", help="firecracker release binary (default: the copy a "
                                          "previous run installed)")
    pi.add_argument("--jailer", help="jailer binary from the same release")
    pi.add_argument("--chroot-base", help="root-owned jail chroot base "
                                          "(default /srv/blastbox-fc-jail-<stack>)")
    pi.add_argument("--chroot-tmpfs", metavar="SIZE",
                    help="mount the chroot base as a tmpfs of SIZE (e.g. 40g): snapshots in RAM")
    pi.add_argument("--memory-max", help="MemoryMax for every microVM of this stack together "
                                         "(default: 75%% of RAM)")
    pi.add_argument("--max-jails", type=int, help="helper --max-jails (default: the helper's)")
    pi.add_argument("--jail-uids", type=int, default=1000,
                    help="size of the jail uid range to reserve (default 1000)")
    pi.add_argument("--apparmor", choices=("require", "auto", "off"), default="require",
                    help="per-jail AppArmor profiles (default require)")
    pi.add_argument("--python", default="/usr/bin/python3", help="python3 that runs the helper")
    pi.add_argument("--uplink", action="append", metavar="SPEC",
                    help="networked uplink, passed to the helper verbatim (repeatable)")
    pi.add_argument("--restart", action="store_true",
                    help="restart a running helper whose files changed (kills its microVMs)")
    pi.add_argument("--dry-run", action="store_true",
                    help="print every file and command; change nothing")
    pi.set_defaults(func=_install_cmd)

    pu = sub.add_parser("uninstall-jail-helper",
                        help="remove what install-jail-helper installed for one stack")
    pu.add_argument("--stack", required=True)
    pu.add_argument("--dry-run", action="store_true", help="print what would be removed")
    pu.set_defaults(func=_uninstall_cmd)
