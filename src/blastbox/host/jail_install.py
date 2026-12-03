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
  (owned by ``blastbox``) and ``/etc/blastbox/jail-helpers/<stack>.env`` (root-owned, never in
  a directory the dispatcher can write) with the values compose needs.
* a record of all of it in ``/etc/blastbox/jail-helpers/<stack>.json`` for
  ``uninstall-jail-helper``.

It then validates: the unit is active, the socket is listening in a directory the client can
reach, and the helper answers ``hello`` *as the blastbox user* (the uid the dispatcher will use),
reporting its firecracker version and AppArmor state.

Idempotent: a re-run that changes nothing does nothing (no restart). A re-run that would change
the helper, a binary or the unit under a RUNNING unit only shows the change ("held") and applies
nothing -- the running helper execs its binaries on every spawn, and a restart kills every
microVM -- unless ``--restart`` is given. ``--dry-run`` changes nothing and needs no root.
"""
from __future__ import annotations

import argparse
import collections
import contextlib
import dataclasses
import fcntl
import grp
import hashlib
import io
import json
import os
import pwd
import re
import select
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
from typing import Any, Iterator, TextIO

USER = "blastbox"
MIN_FC_VERSION = (1, 15, 1)
MIN_PYTHON = (3, 9)
RANGE_FLOOR = 200000
RANGE_ALIGN = 1000
_STACK_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,30}")
_SAFE_PATH_RE = re.compile(r"/[A-Za-z0-9/_.-]*")
_MEM_RE = re.compile(r"(\d+[KMGT]?|infinity)")
_SIZE_RE = re.compile(r"\d+[kmgKMG%]?")
#: where any jail helper unit may live (hand-built ones included)
_UNIT_DIRS = ("/etc/systemd/system.control", "/run/systemd/system.control",
              "/run/systemd/transient", "/run/systemd/generator.early", "/etc/systemd/system",
              "/etc/systemd/system.attached", "/run/systemd/system",
              "/run/systemd/system.attached", "/run/systemd/generator",
              "/usr/local/lib/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system",
              "/run/systemd/generator.late")
_EXEC_START_RE = re.compile(r"ExecStart\s*=")
#: every path a helper execs as root (besides its interpreter and script)
_ROOT_EXEC_FLAGS = ("--firecracker", "--jailer", "--setpriv", "--ip", "--mkfs",
                    "--apparmor-parser", "--sysctl")


def _uplink_netns(spec: str) -> str:
    """The gateway netns path of an ``--uplink NAME=/run/netns/NS[,k=v...]`` spec."""
    return spec.partition("=")[2].split(",")[0].strip()
#: the helper's own defaults, which a unit that omits the flag runs with
_HELPER_DEFAULTS = {"--uid-min": "200000", "--uid-max": "200999",
                    "--chroot-base": "/srv/blastbox-fc-jail",
                    "--socket": "/run/blastbox-fc-jail/helper.sock"}
#: a data dir or chroot base under one of these is refused outright (root's own trees)
_SYSTEM_PREFIXES = ("/etc", "/usr", "/boot", "/proc", "/sys", "/dev", "/run", "/bin", "/sbin",
                    "/lib", "/lib32", "/lib64", "/libx32", "/root", "/var/lib/systemd")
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

    def fchown(self, fd: int, uid: int, gid: int) -> None:
        os.fchown(fd, uid, gid)

    def fd_owner(self, fd: int) -> int:
        return os.fstat(fd).st_uid

    def user(self, name: str) -> "tuple[int, int] | None":
        try:
            pw = pwd.getpwnam(name)
        except KeyError:
            return None
        return pw.pw_uid, pw.pw_gid

    def home_dirs(self) -> "set[str]":
        return {p.pw_dir.rstrip("/") or "/" for p in pwd.getpwall() if p.pw_dir}

    def run(self, argv: "list[str]", *, check: bool = True,
            pass_fds: "tuple[int, ...]" = ()) -> "subprocess.CompletedProcess[str]":
        return subprocess.run(argv, capture_output=True, text=True, timeout=120, check=check,
                              pass_fds=pass_fds)

    def is_socket(self, path: Path) -> bool:
        try:
            return stat.S_ISSOCK(os.stat(path).st_mode)
        except OSError:
            return False

    def sleep(self, seconds: float) -> None:
        time.sleep(seconds)

    def id_taken(self, n: int) -> bool:
        """Is ``n`` a uid or gid any account source (files, LDAP, SSSD...) knows?"""
        try:
            pwd.getpwuid(n)
            return True
        except KeyError:
            pass
        try:
            grp.getgrgid(n)
            return True
        except KeyError:
            return False

    @contextlib.contextmanager
    def lock(self, path: Path) -> Iterator[None]:
        """Serialize installers: range selection + usermod must not interleave."""
        fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            os.close(fd)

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
        chunks: "list[bytes]" = []
        deadline = time.monotonic() + 90.0
        try:
            while True:
                left = deadline - time.monotonic()
                if left <= 0 or not select.select([rfd], [], [], left)[0]:
                    with contextlib.suppress(OSError):
                        os.kill(pid, 9)
                    raise InstallError(f"hello as uid {uid}: no answer within 90 s")
                chunk = os.read(rfd, 1 << 16)
                if not chunk:
                    break
                chunks.append(chunk)
        finally:
            os.close(rfd)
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
    #: None = keep what the install record has (or the default on a first install)
    python: "str | None" = None
    apparmor: "str | None" = None
    memory_max: "str | None" = None
    max_jails: "int | None" = None
    jail_uids: "int | None" = None
    uplinks: "list[str]" = field(default_factory=list)
    no_uplinks: bool = False
    restart: bool = False
    dry_run: bool = False

    @property
    def py(self) -> str:
        return self.python or "/usr/bin/python3"

    @property
    def aa(self) -> str:
        return self.apparmor or "require"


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
            data_dir=data_dir, env_file=f"/etc/blastbox/jail-helpers/{stack}.env",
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


def _under(path: str, roots: "tuple[str, ...]") -> bool:
    """``path`` equals or lies below one of ``roots``."""
    return any(path == r or path.startswith(r.rstrip("/") + "/") for r in roots)


def _template(name: str) -> Template:
    text = resources.files("blastbox.host").joinpath("templates", "jail-helper", name).read_text()
    return Template(text)


def _validate(opts: InstallOptions, sysm: System) -> None:
    if not _STACK_RE.fullmatch(opts.stack):
        raise UsageError(f"--stack {opts.stack!r}: use 1-31 of [a-z0-9-], starting alphanumeric")
    data = str(opts.data_dir)
    if data.startswith("//") or str(opts.chroot_base or "").startswith("//"):
        raise UsageError("--data-dir/--chroot-base: a path starting with // is not accepted")
    if not opts.data_dir.is_absolute() or os.path.normpath(data) != data or not \
            _SAFE_PATH_RE.fullmatch(data):
        raise UsageError(f"--data-dir {data!r}: must be a normalized absolute path of "
                         "[A-Za-z0-9/_.-]")
    if data in _SYSTEM_DIRS or _under(data, _SYSTEM_PREFIXES) or data in sysm.home_dirs():
        raise UsageError(f"--data-dir {data}: refusing a system or home directory; give the "
                         "stack its own directory (it is chowned to the blastbox user)")
    cb = str(opts.chroot_base or f"/srv/blastbox-fc-jail-{opts.stack}")
    if not _SAFE_PATH_RE.fullmatch(cb) or os.path.normpath(cb) != cb or cb in _SYSTEM_DIRS or \
            _under(cb, _SYSTEM_PREFIXES):
        raise UsageError(f"--chroot-base {cb!r}: must be a normalized absolute path of "
                         "[A-Za-z0-9/_.-], not a system directory")
    if _under(data, (cb,)) or _under(cb, (data,)):
        raise UsageError(f"--data-dir {data} and --chroot-base {cb} must not contain each other "
                         "(the chroot base is the helper's, and uninstall removes it)")
    if opts.chroot_tmpfs is not None and not _SIZE_RE.fullmatch(opts.chroot_tmpfs):
        raise UsageError(f"--chroot-tmpfs {opts.chroot_tmpfs!r}: a tmpfs size such as 40g")
    if opts.memory_max is not None and not _MEM_RE.fullmatch(opts.memory_max):
        raise UsageError(f"--memory-max {opts.memory_max!r}: a systemd size such as 48G")
    if opts.apparmor not in (None, "require", "auto", "off"):
        raise UsageError("--apparmor must be require, auto or off")
    if opts.no_uplinks and opts.uplinks:
        raise UsageError("--no-uplinks and --uplink contradict each other: give one")
    if opts.jail_uids is not None and not 16 <= opts.jail_uids <= 65536:
        raise UsageError("--jail-uids must be 16..65536")
    if opts.python is not None and not opts.python.startswith("/"):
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


def _logical_lines(text: str) -> "list[str]":
    """systemd's view of a unit file: backslash continuations joined, comment lines (also those
    inside a continuation) dropped."""
    out: "list[str]" = []
    cur: "str | None" = None
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith(("#", ";")):
            continue
        if cur is not None:
            line = cur + " " + line
        if line.endswith("\\"):
            cur = line[:-1]
            continue
        cur = None
        out.append(line)
    if cur is not None:
        out.append(cur)
    return out


def _helper_units(sysm: System, skip: str) -> "list[dict[str, str]]":
    """Every OTHER jail helper's settings, from any unit that runs fc_jail_helper.py -- installed
    by us or by hand, under any name, with its drop-ins (``systemctl edit``) applied the way
    systemd applies them (an empty ``ExecStart=`` resets). A flag the unit omits takes the
    helper's default (a hand-built unit without --uid-min runs on 200000-200999). A value this
    cannot read (``$VAR``, a specifier) fails closed: guessing would hand out a range or a
    chroot base that helper already uses."""
    found = []
    seen: "set[str]" = set()
    for d in _UNIT_DIRS:
        root = sysm.p(d)
        if not root.is_dir():
            continue
        for f in sorted(root.glob("*.service")):
            if f.name == skip or f.name in seen:
                continue
            seen.add(f.name)          # the first directory in systemd's search order wins
            # drop-ins: one per file NAME (the earliest directory masks the rest), applied in
            # lexicographic name order whatever directory each comes from
            # (also the dash-prefix ones, e.g. blastbox-fc-.service.d, and service.d for all)
            dropins: "dict[str, Path]" = {}
            stem = f.name[:-len(".service")]
            pieces = stem.split("-")
            names = [f"{f.name}.d"] + [f"{'-'.join(pieces[:i])}-.service.d"
                                       for i in range(len(pieces) - 1, 0, -1)] + ["service.d"]
            for dname in names:
                for dd in _UNIT_DIRS:
                    ddir = sysm.p(dd) / dname
                    if ddir.is_dir():
                        for conf in ddir.glob("*.conf"):
                            dropins.setdefault(conf.name, conf)
            execs: "list[str]" = []
            for conf in [f] + [dropins[n] for n in sorted(dropins)]:
                try:
                    text = conf.read_text(errors="replace")
                except OSError:
                    continue
                for line in _logical_lines(text):
                    m = _EXEC_START_RE.match(line)
                    if m:
                        val = line[m.end():].strip()
                        execs = [] if not val else execs + [val]
            for val in execs:
                if "fc_jail_helper" not in val:
                    continue
                if "$" in val or "%" in val:
                    raise InstallError(f"{f}: its ExecStart uses a variable or specifier; this "
                                       "install cannot tell which jail uids, chroot base and "
                                       "socket that helper uses. Give it literal flags.")
                try:
                    toks = shlex.split(val)
                except ValueError:
                    toks = val.split()
                toks = [t.lstrip("@-:+!") if i == 0 else t for i, t in enumerate(toks)]
                # a shell wrapper (sh -c 'exec python3 .../fc_jail_helper.py --uid-min ...')
                # carries the real command line in one token: open it up
                flat: "list[str]" = []
                for t in toks:
                    if any(c.isspace() for c in t):
                        try:
                            flat += shlex.split(t)
                        except ValueError:
                            flat += t.split()
                    else:
                        flat.append(t)
                toks = flat
                vals = dict(_HELPER_DEFAULTS, **{k: "" for k in _ROOT_EXEC_FLAGS})
                vals["interp"] = toks[0] if toks else ""
                vals["script"] = next((t for t in toks if "fc_jail_helper" in t), "")
                netns = []
                for i, tok in enumerate(toks):
                    key, eq, v = tok.partition("=")
                    if key == "--uplink":
                        spec = v if eq else (toks[i + 1] if i + 1 < len(toks) else "")
                        netns.append(_uplink_netns(spec))
                    elif key in vals:
                        if eq:
                            vals[key] = v
                        elif i + 1 < len(toks):
                            vals[key] = toks[i + 1]
                bad = [k for k in ("--uid-min", "--uid-max") if not vals[k].isdigit()] + \
                    [k for k in ("--chroot-base", "--socket")
                     if not _SAFE_PATH_RE.fullmatch(vals[k])]
                if bad:
                    raise InstallError(f"{f}: cannot read {', '.join(bad)} of that jail helper "
                                       "(a variable or specifier?); give it literal values so "
                                       "this install can stay clear of them")
                vals["netns"] = "\n".join(n for n in netns if n)
                vals["unit"] = str(f)
                found.append(vals)
    return found


def _unit_ranges(units: "list[dict[str, str]]") -> "list[tuple[int, int]]":
    return [(int(u["--uid-min"]), int(u["--uid-max"])) for u in units]


def _pick_range(sysm: System, lay: Layout, size: int, units: "list[dict[str, str]]",
                prev: "dict[str, Any]") -> "tuple[int, int, bool]":
    """(lo, hi, already_reserved) for this stack's jails."""
    manifests = _manifests(sysm)
    subuid = _read_ranges(sysm.p("/etc/subuid"))
    subgid = _read_ranges(sysm.p("/etc/subgid"))
    if isinstance(prev.get("uid_range"), list) and len(prev["uid_range"]) == 2:
        lo, hi = (int(x) for x in prev["uid_range"])
        # the range is fixed once installed -- but something added since may now collide
        collide = [f"{n}:{a}-{b}" for n, a, b in subuid + subgid
                 if (n, a, b) != (USER, lo, hi) and a <= hi and lo <= b] + \
            [f"{a}-{b} ({u['unit']})" for u in units
             for a, b in [(int(u["--uid-min"]), int(u["--uid-max"]))] if a <= hi and lo <= b] + \
            [f"stack {s}" for s, m in manifests.items() if s != lay.stack and
             isinstance(m.get("uid_range"), list) and int(m["uid_range"][0]) <= hi and
             lo <= int(m["uid_range"][1])]
        collide += [f"account/group id {n}" for n in range(lo, hi + 1) if sysm.id_taken(n)][:3]
        if collide:
            raise InstallError(f"this stack's jail uids {lo}-{hi} now overlap "
                               f"{', '.join(collide)}; move that range, or uninstall and install "
                               "this stack again for a fresh one")
        return lo, hi, True
    claimed = {tuple(m["uid_range"]) for s, m in manifests.items()
               if s != lay.stack and isinstance(m.get("uid_range"), list)}
    unit_ranges = _unit_ranges(units)

    def free_of_accounts(lo: int, hi: int) -> bool:
        return not any(sysm.id_taken(n) for n in range(lo, hi + 1))

    # An unclaimed blastbox entry present in BOTH files (a reservation made by hand, or left by a
    # record that was lost) is reused rather than reserving a second one.
    gid_entries = {(lo, hi) for name, lo, hi in subgid if name == USER}
    for name, lo, hi in subuid:
        others = [(a, b) for n, a, b in subuid + subgid if (n, a, b) != (USER, lo, hi)]
        if name == USER and (lo, hi) in gid_entries and (lo, hi) not in claimed and \
                hi - lo + 1 == size and not any(lo <= b and a <= hi for a, b in unit_ranges) \
                and not any(lo <= b and a <= hi for a, b in others) \
                and free_of_accounts(lo, hi):
            return lo, hi, True
    taken = [(lo, hi) for _, lo, hi in subuid + subgid] + unit_ranges + \
        [(int(a), int(b)) for a, b in claimed]
    lo = RANGE_FLOOR
    while lo + size - 1 < 2**31 - 2:
        hi = lo + size - 1
        clash = [b for a, b in taken if a <= hi and lo <= b]
        if not clash:
            if free_of_accounts(lo, hi):
                return lo, hi, False
            clash = [hi]            # an account (LDAP/SSSD/local) lives in this block: skip it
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
            if not stat.S_ISREG(st.st_mode):
                raise InstallError(f"{path}: exists and is not a regular file")
            if path.read_bytes() != data:
                return "update"
        elif not stat.S_ISDIR(st.st_mode):
            raise InstallError(f"{path}: exists and is not a directory")
        if stat.S_IMODE(st.st_mode) != mode or self.sysm.owner(path) != (uid, gid):
            return "fix"
        return "unchanged"

    def _mkparents(self, dst: str) -> None:
        for parent in reversed(Path(dst).parents):
            rp = self.sysm.p(parent)
            if not rp.exists():
                rp.mkdir(mode=0o755)

    def _root_parent(self, dst: str) -> None:
        """Root writes a file only into a directory no one else can write: otherwise the owner
        could swap the temp file or the name for a symlink under us."""
        parent = self.sysm.p(Path(dst).parent)
        if parent.exists():
            st = os.lstat(parent)
            if not stat.S_ISDIR(st.st_mode) or self.sysm.owner(parent)[0] != 0 or \
                    stat.S_IMODE(st.st_mode) & 0o022:
                raise InstallError(f"{Path(dst).parent}: must be a root-owned directory that "
                                   "is not group/other-writable before root writes into it")

    def ensure_dir(self, dst: str, *, mode: int, uid: int = 0, gid: int = 0,
                   label: str = "", hold: bool = False) -> str:
        real = self.sysm.p(dst)
        status = self._status(real, mode=mode, uid=uid, gid=gid)
        self.say(f"  [{status}] dir  {dst}  ({mode:04o} {uid}:{gid}){label}")
        if status != "unchanged" and not (self.dry or hold):
            fd = self._open_dir(dst)
            try:
                os.fchmod(fd, mode)
                self.sysm.fchown(fd, uid, gid)
            finally:
                os.close(fd)
        if status != "unchanged":
            self.changed.add(dst)
        return status

    def _open_dir(self, dst: str) -> int:
        """Open (creating as needed, root 0700 for the last, 0755 above) ``dst`` component by
        component from the root, by descriptor. Symlinks are never left to the kernel: each one
        must be root's, in a directory that is root's alone, and its target is walked the same
        way, component by component -- so the owner of any directory on the path or on a link's
        target cannot swap in a link and turn root's chown onto another directory."""
        todo = collections.deque(part for part in dst.split("/") if part)
        walked: "list[str]" = []
        fd = os.open(self.sysm.root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        hops = 0
        try:
            while todo:
                name = todo.popleft()
                last = not todo
                if name == ".":
                    continue
                if name == "..":
                    if walked:
                        walked.pop()
                    nfd = os.open(self.sysm.root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
                    os.close(fd)
                    fd = nfd
                    todo.extendleft(reversed(walked))   # re-walk from the root, checked again
                    walked = []
                    continue
                here = "/" + "/".join([*walked, name])
                try:
                    st = os.stat(name, dir_fd=fd, follow_symlinks=False)
                except FileNotFoundError:
                    os.mkdir(name, 0o700 if last else 0o755, dir_fd=fd)
                    st = os.stat(name, dir_fd=fd, follow_symlinks=False)
                if stat.S_ISLNK(st.st_mode):
                    hops += 1
                    if last or hops > 40 or self.sysm.owner(self.sysm.p(here))[0] != 0 or \
                            self.sysm.fd_owner(fd) != 0 or os.fstat(fd).st_mode & 0o022:
                        raise InstallError(f"{here} is a symlink root does not control; "
                                           "refusing to follow it")
                    target = os.readlink(name, dir_fd=fd)
                    tparts = [x for x in target.split("/") if x]
                    if target.startswith("/"):
                        nfd = os.open(self.sysm.root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
                        os.close(fd)
                        fd = nfd
                        walked = []
                    todo.extendleft(reversed(tparts))
                    continue
                nfd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                              dir_fd=fd)
                os.close(fd)
                fd = nfd
                walked.append(name)
            return fd
        except BaseException:
            os.close(fd)
            raise

    def ensure_file(self, dst: str, data: bytes, *, mode: int = 0o644, uid: int = 0,
                    gid: int = 0, show: bool = True, source: str = "",
                    hold: bool = False, quiet: bool = False, hold_label: str = "held") -> str:
        real = self.sysm.p(dst)
        self._root_parent(dst)
        status = self._status(real, mode=mode, uid=uid, gid=gid, data=data)
        desc = f"sha256 {hashlib.sha256(data).hexdigest()[:16]}…" + (
            f" from {source}" if source else "")
        # same bytes, wrong mode/owner ("fix") mixes no versions: never held
        held = hold and status in ("create", "update")
        if not quiet:
            self.say(f"  [{status}{', ' + hold_label if held else ''}] file {dst}  ({mode:04o} "
                     f"{uid}:{gid}" + ("" if show else f", {desc}") + ")")
        if (self.dry or held) and show and status != "unchanged" and not quiet:
            for line in data.decode().splitlines():
                self.say(f"      | {line}")
        # a "fix" is rewritten too (same bytes, NEW inode): fchmod in place would leave a writer
        # who opened the file while it was writable holding a live fd to what root executes
        if status != "unchanged" and not self.dry and (status == "fix" or not held):
            self._mkparents(dst)
            fd, tmp = tempfile.mkstemp(dir=real.parent, prefix=f".{real.name}.")
            try:
                with os.fdopen(fd, "wb") as f:
                    f.write(data)
                    f.flush()
                    os.fchmod(f.fileno(), mode)
                    os.fsync(f.fileno())
                self.sysm.chown(Path(tmp), uid, gid)
                os.replace(tmp, real)
            except BaseException:
                with contextlib.suppress(OSError):
                    os.unlink(tmp)
                raise
        if status != "unchanged":
            self.changed.add(dst)
        return status


def _version(sysm: System, binary: Path, name: str,
             pass_fds: "tuple[int, ...]" = ()) -> "tuple[int, int, int] | None":
    """``<binary> --version`` -> (major, minor, patch), only if it names itself ``name``
    (``Firecracker v1.17.0`` / ``Jailer v1.17.0``): swapping the two must not pass."""
    try:
        argv = [str(binary.absolute()), "--version"]          # never a $PATH lookup
        proc = sysm.run(argv, check=False, pass_fds=pass_fds) if pass_fds else \
            sysm.run(argv, check=False)
    except (OSError, subprocess.SubprocessError):
        return None
    m = re.search(rf"\b{name}\s+v?(\d+)\.(\d+)\.(\d+)",
                  (proc.stdout or "") + (proc.stderr or ""), re.I)
    return (int(m.group(1)), int(m.group(2)), int(m.group(3))) if m else None


def _find_tool(sysm: System, default: str, alts: "tuple[str, ...]") -> "str | None":
    for cand in (default, *alts):
        if sysm.p(cand).exists():
            return cand
    return None


def _mem_total_bytes(sysm: System) -> int:
    with contextlib.suppress(OSError, ValueError, IndexError):
        for line in sysm.p("/proc/meminfo").read_text().splitlines():
            if line.startswith("MemTotal:"):
                return int(line.split()[1]) * 1024
    return 0


def _memory_default(sysm: System) -> str:
    try:
        for line in sysm.p("/proc/meminfo").read_text().splitlines():
            if line.startswith("MemTotal:"):
                kib = int(line.split()[1])
                return f"{max(1, kib * 3 // 4 // (1 << 20))}G"
    except (OSError, ValueError, IndexError):
        pass
    return "16G"


def _owned_chain(sysm: System, path: str) -> "str | None":
    """The first node the kernel would traverse to reach ``path`` that a non-root user owns or
    may write -- or None when every one is root's alone. Symlinks are expanded component by
    component (as path resolution does), so every directory holding an intermediate link, and
    every directory on each link's target, is checked -- not just the spelled path and its
    final realpath."""
    rootst = os.lstat(sysm.p("/"))
    if sysm.owner(sysm.p("/"))[0] != 0 or stat.S_IMODE(rootst.st_mode) & 0o022:
        return "/"
    todo = collections.deque(x for x in path.split("/") if x)
    walked: "list[str]" = []
    hops = 0
    while todo:
        name = todo.popleft()
        if name == ".":
            continue
        if name == "..":
            if walked:
                walked.pop()
            continue
        here = "/" + "/".join([*walked, name])
        real = sysm.p(here)
        if not real.exists() and not real.is_symlink():
            return None              # the rest does not exist yet: root will create it
        st = os.lstat(real)
        if sysm.owner(real)[0] != 0:
            return here
        if stat.S_ISLNK(st.st_mode):
            hops += 1
            if hops > 40:
                return f"{here} (too many symlinks)"
            target = os.readlink(real)
            if target.startswith("/"):
                walked = []
            todo.extendleft(reversed([x for x in target.split("/") if x]))
            continue
        if stat.S_IMODE(st.st_mode) & 0o022:      # sticky /tmp too: others plant names there
            return here
        walked.append(name)
    return None


def _resolve(sysm: System, path: str) -> "str | None":
    """``path`` as the kernel resolves it (symlinks, then '..'), relative to the (fake) root;
    None if it leaves that root."""
    resolved = os.path.realpath(sysm.p(path))
    root = os.path.realpath(sysm.root)
    if root == "/":
        return resolved
    if not (resolved == root or resolved.startswith(root + "/")):
        return None
    return os.path.normpath("/" + os.path.relpath(resolved, root))


def _check_root_owned_ancestors(sysm: System, path: str) -> None:
    """The helper refuses a chroot base a non-root user could swap out from above."""
    bad = _owned_chain(sysm, path)
    if bad:
        raise InstallError(
            f"--chroot-base {path}: {bad} must be root-owned and not group/other-writable "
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
    if opts.aa == "require" and not aa_on:
        problems.append("AppArmor is not enabled on this kernel; every microVM gets its own "
                        "AppArmor profile when it is. Enable it, or pass --apparmor auto to run "
                        "without per-jail profiles (weaker; see docs/HOST-PREP.md)")
    if not sysm.p("/dev/kvm").exists():
        problems.append("/dev/kvm is missing (KVM is required for Firecracker)")
    needed = ["--setpriv", "--ip", "--mkfs"]
    if opts.aa == "require" or (opts.aa == "auto" and aa_on):
        needed.append("--apparmor-parser")   # auto without AppArmor never loads a profile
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
    py = sysm.p(opts.py)
    py_bad = _owned_chain(sysm, opts.py) if py.exists() else None
    if py_bad:
        problems.append(f"--python {opts.py}: {py_bad} must be root-owned and not "
                        "group/other-writable (it runs the helper as root)")
    elif not py.exists():
        problems.append(f"{opts.py} not found (the helper is a stdlib-only python3 script); "
                        "pass --python")
    else:
        proc = sysm.run([str(py), "-I", "-c",
                         "import sys; print('%d.%d' % sys.version_info[:2])"], check=False)
        try:
            pv = tuple(int(x) for x in proc.stdout.strip().split("."))
        except ValueError:
            pv = ()
        if pv < MIN_PYTHON:
            problems.append(f"{opts.py} is {proc.stdout.strip() or 'unusable'}; the helper "
                            f"needs Python >= {'.'.join(map(str, MIN_PYTHON))}")
    # binaries: given paths, else the copies a previous run installed
    probe_dir = tempfile.mkdtemp(prefix="bb-probe-")
    try:
        _probe_binaries(opts, lay, sysm, problems, found, probe_dir)
    finally:
        shutil.rmtree(probe_dir, ignore_errors=True)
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
    lib_bad = _owned_chain(sysm, "/usr/local/libexec")
    if lib_bad:
        problems.append(f"{lib_bad} must be root-owned and not group/other-writable: root runs "
                        "the helper from /usr/local/libexec/blastbox-jail")
    if problems:
        raise InstallError("the host is not ready:\n" + "\n".join(f"  - {p}" for p in problems))
    return found


def _probe_bytes(sysm: System, data: bytes, name: str,
                 probe_dir: str) -> "tuple[int, int, int] | None":
    """Run ``--version`` on exactly ``data``: from an anonymous memfd (no filesystem, so a
    noexec /tmp does not matter), else from a private temp copy."""
    if hasattr(os, "memfd_create"):
        fd = -1
        try:
            fd = os.memfd_create(name, 0)
            os.write(fd, data)
            ver = _version(sysm, Path(f"/proc/self/fd/{fd}"), name, pass_fds=(fd,))
            if ver is not None:
                return ver
        except OSError:
            pass
        finally:
            if fd >= 0:
                os.close(fd)
    probe = Path(probe_dir) / name
    probe.write_bytes(data)
    os.chmod(probe, 0o700)
    return _version(sysm, probe, name)


def _probe_binaries(opts: InstallOptions, lay: Layout, sysm: System, problems: "list[str]",
                    found: "dict[str, Any]", probe_dir: str) -> None:
    for name, given in (("firecracker", opts.firecracker), ("jailer", opts.jailer)):
        src = given if given is not None else sysm.p(f"{lay.libexec}/{name}")
        if given is None and not src.exists():
            problems.append(f"no {name} binary: pass --{name} PATH (the release binary, e.g. "
                            f"{name}-v1.17.0-x86_64 from {RELEASES_URL})")
            continue
        if not src.is_file():
            problems.append(f"--{name} {src}: not a file")
            continue
        # Read ONCE; probe and install exactly those bytes, from a private root copy: whoever
        # owns the source cannot swap it between the version check and the install.
        data = src.read_bytes()
        ver = _probe_bytes(sysm, data, name, probe_dir)
        if ver is None:
            problems.append(f"{src}: `--version` does not report a {name} version (is it the "
                            f"{name} binary? a noexec TMPDIR with memfd exec disabled also "
                            "stops the probe)")
        found[name] = (src, ver, data)


def _exec_start(opts: InstallOptions, lay: Layout, uid: str, gid: str, lo: int, hi: int,
                tools: "dict[str, str]", mem_total: int = 0) -> str:
    args = _helper_argv(opts, lay, uid, gid, lo, hi, tools, mem_total)
    # one flag (and its value) per continuation line, for a unit a human can read
    lines, i = [shlex.join(args[:3])], 3
    while i < len(args):
        lines.append(shlex.join(args[i:i + 2]))
        i += 2
    return " \\\n    ".join(lines)


def _helper_accepts(argv: "list[str]") -> "str | None":
    """Run the helper's OWN argument parser + config checks over exactly what the unit will
    pass (duplicate uplinks, allow= prefixes overlapping its lease pools...): None if it would
    start, else why not -- found before anything is stopped or written."""
    from blastbox.host.runtime import fc_jail_helper

    args = list(argv[3:])
    i = args.index("--cgroup-parent")
    args[i + 1] = "installer-check"            # "auto" would touch this process's cgroup
    for j, a in enumerate(args):
        if a in ("--allow-uid", "--socket-group") and not args[j + 1].isdigit():
            args[j + 1] = "1"                  # dry run before the user exists
    err = io.StringIO()
    try:
        with contextlib.redirect_stderr(err):
            fc_jail_helper.parse_args(args)
    except SystemExit:
        return err.getvalue().strip().splitlines()[-1] if err.getvalue().strip() else "refused"
    except (ValueError, KeyError) as exc:
        return str(exc)
    return None


def _helper_argv(opts: InstallOptions, lay: Layout, uid: str, gid: str, lo: int, hi: int,
                 tools: "dict[str, str]", mem_total: int = 0) -> "list[str]":
    args = [opts.py, "-I", f"{lay.libexec}/fc_jail_helper.py",
            "--socket", lay.socket, "--socket-group", gid, "--allow-uid", uid,
            "--firecracker", f"{lay.libexec}/firecracker", "--jailer", f"{lay.libexec}/jailer",
            "--chroot-base", lay.chroot_base, "--uid-min", str(lo), "--uid-max", str(hi),
            "--apparmor", opts.aa, "--cgroup-parent", "auto"]
    for flag, path in sorted(tools.items()):
        args += [flag, path]
    if opts.max_jails is not None:
        args += ["--max-jails", str(opts.max_jails)]
    if opts.memory_max:
        # the helper caps its jails subtree at 75% of RAM unless told: make it the same number
        # as MemoryMax, so --memory-max means what it says ("infinity" = all of RAM)
        mult = {"K": 1 << 10, "M": 1 << 20, "G": 1 << 30, "T": 1 << 40}
        unit = opts.memory_max[-1]
        if opts.memory_max == "infinity":
            n = mem_total
        else:
            n = int(opts.memory_max[:-1]) * mult[unit] if unit in mult else int(opts.memory_max)
        if n > 0:
            args += ["--jails-memory-max", str(n)]
    for spec in opts.uplinks:
        args += ["--uplink", spec]
    return args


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
    uninstall_cmd = f"sudo blastbox uninstall-jail-helper --stack {lay.stack}"
    r = _Run(sysm, out, opts.dry_run)
    r.say(f"blastbox install-jail-helper --stack {lay.stack}"
          + ("    (DRY RUN: nothing is changed; this is every file and command)"
             if opts.dry_run else ""))
    try:
        if opts.dry_run:
            rc = _install(opts, lay, sysm, r, uninstall_cmd)
        else:
            lockdir = sysm.p("/etc/blastbox/jail-helpers")
            r.say("Taking the install lock /etc/blastbox/jail-helpers/.lock:")
            for d in ("/etc/blastbox", "/etc/blastbox/jail-helpers"):
                r._root_parent(d + "/x")
                r.ensure_dir(d, mode=0o755)
            with sysm.lock(lockdir / ".lock"):
                rc = _install(opts, lay, sysm, r, uninstall_cmd)
    except (InstallError, OSError, subprocess.SubprocessError) as exc:
        print(f"error: {exc}", file=out)
        if not opts.dry_run:
            print(f"Logs: journalctl -u {lay.unit_name} -n 50 --no-pager\n"
                  f"Undo what was done: {uninstall_cmd}", file=out)
        return 1
    return rc


def _install(opts: InstallOptions, lay: Layout, sysm: System, r: _Run, uninstall_cmd: str) -> int:
    r.say("Checking the host:")
    prev = _manifests(sysm).get(lay.stack, {})
    # A re-run with fewer flags keeps what the record says, never silently drops an --uplink or
    # resets MemoryMax; an explicit flag replaces the recorded value (and says so).
    kept: "dict[str, Any]" = prev["settings"] if isinstance(prev.get("settings"), dict) else {}
    defaults: "dict[str, Any]" = {"python": "/usr/bin/python3", "apparmor": "require",
                                  "memory_max": None, "max_jails": None, "uplinks": []}
    merged: "dict[str, Any]" = {}
    for key, default in defaults.items():
        given = getattr(opts, key)
        if key == "uplinks" and opts.no_uplinks:
            given = []
            if kept.get("uplinks"):
                r.say(f"  dropping --uplink {kept['uplinks']} (--no-uplinks)")
            merged[key] = []
            continue
        if given is None or given == []:
            merged[key] = kept.get(key, default)
            if key in kept and kept[key] not in (None, []):
                r.say(f"  kept from the install record: --{key.replace('_', '-')} {kept[key]}")
        else:
            merged[key] = given
            if key in kept and kept[key] != given:
                r.say(f"  changing --{key.replace('_', '-')}: {kept[key]} -> {given}")
    opts = dataclasses.replace(opts, **merged)
    try:
        _validate(opts, sysm)
    except UsageError as exc:
        raise InstallError(f"the recorded settings: {exc}") from exc
    if prev:
        for key, want in (("chroot_base", lay.chroot_base), ("data_dir", lay.data_dir),
                          ("chroot_tmpfs", opts.chroot_tmpfs)):
            if prev.get(key) != want:
                raise InstallError(
                    f"stack {lay.stack} is installed with {key}={prev.get(key)!r}, not {want!r}. "
                    f"Changing it moves the jails: run `{uninstall_cmd}` first, then install "
                    "again")
    prev_size = None
    if isinstance(prev.get("uid_range"), list) and len(prev["uid_range"]) == 2:
        prev_size = int(prev["uid_range"][1]) - int(prev["uid_range"][0]) + 1
    size = opts.jail_uids or prev_size or 1000
    if prev_size is not None and size != prev_size:
        raise InstallError(f"stack {lay.stack} has {prev_size} jail uids; resizing them needs "
                           f"`{uninstall_cmd}` first")
    if opts.max_jails is not None and not 1 <= opts.max_jails <= size:
        raise InstallError(f"--max-jails must be 1..{size} (one jail uid per live microVM)")
    for unit_path in filter(None, (lay.unit, lay.mount_unit)):
        if not prev and (sysm.p(unit_path).exists() or sysm.p(unit_path).is_symlink()):
            raise InstallError(f"{unit_path} exists but no install record owns it (written by "
                               "hand?). Remove it by hand, or pick another --stack / "
                               "--chroot-base; this installer does not overwrite a unit it did "
                               "not write")
    units = _helper_units(sysm, lay.unit_name)
    def overlaps(a: str, b: str) -> bool:
        """Containment either way, judged as spelled AND as resolved (root-owned links such as
        /srv -> var/srv must not let one path pass for another)."""
        aa = {a, _resolve(sysm, a) or a}
        bb = {b, _resolve(sysm, b) or b}
        return any(_under(x, (y,)) or _under(y, (x,)) for x in aa for y in bb)

    if overlaps(lay.data_dir, lay.chroot_base):
        raise InstallError(f"--data-dir {lay.data_dir} and --chroot-base {lay.chroot_base} must "
                           "not contain each other (the chroot base is the helper's, and "
                           "uninstall removes it)")
    my_netns = {_uplink_netns(spec) for spec in opts.uplinks}
    others: "list[tuple[str, str, set[str]]]" = [
        (u["unit"], u["--chroot-base"], set(filter(None, u.get("netns", "").split("\n"))))
        for u in units]
    for other, m in _manifests(sysm).items():
        if other != lay.stack and isinstance(m.get("chroot_base"), str):
            st = m.get("settings") if isinstance(m.get("settings"), dict) else {}
            ups = (st or {}).get("uplinks") or []
            others.append((f"stack {other}", m["chroot_base"],
                           {_uplink_netns(x) for x in ups if isinstance(x, str)}))
    for other, m in _manifests(sysm).items():
        dd = m.get("data_dir")
        if other != lay.stack and isinstance(dd, str) and overlaps(dd, lay.chroot_base):
            raise InstallError(f"--chroot-base {lay.chroot_base} overlaps stack {other}'s data "
                               f"directory {dd} (a chroot base is root's alone, and uninstall "
                               "removes it)")
    for who, base, netns in others:
        if overlaps(base, lay.chroot_base):
            raise InstallError(f"--chroot-base {lay.chroot_base}: {who} already uses {base}; "
                               "each helper needs its own")
        shared = my_netns & netns
        if shared:
            raise InstallError(f"--uplink netns {', '.join(sorted(shared))} already belongs to "
                               f"{who}: one gateway netns per helper (each helper's startup "
                               "sweep removes the peers it does not own)")
    for u in units:
        sd = str(Path(u["--socket"]).parent)
        if {sd, _resolve(sysm, sd)} & {lay.socket_dir, _resolve(sysm, lay.socket_dir)}:
            raise InstallError(f"{lay.socket_dir}: already the socket directory of {u['unit']}")
    # The data dir is handed to the dispatcher uid: it must hold nothing root trusts.
    trusted = [u[k] for u in units
               for k in ("--chroot-base", "interp", "script", *_ROOT_EXEC_FLAGS)
               if u.get(k, "").startswith("/")]
    for other, m in _manifests(sysm).items():
        if other == lay.stack:
            continue
        settings = m.get("settings") if isinstance(m.get("settings"), dict) else {}
        trusted += [x for x in (m.get("chroot_base"), (settings or {}).get("python"))
                    if isinstance(x, str) and x.startswith("/")]
    trusted += ["/usr/local/libexec", "/etc", str(opts.py)]
    # ...judged at the path AND where it really resolves (/var/run -> /run, /srv -> var/srv):
    # root follows root-owned symlinks when it creates and chowns it
    for label, given in (("--data-dir", lay.data_dir), ("--chroot-base", lay.chroot_base)):
        real_path = _resolve(sysm, given)
        if real_path is None or real_path in _SYSTEM_DIRS or \
                _under(real_path, _SYSTEM_PREFIXES) or \
                (label == "--data-dir" and real_path in {
                    x for h in sysm.home_dirs() for x in (h, _resolve(sysm, h)) if x}):
            raise InstallError(f"{label} {given} resolves to {real_path or 'outside /'}, a "
                               "system or home directory")
        if label == "--data-dir":
            data_real = real_path
    for t in trusted:
        if overlaps(t, lay.data_dir) or overlaps(t, data_real):
            raise InstallError(f"--data-dir {lay.data_dir} overlaps {t}, which root trusts; "
                               "the data dir is handed to the blastbox user")
    parent_bad = _owned_chain(sysm, str(Path(data_real).parent))
    if parent_bad:
        r.say(f"  ! --data-dir {lay.data_dir}: {parent_bad} is not root's alone, so its owner "
              "can move or replace the data directory under the dispatcher (root never follows "
              "a link they make). Prefer a root-owned parent.")
    found = _preflight(opts, lay, sysm, r)
    for dst in (lay.sysusers, lay.manifest, lay.env_file, lay.unit, lay.mount_unit,
                f"{lay.libexec}/fc_jail_helper.py"):
        if dst:
            r._root_parent(dst)      # up front: refuse before anything is written
    fc_src, fc_ver, fc_data = found["firecracker"]
    jl_src, _, jl_data = found["jailer"]
    r.say(f"  ok  cgroup v2, /dev/kvm, firecracker {'.'.join(map(str, fc_ver))} + jailer, "
          f"AppArmor {'enabled' if found['apparmor'] else 'not enabled'}")
    # read-only probe: it runs in a dry run too, so the dry run shows what a real run would do
    active = sysm.run(["systemctl", "is-active", "--quiet", lay.unit_name],
                      check=False).returncode == 0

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

    lo, hi, reserved = _pick_range(sysm, lay, size, units, prev)
    if ids is not None and (lo <= ids[0] <= hi or lo <= ids[1] <= hi):
        raise InstallError(f"the {USER} uid/gid {ids} lies inside the jail range {lo}-{hi}")
    need_subids = not _subid_present(sysm, lo, hi)
    added = bool(prev.get("subids_added")) or need_subids
    chroot_created = bool(prev.get("chroot_created")) if prev else \
        not sysm.p(lay.chroot_base).exists()

    # before anything is recorded, stopped or written
    why = _helper_accepts(_helper_argv(opts, lay, uid_s, gid_s, lo, hi, found["tools"],
                                       _mem_total_bytes(sysm)))
    if why:
        raise InstallError(f"the helper would refuse these settings and not start: {why}")

    # The record goes down BEFORE anything it lists is made, so a run that fails half way can
    # still be undone (uninstall tolerates whatever is absent).
    r.say("Recording it (for re-runs and uninstall-jail-helper):")
    manifest: "dict[str, Any]" = {
        "stack": lay.stack, "user": USER, "unit": lay.unit, "unit_name": lay.unit_name,
        "mount_unit": lay.mount_unit, "mount_name": lay.mount_name,
        "chroot_tmpfs": opts.chroot_tmpfs, "chroot_created": chroot_created,
        "libexec": lay.libexec, "socket": lay.socket, "socket_dir": lay.socket_dir,
        "chroot_base": lay.chroot_base, "data_dir": lay.data_dir, "env_file": lay.env_file,
        "uid_range": [lo, hi], "subids_added": added, "sysusers": lay.sysusers,
    }
    new_settings = {"python": opts.py, "apparmor": opts.aa, "memory_max": opts.memory_max,
                    "max_jails": opts.max_jails, "uplinks": list(opts.uplinks)}
    # The record says what RUNS: while a change may still be held (running unit, no
    # --restart), it keeps the settings already in force; they move on once applied.
    may_hold = active and not opts.restart and bool(kept)
    manifest["settings"] = dict(kept) if may_hold else new_settings
    r.ensure_dir("/etc/blastbox", mode=0o755)
    r.ensure_dir("/etc/blastbox/jail-helpers", mode=0o755)
    r.ensure_file(lay.manifest, (json.dumps(manifest, indent=2, sort_keys=True) + "\n")
                  .encode(), show=opts.dry_run)

    if need_subids:
        r.say(f"  jail uids {lo}-{hi}: {'re-' if reserved else ''}reserving for {USER}")
        for f in ("/etc/subuid", "/etc/subgid"):
            if not sysm.p(f).exists():           # usermod refuses to create them
                r.ensure_file(f, b"")
        r.cmd(["usermod", "--add-subuids", f"{lo}-{hi}", "--add-subgids", f"{lo}-{hi}",
               USER], "one uid per live microVM; clear of every other range and account")
    else:
        r.say(f"  jail uids {lo}-{hi}: reserved for {USER} in /etc/subuid + /etc/subgid")

    # A running helper execs its firecracker/jailer copies on every spawn and reads its unit only
    # at restart: replacing any of them under it would mix versions. So with the unit running,
    # changes are only SHOWN ("held") unless --restart; with it, the helper is STOPPED before
    # anything is replaced and started after.
    r.say("The helper and its binaries:")
    r.ensure_dir("/usr/local/libexec/blastbox-jail", mode=0o755)
    r.ensure_dir(lay.libexec, mode=0o755)
    from blastbox.host.runtime import fc_jail_helper

    helper_src = Path(fc_jail_helper.__file__)
    items: "list[tuple[str, bytes, dict[str, Any]]]" = [
        (f"{lay.libexec}/fc_jail_helper.py", helper_src.read_bytes(),
         {"show": False, "source": str(helper_src)}),
        (f"{lay.libexec}/firecracker", fc_data,
         {"mode": 0o755, "show": False, "source": str(fc_src)}),
        (f"{lay.libexec}/jailer", jl_data, {"mode": 0o755, "show": False, "source": str(jl_src)}),
    ]
    r.say("The jail chroot base:")
    r.ensure_dir(lay.chroot_base, mode=0o700)
    if lay.mount_unit and lay.mount_name:
        mount_text = _template("chroot-tmpfs.mount.in").substitute(
            stack=lay.stack, uninstall=uninstall_cmd, service=lay.unit_name,
            chroot_base=lay.chroot_base, size=opts.chroot_tmpfs)
        items.append((lay.mount_unit, mount_text.encode(), {}))
    unit_text = _template("blastbox-fc-jail-helper.service.in").substitute(
        stack=lay.stack, uninstall=uninstall_cmd, user=USER, uid=uid_s, gid=gid_s,
        socket_dir=lay.socket_dir, uid_min=lo, uid_max=hi, chroot_base=lay.chroot_base,
        after_mount=f" {lay.mount_name}\nRequires={lay.mount_name}" if lay.mount_name else "",
        exec_start=_exec_start(opts, lay, uid_s, gid_s, lo, hi, found["tools"],
                               _mem_total_bytes(sysm)),
        memory_max=opts.memory_max or _memory_default(sysm))
    items.append((lay.unit, unit_text.encode(), {}))
    r.say("The helper's files and systemd units:")
    label = "replaced after the stop below" if opts.restart else "held"
    statuses = [r.ensure_file(dst, data, hold=active, hold_label=label, **kw)
                for dst, data, kw in items]
    changed = any(x in ("create", "update") for x in statuses)
    if active and changed and opts.restart:
        r.cmd(["systemctl", "stop", lay.unit_name],
              "kills every live microVM of this stack; dispatchers rebuild")
        for dst, data, kw in items:
            r.ensure_file(dst, data, quiet=True, **kw)

    r.say("The dispatcher's side:")
    if ids is not None:
        r.ensure_dir(lay.data_dir, mode=0o750, uid=ids[0], gid=ids[1],
                     label=f"  owned by {USER}")
        _note_foreign_entries(sysm, r, lay.data_dir, ids)
    else:
        r.say(f"  [create/fix] dir  {lay.data_dir}  (owned by {USER})")
    env_text = (
        f"# written by `blastbox install-jail-helper --stack {lay.stack}`; re-run it to "
        f"refresh.\n# Compose: `docker compose --env-file {lay.env_file} ...`, then\n"
        "#   user: \"${BLASTBOX_UID}:${BLASTBOX_GID}\"\n"
        f"#   volumes: [\"{lay.socket_dir}:{lay.socket_dir}\"]\n"
        f"BLASTBOX_UID={uid_s}\nBLASTBOX_GID={gid_s}\nBLASTBOX_FC_JAILER=on\n"
        f"BLASTBOX_FC_JAIL_SOCKET={lay.socket}\nBLASTBOX_FC_JAIL_DIR={lay.socket_dir}\n"
        f"BLASTBOX_DATA_DIR={lay.data_dir}\n")
    r.ensure_file(lay.env_file, env_text.encode())

    held = active and changed and not opts.restart
    if manifest["settings"] != new_settings and not held:
        manifest["settings"] = new_settings
        r.ensure_file(lay.manifest, (json.dumps(manifest, indent=2, sort_keys=True) + "\n")
                      .encode(), show=opts.dry_run)
    r.say("Starting it:")
    if changed and not held:
        r.cmd(["systemctl", "daemon-reload"])
    if not active:
        _drop_stale_socket(sysm, r, lay)
        names = ([lay.mount_name] if lay.mount_name else []) + [lay.unit_name]
        r.cmd(["systemctl", "enable", "--now", *names])
    else:
        enabled = sysm.run(["systemctl", "is-enabled", "--quiet", lay.unit_name],
                           check=False).returncode == 0
        if not enabled:
            r.cmd(["systemctl", "enable", lay.unit_name])
        if held:
            r.say(f"  ! {lay.unit_name} is running, so the changes marked 'held' were NOT "
                  "applied. Applying them restarts it, which kills every live microVM of this "
                  "stack (dispatchers rebuild their warm pools): when that is acceptable, re-run "
                  "with --restart.")
        elif changed:
            _drop_stale_socket(sysm, r, lay)
            r.cmd(["systemctl", "start", lay.unit_name])
        else:
            r.say(f"  [unchanged] {lay.unit_name} is running")

    r.say("Validating:")
    if opts.dry_run:
        r.say(f"  (would check: {lay.unit_name} active, {lay.socket} listening in "
              f"root:{gid_s} 0750, and `hello` answered as uid {uid_s})")
    else:
        assert ids is not None
        # a held change is not running: judge the helper by what is in force
        _validate_running(sysm, r, lay, ids, str(manifest["settings"].get("apparmor", opts.aa)))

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


def _note_foreign_entries(sysm: System, r: _Run, data_dir: str, ids: "tuple[int, int]") -> None:
    """Only the directory itself is handed over: say so when what is IN it is someone else's."""
    real = sysm.p(data_dir)
    if not real.is_dir():
        return
    with contextlib.suppress(OSError):
        foreign = [e.name for e in os.scandir(real) if sysm.owner(Path(e.path))[0] != ids[0]]
        if foreign:
            r.say(f"  ! {len(foreign)} entr{'y' if len(foreign) == 1 else 'ies'} in {data_dir} "
                  f"(e.g. {foreign[0]}) are not owned by {USER}; the dispatcher may not be able "
                  f"to write them: sudo chown -R {USER}:{USER} {data_dir}")


def _drop_stale_socket(sysm: System, r: _Run, lay: Layout) -> None:
    """A stopped helper leaves its socket file behind; remove it before a start, so validation
    waits for the NEW helper's socket instead of probing the dead one."""
    sock = sysm.p(lay.socket)
    if sysm.is_socket(sock):
        r.say(f"  [{'would remove' if r.dry else 'remove'}] stale socket {lay.socket}")
        if not r.dry:
            with contextlib.suppress(FileNotFoundError):
                sock.unlink()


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
    for attempt in range(10):
        try:
            reply = sysm.hello(ids[0], ids[1], lay.socket)
            break
        except InstallError as exc:
            # a just-started helper may not have bound yet: only "not there yet" is retried
            if attempt == 9 or "unreachable" not in str(exc):
                raise
            sysm.sleep(1.0)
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
    lock = sysm.p("/etc/blastbox/jail-helpers/.lock")
    if dry_run or not lock.parent.is_dir() or not sysm.is_root():
        return _uninstall(stack, sysm, out, dry_run)
    # the record is read UNDER the lock: an install racing this must not leave us acting on a
    # stale copy of it
    with sysm.lock(lock):
        return _uninstall(stack, sysm, out, dry_run)


def _uninstall(stack: str, sysm: System, out: TextIO, dry_run: bool) -> int:
    rec = f"/etc/blastbox/jail-helpers/{stack}.json"
    try:
        m = json.loads(sysm.p(rec).read_text())
        if not isinstance(m, dict):
            raise ValueError("not an object")
        if m.get("stack") != stack:
            raise ValueError(f"it describes stack {m.get('stack')!r}")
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
            os.path.normpath(cb) != cb or _under(cb, _SYSTEM_PREFIXES):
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
            try:
                if real.is_dir() and not real.is_symlink():
                    if os.path.ismount(real):
                        raise InstallError(f"{path} is still mounted; unmount it, then re-run")
                    shutil.rmtree(real)
                else:
                    real.unlink()
            except OSError as exc:
                raise InstallError(f"cannot remove {path}: {exc}") from exc

    try:
        _uninstall_steps(m, rec, cb, sysm, r, remove, dry_run, stack)
    except (InstallError, OSError, subprocess.SubprocessError) as exc:
        print(f"error: {exc}", file=out)
        return 1
    r.say("")
    r.say(f"Kept: the {USER} user ({m.get('sysusers', '/etc/sysusers.d/blastbox.conf')}) and "
          f"the data directory {m.get('data_dir')} -- other stacks or their results may use "
          f"them. When nothing does: sudo userdel {USER} && sudo rm "
          f"{m.get('sysusers', '/etc/sysusers.d/blastbox.conf')}")
    return 0


def _uninstall_steps(m: "dict[str, Any]", rec: str, cb: str, sysm: System, r: _Run,
                     remove: Any, dry_run: bool, stack: str) -> None:
    # only units whose files are still there: a re-run after a half-done uninstall must not
    # fail on a unit systemd no longer knows
    names = [n for n, f in ((m.get("unit_name"), m.get("unit")),
                            (m.get("mount_name"), m.get("mount_unit")))
             if isinstance(n, str) and isinstance(f, str) and (
                 sysm.p(f).exists() or
                 sysm.run(["systemctl", "is-active", "--quiet", n], check=False).returncode == 0)]
    if names:
        r.cmd(["systemctl", "disable", "--now", *names],
              "stops the helper: kills every live microVM of this stack")
    remove(m.get("unit"), "file")
    remove(m.get("mount_unit"), "file")
    r.cmd(["systemctl", "daemon-reload"])
    remove(m.get("libexec"), "dir ")
    parent = sysm.p("/usr/local/libexec/blastbox-jail")
    if not dry_run and parent.is_dir() and not any(parent.iterdir()):
        parent.rmdir()
    if m.get("chroot_created"):
        remove(cb, "dir ")
    else:
        r.say(f"  [kept] dir  {cb}    # it existed before the install")
    remove(m.get("socket_dir"), "dir ")
    if m.get("env_file") == f"/etc/blastbox/jail-helpers/{stack}.env":
        remove(m["env_file"], "file")
    rng = m.get("uid_range")
    if m.get("subids_added") and isinstance(rng, list) and len(rng) == 2 and \
            _subid_present(sysm, int(rng[0]), int(rng[1])):
        span = f"{int(rng[0])}-{int(rng[1])}"
        r.cmd(["usermod", "--del-subuids", span, "--del-subgids", span, USER],
              "release the jail uid range")
    remove(rec, "file")


# ----------------------------------------------------------------------------- CLI
def _install_cmd(args: argparse.Namespace) -> int:
    opts = InstallOptions(
        stack=args.stack, data_dir=Path(args.data_dir),
        firecracker=Path(args.firecracker).absolute() if args.firecracker else None,
        jailer=Path(args.jailer).absolute() if args.jailer else None,
        chroot_base=Path(args.chroot_base) if args.chroot_base else None,
        chroot_tmpfs=args.chroot_tmpfs, python=args.python, apparmor=args.apparmor,
        memory_max=args.memory_max, max_jails=args.max_jails, jail_uids=args.jail_uids,
        uplinks=list(args.uplink or []), no_uplinks=args.no_uplinks, restart=args.restart,
        dry_run=args.dry_run)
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
                    help="the dispatcher's data directory (created, or chowned, to blastbox)")
    pi.add_argument("--firecracker", help="firecracker release binary (default: the copy a "
                                          "previous run installed)")
    pi.add_argument("--jailer", help="jailer binary from the same release")
    pi.add_argument("--chroot-base", help="root-owned jail chroot base "
                                          "(default /srv/blastbox-fc-jail-<stack>)")
    pi.add_argument("--chroot-tmpfs", metavar="SIZE",
                    help="mount the chroot base as a tmpfs of SIZE (e.g. 40g): snapshots in RAM")
    pi.add_argument("--memory-max", help="MemoryMax (and the helper's jails cap) for every "
                                         "microVM of this stack together (default: the "
                                         "recorded value, else 75%% of RAM)")
    pi.add_argument("--max-jails", type=int, help="helper --max-jails (default: the recorded "
                                                  "value, else the helper's)")
    pi.add_argument("--jail-uids", type=int,
                    help="size of the jail uid range to reserve (default 1000; fixed once "
                         "installed)")
    pi.add_argument("--apparmor", choices=("require", "auto", "off"),
                    help="per-jail AppArmor profiles (default require)")
    pi.add_argument("--python", help="python3 that runs the helper (default /usr/bin/python3)")
    pi.add_argument("--uplink", action="append", metavar="SPEC",
                    help="networked uplink, passed to the helper verbatim (repeatable)")
    pi.add_argument("--no-uplinks", action="store_true",
                    help="drop the recorded --uplink set (a re-run otherwise keeps it)")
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
