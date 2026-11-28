"""Read-only host preflight for blastbox agent/dispatcher hosts.

``blastbox preflight`` answers "is this host prepared for the tiers it will run?" before a
dispatcher is started on it, and reports PASS / WARN / FAIL per check with a pointer into
``docs/HOST-PREP.md``. It complements ``blastbox doctor`` (which reports what is already
*running*); this reports what the *host* provides.

It never modifies the host. Every file it touches is read; every command it spawns is checked
against :data:`_READ_ONLY_ARGV` by :meth:`RealHost.run` before it is executed, so a future
check cannot quietly shell out to ``systemctl`` or ``apparmor_parser`` -- the remediation for
each finding is printed for the operator to run, never run here.

All host access goes through :class:`HostView`, so every check is unit-tested against a fake
host (``tests/host/test_preflight.py``) with no dependence on the machine running the tests.
"""

from __future__ import annotations

import json
import math
import os
import re
import shutil
import subprocess
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from pathlib import Path

DOC = "docs/HOST-PREP.md"

#: Tier vocabulary, in canonical (report) order.
TIERS: tuple[str, ...] = ("docker", "gvisor", "firecracker", "remote")
_LOCAL_TIERS = ["docker", "gvisor", "firecracker"]
_REMOTE_POOL_RUNTIMES = {
    "static", "cascade", "aws-ec2", "aws-ec2-hibernate", "aws-lambda-microvm",
    "aws-lambda-snapstart",
}

_DEFAULT_JOB_ROOT = "/var/lib/blastbox/jobs"

# The ONLY command shapes preflight may spawn: (argv[1:]) tails, binary-agnostic because the
# binary path comes from PATH or an env knob. Each is a pure query.
_READ_ONLY_ARGV: frozenset[tuple[str, ...]] = frozenset({
    ("--version",),                                         # firecracker / runsc
    ("version", "--format", "{{.Server.Version}}"),         # docker
    ("info", "--format", "{{json .Runtimes}}"),             # docker
    ("show", "-p", "NTPSynchronized", "--value"),           # timedatectl
    ("-n", "tracking"),                                     # chronyc
    ("help",),                                              # runsc C/R probe
})
_READ_ONLY_BINARIES = frozenset({"docker", "runsc", "firecracker", "timedatectl", "chronyc"})
#: Per-tool exact shapes (argv[0] basename -> argv[1:]): the fc-net host-ruleset guard LISTS the
#: host firewall to prove blastbox never wrote it. Listing only; nothing that changes a rule.
_READ_ONLY_TOOL_ARGV: dict[str, frozenset[tuple[str, ...]]] = {
    "iptables-save": frozenset({()}),
    "ip6tables-save": frozenset({()}),
    "nft": frozenset({("list", "ruleset")}),
}

_RUN_TIMEOUT_S = 15.0
_READ_CHUNK = 64 * 1024
_READ_CAP = 4 * 1024 * 1024


class Status(str, Enum):
    PASS = "PASS"
    WARN = "WARN"
    FAIL = "FAIL"


@dataclass(frozen=True)
class Check:
    name: str
    status: Status
    detail: str
    doc: str = ""          # "docs/HOST-PREP.md#anchor", printed as the fix pointer
    facts: Mapping[str, object] | None = None   # structured detail, emitted by --json


class NotReadOnly(RuntimeError):
    """A command outside the read-only allowlist was asked for. A preflight bug, never a host
    condition: raising (rather than returning None) makes it fail tests loudly."""


def is_read_only(argv: Sequence[str]) -> bool:
    """True iff ``argv`` is one of the pure queries preflight is allowed to spawn."""
    if not argv:
        return False
    tool = _READ_ONLY_TOOL_ARGV.get(os.path.basename(argv[0]))
    if tool is not None:
        return tuple(argv[1:]) in tool
    if tuple(argv[1:]) not in _READ_ONLY_ARGV:
        return False
    base = os.path.basename(argv[0])
    # --version and help (the runsc C/R probe) are allowed for any configured binary: the
    # path comes from an operator knob (BLASTBOX_FC_BIN / BLASTBOX_GVISOR_RUNSC) and may be
    # renamed; the subcommand forms only for the tool they belong to.
    return tuple(argv[1:]) in (("--version",), ("help",)) or base in _READ_ONLY_BINARIES


class HostView:
    """Everything preflight reads from the host. Subclassed by tests with a fake."""

    env: Mapping[str, str]
    euid: int

    def read(self, path: str) -> str | None:
        raise NotImplementedError

    def exists(self, path: str) -> bool:
        raise NotImplementedError

    def rw_access(self, path: str) -> bool:
        raise NotImplementedError

    def which(self, name: str) -> str | None:
        """Resolved executable path for a name or an absolute path; None if not executable."""
        raise NotImplementedError

    def guest_problem(self, rootfs: str, runtime: str) -> str:
        """rootfs_stamp.guest_problem: why the runtime would refuse this rootfs, or ""."""
        raise NotImplementedError

    def rootfs_clock_problem(self, path: str) -> "tuple[str, str]":
        """rootfs_stamp.guest_clock_problem: ``(level, message)`` for a WARM Firecracker
        restore of this image -- "fail" (it lacks the clock service), "warn" (cannot tell), or
        "" (fine)."""
        return "", ""

    def listdir(self, path: str) -> list[str] | None:
        """Entry names of a directory; None if it cannot be listed."""
        raise NotImplementedError

    def realpath(self, path: str) -> str:
        """``path`` with symlinks resolved (AppArmor attaches to the resolved executable)."""
        raise NotImplementedError

    def is_file(self, path: str) -> bool:
        """True for a regular file (following symlinks; a dangling link or directory is not)."""
        raise NotImplementedError

    def guest_kernel_version(self, path: str) -> tuple[int, int] | None:
        """``(major, minor)`` from a vmlinux banner; None when unknown."""
        raise NotImplementedError

    def run(self, argv: Sequence[str]) -> subprocess.CompletedProcess[str] | None:
        """Run a read-only query; None if it could not be spawned or timed out."""
        raise NotImplementedError

    def landlock_abi(self) -> int:
        """Landlock ABI (a VERSION query; creates no ruleset). 0 = unavailable."""
        return 0

    def stat_path(self, path: str) -> tuple[int, int, int, bool] | None:
        """``(st_mode, st_uid, st_gid, has_posix_acl)`` following symlinks; None if unstat-able."""
        raise NotImplementedError

    def readlink(self, path: str) -> str | None:
        """The target of a symlink; None when ``path`` is not one (or cannot be read)."""
        raise NotImplementedError

    def jail_hello(self, socket_path: str) -> "tuple[dict[str, object] | None, str, str]":
        """The Firecracker jail helper's ``hello`` (read-only): ``(info, error_code, detail)``,
        info None when it could not be asked."""
        return None, "unreachable", "not implemented"

    def ns_inode(self, path: str) -> "int | None":
        """The inode of a namespace file (a /run/netns bind mount); None if unstat-able."""
        return None


class RealHost(HostView):
    def __init__(self) -> None:
        self.env = os.environ
        self.euid = os.geteuid()

    def landlock_abi(self) -> int:
        from blastbox.host.confinement import landlock_abi  # noqa: PLC0415

        return landlock_abi()

    def absent(self, path: str) -> bool:
        """ENOENT through symlinks, as open() would see it (other errors: not absent)."""
        from blastbox.host.confinement import _stat_absent  # noqa: PLC0415

        return _stat_absent(path)

    def read(self, path: str) -> str | None:
        # Chunked: a /proc/sys handler fails ONE large read() with ENOMEM (a 4 MiB read of
        # max_user_namespaces does), which would make every sysctl look absent.
        parts: list[str] = []
        total = 0
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                while total < _READ_CAP:
                    chunk = fh.read(min(_READ_CHUNK, _READ_CAP - total))
                    if not chunk:
                        break
                    parts.append(chunk)
                    total += len(chunk)
        except OSError:
            return None
        return "".join(parts)

    def exists(self, path: str) -> bool:
        return os.path.lexists(path)

    def rw_access(self, path: str) -> bool:
        return os.access(path, os.R_OK | os.W_OK)

    def which(self, name: str) -> str | None:
        if os.path.isabs(name):
            return name if os.path.isfile(name) and os.access(name, os.X_OK) else None
        return shutil.which(name)

    def rootfs_clock_problem(self, path: str) -> "tuple[str, str]":
        from blastbox.host.rootfs_stamp import guest_clock_problem  # noqa: PLC0415

        return guest_clock_problem(path)

    def guest_problem(self, rootfs: str, runtime: str) -> str:
        from blastbox.host.rootfs_stamp import guest_problem  # noqa: PLC0415

        try:
            return guest_problem(rootfs, runtime)
        except Exception:  # noqa: BLE001 -- never raise on host state
            return ""

    def listdir(self, path: str) -> list[str] | None:
        try:
            return os.listdir(path)
        except OSError:
            return None

    def realpath(self, path: str) -> str:
        return os.path.realpath(path)

    def is_file(self, path: str) -> bool:
        return os.path.isfile(path)

    def guest_kernel_version(self, path: str) -> tuple[int, int] | None:
        from blastbox.host.runtime.firecracker import guest_kernel_version  # noqa: PLC0415

        return guest_kernel_version(path)

    def stat_path(self, path: str) -> tuple[int, int, int, bool] | None:
        from blastbox.host.runtime.gvisor_snapshot import _real_path_stat  # noqa: PLC0415

        return _real_path_stat(path)

    def readlink(self, path: str) -> str | None:
        try:
            return os.readlink(path)
        except OSError:
            return None

    def ns_inode(self, path: str) -> "int | None":
        try:
            return os.stat(path).st_ino
        except OSError:
            return None

    def begin_run(self) -> None:
        """A new preflight run: forget the previous run's helper answers."""
        self.__dict__.pop("_jail_hellos", None)

    def jail_hello(self, socket_path: str) -> "tuple[dict[str, object] | None, str, str]":
        # Asked once per socket per run: fc-jailer, sandbox-confinement and confinement all
        # judge the SAME answer (and a stalled helper costs its timeout once, not three times).
        cache: dict[str, tuple[dict[str, object] | None, str, str]] = self.__dict__.setdefault(
            "_jail_hellos", {})
        if socket_path not in cache:
            cache[socket_path] = self._jail_hello(socket_path)
        return cache[socket_path]

    @staticmethod
    def _jail_hello(socket_path: str) -> "tuple[dict[str, object] | None, str, str]":
        from blastbox.host.runtime.fc_jail import JailClient, JailError  # noqa: PLC0415

        try:
            return JailClient(socket_path, timeout_s=5.0).hello(), "", ""
        except JailError as exc:
            from blastbox.host.confinement import jail_code  # noqa: PLC0415

            return None, jail_code(exc), exc.detail
        except Exception as exc:  # noqa: BLE001 -- never raise on host state
            return None, "error", str(exc)

    def run(self, argv: Sequence[str]) -> subprocess.CompletedProcess[str] | None:
        if not is_read_only(argv):
            raise NotReadOnly(f"preflight refused a non-read-only command: {list(argv)!r}")
        try:
            return subprocess.run(list(argv), capture_output=True, text=True,
                                  encoding="utf-8", errors="replace",
                                  timeout=_RUN_TIMEOUT_S, check=False)
        except (OSError, subprocess.SubprocessError):
            return None


# --- tier resolution --------------------------------------------------------------------

def resolve_tiers(requested: Sequence[str], env: Mapping[str, str]) -> list[str]:
    """The tiers to check, in canonical order.

    Explicit ``--tier`` values win (``all`` = every tier). Otherwise: the tier(s)
    ``BLASTBOX_POOL_RUNTIME`` selects, plus the cold docker tier on a local (file-handshake)
    dispatcher that is not warm-only; with nothing configured, every local tier (a host being
    prepared has not chosen yet).
    """
    chosen: set[str] = set()
    for t in requested:
        t = t.strip().lower()
        if t == "all":
            chosen.update(TIERS)
        elif t in TIERS:
            chosen.add(t)
        else:
            raise ValueError(f"unknown tier {t!r}; expected one of {', '.join(TIERS)}, all")
    if not requested:
        pool = env.get("BLASTBOX_POOL_RUNTIME", "").strip().lower()
        if not pool:
            chosen.update(_LOCAL_TIERS)
        else:
            members = [pool]
            if pool == "cascade":
                # A cascade's members are whatever BLASTBOX_POOL_TIERS lists ("firecracker:2,
                # aws-ec2:4"), and local members need their local checks.
                # Names as given: the dispatcher matches them case-sensitively and skips an
                # overflow member it cannot select, so a mis-cased one adds no tier.
                members = [item.partition(":")[0].strip()
                           for item in env.get("BLASTBOX_POOL_TIERS", "").split(",")
                           if item.strip()]
            for member in members:
                if member in ("firecracker", "gvisor"):
                    chosen.add(member)
                elif member in _REMOTE_POOL_RUNTIMES:
                    chosen.add("remote")
            # The cold docker path exists only on a file-handshake (local) dispatcher that is not
            # warm-only; network-endpoint pools requeue instead (dispatch.py, "no cold path"). A
            # cascade's style is its PRIMARY's, so a remote overflow member does not remove it.
            # (An unknown pool or primary keeps the docker checks: the dispatcher refuses it, and
            # pool-runtime says so, but the operator still sees the cold tier's state.)
            warm_only = env.get("BLASTBOX_DISPATCH_WARM_ONLY", "").strip().lower() in (
                "1", "true", "yes", "on")
            primary = members[0] if members else ""
            network = primary in _REMOTE_POOL_RUNTIMES and primary != "cascade"
            if not network and not warm_only:
                chosen.add("docker")
    return [t for t in TIERS if t in chosen]


# --- helpers ----------------------------------------------------------------------------

def _first_line(text: str | None) -> str:
    for line in (text or "").splitlines():
        if line.strip():
            return line.strip()
    return ""


def _truthy(val: str | None) -> bool:
    return (val or "").strip().lower() not in ("", "0", "false", "no", "off")


def _docker_flag(val: str | None) -> bool:
    """Truthiness exactly as ``runtime/docker.py`` reads BLASTBOX_ALLOW_RUNC /
    BLASTBOX_REQUIRE_SECURE_RUNTIME (``off`` counts as SET there)."""
    return (val or "").strip().lower() not in ("", "0", "false", "no")


def _loaded_profiles(host: HostView) -> set[str] | None:
    """Loaded AppArmor profile names, or None when securityfs is unreadable (root-only)."""
    raw = host.read("/sys/kernel/security/apparmor/profiles")
    if raw is None:
        return None
    return {line.split(" (", 1)[0].strip() for line in raw.splitlines() if line.strip()}


def _sysctl(host: HostView, path: str) -> str | None:
    raw = host.read(path)
    return raw.strip() if raw is not None else None


def _tmpfs(host: HostView, path: str) -> bool:
    """Whether ``path`` lives on a tmpfs: the longest /proc/mounts mountpoint containing it, the
    LAST such entry winning (an over-mount hides what is under it)."""
    best, fstype = -1, ""
    for line in (host.read("/proc/mounts") or "").splitlines():
        parts = line.split()
        if len(parts) < 3:
            continue
        mnt = parts[1]
        inside = path == mnt or path.startswith(mnt.rstrip("/") + "/")
        if inside and len(mnt) >= best:
            best, fstype = len(mnt), parts[2]
    return fstype == "tmpfs"


def _under_tmp(path: str) -> bool:
    norm = os.path.normpath(path)
    return norm == "/tmp" or norm.startswith("/tmp/") or norm == "/var/tmp" \
        or norm.startswith("/var/tmp/")


# --- checks -----------------------------------------------------------------------------

def _check_docker(host: HostView) -> Check:
    doc = f"{DOC}#plain-docker-cold-tier"
    docker = host.which("docker")
    if docker is None:
        return Check("docker", Status.FAIL, "docker CLI not found on PATH", doc)
    proc = host.run([docker, "version", "--format", "{{.Server.Version}}"])
    if proc is None:
        return Check("docker", Status.FAIL, "docker version did not complete", doc)
    if proc.returncode != 0:
        why = _first_line(proc.stderr) or _first_line(proc.stdout) or f"rc={proc.returncode}"
        return Check("docker", Status.FAIL, f"daemon unreachable: {why}", doc)
    return Check("docker", Status.PASS, f"daemon reachable (server {_first_line(proc.stdout)})")


def _check_docker_runsc(host: HostView) -> Check:
    doc = f"{DOC}#gvisor-runsc"
    env = host.env
    forced = env.get("BLASTBOX_WORKER_RUNTIME", "").strip().lower()
    runc_allowed = (_docker_flag(env.get("BLASTBOX_ALLOW_RUNC"))
                    and not _docker_flag(env.get("BLASTBOX_REQUIRE_SECURE_RUNTIME")))
    if forced == "runc":
        # select_worker_runtime() honours the forced runtime even when runsc is registered,
        # and _finalize_runtime() refuses runc without consent: every cold job is refused.
        if not runc_allowed:
            return Check("docker-runsc-runtime", Status.FAIL,
                         "BLASTBOX_WORKER_RUNTIME=runc forces plain runc, which the dispatcher "
                         "refuses (needs BLASTBOX_ALLOW_RUNC=1 and no "
                         "BLASTBOX_REQUIRE_SECURE_RUNTIME); unset it to use runsc", doc)
        return Check("docker-runsc-runtime", Status.WARN,
                     "BLASTBOX_WORKER_RUNTIME=runc with BLASTBOX_ALLOW_RUNC=1: cold workers run "
                     "WITHOUT gVisor (explicit degraded mode)", doc)
    # Auto-selection falls back to runc when runsc is missing; that runs only with consent.
    # A forced runsc never falls back, so its absence fails whatever the consent.
    missing = Status.WARN if runc_allowed and forced != "runsc" else Status.FAIL
    fix = ("install it with `sudo runsc install` then `sudo systemctl reload docker` "
           "(SIGHUP -- never restart, which stops every running container)")
    names = _docker_runtimes(host)
    if names is None:
        return Check("docker-runsc-runtime", missing,
                     "could not read docker's runtimes (docker unreachable?)", doc)
    if "runsc" in names:
        return Check("docker-runsc-runtime", Status.PASS, "runsc is a registered docker runtime")
    extra = " (runc explicitly consented, degraded mode)" if runc_allowed else \
        " -- the dispatcher fails closed without it"
    return Check("docker-runsc-runtime", missing,
                 f"runsc is not a registered docker runtime{extra}; {fix}", doc)


def _check_runsc_binary(host: HostView) -> Check:
    doc = f"{DOC}#gvisor-runsc"
    # Exactly as gvisor_snapshot_runtime reads it: no strip, and set-but-empty is NOT "runsc"
    # (a compose ${BLASTBOX_GVISOR_RUNSC:-} passes ""), so mirror that instead of masking it.
    name = host.env.get("BLASTBOX_GVISOR_RUNSC", "runsc")
    path = host.which(name) if name and name == name.strip() else None
    if path is None:
        return Check("runsc", Status.FAIL, f"runsc binary {name!r} not found/executable", doc)
    proc = host.run([path, "--version"])
    # The warm tier's own capability probe (gvisor_snapshot._default_cr_capable): `runsc help`
    # must list both checkpoint and restore, else the tier is refused. Run it whatever --version
    # says: it is the probe the dispatcher selects on, and --version is not.
    helped = host.run([path, "help"])
    text = (helped.stdout + helped.stderr) if helped is not None else ""
    ver = "version unknown"
    if proc is not None and proc.returncode == 0:
        ver = _first_line(proc.stdout) or ver
    if "checkpoint" not in text or "restore" not in text:
        return Check("runsc", Status.FAIL,
                     f"{path} ({ver}) does not list checkpoint/restore in `runsc help`; the "
                     "gVisor warm tier needs both and refuses this build", doc)
    # From here the selector admits the tier, so these FAILs are not startup gates.
    admitted = {"admitted": True}
    if proc is None:
        return Check("runsc", Status.FAIL, f"{path} --version did not run (spawn failure or "
                     "timeout)", doc, admitted)
    if proc.returncode != 0:
        why = _first_line(proc.stderr) or _first_line(proc.stdout) or f"rc={proc.returncode}"
        return Check("runsc", Status.FAIL, f"{path} --version failed: {why}", doc, admitted)
    return Check("runsc", Status.PASS, f"{path}: {ver} (checkpoint/restore available)")


_KNOWN_POOL_RUNTIMES = {"none", "firecracker", "gvisor", "cascade", *_REMOTE_POOL_RUNTIMES}


def _static_refusal(host: HostView) -> str:
    """Why select_static_pool_runtime refuses before probing any worker, else "": a knob
    StaticPoolConfig.from_env cannot parse, no BLASTBOX_STATIC_WORKERS, or a dispatcher TLS config
    dispatch_ssl_context_from_env raises on (partial, or a named file that is not there). Past this
    the verdict needs the CA/key contents and a live /healthz probe, which preflight does not make."""
    from blastbox.host.runtime.static_pool import StaticPoolConfig  # noqa: PLC0415

    env = host.env
    try:
        cfg = StaticPoolConfig.from_env(env.get)
    except Exception as exc:  # noqa: BLE001 -- the selector raises on it; report, never raise
        return f"BLASTBOX_STATIC_* does not parse: {exc}"
    if not cfg.workers:
        return "BLASTBOX_STATIC_WORKERS is empty"
    ca, cert, key = (env.get(f"BLASTBOX_DISPATCH_TLS_{k}") or "" for k in ("CA", "CERT", "KEY"))
    if not ca:
        return "BLASTBOX_DISPATCH_TLS_CERT/KEY set without _CA" if cert or key else ""
    if bool(cert) != bool(key):
        return "BLASTBOX_DISPATCH_TLS_CERT and _KEY are not set together"
    missing = [p for p in (ca, cert, key) if p and not host.is_file(p)]
    return f"dispatcher TLS file(s) {', '.join(missing)} not found" if missing else ""


def _check_pool_runtime(host: HostView, skipped: Collection[str] = ()) -> Check | None:
    """An unknown BLASTBOX_POOL_RUNTIME (or cascade member) is refused by the dispatcher; the
    tier preflight would have checked for it is unknowable, so say so instead of passing.
    ``skipped``: local overflow tiers the cascade drops at startup (_skipped_overflow_tiers)."""
    doc = f"{DOC}#what-each-tier-needs"
    if "BLASTBOX_POOL_RUNTIME" in host.env and not host.env["BLASTBOX_POOL_RUNTIME"].strip():
        # PoolConfig.from_env defaults only an ABSENT variable to "none"; a set-but-empty one
        # (compose ${BLASTBOX_POOL_RUNTIME:-}) is runtime "" and select_runtime_by_name refuses it.
        return Check("pool-runtime", Status.FAIL,
                     "BLASTBOX_POOL_RUNTIME is set but empty; the dispatcher refuses runtime '' "
                     "(unset it, or set none)", doc)
    pool = host.env.get("BLASTBOX_POOL_RUNTIME", "").strip().lower()
    warm_only = host.env.get("BLASTBOX_DISPATCH_WARM_ONLY", "").strip().lower() in (
        "1", "true", "yes", "on")
    if warm_only and pool in ("", "none"):
        return Check("pool-runtime", Status.FAIL,
                     "BLASTBOX_DISPATCH_WARM_ONLY is set but there is no warm pool "
                     "(BLASTBOX_POOL_RUNTIME unset/none); the dispatcher refuses to start", doc)
    if not pool:
        return None
    if pool not in _KNOWN_POOL_RUNTIMES:
        return Check("pool-runtime", Status.FAIL,
                     f"BLASTBOX_POOL_RUNTIME={pool!r} is not a known runtime "
                     f"({', '.join(sorted(_KNOWN_POOL_RUNTIMES))})", doc)
    if pool == "cascade":
        from blastbox.host.runtime.cascade import _parse_tiers  # noqa: PLC0415

        try:
            # The dispatcher's own parser: 'backend:capacity', capacity >= 1, names as given
            # (select_runtime_by_name is case-sensitive).
            members = [name for name, _cap in _parse_tiers(host.env.get("BLASTBOX_POOL_TIERS", ""))]
        except Exception as exc:  # noqa: BLE001 -- CascadeMisconfigured; report, never raise
            return Check("pool-runtime", Status.FAIL, f"BLASTBOX_POOL_TIERS: {exc}", doc)
        if not members:
            return Check("pool-runtime", Status.FAIL,
                         "BLASTBOX_POOL_RUNTIME=cascade but BLASTBOX_POOL_TIERS is empty", doc)
        def _bad(m: str) -> bool:
            return m in ("cascade", "none") or m not in _KNOWN_POOL_RUNTIMES

        if _bad(members[0]):
            return Check("pool-runtime", Status.FAIL,
                         f"BLASTBOX_POOL_TIERS primary {members[0]!r} is unknown/invalid; the "
                         "dispatcher refuses the cascade", doc)
        static_why = _static_refusal(host) if "static" in members else ""
        if members[0] == "static" and static_why:
            return Check("pool-runtime", Status.FAIL,
                         f"BLASTBOX_POOL_TIERS primary 'static' is unavailable ({static_why}); the "
                         "dispatcher refuses the cascade", doc)
        dropped = [m for m in members[1:] if _bad(m)]
        # build_cascade_runtime skips an overflow tier its selector refuses at startup, so the
        # style/TLS mix is judged on the tiers it admits, as CascadingRuntime does.
        gone = set(skipped) | ({"static"} if static_why else set())
        unused = list(dict.fromkeys(m for m in members[1:] if m in gone and m != members[0]))
        members = [m for m in members if not _bad(m) and m not in unused]
        local = {m for m in members if m in ("firecracker", "gvisor")}
        if local and len(local) != len(set(members)):
            return Check("pool-runtime", Status.FAIL,
                         "BLASTBOX_POOL_TIERS mixes file-handshake (firecracker/gvisor) and "
                         "network-endpoint (static/aws-*) tiers; the dispatcher refuses a mixed "
                         "cascade (it starts only if the odd tier is an overflow member that is "
                         "unavailable at startup and gets skipped)", doc)
        mtls = {m for m in members if m in ("static", "aws-ec2", "aws-ec2-hibernate")}
        public = {m for m in members if m.startswith("aws-lambda")}
        if host.env.get("BLASTBOX_DISPATCH_TLS_CA", "").strip() and mtls and public:
            # CascadingRuntime.ssl_context refuses worker-mTLS and public-TLS tiers together.
            return Check("pool-runtime", Status.FAIL,
                         f"with BLASTBOX_DISPATCH_TLS_CA set, {', '.join(sorted(mtls))} use worker "
                         f"mTLS but {', '.join(sorted(public))} public TLS: the dispatcher refuses "
                         "the mixed cascade (use separate pools)", doc)
        if dropped or unused:
            # build_cascade_runtime skips an unavailable overflow tier at startup and boots
            # on the rest -- a typo there silently shrinks the pool.
            why = [f"{', '.join(dropped)} unknown"] if dropped else []
            why += [f"{', '.join(unused)} unavailable at startup"] if unused else []
            return Check("pool-runtime", Status.WARN,
                         f"BLASTBOX_POOL_TIERS overflow member(s) {'; '.join(why)}: the dispatcher "
                         f"skips them and runs on {', '.join(dict.fromkeys(members))}", doc)
        return Check("pool-runtime", Status.PASS, f"cascade of {', '.join(members)}")
    if pool == "static" and (refusal := _static_refusal(host)):
        # build_warm_pool selects a non-cascade pool with require_available, like a primary.
        return Check("pool-runtime", Status.FAIL,
                     f"BLASTBOX_POOL_RUNTIME=static is unavailable ({refusal}); the dispatcher "
                     "refuses to start", doc)
    return Check("pool-runtime", Status.PASS, f"BLASTBOX_POOL_RUNTIME={pool}")


def _check_gvisor_rootfs(host: HostView) -> Check:
    """The exported rootfs tree the warm gVisor tier boots its base from (read exactly as
    gvisor_snapshot_runtime does: raw, default /var/lib/blastbox/gvisor-rootfs)."""
    doc = f"{DOC}#gvisor-runsc"
    rootfs = host.env.get("BLASTBOX_GVISOR_ROOTFS", "/var/lib/blastbox/gvisor-rootfs")
    entries = host.listdir(rootfs) if rootfs else None
    if entries:
        # The runtime's own stamp gate (select_gvisor_snapshot_runtime): a rootfs stamped for
        # another release/arch/runtime is refused; an unstamped (legacy) one is allowed.
        problem = host.guest_problem(rootfs, "gvisor")
        if problem:
            # facts["refused"]: the runtime refuses this tier at selection (a cascade drops it).
            return Check("gvisor-rootfs", Status.FAIL, f"rootfs {rootfs}: {problem}", doc,
                         {"refused": True})
        return Check("gvisor-rootfs", Status.PASS, f"rootfs {rootfs}")
    pool = host.env.get("BLASTBOX_POOL_RUNTIME", "").strip().lower()
    selected = pool == "gvisor" or (pool == "cascade" and "gvisor" in _cascade_members(host.env))
    return Check("gvisor-rootfs", Status.FAIL if selected else Status.WARN,
                 f"gVisor rootfs {rootfs!r} is missing or empty: the warm tier cannot boot a base"
                 + ("" if selected else " (check from the gVisor dispatcher's environment)"),
                 doc)


def _check_gvisor_rootless(host: HostView) -> Check | None:
    """The warm gVisor tier refuses BLASTBOX_GVISOR_ROOTLESS outright: it needs ``runsc
    restore``, which gVisor does not support rootless. No AppArmor/userns prep fixes that."""
    raw = host.env.get("BLASTBOX_GVISOR_ROOTLESS", "").strip().lower()
    if raw not in ("1", "true", "yes", "on"):
        return None
    return Check("gvisor-rootless", Status.FAIL,
                 "BLASTBOX_GVISOR_ROOTLESS is set, but the warm gVisor tier needs `runsc "
                 "restore`, which gVisor does not support rootless; the tier refuses to start. "
                 "Run it rootful (unset BLASTBOX_GVISOR_ROOTLESS)", f"{DOC}#gvisor-runsc")


#: subuid owners that are container runtimes' own pools: a range inside one is theirs to hand out.
_FOREIGN_SUBID_OWNERS = frozenset({"root", "containers", "dockremap", "lxd", "incus"})


def _subid_cover(text: str | None, base: int, size: int) -> tuple[list[str], list[str]]:
    """``(covering, overlapping)`` owners in an /etc/subuid-style file, each owner's lines merged
    first (``usermod --add-subuids`` can split one reservation): owners whose ranges hold all of
    ``base..base+size-1``, and owners that share only part of it."""
    spans: dict[str, list[tuple[int, int]]] = {}
    for line in (text or "").splitlines():
        fields = line.strip().split(":")
        if len(fields) != 3 or line.lstrip().startswith("#"):
            continue
        try:
            start, count = int(fields[1]), int(fields[2])
        except ValueError:
            continue
        if count > 0:
            spans.setdefault(fields[0], []).append((start, start + count))
    cover: list[str] = []
    overlap: list[str] = []
    end = base + size
    for owner, ranges in spans.items():
        merged: list[list[int]] = []
        for lo, hi in sorted(ranges):
            if merged and lo <= merged[-1][1]:
                merged[-1][1] = max(merged[-1][1], hi)
            else:
                merged.append([lo, hi])
        if any(lo <= base and end <= hi for lo, hi in merged):
            cover.append(owner)
        elif any(lo < end and base < hi for lo, hi in merged):
            overlap.append(owner)
    return cover, overlap


_USERNS_UNREACHABLE = "rootfs unreachable by the user-namespaced gofer"
#: gVisor 3c4b2ad ("gofer: open volumes from the initial userns", 2024-11-08): before it the
#: namespaced gofer opened bind sources itself and could not reach the 0700 per-slot dirs.
_USERNS_MIN_RUNSC = 20241108


def _runsc_older_than_userns_volumes(host: HostView) -> str:
    name = host.env.get("BLASTBOX_GVISOR_RUNSC", "runsc")
    path = host.which(name) if name and name == name.strip() else None
    proc = host.run([path, "--version"]) if path else None
    m = re.search(r"release-(\d{8})", (proc.stdout + proc.stderr) if proc else "")
    if m and int(m.group(1)) < _USERNS_MIN_RUNSC:
        return (f"runsc release-{m.group(1)} predates release-{_USERNS_MIN_RUNSC} (gofer opens "
                "volumes from the initial userns): every base boot fails binding the 0700 "
                "per-slot dirs; upgrade runsc")
    return ""


def _ids_in_range(text: str | None, base: int, size: int) -> list[str]:
    """``name:id`` of /etc/passwd- or /etc/group-style entries whose id falls in the range."""
    out = []
    for line in (text or "").splitlines():
        fields = line.split(":")
        if len(fields) >= 3 and fields[2].strip().isdigit() and \
                base <= int(fields[2]) < base + size:
            out.append(f"{fields[0]}:{fields[2]}")
    return out


def _check_gvisor_userns(host: HostView) -> Check | None:
    """BLASTBOX_GVISOR_USERNS_HOST_BASE (warm tier): the value the runtime accepts, the id range
    reserved in /etc/subuid + /etc/subgid, and the rootfs reachable by the mapped uid."""
    from blastbox.host.runtime.gvisor_snapshot import (  # noqa: PLC0415
        USERNS_ENV,
        USERNS_SIZE,
        parse_userns_host_base,
        userns_rootfs_problem,
    )

    doc = f"{DOC}#warm-gvisor-in-a-user-namespace"
    if not host.env.get(USERNS_ENV, "").strip():
        return None
    base, problem = parse_userns_host_base(host.env[USERNS_ENV])
    if base is None:
        return Check("gvisor-userns", Status.FAIL,
                     f"{problem}: the warm tier refuses to start (it will not fall back to a "
                     "sandbox running as real host root)", doc)
    ids = f"{base}..{base + USERNS_SIZE - 1}"
    span = f"guest 0..{USERNS_SIZE - 1} -> host {ids}"
    rootfs = host.env.get("BLASTBOX_GVISOR_ROOTFS", "/var/lib/blastbox/gvisor-rootfs")
    if _sysctl(host, "/proc/sys/user/max_user_namespaces") == "0":
        # The limit applies to uid 0 too (user_namespaces(7)): rootful runsc cannot create it.
        return Check("gvisor-userns", Status.FAIL,
                     "user.max_user_namespaces=0: runsc cannot create the sandbox's user "
                     "namespace (the limit binds root too); the warm tier refuses to start", doc)
    ok, why = userns_rootfs_problem(rootfs, base, stat=host.stat_path, realpath=host.realpath,
                                    readlink=host.readlink)
    if ok is False:
        return Check("gvisor-userns", Status.FAIL,
                     f"{_USERNS_UNREACHABLE}: {why}; the warm tier refuses to start", doc)
    warnings: list[str] = []
    old_runsc = _runsc_older_than_userns_volumes(host)
    if old_runsc:
        warnings.append(old_runsc)
    for path, kind in (("/etc/passwd", "user"), ("/etc/group", "group")):
        inside = _ids_in_range(host.read(path), base, USERNS_SIZE)
        if inside:
            # Owner AND group in the range = the sandbox's namespace caps override DAC on them.
            warnings.append(f"{path} has {kind}(s) inside {ids}: {', '.join(inside[:5])} "
                            "(an escape's namespace capabilities reach files they own; directory-"
                            "service ids are not checked)")
    if ok is None:
        warnings.append(f"cannot verify rootfs {rootfs} is reachable by host uid {base} ({why}; "
                        "run preflight as root)")
    holders: dict[str, list[str]] = {}
    for path in ("/etc/subuid", "/etc/subgid"):
        text = host.read(path)
        if text is None:
            warnings.append(f"{path} unreadable")
            continue
        cover, overlap = _subid_cover(text, base, USERNS_SIZE)
        holders[path] = cover
        if len(cover) > 1 or (cover and overlap):
            # Two owners of the range: another user/daemon allocates these ids too.
            overlap = [*cover, *overlap]
        if overlap == overlap[:1] and not cover and overlap \
                and overlap[0] not in _FOREIGN_SUBID_OWNERS:
            warnings.append(f"{path}: {overlap[0]} holds only part of {ids} (if that is the "
                            "blastbox reservation, extend it; otherwise those ids are shared "
                            "with another user/daemon)")
        elif overlap:
            warnings.append(f"{path}: {', '.join(overlap)} each allocate ids in {ids} "
                            "(ids shared with another user/daemon)")
        elif cover and cover[0] in _FOREIGN_SUBID_OWNERS:
            warnings.append(f"{path}: {ids} lies inside {cover[0]}'s range, a container "
                            "runtime's pool it hands out (reserve a separate range)")
        elif not cover:
            warnings.append(f"{path} reserves no range holding {ids} (rootful "
                            "runsc maps it anyway, but useradd/podman/a remapped dockerd may hand "
                            "the same ids out)")
    uid_owner, gid_owner = holders.get("/etc/subuid", []), holders.get("/etc/subgid", [])
    if len(uid_owner) == 1 and len(gid_owner) == 1 and uid_owner != gid_owner:
        warnings.append(f"/etc/subuid reserves {ids} for {uid_owner[0]} but /etc/subgid for "
                        f"{gid_owner[0]}: one of them is another account's ids")
    owners = sorted({*uid_owner, *gid_owner})
    # subuid(5) owners are login names OR numeric uids; either names a real account.
    accounts: set[str] = set()
    for line in (host.read("/etc/passwd") or "").splitlines():
        fields = line.split(":")
        accounts.add(fields[0])
        if len(fields) > 2:
            accounts.add(fields[2].strip())
    real = [o for o in owners if o in accounts]
    if real:
        # newuidmap/newgidmap authorise the NAMED account to map these ids into its own userns:
        # that account could become host uid BASE and signal the warm sandbox processes.
        warnings.append(f"reserved for {', '.join(real)}, a real account in /etc/passwd: "
                        "newuidmap lets it map these ids, i.e. become the sandbox's host uid; "
                        "reserve them under a name no account has")
    if warnings:
        return Check("gvisor-userns", Status.WARN, f"{span}; " + "; ".join(warnings), doc)
    return Check("gvisor-userns", Status.PASS,
                 f"{span}, reserved for {', '.join(owners)} in /etc/subuid + /etc/subgid "
                 f"(not an /etc/passwd account), rootfs {rootfs} reachable")


_KVM_MISSING = "/dev/kvm missing"


def _check_kvm(host: HostView) -> Check:
    doc = f"{DOC}#firecracker"
    if not host.exists("/dev/kvm"):
        return Check("kvm", Status.FAIL,
                     f"{_KVM_MISSING}: no hardware virtualisation (BIOS VT-x/AMD-V, "
                     "kvm_intel/kvm_amd module, or nested virt on a VM host)", doc)
    if not host.rw_access("/dev/kvm"):
        return Check("kvm", Status.FAIL,
                     f"/dev/kvm not read/write for uid {os.getuid()}: add the dispatcher user "
                     "to the kvm group (or pass --device /dev/kvm to its container)", doc)
    if host.euid == 0:
        return Check("kvm", Status.PASS,
                     "/dev/kvm present (running as root, so the dispatcher user's access is "
                     "NOT verified: it must be in the kvm group)", doc)
    return Check("kvm", Status.PASS, "/dev/kvm present and read/write")


def _check_firecracker(host: HostView) -> Check:
    from blastbox.host.runtime.firecracker import _MIN_FC_VERSION  # noqa: PLC0415

    doc = f"{DOC}#firecracker"
    name = host.env.get("BLASTBOX_FC_BIN", "").strip() or "firecracker"
    path = host.which(name)
    if path is None:
        return Check("firecracker", Status.FAIL,
                     f"firecracker binary {name!r} not found/executable", doc)
    proc = host.run([path, "--version"])
    text = (proc.stdout + proc.stderr) if proc else ""
    m = re.search(r"\bv?(\d+)\.(\d+)\.(\d+)", text)
    minimum = ".".join(map(str, _MIN_FC_VERSION))
    if not m:
        # firecracker_available() treats an unknown version as unusable: the tier is refused.
        why = "did not run" if proc is None else f"printed no version (rc={proc.returncode})"
        return Check("firecracker", Status.FAIL,
                     f"{path} --version {why}; the runtime refuses a firecracker whose version "
                     f"it cannot read (need >= {minimum})", doc)
    ver = (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    shown = ".".join(map(str, ver))
    if ver < _MIN_FC_VERSION:
        return Check("firecracker", Status.FAIL,
                     f"{path}: v{shown} is older than the required v{minimum} "
                     "(virtio-rng entropy device DoS on older releases)", doc)
    return Check("firecracker", Status.PASS, f"{path}: v{shown}")


def _fc_jailed(env: Mapping[str, str]) -> bool:
    """Jailing on (the default) -- or a bad value, which fc-jailer reports as a FAIL."""
    from blastbox.host.runtime.fc_jail import JailSettings  # noqa: PLC0415

    try:
        return JailSettings.from_env(dict(env)).enabled
    except ValueError:
        return True


#: Helper ``hello`` failures that leave the FC tier UNDECIDED, as runtime.firecracker._jail_client
#: judges them (a host-I/O JailError that is not decided, or the helper at its client cap): it
#: raises FCHelperNoVerdict, so a cascade DEFERS an overflow FC tier and retries it. ``forbidden``
#: and a hello ``protocol`` skew (decided=True) are decided (the tier is dropped); so is anything
#: else. A garbled/truncated reply is ``protocol`` WITHOUT decided: RealHost.jail_hello reports
#: it as ``protocol-transient``.
_JAIL_UNDECIDED = frozenset({"unreachable", "timeout", "refused", "internal", "busy",
                             "exhausted", "protocol-transient"})


#: AG3: what a networked pool whose helper cannot serve its uplink does at startup.
_NET_OFFLINE = "the FC tier starts offline; egress runs cold"


def _uplink_list_valid(env: Mapping[str, str]) -> bool:
    """BLASTBOX_FC_NET_UPLINK (and every fc_uplink=) parse: an invalid one still refuses."""
    from blastbox.host.netpolicy import fc_net_uplinks  # noqa: PLC0415

    try:
        fc_net_uplinks(env)
    except ValueError:
        return False
    return True


def _runtime_reads_fc_net_uplink() -> bool:
    """AG6 (marla full2): whether THIS release's FC runtime reads BLASTBOX_FC_NET_UPLINK. The
    networked checks judge a pool only against a runtime that can run one; without it a
    networked pool boots offline exactly as before, so they skip."""
    import dataclasses  # noqa: PLC0415

    from blastbox.host.runtime.firecracker import FCConfig  # noqa: PLC0415

    return "fc_net_uplink" in {f.name for f in dataclasses.fields(FCConfig)}


def _check_fc_jailer(host: HostView) -> Check:
    """The Firecracker jail helper: ON by default, and the FC tier fails closed without it."""
    from blastbox.host.runtime.fc_jail import ENV_JAILER, JailSettings, opt_out_hint  # noqa: PLC0415
    from blastbox.host.runtime.firecracker import _MIN_FC_VERSION  # noqa: PLC0415

    doc = f"{DOC}#firecracker-jail-helper"
    try:
        settings = JailSettings.from_env(dict(host.env))
    except ValueError as exc:
        return Check("fc-jailer", Status.FAIL, f"{exc}; the dispatcher refuses to start", doc)
    if not settings.enabled:
        return Check("fc-jailer", Status.WARN,
                     f"{ENV_JAILER}=off: firecracker runs UNJAILED as the dispatcher uid, sharing "
                     "its filesystem view, cgroup and network namespace with every other slot",
                     doc)
    # As resolve_mem_dir() reads them (a path; a truthy toggle).
    mem_knobs = ([k for k in ("BLASTBOX_SNAPSHOT_MEM_DIR",) if host.env.get(k, "").strip()]
                 + [k for k in ("BLASTBOX_SNAPSHOT_MEM_TMPFS",) if host.env.get(k, "").strip()
                    .lower() not in ("", "0", "false", "no")])
    info, code, detail = host.jail_hello(settings.socket_path)
    if info is None:
        # The helper never allows uid 0: it says "forbidden" (an older helper just closed the
        # connection: "refused"). For a root preflight that is the expected answer, not a fault.
        if code in ("forbidden", "refused") and host.euid == 0:
            missing = (_root_missing_uplinks(host, settings.socket_path)
                       if _runtime_reads_fc_net_uplink() else "")
            if missing and not (mem_knobs and _warm_snapshot(host.env)):
                # AG3: an undeclared uplink starts the tier OFFLINE (the dispatcher's ERROR);
                # only an invalid BLASTBOX_FC_NET_UPLINK still refuses it. AH4: the jailer
                # mem-knob refusal below is checked first, as the dispatcher-uid branch does.
                return (Check("fc-jailer", Status.WARN, f"{missing}; {_NET_OFFLINE}", doc)
                        if _uplink_list_valid(host.env) else
                        Check("fc-jailer", Status.FAIL, missing, doc))
            if mem_knobs and _warm_snapshot(host.env):
                return Check("fc-jailer", Status.FAIL,
                             f"{' / '.join(mem_knobs)} cannot apply under the jailer: jailed "
                             "snapshots live in the jail helper's --chroot-base; the warm "
                             f"snapshot tier refuses to start. {opt_out_hint()}", doc)
            return Check("fc-jailer", Status.WARN,
                         f"jail helper at {settings.socket_path} answers only the dispatcher "
                         "uid(s) it allows; run preflight as that uid (e.g. inside the "
                         "dispatcher container) to verify it", doc)
        if code in _JAIL_UNDECIDED:
            # Could not be ASKED: never an unjailed fallback, but not a verdict either -- unless
            # FCConfig refuses the config first (fc-guest names it): then the tier never asks.
            overflow = ("a cascade overflow one is dropped anyway: its Firecracker config is "
                        "refused before the helper is asked (see fc-guest)"
                        if _fc_config_refusal(host.env) else
                        "a cascade overflow one is deferred and retried" + (
                            f" (and then refused for {' / '.join(mem_knobs)}, which cannot apply "
                            "under the jailer)" if mem_knobs and _warm_snapshot(host.env) else ""))
            return Check("fc-jailer", Status.FAIL,
                         f"jail helper not reachable at {settings.socket_path} ({code}: "
                         f"{detail}); the Firecracker tier fails closed until it answers -- an "
                         "only or primary firecracker tier refuses to start (retry once the "
                         f"helper is up), {overflow}. {opt_out_hint()}", doc,
                         {"undecided": True})
        return Check("fc-jailer", Status.FAIL,
                     f"jail helper not usable at {settings.socket_path} ({code}: {detail}); the "
                     f"Firecracker tier fails closed at startup. {opt_out_hint()}", doc)
    # Only once the helper ANSWERED: select_snapshot_runtime asks it before this refusal.
    if mem_knobs and _warm_snapshot(host.env):
        # As the snapshot runtime refuses it at startup: jailed snapshots are the helper's.
        return Check("fc-jailer", Status.FAIL,
                     f"{' / '.join(mem_knobs)} cannot apply under the jailer: jailed snapshots "
                     "live in the jail helper's --chroot-base (put THAT on tmpfs to preload "
                     f"them); the warm snapshot tier refuses to start. {opt_out_hint()}", doc)
    raw = str(info.get("firecracker", ""))
    m = re.match(r"^(\d+)\.(\d+)\.(\d+)$", raw)
    ver = (int(m.group(1)), int(m.group(2)), int(m.group(3))) if m else None
    minimum = ".".join(map(str, _MIN_FC_VERSION))
    if ver is None or ver < _MIN_FC_VERSION:
        return Check("fc-jailer", Status.FAIL,
                     f"the jail helper runs firecracker {raw or 'of unknown version'}; need >= "
                     f"{minimum}", doc)
    net_problem, net_text, down = _jail_net_offer_branch(info, host.env)
    if not _runtime_reads_fc_net_uplink():
        net_problem = ""                    # AG6: this runtime boots every pool offline
    if net_problem and not down and _uplink_list_valid(host.env):
        # AG3 (marla full2): no net/1, or the uplink not offered -- the dispatcher starts the
        # FC tier OFFLINE (ERROR) and re-decides at each base rebuild; preflight's exit code
        # matches it (Z9/AA1). fc-net keeps its per-uplink verdicts.
        return Check("fc-jailer", Status.WARN,
                     f"jail helper at {settings.socket_path} cannot serve this networked "
                     f"Firecracker pool: {net_problem}; {_NET_OFFLINE}{net_text}", doc)
    if net_problem:
        # AB2 (marla round 11): a DOWN uplink is still listed in hello, so the runtime ADMITS
        # the tier -- not a startup gate (fc-net then keeps its FAIL through _SKIP_ONLY).
        return Check("fc-jailer", Status.FAIL,
                     f"jail helper at {settings.socket_path} cannot serve this networked "
                     f"Firecracker pool: {net_problem}", f"{doc}",
                     {"admitted": True} if down else None)
    transient = _transient_uplink_notes(info, host.env) if _runtime_reads_fc_net_uplink() else []
    if transient:
        return Check("fc-jailer", Status.WARN,
                     f"jail helper at {settings.socket_path}: {'; '.join(transient)}{net_text}",
                     doc)
    if not info.get("apparmor"):
        return Check("fc-jailer", Status.WARN,
                     f"jail helper at {settings.socket_path} (firecracker v{raw}) runs WITHOUT "
                     "per-jail AppArmor profiles (AppArmor off on this kernel, or --apparmor "
                     f"off){net_text}", doc)
    return Check("fc-jailer", Status.PASS,
                 f"jail helper at {settings.socket_path}: firecracker v{raw}, per-jail "
                 f"AppArmor{net_text}")


def _transient(entry: Mapping[str, object]) -> bool:
    """AK1: the helper marks a host read that merely failed (a timed-out dump) ``transient:``."""
    return str(entry.get("error") or "").startswith("transient:")


def _transient_uplink_notes(info: Mapping[str, object], env: Mapping[str, str]) -> list[str]:
    """A WARN note per uplink of this pool whose last host read failed transiently."""
    raw = info.get("uplinks")
    if not isinstance(raw, Mapping):
        return []
    return [f"uplink {n}: {raw[n].get('error')} (last host read failed transiently; next spawn "
            "re-reads)" for n in _pool_uplinks(env)
            if isinstance(raw.get(n), Mapping) and raw[n].get("netns_ino") is not None
            and _transient(raw[n])]


def _jail_net_offer(info: Mapping[str, object], env: Mapping[str, str]) -> tuple[str, str]:
    """``(problem, summary)`` for the helper's net/1 offer against the uplinks this dispatcher's
    personalities use. ``summary`` is appended to fc-jailer's detail; ``problem`` fails it."""
    problem, text, _down = _jail_net_offer_branch(info, env)
    return problem, text


def _jail_net_offer_branch(info: Mapping[str, object], env: Mapping[str, str]
                           ) -> tuple[str, str, bool]:
    """_jail_net_offer, plus WHICH branch fired: True only for a LISTED but DOWN uplink (F3d)
    -- the one refusal select_snapshot_runtime does not make (it admits any listed uplink)."""
    from blastbox.host.netpolicy import fc_net_uplinks  # noqa: PLC0415
    from blastbox.host.runtime.fc_jail_helper import NET_FEATURE  # noqa: PLC0415

    features = info.get("features")
    feats = [str(f) for f in features] if isinstance(features, list) else []
    raw = info.get("uplinks")
    offered: dict[str, Mapping[str, object]] = (
        {str(k): v for k, v in raw.items() if isinstance(v, Mapping)}
        if NET_FEATURE in feats and isinstance(raw, Mapping) else {})
    text = ""
    if feats:
        text = f"; features {', '.join(feats)}"
        if offered:
            text += "; uplinks " + ", ".join(f"{n} ({offered[n].get('kind')})"
                                             for n in sorted(offered))
    try:
        fc_net_uplinks(env)                        # validates BLASTBOX_FC_NET_UPLINK
    except ValueError as exc:
        return str(exc), text, False
    wanted = _pool_uplinks(env)
    if not wanted:
        return "", text, False
    if NET_FEATURE not in feats:
        return (f"it does not offer {NET_FEATURE} (networked jails); the pool's uplinks "
                f"{', '.join(wanted)} need a helper that does"), text, False
    missing = [n for n in wanted if n not in offered]
    if missing:
        return (f"uplink(s) {', '.join(missing)} not declared on the helper (--uplink "
                f"NAME=/run/netns/<gateway netns>,exit=tor|openvpn|wireguard); "
                f"it offers {', '.join(sorted(offered)) or 'none'}"), text, False
    if info.get("identity") in _WEAK_IDENTITIES:
        # Ruling B (marla round 5): no uplink is offered, by design -- the warm tier serves
        # offline and egress runs cold. fc-net WARNs; this is not a refusal.
        return "", text + f"; {_weak_note(info.get('identity'))}", False
    if any("exit" in offered[n] and not offered[n].get("exit") for n in wanted):
        # AD3-S: the helper disabled the uplink (no exit= declared) -- the tier runs offline,
        # like a weak identity; fc-net WARNs naming the helper's error.
        return "", text + "; " + "; ".join(
            f"uplink {n}: {offered[n].get('error') or 'declares no exit'}" for n in wanted
            if "exit" in offered[n] and not offered[n].get("exit")), False
    # AJ1: a LISTED uplink can still refuse every networked spawn -- the helper names why in
    # ``error`` (a host read that fails closed, e.g. every destination local): down too. AK1:
    # only a DEFINITE error; a transient one is re-read at the next spawn (fc-jailer WARNs).
    down = [n for n in wanted if offered[n].get("netns_ino") is None
            or (offered[n].get("error") and not _transient(offered[n]))]
    if down:
        # Z8 (marla full sweep): the helper's own reason (a pool overlap, a failed sweep, a
        # gateway route conflict) when it gave one; the gateway hint only when it did not.
        why = [f"{n}: {offered[n]['error']}" for n in down if offered[n].get("error")]
        bare = [n for n in down if not offered[n].get("error")]
        parts = [f"uplink {w}" for w in why]
        if bare:
            parts.append(f"uplink(s) {', '.join(bare)}: gateway netns absent or failed "
                         "verification (is the gateway container up and bound under "
                         "/run/netns?)")
        return "; ".join(parts), text, True
    return "", text, False


#: Host-firewall objects only a blastbox FC data plane would name: the gateway-side veth peers
#: (bbu<11 hex>), and the retired fc-netd objects (taps bfc<11 hex>, chains BFCN_/BFCI_/BFCF_*,
#: BBVM_/BBVMIN_*) -- whole names only, never a prefix of an IPv6 group. Will's standing rule is
#: that blastbox never writes the host firewall; this guard reads it to prove that.
_HOST_RULESET_FC = re.compile(
    r"\b(bbu[0-9a-f]{11}|bfc[0-9a-f]{11}|BFC[NIF]_\w+|BBVM(IN)?_\w+)\b")


def _host_ruleset_guard(host: HostView) -> tuple[str, str]:
    """``(problem, note)``: a blastbox FC object in the host's iptables/nft ruleset (a FAIL), or
    why the ruleset could not be read. Read-only listings; never a rule change."""
    read: list[str] = []
    hits: list[str] = []
    for tool, tail in (("iptables-save", ()), ("ip6tables-save", ()), ("nft", ("list", "ruleset"))):
        path = host.which(tool)
        if path is None:
            continue
        res = host.run([path, *tail])
        if res is None or res.returncode != 0:
            continue
        read.append(tool)
        for line in res.stdout.splitlines():
            if _HOST_RULESET_FC.search(line):
                hits.append(f"{tool}: {line.strip()[:120]}")
    if hits:
        return ("the host firewall holds blastbox Firecracker objects (" + "; ".join(hits[:3])
                + "): blastbox must never write the host firewall -- remove them, and the "
                "fc-netd deployment that made them"), ""
    if not read:
        return "", "the host ruleset could not be read (run preflight as root on the host)"
    return "", ""


def _ip_forwarding(text: str | None) -> int | None:
    """``/proc/<pid>/net/snmp`` Ip Forwarding: 1 = forwarding, 2 = not."""
    rows = [ln.split() for ln in (text or "").splitlines() if ln.startswith("Ip:")]
    if len(rows) < 2 or "Forwarding" not in rows[0]:
        return None
    try:
        return int(rows[1][rows[0].index("Forwarding")])
    except (IndexError, ValueError):
        return None


def _netdev_names(text: str | None) -> list[str]:
    return [ln.split(":", 1)[0].strip() for ln in (text or "").splitlines()[2:] if ":" in ln]


def _pool_uplinks(env: Mapping[str, str]) -> list[str]:
    """The uplink THIS pool's bases boot with (BLASTBOX_FC_NET_UPLINK), as a 0/1-item list."""
    from blastbox.host.netpolicy import ENV_FC_NET_UPLINK  # noqa: PLC0415

    name = env.get(ENV_FC_NET_UPLINK, "").strip()
    return [name] if name else []


#: Helper identities under which no uplink is offered (rulings B and M).
_WEAK_IDENTITIES = ("inode", "pending")


def _weak_note(identity: object) -> str:
    if identity == "pending":
        return ("netns identity pending (no definite NS_GET_ID/SO_NETNS_COOKIE answer yet; "
                "treated as a weak netns identity until it latches): " + _WEAK_TAIL)
    return _WEAK_IDENTITY_NOTE


_WEAK_TAIL = ("the jail helper offers no uplink, the FC warm tier serves offline jobs only "
              "and egress runs cold")
_WEAK_IDENTITY_NOTE = ("weak netns identity (the kernel lacks NS_GET_ID and SO_NETNS_COOKIE, "
                       "needs >=5.14): the jail helper offers no uplink, the FC warm tier "
                       "serves offline jobs only and egress runs cold")


def _uplink_map_doc(host: HostView, socket_path: str) -> "dict[str, object] | None":
    from blastbox.host.runtime.fc_jail_helper import uplink_map_path  # noqa: PLC0415

    raw = host.read(str(uplink_map_path(Path(socket_path))))
    if raw is None:
        return None
    try:
        data = json.loads(raw)
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


def _read_uplink_map(host: HostView, socket_path: str) -> "dict[str, Mapping[str, object]] | None":
    """The jail helper's root-readable uplink map (``<socket>.uplinks.json``): what
    a ROOT preflight uses instead of a hello, which the helper never answers for uid 0."""
    data = _uplink_map_doc(host, socket_path)
    ups = data.get("uplinks") if data is not None else None
    if not isinstance(ups, dict):
        return None
    return {str(k): v for k, v in ups.items() if isinstance(v, Mapping)}


def _root_missing_uplinks(host: HostView, socket_path: str) -> str:
    """For fc-jailer as root: why the helper cannot serve this networked pool ('' = it can, or
    this cannot be told here)."""
    from blastbox.host.netpolicy import fc_net_uplinks  # noqa: PLC0415

    try:
        fc_net_uplinks(host.env)
    except ValueError as exc:
        return str(exc)
    wanted = _pool_uplinks(host.env)
    declared = _read_uplink_map(host, socket_path) if wanted else None
    if not wanted or declared is None:
        return ""
    missing = [n for n in wanted if n not in declared]
    return (f"jail helper at {socket_path} does not declare uplink(s) {', '.join(missing)} "
            f"(its uplinks.json lists {', '.join(sorted(declared)) or 'none'}); add --uplink "
            "NAME=/run/netns/<gateway netns>,exit=tor|openvpn|wireguard to it") if missing else ""


def _warm_routing_note(env: Mapping[str, str], wanted: "Sequence[str]",
                       exit: "str | None" = None) -> str:
    """Z11 (marla full sweep): why this networked pool routes nothing warm -- no declared
    personality passes the runtime's own gate on its uplink -- naming each personality that
    names the uplink but would not route warm, with warm_refusal's reason ('' = one does).
    ``exit`` is the uplink's ROOT-declared exit (hello / uplinks.json); None = not known here,
    judged as if each label matched. A label that differs from it routes cold (AC-S)."""
    from blastbox.host.netpolicy import (  # noqa: PLC0415
        Personality,
        fc_uplink,
        parse_personalities,
    )
    from blastbox.host.runtime.fc_guest_net import warm_refusal  # noqa: PLC0415

    if not wanted:
        return ""
    uplink = wanted[0]
    try:
        personalities = [p for name, p in parse_personalities(env).items() if name != "none"]
    except ValueError:
        return ""
    def why(p: "Personality") -> str:
        return warm_refusal(p, uplink, p.exit_driver if exit is None else exit)

    online = [p for p in personalities if p.exit_driver not in ("none", "drop")]
    # AC-S: a personality on this uplink whose exit is not what its gateway IS routes cold --
    # loud at deploy, whether or not another one routes warm.
    mismatch = [f"{p.name} routes cold: exit mismatch ({why(p)})" for p in online
                if exit is not None and fc_uplink(p) == uplink and p.exit_driver != exit]
    # AA4: an offline exit (none/drop) is never networked by the dispatcher, so it does not
    # count as routing warm -- even though the guest helper accepts it.
    if any(not why(p) for p in online):
        return "; ".join(mismatch)
    mismatched = {p.name for p in online
                  if exit is not None and fc_uplink(p) == uplink and p.exit_driver != exit}
    named = [f"{p.name} ({why(p)})" for p in online
             if fc_uplink(p) == uplink and p.name not in mismatched]
    note = f"no personality routes warm on uplink {uplink}: egress on this pool runs cold"
    # AD5: "add fc_uplink=" helps only a personality that does not name the uplink yet (or
    # when there is none); it is wrong advice for ones that already do but mismatch its exit.
    if not online or any(fc_uplink(p) != uplink for p in online):
        note += f" -- add fc_uplink={uplink}"
    if named:
        note += f"; not routed warm: {', '.join(named)}"
    return "; ".join([*mismatch, note])     # the mismatch list LEADS (AD5)


def _check_fc_net(host: HostView) -> Check | None:
    """fc-net, plus AG4 (marla full2): a capture-on dispatcher runs every egress job COLD (the
    capture runs only there), so a networked warm pool beside BLASTBOX_NET_CAPTURE WARNs."""
    import dataclasses  # noqa: PLC0415

    from blastbox.host.netpolicy import CAPTURE_COLD_WHY, capture_requested  # noqa: PLC0415

    c = _check_fc_net_offer(host)
    if (c is None or not capture_requested(host.env)
            or not host.env.get("BLASTBOX_FC_NET_UPLINK", "").strip()):
        return c
    note = (f"{CAPTURE_COLD_WHY}: every egress job runs cold and the networked warm pool "
            "serves offline jobs only")
    return dataclasses.replace(c, status=Status.WARN if c.status is Status.PASS else c.status,
                               detail=f"{c.detail}; {note}" if c.detail else note)


def _check_fc_net_offer(host: HostView) -> Check | None:
    """Networked Firecracker (net/1): each uplink this dispatcher's personalities use.

    Split by who runs it, because no single uid can see everything on a real host:
    - as ROOT on the host (the helper refuses root a hello): the helper's ``uplinks.json``
      names each uplink's netns; the gateway is inspected by name -- bound, a live process
      in it, forwarding as its kind demands, no orphaned peers -- and the host ruleset is READ
      to prove no blastbox FC object is in it;
    - as the DISPATCHER uid: the helper's hello is checked for the uplinks; gateway processes
      and the host firewall are not readable from there, so those are left to the root run.
    None when no personality uses an uplink (offline FC is judged exactly as before)."""
    from blastbox.host.netpolicy import fc_net_uplinks  # noqa: PLC0415
    from blastbox.host.runtime.fc_jail import JailSettings  # noqa: PLC0415
    from blastbox.host.runtime.fc_jail_helper import PEER_RE  # noqa: PLC0415

    doc = f"{DOC}#networked-jails-net1-uplinks"
    if not _runtime_reads_fc_net_uplink():
        # AG6: judged against a runtime that cannot run a networked pool, every verdict below
        # would be false -- the pool boots offline and egress runs cold, exactly as before.
        if not host.env.get("BLASTBOX_FC_NET_UPLINK", "").strip():
            return None
        return Check("fc-net", Status.WARN,
                     "skipped: this release's FC runtime does not read BLASTBOX_FC_NET_UPLINK "
                     "(networked warm restores need the networked dispatcher); the FC tier "
                     "boots offline and egress runs cold", doc)
    try:
        named = fc_net_uplinks(host.env)
    except ValueError as exc:
        return Check("fc-net", Status.FAIL, f"{exc}: the FC tier refuses to start", doc)
    if not named:
        return None
    wanted = _pool_uplinks(host.env)
    # The runtime only ever uses THIS pool's uplink: personalities naming another (or any,
    # on an offline pool) run cold -- reported, never a FAIL.
    cold = [u for u in named if u not in wanted]
    cold_note = (f"personalities naming fc_uplink {', '.join(cold)} run cold here: this pool's "
                 f"BLASTBOX_FC_NET_UPLINK is {wanted[0] if wanted else 'unset'}") if cold else ""
    if not wanted:
        return Check("fc-net", Status.WARN, cold_note, doc)
    if not _fc_jailed(host.env):
        return Check("fc-net", Status.WARN,
                     "skipped: networked Firecracker needs the jail helper with net/1 "
                     "(BLASTBOX_FC_JAILER=off runs offline Firecracker only); jobs whose "
                     f"personality names an fc_uplink ({', '.join(wanted)}) are refused by the "
                     "FC tier, never run with direct egress", doc)
    try:
        settings = JailSettings.from_env(dict(host.env))
    except ValueError as exc:
        return Check("fc-net", Status.FAIL, str(exc), doc)
    if host.euid != 0:
        info, code, _ = host.jail_hello(settings.socket_path)
        if info is None:
            return Check("fc-net", Status.WARN,
                         f"the jail helper could not be asked ({code}; see fc-jailer); the "
                         "gateways are inspected by a preflight run as root on the host", doc)
        ups = info.get("uplinks")
        entry = ups.get(wanted[0]) if isinstance(ups, Mapping) else None
        if isinstance(entry, Mapping) and "exit" in entry and not entry.get("exit"):
            # AD3-S: the helper disabled this uplink (no exit= declared): the FC tier builds
            # offline and egress runs cold -- reported, not a refusal.
            return Check("fc-net", Status.WARN,
                         f"uplink {wanted[0]}: {entry.get('error') or 'declares no exit'}: the "
                         "FC warm tier serves offline jobs only and egress runs cold", doc)
        problem, _, down = _jail_net_offer_branch(info, host.env)
        if problem and not down:
            # AG3: no net/1 or the uplink not offered -- the tier starts OFFLINE, like a weak
            # identity or a missing exit= (fc-jailer WARNs the same).
            return Check("fc-net", Status.WARN, f"{problem}; {_NET_OFFLINE}", doc)
        if problem:
            return Check("fc-net", Status.FAIL, problem, doc)
        ups = info.get("uplinks")
        entry = ups.get(wanted[0]) if isinstance(ups, Mapping) else None
        warm_note = _warm_routing_note(host.env, wanted, str(
            (entry or {}).get("exit") or "") if isinstance(entry, Mapping) else None)
        warm_note = "; ".join(n for n in (cold_note, warm_note) if n)
        if info.get("identity") in _WEAK_IDENTITIES:
            # AA5: the weak identity first -- "add fc_uplink" cannot help on this host.
            return Check("fc-net", Status.WARN, "; ".join(
                n for n in (_weak_note(info.get("identity")), warm_note) if n), doc)
        if warm_note:
            return Check("fc-net", Status.WARN, warm_note, doc)
        return Check("fc-net", Status.WARN,
                     f"the jail helper offers {', '.join(wanted)}; the gateway netns, its "
                     "process, forwarding and the host firewall are checked by preflight run "
                     "as root on the host (not readable from this uid)", doc)

    problems: list[str] = []
    notes: list[str] = []
    passed: list[str] = []
    # The host-firewall guard is a host-hygiene fact, independent of netns identity: it runs
    # on every host (ruling I', marla round 7).
    guard, note = _host_ruleset_guard(host)
    if guard:
        problems.append(guard)
    if note:
        notes.append(note)
    identity = (_uplink_map_doc(host, settings.socket_path) or {}).get("identity")
    if identity in _WEAK_IDENTITIES:
        # Rulings I/I': networked warm is off on this host by design -- the gateways cannot
        # fail it, so they are not inspected. Mirrors the dispatcher branch.
        if problems:
            return Check("fc-net", Status.FAIL, "; ".join(problems + notes), doc)
        return Check("fc-net", Status.WARN, "; ".join(
            [_weak_note(identity) + "; gateways not inspected: networked warm is off on "
             "this host", *notes]), doc)
    declared = _read_uplink_map(host, settings.socket_path)
    entries = host.listdir("/run/netns")
    if declared is None:
        notes.append(f"no readable uplinks.json beside {settings.socket_path} (a helper without "
                     "uplinks, or one older than this check): gateways not inspected")
    elif entries is None:
        notes.append("cannot see /run/netns here: run preflight on the host to inspect the "
                     "gateway netns")
    else:
        total_peers = 0
        pids = sorted((n for n in host.listdir("/proc") or [] if n.isdigit()), key=int)
        for name in wanted:
            ent = declared.get(name)
            if ent is None:
                # AG3: the tier starts OFFLINE (fc-jailer WARNs the same), not a refusal.
                notes.append(f"{name}: not declared on the jail helper (--uplink); "
                             f"{_NET_OFFLINE}")
                continue
            netns = str(ent.get("netns", ""))
            path = f"/run/netns/{netns}"
            ino = host.ns_inode(path) if netns in entries else None
            if ino is None:
                problems.append(f"{name}: gateway netns {path} is not bound")
                continue
            pid = next((p for p in pids if host.readlink(f"/proc/{p}/ns/net") == f"net:[{ino}]"),
                       None)
            if pid is None:
                problems.append(f"{name} ({path}): no live process in the gateway netns")
                continue
            fwd = _ip_forwarding(host.read(f"/proc/{pid}/net/snmp"))
            kind = ent.get("kind")
            if kind == "proxy-only" and fwd != 2:
                problems.append(f"{name} ({path}): proxy-only gateway must not forward "
                                f"(Ip Forwarding={fwd})")
                continue
            if kind == "routed" and fwd == 2:
                notes.append(f"{name} ({path}): routed gateway has forwarding off -- guests "
                             "reach only its own listeners")
            total_peers += sum(1 for n in _netdev_names(host.read(f"/proc/{pid}/net/dev"))
                               if PEER_RE.fullmatch(n))
            if not ent.get("exit"):
                # AC-S / AD3-S: the ROOT declares what the gateway is; the pool's uplink without
                # it is disabled by the helper -- networked jails refused, the tier offline.
                problems.append(f"{name} ({path}) declares no exit (--uplink ...,exit=tor|"
                                "openvpn|wireguard): the helper disables it -- no egress job "
                                "runs warm on it")
            passed.append(f"{name} ({kind}, exit {ent.get('exit') or 'undeclared'}) at {path}, "
                          f"gateway pid {pid}")
        networked = sum(1 for p in _sandbox_processes(host)
                        if p.role == "firecracker" and _helper_vmm(p)
                        and "up0" in _netdev_names(host.read(f"/proc/{p.pid}/net/dev")))
        if total_peers > networked:
            notes.append(f"{total_peers - networked} gateway peer(s) with no networked jail "
                         "visible (orphans, or jails mid-spawn): the helper sweeps them when "
                         "it restarts")
    if cold_note:
        notes.append(cold_note)
    root_exit = (str(declared[wanted[0]].get("exit") or "")
                 if declared and wanted[0] in declared else None)
    warm_note = _warm_routing_note(host.env, wanted, root_exit)
    if warm_note:
        notes.append(warm_note)
    if problems:
        return Check("fc-net", Status.FAIL, "; ".join(problems + notes), doc)
    if notes:
        return Check("fc-net", Status.WARN, "; ".join(passed + notes), doc)
    return Check("fc-net", Status.PASS,
                 "; ".join(passed) + "; host firewall holds no blastbox FC objects")


def _primary_pool(env: Mapping[str, str]) -> str:
    pool = env.get("BLASTBOX_POOL_RUNTIME", "").strip().lower()
    if pool == "cascade":
        members = _cascade_members(env)
        pool = members[0] if members else ""
    return pool


def _cascade_members(env: Mapping[str, str]) -> list[str]:
    """Member names as the dispatcher's parser sees them (empty items skipped, case kept)."""
    return [item.partition(":")[0].strip()
            for item in env.get("BLASTBOX_POOL_TIERS", "").split(",") if item.strip()]


def _check_fc_guest(host: HostView) -> Check:
    doc = f"{DOC}#firecracker"
    kernel = host.env.get("BLASTBOX_FC_KERNEL", "").strip()
    rootfs = host.env.get("BLASTBOX_FC_ROOTFS", "").strip()
    if not kernel and not rootfs:
        if _primary_pool(host.env) == "firecracker":
            # This IS the FC dispatcher's environment: FCConfig.from_env refuses it.
            return Check("fc-guest", Status.FAIL,
                         "BLASTBOX_POOL_RUNTIME selects Firecracker but BLASTBOX_FC_KERNEL/"
                         "BLASTBOX_FC_ROOTFS are unset; the dispatcher refuses to start", doc)
        if (host.env.get("BLASTBOX_POOL_RUNTIME", "").strip().lower() == "cascade"
                and "firecracker" in _cascade_members(host.env)[1:]):
            return Check("fc-guest", Status.WARN,
                         "this cascade lists firecracker as an overflow tier but "
                         "BLASTBOX_FC_KERNEL/BLASTBOX_FC_ROOTFS are unset: the dispatcher skips "
                         "that tier at startup", doc)
        return Check("fc-guest", Status.WARN,
                     "BLASTBOX_FC_KERNEL/BLASTBOX_FC_ROOTFS unset here (check from the FC "
                     "dispatcher's environment to verify the guest artifacts)", doc)
    missing = [f"{k}={v or '<unset>'}" for k, v in
               (("BLASTBOX_FC_KERNEL", kernel), ("BLASTBOX_FC_ROOTFS", rootfs))
               if not v or not host.is_file(v)]
    if missing:
        return Check("fc-guest", Status.FAIL,
                     "missing guest artifact (not a regular file): " + ", ".join(missing), doc)
    refusal = _fc_config_refusal(host.env)
    if refusal:
        # FCConfig.from_env refuses it before anything else (the jail helper included).
        return Check("fc-guest", Status.FAIL,
                     f"Firecracker config refused ({refusal}); the dispatcher does not start the "
                     "firecracker tier", doc)
    from blastbox.host.runtime.firecracker import _MIN_SNAPSHOT_KERNEL  # noqa: PLC0415

    # The warm snapshot tier (BLASTBOX_POOL_WARM_SNAPSHOT, read as pool_config._bool does)
    # refuses a detectably pre-5.18 guest: restored clones would share CRNG state.
    raw = host.env.get("BLASTBOX_POOL_WARM_SNAPSHOT", "").strip().lower()
    warm = bool(raw) and raw not in ("0", "false", "no", "off")
    kver = host.guest_kernel_version(kernel) if warm else None
    if kver is not None and kver < _MIN_SNAPSHOT_KERNEL:
        need = ".".join(map(str, _MIN_SNAPSHOT_KERNEL))
        return Check("fc-guest", Status.FAIL,
                     f"BLASTBOX_POOL_WARM_SNAPSHOT is on but guest kernel {kernel} is "
                     f"{kver[0]}.{kver[1]}; the snapshot tier needs >= {need} (VMGenID reseeds "
                     "the CRNG on restore) and refuses to start", doc)
    # The runtime's own stamp gate (firecracker_available -> rootfs_guest_problem): a rootfs
    # stamped for another release/arch/runtime is refused; an unstamped legacy one is allowed.
    problem = host.guest_problem(rootfs, "firecracker")
    if problem:
        return Check("fc-guest", Status.FAIL, f"rootfs {rootfs}: {problem}", doc)
    if warm:
        # Warm restores only (a cold boot starts with the host's clock): without the guest
        # clock service every warm job on a skewed restore is refused, fail-closed.
        level, clock = host.rootfs_clock_problem(rootfs)
        if level == "fail":
            return Check("fc-guest", Status.FAIL, f"rootfs {rootfs}: {clock}", doc)
        if level == "warn":
            return Check("fc-guest", Status.WARN, f"rootfs {rootfs}: {clock}", doc)
    return Check("fc-guest", Status.PASS, f"kernel {kernel}, rootfs {rootfs}")


def _float_or_none(raw: str) -> float | None:
    try:
        return float(raw)
    except ValueError:
        return None


def _check_snapshot_age(host: HostView) -> Check:
    doc = f"{DOC}#clock-and-aged-warm-checkpoints"
    from blastbox.host.runtime.fc_snapshot import DEFAULT_SNAPSHOT_MAX_AGE_S  # noqa: PLC0415

    raw = host.env.get("BLASTBOX_SNAPSHOT_MAX_AGE_S", "").strip()
    default = DEFAULT_SNAPSHOT_MAX_AGE_S
    # env_knobs.max_age_env's rule, without its stderr log line (which would land in --json
    # 2>&1 output): blank = default; unparseable, non-finite or negative = default; 0 disables.
    parsed = _float_or_none(raw) if raw else default
    value = parsed if parsed is not None and math.isfinite(parsed) and parsed >= 0 else default
    if value <= 0:
        return Check("snapshot-age", Status.WARN,
                     f"BLASTBOX_SNAPSHOT_MAX_AGE_S={raw} disables warm-base refresh: a checkpoint "
                     "restored long after it was taken sees its monotonic clock jump and "
                     "every job hangs (the ~24h warm outage)", doc)
    from blastbox.host.runtime.fc_snapshot import SNAPSHOT_AGE_CEILING_FACTOR  # noqa: PLC0415

    # An aged base keeps serving while its refresh fails, until CEILING_FACTOR x max-age.
    if value > 0 and value * SNAPSHOT_AGE_CEILING_FACTOR >= 86400:
        return Check("snapshot-age", Status.WARN,
                     f"BLASTBOX_SNAPSHOT_MAX_AGE_S={raw}: with the runtime's "
                     f"{SNAPSHOT_AGE_CEILING_FACTOR:g}x ceiling a base can serve "
                     f"{value * SNAPSHOT_AGE_CEILING_FACTOR / 3600:g}h when a refresh fails, past "
                     "the ~24h restore clock-jump edge (the warm outage); keep it under 12h", doc)
    if raw and value == default and _float_or_none(raw) != default:
        return Check("snapshot-age", Status.WARN,
                     f"BLASTBOX_SNAPSHOT_MAX_AGE_S={raw!r} is invalid; the runtime ignores it "
                     f"and uses {default:g}s", doc)
    return Check("snapshot-age", Status.PASS,
                 f"warm bases refresh after {value:g}s" + ("" if raw else " (default)"))


def _docker_runtimes(host: HostView) -> set[str] | None:
    docker = host.which("docker")
    proc = host.run([docker, "info", "--format", "{{json .Runtimes}}"]) if docker else None
    if proc is None or proc.returncode != 0:
        return None
    try:
        parsed = json.loads(proc.stdout.strip() or "{}")
    except json.JSONDecodeError:
        parsed = {}
    return {str(k).strip().lower() for k in (parsed if isinstance(parsed, (dict, list)) else [])}


def _cold_runs_runc(host: HostView) -> bool:
    """What runtime/docker.select_worker_runtime picks for cold workers: a forced runtime, else
    runsc when registered, else runc (only with BLASTBOX_ALLOW_RUNC consent)."""
    env = host.env
    forced = env.get("BLASTBOX_WORKER_RUNTIME", "").strip().lower()
    if forced in ("runc", "runsc"):
        return forced == "runc"
    runtimes = _docker_runtimes(host)
    if runtimes is None or "runsc" in runtimes:
        return False
    return (_docker_flag(env.get("BLASTBOX_ALLOW_RUNC"))
            and not _docker_flag(env.get("BLASTBOX_REQUIRE_SECURE_RUNTIME")))


def _needs_userns(env: Mapping[str, str], tiers: Collection[str] = ("docker",), *,
                  cold_runc: bool | None = None) -> list[str]:
    why: list[str] = []
    if cold_runc is None:
        cold_runc = env.get("BLASTBOX_WORKER_RUNTIME", "").strip().lower() == "runc"
    # A host-kernel inner sandbox exists only for cold docker workers under plain runc: under
    # runsc the Sentry implements namespaces itself, FC guests have their own kernel, and a
    # remote-only dispatcher runs no worker here.
    if "docker" not in tiers or not cold_runc:
        return why
    # Inside a container the worker auto-selects the `container` backend (no user namespace);
    # only an explicitly pinned bwrap/nsjail creates one on the host kernel.
    sandbox = env.get("BLASTBOX_SANDBOX", "").strip().lower()
    if sandbox in ("bwrap", "nsjail"):
        why.append(f"BLASTBOX_SANDBOX={sandbox} under plain runc (inner sandbox on the host kernel)")
    # BLASTBOX_GVISOR_ROOTLESS is not counted: the warm gVisor tier refuses it outright
    # (gvisor-rootless FAIL), and it needs blastbox-runsc, not the bwrap/nsjail profiles.
    return why


def _profile_attachment_mismatches(host: HostView) -> list[str]:
    """For each scoped profile of a tool in use, the binary it attaches to vs the one PATH
    resolves. A profile attached to /usr/local/bin/nsjail confers nothing on /usr/bin/nsjail."""
    out = []
    sandbox = host.env.get("BLASTBOX_SANDBOX", "").strip().lower()
    tools = (sandbox,) if sandbox in ("bwrap", "nsjail") else ("bwrap", "nsjail")
    for tool in tools:
        raw = host.read(f"/etc/apparmor.d/blastbox-{tool}")
        m = re.search(rf"^\s*profile\s+blastbox-{tool}\s+(/\S+)", raw or "", re.MULTILINE)
        binary = host.which(tool)
        if m and binary and host.realpath(binary) != m.group(1):
            out.append(f"blastbox-{tool} attaches {m.group(1)}, {tool} is {binary} "
                       f"(resolves to {host.realpath(binary)})")
    return out


def _check_userns(host: HostView, tiers: Collection[str] = ("docker",)) -> Check:
    doc = f"{DOC}#apparmor-and-user-namespaces"
    restrict = _sysctl(host, "/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
    max_ns = _sysctl(host, "/proc/sys/user/max_user_namespaces")
    clone = _sysctl(host, "/proc/sys/kernel/unprivileged_userns_clone")
    shown = ", ".join(f"{k}={v}" for k, v in (
        ("apparmor_restrict_unprivileged_userns", restrict),
        ("max_user_namespaces", max_ns),
        ("unprivileged_userns_clone", clone)) if v is not None) or "no userns sysctls readable"
    needs = _needs_userns(host.env, tiers, cold_runc="docker" in tiers and _cold_runs_runc(host))
    if max_ns == "0" or clone == "0":
        status = Status.FAIL if needs else Status.PASS
        # The warm opt-in is gated (and overflow-downgraded) by gvisor-userns; just say so here
        # rather than PASS this sysctl as harmless next to that FAIL.
        warm = (" -- max_user_namespaces=0 also stops rootful runsc creating the warm sandbox's "
                "user namespace: see gvisor-userns"
                if max_ns == "0" and "gvisor" in tiers
                and host.env.get("BLASTBOX_GVISOR_USERNS_HOST_BASE", "").strip() else "")
        return Check("userns", status,
                     f"{shown}: unprivileged user namespaces are off; nsjail/bwrap inner "
                     f"sandboxes cannot start" + (f" ({'; '.join(needs)})" if needs else "")
                     + warm, doc)
    if restrict == "1" and needs:
        loaded = _loaded_profiles(host)
        sandbox = host.env.get("BLASTBOX_SANDBOX", "").strip().lower()
        wanted = ({f"blastbox-{sandbox}"} if sandbox in ("bwrap", "nsjail")
                  else {"blastbox-bwrap", "blastbox-nsjail"})
        if loaded is not None and wanted <= loaded:
            mismatched = _profile_attachment_mismatches(host)
            if mismatched:
                return Check("userns", Status.WARN,
                             f"{shown}; scoped profiles are loaded but attach to another path "
                             f"than the binary in use: {'; '.join(mismatched)} (the kernel still "
                             "denies its user namespace; edit the profile's attachment path)",
                             doc)
            return Check("userns", Status.PASS,
                         f"{shown}; scoped blastbox-bwrap/blastbox-nsjail profiles loaded")
        state = "not loaded" if loaded is not None else "unverifiable (securityfs is root-only)"
        return Check("userns", Status.WARN,
                     f"{shown}; {'; '.join(needs)} needs the scoped deploy/apparmor profiles "
                     f"({state})", doc)
    note = (" (fine: rootful runsc and firecracker do not use host user namespaces"
            + ("; BLASTBOX_GVISOR_USERNS_HOST_BASE does, as root: see gvisor-userns)"
               if host.env.get("BLASTBOX_GVISOR_USERNS_HOST_BASE", "").strip() else ")")) \
        if restrict == "1" else ""
    return Check("userns", Status.PASS, shown + note)


def _check_apparmor(host: HostView) -> Check:
    doc = f"{DOC}#apparmor-and-user-namespaces"
    raw = _sysctl(host, "/sys/module/apparmor/parameters/enabled")
    if raw is None:
        return Check("apparmor", Status.WARN,
                     "AppArmor not present (another LSM?): docker-default is not applied to "
                     "runsc/worker processes and no child profile can be attached", doc)
    if raw.upper().startswith("Y"):
        return Check("apparmor", Status.PASS, "AppArmor enabled")
    return Check("apparmor", Status.WARN,
                 "AppArmor disabled: docker-default is not applied to runsc/worker processes "
                 "and no child profile can be attached", doc)


def _check_bwrap_stock_profile(host: HostView, tiers: Collection[str] = ("docker",)) -> Check:
    doc = f"{DOC}#the-stock-bwrap-userns-restrict-profile"
    path = "/etc/apparmor.d/bwrap-userns-restrict"
    disabled = host.exists("/etc/apparmor.d/disable/bwrap-userns-restrict")
    loaded_names = _loaded_profiles(host)
    loaded = None if loaded_names is None else bool({"bwrap", "unpriv_bwrap"} & loaded_names)
    present = host.exists(path)
    if not present and not loaded:
        return Check("bwrap-userns-restrict", Status.PASS, "stock profile not installed")
    if disabled:
        if loaded:
            return Check("bwrap-userns-restrict", Status.WARN,
                         "stock profile is disabled for next boot but still loaded; unload it: "
                         f"sudo apparmor_parser -R {path}", doc)
        suffix = "" if loaded is not None else " (load state unverifiable without root)"
        return Check("bwrap-userns-restrict", Status.PASS, "stock profile disabled" + suffix)
    # The stock profile attaches to bwrap only: nsjail and rootless runsc are unaffected.
    env = host.env
    needs = []
    if ("docker" in tiers and env.get("BLASTBOX_SANDBOX", "").strip().lower() == "bwrap"
            and _cold_runs_runc(host)):
        needs.append("cold workers run plain runc (inner bwrap on the host kernel)")
    if not needs:
        return Check("bwrap-userns-restrict", Status.PASS,
                     "stock profile active (irrelevant here: nothing configured runs host bwrap; "
                     "see the guide if an engine nests bwrap outside runsc/Firecracker)")
    return Check("bwrap-userns-restrict", Status.WARN,
                 f"Ubuntu's stock bwrap-userns-restrict profile is active and {'; '.join(needs)} "
                 "runs host namespace sandboxes: it confines what bwrap-based engines can do "
                 "inside their namespace; see the guide for when to disable it", doc)


def _check_clock(host: HostView) -> Check:
    doc = f"{DOC}#clock-and-aged-warm-checkpoints"
    tdc = host.which("timedatectl")
    if tdc:
        proc = host.run([tdc, "show", "-p", "NTPSynchronized", "--value"])
        if proc is not None and proc.returncode == 0:
            val = _first_line(proc.stdout).lower()
            if val == "yes":
                return Check("clock", Status.PASS, "NTP synchronized (timedatectl)")
            if val == "no":
                return Check("clock", Status.WARN,
                             "clock NOT synchronized (timedatectl NTPSynchronized=no)", doc)
    chronyc = host.which("chronyc")
    if chronyc:
        proc = host.run([chronyc, "-n", "tracking"])
        if proc is not None and proc.returncode == 0:
            m = re.search(r"^Leap status\s*:\s*(.+)$", proc.stdout, re.MULTILINE)
            leap = m.group(1).strip() if m else ""
            if leap.lower() == "normal":
                return Check("clock", Status.PASS, "synchronized (chrony leap status Normal)")
            return Check("clock", Status.WARN,
                         f"chrony leap status {leap or 'unknown'!r} (not synchronized)", doc)
    return Check("clock", Status.WARN,
                 "could not determine clock sync (no timedatectl/chronyc answer)", doc)


def _check_cpu_flags(host: HostView) -> Check:
    doc = f"{DOC}#cpu-features"
    raw = host.read("/proc/cpuinfo")
    if raw is None:
        return Check("cpu-flags", Status.WARN, "/proc/cpuinfo unreadable", doc)
    flags: set[str] = set()
    for line in raw.splitlines():
        key, _, val = line.partition(":")
        if key.strip() == "flags":
            flags.update(val.split())
    if "avx512vbmi" in flags:
        return Check("cpu-flags", Status.WARN,
                     "avx512vbmi present: run JVM engines with -XX:-UseBASE64Intrinsics "
                     "(CVE-2026-114938 'Java4Shell'); also pins CRaC/warm CPU features", doc)
    return Check("cpu-flags", Status.PASS, "no CPU flags of note (avx512vbmi absent)")


def _check_scratch(host: HostView, tiers: Sequence[str]) -> Check:
    doc = f"{DOC}#disk-and-scratch"
    env = host.env
    problems: list[str] = []
    # The dispatcher reads BLASTBOX_JOB_ROOT raw (Path(os.environ.get(..., default))): a
    # set-but-empty value is its working directory and a padded one is a relative path.
    raw_root = env.get("BLASTBOX_JOB_ROOT")
    if raw_root is not None and (not raw_root.strip() or raw_root != raw_root.strip()):
        problems.append(f"BLASTBOX_JOB_ROOT={raw_root!r} is empty or padded: the dispatcher uses "
                        "it unstripped (empty = its working directory)")
    job_root = (raw_root or "").strip() or _DEFAULT_JOB_ROOT
    dirs = [("BLASTBOX_JOB_ROOT", job_root)]
    raw_gv = env.get("BLASTBOX_GVISOR_ROOT")
    if "gvisor" in tiers and raw_gv is not None and (not raw_gv.strip() or raw_gv != raw_gv.strip()):
        problems.append(f"BLASTBOX_GVISOR_ROOT={raw_gv!r} is empty or padded: the gVisor runtime "
                        "uses it unstripped (empty = its working directory)")
    knobs = []
    if "firecracker" in tiers or "gvisor" in tiers:
        knobs.append("BLASTBOX_SNAPSHOT_MEM_DIR")
    if "gvisor" in tiers:
        knobs.append("BLASTBOX_GVISOR_ROOT")   # only the warm gVisor tier reads it
    for knob in knobs:
        if env.get(knob, "").strip():
            dirs.append((knob, env[knob].strip()))
    # Resolved too: a job root symlinked into /tmp is under /tmp.
    on_tmp = [f"{k}={v}" + ("" if _under_tmp(v) else f" (-> {host.realpath(v)})")
              for k, v in dirs if _under_tmp(v) or _under_tmp(host.realpath(v))]
    if on_tmp:
        problems.append("under /tmp (tmpfiles cleanup / tmpfs size / reboot loses sealed "
                        "results): " + ", ".join(on_tmp))
    if not host.exists(job_root):
        problems.append(f"job root {job_root} does not exist")
    elif not host.rw_access(job_root):
        problems.append(f"job root {job_root} is not writable by uid {host.euid} (run preflight as "
                        "the dispatcher user)")
    if problems:
        return Check("scratch", Status.WARN, "; ".join(problems), doc)
    return Check("scratch", Status.PASS, ", ".join(f"{k}={v}" for k, v in dirs))


def _check_fc_scratch(host: HostView) -> Check:
    """Separate from ``scratch`` so the unfixable hard-wired path can be ``--ack``ed alone."""
    doc = f"{DOC}#disk-and-scratch"
    if _tmpfs(host, "/tmp/blastbox-fc-slots"):
        # FCConfig.scratch_root is hard-wired to /tmp/blastbox-fc-slots (no knob): every slot's
        # outdisk/in/sockets, and warm-*.mem unless BLASTBOX_SNAPSHOT_MEM_DIR moves it.
        return Check("fc-scratch", Status.WARN,
                     "tmpfs holds /tmp/blastbox-fc-slots: the Firecracker slot scratch is hard-wired to "
                     "/tmp/blastbox-fc-slots (slot disks, and warm-*.mem unless "
                     "BLASTBOX_SNAPSHOT_MEM_DIR is set): RAM-backed and capped", doc)
    return Check("fc-scratch", Status.PASS, "/tmp/blastbox-fc-slots is not on tmpfs")


# --- running sandbox processes ------------------------------------------------------------

_RUNSC_ROLES = ("runsc-sandbox", "runsc-gofer")
_IDENTITY_UID_MAP = ["0", "0", "4294967295"]
#: Capabilities worth naming when a sandbox process holds them as real host root.
_NOTABLE_CAPS = {1: "DAC_OVERRIDE", 2: "DAC_READ_SEARCH", 18: "SYS_CHROOT", 21: "SYS_ADMIN",
                 12: "NET_ADMIN", 19: "SYS_PTRACE"}
_SHOW_PIDS = 5
_UNKNOWN = "unknown (run as root)"


@dataclass(frozen=True)
class _Proc:
    pid: str
    role: str            # "runsc-sandbox" | "runsc-gofer" | "firecracker"
    argv: tuple[str, ...]


#: argv[0] basenames of the firecracker-* tools that are NOT a VMM (firecracker-containerd and its
#: shim), matched EXACTLY -- a prefix would hide a VMM whose jail id starts "containerd-" -- and
#: only on a READABLE argv: their 15-char comm ("firecracker-con") is also a "con..." jail id's.
_NOT_A_VMM = frozenset({"firecracker-containerd", "firecracker-containerd-shim"})


def _sandbox_processes(host: HostView) -> list[_Proc]:
    """Running runsc sandbox/gofer and firecracker processes, found by argv[0] (runsc re-execs
    itself with argv[0] ``runsc-sandbox``/``runsc-gofer``; its comm is often just ``exe``) or
    by comm. Reads only world-readable ``/proc/<pid>/cmdline`` and ``comm``."""
    found: list[_Proc] = []
    # A renamed VMM (BLASTBOX_FC_BIN=/opt/fc/fc-v1.16) is still a firecracker.
    fc_name = os.path.basename(host.env.get("BLASTBOX_FC_BIN", "").strip()) or None
    for pid in sorted((n for n in host.listdir("/proc") or [] if n.isdigit()), key=int):
        raw = host.read(f"/proc/{pid}/cmdline")
        argv = tuple(a for a in (raw or "").split("\0") if a)
        names = {_first_line(host.read(f"/proc/{pid}/comm"))}
        if argv:
            names.add(os.path.basename(argv[0]))
        for role in (*_RUNSC_ROLES, "firecracker"):
            # A jailed VMM runs as the jail helper's per-jail copy, /firecracker-<jail id> (comm
            # truncated to 15 chars), and a renamed VMM is any firecracker-*: counted, except a
            # known non-VMM tool. Erring on counting is deliberate -- a missed VMM would read as
            # confined, a miscounted tool only WARNs.
            if role in names or (role == "firecracker" and (
                    (fc_name and fc_name in names)
                    or (any(n.startswith("firecracker-") for n in names)
                        and not (argv and os.path.basename(argv[0]) in _NOT_A_VMM)))):
                found.append(_Proc(pid, role, argv))
                break
    return found


def _status_field(host: HostView, pid: str, key: str) -> str | None:
    raw = host.read(f"/proc/{pid}/status")
    if raw is None:
        return None
    for line in raw.splitlines():
        k, _, v = line.partition(":")
        if k.strip() == key:
            return v.strip()
    return None


def _caps(host: HostView, pid: str) -> list[str]:
    raw = _status_field(host, pid, "CapEff")
    try:
        mask = int(raw or "0", 16)
    except ValueError:
        return []
    return [name for bit, name in sorted(_NOTABLE_CAPS.items()) if mask & (1 << bit)]


def _pids(procs: Sequence[_Proc]) -> str:
    shown = ", ".join(f"{p.role} {p.pid}" for p in procs[:_SHOW_PIDS])
    return shown + (f" (+{len(procs) - _SHOW_PIDS} more)" if len(procs) > _SHOW_PIDS else "")


def _check_runsc_host_root(host: HostView, procs: Sequence[_Proc]) -> Check:
    doc = f"{DOC}#runsc-processes-and-host-root"
    runsc = [p for p in procs if p.role in _RUNSC_ROLES]
    if not runsc:
        return Check("runsc-host-root", Status.PASS,
                     "no running runsc-sandbox/runsc-gofer processes to inspect")
    root: list[str] = []
    unknown: list[_Proc] = []
    for p in runsc:
        uid_map = host.read(f"/proc/{p.pid}/uid_map")
        uid = _status_field(host, p.pid, "Uid")
        if uid_map is None or uid is None:
            unknown.append(p)
            continue
        identity = uid_map.split() == _IDENTITY_UID_MAP
        if identity and uid.split()[:1] == ["0"]:
            caps = _caps(host, p.pid)
            root.append(f"{p.role} {p.pid}" + (f" [{','.join(caps)}]" if caps else ""))
    if root:
        shown = ", ".join(root[:_SHOW_PIDS]) + (
            f" (+{len(root) - _SHOW_PIDS} more)" if len(root) > _SHOW_PIDS else "")
        return Check("runsc-host-root", Status.WARN,
                     f"{len(root)} runsc process(es) run as real host root (identity uid_map, "
                     f"uid 0): {shown}. A sandbox escape lands as host root with those "
                     "capabilities. Run them user-namespace-mapped: warm gVisor tier, set "
                     "BLASTBOX_GVISOR_USERNS_HOST_BASE; cold docker tier, a separate userns-remap "
                     "dockerd (documented, not automated)",
                     doc)
    if unknown:
        return Check("runsc-host-root", Status.WARN,
                     f"{_UNKNOWN}: cannot read uid_map/status of {_pids(unknown)}", doc)
    return Check("runsc-host-root", Status.PASS,
                 f"{len(runsc)} runsc process(es), none real host root")


def _jailed(p: _Proc) -> bool | None:
    """True when firecracker was started by the jailer, which always passes ``--start-time-us``
    to the firecracker it execs. A non-``/`` root proves nothing (a docker container has one
    too). None when the argv could not be read."""
    if not p.argv:
        return None
    return "--start-time-us" in p.argv


def _helper_vmm(p: _Proc) -> bool:
    """A VMM the jail helper started: its exec file is ``firecracker-<jail id>``, the id as the
    helper validates it (so a renamed release binary, firecracker-v1.16.0-x86_64, is not)."""
    from blastbox.host.runtime.fc_jail_helper import JAIL_ID_RE  # noqa: PLC0415

    name = os.path.basename(p.argv[0]) if p.argv else ""
    return name.startswith("firecracker-") and bool(JAIL_ID_RE.match(name[len("firecracker-"):]))


def _jail_id(p: _Proc) -> str:
    """The jail id in a helper VMM's exec name (fc_jail_helper.exec_name)."""
    return os.path.basename(p.argv[0])[len("firecracker-"):] if p.argv else ""


def _apparmor_on(host: HostView) -> bool:
    raw = host.read("/sys/module/apparmor/parameters/enabled")
    return raw is not None and raw.strip().upper().startswith("Y")


def _apparmor_shaped(label: str) -> bool:
    text = label.strip()
    return text == "unconfined" or (text.endswith(")") and " (" in text)


def _is_unconfined(label: str) -> bool:
    """``unconfined``, or a profile in ``(unconfined)`` / ``(complain)`` mode: the name alone
    says nothing -- the shipped deploy/apparmor profiles are all flags=(unconfined), and
    complain mode only logs (the same name-vs-mode mistake docker.py fixed in #159)."""
    name, _, mode = label.strip().partition(" (")
    return name == "unconfined" or mode.rstrip(")").strip() in ("unconfined", "complain")


#: The jail helper's per-jail AppArmor profile names (fc_jail_helper.profile_name).
_JAIL_PROFILE_PREFIX = "blastbox-fc-jail-"


def _jail_profile_variant_problems() -> list[str]:
    """The per-jail profile, judged in BOTH variants as this blastbox renders them: the networked
    one differs from the offline one only by allowing /dev/net/tun, and both keep every
    network/capability/mount denial (confinement.jail_profile_problems)."""
    from blastbox.host.confinement import jail_profile_problems  # noqa: PLC0415
    from blastbox.host.runtime import fc_jail_helper  # noqa: PLC0415

    jid = "0" * 8 + "-preflight"
    out: list[str] = []
    for boot in (True, False):
        for net in (False, True):
            text = fc_jail_helper.render_profile(None, jid, boot=boot,  # type: ignore[arg-type]
                                                 listener_host_path=None, net=net)
            out += [f"{'networked' if net else 'offline'} {'boot' if boot else 'restore'} "
                    f"profile: {p}" for p in jail_profile_problems(text, net=net)]
    return out


def _check_sandbox_confinement(host: HostView, procs: Sequence[_Proc],
                               fc_jail: "str | None" = None) -> Check:
    """``fc_jail``: confinement.HostLsm.fc_jail when firecracker is checked (None otherwise)."""
    doc = f"{DOC}#confining-firecracker-and-runsc-processes"
    jailing = fc_jail not in (None, "off")
    if jailing:
        bad = _jail_profile_variant_problems()
        if bad:
            return Check("sandbox-confinement", Status.FAIL,
                         "the per-jail AppArmor profile TEMPLATE in this blastbox package is wrong "
                         "(a self-test of the dispatcher's render, not the installed helper's "
                         "loaded profiles): "
                         + "; ".join(bad), doc)
    if not procs:
        return Check("sandbox-confinement", Status.PASS,
                     "no running firecracker/runsc processes to inspect" + (
                         " (jailed firecrackers run in the jail helper's pid namespace -- the "
                         "host's -- so from a container none are visible; run preflight on "
                         "the host to inspect them)" if jailing else ""))
    unconfined: list[_Proc] = []
    unjailed: list[_Proc] = []
    unknown: list[_Proc] = []
    foreign: list[_Proc] = []
    off_profile: list[_Proc] = []      # jailed, but not in the helper's per-jail profile
    for p in procs:
        # attr/apparmor/current is AppArmor's own label under LSM stacking; attr/current is the
        # display LSM's (an SELinux context on a non-AppArmor host), so only trust an
        # AppArmor-shaped value there.
        label = host.read(f"/proc/{p.pid}/attr/apparmor/current")
        if label is None:
            label = host.read(f"/proc/{p.pid}/attr/current")
            if label is not None and not _apparmor_shaped(label):
                foreign.append(p)   # another LSM's label: no AppArmor label exists to check
                label = ""
        if label is None and not _apparmor_on(host):
            foreign.append(p)       # AppArmor is off: there is no label to read, as root or not
            label = ""
        if label is None:
            unknown.append(p)
        elif label == "":
            pass
        elif _is_unconfined(label):
            unconfined.append(p)
        if p.role == "firecracker":
            jailed = _jailed(p)
            if jailed is None and p not in unknown:
                unknown.append(p)
            elif jailed is False:
                unjailed.append(p)
            elif (jailed and fc_jail == "apparmor" and label and p not in unconfined
                  and _helper_vmm(p)
                  and label.strip().partition(" (")[0] != _JAIL_PROFILE_PREFIX + _jail_id(p)):
                # Only the helper's OWN VMMs (exec name firecracker-<jail id>) are expected in
                # its profiles -- each in ITS jail's, not a sibling's; another jailer user's VMM
                # keeps its own.
                off_profile.append(p)
    problems = []
    jailed_unconfined = [p for p in unconfined if p.role == "firecracker" and _jailed(p)]
    if unconfined:
        problems.append(f"not confined by AppArmor (unconfined, or a profile in unconfined/"
                        f"complain mode): {_pids(unconfined)}")
    if off_profile:
        problems.append("jailed firecracker outside its per-jail AppArmor profile "
                        f"({_JAIL_PROFILE_PREFIX}<jail id>, which the jail helper says it "
                        f"loads): {_pids(off_profile)}")
    if unjailed:
        problems.append(f"firecracker without the jailer: {_pids(unjailed)}")
    if problems:
        only_jailed = (jailing and not unjailed
                       and not set(unconfined) - set(jailed_unconfined))
        if only_jailed and fc_jail == "no-apparmor" and not off_profile:
            # Under the jailer already: the missing piece is the helper's AppArmor.
            return Check("sandbox-confinement", Status.WARN,
                         "; ".join(problems) + ". The jail helper runs without per-jail "
                         "AppArmor profiles (AppArmor off where it runs, or --apparmor off): "
                         "enable them so a VMM is confined by more than its chroot", doc)
        if only_jailed and fc_jail == "apparmor":
            # Jailed, and the helper says it confines them: the profile is not the one it loads.
            return Check("sandbox-confinement", Status.WARN,
                         "; ".join(problems) + ". These VMMs are already under the jailer, but "
                         "not in the per-jail AppArmor profile the jail helper reports loading: "
                         "check the helper's apparmor_parser load and its logs", doc)
        if only_jailed:
            # Jailed, but the helper gave no answer about its profiles (fc-jailer says why).
            return Check("sandbox-confinement", Status.WARN,
                         "; ".join(problems) + f". These VMMs are already under the jailer; the "
                         f"jail helper's AppArmor could not be learned here ({fc_jail}: see "
                         "fc-jailer), so whether it should have confined them is unknown", doc)
        return Check("sandbox-confinement", Status.WARN,
                     "; ".join(problems) + ". Slots share one scratch tree (other slots' "
                     "disks and API/vsock sockets); run firecracker under the jailer with a "
                     "per-slot AppArmor profile so one VMM cannot reach another slot", doc)
    if foreign:
        return Check("sandbox-confinement", Status.WARN,
                     f"no AppArmor label on {_pids(foreign)} (another LSM is active, or "
                     "AppArmor is off): AppArmor confinement cannot be verified", doc)
    if unknown:
        return Check("sandbox-confinement", Status.WARN,
                     f"{_UNKNOWN}: cannot read the AppArmor label or argv of {_pids(unknown)}",
                     doc)
    return Check("sandbox-confinement", Status.PASS,
                 f"{len(procs)} process(es) confined" + (
                     " (firecracker jailed)" if any(p.role == "firecracker" for p in procs)
                     else ""))


def _file_style_dispatcher(env: Mapping[str, str]) -> bool:
    """Whether the configured dispatcher is the file-handshake one (the only kind with a cold
    fallback, dispatch.reachable_tiers), judged from the configuration -- an explicit
    `--tier remote` says nothing about it. A cascade cannot mix dispatch styles, so it boots in
    its PRIMARY member's style (an other-style overflow member must be skipped to boot)."""
    pool = env.get("BLASTBOX_POOL_RUNTIME", "").strip().lower()
    if pool in ("", "none", "gvisor", "firecracker"):
        return True
    if pool == "cascade":
        members = _cascade_members(env)
        return bool(members) and members[0] in ("gvisor", "firecracker")
    return False


def _check_confinement(host: HostView, tiers: Collection[str],
                       skipped: Collection[str] = ()) -> Check:
    """Which host LSM each local sandbox kind WOULD be confined with (detection only: nothing
    is enforced yet), and whether BLASTBOX_CONFINEMENT=require can be met."""
    from blastbox.host import confinement as cf  # noqa: PLC0415

    doc = f"{DOC}#confinement-tier"
    try:
        mode = cf.mode_from_env(host.env)
    except ValueError as exc:
        return Check("confinement", Status.FAIL, f"{exc}; the dispatcher refuses to start", doc)
    # The kinds the DISPATCHER can reach (dispatch.reachable_tiers): a file-handshake dispatcher
    # with a warm tier also cold-falls-back to docker (runsc) unless warm-only. Whether it is
    # file-handshake comes from its configuration (a cascade boots in its primary's style), not
    # from which tiers are being checked.
    reach = set(tiers)
    warm_only = host.env.get("BLASTBOX_DISPATCH_WARM_ONLY", "").strip().lower() in (
        "1", "true", "yes", "on")
    if reach & {"gvisor", "firecracker"} and not warm_only and _file_style_dispatcher(host.env):
        reach.add("docker")
    kinds = cf.kinds_for_tiers(reach)
    st = cf.probe(host, env=host.env, kinds=kinds, landlock=host.landlock_abi())
    would = {k: st.would_use(k, mode) for k in kinds}
    facts = {"mode": mode, "enforced": False, "host": st.as_dict(), "would_use": would}
    head = (f"mode={mode} (as seen by this process, uid {host.euid}; run where the dispatcher "
            f"runs); lsm={','.join(st.lsms) if st.lsms is not None else 'unknown'} "
            f"selinux={st.selinux} apparmor={'on' if st.apparmor else 'off'}"
            + (f" (parser {st.apparmor_parser})" if st.apparmor_parser else "")
            + f" landlock_abi={st.landlock_abi}")
    parts = [head]
    if st.lsms is None:
        parts.append("securityfs not readable (container?): LSM stack inferred from "
                     "/sys/module and /sys/fs/selinux")
    parts += cf._blockers(st, kinds)
    # A jailed firecracker's profiles are the HELPER's to load, with its own parser.
    own = [k for k in kinds if not (k == "firecracker" and st.fc_jail not in (None, "off"))]
    if st.apparmor and own and st.apparmor_parser is None:
        parts.append("apparmor_parser not found: blastbox profiles cannot be loaded")
    elif st.apparmor_parser == "present (--version failed)":
        parts.append("apparmor_parser present but `--version` failed")
    if "gvisor" in kinds:     # the warm tier's own binary; cold runsc is dockerd's runtime
        split = {True: "split sentry", False: "single binary", None: "sentry layout unknown"}
        parts.append(f"runsc {st.runsc} ({split[st.runsc_split_sentry]})" if st.runsc
                     else "runsc not found")
    if "firecracker" in kinds:
        if st.fc_jail in (None, "off"):
            parts.append(f"firecracker {st.firecracker or 'not found'}, jailer "
                         f"{st.jailer or 'not found'}")
        else:
            # JAILED: the helper on the host runs its own firecracker and loads the profiles.
            # (Its blocker, when it has one, is already in the parts via cf._blockers.)
            parts.append(f"firecracker jailed by the jail helper ({st.fc_jail_detail}): "
                         "per-jail AppArmor" if st.fc_jail == "apparmor" else
                         "firecracker jailed by the jail helper")
    if would:
        parts.append("would use: " + ", ".join(f"{k}={v}" for k, v in would.items()))
    parts.append("detection only, nothing enforced yet")
    missing = cf.unmet(st, mode, kinds)
    if missing:
        # ``skipped``: tiers the dispatcher will NOT run here -- an unselected preview tier (no
        # pool configured: cold only), or a cascade OVERFLOW tier that is itself unavailable
        # (the dispatcher drops it at startup). An AVAILABLE overflow tier is admitted, and then
        # require refuses to start, so it stays a FAIL.
        hard = [k for k in missing
                if not {t for t in reach if cf.kinds_for_tiers({t}) == [k]} <= set(skipped)]
        # A root preflight cannot ask the helper (it never answers uid 0): the dispatcher's own
        # answer is unknown from here, so that miss is a WARN to re-run as its uid, not a FAIL.
        unverified = [k for k in hard if k == "firecracker" and st.fc_jail == "unverified"]
        hard = [k for k in hard if k not in unverified]
        msg = "; ".join(parts) + f"; require unmet for {', '.join(missing)}"
        if hard:
            return Check("confinement", Status.FAIL, msg, doc, facts)
        if unverified:
            return Check("confinement", Status.WARN,
                         msg + " -- firecracker not verifiable as root: re-run preflight as the "
                         "dispatcher uid (e.g. inside its container) to judge require", doc, facts)
        return Check("confinement", Status.WARN,
                     msg + " -- only via tiers this dispatcher will not run (not selected, or "
                     "cascade overflow tiers unavailable at startup)", doc, facts)
    if st.flags:
        return Check("confinement", Status.WARN,
                     "; ".join(parts) + "; apparmor_parser 4.0.1 compiles `audit deny umount` "
                     "paired with another `audit deny` mount rule into ALLOW mount -- the "
                     "shipped deploy/apparmor/blastbox-sandbox child profile has that pair "
                     "today", doc, facts)
    return Check("confinement", Status.PASS, "; ".join(parts), facts=facts)


_TIER_CHECKS = {
    "firecracker": ("kvm", "firecracker", "fc-jailer", "fc-guest"),
    "gvisor": ("runsc", "gvisor-rootless", "gvisor-userns"),
}
#: Per-tier checks that are not startup gates (see _is_startup_gate) but are moot once the tier
#: is skipped for another reason.
_SOFT_CHECKS = {"firecracker": ("fc-net",), "gvisor": ("gvisor-rootfs",)}
#: Soft checks that are moot ONLY when their tier is skipped (dropped at startup) or unselected
#: -- never on an admitted or DEFERRED (admitted later) overflow tier, whose root-only gateway
#: facts nothing re-judges (AA1, AB1).
_SKIP_ONLY = frozenset({"fc-net"})


def _overflow_only_tiers(env: Mapping[str, str]) -> set[str]:
    """Local tiers this env's cascade lists only as OVERFLOW members: build_cascade_runtime
    skips an overflow tier that is unavailable at startup and boots on the rest."""
    if env.get("BLASTBOX_POOL_RUNTIME", "").strip().lower() != "cascade":
        return set()
    members = _cascade_members(env)
    if not members:
        return set()
    return {m for m in members[1:] if m in _TIER_CHECKS and m != members[0]}


def _is_startup_gate(c: Check) -> bool:
    """Whether this FAIL is one the runtime's availability probe also fails on (so a cascade
    skips the tier). firecracker_available() only checks that /dev/kvm EXISTS: a non-rw one is
    admitted and every spawn fails; a missing gVisor rootfs is booted anyway."""
    if c.name == "kvm":
        return c.detail.startswith(_KVM_MISSING)
    if c.name == "fc-jailer" and (c.facts or {}).get("admitted"):
        return False                 # AB2: a listed-but-down uplink; the tier is admitted
    if c.name == "runsc":
        # GvisorSnapshotBackend.available() asks only for the binary and `runsc help` listing
        # checkpoint/restore; a failing `runsc --version` alone does not keep the tier out.
        return not (c.facts or {}).get("admitted")
    # fc-net: fc-jailer already gates the same _jail_net_offer refusal, and a root-only
    # gateway fact does not stop the tier (Z9).
    return c.name not in ("gvisor-rootfs", "fc-net")


def _fc_config_refusal(env: Mapping[str, str]) -> str:
    """Why FCConfig.from_env would refuse this env ('' = it builds) -- read from ``env``, as it
    reads os.environ: either guest knob blank, an unparsable integer knob, or a value its
    __post_init__ rejects. It runs BEFORE the jail helper is asked, so such a tier is dropped at
    startup whatever the helper says."""
    from blastbox.host.runtime import firecracker as fc  # noqa: PLC0415

    values: dict[str, object] = {}
    for key, field in ((fc._ENV_FC_BIN, "fc_bin"), (fc._ENV_FC_KERNEL, "fc_kernel"),
                       (fc._ENV_FC_ROOTFS, "fc_rootfs")):
        if env.get(key, "").strip():
            values[field] = env[key].strip()
    for key, field in ((fc._ENV_FC_VCPU, "fc_vcpu_count"), (fc._ENV_FC_MEM_MIB, "fc_mem_mib"),
                       (fc._ENV_FC_OUTDISK_MIB, "fc_outdisk_mib")):
        raw = env.get(key, "").strip()
        if raw:
            try:
                values[field] = int(raw)
            except ValueError:
                return f"invalid integer for {key}={raw!r}"
    # Z10 (marla full sweep): FCConfig.__post_init__ validates the networked pool's uplink
    # name too -- read exactly as from_env does (stripped, blank = unset).
    if env.get("BLASTBOX_FC_NET_UPLINK", "").strip():
        values["fc_net_uplink"] = env["BLASTBOX_FC_NET_UPLINK"].strip()
    for key, field in ((fc._ENV_FC_KERNEL, "fc_kernel"), (fc._ENV_FC_ROOTFS, "fc_rootfs")):
        if not values.get(field):
            return f"{key} must be set to use the Firecracker runtime"
    try:
        fc.FCConfig(**values)  # type: ignore[arg-type]
    except (ValueError, TypeError) as exc:
        return str(exc)
    return ""


def _deferred_overflow_tiers(checks: Sequence[Check], env: Mapping[str, str]) -> set[str]:
    """Overflow tiers the cascade DEFERS at startup and retries: the FC tier whose jail helper
    could not be asked. select_*_runtime asks the helper right after FCConfig.from_env and
    before firecracker_available(), so only a config FCConfig.from_env refuses (refused first)
    still drops it at startup; any other problem of the tier is met on the retry that reaches
    the helper."""
    overflow = _overflow_only_tiers(env)
    if "firecracker" not in overflow or _fc_config_refusal(env):
        return set()
    undecided = any(c.name == "fc-jailer" and c.status is Status.FAIL
                    and (c.facts or {}).get("undecided") for c in checks)
    return {"firecracker"} if undecided else set()


def _downgrade_overflow(checks: list[Check], env: Mapping[str, str]) -> list[Check]:
    overflow = _overflow_only_tiers(env)
    names = {n: tier for tier in overflow for n in (*_TIER_CHECKS[tier], *_SOFT_CHECKS[tier])}
    deferred = _deferred_overflow_tiers(checks, env)
    # A tier any of whose startup gates FAILs is skipped whole, so its other FAILs are moot too
    # -- unless it is deferred (its availability could not be decided yet).
    skipped = {names[c.name] for c in checks
               if c.name in names and c.status is Status.FAIL and _is_startup_gate(c)} - deferred
    # FCConfig.from_env refuses blank guest knobs, so the FC overflow tier is skipped then too
    # (fc-guest already reports that as a WARN, not a FAIL).
    if "firecracker" in overflow and _fc_config_refusal(env):
        skipped.add("firecracker")
    warm = {"gvisor"} | ({"firecracker"} if _warm_snapshot(env) else set())
    out = []
    for c in checks:
        tier = names.get(c.name)
        if tier in deferred and c.status is Status.FAIL and c.name not in _SKIP_ONLY:
            if (c.facts or {}).get("undecided"):
                c = Check(c.name, Status.WARN,
                          f"{c.detail} -- {tier} is an overflow tier of this cascade: the "
                          "dispatcher defers it, retries it while running and admits it once "
                          "the helper answers, serving on the other tiers until then", c.doc,
                          {**(c.facts or {}), "deferred": True})
            else:
                c = Check(c.name, Status.WARN,
                          f"{c.detail} -- {tier} is a deferred overflow tier of this cascade "
                          "(its jail helper could not be asked): this is judged once the "
                          "helper answers, and if it still holds the cascade drops the tier "
                          "then and runs without it", c.doc, {**(c.facts or {}), "deferred": True})
        elif tier in skipped and c.status is Status.FAIL:
            c = Check(c.name, Status.WARN,
                      f"{c.detail} -- {tier} is an overflow tier of this cascade, so the "
                      "dispatcher skips it at startup and runs without it", c.doc)
        elif (tier in overflow and c.status is Status.FAIL and (c.facts or {}).get("admitted")
              and c.name not in _SKIP_ONLY):
            c = Check(c.name, Status.WARN,
                      f"{c.detail} -- {tier} is an overflow tier of this cascade, and its "
                      "selector does not run this probe, so the dispatcher still admits it",
                      c.doc, c.facts)
        elif tier in warm and c.status is Status.FAIL and c.name not in _SKIP_ONLY:
            # Admitted, but its warm base never builds: the cascade never spawns there and
            # serves on the other tiers.
            c = Check(c.name, Status.WARN,
                      f"{c.detail} -- {tier} is a warm overflow tier of this cascade: it is "
                      "admitted but never becomes ready, so the cascade runs without it", c.doc)
        out.append(c)
    return out


def _skipped_overflow_tiers(checks: Sequence[Check], env: Mapping[str, str]) -> set[str]:
    """The overflow tiers the cascade drops at startup, as _downgrade_overflow judges them: a
    FAILed startup gate (not a non-rw /dev/kvm or a missing gVisor rootfs, which are admitted),
    a gVisor rootfs whose stamp the runtime refuses, or Firecracker overflow with no guest
    configured (FCConfig.from_env refuses blank knobs)."""
    overflow = _overflow_only_tiers(env)
    names = {n: tier for tier in overflow for n in (*_TIER_CHECKS[tier], *_SOFT_CHECKS[tier])}
    # A DEFERRED tier is not dropped: it joins once the helper answers, so require judges it.
    skipped = {names[c.name] for c in checks if c.name in names and c.status is Status.FAIL
               and (_is_startup_gate(c) or (c.facts or {}).get("refused"))
               } - _deferred_overflow_tiers(checks, env)
    if "firecracker" in overflow and _fc_config_refusal(env):
        skipped.add("firecracker")
    return skipped


def _warm_snapshot(env: Mapping[str, str]) -> bool:
    raw = env.get("BLASTBOX_POOL_WARM_SNAPSHOT", "").strip().lower()
    return bool(raw) and raw not in ("0", "false", "no", "off")


def _downgrade_unselected(checks: list[Check], env: Mapping[str, str]) -> list[Check]:
    """Without --tier and with no pool configured, the local tiers are checked as a preview: the
    dispatcher (BLASTBOX_POOL_RUNTIME unset = none) runs cold docker only, so a warm tier's FAIL
    is advice, not a refusal."""
    if env.get("BLASTBOX_POOL_RUNTIME", "").strip().lower() not in ("", "none"):
        return checks
    names = {n for checks_ in (*_TIER_CHECKS.values(), *_SOFT_CHECKS.values())
             for n in checks_}
    return [Check(c.name, Status.WARN,
                  f"{c.detail} -- not selected: BLASTBOX_POOL_RUNTIME is unset, so the dispatcher "
                  "runs cold docker only (check with --tier to gate on it)", c.doc)
            if c.name in names and c.status is Status.FAIL else c for c in checks]


def run_preflight(host: HostView, tiers: Sequence[str], *, explicit: bool = True) -> list[Check]:
    """Run every check relevant to ``tiers``. Pure reads; never raises on host state."""
    begin = getattr(host, "begin_run", None)
    if callable(begin):
        begin()
    t = set(tiers)
    out: list[Check] = []
    if "docker" in t:
        # The warm gVisor tier drives runsc directly against an exported rootfs; docker is
        # needed only for the cold docker tier.
        out.append(_check_docker(host))
        out.append(_check_docker_runsc(host))
    if "gvisor" in t:
        out.append(_check_runsc_binary(host))
        out.append(_check_gvisor_rootfs(host))
        rootless = _check_gvisor_rootless(host)
        if rootless is not None:
            out.append(rootless)
        userns = _check_gvisor_userns(host)
        if userns is not None:
            out.append(userns)
    if "firecracker" in t:
        if _fc_jailed(host.env):
            # JAILED (the default): the helper opens /dev/kvm and runs its own firecracker (it
            # refuses to start without either, and fc-jailer reports its version), so a jailed
            # dispatcher container legitimately has neither.
            out.append(_check_fc_jailer(host))
        else:
            out.append(_check_kvm(host))
            out.append(_check_firecracker(host))
            out.append(_check_fc_jailer(host))
        out.append(_check_fc_guest(host))
        fc_net = _check_fc_net(host)
        if fc_net is not None:
            out.append(fc_net)
    # Snapshot age matters only where warm bases are restored: gVisor always, FC with snapshots.
    if "gvisor" in t or ("firecracker" in t and _warm_snapshot(host.env)):
        out.append(_check_snapshot_age(host))
    if t & {"docker", "gvisor", "firecracker"}:
        roles: set[str] = set()
        if t & {"docker", "gvisor"}:
            roles.update(_RUNSC_ROLES)
        if "firecracker" in t:
            roles.add("firecracker")
        procs = [p for p in _sandbox_processes(host) if p.role in roles]
        if t & {"docker", "gvisor"}:
            out.append(_check_runsc_host_root(host, procs))
        fc_jail = None
        if "firecracker" in t:
            from blastbox.host.confinement import _fc_jail  # noqa: PLC0415

            fc_jail = _fc_jail(host, host.env)[0]
        out.append(_check_sandbox_confinement(host, procs, fc_jail))
    local = bool(t - {"remote"})
    if local:   # a remote-only dispatcher runs no worker, runsc or JVM engine here
        out.append(_check_apparmor(host))
        out.append(_check_bwrap_stock_profile(host, t))
        out.append(_check_userns(host, t))
    skipped = _skipped_overflow_tiers(out, host.env)
    # Judged after the tier checks: a cascade's mix depends on which overflow tiers it skips.
    pool = _check_pool_runtime(host, skipped)
    if pool is not None:
        out.insert(0, pool)
    if not explicit and host.env.get("BLASTBOX_POOL_RUNTIME", "").strip().lower() in ("", "none"):
        skipped |= {"gvisor", "firecracker"}     # preview: the dispatcher runs cold only
    # remote-only too: dispatch validates the mode
    out.append(_check_confinement(host, t, skipped))
    out.append(_check_clock(host))
    if local:
        out.append(_check_cpu_flags(host))
    out.append(_check_scratch(host, tiers))
    if "firecracker" in t:
        out.append(_check_fc_scratch(host))
    if explicit:   # an explicitly requested tier gates on its own prerequisites
        return out
    return _downgrade_unselected(_downgrade_overflow(out, host.env), host.env)


# --- output -----------------------------------------------------------------------------

def exit_code(checks: Sequence[Check], *, strict: bool = False,
              ack: Collection[str] = ()) -> int:
    """1 on any FAIL; under ``strict`` also on any WARN whose check name is not in ``ack``
    (``--ack NAME``: a WARN the operator has reviewed, e.g. cpu-flags once JVM engines run
    with -XX:-UseBASE64Intrinsics). A FAIL can never be acknowledged."""
    if any(c.status is Status.FAIL for c in checks):
        return 1
    if strict and any(c.status is Status.WARN and c.name not in ack for c in checks):
        return 1
    return 0


def _counts(checks: Sequence[Check]) -> dict[str, int]:
    return {s.value: sum(1 for c in checks if c.status is s) for s in Status}


def render_text(checks: Sequence[Check], tiers: Sequence[str]) -> str:
    width = max((len(c.name) for c in checks), default=0)
    lines = [f"blastbox host preflight (read-only) -- tiers: {', '.join(tiers)}"]
    for c in checks:
        lines.append(f"{c.status.value}  {c.name:<{width}}  {c.detail}")
        if c.status is not Status.PASS and c.doc:
            lines.append(f"      {'':<{width}}  -> see {c.doc}")
    n = _counts(checks)
    lines.append(f"summary: {n['PASS']} pass, {n['WARN']} warn, {n['FAIL']} fail")
    # Details echo env values and paths, which may carry surrogate-escaped non-UTF-8 bytes.
    return ("\n".join(lines) + "\n").encode("utf-8", "backslashreplace").decode("utf-8")


def render_json(checks: Sequence[Check], tiers: Sequence[str], *, strict: bool = False,
                ack: Collection[str] = ()) -> str:
    return json.dumps({
        "tiers": list(tiers),
        "strict": strict,
        "acknowledged": sorted(ack),
        "ok": exit_code(checks, strict=strict, ack=ack) == 0,
        "counts": _counts(checks),
        "checks": [{"name": c.name, "status": c.status.value, "detail": c.detail,
                    "doc": c.doc, **({"facts": dict(c.facts)} if c.facts is not None else {})}
                   for c in checks],
    }, indent=2, sort_keys=True)
