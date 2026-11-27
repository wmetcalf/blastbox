"""Dispatcher-side client for the root Firecracker jail helper (``fc_jail_helper.py``).

With jailing ON (the default) the dispatcher never runs ``firecracker`` itself: every microVM --
the warm snapshot base, each restored slot, each cold-tier slot -- is spawned by the root helper
under the upstream ``jailer`` (private chroot, unique uid/gid, its own cgroup leaf under a
host-level memory cap, an empty network namespace, a per-jail AppArmor profile, Firecracker's
seccomp filters verified on every thread). This module is the dispatcher's whole view of that:

* :class:`JailSettings` -- ``BLASTBOX_FC_JAILER`` (``on`` default, ``off`` = today's unjailed
  launch) and ``BLASTBOX_FC_JAIL_SOCKET``;
* :class:`JailClient` -- one request per connection over the helper's SOCK_SEQPACKET socket.
  Files cross as descriptors in both directions; the client never builds a path into a jail;
* :class:`JailedProcess` -- a ``Popen``-shaped proxy for a jailed microVM, so the runtimes'
  kill/poll/wait handling (and its "unconfirmed teardown" rules) apply unchanged;
* :func:`require_jail` -- the startup gate. When jailing is on and the helper cannot be reached
  the FC tier FAILS CLOSED with an error naming the opt-out; it never falls back to unjailed.
"""
from __future__ import annotations

import contextlib
import errno
import logging
import os
import socket
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from blastbox.errors import HostDiskTimeout
from blastbox.host.runtime.fc_jail_helper import (
    JAIL_API_SOCK,
    MAX_MSG,
    NET_FEATURE,
    PROTOCOL_VERSION,
    READY_PORT,
    decode,
    encode,
    sparse_copy,
)

_log = logging.getLogger("blastbox.host.runtime.fc_jail")

ENV_JAILER = "BLASTBOX_FC_JAILER"
ENV_JAIL_SOCKET = "BLASTBOX_FC_JAIL_SOCKET"
DEFAULT_SOCKET = "/run/blastbox-fc-jail/helper.sock"

_ON = {"", "on", "1", "true", "yes"}
_OFF = {"off", "0", "false", "no"}

#: Jail-relative names the dispatcher's API calls use (firecracker's cwd in a jail is ``/``).
JAIL_KERNEL_PATH = "/vmlinux"
JAIL_ROOTFS_PATH = "rootfs.ext4"
JAIL_SNAPSHOT_PATH = "/warm.snapshot"
JAIL_MEM_PATH = "/warm.mem"


#: Error codes that say the HELPER (this host's control plane) failed, not the guest/VMM. A
#: failure carrying one of these is host I/O for fault attribution: a helper outage hits every
#: job at once and must never be charged to -- or burn out -- healthy workers.
INFRA_CODES = frozenset({"unreachable", "timeout", "refused", "internal", "protocol", "busy",
                         "forbidden"})

#: Per-op client deadlines. Staging work in the helper (an asset copy, mkfs or a sparse copy of
#: an output disk, a publish) is bounded by its own copy timeout (600 s): the client must wait
#: longer than that, or a slow-but-successful spawn finishes after the client gave up. (The
#: helper also undoes a spawn whose reply it could not deliver.)
_SLOW_OPS = {"asset": 900.0, "spawn": 900.0, "publish": 900.0}
#: Budget for the cheap status probes the pool runs on its tick (poll/is_ready/vsock): a stalled
#: helper must cost the tick seconds, not the 60 s default -- it then reads as UNKNOWN.
_TICK_BUDGET_S = 5.0
#: spawn errors the helper raises before the jail is registered: nothing to clean up.
_REFUSED_BEFORE_REGISTRATION = frozenset({"unknown_asset", "unknown_gen", "exists", "exhausted",
                                          "bad_request", "unknown_jail", "uplink_unavailable",
                                          "uplink_replaced"})
_BUSY_RETRIES = 6


class JailError(RuntimeError):
    """The helper refused a request or could not be reached."""

    def __init__(self, code: str, detail: str = "", *, decided: bool = False) -> None:
        super().__init__(f"fc jail helper: {code}{': ' + detail if detail else ''}")
        self.code = code
        self.detail = detail
        #: Structured facts of a refusal (e.g. ``current_gen`` for uplink_replaced).
        self.info: dict[str, Any] = {}
        #: The helper answered and the answer will not change by retrying (this uid is not
        #: allowed, the protocols disagree): a startup gate must DECIDE on it, not defer it.
        self.decided = decided or code == "forbidden"
        if code in INFRA_CODES:
            self.host_io = True


@dataclass(frozen=True)
class JailNet:
    """A networked jail's addressing, as the helper chose it (spawn reply ``net``). A boot jail
    has only its NIC: no lease, so the addresses are None."""

    uplink: str
    mac: str
    guest_cidr: "str | None"
    gateway_ipv4: "str | None"
    uplink_addr: "str | None"
    #: The gateway netns generation (its namespace ID, cookie, or inode only under the helper's
    #: ``identity=inode``) this jail was spawned against; None from a helper that predates it.
    uplink_gen: "int | None" = None
    #: AD1-S: what the gateway behind the uplink IS for this lease (root-declared, from the
    #: spawn reply); "" from a helper without the field -- such a slot serves no egress warm.
    uplink_exit: str = ""

    @classmethod
    def from_reply(cls, raw: object) -> "JailNet":
        if not isinstance(raw, dict):
            raise JailError("protocol", "spawn: malformed net reply")
        try:
            return cls(uplink=str(raw["uplink"]), mac=str(raw["mac"]),
                       guest_cidr=_opt_str(raw["guest_cidr"]),
                       gateway_ipv4=_opt_str(raw["gateway_ipv4"]),
                       uplink_addr=_opt_str(raw["uplink_addr"]),
                       uplink_gen=(int(raw["uplink_gen"]) if isinstance(raw.get("uplink_gen"), int)
                                   and not isinstance(raw.get("uplink_gen"), bool) else None),
                       uplink_exit=(raw["uplink_exit"] if raw.get("uplink_exit") in
                                    ("tor", "openvpn", "wireguard") else ""))
        except KeyError as exc:
            raise JailError("protocol", f"spawn: net reply lacks {exc}") from exc


def _opt_str(value: object) -> "str | None":
    return None if value is None else str(value)


@dataclass(frozen=True)
class JailSettings:
    enabled: bool
    socket_path: str

    @classmethod
    def from_env(cls, env: "dict[str, str] | None" = None) -> "JailSettings":
        """Jailing is ON unless ``BLASTBOX_FC_JAILER`` says off. An unrecognised value is an
        ERROR, not "off": a typo must never be the thing that disables the jail."""
        env = dict(os.environ) if env is None else env
        raw = env.get(ENV_JAILER, "").strip().lower()
        if raw in _ON:
            enabled = True
        elif raw in _OFF:
            enabled = False
        else:
            raise ValueError(f"{ENV_JAILER}={raw!r}: expected 'on' (default) or 'off'")
        sock = env.get(ENV_JAIL_SOCKET, "").strip() or DEFAULT_SOCKET
        return cls(enabled=enabled, socket_path=sock)


def error_from_reply(reply: object) -> JailError:
    """The JailError a refusal reply stands for, structured facts kept in ``.info``."""
    if not isinstance(reply, dict):
        return JailError("protocol", "")
    exc = JailError(str(reply.get("error", "error")), str(reply.get("detail", "")))
    exc.info = {k: v for k, v in reply.items() if k not in ("ok", "error", "detail")}
    return exc


def opt_out_hint() -> str:
    return (f"set {ENV_JAILER}=off to run Firecracker unjailed (NOT recommended), or install "
            f"and start the jail helper (docs/HOST-PREP.md, 'Firecracker jail helper')")


class JailClient:
    """Talks to the helper. Thread-safe: every call is its own connection."""

    def __init__(self, socket_path: str, *, timeout_s: float = 60.0) -> None:
        self.socket_path = socket_path
        self._timeout = timeout_s
        self._assets: dict[tuple[str, tuple[int, ...]], str] = {}
        self._assets_lock = threading.Lock()
        self.info: dict[str, Any] = {}
        self._spawn_net: dict[str, JailNet] = {}

    # ------------------------------------------------------------------ transport
    def call(self, op: str, *, fds: "tuple[int, ...]" = (), timeout_s: "float | None" = None,
             **fields: Any) -> "tuple[dict[str, Any], list[int]]":
        """``timeout_s`` bounds the WHOLE call, retries included (a caller with its own deadline
        -- a warm job's signal_go, a pool claim probe -- must not wait the default 60 s)."""
        delay = 0.05
        deadline = None if timeout_s is None else time.monotonic() + timeout_s
        for attempt in range(_BUSY_RETRIES + 1):
            left = None if deadline is None else deadline - time.monotonic()
            if left is not None and left <= 0:
                raise JailError("timeout", op)
            try:
                return self._call_once(op, fds=fds, budget=left, **fields)
            except JailError as exc:
                # "refused" (dropped unread: ECONNRESET/EPIPE) is retried too -- an overloaded
                # helper's close can race its "busy" reply. A genuinely disallowed uid just
                # fails after the retries.
                if exc.code not in ("busy", "refused") or attempt == _BUSY_RETRIES:
                    raise
            if deadline is not None and time.monotonic() + delay >= deadline:
                raise JailError("timeout", op)
            time.sleep(delay)
            delay = min(delay * 2, 1.0)
        raise AssertionError("unreachable")  # pragma: no cover

    def _call_once(self, op: str, *, fds: "tuple[int, ...]" = (), budget: "float | None" = None,
                   **fields: Any) -> "tuple[dict[str, Any], list[int]]":
        msg = encode({"op": op, **fields})
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        try:
            limit = max(self._timeout, _SLOW_OPS.get(op, 0.0))
            end = time.monotonic() + (limit if budget is None else min(limit, budget))

            def _arm() -> None:
                # A socket timeout applies to EACH operation: re-arm with what is LEFT, so the
                # budget bounds connect + send + receive together.
                left = end - time.monotonic()
                if left <= 0:
                    raise TimeoutError
                sock.settimeout(left)
            _arm()
            try:
                sock.connect(self.socket_path)
            except TimeoutError:
                raise
            except (PermissionError, ConnectionRefusedError, FileNotFoundError) as exc:
                # Missing or not listening yet (a reboot, a restart) is undecided; a socket
                # this uid may not open is decided -- retrying never changes its permissions.
                code = "forbidden" if isinstance(exc, PermissionError) else "unreachable"
                raise JailError(code, f"{self.socket_path}: {exc.strerror or exc}") from exc
            except OSError as exc:
                raise JailError("unreachable", f"{self.socket_path}: {exc.strerror or exc}") from exc
            _arm()
            if fds:
                socket.send_fds(sock, [msg], list(fds))
            else:
                sock.send(msg)
            _arm()
            try:
                data, got, flags, _ = socket.recv_fds(sock, MAX_MSG + 1, 4)
            except ConnectionResetError:
                # The kernel reports a close-with-our-request-unread BEFORE a reply queued
                # ahead of it: take that reply if there is one (a refusal is DECIDED).
                data, got, flags, _ = socket.recv_fds(sock, MAX_MSG + 1, 4, socket.MSG_DONTWAIT)
        except TimeoutError as exc:
            raise JailError("timeout", op) from exc
        except (ConnectionError, OSError) as exc:
            # The helper dropped the request unread (a uid it does not allow, or it died mid-
            # request): ECONNRESET/EPIPE, never a clean EOF. Still a control-plane failure, and
            # must be attributed to the host, not to a guest.
            raise JailError("refused", f"{op}: {exc}") from exc
        finally:
            sock.close()
        if flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC):
            for fd in got:
                os.close(fd)
            raise JailError("protocol", "truncated reply")
        if not data:
            for fd in got:
                os.close(fd)
            raise JailError("refused", f"the helper closed the connection ({op}); is this uid "
                                       f"allowed (--allow-uid)?")
        try:
            reply = decode(data)
        except ValueError as exc:
            for fd in got:
                os.close(fd)
            raise JailError("protocol", f"undecodable reply to {op}: {exc}") from exc
        if not isinstance(reply, dict) or not reply.get("ok"):
            for fd in got:
                os.close(fd)
            raise error_from_reply(reply)
        return reply, got

    def _one_fd(self, op: str, **fields: Any) -> "tuple[dict[str, Any], int]":
        reply, fds = self.call(op, **fields)  # timeout_s passes through to call()
        if len(fds) != 1:
            for fd in fds:
                os.close(fd)
            raise JailError("protocol", f"{op}: expected one descriptor, got {len(fds)}")
        return reply, fds[0]

    # ------------------------------------------------------------------ ops
    def hello(self) -> "dict[str, Any]":
        reply, _ = self.call("hello")
        if reply.get("protocol") != PROTOCOL_VERSION:
            raise JailError("protocol", f"helper speaks protocol {reply.get('protocol')}, "
                                        f"this dispatcher {PROTOCOL_VERSION}", decided=True)
        if reply.get("ready_port") != READY_PORT:
            raise JailError("protocol", "helper READY port disagrees with this dispatcher",
                            decided=True)
        self.info = reply
        return reply

    @property
    def supports_net(self) -> bool:
        """The helper speaks net/1 (from hello). Without it networked FC is unavailable on this
        host -- and a ``net`` key is never sent: an old helper refuses unknown keys."""
        features = self.info.get("features")
        return isinstance(features, list) and NET_FEATURE in features

    @property
    def identity(self) -> "str | None":
        """How the helper identifies gateway netns (hello): ``nsid``, ``cookie`` or ``inode``
        (weak: it offers no uplink, so a networked pool serves offline). None = an older helper."""
        value = self.info.get("identity") if self.supports_net else None
        return value if isinstance(value, str) else None

    @property
    def uplinks(self) -> "dict[str, dict[str, Any]]":
        raw = self.info.get("uplinks") if self.supports_net else None
        return {str(k): v for k, v in raw.items() if isinstance(v, dict)} if isinstance(
            raw, dict) else {}

    def asset(self, kind: str, path: str) -> "tuple[str, tuple[int, int, int, int]]":
        """Register ``path`` (opened HERE, with the dispatcher's own permissions) as a boot asset.
        Returns ``(asset_id, identity)`` where identity is the (dev, ino, size, mtime_ns) of the
        file the helper actually copied -- the caller compares it to what it checked."""
        fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
        try:
            st = os.fstat(fd)
            key = (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns)
            with self._assets_lock:
                cached = self._assets.get((kind, key))
            if cached is not None:
                return cached, key
            reply, _ = self.call("asset", fds=(fd,), kind=kind)
        finally:
            os.close(fd)
        aid = str(reply["asset"])
        ident = tuple(int(x) for x in reply["identity"])
        if ident != key:
            raise JailError("bad_asset", f"{path} changed while it was registered")
        with self._assets_lock:
            self._assets[(kind, key)] = aid
        return aid, key

    def forget_assets(self) -> None:
        with self._assets_lock:
            self._assets.clear()

    def spawn(self, jail_id: str, *, mode: str, mem_mib: int, vcpus: int,
              outdisk_mib: int = 16, kernel: "str | None" = None, rootfs: "str | None" = None,
              gen: "str | None" = None, ready_listener: bool = False,
              net: "str | None" = None) -> "socket.socket | None":
        """Start a jailed firecracker (API socket mode). Returns the READY listener when asked.

        ``net`` names an uplink the helper advertised (net/1); the jail's addressing is then
        available from :meth:`last_spawn_net`. Without ``net`` the request is byte-identical to
        a pre-net/1 dispatcher's."""
        fields: dict[str, Any] = {}
        if net is not None:
            if not self.supports_net or net not in self.uplinks:
                raise JailError("net_unsupported",
                                f"the jail helper does not offer uplink {net!r} (features "
                                f"{self.info.get('features')}, uplinks {sorted(self.uplinks)})",
                                decided=True)
            fields["net"] = net
        try:
            reply, fds = self.call("spawn", jail=jail_id, mode=mode, kernel=kernel,
                                   rootfs=rootfs, gen=gen, outdisk_mib=outdisk_mib,
                                   mem_mib=mem_mib, vcpus=vcpus, ready_listener=ready_listener,
                                   **fields)
        except JailError as exc:
            if exc.code not in _REFUSED_BEFORE_REGISTRATION:
                # The helper may have STARTED the jail and only the reply was lost (a timeout,
                # a truncated reply when our fd table is full): nobody else would ever destroy
                # it, since its owner -- this process -- is alive. Tear it down, or park it.
                from blastbox.host.runtime.fc_snapshot_launcher import _park_or_destroy

                _park_or_destroy(JailedProcess(self, jail_id))
            raise
        if net is not None:
            try:
                jnet = JailNet.from_reply(reply.get("net"))
            except JailError:
                for fd in fds:
                    os.close(fd)
                from blastbox.host.runtime.fc_snapshot_launcher import _park_or_destroy

                _park_or_destroy(JailedProcess(self, jail_id))
                raise
            with self._assets_lock:
                self._spawn_net[jail_id] = jnet
        if ready_listener:
            if len(fds) != 1:
                for fd in fds:
                    os.close(fd)
                raise JailError("protocol", "spawn: no READY listener returned")
            return socket.socket(fileno=fds[0])
        for fd in fds:
            os.close(fd)
        return None

    def connect(self, jail_id: str, target: str, timeout_s: "float | None" = None) -> socket.socket:
        """A connected stream socket to the jail's API (``api``) or vsock (``vsock``) UDS."""
        _, fd = self._one_fd("connect", jail=jail_id, target=target, timeout_s=timeout_s)
        return socket.socket(fileno=fd)

    def status(self, jail_id: str, timeout_s: "float | None" = None) -> "dict[str, Any]":
        return self.call("status", jail=jail_id, timeout_s=timeout_s)[0]

    def last_spawn_net(self, jail_id: str) -> "JailNet | None":
        """The addressing of networked jail ``jail_id`` (taken once, by its runtime)."""
        with self._assets_lock:
            return self._spawn_net.pop(jail_id, None)

    def net_up(self, jail_id: str) -> "dict[str, Any]":
        """Open a SEALED networked jail's path to its uplink; returns the Safety Label evidence
        (uplink, gateway generation, uplink address, state digest), the exit the ROOT declared
        for that uplink (``exit``: what the warm receipt signs, AD1-S) and, when the helper sent
        them, the receipt's net_up evidence (the installed blackhole set's digest and the allow
        routes actually added; without them the receipt omits net_up, attest.net_up_record)."""
        reply = self.call("net_up", jail=jail_id)[0]
        evidence = {k: reply.get(k) for k in ("uplink", "exit", "netns_id", "uplink_addr",
                                              "state_digest")}
        # Receipt net_up evidence (M9): passed only when the helper sent it, so an older
        # helper's evidence is exactly what it was and its receipt omits net_up.
        evidence.update({k: reply[k] for k in ("blackholes_sha256", "allow") if k in reply})
        return evidence

    def signal(self, jail_id: str, sig: str) -> None:
        self.call("signal", jail=jail_id, sig=sig)

    def seal(self, jail_id: str) -> None:
        self.call("seal", jail=jail_id)

    def outdisk(self, jail_id: str) -> "tuple[int, int]":
        reply, fd = self._one_fd("outdisk", jail=jail_id)
        return fd, int(reply["size"])

    def publish(self, jail_id: str) -> "dict[str, Any]":
        return self.call("publish", jail=jail_id)[0]

    def destroy(self, jail_id: str) -> None:
        self.call("destroy", jail=jail_id)

    def discard(self, gen: str) -> None:
        self.call("discard", gen=gen)


def require_jail(settings: "JailSettings | None" = None) -> "JailClient | None":
    """The FC tier's startup gate: a connected client when jailing is on, None when off.

    Raises :class:`JailError` (with the opt-out named) when jailing is on and the helper is not
    usable. Never returns None for "on": there is no silent unjailed fallback.
    """
    settings = settings or JailSettings.from_env()
    if not settings.enabled:
        _log.warning("fc.jailer_disabled %s=off: Firecracker runs UNJAILED as the dispatcher "
                     "uid, sharing its filesystem view, cgroup and network namespace", ENV_JAILER)
        return None
    client = JailClient(settings.socket_path)
    try:
        client.hello()
    except JailError as exc:
        raise JailError(exc.code, f"{exc.detail} -- the Firecracker tier requires the jail "
                                  f"helper ({ENV_JAILER} defaults to on); {opt_out_hint()}",
                        decided=exc.decided) from exc
    return client


class JailedProcess:
    """``subprocess.Popen``-shaped proxy for one jailed firecracker.

    ``pid`` is None on purpose: the process lives in the HOST pid namespace, and a host pid
    looked up in this container's /proc would name an unrelated process. Every caller that
    inspects /proc/<pid> already treats None as "cannot observe" and falls back.
    """

    pid = None

    def __init__(self, client: JailClient, jail_id: str) -> None:
        self._client = client
        self.jail_id = jail_id
        self.returncode: "int | None" = None
        self._destroyed = False
        self._lock = threading.Lock()

    def poll(self, timeout_s: "float | None" = _TICK_BUDGET_S) -> "int | None":
        if self.returncode is not None:
            return self.returncode
        try:
            rc = self._client.status(self.jail_id, timeout_s).get("returncode")
        except JailError as exc:
            if exc.code == "unknown_jail":
                # The helper no longer has it (destroyed, or the helper restarted -- which kills
                # every jail it ran). Gone either way.
                self.returncode = -9
                return self.returncode
            raise
        if rc is not None:
            self.returncode = int(rc)
        return self.returncode

    def _signal(self, sig: str) -> None:
        if self.returncode is not None:
            return
        try:
            self._client.signal(self.jail_id, sig)
        except JailError as exc:
            if exc.code != "unknown_jail":
                raise

    def terminate(self) -> None:
        self._signal("TERM")

    def kill(self) -> None:
        self._signal("KILL")

    def wait(self, timeout: "float | None" = None) -> int:
        import subprocess

        deadline = None if timeout is None else time.monotonic() + timeout
        delay = 0.01
        while True:
            left = None if deadline is None else max(0.001, deadline - time.monotonic())
            rc = self.poll(left)           # each helper round trip within what is left
            if rc is not None:
                return rc
            if deadline is not None and time.monotonic() >= deadline:
                raise subprocess.TimeoutExpired(f"jail {self.jail_id}", timeout or 0)
            time.sleep(delay)
            delay = min(delay * 2, 0.2)

    def destroy(self) -> None:
        """Remove the jail (its chroot, cgroup, netns, profile) once the process is CONFIRMED
        exited. Raises if the helper could not confirm; idempotent once it succeeded."""
        with self._lock:
            if self._destroyed:
                return
            if self.poll() is None:
                raise JailError("alive", f"jail {self.jail_id} is still running")
            try:
                self._client.destroy(self.jail_id)
            except JailError as exc:
                if exc.code != "unknown_jail":
                    raise
            self._destroyed = True

    # Jail-specific accessors the runtimes use in place of paths into the slot directory.
    def connect_api(self) -> socket.socket:
        return self._client.connect(self.jail_id, "api")

    def connect_vsock(self, timeout_s: "float | None" = None) -> socket.socket:
        return self._client.connect(self.jail_id, "vsock", timeout_s)

    def alive(self, budget_s: "float | None" = None) -> "bool | None":
        """Tri-state liveness for the pool: True, False = CONFIRMED gone, None = the helper could
        not be asked (a control-plane failure is not a dead VM; the pool keeps the slot and asks
        again within its unknown-grace bound). ``budget_s`` bounds the helper round trip."""
        try:
            # No budget given (the pool's health check): the tick budget, never the 60 s default.
            return self.poll(_TICK_BUDGET_S if budget_s is None else budget_s) is None
        except JailError:
            return None

    def vsock_present(self) -> bool:
        try:
            st = self._client.status(self.jail_id, _TICK_BUDGET_S)
        except JailError:
            return False
        return st.get("returncode") is None and bool(st.get("vsock"))

    def seal(self) -> None:
        self._client.seal(self.jail_id)

    def net_up(self) -> "dict[str, Any]":
        return self._client.net_up(self.jail_id)

    def copy_outdisk(self, dest: Path) -> None:
        """Copy the jail's output disk into ``dest`` (a dispatcher-owned file), sparsely.

        A copy -- not the jail's own inode -- is what rdump/e2fsck then operate on, so a guest
        still running cannot change the image under the host-side parser."""
        fd, size = self._client.outdisk(self.jail_id)
        try:
            dest.parent.mkdir(parents=True, exist_ok=True)
            out = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_CLOEXEC | os.O_NOFOLLOW,
                          0o600)
            try:
                # Bounded like the other host disk work: a stalled disk must not pin the
                # dispatch thread (the helper already refused a size other than the staged one).
                _copy_bounded(fd, out, size)
            except BaseException:
                # A partial image is worse than none (rdump would parse it), and an abandoned
                # worker may still be writing: unlink the name; its writes land in a dead inode.
                with contextlib.suppress(OSError):
                    dest.unlink()
                raise
            finally:
                os.close(out)
        except OSError as exc:
            if exc.errno in (errno.ENOSPC, errno.EIO, errno.EROFS, errno.EDQUOT):
                exc.host_io = True  # type: ignore[attr-defined]
            raise
        except HostDiskTimeout as exc:
            # A stalled disk (ours or the helper's) is a host outage, not the guest's fault.
            exc.host_io = True  # type: ignore[attr-defined]
            raise
        finally:
            os.close(fd)

    def api_client(self, timeout: float = 30.0) -> Any:
        from blastbox.host.runtime.fc_api import FcApiClient

        return FcApiClient(f"jail:{self.jail_id}/{JAIL_API_SOCK}", timeout=timeout,
                           connector=self.connect_api)


_MAX_ABANDONED = 8
_ABANDONED: "list[threading.Thread]" = []
_ABANDONED_LOCK = threading.Lock()


def _copy_bounded(src: int, dst: int, size: int) -> None:
    """sparse_copy in a worker JOINED with the disk deadline: checking the clock between
    chunks is only cooperative, and a stalled filesystem blocks inside a single call. This
    bounds the CALLER (the dispatch thread), as fc_snapshot_launcher._copy_with_deadline does."""
    from blastbox.errors import HostDiskTimeout
    from blastbox.host.runtime.firecracker import disk_timeout_s

    timeout = disk_timeout_s()
    s2, d2 = os.dup(src), os.dup(dst)
    done: "list[BaseException | None]" = []

    def _run() -> None:
        try:
            sparse_copy(s2, d2, size)
            done.append(None)
        except BaseException as exc:  # noqa: BLE001 - reported below
            done.append(exc)
        finally:
            os.close(s2)
            os.close(d2)
    worker = threading.Thread(target=_run, daemon=True, name="fc-jail-outdisk-copy")
    # Only copies that OUTLIVED their deadline count -- healthy in-flight copies are not
    # "stuck", and a job batch finishing together must not be refused on a working disk. The
    # bound is therefore the cap plus at most the dispatch concurrency racing past the check.
    with _ABANDONED_LOCK:
        _ABANDONED[:] = [t for t in _ABANDONED if t.is_alive()]
        if len(_ABANDONED) >= _MAX_ABANDONED:
            os.close(s2)
            os.close(d2)
            # Bounded: a wedged filesystem must not cost a thread and two fds per job forever.
            raise HostDiskTimeout(cmd=f"copy jailed output disk (refused: {len(_ABANDONED)} "
                                      "earlier copies still stuck)", timeout=timeout)
    try:
        worker.start()
    except RuntimeError:
        # No worker was created (thread exhaustion): the duplicates are ours to close. (Any
        # other exception may arrive after the worker started -- it owns them then.)
        os.close(s2)
        os.close(d2)
        raise
    worker.join(timeout)
    if not done:
        with _ABANDONED_LOCK:
            _ABANDONED.append(worker)
        raise HostDiskTimeout(cmd="copy jailed output disk", timeout=timeout)
    if done[0] is not None:
        raise done[0]


def new_jail_id() -> str:
    import uuid

    return str(uuid.uuid4())
