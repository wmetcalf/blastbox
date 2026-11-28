"""Firecracker launcher for the snapshot tier (Phase 2).

The cold tier launches ``firecracker --no-api --config-file``; the snapshot tier
needs the **API socket** so it can configure + start a base VM, snapshot it, and
later load+resume per slot. This module is the ``SnapshotLauncher`` implementation
``SnapshotManager`` calls — process spawning + socket waiting + the READY signal
are injected so the orchestration is unit-tested without a real Firecracker.

Per-slot vsock uniqueness (the Phase 0 finding: ``/snapshot/load`` has no vsock
override): the writable per-slot resources — the vsock UDS and the output disk —
are configured with **relative** paths and each firecracker runs with its own
**cwd**, so the same baked-in relative path resolves to a distinct per-slot socket
+ disk after restore. rootfs/kernel stay absolute (shared, read-only). **Confirmed on
toolz2 (FC v1.12.1):** FC re-creates the relative vsock UDS in each restore's cwd, and
the full snapshot→restore→convert round-trip works pixel-identically (see the spec).
"""
from __future__ import annotations

import inspect
import contextlib
import shutil
import logging
import os
import subprocess
import threading
import time
from pathlib import Path

from blastbox.errors import HostDiskTimeout
from typing import Any, Callable

from blastbox.host.runtime.fc_api import FcApiClient
from blastbox.host.runtime.snapshot_backend import (
    generation_owner as _generation_owner,
)
from blastbox.host.runtime.snapshot_backend import (
    hold_owner_lease as _hold_owner_lease,
)
from blastbox.host.runtime.snapshot_backend import (
    prune_owner_lease as _prune_owner_lease,
)
from blastbox.host.runtime.snapshot_backend import (
    owner_alive as _owner_alive,
)
from blastbox.host.runtime.snapshot_backend import (
    owner_token,
)
from blastbox.host.runtime.fc_snapshot import SnapshotBuildError, SnapshotError

_log = logging.getLogger("blastbox.host.runtime.fc_snapshot_launcher")

# Relative per-slot resource names (resolved against each firecracker's cwd).
REL_VSOCK = "vsock.sock"
REL_OUTDISK = "outdisk.ext4"
# `random.trust_cpu=on` seeds the guest CRNG from RDRAND at boot; paired with the
# virtio-rng `/entropy` device in `api_boot_sequence`, this stops a guest workload
# (e.g. a JVM's SecureRandom/getrandom) blocking ~120s on an uninitialised CRNG —
# which otherwise collides with the warm worker timeout and fails every job.
_BOOT_ARGS = "console=ttyS0 reboot=k panic=1 pci=off init=/init ro random.trust_cpu=on"
_DEFAULT_OUTDISK_MIB = 600


def api_boot_sequence(
    cfg: Any,
    *,
    vsock_uds: str = REL_VSOCK,
    outdisk_path: str = REL_OUTDISK,
    kernel_path: "str | None" = None,
    rootfs_path: "str | None" = None,
    network_tap: "str | None" = None,
    guest_mac: "str | None" = None,
) -> list[tuple[str, dict[str, Any]]]:
    """The ordered ``(api_path, body)`` PUTs that configure + start a base microVM
    over the API — the API-socket equivalent of the cold ``fc-config.json``.

    rootfs/kernel are absolute (shared, read-only); ``vsock_uds`` + ``outdisk_path``
    default to **relative** names so each restore's cwd yields a distinct socket +
    disk. ``InstanceStart`` is last.

    ``kernel_path`` / ``rootfs_path`` override the host paths for a JAILED microVM, whose
    drives are names inside its chroot (the rootfs then bakes into the snapshot as a relative
    name, like the outdisk).

    ``network_tap`` (net/1, jailed only): the base gets ONE NIC backed by the jail's own tap.
    Every restore of it attaches to its own jail's ``tap0`` under the same name, so no
    ``network_overrides`` is needed on load."""
    calls: list[tuple[str, dict[str, Any]]] = [
        (
            "/boot-source",
            {"kernel_image_path": kernel_path or cfg.fc_kernel, "boot_args": _BOOT_ARGS},
        ),
        (
            "/drives/rootfs",
            {
                "drive_id": "rootfs",
                "path_on_host": rootfs_path or cfg.fc_rootfs,
                "is_root_device": True,
                "is_read_only": True,
            },
        ),
        (
            "/drives/outdisk",
            {
                "drive_id": "outdisk",
                "path_on_host": outdisk_path,
                "is_root_device": False,
                "is_read_only": False,
            },
        ),
        (
            "/machine-config",
            {
                "vcpu_count": cfg.fc_vcpu_count,
                "mem_size_mib": cfg.fc_mem_mib,
                "smt": False,
            },
        ),
        (
            "/vsock",
            {"guest_cid": cfg.fc_vsock_guest_cid, "uds_path": vsock_uds},
        ),
        # virtio-rng entropy device — host-fed randomness so the guest CRNG seeds
        # promptly (see _BOOT_ARGS). Captured in the snapshot, so every restore has it.
        # REQUIRES Firecracker >= 1.15.1 (earlier versions have a guest-reachable
        # virtio-rng host-memory DoS); we run v1.16.0.
        # NOTE: seeding before checkpoint means the CRNG STATE is cloned into every
        # restore. The reseed is the guest kernel's job via VMGenID, so the snapshot
        # tier REQUIRES a >= 5.18 guest kernel (enforced in select_snapshot_runtime);
        # a privilege-dropped userspace reseed can't credit entropy and was dropped.
        ("/entropy", {}),
        ("/actions", {"action_type": "InstanceStart"}),
    ]
    if network_tap is not None:
        from blastbox.host.runtime.fc_guest_net import IFACE_ID

        nic: dict[str, Any] = {"iface_id": IFACE_ID, "host_dev_name": network_tap}
        if guest_mac is not None:
            nic["guest_mac"] = guest_mac
        calls.insert(-1, (f"/network-interfaces/{IFACE_ID}", nic))
    return calls


# Guards every stranded-partials ledger. One lock for all of them: these lists are small,
# touched only on failure paths, and a per-list lock would have to be threaded through the
# launcher, the backend and the handles that share them.
_STRANDED_LOCK = threading.Lock()


def _retry_stranded_partials(stranded: "list[str]") -> None:
    """Re-attempt deletion of partial checkpoints a previous failed attempt could not remove.

    MUTATED IN PLACE. Rebinding detaches the caller from the launcher/backend list it was given,
    so every later extend() lands on a private copy and the next handle -- still holding the
    original -- never sees those files. That silently undid the durability this list exists for
    (PR #82).
    """
    if not stranded:
        return
    # TAKE the batch under the ledger lock rather than iterating the live list and finishing
    # with `stranded[:] = still`. That slice assignment ERASES anything appended while the
    # sweep ran -- and appends do happen concurrently: an invalidation can start boot_base()
    # while an older restore is still failing, and restore_in appends the workdir of an
    # unconfirmed firecracker teardown. Losing that entry loses the only record of a directory
    # a live microVM may still be using (codex, #154).
    with _STRANDED_LOCK:
        batch = list(stranded)
        del stranded[:]
    still: list[str] = []
    done = 0
    try:
        for leftover in batch:
            path = Path(leftover)
            try:
                if path.is_dir():
                    # base-* workdirs land here too: a failed cleanup parks the directory.
                    errs: list[str] = []
                    shutil.rmtree(path, onerror=lambda fn, q, exc: errs.append(str(q)))
                    if errs:
                        still.append(leftover)
                else:
                    path.unlink(missing_ok=True)
            except OSError:
                still.append(leftover)
            done += 1
    finally:
        # PUT BACK whatever we did not finish, and PREPEND it so anything appended while we
        # swept survives. `rmtree` can RAISE rather than report through onerror -- a directory
        # nested deep enough makes recursive removal hit RecursionError -- and the ledger is
        # already empty by then, so an escaping exception would lose the current entry AND
        # every unprocessed one, permanently. The pre-batch implementation iterated the live
        # list and could not lose them; taking a batch has to restore what it took (codex, #155).
        with _STRANDED_LOCK:
            stranded[:0] = still + batch[done:]


class _Handle:
    def __init__(
        self, proc, api, vsock_uds: str, ready_check=None, mem_dir: Path | None = None,
        base_outdisk: Path | None = None, stranded: list[str] | None = None,
        ack_generation: "int | None" = None, jail: Any = None,
    ) -> None:
        self.proc = proc
        # The JailClient when this microVM runs under the jail helper (proc is then a
        # JailedProcess and nothing about it is reachable by path from this process).
        self._jail = jail
        # Jailed base only: the (dev, ino, size, mtime_ns) of the rootfs the helper copied for
        # this boot -- what the rootfs pin compares, since /proc cannot show a jailed process.
        self.opened_rootfs_identity: "tuple[int, ...] | None" = None
        self.api = api
        self.vsock_uds = vsock_uds
        self._ready_check = ready_check
        # Only the base (boot) handle carries a mem_dir — it's the one that gets
        # checkpoint()ed. Restore handles don't snapshot, so they leave it None.
        self._mem_dir = mem_dir
        # The snapshot-time ext4 image this base booted with; frozen per generation at checkpoint.
        self._base_outdisk = Path(base_outdisk) if base_outdisk is not None else None
        # This build's OWN base workdir (base handles only); removed once its VM is provably gone.
        self._base_workdir = Path(base_outdisk).parent if base_outdisk is not None else None
        # Partial-checkpoint files whose cleanup failed. This list is OWNED BY THE LAUNCHER and
        # shared in, because SnapshotManager kills and abandons this handle after a failed
        # checkpoint -- anything recorded here alone would be discarded with it (PR #82).
        self._stranded_partials: list[str] = stranded if stranded is not None else []
        # Stamped by the launcher before the spawn; read by SnapshotManager to confirm the
        # deferred ACK advertisement once this build's artifact is PUBLISHED.
        self.ack_generation: "int | None" = ack_generation
        #: net/1: this jail's addressing (fc_jail.JailNet) when it was spawned networked; the
        #: guest-helper probe result and the net_up evidence, both set once by the runtime.
        self.jail_net: Any = None
        self.network_capable: "bool | None" = None
        self.net_evidence: "dict[str, Any] | None" = None
        #: AG3: a jailed BASE only -- the uplink it booted with (None = offline) and the
        #: launcher's shared generation -> uplink map its publish records it in, so a restore
        #: of this generation asks for the network it was BUILT with, whatever was admitted since.
        self.boot_net: "str | None" = None
        self.gen_net: "dict[str, str | None] | None" = None

    def wait_ready(self, timeout_s: float) -> None:
        if self._ready_check is not None:
            self._ready_check(timeout_s)

    def vsock_present(self) -> bool:
        """Whether firecracker has (re)created this microVM's host-side vsock socket."""
        present = getattr(self.proc, "vsock_present", None)
        if getattr(self, "_jail", None) is not None and callable(present):
            return bool(present())
        try:
            return Path(self.vsock_uds).exists()
        except OSError:
            return False

    def connect_vsock(self, timeout_s: "float | None" = None) -> "Any":
        """A jailed microVM's vsock UDS, connected by the helper (None when unjailed)."""
        if getattr(self, "_jail", None) is None:
            return None
        return self.proc.connect_vsock(timeout_s)

    def _checkpoint_jailed(self) -> object:
        """Snapshot a JAILED base and have the helper publish it as a read-only generation.

        Order is load-bearing: the files are written by the jail uid inside its chroot, so the
        VMM must be confirmed GONE before the helper takes them -- a live process could keep a
        writable descriptor on the memory file and rewrite it under every later restore.
        """
        from blastbox.host.runtime.fc_jail import JAIL_MEM_PATH, JAIL_SNAPSHOT_PATH, JailError
        from blastbox.host.runtime.fc_snapshot_backend import (
            FcSnapshotArtifact,
            _create_snapshot,
        )

        _create_snapshot(self.api, JAIL_SNAPSHOT_PATH, JAIL_MEM_PATH)
        if not _terminate_proc(self.proc):
            raise SnapshotBuildError("jailed base did not exit after its snapshot; not publishing")
        try:
            reply = self._jail.publish(self.proc.jail_id)
        except JailError as exc:
            raise SnapshotBuildError(f"jail helper could not publish the snapshot: {exc}") from exc
        gdir = Path(str(reply["dir"]))
        if self.gen_net is not None:
            self.gen_net[str(reply["gen"])] = self.boot_net
        return FcSnapshotArtifact(gdir / "warm.snapshot", gdir / "warm.mem",
                                  gdir / "outdisk.ext4", jail_gen=str(reply["gen"]))

    def checkpoint(self, dest_dir: Path) -> object:
        """Pause + Full-snapshot this base microVM. The state file lands under
        ``dest_dir`` (the manager's base dir); the big mem file lands under the
        launcher's ``mem_dir`` (tmpfs when the RAM-preload toggle is on). Returns the
        opaque :class:`FcSnapshotArtifact` the manager round-trips to ``restore_in``."""
        from blastbox.host.runtime.fc_snapshot_backend import (
            FcSnapshotArtifact,
            _create_snapshot,
        )

        if getattr(self, "_jail", None) is not None:
            return self._checkpoint_jailed()
        if self._mem_dir is None:
            raise RuntimeError("checkpoint() called on a handle without a mem_dir")
        dest = Path(dest_dir)
        dest.mkdir(parents=True, exist_ok=True)
        self._mem_dir.mkdir(parents=True, exist_ok=True)
        # GENERATION-STAMPED, never fixed names. invalidate_base() drops the in-memory artifact
        # and the next build() checkpoints again -- into these same paths if they are constant. But
        # restored microVMs keep using the memory file as their backing store for as long as they
        # live, so rewriting it under them can SIGBUS or silently corrupt every old-generation VM,
        # including slots that are mid-job. A fresh generation per build means a rebuild can never
        # touch a file another VM is still mapping; the old files are reclaimed when their last
        # user is reaped (upstream, PR #82).
        # Retry anything a previous failed checkpoint could not remove. Also attempted BEFORE the
        # base boots (see boot_base) -- reaching only this point is too late when the leftovers
        # are what filled the filesystem.
        _retry_stranded_partials(self._stranded_partials)

        # Take the lease BEFORE the first generation exists, and REFUSE to write one without it.
        # `dest` is the manager's base dir -- the very directory the launcher's sweep consults,
        # and deliberately NOT mem_dir, which is usually a separate tmpfs.
        #
        # Not best-effort. An uncovered generation is not merely leaked: the sweep's whole rule is
        # that a lease nobody holds proves its owner dead, so a generation with no lease can be
        # reclaimed by another dispatcher while this process's microVMs are still mapping it.
        # Failing the build leaves the tier cold; proceeding risks corrupting live guests
        # (upstream, PR #82).
        if not _hold_owner_lease(dest):
            raise SnapshotBuildError(
                f"refusing to write a snapshot generation without a lease in {dest}: another "
                f"dispatcher could reclaim it while this one is still using it"
            )
        gen = f"{owner_token()}-{time.monotonic_ns():019d}"
        snap = dest / f"warm-{gen}.snapshot"
        mem = self._mem_dir / f"warm-{gen}.mem"
        outdisk: Path | None = dest / f"warm-{gen}.outdisk.ext4"
        try:
            _create_snapshot(self.api, str(snap), str(mem))
            # Freeze THIS generation's disk alongside its memory. boot_base() recreates the base
            # workdir's outdisk on every build, so copying it at RESTORE time would pair a rebuilt
            # disk with a retired memory snapshot. `dest` is the manager's base_dir, so the
            # snapshot-time image is dest/base/outdisk.ext4.
            # From the handle's OWN workdir, not derived from `dest`: boot_base knows exactly
            # where it made the disk, while `dest` is the caller's artifact directory and the two
            # only coincide in production. Inferring it made this depend on a caller convention.
            base_outdisk = self._base_outdisk
            if base_outdisk is None or not base_outdisk.exists() or outdisk is None:
                # FAIL the build. Publishing with outdisk_path=None makes restore_in() fall back
                # to the fixed shared base/outdisk.ext4 -- which is either still missing (every
                # restore fails) or gets recreated by a later build, pairing THIS generation's
                # memory with a different disk. That is exactly the ext4 checksum corruption
                # generation-stamping exists to prevent (PR #82).
                raise SnapshotBuildError(
                    f"snapshot-time base outdisk missing after checkpoint: {base_outdisk}"
                )
            shutil.copy2(base_outdisk, outdisk)
        except BaseException:
            # /snapshot/create can write EITHER file and then report an error (a lost response
            # after Firecracker already committed the snapshot is the obvious way). No artifact
            # is returned, so SnapshotManager never learns these paths exist and can never
            # discard them. Because every retry now picks a unique generation name, repeated
            # build failures accumulate full RAM-sized .mem files instead of overwriting the
            # previous attempt, until /dev/shm or the disk is exhausted (upstream, PR #82).
            stranded: list[str] = []
            for path in (snap, mem, outdisk):
                if path is None:
                    continue
                try:
                    path.unlink(missing_ok=True)
                except OSError as unlink_exc:
                    stranded.append(str(path))
                    _log.warning("fc_snapshot: could not remove partial %s: %s", path, unlink_exc)
            if stranded:
                # No artifact is returned, so the manager never learns these paths exist -- and the
                # unique generation name means no later build or sweep can rediscover them. A
                # RAM-sized memory file would be stranded on /dev/shm on every such failure, so
                # record them for the launcher's own retry rather than dropping them (PR #82).
                self._stranded_partials.extend(stranded)
            raise
        return FcSnapshotArtifact(snap, mem, outdisk)

    def kill(self) -> None:
        gone = True
        if self.proc is not None and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                try:
                    self.proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    gone = False
        self._remove_base_workdir(confirmed=gone)
        if gone:
            self._destroy_jail()
        if not gone:
            # RAISE. Recording `gone=False` and returning normally told both callers the teardown
            # was CONFIRMED: FcSnapshotRuntime.reap() then releases the generation pin and lets
            # the pool forget the slot, so a later invalidation can unlink snapshot memory beneath
            # a still-running microVM; and SnapshotManager._kill_base() drops the only handle to
            # the base process, so replacement capacity is launched beside an untracked one. Both
            # callers already treat an exception as "unconfirmed" -- this one just never told
            # them (upstream, PR #82).
            raise SnapshotError(
                "firecracker did not exit after SIGKILL; its microVM may still be running"
            )

    def _destroy_jail(self) -> None:
        """Remove a jailed microVM's chroot/cgroup/netns once its exit is confirmed.

        NOT fatal when it fails: the process is confirmed gone, and the helper itself refuses to
        delete a generation while any jail -- destroyed or not -- still references it, so no
        snapshot file can be unlinked under a live VM because of this. The jail is retried by
        the launcher (and reclaimed by the helper when this dispatcher exits)."""
        destroy = getattr(self.proc, "destroy", None)
        if getattr(self, "_jail", None) is None or not callable(destroy):
            return
        try:
            destroy()
        except Exception as exc:  # noqa: BLE001
            _log.warning("fc_snapshot: could not destroy jail %s: %s",
                         getattr(self.proc, "jail_id", "?"), exc)
            pending = _PENDING_DESTROY
            with _STRANDED_LOCK:
                pending.append(self.proc)

    def _remove_base_workdir(self, *, confirmed: bool) -> None:
        """Drop this build's own base workdir once its VM is provably gone.

        Every rebuild now gets a UNIQUE base-<owner>-<ns> dir (so two dispatchers cannot pair one's
        memory snapshot with the other's ext4), and each holds a default 600 MiB outdisk. The
        orphan sweep deliberately skips paths owned by THIS process, so repeated in-process
        invalidations accumulated one of those per rebuild until the snapshot filesystem filled.
        Its outdisk is only a copy SOURCE -- checkpoint has already frozen the generation's own
        copy by the time the manager kills the base -- so once the VM is gone the directory is
        dead weight.

        RETAINED when teardown is unconfirmed: a firecracker we could not reap may still be
        writing to it, and the next sweep reclaims it once this process is gone (upstream, PR #82).
        """
        if self._base_workdir is None:
            return
        if not confirmed:
            _log.warning(
                "fc_snapshot: base workdir %s retained -- its microVM could not be confirmed "
                "gone", self._base_workdir,
            )
            return
        errs: list[str] = []
        shutil.rmtree(self._base_workdir, onerror=lambda fn, p, exc: errs.append(str(p)))
        if errs:
            # RETRYABLE, not forgotten. Discarding the only handle after a transient EIO / RO
            # mount / permission failure left up to a 600 MiB outdisk per rebuild that nothing
            # could ever reclaim: sweep_orphan_generations skips base-* paths owned by THIS
            # process, so the leak outlives the problem that caused it. The stranded list is the
            # existing durable mechanism -- it is owned by the launcher and retried before every
            # boot and every checkpoint (upstream, PR #82).
            self._stranded_partials.append(str(self._base_workdir))
            _log.warning("fc_snapshot: could not remove base workdir %s (retained for retry)",
                         self._base_workdir)
        self._base_workdir = None


# Jailed microVMs whose exit was confirmed but whose jail could not be removed yet.
_PENDING_DESTROY: "list[Any]" = []


def _park_or_destroy(proc: Any) -> None:
    """Tear down a jailed microVM nobody else holds a handle to -- or park it for retry.

    A failed spawn's handle is dropped by its caller; if the kill or the destroy cannot be
    confirmed now (the helper is briefly unavailable) the jail must not be forgotten, since the
    helper only reclaims a LIVE dispatcher's jails when asked."""
    try:
        gone = _terminate_proc(proc)
    except Exception:  # noqa: BLE001
        gone = False
    try:
        if not gone:
            raise RuntimeError("unconfirmed")
        proc.destroy()
    except Exception:  # noqa: BLE001
        with _STRANDED_LOCK:
            _PENDING_DESTROY.append(proc)


def _retry_pending_destroys() -> None:
    with _STRANDED_LOCK:
        batch = list(_PENDING_DESTROY)
        del _PENDING_DESTROY[:]
    still = []
    for proc in batch:
        try:
            # Entries may still be RUNNING (a failed spawn whose kill could not be confirmed):
            # re-send the kill and move on -- NEVER wait here, this runs on the spawn path
            # (the pool's tick); a later retry destroys it once it has exited.
            if proc.poll() is None:
                proc.kill()
                raise RuntimeError("still running")
            proc.destroy()
        except Exception:  # noqa: BLE001 - retried again later
            still.append(proc)
    if still:
        with _STRANDED_LOCK:
            _PENDING_DESTROY[:0] = still


def _terminate_proc(proc: "subprocess.Popen | Any") -> bool:
    """Kill a spawned firecracker so partial-failure paths don't leak an orphaned microVM.

    Returns True when exit is CONFIRMED. It used to swallow the second TimeoutExpired and return
    nothing, so a caller could not tell a dead process from a live one -- and the failed-boot
    cleanup then unlinked a LIVE microVM's workdir (its disk and sockets) and dropped the only
    process handle, leaving an untracked VM per retry (upstream, PR #82). Safe on None /
    already-exited procs.
    """
    if proc is None or proc.poll() is not None:
        return True
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            return False
    return True


def _default_wait_socket(path: Path, timeout_s: float = 10.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if path.exists():
            return
        time.sleep(0.05)
    raise TimeoutError(f"firecracker API socket {path} did not appear within {timeout_s}s")


def _default_make_outdisk(path: Path) -> None:
    # Host-only: a fast single-use ext4 (no root needed). Injected in tests.
    from blastbox.host.runtime.firecracker import make_ext4

    make_ext4(path, _DEFAULT_OUTDISK_MIB)


# Workers abandoned to a stalled filesystem. Bounded so a wedged mount cannot cost a thread
# and two descriptors per retry forever; see _copy_with_deadline.
_MAX_ABANDONED_COPIES = 8
_ABANDONED_COPIES: "list[threading.Thread]" = []
_ABANDONED_LOCK = threading.Lock()


def _copy_with_deadline(src: Path, dst: Path, timeout_s: float, *, chunk: int = 4 << 20) -> None:
    """`shutil.copyfile` with a deadline, checked between chunks.

    A stalled filesystem can block inside a single read or write, which no pure-Python copy
    can interrupt -- but it cannot make PROGRESS either, so checking the clock between chunks
    turns an indefinite hang into a bounded failure. The partial destination is removed: a
    truncated outdisk is worse than none, because the guest would mount it.
    """
    import threading as _th

    # IN A THREAD, joined with the deadline. Checking the clock between chunks is only
    # COOPERATIVE: a stalled filesystem blocks inside a single read(), write() or close(), and
    # nothing in that loop runs again to notice (codex, #154). Joining bounds the CALLER
    # regardless of where the copy is stuck.
    #
    # WHAT THIS DOES AND DOES NOT BOUND. It bounds the caller, which is the thread the pool
    # needs back. It does NOT make the copy stop: a worker blocked in uninterruptible (D-state)
    # I/O cannot be cancelled by anything in this process -- not a signal, not a close, not
    # another thread. No in-process design escapes that, which is why this one does not pretend
    # to; the containment for a host in that state is the pool's own wedged-spawn accounting.
    #
    # ...but abandoned workers must not accumulate without limit while the pool keeps retrying
    # (host-resource failures are deliberately exempt from the failure streaks). Past the cap,
    # refuse to start another: one stalled mount should not cost a thread and two fds per
    # retry, for the life of the process.
    done: "list[BaseException | None]" = []

    def _copy() -> None:
        try:
            with open(src, "rb") as fsrc, open(dst, "wb") as fdst:
                while True:
                    buf = fsrc.read(chunk)
                    if not buf:
                        break
                    fdst.write(buf)
            done.append(None)
        except BaseException as exc:  # noqa: BLE001 - reported to the caller below
            done.append(exc)

    worker = _th.Thread(target=_copy, name="fc-outdisk-copy", daemon=True)

    # PRUNE, CHECK AND RESERVE IN ONE CRITICAL SECTION. Checking the count and then starting
    # the worker is check-then-act: with BLASTBOX_POOL_SPAWN_CONCURRENCY above the cap, every
    # concurrent copy could observe zero stuck workers and start anyway, so the cap would not
    # hold in exactly the concurrency it exists for (codex, #154). Reserving the slot by
    # registering the worker BEFORE starting it makes the bound atomic; a worker that finishes
    # is pruned by is_alive() on the next call, so a healthy host never accumulates.
    with _ABANDONED_LOCK:
        _ABANDONED_COPIES[:] = [t for t in _ABANDONED_COPIES if t.is_alive()]
        stuck = len(_ABANDONED_COPIES)
        if stuck >= _MAX_ABANDONED_COPIES:
            raise HostDiskTimeout(
                cmd=f"copy {src} -> {dst} "
                    f"(refused: {stuck} earlier copies still stuck on this host)",
                timeout=timeout_s,
            )
        _ABANDONED_COPIES.append(worker)

    worker.start()
    worker.join(timeout=timeout_s)
    if not done:
        # Still running: the filesystem is stalled. The worker stays registered above, holding
        # its cap slot until it either finishes or the process ends. Remove the partial
        # destination -- a truncated outdisk is worse than none, since the guest would mount it.
        with contextlib.suppress(OSError):
            dst.unlink()
        raise HostDiskTimeout(cmd=f"copy {src} -> {dst}", timeout=timeout_s)
    err = done[0]
    if err is not None:
        with contextlib.suppress(OSError):
            dst.unlink()
        raise err


def _default_copy_outdisk(src: Path, dst: Path) -> None:
    # Copy the base outdisk image byte-for-byte (preserves the exact ext4 the guest
    # snapshotted with). Prefer a reflink (CoW clone — near-instant on xfs/btrfs);
    # ``--reflink=auto`` falls back to a full copy on filesystems without CoW (ext4,
    # tmpfs), so this is safe everywhere and only speeds up reflink-capable hosts. On
    # any failure (no ``cp``, odd platform) fall back to a plain Python copy.
    from blastbox.host.runtime.firecracker import disk_timeout_s, run_disk_helper

    try:
        # Bounded for the same reason as make_ext4, and through the same helper so the bound
        # and the ATTRIBUTION are decided in one place.
        run_disk_helper(["cp", "--reflink=auto", str(src), str(dst)])
    except HostDiskTimeout:
        # Deliberately NOT falling back. The fallback exists for "no cp, odd platform"; a cp
        # that TIMED OUT means the filesystem itself is stalled, and copying the same bytes
        # again in Python would stall the same way -- spending the budget twice and turning a
        # bounded failure back into a hang. Let the spawn fail and be retried.
        raise
    except (OSError, subprocess.CalledProcessError):
        # BOUNDED TOO. `cp` missing or without --reflink (a BusyBox image) lands here
        # immediately, and an unbounded shutil.copyfile would then do the whole copy with no
        # deadline -- so the documented bound would not hold on the very path the fallback
        # exists for (codex, #154).
        _copy_with_deadline(src, dst, disk_timeout_s())


def _accepts(fn: Any, name: str) -> bool:
    """Whether callable ``fn`` takes keyword ``name`` (or **kwargs)."""
    try:
        params = inspect.signature(fn).parameters.values()
    except (TypeError, ValueError):
        return False
    return any(p.kind is inspect.Parameter.VAR_KEYWORD or (
        p.name == name and p.kind in (inspect.Parameter.POSITIONAL_OR_KEYWORD,
                                      inspect.Parameter.KEYWORD_ONLY)) for p in params)


def _ready_factory_kwargs(fn: Any, *, ack_generation: "int | None") -> "dict[str, Any]":
    """``{"ack_generation": ...}`` if this factory accepts it, else ``{}``.

    Introspection ONLY, deliberately separate from the call -- same reasoning as
    ``pool.release_kwargs``. Wrapping the factory call in ``except TypeError`` instead cannot
    tell "this factory predates the kwarg" from "the factory raised TypeError for a real
    reason", and the fallback would silently rebind the READY listener a second time.

    ``ready_check_factory`` is a public seam: test doubles and the CRaC launcher pass plain
    one-argument callables, and they must keep working.
    """
    if ack_generation is None:
        return {}
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):     # builtins / C callables expose no signature
        return {}
    params = sig.parameters.values()
    if any(pm.kind is inspect.Parameter.VAR_KEYWORD for pm in params):
        return {"ack_generation": ack_generation}
    return {"ack_generation": ack_generation} if any(
        pm.name == "ack_generation"
        and pm.kind in (inspect.Parameter.POSITIONAL_OR_KEYWORD, inspect.Parameter.KEYWORD_ONLY)
        for pm in params
    ) else {}


class FcSnapshotLauncher:
    """Spawns ``firecracker --api-sock`` processes for snapshot build + restore.

    All host-touching deps (process spawn, API-socket wait, output-disk creation,
    READY signal) are injected so boot/restore orchestration is unit-tested.
    """

    def __init__(
        self,
        cfg: Any,
        base_dir: Path,
        *,
        mem_dir: Path | None = None,
        popen: Callable[..., subprocess.Popen] = subprocess.Popen,
        api_factory: Callable[[str], Any] = FcApiClient,
        wait_socket: Callable[[Path], None] | None = None,
        make_outdisk: Callable[[Path], None] = _default_make_outdisk,
        copy_outdisk: Callable[[Path, Path], None] = _default_copy_outdisk,
        ready_check_factory: Callable[..., Callable[[float], None]] | None = None,
        ack_sampler: "Callable[[], int | None] | None" = None,
        jail: Any = None,
        admission: Any = None,
    ) -> None:
        self._cfg = cfg
        self._base_dir = Path(base_dir)
        #: AG3: the networked admission (fc_guest_net.NetAdmission) shared with the runtime;
        #: None until the first re-admission when the caller supplied none (BLASTBOX_FC_NET_UPLINK
        #: alone decides until then).
        self._admission = admission
        #: generation -> the uplink its base booted with (None = offline), recorded at publish.
        self._gen_net: "dict[str, str | None]" = {}
        # A JailClient: every firecracker this launcher starts runs under the root jail helper.
        # None = unjailed (BLASTBOX_FC_JAILER=off, or a test double).
        self._jail = jail
        # Durable across boot handles: a handle is abandoned after a failed checkpoint.
        self._stranded_partials: list[str] = []
        # Where the snapshot mem file (~guest RAM) is written at checkpoint time. The
        # base handle carries this so its checkpoint() places mem on the right dir
        # (tmpfs /dev/shm when the RAM-preload toggle is on). Defaults to base_dir.
        self._mem_dir = Path(mem_dir) if mem_dir is not None else self._base_dir
        self._popen = popen
        self._api_factory = api_factory
        self._wait_socket = wait_socket or (lambda p: _default_wait_socket(p))
        self._make_outdisk = make_outdisk
        self._copy_outdisk = copy_outdisk
        self._ready_check_factory = ready_check_factory
        # Reads SnapshotManager's BUILD EPOCH -- the identity of the artifact itself, which is
        # the only ACK identity there is since #92 (there is no capability counter to point
        # this at any more). Injected because the launcher is constructed before the manager;
        # the manager binds it in SnapshotManager.__init__. boot_base calls it before spawning
        # so the build is stamped with the epoch it actually started under.
        self._ack_sampler = ack_sampler

    def _spawn(self, workdir: Path):
        workdir.mkdir(parents=True, exist_ok=True)
        api_sock = workdir / "fc-api.sock"
        # Drop stale sockets from a previous crashed run in this workdir so (a)
        # _wait_socket can't return on a stale fc-api.sock, and (b) firecracker can
        # bind the vsock UDS instead of failing on an existing path. The per-port
        # guest→host sockets (vsock.sock_<port>) are re-created by VsockReadySignal.
        for stale in (api_sock, workdir / REL_VSOCK, *workdir.glob(f"{REL_VSOCK}_*")):
            try:
                stale.unlink(missing_ok=True)
            except OSError:
                pass
        # cwd=workdir so the relative vsock/outdisk paths resolve per-slot.
        proc = self._popen(
            [self._cfg.fc_bin, "--api-sock", str(api_sock)], cwd=str(workdir)
        )
        try:
            self._wait_socket(api_sock)
        except Exception:
            # Don't leak the spawned firecracker if the API socket never appears.
            _terminate_proc(proc)
            raise
        return proc, self._api_factory(str(api_sock))

    def boot_base(self):
        """Boot the base microVM (fresh) for snapshotting."""
        # BEFORE _make_outdisk, which writes into this same base_dir. The retry used to live only
        # in checkpoint(), which runs after a successful boot -- so when the stranded leftovers
        # were themselves what filled the filesystem, boot_base failed on ENOSPC creating the
        # outdisk and the cleanup that would have freed the space was never reached. The tier
        # stayed cold permanently, long after the transient unlink problem cleared. Same shape as
        # the retired-generation sweep: a retry is worthless if the condition it fixes is what
        # stops you reaching it (upstream, PR #82).
        _retry_stranded_partials(self._stranded_partials)
        if getattr(self, "_jail", None) is not None:
            return self._boot_base_jailed()
        # BEFORE _spawn. The READY listener is bound after the spawn and the whole API boot
        # sequence, so sampling the generation at bind time meant a base invalidation landing
        # during those seconds stamped this RETIRING build with the REPLACEMENT's generation --
        # and its advertisement then taught the new base a capability only the old image had.
        # A replacement without the protocol is then convicted for its missing start markers.
        ack_gen = self._ack_sampler() if self._ack_sampler is not None else None
        # A BUILD-UNIQUE base workdir, never the fixed base/. Two dispatchers sharing scratch_root
        # -- the rolling-deployment overlap this whole module is hardened for -- both booted from
        # base/outdisk.ext4 and both RECREATED it. If B remade that path after A booted but before
        # A copied it at checkpoint, A published its memory snapshot paired with B's different
        # ext4 image, and restoring that generation produces exactly the metadata/checksum
        # corruption generation stamping exists to prevent. The gVisor builder already uses a
        # per-build bundle dir; this side did not (upstream, PR #82).
        workdir = self._base_dir / f"base-{owner_token()}-{time.monotonic_ns():019d}"
        proc, api = self._spawn(workdir)
        # Everything after _spawn must kill the FC process on failure — the caller only
        # gets a _Handle (and its kill()) if boot_base RETURNS, so a raise here would
        # otherwise orphan the microVM (e.g. make_outdisk hits ENOSPC, a PUT errors).
        try:
            self._make_outdisk(workdir / REL_OUTDISK)
            for path, body in api_boot_sequence(self._cfg):
                api.put(path, body)
            ready = (
                self._ready_check_factory(
                    workdir / REL_VSOCK,
                    **_ready_factory_kwargs(self._ready_check_factory, ack_generation=ack_gen),
                )
                if self._ready_check_factory
                else None
            )
        except Exception:
            if not _terminate_proc(proc):
                # UNCONFIRMED: the microVM may still be running with this workdir's disk and
                # sockets open. Removing it now would pull them out from under a live VM, and the
                # process handle would be gone too -- so retain both and let the next build retry.
                self._stranded_partials.append(str(workdir))
                _log.warning("fc_snapshot: firecracker for base workdir %s could not be confirmed "
                             "gone; retaining it for retry", workdir)
                raise
            # The workdir is UNIQUE per build now, and _make_outdisk may already have written a
            # 600 MiB image into it. No handle is returned on failure, so nothing else knows this
            # directory exists -- and the orphan sweep deliberately skips base-* paths owned by
            # THIS process, so every async build retry left another one behind until the snapshot
            # filesystem filled. Remove it, and park it for retry if that fails (upstream, PR #82).
            errs: list[str] = []
            shutil.rmtree(workdir, onerror=lambda fn, p, exc: errs.append(str(p)))
            if errs:
                self._stranded_partials.append(str(workdir))
                _log.warning("fc_snapshot: could not remove failed base workdir %s "
                             "(retained for retry)", workdir)
            raise
        return _Handle(
            proc,
            api,
            str(workdir / REL_VSOCK),
            ready_check=ready,
            mem_dir=self._mem_dir,
            base_outdisk=workdir / REL_OUTDISK,
            # SHARED list owned by the launcher: SnapshotManager kills and abandons this handle
            # after a failed checkpoint, so anything recorded on the handle itself is discarded
            # with it and the next build starts empty -- the retry could never fire (PR #82).
            stranded=self._stranded_partials,
            ack_generation=ack_gen,
        )

    @property
    def net_uplink(self) -> "str | None":
        """The uplink this launcher's microVMs are networked through (net/1), or None.

        JAILED ONLY (U3): an unjailed firecracker would open its tap in the dispatcher's own
        network namespace, which nothing isolates -- so with jailing off an uplink is refused
        here and the pool stays offline (supports_net_policy() is then False)."""
        target = str(getattr(self._cfg, "fc_net_uplink", "") or "")
        adm = getattr(self, "_admission", None)
        # AG3: the ADMITTED uplink (re-decided at each base rebuild); the env is the target.
        uplink = adm.uplink if adm is not None and target else target
        if not uplink:
            return None
        if getattr(self, "_jail", None) is None:
            if not getattr(self, "_warned_unjailed_net", False):
                self._warned_unjailed_net = True
                _log.warning("fc_snapshot.net_unjailed BLASTBOX_FC_NET_UPLINK=%s ignored: "
                             "networked Firecracker needs the jail helper with net/1; this "
                             "pool runs OFFLINE and egress jobs take the cold/requeue path",
                             uplink)
            return None
        return uplink

    def _jail_assets(self) -> "tuple[str, str, tuple[int, ...]]":
        """(kernel asset, rootfs asset, rootfs identity) registered with the helper."""
        kernel, _ = self._jail.asset("kernel", self._cfg.fc_kernel)
        rootfs, key = self._jail.asset("rootfs", self._cfg.fc_rootfs)
        return kernel, rootfs, key

    def _readmit(self) -> None:
        """AG3 (marla full2): re-decide this pool's networked admission from a FRESH hello, at
        every jailed base build -- a helper restart (which forces the rebuild: its generations
        are gone) with an uplink dropped, an exit added or an identity latched takes effect
        without a dispatcher restart. A failed hello keeps the current admission (no flapping);
        the spawn's own error then decides, as before."""
        target = str(getattr(self._cfg, "fc_net_uplink", "") or "")
        if not target or self._jail is None:
            return
        try:
            self._jail.hello()                  # refreshes JailClient.info (the client net check)
        except Exception as exc:  # noqa: BLE001 - unreachable/refused: keep the admission
            _log.warning("fc_snapshot.net_readmit_skipped BLASTBOX_FC_NET_UPLINK=%s: hello "
                         "failed (%s); keeping the current admission", target, exc)
            return
        from blastbox.host.runtime.fc_guest_net import NetAdmission
        from blastbox.host.runtime.fc_snapshot_runtime import admitted_uplink

        entry = (getattr(self._jail, "uplinks", {}) or {}).get(target)
        if (getattr(self._jail, "identity", None) == "pending"
                and getattr(self._jail, "supports_net", False)
                and isinstance(entry, dict) and entry.get("exit")):
            # AH1: a pending identity is a non-answer (Ruling M), like a failed hello: keep the
            # current admission. A networked base's restores re-probe lazily, so a transient
            # pending resolves at the first restore. AI2: for the IDENTITY only -- a definite
            # per-uplink answer (no net/1, the uplink gone, no exit=) still moves it.
            _log.warning("fc_snapshot.net_readmit_skipped BLASTBOX_FC_NET_UPLINK=%s: identity "
                         "pending; keeping the current admission", target)
            return
        admitted, exit_, why, refuse = admitted_uplink(target, {
            "supports_net": getattr(self._jail, "supports_net", False),
            "identity": getattr(self._jail, "identity", None),
            "uplinks": getattr(self._jail, "uplinks", {})})
        if self._admission is None:
            self._admission = NetAdmission(target, "", "")
        old = self._admission.set(admitted, exit_, why)
        if old == (admitted, exit_, why):
            return
        if admitted:
            _log.warning("fc_snapshot.net_readmitted BLASTBOX_FC_NET_UPLINK=%s exit=%s: this base "
                         "is networked; egress routes warm once it is published", admitted, exit_)
        else:
            (_log.error if refuse else _log.warning)(
                "fc_snapshot.net_offline BLASTBOX_FC_NET_UPLINK=%s: %s; this base is built "
                "OFFLINE, egress runs cold", target, why)

    def _boot_base_jailed(self) -> "_Handle":
        """Boot the base microVM under the jail helper (see fc_jail).

        The kernel and rootfs cross to the helper as descriptors this process opened; the
        helper copies them once per file identity and hard-links them into the jail. Drives are
        jail-relative names, so the snapshot bakes no host path at all."""
        from blastbox.host.runtime.fc_jail import (
            JAIL_KERNEL_PATH,
            JAIL_ROOTFS_PATH,
            JailError,
            JailedProcess,
            new_jail_id,
        )

        _retry_pending_destroys()
        ack_gen = self._ack_sampler() if self._ack_sampler is not None else None
        jail_id = new_jail_id()
        kwargs: dict[str, Any] = dict(
            mode="boot", outdisk_mib=_DEFAULT_OUTDISK_MIB, mem_mib=int(self._cfg.fc_mem_mib),
            vcpus=int(self._cfg.fc_vcpu_count), ready_listener=True)
        self._readmit()
        uplink = self.net_uplink
        if uplink is not None:
            # The base gets the NIC (its tap only: a base is never net_up'd), and the helper
            # pins the generation to this uplink at publish.
            kwargs["net"] = uplink
        try:
            kernel, rootfs, key = self._jail_assets()
            listener = self._jail.spawn(jail_id, kernel=kernel, rootfs=rootfs, **kwargs)
        except JailError as exc:
            if exc.code != "unknown_asset":
                raise SnapshotBuildError(f"jailed base spawn failed: {exc}") from exc
            # The helper restarted (it forgets assets): re-admit against IT, register again,
            # once.
            self._readmit()
            uplink = self.net_uplink
            kwargs.pop("net", None)
            if uplink is not None:
                kwargs["net"] = uplink
            self._jail.forget_assets()
            kernel, rootfs, key = self._jail_assets()
            try:
                listener = self._jail.spawn(jail_id, kernel=kernel, rootfs=rootfs, **kwargs)
            except JailError as exc2:
                raise SnapshotBuildError(f"jailed base spawn failed: {exc2}") from exc2
        proc = JailedProcess(self._jail, jail_id)
        api = proc.api_client()
        # A NOMINAL path: nothing is created there. The faux slot the READY waiter builds is
        # rooted at it, but its listener is the one the helper bound inside the jail.
        nominal = self._base_dir / f"base-jail-{jail_id}" / REL_VSOCK
        jnet = self._jail.last_spawn_net(jail_id) if uplink is not None else None
        try:
            if uplink is not None and jnet is None:
                raise SnapshotBuildError("the jail helper returned no network for a networked base")
            from blastbox.host.runtime.fc_guest_net import JAIL_TAP

            for path, body in api_boot_sequence(
                    self._cfg, kernel_path=JAIL_KERNEL_PATH, rootfs_path=JAIL_ROOTFS_PATH,
                    network_tap=JAIL_TAP if jnet is not None else None,
                    guest_mac=jnet.mac if jnet is not None else None):
                api.put(path, body)
            proc.seal()
            if self._ready_check_factory is None:
                ready = None
                if listener is not None:
                    listener.close()
            else:
                if not _accepts(self._ready_check_factory, "listener"):
                    raise SnapshotBuildError(
                        "a jailed base needs a ready_check_factory that accepts listener=")
                ready = self._ready_check_factory(
                    nominal, listener=listener,
                    **_ready_factory_kwargs(self._ready_check_factory, ack_generation=ack_gen),
                )
        except BaseException:
            if listener is not None:
                listener.close()
            _park_or_destroy(proc)
            raise
        handle = _Handle(proc, api, str(nominal), ready_check=ready, mem_dir=self._mem_dir,
                         stranded=self._stranded_partials, ack_generation=ack_gen,
                         jail=self._jail)
        handle.opened_rootfs_identity = key
        handle.boot_net = uplink
        handle.gen_net = self._gen_net
        return handle

    def sweep_orphan_generations(self) -> int:
        """Remove generation files left behind by a dispatcher that is no longer running.

        Generation names are ``warm-<pid>-<monotonic_ns>.*``. Nothing retires the CURRENT artifact
        at shutdown and no startup path looked for older ones, so every restart -- clean or not --
        left its .snapshot, RAM-sized .mem and copied outdisk behind, and repeated deployments
        filled the scratch filesystem or /dev/shm (upstream, PR #82).

        Deliberately conservative: a file is removed ONLY when its owning pid is not a live
        process. Deleting a generation belonging to another RUNNING dispatcher would pull the
        backing store out from under its live microVMs, which is far worse than the leak. Files
        whose name does not parse are left alone.
        """
        if getattr(self, "_jail", None) is not None:
            # Jailed generations live in the helper, scoped to THIS process: the helper reclaims
            # a dead dispatcher's generations itself (it watches the owner's pidfd), so there is
            # nothing on this side to sweep.
            return 0
        removed = 0
        failed: list[str] = []
        reclaimed_owners: set[str] = set()
        failed_owners: set[str] = set()
        for directory in {self._base_dir, self._mem_dir}:
            if directory is None or not directory.exists():
                continue
            # base-* too: each build now gets its OWN base workdir (so two dispatchers cannot
            # pair one's memory snapshot with the other's ext4), which means they accumulate one
            # per build unless the same lease-proved sweep reclaims them. Its outdisk is only a
            # copy SOURCE until checkpoint freezes the generation's own copy, so a dead owner's
            # base dir is as safe to remove as its warm-* files -- and as unsafe to remove while
            # its owner lives (upstream, PR #82).
            for path in sorted(directory.glob("warm-*")) + sorted(directory.glob("base-*")):
                token = _generation_owner(
                    path.name, prefix="base-" if path.name.startswith("base-") else "warm-"
                )
                # lease_dir: ownership must be proved by a flock on the SHARED filesystem, not by
                # a pid. Two dispatcher containers overlapping through a rolling deployment both
                # see themselves as pid 1, so the /proc rule declares the live one dead and this
                # sweep would unlink the .mem its microVMs are still mapping (upstream, PR #82).
                # The lease lives beside the base dir for BOTH sweeps -- mem_dir is often a
                # separate tmpfs, so it cannot be the canonical location.
                if (token is None or token == owner_token()
                        or _owner_alive(token, lease_dir=self._base_dir)):
                    continue
                try:
                    if path.is_dir():
                        # NOT ignore_errors: it would report success for a tree this call could
                        # not actually remove, and the caller latches "swept" on a clean return.
                        errs: list[str] = []
                        shutil.rmtree(path, onerror=lambda fn, p, e: errs.append(f"{p}: {e[1]}"))
                        if errs:
                            raise OSError("; ".join(errs))
                    else:
                        path.unlink(missing_ok=True)
                    removed += 1
                    reclaimed_owners.add(token)
                except OSError as exc:
                    # REPORT, don't just log. SnapshotManager runs this once per process and
                    # latches the flag on a clean return, so swallowing a transient EIO/EROFS here
                    # meant the orphan -- a RAM-sized .mem -- was never retried for the life of
                    # the dispatcher. Same reasoning as discard() above: the layer that decides
                    # whether cleanup happened must not lie about it (upstream, PR #82).
                    failed.append(f"{path}: {exc}")
                    failed_owners.add(token)
                    _log.warning("fc_snapshot: could not sweep orphan %s: %s", path, exc)
        # AFTER the loop, and ONLY for owners whose every generation is actually gone.
        #
        # The lease is what proves this owner dead. Pruning it for an owner whose unlink FAILED
        # means the retry -- the whole point of raising below -- finds no lease next build, reads
        # the owner as conservatively alive, and skips that RAM-sized file forever. The retry was
        # enabled and then made ineffective by its own cleanup (upstream, PR #82).
        for token in reclaimed_owners - failed_owners:
            _prune_owner_lease(self._base_dir, token)
        if removed:
            _log.info("fc_snapshot.swept_orphan_generations count=%d", removed)
        self._report_legacy_artifacts()
        if failed:
            raise OSError("could not sweep orphan generations: " + "; ".join(failed))
        return removed

    # Pre-generation names from the parent implementation. A build BEFORE generation stamping
    # wrote these fixed paths; every build since writes warm-<gen>.* and nothing overwrites or
    # retires them.
    _LEGACY_NAMES = ("warm.snapshot", "warm.mem")

    def _report_legacy_artifacts(self) -> None:
        """Surface -- and, only on an explicit opt-in, reclaim -- pre-generation artifacts.

        On an upgrade the old warm.mem is guest-RAM-sized and typically sits on the very tmpfs the
        replacement generation needs, so the upgraded tier can fail EVERY build with ENOSPC while
        the new per-build sweep skips those files entirely (they carry no generation, so they have
        no owner to prove dead).

        Deleting them on a guess is the one thing this module refuses to do: their owner predates
        leases, so there is no way to prove an overlapping old dispatcher is not still mapping
        them -- and unlinking a live one corrupts its microVMs, which is exactly the hazard the
        lease mechanism exists to remove. So: say plainly what is there, how much space it holds
        and how to reclaim it, and act only when an operator says to
        (BLASTBOX_SNAPSHOT_RECLAIM_LEGACY=1) (upstream, PR #82).
        """
        found: list[tuple[Path, int]] = []
        for directory in {self._base_dir, self._mem_dir}:
            if directory is None:
                continue
            for name in self._LEGACY_NAMES:
                path = directory / name
                try:
                    if path.is_file():
                        found.append((path, path.stat().st_size))
                except OSError:
                    continue
        if not found:
            return
        total = sum(size for _, size in found)
        names = ", ".join(f"{p} ({size / (1 << 20):.0f} MiB)" for p, size in found)
        if os.environ.get("BLASTBOX_SNAPSHOT_RECLAIM_LEGACY", "").strip().lower() not in {
            "1", "true", "yes", "on",
        }:
            _log.warning(
                "fc_snapshot.legacy_artifacts_present total=%.0fMiB [%s] -- written by a build "
                "that predates generation stamping. Nothing reclaims them automatically: their "
                "owner predates leases, so an overlapping old dispatcher may still be mapping "
                "them and unlinking one corrupts its microVMs. If no pre-upgrade dispatcher is "
                "running, remove them or set BLASTBOX_SNAPSHOT_RECLAIM_LEGACY=1.",
                total / (1 << 20), names,
            )
            return
        for path, _size in found:
            try:
                path.unlink(missing_ok=True)
                _log.info("fc_snapshot.legacy_artifact_reclaimed path=%s", path)
            except OSError as exc:
                _log.warning("fc_snapshot: could not reclaim legacy artifact %s: %s", path, exc)

    def _restore_in_jailed(self, slot_workdir: Path, jail_gen: str) -> "_Handle":
        """Restore generation ``jail_gen`` into a fresh jail. The helper stages the snapshot,
        memory file and rootfs (hard links of root-owned read-only files) and a private copy of
        the generation's outdisk; ``slot_workdir`` is only this dispatcher's own scratch."""
        from blastbox.host.runtime.fc_jail import JailError, JailedProcess, new_jail_id

        _retry_pending_destroys()
        Path(slot_workdir).mkdir(parents=True, exist_ok=True)
        jail_id = new_jail_id()
        # AG3: the network this generation was BUILT with (admission may have moved since); a
        # generation this launcher did not publish falls back to the current admission.
        uplink = self._gen_net[jail_gen] if jail_gen in self._gen_net else self.net_uplink
        net_kw: dict[str, Any] = {"net": uplink} if uplink is not None else {}
        try:
            self._jail.spawn(jail_id, mode="restore", gen=jail_gen,
                             mem_mib=int(self._cfg.fc_mem_mib),
                             vcpus=int(self._cfg.fc_vcpu_count), **net_kw)
        except JailError as exc:
            if exc.code in ("exhausted", "uplink_unavailable") and uplink is not None:
                # The uplink's caps or its gateway, not this base: CAPACITY, never counted
                # against the base (a gateway outage must not rebuild a healthy base) (C4).
                from blastbox.host.runtime.fc_snapshot import SnapshotNetCapacity

                raise SnapshotNetCapacity(f"networked restore refused ({exc.code}): "
                                          f"{exc.detail}") from exc
            if exc.code == "bad_request" and "generation net" in exc.detail:
                # The generation was published for another uplink (or none): the pool's uplink
                # changed under it. Certain, like unknown_gen: rebuild the base.
                from blastbox.host.runtime.fc_snapshot import SnapshotStale

                raise SnapshotStale(f"generation {jail_gen} is pinned to another network "
                                    f"({exc.detail}); rebuilding the base") from exc
            if exc.code == "unknown_gen":
                # The helper no longer has this generation (it restarted, which kills every jail
                # and forgets every generation). CERTAIN, not flaky: no later restore of it can
                # work, so drop the base at once and rebuild instead of burning restore retries.
                from blastbox.host.runtime.fc_snapshot import SnapshotStale

                raise SnapshotStale(f"jail helper no longer has generation {jail_gen}; "
                                    "rebuilding the base") from exc
            raise SnapshotError(f"jailed restore spawn failed: {exc}") from exc
        proc = JailedProcess(self._jail, jail_id)
        handle = _Handle(proc, proc.api_client(), str(Path(slot_workdir) / REL_VSOCK),
                         jail=self._jail)
        if uplink is not None:
            handle.jail_net = self._jail.last_spawn_net(jail_id)
            if handle.jail_net is None or handle.jail_net.guest_cidr is None:
                _park_or_destroy(proc)
                raise SnapshotError("the jail helper returned no lease for a networked restore")
        return handle

    def restore_in(self, slot_workdir: Path, *, outdisk_src: Path | None = None,
                   jail_gen: "str | None" = None):
        """Spawn a fresh firecracker in ``slot_workdir`` for a snapshot restore. The
        caller (SnapshotManager) issues load+resume; the relative vsock/outdisk
        resolve under this cwd → per-slot uniqueness.

        The per-slot output disk is a **copy of the base outdisk**, NOT a fresh mkfs.
        The base VM snapshotted with its outdisk mounted, so the guest's ext4 metadata
        (superblock, journal, dir checksums) is captured in guest RAM. A fresh mkfs has
        different metadata/UUID → the restored guest's cached state mismatches the disk
        → ``EXT4-fs error: Directory block failed checksum`` corruption. Copying the
        snapshot-time base image (empty at READY) keeps the (disk, guest-RAM) pair
        consistent; writes still land on the isolated per-slot copy (one job per slot)."""
        jail = getattr(self, "_jail", None)
        if jail_gen is not None or jail is not None:
            if jail_gen is None or jail is None:
                # Never mix: an unjailed artifact restored by a jailed launcher (or vice versa)
                # would bake host paths into a jail, or run a jailed generation unjailed.
                raise SnapshotError("snapshot artifact and launcher disagree about jailing")
            return self._restore_in_jailed(Path(slot_workdir), jail_gen)
        # Prefer THIS generation's frozen disk; fall back to the shared base only for artifacts
        # built before the disk was versioned.
        # No fixed-path fallback. Every generation carries its OWN frozen disk (checkpoint fails
        # the build otherwise), and borrowing whatever sits at a shared path is how a memory
        # snapshot gets paired with another build's ext4 image (upstream, PR #82).
        base_outdisk = outdisk_src if outdisk_src is not None else self._base_dir / "base" / REL_OUTDISK
        if not base_outdisk.exists():
            # The base outdisk (the snapshot-time ext4 image) MUST survive for the life
            # of the manager — it is the per-slot copy source. Fail clearly rather than
            # deep inside the copy if the base workdir was cleaned.
            raise FileNotFoundError(
                f"base outdisk missing for restore: {base_outdisk} "
                "(the base workdir must be preserved after build())"
            )
        proc, api = self._spawn(Path(slot_workdir))
        # Post-spawn work must kill the FC process on failure (same reason as boot_base):
        # the caller only gets a killable _Handle once restore_in RETURNS.
        try:
            self._copy_outdisk(base_outdisk, Path(slot_workdir) / REL_OUTDISK)
        except BaseException as exc:
            # BaseException: the caller only gets a killable _Handle once restore_in RETURNS, so
            # a KeyboardInterrupt/SystemExit/cancellation here leaks the firecracker process this
            # method just spawned -- permanently, since nothing else knows its pid (PR #82).
            if not _terminate_proc(proc):
                # UNCONFIRMED: it survived both terminate AND kill, so the microVM may still be
                # running with this workdir's disk and sockets open. Ignoring that -- which this
                # did -- let SnapshotManager.restore() remove the workdir and forget the spawn,
                # leaving an orphan neither the pool nor shutdown can account for. Especially
                # likely in the filesystem-stall case the copy timeout above exists for, since
                # firecracker is then blocked on that same disk. Same rule boot_base already
                # follows (codex, #154).
                # NOT onto the path-only sweep: that would delete this workdir under the live
                # firecracker. The backend keeps the process (orphan_proc, below) and removes the
                # workdir once restore_reclaimed() confirms the exit.
                # MARK THE EXCEPTION TOO. The sweep can only delete paths; it cannot terminate
                # a process it has no handle for. SnapshotManager.restore() reads kill_failed
                # to decide whether the artifact stays pinned and whether this workdir may be
                # removed -- without it the manager treats teardown as confirmed, unpins, and
                # removes the workdir out from under a microVM that is still running on it.
                # Same marker the gVisor restore path already sets (codex, #154).
                with contextlib.suppress(Exception):
                    exc.kill_failed = True  # type: ignore[attr-defined]
                    # ...and the process itself: there is no handle yet, and the backend needs
                    # it to confirm the exit before the manager may release this pin.
                    exc.orphan_proc = proc  # type: ignore[attr-defined]
                _log.warning("fc_snapshot: firecracker for slot workdir %s could not be confirmed "
                             "gone; retaining it for the next sweep", slot_workdir)
            raise
        return _Handle(proc, api, str(Path(slot_workdir) / REL_VSOCK))
