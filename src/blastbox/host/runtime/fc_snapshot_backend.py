"""Firecracker SnapshotBackend — the FC-specific mechanics behind the runtime seam.

This is the Firecracker implementation of
:class:`~blastbox.host.runtime.snapshot_backend.SnapshotBackend`. It owns everything
FC-specific that the generic :class:`~blastbox.host.runtime.fc_snapshot.SnapshotManager`
used to know about:

- the **RAM-preload toggle** (``resolve_mem_dir`` / the ``BLASTBOX_SNAPSHOT_MEM_*``
  env vars) that decides where the big mem file lives;
- the FC artifact shape (:class:`FcSnapshotArtifact` — a ``{snapshot, mem}`` file
  pair); and
- the FC API call sequences for **CreateSnapshot Full** (``_create_snapshot``) and
  **load+resume** (``_restore_from_snapshot``).

Key constraint (FC v1.12.1, from the embedded API schema): ``PUT /snapshot/load``
has **no vsock-uds override** — the host vsock path is baked into the snapshot. So
per-restore uniqueness comes from running each restored firecracker in its **own
working dir** (the same baked relative ``uds_path`` then resolves to a per-slot
socket), NOT from the load body. **Runtime-confirmed on toolz2 (FC v1.12.1):** each
restore re-creates its own ``vsock.sock`` in its own cwd, and a full
snapshot→restore→convert round-trip is pixel-identical to cold (see the spec).
"""
from __future__ import annotations

import logging
import shutil
import threading
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from blastbox.host.runtime.fc_snapshot import (
    SnapshotBuildError,
    SnapshotRestoreError,
    SnapshotStale,
)

_log = logging.getLogger("blastbox.host.runtime.fc_snapshot_backend")

# RAM-preload toggle (see resolve_mem_dir). Default tmpfs mount on Linux.
_DEFAULT_TMPFS_MEM_DIR = Path("/dev/shm")
_ENV_MEM_TMPFS = "BLASTBOX_SNAPSHOT_MEM_TMPFS"
_ENV_MEM_DIR = "BLASTBOX_SNAPSHOT_MEM_DIR"


def _env_truthy(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() not in ("", "0", "false", "no")


def resolve_mem_dir() -> Path | None:
    """Resolve the snapshot mem-file directory from the RAM-preload toggle.

    The snapshot's mem file ≈ guest RAM (~2 GB with soffice live) and dominates
    the snapshot cost. Holding it on **tmpfs** (``/dev/shm``) pins it in RAM, so
    every restore reads the COW-shared base from memory (zero disk I/O) — fast,
    but it permanently occupies ~one guest-RAM of RAM for the warm baseline. Hosts
    differ in RAM, so this is **opt-in, default OFF**: unset → the mem file lives
    on disk (page-cache-backed) in the manager's base dir, which is safe on a small
    box (the kernel still caches it, just evictable under pressure).

    Precedence:

    - ``BLASTBOX_SNAPSHOT_MEM_DIR=<path>`` — preload into this explicit directory
      (wins; for hosts whose tmpfs is mounted somewhere other than ``/dev/shm``).
    - ``BLASTBOX_SNAPSHOT_MEM_TMPFS=1`` — preload into the default tmpfs ``/dev/shm``.
    - neither set — return ``None`` (caller keeps the mem file on disk).
    """
    explicit = os.environ.get(_ENV_MEM_DIR, "").strip()
    if explicit:
        return Path(explicit)
    if _env_truthy(_ENV_MEM_TMPFS):
        return _DEFAULT_TMPFS_MEM_DIR
    return None


@runtime_checkable

class FcApi(Protocol):
    """The subset of the Firecracker API client the orchestration uses."""

    def put(self, path: str, body: Any = ...) -> int: ...
    def patch(self, path: str, body: Any = ...) -> int: ...


def _create_snapshot(api: FcApi, snapshot_path: str, mem_path: str) -> None:
    """Pause the running microVM, then write a **Full** snapshot (state + memory).

    Order is load-bearing — the VM MUST be Paused before ``/snapshot/create`` or
    Firecracker rejects it. Field shapes per FC v1.12.1 ``CreateSnapshotParams``."""
    from blastbox.host.runtime.fc_api import FcApiError

    try:
        api.patch("/vm", {"state": "Paused"})
        api.put(
            "/snapshot/create",
            {
                "snapshot_type": "Full",
                "snapshot_path": snapshot_path,
                "mem_file_path": mem_path,
            },
        )
    except FcApiError as exc:
        raise SnapshotBuildError(f"create_snapshot failed: {exc}") from exc


def _restore_from_snapshot(
    api: FcApi, snapshot_path: str, mem_path: str, *, resume: bool = True
) -> None:
    """Load a snapshot (state + memory) into a fresh firecracker and (optionally)
    resume. Field shapes valid FC v1.12.1–v1.16.0 ``LoadSnapshotConfig`` —
    ``mem_backend`` (not the deprecated ``mem_file_path``), ``track_dirty_pages``
    (the FC ≥1.13 replacement for the deprecated ``enable_diff_snapshots``; False
    since we only take Full snapshots), no vsock override (see module note).
    ``clock_realtime`` is intentionally left unset (default False): FC resumes the
    guest CLOCK_MONOTONIC frozen from snapshot time, which is exactly what the warm
    handshake relies on — advancing it would reintroduce the restore clock-jump."""
    from blastbox.host.runtime.fc_api import FcApiError

    try:
        api.put(
            "/snapshot/load",
            {
                "snapshot_path": snapshot_path,
                "mem_backend": {"backend_type": "File", "backend_path": mem_path},
                "track_dirty_pages": False,
                "resume_vm": resume,
            },
        )
    except FcApiError as exc:
        raise SnapshotRestoreError(f"restore_from_snapshot failed: {exc}") from exc


@dataclass(frozen=True)
class FcSnapshotArtifact:
    """The built warm snapshot: a state file + a memory file. This is the OPAQUE
    artifact the generic :class:`SnapshotManager` round-trips between ``checkpoint``
    and ``restore_in``; only the FC backend (and its launcher) ever inspect it."""

    snapshot_path: Path
    mem_path: Path
    # The snapshot-time ext4 image, versioned WITH the pair above. The guest's ext4 metadata
    # (superblock, journal, dir checksums) lives in the captured guest RAM, so the disk and the
    # memory snapshot are one unit: restoring generation N's memory against generation N+1's disk
    # gives "EXT4-fs error: Directory block failed checksum". Leaving this at a fixed base path
    # while stamping the other two meant a rebuild could rewrite it under an in-flight restore --
    # the exact corruption the stamping was introduced to prevent (upstream, PR #82).
    outdisk_path: Path | None = None
    # Set when the generation lives in the root jail helper (BLASTBOX_FC_JAILER=on). The paths
    # above are then the helper's own host paths, for logs only: this process never opens,
    # links or unlinks them -- restores name the generation, and discard asks the helper.
    jail_gen: "str | None" = None


class _OrphanProc:
    """A restore's firecracker process with no _Handle yet (it failed before one existed)."""

    def __init__(self, proc: Any) -> None:
        self.proc = proc

    def kill(self) -> None:
        self.proc.kill()
        self.proc.wait(timeout=5)


class FcSnapshotBackend:
    """Firecracker :class:`SnapshotBackend`.

    ``boot_base()`` and ``restore_in()`` delegate process spawning to the injected
    :class:`~blastbox.host.runtime.fc_snapshot_launcher.FcSnapshotLauncher`; this
    backend layers the FC ``/snapshot/load`` + resume on top of the restored
    firecracker the launcher spawns. ``checkpoint`` lives on the launcher's boot
    handle (it needs the launcher's mem-dir), so this backend's role on the build
    side is simply to hand the boot handle back to the manager.
    """

    def sweep_orphan_generations(self) -> int:
        """Delegate to the launcher, which owns the on-disk layout."""
        sweep = getattr(self._launcher, "sweep_orphan_generations", None)
        return sweep() if callable(sweep) else 0

    @property
    def _unreaped(self) -> "dict[str, Any]":
        """workdir -> the handle (or orphaned process) of a failed restore whose kill failed."""
        return self.__dict__.setdefault("_unreaped_d", {})

    def restore_reclaimed(self, workdir: str) -> bool:
        """Whether the firecracker of a failed restore whose kill failed is confirmed gone.

        NON-BLOCKING: it runs on the pool tick, and a handle's kill() waits up to 5s after
        terminate and 5s more after kill. The status is a poll(); the kill retry runs on its own
        thread. An UNKNOWN workdir is not reclaimed -- the manager only asks about restores it
        holds, and answering yes for one this backend never recorded released a pin under a
        live VM.
        """
        handle = self._unreaped.get(str(workdir))
        if handle is None:
            return False
        proc = getattr(handle, "proc", None)
        try:
            exited = proc is not None and proc.poll() is not None
        except Exception:  # noqa: BLE001 - a jailed proc whose helper could not be asked
            exited = False     # unknown: keep holding the pin and ask again next tick
        if exited:
            self._unreaped.pop(str(workdir), None)
            destroy = getattr(handle, "_destroy_jail", None)
            if callable(destroy):
                destroy()
            # The manager kept this workdir while the VM might still use it; now it is ours to
            # remove -- or park with the launcher's retryable partials if that fails.
            errs: list[str] = []
            try:
                shutil.rmtree(workdir, onerror=lambda fn, p, exc: errs.append(str(p)))
            except Exception as exc:  # noqa: BLE001 -- e.g. RecursionError on a deep worker tree
                # The entry has left _unreaped: an escape here made every later ask an unknown
                # workdir, holding the generation pin forever. Parked instead, like any failure.
                errs.append(f"{workdir}: {exc}")
            if errs:
                stranded = getattr(self._launcher, "_stranded_partials", None)
                if isinstance(stranded, list):
                    # Under the launcher ledger's lock: its sweep takes-and-clears the batch,
                    # and an unlocked append racing that is silently erased.
                    from blastbox.host.runtime.fc_snapshot_launcher import _STRANDED_LOCK

                    with _STRANDED_LOCK:
                        stranded.append(str(workdir))
            return True
        reaping = self.__dict__.setdefault("_reaping", set())
        if str(workdir) not in reaping:
            reaping.add(str(workdir))

            def retry_kill() -> None:
                try:
                    handle.kill()
                except Exception as exc:  # noqa: BLE001 -- asked again on a later tick
                    _log.warning("fc_snapshot: retrying the kill of %s failed: %s", workdir, exc)
                finally:
                    reaping.discard(str(workdir))

            threading.Thread(target=retry_kill, daemon=True, name="fc-restore-reclaim").start()
        return False

    def discard(self, artifact: object) -> None:
        """Unlink a fully drained generation's files.

        Only ever called once the manager's refcount for this artifact reaches zero, i.e. no
        live microVM still maps the memory file. Unlinking one that is still mapped would
        SIGBUS or silently corrupt the VMs using it.
        """
        # Attribute access, NOT getattr-with-default. The first version of this read
        # `artifact.snapshot` / `artifact.mem` -- fields that do not exist on
        # FcSnapshotArtifact (they are snapshot_path / mem_path) -- so both lookups returned
        # None, every file was skipped, and the whole reclamation was a silent no-op in
        # production while its tests passed against a fake that had invented the same wrong
        # names. A getattr default turns "this type changed" into "quietly leak gigabytes";
        # an AttributeError turns it into a test failure. Prefer the crash.
        if not isinstance(artifact, FcSnapshotArtifact):
            _log.warning("fc_snapshot: refusing to discard unknown artifact type %r",
                         type(artifact).__name__)
            return
        if artifact.jail_gen is not None:
            self._discard_jailed(artifact)
            return
        failed: list[str] = []
        for path in (artifact.snapshot_path, artifact.mem_path, artifact.outdisk_path):
            if path is None:
                continue
            try:
                Path(path).unlink(missing_ok=True)
            except OSError as exc:
                # PROPAGATE. SnapshotManager._discard treats a normal return as CONFIRMED cleanup
                # and drops the artifact from _retired, so swallowing a transient EIO/EROFS here
                # meant these files were never retried -- the retryable-retirement machinery was
                # defeated by the one place that decides whether cleanup happened (PR #82).
                failed.append(f"{path}: {exc}")
                _log.warning("fc_snapshot: could not unlink %s: %s", path, exc)
        if failed:
            raise OSError("could not unlink generation files: " + "; ".join(failed))
        pin = getattr(self, "_pin", None)
        if pin is not None:
            pin.forget(artifact)

    def _discard_jailed(self, artifact: FcSnapshotArtifact) -> None:
        """Retire a helper-held generation. The HELPER enforces the drain rule: it deletes the
        files only once no jail references them, so this cannot unlink memory a live microVM
        maps even if the manager's own refcount were wrong."""
        from blastbox.host.runtime.fc_jail import JailError

        jail = getattr(self._launcher, "_jail", None)
        if jail is None:
            raise OSError(f"cannot discard jailed generation {artifact.jail_gen}: no jail client")
        try:
            jail.discard(artifact.jail_gen)
        except JailError as exc:
            if exc.code != "unknown_gen":     # already gone (helper restart): nothing to do
                # OSError so SnapshotManager keeps the artifact retired and retries.
                raise OSError(f"jail helper could not discard {artifact.jail_gen}: {exc}") from exc
        gen_net = getattr(self._launcher, "_gen_net", None)
        if isinstance(gen_net, dict):
            gen_net.pop(artifact.jail_gen, None)   # AH7: nothing restores a discarded generation
        pin = getattr(self, "_pin", None)
        if pin is not None:
            pin.forget(artifact)

    def __init__(
        self,
        base_dir: Path,
        launcher: Any,
        *,
        mem_dir: Path | None = None,
    ) -> None:
        self._base_dir = Path(base_dir)
        self._launcher = launcher
        # The mem file dominates the snapshot (~guest RAM). Point mem_dir at tmpfs
        # (/dev/shm) so every restore reads the COW-shared base from RAM, not disk
        # (FC mmaps it MAP_PRIVATE → base shared, per-VM copy-on-write). Defaults to
        # base_dir (page-cache-backed) when not set.
        self._mem_dir = Path(mem_dir) if mem_dir is not None else self._base_dir

    @classmethod
    def from_env(
        cls,
        base_dir: Path,
        launcher: Any,
        *,
        mem_dir: Path | None = None,
    ) -> "FcSnapshotBackend":
        """Construct a backend, honoring the RAM-preload toggle from the environment.

        When ``mem_dir`` is not passed explicitly, it is resolved via
        :func:`resolve_mem_dir` (``BLASTBOX_SNAPSHOT_MEM_TMPFS`` /
        ``BLASTBOX_SNAPSHOT_MEM_DIR``, default OFF → disk-backed). This is the entry
        point the runtime wiring uses so the toggle is respected per host."""
        if mem_dir is None:
            mem_dir = resolve_mem_dir() or Path(base_dir)
        return cls(base_dir, launcher, mem_dir=mem_dir)

    @property
    def mem_dir(self) -> Path:
        return self._mem_dir

    def available(self) -> bool:
        # The caller (select_snapshot_runtime) already gated on firecracker_available;
        # by the time a backend is constructed the FC prerequisites are present.
        return True

    def _rootfs_pin(self) -> Any:
        """The launcher's rootfs, pinned per checkpoint (None when the launcher names none)."""
        pin = getattr(self, "_pin", None)
        if pin is None:
            rootfs = getattr(getattr(self._launcher, "_cfg", None), "fc_rootfs", "") or ""
            if not rootfs:
                return None
            from blastbox.host.rootfs_stamp import RootfsPin

            pin = self._pin = RootfsPin(str(rootfs), "firecracker")
        return pin

    def boot_base(self) -> Any:
        """Boot the base microVM (whose handle ``checkpoint(dest_dir)`` snapshots).

        The rootfs is checked HERE, where it is booted, and not only at tier selection: a
        rootfs republished in place while the dispatcher runs is otherwise built into a base
        unchecked (see rootfs_stamp.RootfsPin).
        """
        pin = self._rootfs_pin()
        if pin is None:
            return self._launcher.boot_base()
        from blastbox.host.rootfs_stamp import RootfsStampError

        try:
            key = pin.before_boot()
        except RootfsStampError as exc:
            raise SnapshotBuildError(str(exc)) from exc
        return pin.wrap(self._launcher.boot_base(), key)

    def restore_in(self, slot_workdir: Path, artifact: object) -> Any:
        """Spawn a fresh firecracker in ``slot_workdir`` and load+resume the FC
        snapshot into it. ``artifact`` is the :class:`FcSnapshotArtifact` the build
        side produced; the manager passes it back here opaquely."""
        if not isinstance(artifact, FcSnapshotArtifact):
            # Explicit raise (not assert) so the validation survives `python -O`; fails closed
            # with a typed error the manager already maps + cleans up after.
            raise SnapshotRestoreError(
                f"FcSnapshotBackend.restore_in expected FcSnapshotArtifact, "
                f"got {type(artifact).__name__}"
            )
        pin = self._rootfs_pin()
        if pin is not None:
            from blastbox.host.rootfs_stamp import RootfsStampError

            try:
                pin.check_restore(artifact)
            except RootfsStampError as exc:
                raise SnapshotStale(str(exc)) from exc
        try:
            if artifact.jail_gen is not None:
                handle = self._launcher.restore_in(slot_workdir, outdisk_src=None,
                                                   jail_gen=artifact.jail_gen)
            else:
                handle = self._launcher.restore_in(slot_workdir,
                                                   outdisk_src=artifact.outdisk_path)
        except BaseException as exc:
            # A failure BEFORE any handle (the outdisk copy, say) whose terminate could not be
            # confirmed: the manager holds the pin, so keep the process for restore_reclaimed().
            orphan = getattr(exc, "orphan_proc", None)
            if getattr(exc, "kill_failed", False) and orphan is not None:
                self._unreaped[str(slot_workdir)] = _OrphanProc(orphan)
            raise
        try:
            if artifact.jail_gen is not None:
                from blastbox.host.runtime.fc_jail import JAIL_MEM_PATH, JAIL_SNAPSHOT_PATH

                # Names INSIDE the jail: the helper linked this generation's files there.
                _restore_from_snapshot(handle.api, JAIL_SNAPSHOT_PATH, JAIL_MEM_PATH)
                # Not usable until the helper has checked every thread of the restored VMM:
                # seccomp filter, no_new_privs, no capabilities, its AppArmor profile.
                handle.proc.seal()
            else:
                _restore_from_snapshot(
                    handle.api, str(artifact.snapshot_path), str(artifact.mem_path)
                )
            # AGAIN, now that firecracker holds the drive open: the check above samples the
            # PATH, and a publish landing between it and the snapshot load paired the old
            # memory with the new disk. From here the VM keeps the inode it opened, so a later
            # publish cannot reach it.
            if pin is not None:
                from blastbox.host.rootfs_stamp import RootfsStampError

                try:
                    # By the INODE firecracker actually holds, when /proc can say: a path check
                    # cannot see a publish rolled back (A->B->A) while this restore opened B.
                    pin.check_opened(artifact, getattr(getattr(handle, "proc", None), "pid", None))
                except RootfsStampError as exc:
                    raise SnapshotStale(f"{exc} (changed while this restore opened it)") from exc
        except BaseException as exc:
            # BaseException, not Exception: a KeyboardInterrupt, SystemExit or task cancellation
            # landing after the spawn skipped this cleanup entirely, leaving an unmanaged
            # firecracker running with the memory file mapped -- and the manager then unpinned the
            # generation, so a later invalidation could unlink it underneath (PR #82).
            try:
                handle.kill()
            except Exception as kill_exc:  # noqa: BLE001
                # The process may STILL BE ALIVE with the memory file mapped. Flag it so the
                # manager retains this generation's pin: a later invalidation must not unlink
                # files a live firecracker is still using (PR #82).
                _log.warning("fc_snapshot: could not kill firecracker after a failed restore: %s",
                             kill_exc)
                exc.kill_failed = True  # type: ignore[attr-defined]
                # ...and KEEP the handle: the manager holds this generation's pin until
                # restore_reclaimed() confirms the process is gone, and only the handle can.
                self._unreaped[str(slot_workdir)] = handle
            raise
        return handle
