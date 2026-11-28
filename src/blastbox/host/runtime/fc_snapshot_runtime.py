"""SlotRuntime backed by warm-snapshot restore — the warm-UNO Firecracker tier.

``spawn()`` builds **one** warm snapshot on its first call (``SnapshotManager.build``,
driving an ``FcSnapshotBackend`` constructed via ``FcSnapshotBackend.from_env`` so the
RAM-preload toggle — ``BLASTBOX_SNAPSHOT_MEM_TMPFS`` / ``BLASTBOX_SNAPSHOT_MEM_DIR`` —
is honored), then
restores it into a fresh per-slot microVM on every subsequent ``spawn()``. The
restored guest resumes **already warm** (the snapshot captured the READY/idle state,
e.g. a live ``unoserver``), so promotion is near-instant — no soffice cold boot per
job. The job protocol (vsock GO/DONE + a fresh per-slot output ext4 disk) and the
warm-path seam (``host_warm_control`` / ``materialize_warm_output``) are **identical**
to the cold :class:`FirecrackerSlotRuntime`; only the boot differs (restore vs
cold-boot). This keeps the dispatcher's per-slot job flow unchanged.

Security properties carry over from the cold tier: no caller value influences any
argv (the launcher builds it from operator ``cfg`` only); the restored rootfs is
read-only; output crosses the trust boundary only via the per-slot ext4 disk, read
host-side via ``rdump_ext4`` (no mount, no root).
"""
from __future__ import annotations

import contextlib
import logging
import os
import shutil
import socket
import threading
import time
import uuid
from pathlib import Path

from blastbox.observability.metrics import (
    FC_NET_BASE_MARKED_TOTAL,
    FC_NET_BASE_UNMARKED_TOTAL,
)
from collections.abc import Mapping
from typing import Any, Callable

from blastbox.worker.warm import AckCapability
from blastbox.host.pool import Slot, SlotState
from blastbox.host.runtime.fc_snapshot import SnapshotError, SnapshotManager
from blastbox.host.runtime.fc_snapshot_launcher import REL_OUTDISK, REL_VSOCK

_log = logging.getLogger(__name__)


def _vsock_ready_check_factory(vsock_path: Path,
                               ack_capable: "AckCapability | None" = None,
                               ack_generation: "int | None" = None,
                               listener: "socket.socket | None" = None,
                               ) -> Callable[[float], None]:
    """Build a blocking ``ready_check(timeout_s)`` for the base-VM build.

    The base VM warms its engine (e.g. ``unoserver``) then signals READY over vsock;
    we must wait for that *warm-idle* state before snapshotting, or the snapshot would
    capture a half-booted guest. ``vsock_path`` is ``<base>/vsock.sock``; the guest→host
    READY stream lands on ``<base>/vsock.sock_<port>``, which :class:`VsockReadySignal`
    binds from ``slot.output_dir.parent``. We hand it a faux Slot rooted at the base dir."""
    from blastbox.host.runtime.firecracker import VsockReadySignal

    base_dir = vsock_path.parent
    # THE ONLY PLACE the advertisement is observable in snapshot mode, and the comment that stood
    # here claimed the opposite. Restored guests never re-signal readiness -- is_ready() relies on
    # restore liveness alone -- so nothing after the base build ever sees READY again. And the
    # base VM IS the image the slots run: every slot is a restore of this very guest. Without
    # this, a base wedged from its first restore never populates the set and the repair is inert.
    signal = VsockReadySignal(ack_capable=ack_capable, defer_ack=True)
    faux = Slot(
        slot_id="warm-base",
        control_dir=base_dir,
        input_dir=base_dir,
        output_dir=base_dir / "out",  # parent == base_dir → listener on base/vsock.sock_<port>
        state=SlotState.WARMING,
    )
    # ack_generation was sampled by the launcher BEFORE it spawned this base; binding happens
    # after the spawn, so sampling at bind time could stamp a generation this base never was.
    # bind before the guest's READY retries -- or, for a JAILED base, adopt the listener the
    # jail helper bound inside the jail (this process has no path into it).
    if listener is not None:
        signal.prepare(faux, ack_generation=ack_generation, listener=listener)
    else:
        signal.prepare(faux, ack_generation=ack_generation)

    def _wait(timeout_s: float) -> None:
        deadline = time.monotonic() + timeout_s
        try:
            while time.monotonic() < deadline:
                if signal.is_ready(faux):
                    return
                time.sleep(0.1)
            raise TimeoutError(
                f"warm base did not signal READY within {timeout_s}s"
            )
        finally:
            signal.cleanup(faux)

    return _wait


#: Ruling M: how often (and how far apart) a pending helper identity is re-asked at selection.
_PENDING_HELLO_TRIES = 5
_PENDING_HELLO_WAIT_S = 1.0


def admitted_uplink(uplink: str, info: "Mapping[str, Any]"
                    ) -> "tuple[str, str, str, bool]":
    """AD2-S: ``(uplink, exit, why, refuse_tier)`` for a networked pool on ``uplink`` against a
    hello-shaped ``info`` (supports_net, identity, uplinks) -- the decisions
    select_snapshot_runtime makes, shared with ``pki node-status``. Admitted: ``(uplink, exit,
    "", False)``. Not served networked -- the tier builds OFFLINE either way (AG3) -- with
    ``("", "", why, False)`` (weak or still-pending identity, no exit= declared) or ``("", "",
    why, True)`` (no net/1, the uplink not listed: logged at ERROR, the operator must act).
    Re-decided at every base rebuild."""
    if not info.get("supports_net"):
        return "", "", "the jail helper does not offer net/1 (networked jails); upgrade it", True
    uplinks = info.get("uplinks") or {}
    entry = uplinks.get(uplink) if isinstance(uplinks, Mapping) else None
    if not isinstance(entry, Mapping):
        return "", "", (f"the jail helper offers no uplink {uplink!r} (it offers "
                        f"{', '.join(sorted(uplinks)) or 'none'}); add --uplink {uplink}="
                        "/run/netns/<gateway netns>,exit=tor|openvpn|wireguard to it"), True
    exit_ = str(entry.get("exit") or "")
    identity = info.get("identity")
    if identity == "inode":
        return "", "", ("the jail helper has only a weak netns identity (kernel lacks NS_GET_ID "
                        "and SO_NETNS_COOKIE, needs >=5.14)"), False
    if identity == "pending" and exit_:
        # AI2: a definite per-uplink error (no exit= declared, below) outranks a pending one.
        return "", "", ("the jail helper's netns identity is still pending (the next base "
                        "rebuild re-decides)"), False
    if not exit_:
        return "", "", (f"the jail helper declares no exit for uplink {uplink} ("
                        f"{entry.get('error') or 'no exit= declared'})"), False
    return uplink, exit_, "", False


class SnapshotSlotRuntime:
    """A :class:`~blastbox.host.pool.SlotRuntime` whose ``spawn`` restores a warm
    snapshot instead of cold-booting.

    Parameters
    ----------
    cfg:
        The FC config (``FCConfig``); used for ``max_extracted_bytes`` on output read.
    manager:
        A :class:`SnapshotManager` driving an ``FcSnapshotBackend`` (normally built
        via ``FcSnapshotBackend.from_env`` so the RAM-preload toggle is respected).
        Injected for testability.
    """

    def __init__(
        self,
        cfg: object,
        manager: SnapshotManager,
        *,
        settle_s: float = 1.0,
        ack_capable: "AckCapability | None" = None,
        clock: Callable[[], float] = time.monotonic,
        jailed: bool = False,
    ) -> None:
        #: net/1 needs the jail helper (U3): an unjailed pool never answers supports_net_policy.
        self._jailed = jailed
        # Shared with every VsockHostWarmControl handed out (see host_warm_control) AND with the
        # base-build ready listener, which is the only place the advertisement is visible in
        # snapshot mode -- restored guests never signal readiness again.
        # artifact_scoped: this runtime restores SNAPSHOT ARTIFACTS. A fallback built here
        # is one the manager never publishes into, so without this it would sit in plain
        # mode forever -- capable for every epoch, cleared by nothing.
        self._ack_capable = (ack_capable if ack_capable is not None
                             else AckCapability(artifact_scoped=True))
        self._cfg = cfg
        self._manager = manager
        # cfg.max_extracted_bytes bounds rdump output; fall back to a 512 MiB default
        # if a bare/stub cfg is injected in tests.
        self._max_extracted_bytes = int(
            getattr(cfg, "max_extracted_bytes", 512 * 1024 * 1024)
        )
        # A freshly-restored guest's vsock DATA path isn't ready the instant resume
        # returns: pushing the job immediately races the device resume and the guest's
        # recv fails with ENOTCONN (observed on toolz2). Hold the slot WARMING for a
        # short settle window after restore before is_ready() promotes it, so the host
        # only pushes a job once the vsock can carry it. Host-side clock (injectable).
        # Default 1.0 s: a settle-sweep (settle_sweep.py, toolz2) found the race resolves
        # sub-second (0.0–2.0 s all passed 6/6); 1.0 s is a conservative margin over the
        # rare intermittent case, and in a steady-state pool it overlaps pre-warming so it
        # adds no per-job latency. Tunable via BLASTBOX_SNAPSHOT_SETTLE_S.
        self._settle_s = settle_s
        self._clock = clock
        self._handles: dict[str, object] = {}
        self._restored_at: dict[str, float] = {}
        self._lock = threading.Lock()

    # ------------------------------------------------------------------
    # SlotRuntime protocol
    # ------------------------------------------------------------------

    def prepare(self) -> bool:
        """Non-blocking readiness gate the pool calls each tick before spawning: kicks the async
        snapshot build (once, with backoff) and reports whether the warm tier can spawn yet. Until
        the snapshot is built the pool spawns nothing (dispatch falls back to cold) instead of
        blocking its single background loop for up to ready_timeout_s inside build()."""
        ensure = getattr(self._manager, "ensure_build_started", None)
        if callable(ensure):
            ensure()
            return bool(self._manager.is_built())
        return True  # a manager without the async seam (test double) is always ready

    def spawn(self) -> Slot:
        """Build the warm snapshot once (idempotent), then restore it into a fresh
        per-slot microVM. Returns a WARMING Slot."""
        # NEVER build INLINE. prepare() reports readiness and the pool's generation fence tries
        # to avoid spawning against a base that was just invalidated -- but both are check-then-act
        # against a job thread that can invalidate in the window between the check and this call,
        # and build() then runs the FULL base boot plus readiness timeout on the pool's ONLY
        # maintenance thread, stalling promotion, health checks and deferred reaping behind it.
        # No lock discipline in the pool can close that window from the outside; the runtime has
        # to refuse. Kick the async build and report CAPACITY -- not a failure, so it never
        # touches the restore-failure streak -- and the next tick spawns once the artifact exists
        # (upstream, PR #82).
        # ATOMIC against invalidate(): asking "is it built?" and then building is a
        # check-then-act, and a job thread invalidating in that gap sends build() down the full
        # synchronous boot on the pool's only maintenance thread (upstream, PR #82).
        _acquire = getattr(self._manager, "acquire_built", None)
        if callable(_acquire):
            _acquire()
        else:
            self._manager.build()   # a manager without the seam (a test double)
        slot_id = str(uuid.uuid4())
        # Ruling C: sequenced BEFORE the helper call, so a restore verified on an older gateway
        # that completes late can never rewind a newer observation.
        gen_seq = self._next_gen_seq()
        handle = self._manager.restore(slot_id)
        # The epoch of the artifact restore() ACTUALLY PINNED for this slot, read after the fact
        # from the manager. Sampling build_epoch beforehand answered "what is current now", and an
        # invalidation plus replacement build completing in between paired the slot with the wrong
        # identity -- capable_for() then answered False forever and the fast repair was silently
        # off for that slot during exactly the rebuild churn it exists for.
        # The launcher restores in base_dir/slots/<id>; the vsock UDS lives there, so
        # its parent IS the per-slot workdir (vsock.sock + outdisk.ext4 + fc-api.sock).
        # vsock_uds is a concrete-FC-handle accessor not on the generic RestoreHandle
        # seam (kill-only) — the FC backend's handle always provides it.
        # EVERYTHING between a successful restore and publishing the handle must clean up after
        # itself. restore() has already pinned this generation, but no Slot exists yet, so the
        # pool can never reap it and nothing would ever call release(slot_id): a failure here
        # (reading vsock_uds, or mkdir hitting ENOSPC) would strand the pin AND leak a running
        # microVM, permanently, until the process restarts.
        try:
            # INSIDE the cleanup region. restore() has already returned a live microVM and
            # reserved its generation pin, but no Slot exists yet -- so anything that raises here
            # strands both, permanently, until the process restarts. An injected manager's
            # pinned_epoch() can raise, and it takes a lock, so it is not exempt.
            _pe = getattr(self._manager, "pinned_epoch", None)
            if _pe is None:
                # NOT fail-safe-and-quiet: in snapshot mode this is fatal to the feature.
                # Every slot then carries ack_generation=None, capable_for(None) is False
                # for the life of the process, learn(None) discards every real ack, and the
                # missing-start evidence the fast repair runs on is never produced. The
                # sampler seam got a defensive auto-bind on exactly this reasoning; the
                # rebuttal used there ("a backend that never defines it cannot call it")
                # does not apply, because THIS side is called unconditionally.
                if not getattr(self, "_warned_no_pinned_epoch", False):
                    self._warned_no_pinned_epoch = True
                    _log.warning(
                        "snapshot.manager_without_pinned_epoch manager=%s -- slots cannot be "
                        "matched to the artifact they restored from, so the pre-guest fast "
                        "base repair is DISABLED for this runtime",
                        type(self._manager).__name__)
            _ack_gen = _pe(slot_id) if _pe is not None else None
            slot_workdir = Path(handle.vsock_uds).parent  # type: ignore[attr-defined]
            output_dir = slot_workdir / "out"
            input_dir = slot_workdir / "in"
            control_dir = slot_workdir / "ctrl"
            for d in (output_dir, input_dir, control_dir):
                d.mkdir(parents=True, exist_ok=True)
        except BaseException:
            vm_gone = True
            try:
                handle.kill()  # type: ignore[attr-defined]
            except Exception as exc:  # noqa: BLE001
                # Identical rule to reap(): a kill() that raised leaves the microVM possibly
                # ALIVE and still mapping this generation. Releasing the pin anyway lets a later
                # invalidation unlink its backing files underneath. This cleanup path was added
                # in the same commit that guarded reap() and repeated the very bug it fixed.
                vm_gone = False
                _log.warning(
                    "snapshot.spawn_cleanup_kill_error slot_id=%s: %s", slot_id, exc
                )
            release = getattr(self._manager, "release", None)
            if callable(release) and vm_gone:
                with contextlib.suppress(Exception):
                    release(slot_id)
            raise

        with self._lock:
            # The base generation this slot restored from (probe-failure evidence is per BASE,
            # S3) -- set BEFORE the handle is published, so no prune sees it without one (K).
            with contextlib.suppress(Exception):
                handle.net_base_gen = _ack_gen  # type: ignore[attr-defined]
            self._last_base = _ack_gen        # ruling N's fallback for a manager w/o build_epoch
            self._handles[slot_id] = handle
            self._restored_at[slot_id] = self._clock()
        self._prune_base_state(_ack_gen)
        # The gateway generation the helper verified for THIS spawn is the current one (T2).
        spawned: Any = getattr(handle, "jail_net", None)
        if getattr(spawned, "uplink_gen", None) is not None:
            # AD1-S: (gen, exit) IS the gateway generation -- a re-declared exit is a new one.
            self._observe_gen(spawned.uplink, gen_seq, spawned.uplink_gen,
                              str(getattr(spawned, "uplink_exit", "") or ""))

        _log.info("snapshot.spawn slot_id=%s workdir=%s", slot_id, slot_workdir)
        return Slot(
            slot_id=slot_id,
            control_dir=control_dir,
            input_dir=input_dir,
            output_dir=output_dir,
            state=SlotState.WARMING,
            spawned_at=0.0,
            # The generation this slot was SPAWNED from; see Slot.ack_generation.
            ack_generation=_ack_gen,
        )

    def is_ready(self, slot: Slot) -> bool:
        """The restored guest resumes already-warm (snapshot taken at READY), so it
        never re-signals READY. Readiness = the restore process is alive AND FC
        re-created the per-slot vsock socket (the vsock device restored). A dead guest
        agent is surfaced later by the job protocol's GO failing → the pool reaps it."""
        with self._lock:
            handle = self._handles.get(slot.slot_id)
            restored_at = self._restored_at.get(slot.slot_id)
        if handle is None:

            return False
        if not self._proc_alive(handle):
            return False
        # Hold WARMING until the post-restore vsock settle window elapses.
        if restored_at is not None and self._clock() - restored_at < self._settle_s:
            return False
        present = getattr(handle, "vsock_present", None)
        if callable(present):
            # The FC handle answers for itself: a jailed microVM's socket is only visible to
            # the jail helper.
            ready = bool(present())
        else:
            try:
                ready = Path(handle.vsock_uds).exists()  # type: ignore[attr-defined]
            except OSError:
                ready = False
        if (ready and self._net_uplink() and not getattr(handle, "network_capable", None)
                and getattr(handle, "jail_net", None) is not None):     # a NIC to probe
            # Learn whether the guest network helper answers, but do NOT gate readiness on it:
            # offline jobs run on any slot; only EGRESS claims need a capable slot
            # (supports_net_policy / configure_network).
            self._probe_net(handle)
        return ready

    def _probe_net(self, handle: Any) -> bool:
        from blastbox.host.runtime.fc_guest_net import probe_guest_network

        connect = getattr(handle, "connect_vsock", None)
        # None = the jail helper could not be asked: unknown. Re-probed by maintain_idle on a
        # later maintenance pass (R2); readiness never waits for it.
        handle.network_capable = probe_guest_network(connect) if callable(connect) else False
        if handle.network_capable:
            # ANY success on a base (readiness, configure, maintenance) proves it CAN be
            # networked: its recycle count resets and its mark lifts (T3).
            base = getattr(handle, "net_base_gen", None)
            if base is not None:
                recycles, incapable = self._gen_state()
                lifted = False
                with self._lock:                  # ruling K: every mutation under _lock
                    recycles.pop(base, None)
                    if base in incapable:
                        incapable.discard(base)
                        FC_NET_BASE_UNMARKED_TOTAL.inc()
                        lifted = True
                if lifted:
                    _log.info("snapshot.net_base_capable_again base_gen=%s", base)
        return bool(handle.network_capable)

    def slot_net_capable(self, slot: Slot) -> bool:
        """Cached: this slot's guest network helper answered (used inside claim's scan, so it
        never does I/O). The probe itself runs on the readiness tick."""
        handle = self._get(slot.slot_id)
        return bool(self._net_uplink() and getattr(handle, "network_capable", None)
                    and getattr(handle, "net_evidence", None) is None
                    and self._handle_net_usable(handle))

    # ------------------------------------------------------------------
    # net/1: networked warm restores (docs/design/fc-network-through-jail.md)
    # ------------------------------------------------------------------

    def _net_uplink(self) -> str:
        """This pool's uplink when it is networked: jailed, BLASTBOX_FC_NET_UPLINK set (the
        target) and ADMITTED -- the shared NetAdmission, re-decided at each base rebuild (AG3)."""
        uplink = str(getattr(self._cfg, "fc_net_uplink", "") or "")
        adm = self._admission
        if adm is not None and uplink:
            uplink = adm.uplink
        return uplink if uplink and self._jailed else ""

    #: AC-S: the exit the ROOT declared for this pool's uplink (hello, at startup selection);
    #: "" serves no egress warm. Without a NetAdmission (a hand-built runtime) only.
    _declared_net_exit: str = ""
    #: AG3: the networked admission shared with the launcher (select_snapshot_runtime), or None.
    _admission: Any = None

    def _net_exit(self) -> str:
        """AD1-S: the exit of the LATEST observation of this pool's uplink (each networked
        spawn reports it), falling back to the hello-time declaration before any spawn -- so a
        helper restarted with a re-declared exit re-decides the route, as a restart would."""
        seen = self.current_exit(self._net_uplink())
        adm = self._admission
        declared = adm.exit if adm is not None else self._declared_net_exit
        return str(seen if seen is not None else (declared or ""))

    def warm_route(self, personality: Any) -> "Any":
        """AC-S (marla round 12): the STATIC warm route for ``personality`` -- this pool's
        post-selection uplink and its root-declared exit, when warm_refusal admits it -- or
        None. No slot liveness: the grants gate and the warm branch read the same answer."""
        from blastbox.host.runtime.fc_guest_net import route_for

        return route_for(personality, self._net_uplink(), self._net_exit())

    def supports_net_policy(self, personality: Any) -> bool:
        """Whether an egress job with ``personality`` may take a warm slot here: it has a warm
        route (warm_route), and at least one live slot whose guest helper answered."""
        if self.warm_route(personality) is None:
            return False
        with self._lock:
            handles = list(self._handles.values())
        for h in handles:
            # Capable AND not already activated: a slot running an egress job is no capacity.
            if (getattr(h, "network_capable", None) and getattr(h, "net_evidence", None) is None
                    and self._handle_net_usable(h)):
                try:
                    if self._proc_alive(h):
                        return True
                except Exception:  # noqa: BLE001 - an unreachable helper: not this slot
                    continue
        return False

    def configure_network(self, slot: Slot, personality: Any,
                          route: Any = None) -> "dict[str, Any]":
        """Open this slot's network and configure its guest, IN ORDER, before any input:
        the jail was sealed at restore; ``net_up`` opens the jail's path to the uplink
        (single attempt, helper-side); then the guest helper is told its lease and must
        acknowledge. Returns the Safety Label evidence. Any failure raises: the dispatcher
        fails the job and the slot is recycled dirty -- never retried, never sent input."""
        from blastbox.host.netpolicy import fc_uplink
        from blastbox.host.runtime.fc_guest_net import configure_guest_network

        from blastbox.host.runtime.fc_guest_net import _resolvers

        _resolvers(personality)     # an invalid resolver config fails BEFORE any net_up (C11)
        uplink = self._net_uplink()
        # AD1-S, the enforcement point: the slot's gateway must BE the exit the grants gate
        # judged (``route``; else the current route). A slot of another exit is stale -- refused
        # BEFORE net_up with uplink_replaced, so the dispatcher requeues it blame-free.
        jnet0 = getattr(self._get(slot.slot_id), "jail_net", None)
        judged = route if route is not None else self.warm_route(personality)
        slot_exit = str(getattr(jnet0, "uplink_exit", "") or "")
        if judged is not None and jnet0 is not None and slot_exit != judged.exit:
            from blastbox.host.runtime.fc_jail import JailError

            raise JailError("uplink_replaced",
                            f"slot's gateway is exit={slot_exit or 'undeclared'}, the job was "
                            f"judged for exit={judged.exit}: the slot is stale")
        if self.warm_route(personality) is None:
            raise RuntimeError(f"personality {personality.name!r} (uplink "
                               f"{fc_uplink(personality)!r}) cannot run on this pool's uplink "
                               f"{uplink or 'none'!r}")
        handle: Any = self._get(slot.slot_id)
        if handle is None or not (getattr(handle, "network_capable", None)
                                  or self._probe_net(handle)):
            raise RuntimeError("slot lacks a verified guest network helper")
        if getattr(handle, "net_evidence", None) is not None:
            raise RuntimeError("network already activated for this slot")
        jnet = getattr(handle, "jail_net", None)
        if jnet is None or jnet.uplink != uplink:
            raise RuntimeError("slot was not restored on this pool's uplink")
        # Marked BEFORE the attempt: a failure part-way must not be retried on this slot.
        handle.net_evidence = {}
        gen_seq = self._next_gen_seq()
        try:
            up = handle.proc.net_up()
        except Exception as exc:
            if getattr(exc, "code", None) == "uplink_replaced":
                # A gen mismatch names the current generation: every slot of another one is
                # stale -- not advertised, recycled by maintain_idle without blame (S4, T2).
                # Without current_gen (this jail's veth vanished) only THIS slot is retired:
                # net_evidence={} already makes it one-use, and _current_gen is untouched.
                current = (getattr(exc, "info", None) or {}).get("current_gen")
                if current is not None:
                    self._observe_gen(jnet.uplink, gen_seq, current)
                _log.warning("snapshot.uplink_replaced uplink=%s gen=%s current=%s: recycling "
                             "its slots", jnet.uplink, getattr(jnet, "uplink_gen", None), current)
            raise
        config = configure_guest_network(handle.connect_vsock, jnet, personality)
        evidence = {**up, "policy": personality.name, "exit_driver": personality.exit_driver,
                    "guest_cidr": config["guest_cidr"], "dns": config["dns"]}
        handle.net_evidence = evidence
        _log.info("snapshot.net_up slot_id=%s uplink=%s guest=%s policy=%s", slot.slot_id,
                  evidence.get("uplink"), evidence["guest_cidr"], personality.name)
        return evidence

    def is_alive(self, slot: Slot) -> "bool | None":
        """True iff the restored Firecracker process is still running; None for a jailed slot
        whose helper could not be asked (unknown, not dead)."""
        return self.is_alive_for_claim(slot)

    def is_alive_for_claim(self, slot: Slot, *, budget_s: "float | None" = None) -> "bool | None":
        """is_alive() bounded by the pool's remaining claim budget for a jailed slot."""
        handle = self._get(slot.slot_id)
        if handle is None:
            return False
        alive = getattr(getattr(handle, "proc", None), "alive", None)
        if callable(alive):
            return alive(budget_s)  # type: ignore[no-any-return]
        return self._proc_alive(handle)

    def invalidate_base(self) -> None:
        """Drop the persisted warm snapshot so the next spawn rebuilds it.

        Called by the pool after sustained pool-wide dirty releases: at that point the shared
        base -- not the individual slots -- is the likely culprit, and slots restored from it are
        born wedged. ``reap()`` deliberately preserves ``warm.snapshot``/``warm.mem``, so without
        this the only cure is a dispatcher restart.
        """
        # A NEW BASE MAY BE A DIFFERENT IMAGE. The capability set outlived the generation
        # that taught it, so a rootfs rolled back to an older worker kept the previous "yes" --
        # and controls then read a missing ack as proof of no start, letting three
        # document-induced hangs convict a healthy older base instead of staying UNKNOWN, which
        # is exactly what the mixed-version contract promises. Re-learned at the next base build.
        drop = getattr(self._manager, "invalidate", None)
        if not callable(drop):
            _log.warning("snapshot.invalidate_unsupported manager=%s", type(self._manager).__name__)
            return
        discarded = drop()
        # NO capability reset. invalidate() moved SnapshotManager._build_epoch atomically with
        # retiring the artifact, so the identity has already changed; the next publish() decides
        # what the replacement is capable of. Sequencing a second reset correctly against this
        # drop was its own defect class (issue #92).
        _log.warning("snapshot.base_invalidated had_artifact=%s -- next spawn rebuilds the base",
                     bool(discarded))

    #: R2: an IDLE networked slot whose guest network helper has not answered is re-probed on
    #: a later maintenance pass, with backoff; NET_PROBE_FAILURES definite refusals recycle it.
    NET_PROBE_FAILURES = 3
    _net_probe_backoff_s = 5.0

    #: S3: after this many probe-failure recycles of ONE base generation with no successful probe,
    #: the base cannot be networked: its slots stay, serving offline jobs.
    NET_BASE_RECYCLES = 3

    def net_incapable_generations(self) -> "set[object]":
        """Base generations marked net-incapable (also counted: blastbox_fc_net_base_*_total)."""
        return set(self.__dict__.setdefault("_net_incapable", set()))

    def _gen_state(self) -> "tuple[dict[object, int], set[object]]":
        d = self.__dict__
        return d.setdefault("_net_base_recycles", {}), d.setdefault("_net_incapable", set())

    def _prune_base_state(self, new_base: object) -> None:
        """Ruling H (marla round 6): forget the recycle counts and marks of bases no live slot
        restores from any more (a rotation or invalidation rebuilt them away). A dropped mark
        counts as unmarked, so marked_total - unmarked_total == marks held now."""
        recycles, incapable = self._gen_state()
        forgotten: "list[object]" = []
        # Ruling N (marla round 8): the CURRENT base -- the epoch the next restore() pins -- is
        # always live. Read BEFORE _lock: build_epoch takes the manager's _build_lock, and the
        # two are never nested. A manager without it falls back to the last published base.
        try:
            current = getattr(self._manager, "build_epoch", None)
        except Exception:  # noqa: BLE001 - a manager that cannot say: use the fallback
            current = None
        with self._lock:          # ruling K: the scan and the removals under ONE hold
            if not recycles and not incapable:
                return
            live = {getattr(h, "net_base_gen", None) for h in self._handles.values()}
            if new_base is not None:
                live.add(new_base)
            if current is not None:
                live.add(current)
            else:
                live.add(self.__dict__.get("_last_base"))
            for base in [b for b in list(recycles) if b not in live]:
                recycles.pop(base, None)
            for base in [b for b in list(incapable) if b not in live]:
                if base in incapable:                     # idempotent: count real removals
                    incapable.discard(base)
                    FC_NET_BASE_UNMARKED_TOTAL.inc()
                    forgotten.append(base)
        for base in forgotten:                            # logged after the lock is released
            _log.info("snapshot.net_base_forgotten base_gen=%s: no live slot of it", base)

    def _gen_lock(self) -> threading.Lock:
        return self.__dict__.setdefault("_gen_obs_lock", threading.Lock())  # type: ignore[no-any-return]

    def _next_gen_seq(self) -> int:
        """A monotonic sequence number, taken BEFORE each helper call that can report a gateway
        generation (spawn, net_up): observations are ordered by when they STARTED (ruling C).

        Accepted residual (ruling J): start order is not verification order. A restore that
        started earlier but verified a replacement gateway later loses to a later-started
        observation of the old one. The bound: it needs a gateway swap inside one restore's
        pre-verify window, and costs one recycled valid slot plus one blame-free requeue
        (uplink_replaced is stale: no net_setup_attempts charged); the next observation (the
        stale slot's own refused net_up) heals it. Only a helper-side stamp could be exact."""
        with self._gen_lock():
            seq = int(self.__dict__.get("_gen_seq", 0)) + 1
            self.__dict__["_gen_seq"] = seq
        return seq

    def _observe_gen(self, uplink: str, seq: int, gen: object,
                     exit: "str | None" = None) -> None:
        """Record ``(gen, exit)`` as ``uplink``'s current gateway generation unless a
        LATER-started observation is already recorded. ``exit`` None (a refusal names only the
        gen) keeps the last observed exit. Not a denylist: a generation that becomes current
        again is current again (T2)."""
        with self._gen_lock():
            seen: "dict[str, tuple[int, object, str | None]]" = self.__dict__.setdefault(
                "_current_gen_map", {})
            prev = seen.get(uplink)
            if prev is None or seq > prev[0]:
                kept = prev[2] if prev is not None else None
                seen[uplink] = (seq, gen, kept if exit is None else exit)

    def current_exit(self, uplink: str) -> "str | None":
        """The exit of the latest-STARTED observation of ``uplink`` (AD1-S), or None."""
        entry = self.__dict__.get("_current_gen_map", {}).get(uplink)
        return entry[2] if entry is not None else None

    def current_gen(self, uplink: str) -> object:
        """The gateway generation the helper reported for ``uplink`` in the latest-STARTED
        observation, or None."""
        entry = self.__dict__.get("_current_gen_map", {}).get(uplink)
        return entry[1] if entry is not None else None

    def _gateway_stale(self, handle: Any) -> bool:
        """Its (gen, exit) is not the current observation's: the gateway was replaced, or
        re-declared as another exit (AD1-S) -- recycled blame-free (S4/T2)."""
        jnet = getattr(handle, "jail_net", None)
        uplink = getattr(jnet, "uplink", "")
        gen = getattr(jnet, "uplink_gen", None)
        current = self.current_gen(uplink)
        if gen is not None and current is not None and current != gen:
            return True
        exit_now = self.current_exit(uplink)
        return exit_now is not None and str(getattr(jnet, "uplink_exit", "") or "") != exit_now

    def _handle_net_usable(self, handle: Any) -> bool:
        """It has a NIC on this pool's admitted uplink (AG3: once admission can flip at a
        rebuild, a slot of an old offline base -- no jail_net -- or of another uplink must never
        be claimed for egress), its gateway generation is the current one, and it is not of a
        net-incapable base -- unless its OWN probe succeeded: a base mark never hides a verified
        slot (U4)."""
        jnet = getattr(handle, "jail_net", None)
        if jnet is None or getattr(jnet, "uplink", None) != self._net_uplink():
            return False
        _, incapable = self._gen_state()
        base = getattr(handle, "net_base_gen", None)
        if (base is not None and base in incapable
                and getattr(handle, "network_capable", None) is not True):
            return False
        return not self._gateway_stale(handle)

    def _maintain_net(self, slot: Slot) -> bool:
        """Re-probe one idle networked slot. False = recycle it (it failed too many probes, or
        its gateway generation was replaced)."""
        handle: Any = self._get(slot.slot_id)
        if handle is None or not self._net_uplink():
            return True
        if getattr(handle, "jail_net", None) is None:
            # A slot of an OLD OFFLINE base, kept serving offline jobs after an offline->
            # networked re-admission (AG3): it has no NIC (and no listener, AM3), so a probe
            # can only fail. Never probed, recycled or counted against its base -- the egress
            # claim already excludes it (_handle_net_usable).
            return True
        if self._gateway_stale(handle):
            return False          # its veth went with the old gateway: recycle, no blame (S4)
        if (getattr(handle, "network_capable", None)
                or getattr(handle, "net_evidence", None) is not None):
            return True
        recycles, incapable = self._gen_state()
        base = getattr(handle, "net_base_gen", None)
        if base is not None and base in incapable:
            return True           # this base cannot be networked: keep serving offline (S3)
        now = self._clock()
        if now < getattr(handle, "net_probe_after", 0.0):
            return True
        capable = self._probe_net(handle)
        if capable:
            return True                            # _probe_net already cleared the base
        if handle.network_capable is False:        # a definite answer; None = unknown, retried
            handle.net_probe_failures = getattr(handle, "net_probe_failures", 0) + 1
        failures = getattr(handle, "net_probe_failures", 0)
        if failures >= self.NET_PROBE_FAILURES:
            if base is None:
                # A manager without pinned_epoch: no base identity to judge -- per-slot R2
                # recycling only, never a base mark (T4).
                _log.warning("snapshot.net_probe_failed slot_id=%s probes=%d: recycling",
                             slot.slot_id, failures)
                return False
            with self._lock:                      # ruling K: increment, mark and check together
                count = recycles.get(base, 0) + 1
                recycles[base] = count
                marked = count > self.NET_BASE_RECYCLES
                if marked and base not in incapable:
                    FC_NET_BASE_MARKED_TOTAL.inc()
                    incapable.add(base)
            if marked:
                _log.error("snapshot.net_base_incapable base_gen=%s: %d slots of this base never "
                           "answered the guest network probe; it serves OFFLINE jobs only "
                           "(egress takes the cold/requeue path) until a probe of it succeeds "
                           "or it is pruned",
                           base, count - 1)
                return True
            _log.warning("snapshot.net_probe_failed slot_id=%s probes=%d: recycling", slot.slot_id,
                         failures)
            return False
        handle.net_probe_after = now + self._net_probe_backoff_s * (2 ** failures)
        return True

    def maintain_idle(self, slot: Slot, *, budget_s: "float | None" = None) -> bool:
        """Retire an idle slot whose checkpoint is past the snapshot age ceiling.

        Called by the pool's ``_maintain_idle`` with the slot already reserved (IDLE->ASSIGNED),
        so returning False retires it without racing a claimant. Cheap: no I/O. The decision is
        the manager's (``slot_should_retire``) because only it knows which base the slot restored
        from and whether a replacement has been published.
        """
        retire = getattr(self._manager, "slot_should_retire", None)
        if callable(retire) and retire(slot.slot_id):
            return False
        return self._maintain_net(slot)

    def take_repaired_tiers(self) -> "list[str]":
        """Swap in a refreshed base and report it once, so the pool advances the generation.

        The swap happens HERE, inside the pool's drain and before it spawns, so no slot can be
        restored from the new base under the old generation stamp. ``""`` names the whole runtime
        (the pool's key for a single-tier base).
        """
        take = getattr(self._manager, "take_repaired", None)
        return [""] if callable(take) and take() else []

    def reap(self, slot: Slot) -> None:
        """Kill the restored microVM (if alive) and remove its per-slot workdir.

        Safe on already-dead / already-reaped slots. The shared snapshot artifact
        (``warm.snapshot`` + ``warm.mem``) lives OUTSIDE ``slots/`` and is preserved."""
        with self._lock:
            handle = self._handles.pop(slot.slot_id, None)
            self._restored_at.pop(slot.slot_id, None)
        vm_gone = True
        if handle is not None:
            try:
                handle.kill()  # type: ignore[attr-defined]
            except Exception as exc:  # noqa: BLE001 — reap must never raise
                # The microVM may still be RUNNING and still mapping this generation's memory
                # file. Releasing the pin anyway can unlink it under a live VM.
                vm_gone = False
                _log.warning(
                    "snapshot.reap_kill_error slot_id=%s: %s", slot.slot_id, exc
                )
        if vm_gone:
            # Ruling K/N (W2, X1): its base may have no live slot now. Only once the VM is
            # provably gone -- a quarantined slot keeps everything about it, its base's mark too.
            self._prune_base_state(None)
        # slot.output_dir is <slot_workdir>/out — its parent is the per-slot workdir.
        slot_workdir = Path(slot.output_dir).parent
        if slot_workdir.exists():
            shutil.rmtree(slot_workdir, ignore_errors=True)
            _log.debug("snapshot.reap_cleaned slot_id=%s", slot.slot_id)
        # Drop this slot's pin on its snapshot generation; if it was the last user of a
        # SUPERSEDED generation, its files are unlinked now. Without this every rebuild leaks a
        # memory file the size of guest RAM until the tmpfs fills.
        # ...but ONLY once the VM is provably gone. The whole guarantee of generation stamping
        # is that a file is never removed while something still maps it; a kill() that raised
        # leaves that unproven, so the pin is deliberately retained. Retaining a generation costs
        # disk until the process restarts; unlinking one under a live VM corrupts it.
        release = getattr(self._manager, "release", None)
        if callable(release):
            if vm_gone:
                release(slot.slot_id)
            else:
                _log.warning(
                    "snapshot.generation_retained slot_id=%s: could not confirm the microVM is "
                    "gone, so its snapshot generation is kept rather than risk unlinking a file "
                    "a live VM still maps", slot.slot_id,
                )
        if not vm_gone:
            # PROPAGATE, and put the handle back. Retaining the pin stops the backing file being
            # deleted under a VM that may still be running -- but returning NORMALLY told the pool
            # the disposal SUCCEEDED, so _reap_and_count removed the slot and allowed a
            # replacement. That left a live microVM and its now-permanent pin outside pool
            # accounting entirely: nothing tracks it, nothing ever retries the kill, and its
            # generation is held until the process restarts. Raising makes the pool quarantine the
            # slot instead (kept tracked, DRAINING, never reused), which is exactly what an
            # unconfirmed teardown means. The handle goes back so a later reap can retry the kill
            # (upstream, PR #82).
            with self._lock:
                self._handles.setdefault(slot.slot_id, handle)
            raise SnapshotError(
                f"could not confirm the microVM for slot {slot.slot_id} is gone; "
                f"quarantining the slot rather than replacing it"
            )

    # ------------------------------------------------------------------
    # Warm-path seam (mirrors FirecrackerSlotRuntime so the dispatcher's per-slot
    # job flow is identical: input over vsock, output via the per-slot ext4 disk)
    # ------------------------------------------------------------------

    def host_warm_control(self, slot: Slot) -> object:
        """The vsock warm control for this slot — input/status over vsock.

        ``ack_capable`` is shared across every control this runtime hands out, exactly as in
        FirecrackerSlotRuntime: all slots restore from ONE warm base, so whether the guest image
        speaks the start-ack is a property of the image, not of a job. Built per-control it would
        be learned by a disposable object and forgotten, leaving guest_started permanently None --
        and this is the runtime BLASTBOX_POOL_WARM_SNAPSHOT=1 selects, i.e. the one the wedge was
        actually observed on, so the repair would have been inert precisely where it is needed.
        """
        from blastbox.host.runtime.firecracker import VsockHostWarmControl

        vsock_uds = Path(slot.output_dir).parent / REL_VSOCK
        handle = self._get(slot.slot_id) if hasattr(self, "_lock") else None
        connect = getattr(handle, "connect_vsock", None)
        jailed = getattr(handle, "_jail", None) is not None and callable(connect)
        return VsockHostWarmControl(vsock_uds, ack_capable=self._ack_capable,
                                    ack_generation=getattr(slot, "ack_generation", None),
                                    uds_connect=connect if jailed else None)

    def stage_warm_input(self, slot: Slot, staged_input_path: Path) -> Path:
        """FC input travels over vsock (signal_go reads this path), not via a shared
        dir — so return the host-staged path unchanged (no copy)."""
        return staged_input_path

    def materialize_warm_output(self, slot: Slot) -> None:
        """Read the guest's output ext4 disk into ``slot.output_dir`` (rdump, no mount,
        no root) so the trust gate validates it from a regular directory."""
        self.read_output_disk(slot)

    def read_output_disk(self, slot: Slot) -> list[str]:
        """Extract the slot's per-slot output ext4 disk into ``slot.output_dir``."""
        from blastbox.host.runtime.firecracker import FCError, rdump_ext4

        slot_workdir = Path(slot.output_dir).parent
        image = slot_workdir / REL_OUTDISK
        handle = self._get(slot.slot_id) if hasattr(self, "_lock") else None
        proc: Any = getattr(handle, "proc", None)
        if getattr(handle, "_jail", None) is not None and hasattr(proc, "copy_outdisk"):
            # JAILED: the disk lives in the jail. The helper hands over a descriptor on the inode
            # it created at staging, and the host-side parser works on this process's own copy.
            proc.copy_outdisk(image)
        if not image.exists():
            raise FCError(
                f"output disk not found for slot {slot.slot_id}: {image}"
            )
        names = rdump_ext4(image, slot.output_dir, self._max_extracted_bytes)
        _log.info(
            "snapshot.outdisk_read slot_id=%s entries=%d", slot.slot_id, len(names)
        )
        return names

    # ------------------------------------------------------------------
    # internals
    # ------------------------------------------------------------------

    def _get(self, slot_id: str) -> object | None:
        with self._lock:
            return self._handles.get(slot_id)

    @staticmethod
    def _proc_alive(handle: object) -> bool:
        proc = getattr(handle, "proc", None)
        # A fake/handle without a proc is treated as alive (tests inject this).
        # A jailed proc whose helper cannot be asked RAISES here: from is_ready() that is the
        # pool's UNKNOWN (the warming timeout is suspended, issue #79), never a "not ready"
        # that keeps a brownout aging every WARMING slot; is_alive() answers None itself.
        return proc is None or proc.poll() is None


# ---------------------------------------------------------------------------
# Builder — used by pool_config when the warm-snapshot tier is enabled
# ---------------------------------------------------------------------------


def select_snapshot_runtime(
    *,
    cfg: object | None = None,
    require_available: bool = False,
    manager: SnapshotManager | None = None,
) -> "SnapshotSlotRuntime | None":
    """Build a :class:`SnapshotSlotRuntime`, or ``None`` if the FC tier is unavailable.

    When ``manager`` is not injected, it drives an ``FcSnapshotBackend`` built via
    ``FcSnapshotBackend.from_env`` — so the **RAM-preload toggle**
    (``BLASTBOX_SNAPSHOT_MEM_TMPFS`` / ``BLASTBOX_SNAPSHOT_MEM_DIR``, default OFF) is
    honored — over a :class:`FcSnapshotLauncher` that waits for the base VM's READY
    (warm-idle) before the snapshot is taken. ``cfg`` defaults to ``FCConfig.from_env()``.

    ``require_available=True`` raises ``FCUnavailable`` when the FC prerequisites
    (binary + /dev/kvm + kernel + rootfs) are missing — use when the operator
    explicitly requested the snapshot tier.
    """
    from blastbox.host.runtime.fc_snapshot_backend import (
        FcSnapshotBackend,
        resolve_mem_dir,
    )
    from blastbox.host.runtime.fc_snapshot_launcher import FcSnapshotLauncher
    from blastbox.host.runtime.firecracker import (
        _MIN_SNAPSHOT_KERNEL,
        FCConfig,
        FCUnavailable,
        _jail_client,
        firecracker_available,
        guest_kernel_version,
    )

    # Post-restore vsock settle window (see SnapshotSlotRuntime); tunable per host.
    # Guarded parse: a garbage value falls back to the default + a warning rather than
    # aborting pool construction (mirrors PoolConfig._float).
    _raw_settle = os.environ.get("BLASTBOX_SNAPSHOT_SETTLE_S", "").strip()
    try:
        settle_s = float(_raw_settle) if _raw_settle else 1.0
    except ValueError:
        _log.warning(
            "invalid BLASTBOX_SNAPSHOT_SETTLE_S=%r; using 1.0", _raw_settle
        )
        settle_s = 1.0

    # An injected manager (tests / custom wiring) bypasses environment probing — the
    # caller owns the launcher + snapshot lifecycle. cfg must then be supplied too.
    if manager is not None:
        if cfg is None:
            cfg = FCConfig.from_env()
        # Take the INJECTED manager's capability, never a fresh one: see
        # SnapshotManager.ack_capable. getattr, because a test double may not be a real manager --
        # and then None keeps today's behaviour (the runtime makes its own).
        return SnapshotSlotRuntime(cfg, manager, settle_s=settle_s,
                                   ack_capable=getattr(manager, "ack_capable", None))

    if cfg is None:
        try:
            cfg = FCConfig.from_env()
        except (FCUnavailable, ValueError) as exc:
            if require_available:
                raise FCUnavailable(
                    f"snapshot runtime config failed: {exc}"
                ) from exc
            _log.debug("select_snapshot_runtime: config unavailable: %s", exc)
            return None

    # JAILED BY DEFAULT. Resolved before the availability probe because it changes what is
    # probed: a jailed dispatcher runs no firecracker and needs no /dev/kvm -- the helper does.
    # Unreachable helper + jailing on = the tier FAILS CLOSED, never an unjailed fallback.
    try:
        jail = _jail_client()
    except (FCUnavailable, ValueError) as exc:
        if require_available:
            raise FCUnavailable(str(exc)) from exc
        _log.error("select_snapshot_runtime: %s", exc)
        return None

    if not (firecracker_available(cfg, jail=jail)  # type: ignore[arg-type]
            if jail is not None else firecracker_available(cfg)):  # type: ignore[arg-type]
        if require_available:
            from blastbox.host.runtime.firecracker import _guest_refusal

            guest = _guest_refusal(cfg)
            raise FCUnavailable(
                f"snapshot warm tier refused: {guest}" if guest else
                "snapshot warm tier required but prerequisites missing: check "
                + ("BLASTBOX_FC_KERNEL, BLASTBOX_FC_ROOTFS (readable by the dispatcher) and the "
                   "jail helper's firecracker version." if jail is not None else
                   "firecracker binary, /dev/kvm, BLASTBOX_FC_KERNEL, BLASTBOX_FC_ROOTFS.")
            )
        _log.debug("select_snapshot_runtime: prerequisites not met")
        return None

    # VMGenID guest-kernel gate (snapshot tier ONLY — cold FC boots fresh per job
    # and never clones CRNG state). Restoring a snapshot clones the base VM's kernel
    # CRNG; only a >= 5.18 guest (VMGenID) reseeds it automatically on restore, so an
    # older guest would let restored clones repeat random output. Refuse the snapshot
    # tier on a detectably-too-old kernel (falls back to cold FC). An unparseable
    # version is left to proceed — we can't verify, and must not break on a parse miss.
    kver = guest_kernel_version(cfg.fc_kernel)  # type: ignore[attr-defined]
    if kver is not None and kver < _MIN_SNAPSHOT_KERNEL:
        need = ".".join(map(str, _MIN_SNAPSHOT_KERNEL))
        have = ".".join(map(str, kver))
        msg = (
            f"snapshot warm tier needs a VMGenID-capable guest kernel >= {need} so "
            f"the CRNG reseeds on restore; {cfg.fc_kernel} is {have}."  # type: ignore[attr-defined]
        )
        if require_available:
            raise FCUnavailable(msg)
        _log.warning("%s Snapshot tier unavailable; falling back to cold FC.", msg)
        return None

    uplink = str(getattr(cfg, "fc_net_uplink", "") or "")
    if uplink and jail is not None and getattr(jail, "identity", None) == "pending":
        # Ruling M (marla round 7): the helper has no definite identity yet -- ask again a
        # bounded number of times before deciding.
        for _ in range(_PENDING_HELLO_TRIES):
            time.sleep(_PENDING_HELLO_WAIT_S)
            with contextlib.suppress(Exception):
                jail.hello()
            if getattr(jail, "identity", None) != "pending":
                break
        if getattr(jail, "identity", None) == "pending":
            _log.warning("BLASTBOX_FC_NET_UPLINK=%s: the jail helper's netns identity is still "
                         "pending; this dispatcher runs the FC warm tier OFFLINE (egress cold) "
                         "-- its next base rebuild re-decides (restart it to re-decide now)",
                         uplink)
    admission = None
    if uplink and jail is not None:
        from blastbox.host.runtime.fc_guest_net import NetAdmission

        # AD2-S: the SAME admission node-status uses (admitted_uplink). AG3: decided here from
        # the startup hello, RE-DECIDED by the launcher at every base rebuild; BLASTBOX_FC_NET_
        # UPLINK stays in cfg as the target.
        admitted, declared_exit, why, refuse_tier = admitted_uplink(uplink, {
            "supports_net": getattr(jail, "supports_net", False),
            "identity": getattr(jail, "identity", None),
            "uplinks": getattr(jail, "uplinks", {})})
        admission = NetAdmission(admitted, declared_exit, why)
        if refuse_tier:
            # AG3: a networked pool the helper cannot serve (no net/1, the uplink not listed)
            # builds OFFLINE, never refuses the tier: an offline tier has no warm route, so no
            # egress job reaches a NIC-less slot. A helper fixed later is admitted at the base
            # rebuild its restart forces.
            _log.error("BLASTBOX_FC_NET_UPLINK=%s: %s; the FC warm tier starts OFFLINE (egress "
                       "runs cold) and re-decides at each base rebuild", uplink, why)
        elif not admitted:
            # Ruling B (weak identity), M (still pending), AD3-S (no exit= declared): the tier
            # builds and serves OFFLINE; egress jobs take the cold path.
            _log.warning("BLASTBOX_FC_NET_UPLINK=%s: %s; the FC warm tier serves offline jobs "
                         "only, egress runs cold", uplink, why)
    base_dir = Path(cfg.scratch_root)  # type: ignore[attr-defined]
    if jail is not None and resolve_mem_dir() is not None:
        msg = ("BLASTBOX_SNAPSHOT_MEM_DIR / BLASTBOX_SNAPSHOT_MEM_TMPFS cannot apply under the "
               "jailer: jailed snapshots live in the jail helper's --chroot-base (put THAT on "
               "tmpfs to preload them), or set BLASTBOX_FC_JAILER=off")
        if require_available:
            raise FCUnavailable(msg)
        _log.error("%s. Snapshot tier unavailable.", msg)
        return None
    # Resolve the RAM-preload mem dir once, hand it to BOTH the launcher (whose base
    # handle writes warm.mem there at checkpoint) and the backend (whose restore loads
    # mem from there) so build/restore agree on the mem-file location.
    mem_dir = resolve_mem_dir() or base_dir
    # Created HERE so the base-build listener and the runtime that serves restores share one set:
    # the base advertises at build time, every restored slot then reads the answer.
    # ARTIFACT-SCOPED, like the runtime fallback. This is the capability the manager
    # publishes into, so before its first publish() it must answer UNKNOWN rather than
    # behave like the plain, no-artifact FC tier -- where one learn() would make it capable
    # for EVERY epoch. Scoping only the fallback protected the misconfigured wiring and
    # left the configured one open.
    ack_capable = AckCapability(artifact_scoped=True)
    launcher = FcSnapshotLauncher(
        cfg,
        base_dir,
        mem_dir=mem_dir,
        ready_check_factory=(
            lambda p, ack_generation=None, listener=None: _vsock_ready_check_factory(
                p, ack_capable=ack_capable, ack_generation=ack_generation, listener=listener)
        ),
        jail=jail,
        admission=admission,
        # Lets boot_base stamp the build with the generation current when it STARTED. The
        # launcher owns no capability of its own, so it cannot sample this itself.
        # ack_sampler deliberately LEFT UNSET. SnapshotManager.__init__ binds its own epoch
        # source into the backend and its launcher when the attribute is None -- the same
        # auto-bind the hand-assembled-embedder path relies on and which IS tested. A bespoke
        # `lambda: _mgr_ref[0].build_epoch` here was non-None, so the auto-bind skipped it: belt
        # and braces never overlapped on the ONE path production actually takes, and deleting
        # either _mgr_ref.append line left the whole suite green.
    )
    backend = FcSnapshotBackend.from_env(base_dir, launcher, mem_dir=mem_dir)
    # Same knob as the gVisor tier: one shared SnapshotManager, one readiness budget,
    # and neither construction site used to pass one (issue #147).
    manager = SnapshotManager.from_env(base_dir, backend, ack_capable=ack_capable)
    rt = SnapshotSlotRuntime(cfg, manager, settle_s=settle_s, ack_capable=ack_capable,
                             jailed=jail is not None)
    if admission is not None:
        # AC-S: the exit the ROOT declared for the uplink (hello) rides in the shared admission;
        # the spawn replies then keep it current (AD1-S).
        rt._admission = admission
    return rt
