"""A Python pull node's own upkeep: lease heartbeats, hourly cert renewal, restart orphans.

In pull mode (the dispatcher's store is an :class:`HttpJobStore`) the node cannot list the
queue, so the DB-mode sweeps that find orphans by listing RUNNING jobs cannot run. Instead:

* :class:`PullNodeLoop` heartbeats ``POST /v1/nodes/heartbeat`` with a lease for every
  unsettled claim this process holds (64 per beat, rotated when it holds more), so the
  ingress's reclaim never takes a job that is still running here. It also runs the
  certificate renewal step hourly. A failure is logged and retried with back-off; it never
  stops dispatch.
* :func:`release_orphaned_claims` settles, at startup, every claim a previous run of this node
  persisted and never settled. The persisted claim file's ``sandboxed: true`` is the source of
  truth: such a sample reached a sandbox, so its claim is FAILED, never released (no
  re-detonation). The ``<job>/.sandboxed`` file is a backup, and if the two disagree the claim
  is failed. Everything else is released with ``reason: "error"``.

Receipts, session tokens and keys are never logged: only job ids, counts and exception TYPES.
"""
from __future__ import annotations

import datetime as _dt
import logging
import os
import threading
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable, Literal

from blastbox.host.jobs.base import Job, JobStatus

if TYPE_CHECKING:                       # pragma: no cover - typing only
    from blastbox.host.dispatch import Dispatcher
    from blastbox.host.jobs.http_store import HttpJobStore, PersistedClaim
    from blastbox.host.node_renew_client import NodeRenewer

_log = logging.getLogger("blastbox.host.pull_node")

#: The ingress's own bounds on one heartbeat's lists (`HeartbeatBody`).
MAX_LEASES = 64
MAX_IN_FLIGHT = 64
#: The heartbeat interval: the response's ``heartbeat_s``, clamped as the Go agent clamps it.
DEFAULT_HEARTBEAT_S = 30.0
MIN_HEARTBEAT_S = 10.0
MAX_HEARTBEAT_S = 300.0
#: How often the certificate renewal step runs (it is cheap when the cert is not due).
RENEW_EVERY_S = 3600.0
#: The reason a restarted node fails a claim whose sample reached a sandbox.
RESTART_FAIL_REASON = "node restarted mid-run"

Outcome = Literal["released", "failed", "lost", "pending"]


def _clamp_interval(raw: Any) -> float:
    try:
        s = float(raw)
    except (TypeError, ValueError):
        return DEFAULT_HEARTBEAT_S
    if not s > 0 or s != s:             # <= 0 or NaN: the default
        return DEFAULT_HEARTBEAT_S
    return min(MAX_HEARTBEAT_S, max(MIN_HEARTBEAT_S, s))


def _rfc3339(ts: float) -> str:
    return _dt.datetime.fromtimestamp(ts, _dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class PullNodeLoop(threading.Thread):
    """Heartbeats this node's leases and renews its certificate. A daemon; never raises."""

    def __init__(self, dispatcher: "Dispatcher", store: "HttpJobStore",
                 renewer: "NodeRenewer", *,
                 wait: "Callable[[float], bool] | None" = None,
                 clock: Callable[[], float] = time.monotonic,
                 backoff_base_s: float = 1.0) -> None:
        super().__init__(name="blastbox-pull-node", daemon=True)
        self._dispatcher = dispatcher
        self._store = store
        self._renewer = renewer
        self._stop_evt = threading.Event()
        #: Sleeps up to *s* seconds; True when the loop should stop. A seam for tests.
        self._wait: Callable[[float], bool] = wait or self._stop_evt.wait
        self._clock = clock
        self._backoff_base_s = backoff_base_s
        self._interval_s = DEFAULT_HEARTBEAT_S
        self._attempt = 0
        self._rotation = 0
        self._next_renew: float | None = None
        self._started_at = _rfc3339(time.time())
        #: The last successful heartbeat response (lease receipts are never in it).
        self.last_response: dict[str, Any] | None = None

    def stop(self) -> None:
        self._stop_evt.set()

    def run(self) -> None:
        while not self._stop_evt.is_set():
            try:
                wait = self.beat_once()
            except Exception as exc:  # noqa: BLE001 - this thread must never die
                _log.error("pull_node: heartbeat step raised %s; continuing",
                           type(exc).__name__)
                wait = self._interval_s
            if self._wait(wait):
                return

    # -- one step --------------------------------------------------------------------------
    def beat_once(self) -> float:
        """Renew if due, send one heartbeat; returns how long to wait before the next."""
        self._maybe_renew()
        body = self._body()
        try:
            resp = self._store.heartbeat(body)
        except Exception as exc:  # noqa: BLE001 - logged by type and retried
            delay = min(self._interval_s, self._backoff_base_s * (2 ** self._attempt))
            self._attempt += 1
            # The TYPE only: a transport error's text could quote a header.
            _log.warning("pull_node: heartbeat failed (%s); retrying in %.0fs",
                         type(exc).__name__, delay)
            return delay
        self._attempt = 0
        self.last_response = resp if isinstance(resp, dict) else None
        self._interval_s = _clamp_interval((resp or {}).get("heartbeat_s")
                                           if isinstance(resp, dict) else None)
        self._note_leases(resp)
        return self._interval_s

    def _maybe_renew(self) -> None:
        now = self._clock()
        if self._next_renew is not None and now < self._next_renew:
            return
        self._next_renew = now + RENEW_EVERY_S
        try:
            state = self._renewer.renew_if_due()
        except Exception as exc:  # noqa: BLE001 - the next hourly step retries
            from blastbox.host.node_renew_client import NodeCertExpired

            if isinstance(exc, NodeCertExpired):
                _log.error("pull_node: this node's certificate has EXPIRED; it cannot renew "
                           "and must be re-enrolled (`blastbox pki issue-node`)")
            else:
                _log.error("pull_node: certificate renewal step failed (%s); retrying in "
                           "%.0fs", type(exc).__name__, RENEW_EVERY_S)
            return
        if state != "fresh":
            _log.info("pull_node: certificate renewal: %s", state)

    def _body(self) -> dict[str, Any]:
        """The heartbeat body. It carries receipts, so it is never logged."""
        held: list[tuple[str, str, str]] = []
        for job_id in self._store.leased_job_ids():
            gen = self._store.claim_generation(job_id)
            if gen is not None:
                held.append((job_id, gen[0], gen[1]))
        n = len(held)
        if n > MAX_LEASES:
            # ROTATE: the ingress reads 64 leases per beat, so a node holding more lists a
            # different window each time and every claim is leased within ceil(n/64) beats.
            start = self._rotation % n
            window = (held + held)[start:start + MAX_LEASES]
            self._rotation = (start + MAX_LEASES) % n
        else:
            window = held
            self._rotation = 0
        body: dict[str, Any] = {
            "agent_version": _agent_version(),
            "started_at": self._started_at,
            "engines": [{"name": str(name)[:128]}
                        for name in list(getattr(self._dispatcher, "_engines", {}) or {})[:64]],
            "in_flight": [{"job_id": j, "claim_id": c} for j, c, _ in window[:MAX_IN_FLIGHT]],
            "leases": [{"job_id": j, "claim_id": c, "receipt": r} for j, c, r in window],
        }
        not_after = _cert_not_after(self._store.cert_path)
        if not_after:
            body["cert_not_after"] = not_after
        return body

    @staticmethod
    def _note_leases(resp: Any) -> None:
        leases = resp.get("leases") if isinstance(resp, dict) else None
        if not isinstance(leases, list):
            return
        refused = [str(e.get("job_id"))[:128] for e in leases
                   if isinstance(e, dict) and e.get("extended") is False]
        if refused:
            # Job ids only. A refused lease is a claim the ingress no longer recognises (lost,
            # finished, or past the lease cap): the claim's own writes will say which.
            _log.info("pull_node: %d lease(s) not extended: %s", len(refused),
                      ", ".join(refused[:8]))


def _agent_version() -> str:
    try:
        import blastbox

        return str(getattr(blastbox, "__version__", "") or "")[:128]
    except Exception:  # noqa: BLE001 - observability only
        return ""


def _cert_not_after(cert_path: Path) -> str:
    try:
        from cryptography import x509

        cert = x509.load_pem_x509_certificate(Path(cert_path).read_bytes())
        return _rfc3339(cert.not_valid_after_utc.timestamp())
    except Exception:  # noqa: BLE001 - observability only
        return ""


# -- restart orphans --------------------------------------------------------------------------
def _marker_says_sandboxed(job_root: Path, job_id: str, marker: str) -> bool:
    """Does ``<job_root>/<job_id>/<marker>`` exist? Anything but a clean "no" is a yes."""
    try:
        os.lstat(job_root / job_id / marker)
    except (FileNotFoundError, NotADirectoryError):
        return False
    except OSError:
        return True
    return True


def _settle_one(dispatcher: "Dispatcher", store: "HttpJobStore",
                pc: "PersistedClaim") -> Outcome:
    """Fail or release one orphaned claim, on its OWN generation. Never raises."""
    from blastbox.host.dispatch import Dispatcher as _D

    generation = (pc.claim_id, pc.receipt)
    sandboxed = pc.sandboxed or _marker_says_sandboxed(
        dispatcher._job_root, pc.job_id, _D.SANDBOXED_MARKER)
    store_ = dispatcher._job_store
    try:
        if sandboxed:
            applied = dispatcher._fail_job(
                Job(job_id=pc.job_id, engine="", filename="", status=JobStatus.RUNNING,
                    created_at=0.0, claim_id=pc.claim_id), RESTART_FAIL_REASON)
        else:
            applied = bool(store_.update_if_status(
                pc.job_id, JobStatus.RUNNING, expect_claim_id=pc.claim_id,
                **dispatcher._node_write(
                    {"status": JobStatus.QUEUED, "claim_id": None, "started_at": None},
                    release_reason="error")))
    except Exception as exc:  # noqa: BLE001 - transient: kept on disk, retried later
        _log.warning("pull_node: could not settle orphaned claim on job=%s (%s); keeping it "
                     "for a retry", pc.job_id, type(exc).__name__)
        # Not leased: the ingress's own reclaim bounds it if no retry lands.
        store.abandon(pc.job_id, generation)
        return "pending"
    # Applied or lost, this claim is done with: stop leasing it and drop its file.
    store.abandon(pc.job_id, generation)
    store.forget_claim(pc.job_id, generation)
    if not applied:
        _log.info("pull_node: orphaned claim on job=%s was already settled elsewhere",
                  pc.job_id)
        return "lost"
    if sandboxed:
        _log.warning("pull_node: failed orphaned claim on job=%s: its sample had reached a "
                     "sandbox before the restart", pc.job_id)
        return "failed"
    _log.info("pull_node: released orphaned claim on job=%s", pc.job_id)
    return "released"


def _settle(dispatcher: "Dispatcher", store: "HttpJobStore",
            claims: "list[PersistedClaim]") -> tuple[int, int]:
    released = failed = 0
    pending: dict[str, "PersistedClaim"] = {}
    for pc in claims:
        outcome = _settle_one(dispatcher, store, pc)
        if outcome == "released":
            released += 1
        elif outcome == "failed":
            failed += 1
        elif outcome == "pending":
            pending[pc.job_id] = pc
    dispatcher._pull_orphans = pending
    return released, failed


def release_orphaned_claims(dispatcher: "Dispatcher", store: "HttpJobStore"
                            ) -> tuple[int, int]:
    """Settle every claim a previous run of this node persisted. Returns (released, failed).

    Run at startup, BEFORE the first claim: every persisted claim is then an orphan. A write
    that comes back lost is ignored (the claim is forgotten); one that fails transiently keeps
    its file and is retried by :func:`retry_orphaned_claims` from maintenance.
    """
    claims = store.load_persisted_claims()
    released, failed = _settle(dispatcher, store, claims)
    if claims:
        _log.info("pull_node: restart orphans: %d released, %d failed, %d pending",
                  released, failed, len(dispatcher._pull_orphans))
    return released, failed


def retry_orphaned_claims(dispatcher: "Dispatcher", store: "HttpJobStore"
                          ) -> tuple[int, int]:
    """Retry the restart orphans whose settle did not land. Returns (released, failed)."""
    pending = list(getattr(dispatcher, "_pull_orphans", {}).values())
    if not pending:
        return 0, 0
    return _settle(dispatcher, store, pending)


def start_pull_node(dispatcher: "Dispatcher", store: "HttpJobStore", *,
                    renewer_cls: "type[NodeRenewer] | Callable[..., Any] | None" = None
                    ) -> PullNodeLoop:
    """Startup for a pull node, in order: repair the key/cert pair (BEFORE any handshake),
    settle the previous run's orphans, then start the heartbeat loop."""
    if renewer_cls is None:
        from blastbox.host.node_renew_client import NodeRenewer

        renewer_cls = NodeRenewer
    renewer = renewer_cls(store, cert_path=store.cert_path, key_path=store.key_path)
    try:
        renewer.recover_pair()
    except Exception as exc:  # noqa: BLE001 - the handshake will say what is wrong
        _log.error("pull_node: could not repair the node key/cert pair (%s)",
                   type(exc).__name__)
    try:
        release_orphaned_claims(dispatcher, store)
    except Exception as exc:  # noqa: BLE001 - never blocks serving; the files stay
        _log.error("pull_node: settling restart orphans raised %s; their claim files stay",
                   type(exc).__name__)
    loop = PullNodeLoop(dispatcher, store, renewer)
    loop.start()
    return loop
