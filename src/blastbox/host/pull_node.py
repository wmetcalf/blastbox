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
#: ...and this often while a renewal is PENDING (a CSR queued, or the issued cert not yet
#: installed): the node should start signing with the new key soon after the CA host signs,
#: not up to an hour later, so the old/new overlap stays short.
RENEW_PENDING_EVERY_S = 300.0
#: The reason a restarted node fails a claim whose sample reached a sandbox.
RESTART_FAIL_REASON = "node restarted mid-run"
#: The heartbeat back-off is ``base * 2**min(n, this)``, capped again at the interval.
MAX_BACKOFF_EXPONENT = 16
#: The upkeep thread retries pending restart orphans this often (seconds), so they settle
#: even on a dispatcher whose maintenance is disabled.
ORPHAN_RETRY_EVERY_S = 60.0
#: The node's ORG anchor, used to verify its own cert for renewal. Defaults to
#: BLASTBOX_NODE_CA, then to the store's CA.
ORG_CA_ENV = "BLASTBOX_NODE_ORG_CA"

Outcome = Literal["released", "failed", "lost", "pending", "superseded"]
#: Serialises orphan settling between the heartbeat loop and maintenance.
_ORPHAN_LOCK = threading.Lock()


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
    """Heartbeats this node's leases; a sibling UPKEEP thread renews its certificate and
    retries restart orphans. Daemons; never raise.

    TWO THREADS ON PURPOSE. Orphan settlement and renewal make control-plane writes that can
    each block up to their own timeout (31 orphans at 30 s is 15 minutes), and on the heartbeat
    thread that starved lease refresh: the ingress then reclaims live jobs. The heartbeat thread
    does nothing but heartbeat, so its cadence holds whatever upkeep is doing.
    """

    def __init__(self, dispatcher: "Dispatcher", store: "HttpJobStore",
                 renewer: "NodeRenewer", *,
                 wait: "Callable[[float], bool] | None" = None,
                 clock: Callable[[], float] = time.monotonic,
                 backoff_base_s: float = 1.0,
                 orphan_every_s: float = ORPHAN_RETRY_EVERY_S) -> None:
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
        self._orphan_every_s = orphan_every_s
        self._upkeep: threading.Thread | None = None
        self._next_renew: float | None = None
        self._started_at = _rfc3339(time.time())
        #: The last successful heartbeat response (lease receipts are never in it).
        self.last_response: dict[str, Any] | None = None

    def stop(self) -> None:
        self._stop_evt.set()

    def run(self) -> None:
        self._upkeep = threading.Thread(target=self._upkeep_loop, name="blastbox-pull-upkeep",
                                        daemon=True)
        self._upkeep.start()
        try:
            self._heartbeat_loop()
        finally:
            self._stop_evt.set()
            # Short: an upkeep write mid-flight is bounded by its own timeout and the thread is
            # a daemon; the heartbeat thread's exit must not wait on it.
            self._upkeep.join(timeout=1.0)

    def _upkeep_loop(self) -> None:
        while not self._stop_evt.is_set():
            try:
                self.upkeep_once()
            except Exception as exc:  # noqa: BLE001 - this thread must never die
                _log.error("pull_node: upkeep step raised %s; continuing", type(exc).__name__)
            if self._stop_evt.wait(self._orphan_every_s):
                return

    def upkeep_once(self) -> None:
        """Renew if due (hourly), then retry pending restart orphans. Off the heartbeat."""
        self._maybe_renew()
        self.orphan_pass()

    def orphan_pass(self) -> None:
        try:
            retry_orphaned_claims(self._dispatcher, self._store)
        except Exception as exc:  # noqa: BLE001 - maintenance retries too
            _log.error("pull_node: restart-orphan retry raised %s", type(exc).__name__)

    def _heartbeat_loop(self) -> None:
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
        """Send one heartbeat; returns how long to wait before the next. Nothing else: see
        the class docstring."""
        body = self._body()
        try:
            resp = self._store.heartbeat(body)
        except Exception as exc:  # noqa: BLE001 - logged by type and retried
            delay = min(self._interval_s, self._backoff_base_s
                        * float(2 ** min(self._attempt, MAX_BACKOFF_EXPONENT)))
            self._attempt = min(self._attempt + 1, MAX_BACKOFF_EXPONENT)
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
        if state in ("queued", "waiting"):
            self._next_renew = now + RENEW_PENDING_EVERY_S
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
            # in_flight is the SAME rotation window as the leases, not every held job: the
            # ingress truncates it at 64 too, and it is observability only. A node holding more
            # than 64 claims therefore reports a different 64 each beat.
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
    if store.claim_generation(pc.job_id) is None:
        # EVICTED from the bounded claim map while pending (settled entries go first): put the
        # orphan's own receipt back so its settle write can be sent.
        store.restore_claim(pc.job_id, generation)
    if store.claim_generation(pc.job_id) != generation:
        # This process holds a DIFFERENT claim on the job now (re-claimed since), or none:
        # the orphan's own claim is gone, and writing on it would hit the live one.
        _log.info("pull_node: orphaned claim on job=%s was superseded; dropping it",
                  pc.job_id)
        return "superseded"
    # The claim FILE, re-read now, is the source of truth (it may have been marked since `pc`
    # was taken); an unreadable one reads as sandboxed: fail, never release.
    sandboxed = bool(pc.sandboxed or store.persisted_sandboxed(pc.job_id)
                     or _marker_says_sandboxed(dispatcher._job_root, pc.job_id,
                                               _D.SANDBOXED_MARKER))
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
    with _ORPHAN_LOCK:
        pending: dict[str, "PersistedClaim"] = {}
        for pc in claims:
            outcome = _settle_one(dispatcher, store, pc)
            if outcome == "released":
                released += 1
            elif outcome == "failed":
                failed += 1
            elif outcome == "pending":
                pending[pc.job_id] = pc
        # Keep orphans queued since the caller's snapshot (`queue_orphan`): only the claims
        # settled here leave the set.
        done = {pc.job_id for pc in claims}
        kept = {k: v for k, v in getattr(dispatcher, "_pull_orphans", {}).items()
                if k not in done}
        dispatcher._pull_orphans = {**kept, **pending}
    return released, failed


def queue_orphan(dispatcher: "Dispatcher", pc: "PersistedClaim") -> None:
    """Hand a live claim whose settle write did not land to the orphan retry."""
    with _ORPHAN_LOCK:
        dispatcher._pull_orphans[pc.job_id] = pc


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


def org_ca_path(store: "HttpJobStore") -> Path:
    """The node's ORG anchor: ``BLASTBOX_NODE_ORG_CA``, else ``BLASTBOX_NODE_CA``, else the
    store's CA. The node's own cert must verify against it (renewal checks it before sending,
    and an issued cert before installing it)."""
    for env in (ORG_CA_ENV, "BLASTBOX_NODE_CA"):
        raw = (os.environ.get(env) or "").strip()
        if raw:
            return Path(raw)
    return Path(store.ca_path)


def _default_renewer_cls() -> "Callable[..., Any]":
    from blastbox.host.node_renew_client import NodeRenewer

    return NodeRenewer


def prepare_pull_identity(store: "HttpJobStore", *,
                          renewer_cls: "Callable[..., Any] | None" = None) -> Any:
    """Build the node's renewer and repair its key/cert pair. Run BEFORE anything talks to
    the ingress (the dispatcher, the node autosizer's first count): a handshake on a torn
    pair is refused, and an online renewal could never recover it.

    RAISES `NodeRenewError` -- and the dispatcher must not start -- when the pair cannot be
    repaired or still does not match afterwards: the node must be re-enrolled. RAISES
    `ClaimsDirLocked` when another live process holds this node's claims dir.
    """
    from blastbox.host.node_renew_client import NodeRenewError

    cls = renewer_cls or _default_renewer_cls()
    renewer = cls(store, cert_path=store.cert_path, key_path=store.key_path,
                  node_ca_path=org_ca_path(store))
    renewer.recover_pair()
    if not renewer.is_paired():
        raise NodeRenewError(
            f"node key {store.key_path} does not match certificate {store.cert_path} and no "
            "saved key does; re-enrol this node (`blastbox pki issue-node`)")
    # THEN the claims dir: exclusively ours for the process lifetime, or refuse to start
    # (`ClaimsDirLocked`). After the pair is sound: the per-node dir is named by the cert, and
    # adopting legacy claims asks the ingress.
    store.lock_claims_dir()
    return renewer


def start_pull_node(dispatcher: "Dispatcher", store: "HttpJobStore", *,
                    renewer: Any = None,
                    renewer_cls: "Callable[..., Any] | None" = None) -> PullNodeLoop:
    """Startup for a pull node, in order: repair the key/cert pair (BEFORE any handshake;
    skipped when *renewer* comes from `prepare_pull_identity` already), settle the previous
    run's orphans, then start the heartbeat loop. A pair that cannot be repaired RAISES."""
    if renewer is None:
        renewer = prepare_pull_identity(store, renewer_cls=renewer_cls)
    try:
        release_orphaned_claims(dispatcher, store)
    except Exception as exc:  # noqa: BLE001 - never blocks serving; the files stay
        _log.error("pull_node: settling restart orphans raised %s; their claim files stay",
                   type(exc).__name__)
    loop = PullNodeLoop(dispatcher, store, renewer)
    loop.start()
    return loop
