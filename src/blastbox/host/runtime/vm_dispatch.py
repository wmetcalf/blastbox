"""Libvirt pool job dispatcher — the VM-worker analogue of ``blastbox dispatch``.

``blastbox dispatch`` claims queued jobs and ``docker run``s a fresh worker container per job. A
VM-backed engine can't do that (its worker is a long-lived libvirt VM, not a container), so this is
the parallel: it claims queued jobs from the shared JobStore + their spooled inputs from ``job_root``
and runs each through an engine-supplied ``validate`` callable (which talks the engine's warm VM
worker over its own transport), then writes the verdict back as the Job's ``result_summary``.

It owns ONLY the generic plumbing — the JobStore claim loop (a thread per warm worker), the
CAS-fenced terminal write, and input cleanup. The engine owns the WarmPool + the worker transport
(``validate``). This is the privileged host tier in an ingress/dispatcher split: it is never
client-facing — its inputs are the queue + the spooled files.

    validate(input_path) -> (result_summary: dict | None, ok: bool)
        ok True  -> the job is marked DONE with result_summary
        ok False -> FAILED  (an engine-detected error: dead worker, engine_error envelope, …)
        raising  -> FAILED  (the exception type, sanitized, as the error)
"""
from __future__ import annotations

import json
import contextlib
import inspect
import logging
import math
import os
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from blastbox.host.pool import release_kwargs
from blastbox.contract.envelope import atomic_write_confined
from blastbox.host import attest as _attest
from blastbox.host.blobs.base import BlobFetchError, BlobStore, upload_output_with_retry
from blastbox.host.jobs.base import (
    Job,
    JobStatus,
    JobStore,
    PlacementRefusedSet,
    is_node_claim,
    local_placement_check,
)
from blastbox.host.jobs.http_store import NodeStoreUnsupported
from blastbox.host.jobs.retention import (
    RESULT_RETAINED_MARKER,
    clear_pending_upload,
    mark_pending_upload,
    JobRetentionSweeper,
    purge_job_dir,
    _blob_local_roots,
    reap_stale_scratch,
    retry_pending_uploads,
)
from blastbox.host.runtime.remote_http import WorkerBusy   # 409 from a busy worker -> requeue, not fail
# never reached the worker (this dispatcher's resolver) -> requeue, not fail
from blastbox.host.runtime.remote_http import ProbeNotAttempted
from blastbox.observability.metrics import (
    observe_job_duration,
    record_job_dispatched,
    record_warm_claim,
)

# Cap a VM validate() summary before it's stored as result_summary / written to metadata.json — a
# compromised/buggy VM agent could otherwise return a huge nested blob that balloons the DB/Redis
# value and every status/list response for the job.
_MAX_SUMMARY_BYTES = 256 * 1024

# Bound the release-on-BlobFetchError loop (Task 4/5): a TRANSIENT fetch failure (this worker's
# connectivity) should release the claim and let another node try. But a PERMANENTLY missing
# sample (deleted/never-written blob) would otherwise release -> reclaim -> release forever with
# no terminal state. Once a job's materialise_attempts reaches this ceiling, the dispatcher marks
# it FAILED instead of releasing again.
MAX_MATERIALISE_ATTEMPTS = 3

# Bound the inline put_output retry (Finding D1). The detonation already ran and its
# result is sitting on disk right now, while this worker still holds the claim -- a
# transient upload failure (a momentary object-store blip) deserves a real, bounded,
# IN-LINE chance to succeed. There is deliberately no "leave it RUNNING for later"
# fallback: nothing ever re-runs a RUNNING job, so once every attempt is exhausted the
# job FAILs and its dir is purged like every other terminal path -- see _process.
PUT_OUTPUT_MAX_ATTEMPTS = 3
PUT_OUTPUT_RETRY_BACKOFF_S = 1.0




logger = logging.getLogger(__name__)

#: The tier of a pool that has not declared its provisioned egress. NOT "none": a libvirt
#: VM with no declared policy is left on the UNRESTRICTED network (see `_process`), so
#: calling it sealed put it in UNGOVERNED_TIERS and skipped both the tier and the
#: credentials arm — on exactly the remote pools this control exists for.
_UNDECLARED = "\x00undeclared"


def _no_gate():
    """placement.NO_GATE, imported lazily to keep this module's import graph unchanged."""
    from blastbox.host.placement import NO_GATE

    return NO_GATE


class NoWarmSlot(RuntimeError):
    """No warm slot was available to run a claimed job. The dispatcher REQUEUES the job (it never ran)
    instead of FAILing it, so it waits for a slot / another dispatcher rather than burning a job on
    transient capacity pressure."""


class VmJobDispatcher:
    """Drive queued jobs through an engine's warm VM pool. ``validate`` is the engine seam.

    ``engine`` scopes claims in a SHARED multi-engine JobStore: this dispatcher has a single
    engine-specific ``validate``, so a job for another engine that it happens to claim is requeued
    (not run through the wrong validator). Leave ``None`` for a single-engine store (claim anything).
    ``worker_tier`` is the warm-backend label surfaced to UIs (``worker_runtime`` is always the
    sweep-recognized ``"warm"`` so a peer's crash-recovery treats an in-flight VM job as warm — TIME-
    based fail, never a cold re-detonation). ``job_retention_s`` sets ``expires_at`` on terminal jobs
    so the retention sweeper reclaims their dirs (None = keep indefinitely)."""

    def __init__(self, store: JobStore, job_root: str,
                 validate: Callable[[Path], tuple[dict | None, bool]], *,
                 engine: str | None = None, worker_tier: str = "libvirt-vm",
                 job_retention_s: int = 0, concurrency: int = 1, poll_s: float = 0.5,
                 heartbeat_s: float = 30.0, maintenance_interval_s: float = 60.0,
                 orphan_timeout_s: float = 600.0, sole_owner: bool = False,
                 validate_timeout_s: float = 1800.0,
                 fixed_net_policy: str | None = None,
                 engine_net_policy: str | None = None,
                 trust_output_metadata: bool = False,
                 sanitize_params: Callable[[dict[str, str]], dict[str, str]] | None = None,
                 output_validator: Callable[[Job, Path], None] | None = None,
                 max_queued_age_s: float = 0.0,
                 max_summary_bytes: int = _MAX_SUMMARY_BYTES,
                 blob_store: BlobStore | None = None,
                 blob_retry_backoff_s: float = 30.0,
                 put_output_max_attempts: int = PUT_OUTPUT_MAX_ATTEMPTS,
                 put_output_retry_backoff_s: float = PUT_OUTPUT_RETRY_BACKOFF_S,
                 attest_key: object = _attest.FROM_ENV) -> None:
        self._store = store
        # Execution-receipt signing key (host/attest.py); see Dispatcher. A bad key disables
        # receipts, never jobs.
        self._attest_key = _attest.resolve_key(attest_key)
        # BLASTBOX_RECEIPT_EMIT_PULL_FIELDS, read once: only then is signer_cert embedded.
        self._emit_pull_fields = _attest.emit_pull_fields()
        # The SAME grants gate the cold dispatcher uses — see
        # blastbox.host.placement.SelfGrants. One implementation, or one of the two
        # dispatch classes ends up with none, which is exactly what happened here.
        from blastbox.host.placement import SelfGrants
        self._grants_gate = SelfGrants(log=logger)
        self._grants_defer_lock = threading.Lock()
        self._grants_defer_n: dict[str, int] = {}
        self._job_root = Path(job_root)
        self._validate = validate
        # When the transport itself sealed + wrote output/metadata.json (the remote_http path: the
        # http_agent runs run_detonation which re-hashes artifacts from disk, and the HOST extracts the
        # tar traversal-safe), that file is a trustworthy sealed envelope -- preserve it (with its
        # artifact list) instead of clobbering it to artifacts:[]. False = the libvirt-VM path, where the
        # summary is guest-influenced and artifacts MUST be forced empty.
        self._trust_output_metadata = trust_output_metadata
        # Optional per-job param gate (built from the engine's allowlist by the caller): the sanitized
        # subset is passed to a validate() that accepts a `params` kwarg (the remote_http seam), so a
        # network-endpoint job honors per-job toggles (OCR/QR) just like the local worker.
        self._sanitize = sanitize_params
        # Host trust gate for output already on disk (remote_http path): re-seal + verify engine, input
        # SHA, artifact hashes, caps before DONE. Raises to fail the job. None = no gate (libvirt-vm
        # returns an in-memory summary, not on-disk artifacts, so the summary-neuter is the control).
        self._output_validator = output_validator
        try:
            import inspect
            _params = inspect.signature(validate).parameters
            self._validate_takes_params = "params" in _params
            # the remote transport's trust gate compares against the AUTHORITATIVE ingress-recorded
            # input SHA (not a recompute of the staged file) -> pass job.input_sha256 when accepted.
            self._validate_takes_input_sha = "input_sha256" in _params
            # ownership predicate so the transport can fence its metadata write by our still-held claim.
            self._validate_takes_owns = "owns" in _params
        except (TypeError, ValueError):
            self._validate_takes_params = False
            self._validate_takes_input_sha = False
            self._validate_takes_owns = False
        self._engine = engine
        self._worker_tier = worker_tier
        self._retention_s = max(0, int(job_retention_s))
        self._concurrency = max(1, concurrency)
        self._poll_s = poll_s
        self._heartbeat_s = max(1.0, float(heartbeat_s))
        # Maintenance (retention + orphan recovery): a VM-only deployment has no container Dispatcher
        # to run it. interval<=0 disables. orphan_timeout: a RUNNING job not heartbeat-refreshed in
        # this long has a dead owner → FAIL it (keep it comfortably above heartbeat_s).
        self._maintenance_interval_s = float(maintenance_interval_s)
        # Set by the CLI after construction; None = no periodic self-test.
        self._canary_cb: "Callable[[], None] | None" = None
        self._canary_interval_s = 0.0
        self._orphan_timeout_s = max(self._heartbeat_s * 4, float(orphan_timeout_s))
        # sole_owner: this is the ONLY dispatcher on the store (VM-only deployment, no cold/container
        # dispatcher). Then orphan recovery can also reclaim a stale RUNNING job that was claimed but
        # crashed BEFORE _process stamped worker_runtime="warm" — there's no cold job to mistake it
        # for. Default False keeps recovery scoped to our own warm-stamped claims (shared-store safe).
        self._sole_owner = bool(sole_owner)
        # Opt-in ceiling (0 = off) on how long a job may sit QUEUED before this dispatcher's maintenance
        # FAILs it + deletes its input. In a remote-only (static/AWS) deployment there is NO cold
        # Dispatcher to run this sweep, so a job pinned to a target_tier nobody serves (or for an engine
        # this single-engine dispatcher can't claim) would otherwise keep its untrusted input forever.
        self._max_queued_age_s = max(0.0, float(max_queued_age_s))
        # Same bound on job_root the container Dispatcher applies, and the SAME
        # implementation (jobs/retention.reap_stale_scratch). The terminal purge in _process's
        # finally covers every path this dispatcher can reach, but a SIGKILL/OOM/redeploy
        # mid-detonation reaches none of them and strands the sample plus its output forever --
        # that is exactly the #84 accumulation class, and on a remote-only (static/AWS) node
        # there is no container Dispatcher to sweep it up. BLASTBOX_SCRATCH_MAX_AGE_S was
        # documented as a global knob while only one dispatcher honoured it (#85 review).
        self._pending_upload_retry = os.environ.get(
            "BLASTBOX_PENDING_UPLOAD_RETRY", "1").strip().lower() not in ("0", "false", "no", "off")
        self._scratch_max_age_s = max(0.0, float(
            os.environ.get("BLASTBOX_SCRATCH_MAX_AGE_S", "21600") or "21600"))
        # Bound a hung validate() so a dead VM agent can't occupy a claim thread forever (heartbeat
        # would keep the job looking fresh, so the orphan sweep never recovers it).
        self._validate_timeout_s = max(self._heartbeat_s, float(validate_timeout_s))
        # The net_policy (egress personality) this pool's VMs are PROVISIONED with, or None. A warm VM
        # has a FIXED egress applied at spawn; it can't re-steer per job like the cold container path.
        # A job requesting a different policy is rejected fail-closed in _process (see there).
        self._fixed_net_policy = fixed_net_policy
        # Explicit per-dispatcher engine-default override. When None (the usual case), the engine
        # default is derived PER JOB from BLASTBOX_ENGINE_<job.engine>_NETPOLICY in _engine_default_policy
        # — so an UNSCOPED dispatcher (engine=None, the documented single-engine default) still resolves
        # each job's engine default instead of silently skipping the check.
        self._engine_net_policy = engine_net_policy
        self._max_summary_bytes = max(1024, int(max_summary_bytes))
        # Backing blob store for on-demand sample materialisation (Task 4). None (the default, and
        # every existing call site) lazily resolves BLASTBOX_BLOB_URL -- unset means LocalBlobStore, a
        # REAL filesystem-backed store rooted outside job_root (Task 9), so get_sample() can
        # re-materialise a sample this worker purged, exactly like the S3 backend. Imported here, not
        # at module scope, to mirror ingress/app.py's lazy factory import.
        if blob_store is not None:
            self._blobs = blob_store
        else:
            from blastbox.host.blobs.factory import build_blob_store_from_env

            # Task 9: LocalBlobStore derives its default blob_root FROM job_root (a sibling
            # `blobs` dir), so the factory must see the job_root THIS dispatcher actually
            # uses, not just the raw env var -- else a caller that passes an explicit
            # `job_root=` (differing from BLASTBOX_JOB_ROOT) would get a local store rooted
            # at the wrong directory, and get_sample() would raise "not present" for a
            # sample this same process's ingress just put_sample'd. Mirrors ingress/app.py's
            # build_app fix for the identical mismatch.
            self._blobs = build_blob_store_from_env(
                {**os.environ, "BLASTBOX_JOB_ROOT": str(self._job_root)}
            )
        # How long a job that just failed to fetch is deferred (claimable_after) before it's eligible
        # again -- long enough that THIS worker doesn't immediately re-claim and spin on a sample its
        # own connectivity can't reach (see the release branch in _process).
        self._blob_retry_backoff_s = max(0.0, float(blob_retry_backoff_s))
        # Jobs this pool refused on placement: excluded from its claims (see Dispatcher).
        self._placement_refused = PlacementRefusedSet()
        # (job_id, claim_id) -> the node id a node-fenced job was admitted under at claim
        # (`local_placement_check`); its receipt signs it as node_id. Absent = no node_id.
        self._placement_node_ids: dict[tuple[str, str | None], str] = {}
        # Bounded inline retry policy for a result upload (Finding D1) -- see the
        # module-level constants for why this is bounded and has no "retry later"
        # fallback: put_output_max_attempts tries, put_output_retry_backoff_s apart.
        self._put_output_max_attempts = max(1, int(put_output_max_attempts))
        self._put_output_retry_backoff_s = max(0.0, float(put_output_retry_backoff_s))
        # Reap result blobs alongside the on-disk dir; delete_job is scoped to
        # results/<job_id> only, so shared samples/<sha256> blobs are never touched.
        self._retention = JobRetentionSweeper(self._job_root, blob_store=self._blobs)
        self._stop = threading.Event()

    def _engine_default_policy(self, engine: str | None) -> str:
        """The engine's DEFAULT net_policy name, mirroring the cold path's ``engine.net_policy``. An
        explicit ``engine_net_policy`` ctor value wins; otherwise it's derived PER JOB from
        ``BLASTBOX_ENGINE_<engine>_NETPOLICY`` (so an unscoped dispatcher resolves each job's engine),
        defaulting to ``"none"`` (the fail-closed no-egress default) — never silently skipped."""
        if self._engine_net_policy is not None:
            return self._engine_net_policy
        name = (engine or "").upper().replace("-", "_")
        if not name:
            return "none"
        raw = os.environ.get(f"BLASTBOX_ENGINE_{name}_NETPOLICY")
        return raw.strip().lower() if raw and raw.strip() else "none"

    def _claim_is_still_ours(self, job: Job) -> bool:
        """Whether we still own the claim: the stored job is RUNNING with OUR claim_id. A best-effort
        TOCTOU narrowing for the metadata write (the store CAS fences the status update; this fences
        the unfenceable filesystem write so a reclaimed job's new owner isn't clobbered). A store read
        error is treated as "not ours" — fail closed, don't write."""
        try:
            cur = self._store.get(job.job_id)
        except Exception:  # noqa: BLE001 — a transient store error → don't risk a clobbering write
            return False
        return cur is not None and cur.status == JobStatus.RUNNING and cur.claim_id == job.claim_id

    def _job_dir(self, job: Job) -> Path:
        # The ingress canonical layout is <job_root>/<id>/{input,output}/ (job.result_dir points at
        # the OUTPUT subdir, NOT this parent — don't derive paths from it). Everything hangs off here.
        return self._job_root / job.job_id

    def _input_path(self, job: Job) -> Path:
        # ingress spools the sample to <job_root>/<id>/input/<filename>. Path(...).name strips any
        # directory components a non-ingress producer left in `filename`, so the join (and the
        # finally-block unlink) can never escape the job's own input/ dir.
        return self._job_dir(job) / "input" / Path(job.filename).name

    def _purge_job_dir(self, job: Job) -> None:
        """Remove this job's entire dir (input AND output) from THIS worker's disk.

        SECURITY INVARIANT, not housekeeping: a worker is a malware-analysis node,
        frequently spare hardware that is not a hardened sample repository. Nothing
        may survive a terminal state (or a release of this worker's claim on the
        job), and there is deliberately no setting that disables this. Best-effort
        by design — a purge failure must never mask the job's real outcome — but it
        IS logged loudly, never silently swallowed, so an operator can see a worker
        that is failing to clean up after itself.

        Containment mirrors JobRetentionSweeper._safe_rmtree (jobs/retention.py):
        resolve first, then refuse anything that doesn't land strictly under
        ``job_root`` (guards a job_id/path with traversal components).
        """
        # Delegates to the shared implementation so this invariant cannot drift between the
        # two dispatchers -- it already had, and the file-handshake path leaked forever (#84).
        purge_job_dir(self._job_root, job.job_id, logger)

    def _expiry(self, finished_at: float) -> float | None:
        return finished_at + self._retention_s if self._retention_s > 0 else None

    def _bounded_summary(self, summary: dict | None) -> dict | None:
        """Cap an untrusted VM summary so it can't balloon the store / every status response. Returns
        a small marker if it's unserializable or exceeds ``max_summary_bytes``."""
        if summary is None:
            return None
        try:
            n = len(json.dumps(summary))
        except (TypeError, ValueError):
            return {"error": "unserializable_summary"}
        if n > self._max_summary_bytes:
            return {"error": "summary_too_large", "summary_bytes": n}
        return summary

    def _ensure_metadata(self, job: Job, summary: dict | None) -> bool:
        """Write+publish ``<output>/metadata.json`` from the summary, atomically and CONFINED
        (atomic_write_confined: a random O_EXCL|O_NOFOLLOW temp under the output dir fd, then renameat
        — a prior untrusted attempt's planted symlink in output/ can't redirect the host write, and a
        planted metadata.json symlink at the destination is clobbered, not followed). Returns whether
        it succeeded; the caller writes metadata BEFORE the DONE CAS and FAILs the job if this returns
        False, so DONE is never observable without the file. (A VM job is never requeued mid-validate
        — orphan recovery FAILs it and the cold requeue skips worker_runtime="warm" — so there's no
        concurrent owner whose metadata could race/overwrite this one.)

        SECURITY: force ``artifacts: []`` — the ingress treats metadata.json's artifact list as
        host-trust-gate-validated and serves files off it; a VM summary's (guest-influenced) artifact
        list never went through the gate, so it must never make unsealed output downloadable."""
        out = self._job_dir(job) / "output"
        try:
            out.mkdir(parents=True, exist_ok=True)
            # Remote path: the transport already sealed + wrote a trustworthy metadata.json (with the
            # real artifact list) into output/. Preserve it rather than overwriting with artifacts:[].
            if self._trust_output_metadata and (out / "metadata.json").is_file():
                return True
            data = json.dumps({**(summary or {}), "artifacts": []}).encode()
            atomic_write_confined(out, "metadata.json", data, mode=0o644)
            return True
        except OSError:
            logger.warning("vm_dispatch: could not write metadata.json for %s", job.job_id,
                           exc_info=True)
            return False

    def _validate_with_heartbeat(self, job: Job, in_path: Path) -> tuple[dict | None, bool]:
        """Run ``validate()`` while a daemon thread refreshes the job's ``started_at`` every
        ``heartbeat_s``. A VM validation can legitimately outrun a peer's warm-recovery cutoff
        (``worker_timeout_s + grace``); without the heartbeat that sweep would FAIL the still-running
        job as abandoned and delete its input before our terminal CAS. The refresh is CAS-fenced on
        our claim, so it no-ops harmlessly if the job was reclaimed.

        Bounded by ``validate_timeout_s``: validate() runs in a daemon thread; if it hangs (dead agent
        / stuck network read) past the deadline we raise TimeoutError (→ the job FAILs) and stop
        beating, freeing this claim thread. The hung daemon thread is abandoned (Python can't kill a
        thread) — the engine's validate() should also use its own socket timeouts."""
        beat = threading.Event()

        def _pump() -> None:
            while not beat.wait(self._heartbeat_s):
                try:
                    self._store.update_if_status(job.job_id, JobStatus.RUNNING,
                                                 expect_claim_id=job.claim_id, started_at=time.time())
                except Exception:  # noqa: BLE001 — a transient store error must NOT kill the heartbeat:
                    # if started_at stops refreshing, the orphan sweep would fail this still-running
                    # job and delete its input. Log and keep beating; the next tick retries.
                    logger.warning("vm_dispatch: heartbeat store update failed for %s (will retry)",
                                   job.job_id, exc_info=True)

        result: dict[str, object] = {}
        # run the sanitizer whenever it exists (even with empty job.params) so operator default_params
        # still reach the worker, matching the cold/file-warm paths.
        params = self._sanitize(dict(job.params)) if self._sanitize else None

        def _run() -> None:
            try:
                kw: dict[str, object] = {}
                if self._validate_takes_params:
                    kw["params"] = params
                if self._validate_takes_input_sha:
                    kw["input_sha256"] = job.input_sha256   # authoritative ingress SHA for the trust gate
                if self._validate_takes_owns:
                    kw["owns"] = lambda: self._claim_is_still_ours(job)   # fence the metadata write
                result["v"] = self._validate(in_path, **kw)  # type: ignore[call-arg]
            except BaseException as exc:  # noqa: BLE001 — surfaced to the caller below
                result["e"] = exc

        hb = threading.Thread(target=_pump, name=f"vmhb-{job.job_id[:8]}", daemon=True)
        vt = threading.Thread(target=_run, name=f"vmval-{job.job_id[:8]}", daemon=True)
        hb.start()
        vt.start()
        try:
            vt.join(timeout=self._validate_timeout_s)
            if vt.is_alive():
                raise TimeoutError(f"validate() exceeded {self._validate_timeout_s:.0f}s "
                                   "(hung VM agent?)")
            if "e" in result:
                exc = result["e"]
                # _run captures BaseException so a validate() that raises SystemExit/GeneratorExit
                # (e.g. a sample-triggered sys.exit in the engine) can't silently kill the daemon
                # thread. But _process/_worker_loop only catch Exception, so re-raising a bare
                # BaseException would skip the FAILED write and leave the job RUNNING until orphan
                # recovery. Normalize a non-Exception BaseException into a RuntimeError so the
                # documented raising→FAILED path runs. (KeyboardInterrupt isn't delivered to this
                # daemon thread by the signal machinery, so there's no interactive shutdown to lose.)
                if isinstance(exc, Exception):
                    raise exc
                raise RuntimeError(f"validate() raised {type(exc).__name__}: {exc}")  # type: ignore[union-attr]
            return result["v"]  # type: ignore[return-value]
        finally:
            beat.set()
            hb.join(timeout=2)

    def _claim_next_job(self) -> "Job | None":
        """One engine/tier-scoped claim, excluding jobs this pool refused on placement."""
        kw: dict[str, Any] = {"claimant_tier": self._worker_tier, "engine": self._engine}
        self._placement_refused.prune(self._store)
        placed_away = self._placement_refused.ids()
        if placed_away and "exclude" in inspect.signature(self._store.claim_next).parameters:
            kw["exclude"] = placed_away
        return self._store.claim_next(**kw)

    def _claim_is_ours(self, job: Job) -> bool:
        """True if we should run this claimed job. ``claim_next(engine=)`` already filters at the
        store, so this is a DEFENSIVE fallback: if a store ignored the filter and handed us another
        engine's job, requeue it (CAS back to QUEUED, claim cleared) and return ``False`` so the
        right dispatcher picks it up. ``engine=None`` = any engine (no scoping)."""
        if self._engine is not None and job.engine != self._engine:
            self._store.update_if_status(job.job_id, JobStatus.RUNNING,
                                         expect_claim_id=job.claim_id,
                                         status=JobStatus.QUEUED, claim_id=None,
                                         started_at=None)
            return False
        # PLACEMENT: the same rule as `Dispatcher._dispatch_claimed_job` -- this pool claims
        # from the store directly too, so it is a hand-over the ingress never sees. Before
        # `_process`, so before the input is materialised. Deferred, so the store offers it to
        # a peer instead of straight back to us.
        why, placed_node_id = local_placement_check(job)
        if why is None:
            if placed_node_id is not None:
                # Admitted under this id by the job's `nodes` fence: its receipt signs it.
                self._placement_node_ids[(job.job_id, job.claim_id)] = placed_node_id
            return True
        logger.info("vm_dispatch: job_id=%s not run here: %s", job.job_id, why)
        self._placement_refused.add(job.job_id)
        self._store.update_if_status(job.job_id, JobStatus.RUNNING, expect_claim_id=job.claim_id,
                                     status=JobStatus.QUEUED, claim_id=None, started_at=None,
                                     claimable_after=time.time() + max(
                                         2.0, self._blob_retry_backoff_s))
        return False

    def _effective_personality(self, job: Job, *, assume_sealed: bool = False):
        """The personality this pool would actually run the job under.

        Mirrors the effective-policy computation in :meth:`_process` (fixed → override →
        engine default → "none"). A VM pool's egress is FIXED at spawn, so when
        ``fixed_net_policy`` is declared that is what the job really gets — and it is
        what the credentials grant must be judged against.
        """
        from blastbox.host.netpolicy import resolve_net_policy

        # MIRROR `_process` EXACTLY, including the case-folding it does and the order it
        # uses. The previous version put `fixed` FIRST and never normalised case, so with
        # fixed_net_policy='VPN' the gate judged tier 'vpn' while _process's effective
        # policy was 'none' — and a certificate lacking a 'vpn' tier then RELEASED that
        # job forever instead of letting _process FAIL it terminally.
        effective = (job.net_policy
                     or self._engine_default_policy(job.engine)
                     or "none").strip().lower()
        fixed = (self._fixed_net_policy or "").strip().lower()
        if self._fixed_net_policy is None:
            # AN UNDECLARED POOL IS NOT A SEALED ONE. `_process`'s own comment says a
            # libvirt VM with egress_policy=None "is left on the (unrestricted) libvirt
            # network, NOT --network=none", which is exactly why it refuses to assume
            # 'none' for the policy check. The gate must not assume it either: resolving
            # to 'none' put the tier in UNGOVERNED_TIERS, so tier AND credentials were
            # skipped and only the engine name was ever checked — on the aws/static/
            # cascade pools this control exists for.
            return type("_P", (), {"exit_driver": "none" if assume_sealed else _UNDECLARED})()
        name = fixed or effective
        # RESOLVE_NET_POLICY NEVER RAISES, and the first version of this leaned on an
        # `except Exception` fallback that was therefore DEAD CODE with a comment
        # claiming the opposite. Its documented behaviour is "an unknown name at any step
        # collapses to `none` rather than erroring" — and `none` is in UNGOVERNED_TIERS,
        # so EVERY personality this dispatcher saw was judged sealed: the tier check and
        # the credentials check were both skipped and only the engine name was validated.
        # A pool with no `fixed_net_policy` (the documented opt-out, which leaves a
        # libvirt VM on the UNRESTRICTED network by this file's own comment) ran every
        # job with full egress on a node the CA granted no egress tier at all.
        #
        # So: resolve against the registry, and if the name did not RESOLVE to itself,
        # judge on the name. A tier this dispatcher cannot identify is not a sealed tier.
        registry = self._net_policy_registry()
        resolved = resolve_net_policy(job_net_policy=name, engine_default="none",
                                      registry=registry, allow_override=True)
        if name not in ("none", "drop", "") and resolved.name != name:
            return type("_P", (), {"exit_driver": str(name).strip().lower()})()
        return resolved

    def _net_policy_registry(self):
        """The declared personalities, parsed ONCE.

        `Dispatcher` parses this in __init__; re-parsing per job scanned os.environ every
        time and, worse, re-emitted `parse_personalities`' stderr warning for each
        malformed declaration — one identical line per claimed job, burying the very
        signal that would have told the operator about the typo.
        """
        from blastbox.host.netpolicy import parse_personalities

        if getattr(self, "_net_policies_cached", None) is None:
            self._net_policies_cached = parse_personalities(os.environ)
        return self._net_policies_cached

    def _process(self, job: Job) -> None:
        # MAY THIS NODE RUN THIS AT ALL? Grants decide; claims never widen.
        #
        # THIS CLASS HAD NO GRANTS CHECK OF ANY KIND, and it is the one that most needed
        # one: cli.py routes every network-style pool (aws, static, cascade) here and
        # returns before `Dispatcher` is ever constructed, so the REMOTE workers the
        # federation design exists to constrain were the ones running entirely
        # ungoverned. An operator could set BLASTBOX_NODE_CERT on such a node, see no
        # refusals, and conclude the gate was working — the absence of enforcement is
        # indistinguishable from "nothing was refused".
        #
        # RELEASED, NOT FAILED (CAS back to QUEUED, claim cleared): this node not being
        # permitted to run a job says nothing about whether a peer is, and it cannot see
        # the fleet.
        #
        # AND NOT PURGED. The net_policy branch below purges because it is TERMINAL —
        # nothing will ever need those bytes again. This path is a RELEASE, and with no
        # blob store configured (`job.input_sha256 is None`) the peer cannot
        # re-materialise the sample, so deleting it makes that peer FAIL the job: the one
        # contract this gate makes, turned into its opposite.
        personality = self._effective_personality(job)
        # BEFORE refuse(), NOT AFTER. The first version asked refuse() first and only
        # substituted this message `if why is None` — but `_UNDECLARED` is not in
        # UNGOVERNED_TIERS, so refuse() always rejected it as an ungranted tier and the
        # nicer message was unreachable dead code. What an operator actually saw was
        # `netpolicy tier '\x00undeclared' is not granted`: a sentinel with a NUL byte in
        # it, which is worse than the message it replaced. Three reviewer families found
        # it independently.
        if personality.exit_driver is _UNDECLARED:
            if self._grants_gate.grants() is _no_gate():
                personality = self._effective_personality(job, assume_sealed=True)
                why = self._grants_gate.refuse(engine=job.engine, personality=personality)
            else:
                why = ("this pool declares no fixed_net_policy, so this node cannot know "
                       "what egress its VMs actually have and cannot check it against the "
                       "certificate's tier or credentials grants — not even a certificate "
                       "granting every tier helps, because the question is what this pool "
                       "DOES, not what the node is allowed to do. Declare "
                       "fixed_net_policy (the pool's provisioned egress), or run this "
                       "pool ungated.")
        else:
            why = self._grants_gate.refuse(engine=job.engine, personality=personality)
        if why is not None:
            # DEFERRED AND THROTTLED. `_worker_loop` only backs off when `claim_next`
            # returns None, so a refusal that simply returned re-claimed THE SAME JOB
            # immediately: measured at 3070 full claim/CAS/warn cycles in 0.3s against an
            # in-memory store, and against Postgres that is two round-trips per cycle
            # from every worker in the pool, for as long as the certificate is lapsed —
            # degrading the very peers the refusal is releasing the work to. That is
            # worse than the flat-5s version the cold path already rejected as
            # insufficient. `claimable_after` is the same mechanism the blob-retry path
            # uses a few hundred lines below.
            with self._grants_defer_lock:
                n = self._grants_defer_n.get(job.job_id, 0) + 1
                self._grants_defer_n[job.job_id] = n
                if len(self._grants_defer_n) > 4096:
                    for stale, _v in sorted(self._grants_defer_n.items(),
                                            key=lambda kv: kv[1])[:1024]:
                        if stale != job.job_id:
                            self._grants_defer_n.pop(stale, None)
            delay = min(300.0, 2.0 * (2 ** min(n - 1, 8)))
            if n & (n - 1) == 0:          # powers of two only
                logger.warning("vm_dispatch: node grants refuse job %s (%s) — releasing "
                               "to the fleet (attempt %d, next eligible in %.0fs)",
                               job.job_id, why, n, delay)
            self._store.update_if_status(
                job.job_id, JobStatus.RUNNING, expect_claim_id=job.claim_id,
                status=JobStatus.QUEUED, claim_id=None, started_at=None,
                claimable_after=time.time() + delay)
            return

        # Fail closed on an EFFECTIVE net_policy this warm tier can't honor — BEFORE detonation. A
        # warm VM's egress is FIXED at spawn and can't be re-steered per job like the cold container
        # path. Enforcement is OPT-IN via fixed_net_policy (the egress this pool is PROVISIONED with):
        # we must NOT assume an undeclared pool is "none"/no-network, because a libvirt VM with
        # egress_policy=None is left on the (unrestricted) libvirt network, NOT --network=none — so
        # defaulting to "none" would falsely pass no-egress jobs onto a networked VM. When declared,
        # the effective policy (override → engine default → "none", mirroring resolve_net_policy) must
        # EQUAL it; "none"/"drop" (=--network=none) are enforced like any other, no skipping.
        if self._fixed_net_policy is not None:
            effective_policy = (job.net_policy or self._engine_default_policy(job.engine)
                                or "none").strip().lower()
            fixed_policy = self._fixed_net_policy.strip().lower()
        else:
            effective_policy = fixed_policy = ""  # enforcement opt-out: operator owns routing
        if effective_policy != fixed_policy:
            kind = "override" if job.net_policy else "engine-default"
            finished = time.time()
            self._store.update_if_status(
                    job.job_id, JobStatus.RUNNING, expect_claim_id=job.claim_id,
                    status=JobStatus.FAILED, finished_at=finished,
                    error=f"net_policy {effective_policy!r} ({kind}) not honored by {self._worker_tier} "
                          f"tier (fixed egress {fixed_policy!r})",
                    expires_at=self._expiry(finished))
            # Purge unconditionally, regardless of whether the FAILED CAS above won: this worker's
            # involvement with the job ends here either way. If the CAS won, this is a terminal
            # write and the purge invariant applies unconditionally (not just a bare input unlink) --
            # nothing may survive on this worker's disk, even if _process is ever reordered so this
            # check runs after materialisation/validation and output/ has content too. If the CAS
            # LOST, a peer reclaimed the job between our claim_next() and this check, so leaving the
            # spooled input here would just be orphaned malware bytes on spare hardware that no peer
            # (on another host) could ever read -- the blob store always re-materialises the sample
            # for whoever owns the job now. Mirrors the reclaim-before-validate purge just below.
            self._purge_job_dir(job)
            logger.warning("vm_dispatch: rejecting job %s — net_policy %r (%s) != fixed egress %r on %s",
                           job.job_id, effective_policy, kind, fixed_policy, self._worker_tier)
            return
        # Mark the in-flight job as a warm worker BEFORE the (possibly long) validate, so a peer's
        # requeue_orphaned_jobs sweep — which treats a RUNNING job with worker_runtime != "warm" as a
        # dead COLD Docker job and requeues it — doesn't re-detonate it under us. The CAS is also our
        # OWNERSHIP fence: if it returns False the job was reclaimed since we claimed it, so STOP here
        # (don't validate someone else's job / write output another owner now controls).
        if not self._store.update_if_status(job.job_id, JobStatus.RUNNING, expect_claim_id=job.claim_id,
                                            worker_runtime="warm", worker_tier=self._worker_tier):
            logger.info("vm_dispatch: job %s reclaimed before validate; skipping", job.job_id)
            # Purge unconditionally (Task 9): this worker's involvement with the job ends here, and
            # the blob store (real in every mode, not just S3) can always re-materialise the sample
            # for whichever node now owns it. We no longer leave the input "for the new owner" — in a
            # real fleet the new owner is on ANOTHER host, so leftovers here are just orphaned malware
            # bytes on spare hardware, not something a peer could ever read.
            self._purge_job_dir(job)
            return
        in_path = self._input_path(job)
        # Set only if this attempt's result upload exhausts its retries: the local tree is then the
        # ONLY copy of a host-sealed result and must survive the terminal purge. A LOCAL, not an
        # attribute -- _process runs concurrently for different jobs.
        pending_upload = False
        owned = False
        terminal_status: JobStatus | None = None   # the terminal state THIS attempt CAS-won (for metrics)
        # The `finally` purge is UNCONDITIONAL for every terminal state and every lost/released claim
        # (the security invariant: this worker is spare hardware that must not accumulate malware, and
        # the blob store always re-materialises the sample for whoever owns the job now). There is no
        # exception for a put_output failure: Finding D1 removed the earlier "leave it RUNNING for the
        # sweeper" branch (preserve_result_for_retry) because nothing ever consumes a job left that
        # way -- see the upload block below, which retries inline (bounded) and, on exhaustion, FAILs
        # the job so this purge runs like every other terminal path.
        t0 = time.monotonic()   # for the job-duration metric (parity with the cold dispatcher)
        try:
            if not in_path.exists():
                # Materialise on demand. In local mode this re-raises (there is no
                # second copy); in S3 mode it fetches and hash-verifies.
                #
                # A fetch failure RELEASES the claim instead of failing the job: the
                # object store being unreachable says something about this worker's
                # connectivity, not about the sample. Failing here would permanently
                # discard work because one node's link was down.
                if job.input_sha256 is None:
                    # No content key to fetch by -- there's nothing a blob store could
                    # materialise. Same terminal shape as before this feature existed.
                    raise FileNotFoundError(f"spooled input missing: {in_path}")
                try:
                    self._blobs.get_sample(job.input_sha256, in_path)
                except BlobFetchError:
                    attempts = job.materialise_attempts + 1
                    if attempts >= MAX_MATERIALISE_ATTEMPTS:
                        # Bounded out: this isn't a transient connectivity blip anymore --
                        # `attempts` failed materialisations in a row means the sample itself
                        # is gone (deleted / never written), and no amount of releasing will
                        # ever fetch it. FAIL terminally instead of releasing again, so the
                        # job stops looping release -> reclaim -> release forever.
                        logger.warning(
                            "vm_dispatch: job %s could not materialise its sample after "
                            "%d attempts; failing", job.job_id, attempts,
                        )
                        finished = time.time()
                        owned = self._store.update_if_status(
                            job.job_id,
                            JobStatus.RUNNING,
                            expect_claim_id=job.claim_id,
                            status=JobStatus.FAILED,
                            finished_at=finished,
                            error=f"sample could not be materialised after {attempts} attempts",
                            materialise_attempts=attempts,
                            expires_at=self._expiry(finished),
                        )
                        terminal_status = JobStatus.FAILED
                        return
                    logger.warning(
                        "vm_dispatch: job %s could not materialise its sample; "
                        "releasing the claim for another node", job.job_id,
                    )
                    # RUNNING -> QUEUED, CAS'd on (status, claim_id) so a stale owner
                    # can't clobber a job that was already RECLAIMED. claim_id is
                    # cleared so the next claim_next() stamps a fresh token.
                    #
                    # claimable_after backs the job off briefly: without it THIS worker
                    # is free to instantly re-claim the job it just failed to fetch and
                    # spin on it. created_at is deliberately untouched, so public
                    # ordering and max_queued_age still see the real submission time.
                    #
                    # materialise_attempts is persisted incremented so the counter survives
                    # the release -- it's a durable Job field (not an in-memory counter)
                    # precisely so a DIFFERENT node reclaiming this job on the next attempt
                    # still sees how many times materialisation has already failed.
                    self._store.update_if_status(
                        job.job_id,
                        JobStatus.RUNNING,
                        expect_claim_id=job.claim_id,
                        status=JobStatus.QUEUED,
                        claim_id=None,
                        claimable_after=time.time() + self._blob_retry_backoff_s,
                        materialise_attempts=attempts,
                    )
                    # Releasing the claim relinquishes THIS worker's involvement with the job; the
                    # unconditional `finally` purge (below) destroys whatever it holds (nothing should
                    # have materialised on a failed fetch, but the invariant never assumes).
                    return
                else:
                    # Finding E3: a successful fetch means this attempt's failure streak is
                    # over -- reset the counter so only CONSECUTIVE fetch failures accumulate
                    # toward MAX_MATERIALISE_ATTEMPTS, matching its "permanently missing"
                    # intent. Persisted (not just the in-memory `job`) so a LATER release/
                    # reclaim cycle (e.g. after a NoWarmSlot/WorkerBusy requeue purges this
                    # job dir and it must re-fetch) doesn't inherit an earlier, unrelated
                    # failure streak.
                    if job.materialise_attempts:
                        self._store.update_if_status(
                            job.job_id,
                            JobStatus.RUNNING,
                            expect_claim_id=job.claim_id,
                            materialise_attempts=0,
                        )
            # Execution receipt: hash the exact file this worker hands the VM transport (not the
            # row's input_sha256, which other parties can write), and time the run on our clock.
            receipt_input_sha256 = self._receipt_input_sha256(job, in_path)
            started_at_ms = _attest.now_ms()
            summary, ok = self._validate_with_heartbeat(job, in_path)
            finished_at_ms = _attest.now_ms()
            observation = None if receipt_input_sha256 is None else _attest.RunObservation(
                job_id=job.job_id, engine=job.engine, input_sha256=receipt_input_sha256,
                worker_runtime="warm", worker_tier=self._worker_tier,
                # OMITTED on every VM/remote tier. fixed_net_policy is the pool's DECLARED egress
                # (build_remote_vm_dispatcher takes it from the engine spec); the check above only
                # proves the job asked for the same name. Nothing here enforces it -- on the
                # network-endpoint tiers the most there is is BLASTBOX_NET_EGRESS=0 in the untrusted
                # remote worker's env, and Lambda with default egress, a static endpoint on an open
                # network or a permissive EC2 security group all run with internet regardless. A
                # receipt signs only a posture its signer enforced itself.
                net_policy_effective=None, net_exit=None,
                node_id=self._placement_node_ids.get((job.job_id, job.claim_id)),
                started_at_ms=started_at_ms, finished_at_ms=finished_at_ms)
            summary = self._bounded_summary(summary)   # cap untrusted summary before store/metadata
            err: str | None = None
            sealed_env: Any = None
            if ok and self._trust_output_metadata:
                # Remote path: the transport returns the FULL sealed metadata dict. Persist a COMPACT
                # result_summary (like the cold dispatcher) so list/status responses don't carry the
                # whole payload/artifacts (up to 256 KiB/job) -- the full envelope stays in metadata.json
                # for /metadata. Parse the envelope ONCE here and reuse it for page-hash indexing.
                sealed_env = self._sealed_envelope(job)
                if sealed_env is not None:
                    from blastbox.host.dispatch import _build_result_summary
                    summary = _build_result_summary(sealed_env)
            if not ok and isinstance(summary, dict):
                # a failing validate carries a coarse sanitized reason (remote transport/trust/engine)
                # so the FAILED job has an actionable error instead of a bare None.
                _e = summary.get("error")
                if isinstance(_e, str):
                    err = _e
            # Host trust gate on the extracted output BEFORE DONE: verify engine + input SHA, re-seal
            # artifact hashes from disk, enforce caps. A compromised/stale remote agent can't get a
            # wrong-input or unsealed result marked DONE.
            if ok and self._output_validator is not None:
                try:
                    self._output_validator(job, self._job_dir(job) / "output")
                except Exception as exc:  # noqa: BLE001 -- trust failure => FAIL, don't mark DONE
                    ok, err = False, f"output trust validation failed: {exc}"
                    logger.warning("vm_dispatch: job %s failed trust gate: %s", job.job_id, exc)
            # Publish metadata.json BEFORE the DONE CAS so DONE never implies a 404 on /metadata,
            # /artifacts, /result. If the write fails, FAIL the job (recoverable) rather than mark it
            # DONE-without-metadata. But re-check OWNERSHIP first: if a long validation outlived its
            # claim and a peer reclaimed+completed the job, the terminal CAS below would no-op — yet
            # the metadata WRITE is a filesystem op the CAS can't fence, so a stale owner could clobber
            # the new owner's metadata.json (served for the now-DONE job). If we no longer own the
            # claim, bail before writing — don't touch a job another dispatcher controls.
            if ok and not self._claim_is_still_ours(job):
                logger.info("vm_dispatch: job %s reclaimed during validate; not publishing metadata "
                            "or CAS (peer owns it now)", job.job_id)
                # The unconditional `finally` purge (below) destroys this worker's dir: the blob
                # store can always re-materialise this job's sample for its new owner, so there's no
                # reason to leave bytes behind on this worker's disk.
                return
            if ok and not self._ensure_metadata(job, summary):
                ok, err = False, "metadata_write_failed"
            # Upload the sealed output BEFORE the terminal CAS below -- and long before the
            # `finally` purge, which is about to delete it. Unlike a get_sample fetch failure
            # (which releases the claim because the WORK hasn't happened yet), a put_output
            # failure is the mirror image: the expensive detonation already ran and its result
            # is sitting right here. Retry is out of scope, so don't record a FAILED outcome and
            # don't let the purge erase it -- skip the terminal CAS entirely and return. The
            # store's status field is untouched (still RUNNING from the warm-stamp CAS earlier in
            # this method), `owned` stays False, so `finally` does not purge, and the reclaim
            # sweeper (or a peer) picks the job up for another attempt instead of the result being
            # silently discarded.
            #
            # But put_output writes to a deterministic per-job key (results/<job_id>/...) as a
            # per-file overwrite/union -- it is NOT a claim-fenced atomic swap the way the store's
            # CAS is. If our claim was reclaimed since the `_claim_is_still_ours` check above (e.g.
            # during `_ensure_metadata`'s filesystem I/O), and a peer has since re-detonated,
            # uploaded its OWN result, and CAS-committed DONE, this worker's write would land
            # stale/divergent bytes over the peer's already-correct, already-DONE result --
            # detonation is not guaranteed deterministic run-to-run, so this is a real corruption,
            # not a harmless redundant rewrite. Re-checking ownership IMMEDIATELY before the call
            # narrows that window to the same width the rest of this file already accepts for its
            # store operations (the same TOCTOU `_claim_is_still_ours` above narrows for the
            # metadata write) -- it does NOT fully close it: there is no store-level compare-and-
            # swap on the uploaded object itself (S3 offers no such primitive), so a reclaim landing
            # AFTER this check but DURING the upload call is still possible and is not fenced here.
            # Accepted residual with a documented closure path: design doc "Known limitations"
            # (Finding C2) — a claim-scoped result key or object-level conditional write.
            if ok and not self._claim_is_still_ours(job):
                logger.info("vm_dispatch: job %s reclaimed before upload; skipping put_output "
                            "(peer owns it now)", job.job_id)
                # Same reasoning as the other lost-claim returns in this method: our local copy
                # is a stale attempt now, the peer's own upload is the correct result, and the
                # blob store can always re-materialise the sample if this job needs to run again
                # -- nothing may survive on this worker's disk once we're no longer the owner. The
                # unconditional `finally` purge (below) handles it.
                return
            if ok:
                # The receipt goes INTO the sealed tree immediately before it ships (see
                # Dispatcher._upload_output): same put_output, same results prefix.
                sealed = self._seal_receipt(job, self._job_dir(job) / "output", observation)
                # Not sealed = what is at attestation.json lacks its cleared marker (our receipt
                # without it, a tombstone without it, or nothing written at all, so a
                # worker-planted file may still be there): refuse the upload -- put_output is
                # never called -- taking the ordinary failure path below (FAILED, retained for
                # the pending-upload sweep).
                upload_exc: Exception | None = RuntimeError(
                    f"{_attest.SEAL_INCOMPLETE_REASON} at {_attest.RECEIPT_NAME}; nothing was "
                    f"uploaded") if not sealed else upload_output_with_retry(
                    self._blobs, job.job_id, self._job_dir(job) / "output",
                    attempts=self._put_output_max_attempts,
                    backoff_s=self._put_output_retry_backoff_s,
                )
                if upload_exc is not None:
                    # Finding D1 still holds: never leave the job RUNNING "for the sweeper", so it
                    # is FAILED by the terminal write below. What changed is the TREE. D1 also
                    # DISCARDED the result, and that was right at the time -- a retained tree had
                    # no consumer, so it was unreachable bytes (the API serves results from the
                    # blob store alone) that nothing would ever upload. retry_pending_uploads is
                    # that consumer now, so the tree is a PENDING UPLOAD and skipping the purge is
                    # what lets a host-sealed, unreproducible result survive an object-store
                    # outage instead of being destroyed by one. The container Dispatcher already
                    # behaved this way, so leaving this path discarding meant the same outage lost
                    # the result or not depending purely on which dispatcher happened to claim the
                    # job from the shared queue (#85 review).
                    pending_upload = True
                    # BEFORE the terminal write, matching the container dispatcher: a crash
                    # between committing FAILED and recording the marker leaves the only copy of
                    # a sealed result looking like ordinary scratch. The marker carries our claim,
                    # so the finally can withdraw it if this attempt turns out not to own the job.
                    mark_pending_upload(self._job_root, job.job_id, logger, job.claim_id)
                    if sealed:
                        logger.error(
                            "vm_dispatch: result upload failed for %s after %d attempt(s) (%s); "
                            "failing the job and RETAINING its output for the pending-upload "
                            "sweep", job.job_id, self._put_output_max_attempts, upload_exc,
                        )
                        err = (f"result upload failed after {self._put_output_max_attempts} "
                               f"attempts; {RESULT_RETAINED_MARKER}")
                    else:
                        logger.error(
                            "vm_dispatch: result for %s NOT uploaded: %s (see the attestation "
                            "error above); failing the job and RETAINING its output for the "
                            "pending-upload sweep", job.job_id, upload_exc,
                        )
                        err = (f"result not uploaded: {_attest.SEAL_INCOMPLETE_REASON}; "
                               f"{RESULT_RETAINED_MARKER}")
                    ok = False
                    # Finding S1: a partial result may already be sitting under
                    # results/<job_id> (some of put_output's per-file writes may have landed
                    # before a later one failed). This attempt marks the job FAILED (never
                    # DONE), so it will never be served (open_output is DONE-gated) -- and
                    # with the default job_retention_s=0, expires_at is None, so the
                    # retention sweeper skips it forever (retention.py: `if job.expires_at
                    # is None ... continue`). Without reaping here, that partial blob is
                    # orphaned permanently, recoverable only by an explicit DELETE.
                    # delete_job is results-scoped + idempotent. Best-effort: a reap
                    # failure must not mask the real upload failure / FAILED outcome this
                    # method is already reporting.
                    #
                    # Claim-fenced (ultrareview bug_001): the `_claim_is_still_ours`
                    # check above ran BEFORE the retry loop -- if a peer requeued +
                    # re-ran + CAS-committed DONE during the backoff window, its upload
                    # landed at this same results/<job_id> prefix, and an unconditional
                    # delete would wipe the peer's authoritative result while the job
                    # store says DONE (every result route then 404s, unrepairably). On
                    # a lost claim the prefix isn't ours to reap -- skip; the bounded
                    # partial-blob leak in the no-peer-upload case is the smaller cost.
                    if self._claim_is_still_ours(job):
                        try:
                            self._blobs.delete_job(job.job_id)
                        except Exception as reap_exc:  # noqa: BLE001
                            logger.warning(
                                "vm_dispatch: failed to reap partial result blob for job %s "
                                "after upload exhaustion: %s", job.job_id, reap_exc,
                            )
                    else:
                        logger.info(
                            "vm_dispatch: job %s: skipping partial-blob reap on upload "
                            "exhaustion; claim lost -- results/<job_id> belongs to a peer now",
                            job.job_id,
                        )
            finished = time.time()
            # CAS on (status, claim_id) so a stale owner can't clobber a job that was reclaimed
            # (RUNNING->QUEUED->RUNNING under another dispatcher). The return value is OUR ownership.
            intended = JobStatus.DONE if ok else JobStatus.FAILED
            owned = self._store.update_if_status(
                job.job_id, JobStatus.RUNNING, expect_claim_id=job.claim_id,
                status=intended,
                finished_at=finished, result_summary=summary, error=err,
                expires_at=self._expiry(finished))
            # Assigned only once the store has ANSWERED. The `finally` reads terminal_status to
            # tell "a peer owns this job now" (our tree is stale) from "the store was
            # unreachable" (we know nothing) -- and only the first justifies destroying a
            # retained result. Setting it before the call collapsed the two (#85 review).
            terminal_status = intended
            if ok and owned:
                # index per-page perceptual hashes for /v1/similar, same as the cold/file-warm paths --
                # else a network-endpoint (static/AWS) page-hash job is DONE but invisible to search.
                self._index_page_hashes(job, sealed_env)
        except (NoWarmSlot, WorkerBusy, ProbeNotAttempted):
            # capacity pressure, not a job failure -- the job NEVER ran (no slot, or the claimed worker's
            # single-flight lock was held by a stale detonation -> 409, or this dispatcher could not even
            # resolve the worker's name). REQUEUE it (CAS back to QUEUED, clear our claim + warm stamp) so
            # it waits for a slot / another dispatcher instead of FAILing.
            record_warm_claim(hit=False)   # warm-pool miss (parity with the cold dispatcher's metric)
            logger.info("vm_dispatch: no usable warm slot for %s; requeuing (not failing)", job.job_id)
            owned = self._store.update_if_status(
                job.job_id, JobStatus.RUNNING, expect_claim_id=job.claim_id,
                status=JobStatus.QUEUED, claim_id=None, started_at=None,
                worker_runtime=None, worker_tier=None)
            owned = False   # requeued, not terminal -> don't delete the input in the finally
        except Exception as exc:  # noqa: BLE001 — one bad job must not sink the dispatcher
            logger.warning("vm_dispatch: job %s failed: %s", job.job_id, exc, exc_info=True)
            finished = time.time()
            owned = self._store.update_if_status(
                job.job_id, JobStatus.RUNNING, expect_claim_id=job.claim_id,
                status=JobStatus.FAILED, finished_at=finished, error=type(exc).__name__,
                expires_at=self._expiry(finished))
            # AFTER the store call, never before. terminal_status is what the `finally` reads to
            # tell "a peer owns this job now" from "we could not reach the store at all", and the
            # difference decides whether a retained result is purged. Setting it first meant a
            # store outage during this very handler looked like a lost claim -- and destroyed the
            # only copy of a sealed result precisely when the store was already sick (#85 review).
            terminal_status = JobStatus.FAILED
        finally:
            # SECURITY INVARIANT (not housekeeping): nothing survives on this worker's disk once its
            # attempt ends. The purge is UNCONDITIONAL across every terminal state (DONE/FAILED) AND
            # every lost/released claim -- crucially including when a peer reclaimed the job mid-flight
            # so our terminal CAS lost (owned=False), AND a put_output failure that exhausted its
            # retry budget (Finding D1 removed the "leave it RUNNING for the sweeper" exception: no
            # consumer ever picks a RUNNING job like that back up, so that branch could only ever
            # leak a job dir forever). Bytes left behind would be orphaned malware that no peer on
            # another host could ever read (this design rejects a shared filesystem), while the blob
            # store (real in every mode) always re-materialises the sample for the new owner. It
            # deliberately purges output/ too, and there is no setting that disables it -- with
            # exactly one exception, below, where purging would DESTROY the result rather than
            # release a redundant copy of it.
            # ...and only when we have no POSITIVE evidence the job is someone else's. `owned` is
            # False both when a peer demonstrably reclaimed the job AND when the terminal CAS could
            # not be performed at all (store outage) -- and those must not be treated alike: the
            # first makes our tree stale, the second is simply unknown, and purging on unknown
            # destroys the only copy of a sealed result exactly when the store is already sick.
            # Retaining is the recoverable direction; the sweep's marker gate then refuses to
            # upload it unless the row really does say the result was retained (upstream #85).
            # The sentinel is written HERE, not at the upload failure, and only once we know we
            # still own the job. It asserts "we terminalized this job FAILED and its result is
            # the last copy" -- writing it before the terminal CAS let a superseded attempt claim
            # that about a job a PEER went on to fail legitimately, and the sweep would then
            # publish our stale output over it and CAS the job to DONE. The container Dispatcher
            # already gated on _fail_job winning; this is the same rule (#85 review).
            if pending_upload and (owned or terminal_status is None):
                # The ONLY copy of a host-sealed, trust-gate-passed result. Its marker was written
                # BEFORE the terminal store write, so a crash in that window cannot leave the tree
                # looking like ordinary scratch. Retained for retry_pending_uploads to drain, and
                # bounded by the age reclaim's last-copy rule, which releases it the moment the
                # durable copy lands.
                logger.warning("vm_dispatch: retaining %s — the result upload failed, so this is "
                               "the only copy", self._job_dir(job))
            else:
                if pending_upload:
                    # A peer demonstrably owns this job now, so our tree is a stale attempt.
                    # Withdraw the marker we wrote before the terminal write -- scoped to our own
                    # claim, so we can never delete the owner's.
                    clear_pending_upload(self._job_root, job.job_id, job.claim_id)
                self._purge_job_dir(job)
            # Metric parity with the cold dispatcher: count the terminal outcome + wall time -- but ONLY
            # for THIS attempt's own winning CAS (owned + the status we wrote). Requeued (NoWarmSlot)
            # attempts set owned=False, and a reclaimed attempt loses the CAS -> both are skipped. Gating
            # on a store re-read instead would double-count: after a requeue, a PEER dispatcher can claim
            # and finish the same job before this finally runs, so we'd record a hit + terminal outcome
            # for a tier that only recorded a miss and never ran the job.
            if owned and terminal_status is not None:
                record_warm_claim(hit=True)   # a slot was claimed to produce this terminal outcome
                record_job_dispatched(
                    path=self._worker_tier,
                    outcome="done" if terminal_status is JobStatus.DONE else "failed",
                )
                observe_job_duration(path=self._worker_tier, seconds=time.monotonic() - t0)

    def _receipt_input_sha256(self, job: Job, in_path: Path) -> str | None:
        if self._attest_key is None:
            return None
        try:
            return _attest.sha256_file(in_path)
        except Exception as exc:  # noqa: BLE001 - a receipt must never fail a job
            logger.error("attestation: could not hash input for job %s (%s); no receipt",
                         job.job_id, exc)
            return None

    def _seal_receipt(self, job: Job, out_dir: Path,
                      observation: "_attest.RunObservation | None") -> bool:
        """Strip a planted attestation.json and write ours (or a tombstone). Never raises.
        False when what is at attestation.json lacks its cleared marker (our receipt landed but
        its marker did not, a tombstone's marker failed, or nothing could be written there): the
        tree must then not ship -- the job is FAILED and the tree retained for the sweep."""
        # Per seal, into a local: concurrent workers never share it, and a renewed or expired
        # cert is picked up without a restart.
        signer_cert_der = (_attest.load_signer_cert(self._attest_key)
                           if self._emit_pull_fields else None)
        return _attest.seal_fresh_receipt(out_dir, key=self._attest_key,
                                          observation=observation, job_id=job.job_id,
                                          reason=_attest.INPUT_UNHASHED_REASON,
                                          signer_cert_der=signer_cert_der)

    def _sealed_envelope(self, job: Job) -> Any:
        """Parse the HOST-SEALED metadata.json (the Envelope the trust gate wrote) for the remote path,
        or None if absent/unparseable. Used to build a COMPACT result_summary + index page hashes."""
        meta = self._job_dir(job) / "output" / "metadata.json"
        if not meta.exists():
            return None
        try:
            from blastbox.contract.envelope import Envelope
            return Envelope.model_validate_json(meta.read_text())
        except Exception:  # noqa: BLE001
            logger.warning("vm_dispatch: could not parse sealed metadata for %s", job.job_id, exc_info=True)
            return None

    def _index_repaired_result(self, job_id: str, out_dir: "Path", seal_text: str) -> None:
        """Post-repair hook for the pending-upload sweep -- parity with the container Dispatcher.
        A recovered job is otherwise DONE and permanently invisible to /similar."""
        try:
            from blastbox.contract.envelope import Envelope

            # From the bytes the sweep read while the tree was still held, not from the
            # tree itself -- which a peer may already have reclaimed once the row went DONE.
            envelope = Envelope.model_validate_json(seal_text)
        except Exception:  # noqa: BLE001 -- the repair stands; only the index is best-effort
            logger.warning("vm_dispatch: could not parse sealed metadata for repaired job %s",
                           job_id, exc_info=True)
            return
        job = self._store.get(job_id)
        if job is None:
            return
        self._index_page_hashes(job, envelope)
        # ...and the summary, exactly as the container dispatcher's hook does. Restoring it in
        # only one of the two left a VM-recovered job DONE with null artifact/warning counts
        # forever -- the same sibling omission this PR keeps producing (#85 review).
        try:
            from blastbox.host.dispatch import _build_result_summary

            summary = _build_result_summary(envelope)
        except Exception:  # noqa: BLE001 -- the repair stands; the summary is cosmetic
            return
        with contextlib.suppress(Exception):
            self._store.update(job_id, result_summary=summary)

    def _index_page_hashes(self, job: Job, envelope: Any) -> None:
        """Best-effort: index the job's per-page perceptual hashes (phash/colorhash/sha256) for
        ``/v1/similar``, same as the cold/file-warm paths -- else a network-endpoint page-hash job is
        DONE with sealed artifacts but invisible to search. Postgres+pg_bktree only, so gate on
        ``supports_hash_search()``. An indexing failure NEVER fails an otherwise-DONE job."""
        supports = getattr(self._store, "supports_hash_search", None)
        indexer = getattr(self._store, "index_page_hashes", None)
        if supports is None or indexer is None or not supports() or envelope is None:
            return
        try:
            indexer(job.job_id, envelope)
        except Exception:  # noqa: BLE001 -- indexing is best-effort; never fail a DONE job on it
            logger.exception("vm_dispatch: page-hash indexing failed for %s; continuing", job.job_id)

    def _worker_loop(self) -> None:
        while not self._stop.is_set():
            try:
                # Engine-scoped + tier-scoped claim: the store filters to our engine (so we never
                # claim+requeue another engine's head job and HOL-block our own work) AND honours
                # target_tier — a job tagged target_tier=<worker_tier> (e.g. "libvirt-vm") is claimed
                # here, not by the cold dispatcher, while untargeted jobs are still claimable by anyone.
                job = self._claim_next_job()
            except Exception:  # noqa: BLE001 — a transient store error must not kill the loop
                logger.warning("vm_dispatch: claim_next failed", exc_info=True)
                job = None
            if job is None:
                self._stop.wait(self._poll_s)
                continue
            if not self._claim_is_ours(job):
                # Defensive: a store that ignores the engine= filter could still hand us a foreign
                # job — requeue it for the right dispatcher and back off (shouldn't normally happen).
                # NOT after a placement refusal: that job is now excluded from our claims, so the
                # next claim goes straight past it and a wait would only delay local work.
                if job.job_id not in self._placement_refused:
                    self._stop.wait(self._poll_s)
                continue
            try:
                self._process(job)
            except Exception:  # noqa: BLE001 — a crash in _process must not kill the claim thread
                logger.warning("vm_dispatch: _process crashed for %s", job.job_id, exc_info=True)
            finally:
                self._placement_node_ids.pop((job.job_id, job.claim_id), None)

    def _sweep_unsupported(self, what: str) -> bool:
        """Say ONCE that a sweep does not run on this store, and stay quiet after that.

        Same reasoning as `Dispatcher._sweep_unsupported`, and the same reason it has to exist
        here too: `cli.py` hands the SAME store object to the network-endpoint dispatchers, so a
        credential-less node running an aws/static/cascade pool reaches these sweeps with an
        `HttpJobStore` that refuses to enumerate the queue by design. Caught by the broad
        handlers below, each one logged a WARNING and a full traceback per maintenance tick,
        forever -- three of them per tick here.
        """
        seen: "set[str] | None" = getattr(self, "_unsupported_sweeps", None)
        if seen is None:
            seen = set()
            self._unsupported_sweeps = seen
        if what in seen:
            return True
        seen.add(what)
        logger.info("vm_dispatch: %s does not run on a credential-less node: the control plane "
                    "owns it (see the ingress's BLASTBOX_NODE_CLAIM_RECLAIM_AFTER_S and "
                    "BLASTBOX_MAX_QUEUED_AGE_S)", what)
        return True

    def _run_maintenance(self) -> None:
        """Periodic upkeep a VM-only deployment otherwise lacks (the container Dispatcher does its own):
        reclaim terminal job dirs past ``expires_at`` (retention), and FAIL orphaned RUNNING jobs whose
        heartbeat went stale because the dispatcher that claimed them crashed (so they don't sit
        RUNNING forever with their input on disk). Orphan recovery is CAS-fenced on the observed claim
        (won't clobber a reclaimed job) and scoped to our engine; we FAIL (never requeue) — a requeue
        would let a second worker re-detonate the same untrusted input."""
        try:
            self._retention.expire_due(self._store)
        except NodeStoreUnsupported:
            self._sweep_unsupported("the retention sweep")
        except Exception:  # noqa: BLE001 — a sweep failure must not kill maintenance
            logger.warning("vm_dispatch: retention sweep failed", exc_info=True)
        try:
            if self._pending_upload_retry:
                retry_pending_uploads(self._job_root, self._blobs, self._store, logger,
                                      on_repaired=self._index_repaired_result,
                                      retention_seconds=self._retention_s,
                                      attest_key=self._attest_key)
        except Exception:  # noqa: BLE001 — a sweep failure must not kill maintenance
            logger.warning("vm_dispatch: pending-upload sweep failed", exc_info=True)
        try:
            reap_stale_scratch(
                self._job_root, self._scratch_max_age_s, self._store, logger,
                blob_store=self._blobs, protect_paths=_blob_local_roots(),
                recovery_enabled=self._pending_upload_retry,
            )
        except NodeStoreUnsupported:
            self._sweep_unsupported("the scratch reclaim's store lookup")
        except Exception:  # noqa: BLE001 — a sweep failure must not kill maintenance
            logger.warning("vm_dispatch: scratch reclaim failed", exc_info=True)
        try:
            cutoff = time.time() - self._orphan_timeout_s
            for job in self._store.list(status=JobStatus.RUNNING):
                if self._engine is not None and job.engine != self._engine:
                    continue
                # Recover jobs a VM dispatcher of OUR tier owns (worker_runtime="warm" + matching
                # worker_tier, both set by _process). In a SHARED store a long COLD/container job for
                # the same engine has worker_runtime=None/"runc" — its Docker worker may still be
                # running, so failing it would be a cross-tier clobber. EXCEPT when sole_owner: then
                # there's no cold dispatcher, so also reclaim an unmarked claim that crashed before the
                # warm stamp (it would otherwise be stuck RUNNING forever).
                if is_node_claim(job.claim_id):
                    # NOT OURS TO JUDGE: a federated node holds this claim through the ingress
                    # control plane, on another host, and `reclaim_stale_claims` owns it with a
                    # 900 s floor. `sole_owner` reclaims "an unmarked claim" precisely to catch a
                    # crash before the warm stamp -- which is exactly the shape a node's claim
                    # has here -- so it would FAIL a live run at `orphan_timeout_s` (600 s by
                    # default) and the node's own result write would then lose its CAS.
                    continue
                if not self._sole_owner and (
                        job.worker_runtime != "warm" or job.worker_tier != self._worker_tier):
                    continue
                if job.started_at is None or job.started_at >= cutoff:
                    continue  # fresh (heartbeat-refreshed) → still alive
                now = time.time()
                if self._store.update_if_status(
                        job.job_id, JobStatus.RUNNING, expect_claim_id=job.claim_id,
                        status=JobStatus.FAILED, finished_at=now, error="orphaned",
                        expires_at=self._expiry(now)):
                    logger.warning("vm_dispatch: recovered orphaned job %s (no heartbeat >%.0fs)",
                                   job.job_id, self._orphan_timeout_s)
                    try:  # the owner is gone + the job is terminal; drop its leaked input
                        self._input_path(job).unlink()
                    except OSError:
                        pass
        except NodeStoreUnsupported:
            self._sweep_unsupported("orphan recovery")
        except Exception:  # noqa: BLE001
            logger.warning("vm_dispatch: orphan recovery failed", exc_info=True)
        self._fail_stale_queued_jobs()

    def _fail_stale_queued_jobs(self) -> None:
        """FAIL jobs stuck QUEUED past ``max_queued_age_s`` and delete their untrusted input (opt-in;
        0 = off). The network-endpoint path bypasses the cold ``Dispatcher`` (the only other place this
        runs), so without this a job pinned to a target_tier nobody serves — or for an engine this
        single-engine dispatcher can't claim — would sit QUEUED with its input on disk forever. CAS on
        QUEUED so a job claimed since the list() snapshot (→ RUNNING) is left to its claimer."""
        if self._max_queued_age_s <= 0:
            return
        cutoff = time.time() - self._max_queued_age_s
        try:
            queued = self._store.list(status=JobStatus.QUEUED)
        except NodeStoreUnsupported:
            self._sweep_unsupported("the stale-QUEUED sweep")
            return
        except Exception:  # noqa: BLE001 — a store blip must not stop maintenance for good
            # BROAD, like the handler this list() used to sit under. Splitting it out to
            # recognise NodeStoreUnsupported (round six) caught ONLY that, so a transient
            # `database is locked` or a dropped Postgres connection escaped the sweep, then
            # _run_maintenance, then the maintenance loop -- whose executor future nothing
            # watches or restarts. Retention, pending-upload retries and orphan recovery all
            # stopped while jobs kept being processed, until the dispatcher was restarted.
            logger.warning("vm_dispatch: stale-queued sweep could not list the queue",
                           exc_info=True)
            return
        try:
            for job in queued:
                # Normally scope the sweep to OUR engine (a peer dispatcher owns the others). But when
                # sole_owner (no other dispatcher on this store), also fail jobs for engines NOBODY
                # serves -- a typo'd/mismatched engine would otherwise keep its untrusted input forever
                # despite the TTL. Only sole_owner may safely reach across engines.
                if not self._sole_owner and self._engine is not None and job.engine != self._engine:
                    continue
                if job.created_at > cutoff:
                    continue
                now = time.time()
                if self._store.update_if_status(
                        job.job_id, JobStatus.QUEUED,
                        status=JobStatus.FAILED, finished_at=now,
                        error=f"job exceeded the max queued age ({self._max_queued_age_s:.0f}s) without "
                              f"being claimed (no dispatcher for target_tier={job.target_tier!r}?)",
                        expires_at=self._expiry(now)):
                    logger.info("vm_dispatch: failed stale-queued job %s", job.job_id)
                    try:
                        self._input_path(job).unlink()
                    except OSError:
                        pass
        except Exception:  # noqa: BLE001 — a sweep failure must not kill maintenance
            logger.warning("vm_dispatch: stale-queued sweep failed", exc_info=True)

    def _maintenance_loop(self) -> None:
        last_canary = last_maint = time.monotonic()
        while True:
            # Sleep to the EARLIER of the two deadlines. Waiting a fixed maintenance interval
            # quantised the canary to it: with the CLI's 60s default, BLASTBOX_CANARY_INTERVAL_S=5
            # ran about every 60s and 90 ran about every 120s. A configured cadence that silently
            # becomes a different cadence is its own small lie.
            now = time.monotonic()
            waits = []
            if self._maintenance_interval_s > 0:
                waits.append(self._maintenance_interval_s - (now - last_maint))
            if self._canary_cb is not None and self._canary_interval_s > 0:
                waits.append(self._canary_interval_s - (now - last_canary))
            if not waits:
                return
            if self._stop.wait(max(0.05, min(waits))):
                return
            now = time.monotonic()
            # The periodic store self-test rides the maintenance timer, for the same reason
            # maintenance does: one place, on a cadence, off the claim path. Without it the
            # network tiers (aws/static/cascade) probed the blob store once at startup and never
            # again -- BLASTBOX_CANARY_INTERVAL_S was accepted and then silently ignored for
            # exactly the deployments whose results always travel through a shared store.
            cb, every = self._canary_cb, self._canary_interval_s
            if cb is not None and every > 0 and time.monotonic() - last_canary >= every:
                try:
                    cb()
                except Exception:  # noqa: BLE001 — advisory once serving; never kill the loop
                    logger.warning("vm_dispatch: canary raised; continuing to serve", exc_info=True)
                # Re-stamped from COMPLETION: the round-trip can block for the store's own
                # timeout, so stamping first would re-probe every pass precisely when the store
                # is least able to answer.
                last_canary = time.monotonic()
            if self._maintenance_interval_s > 0 and now - last_maint >= self._maintenance_interval_s:
                # RE-STAMPED FROM COMPLETION, for the same reason as the canary three lines above --
                # a rule that was applied to the canary and not to its sibling. `now` predates the
                # wait, so stamping it here dates the deadline from BEFORE a sweep that can run for
                # minutes: retention retries every pending upload through the same store, so when
                # the store is down a sweep routinely outlasts the interval. The next pass then
                # finds the deadline already overdue, min(waits) goes negative, the loop waits its
                # 50ms floor and sweeps again -- continuous retries against an unhealthy store,
                # with no interval at all, produced by the interval logic.
                self._run_maintenance()
                last_maint = time.monotonic()

    def _startup_gate(self) -> None:
        """Prove this dispatcher can store a result before it claims a job.

        The same sequence the CLI performs, owned by the dispatcher so a programmatic caller cannot
        skip it: identity log, store coherence, the round-trip probe, then blob-target registration
        -- registration LAST, because it persists and a target that never proved it works must not
        become the one every other process has to match.
        """
        blobs = getattr(self, "_blobs", None)
        if blobs is None:
            return
        from blastbox.host.canary import (
            blob_roundtrip,
            check_blob_target_agreement,
            check_sample_read_access,
            check_store_coherence,
            describe_blob_store,
        )
        from blastbox.host.cli import _canary_settings, _require_shared_blob_store

        enabled, interval = _canary_settings()
        logger.info("canary.blob_store %s", describe_blob_store(blobs))
        check_store_coherence(self._store, blobs, self._job_root,
                              require_shared=_require_shared_blob_store())
        # Bound unconditionally: binding it inside the canary branch and reading it below is the
        # UnboundLocalError this branch already shipped once, in the CLI, for the same reason.
        key = "|".join((str(getattr(self, "_worker_tier", "") or ""), str(self._job_root)))
        if enabled:
            logger.info("canary.ok %s", blob_roundtrip(blobs, key_hint=key,
                                                       scratch_dir=self._job_root))
            # The round-trip only exercises results/. A policy that grants those and denies the
            # samples prefix passes it and then fails every job at get_sample.
            check_sample_read_access(blobs, role="dispatcher", scratch_dir=self._job_root)
        check_blob_target_agreement(self._store, blobs, role="dispatcher")
        # ...and the PERIODIC re-check, which the CLI used to install by reaching in and setting
        # these fields from outside. A programmatic dispatcher got the startup probe and then never
        # re-checked, against a documented cadence -- the same shape as the startup gate itself
        # living in one caller. Only when the canary is enabled, and only if nobody has already
        # wired a callback (the CLI sets its own, richer one before calling run()).
        if enabled and interval > 0 and getattr(self, "_canary_cb", None) is None:
            def _periodic(_b=blobs, _k=key, _jr=self._job_root) -> None:
                logger.info("canary.ok %s", blob_roundtrip(_b, key_hint=_k, scratch_dir=_jr))

            self._canary_cb = _periodic
            self._canary_interval_s = interval

    def run(self) -> None:
        """Block, claiming + processing jobs on ``concurrency`` threads until :meth:`stop`. Also runs
        periodic maintenance (retention + orphan recovery) so a VM-only deployment doesn't accumulate
        terminal output dirs / leave crashed claims RUNNING forever."""
        # THE GATE LIVES HERE, not only in the CLI. `build_remote_vm_dispatcher(...)` is a supported
        # factory and constructing VmJobDispatcher directly is supported too, so an embedder calling
        # run() got no store-coherence enforcement, no blob-target agreement and no round-trip -- it
        # claimed its first job immediately and failed it, against a documented guarantee that every
        # dispatcher variant gates before its first claim. Putting it in run() makes the guarantee a
        # property of the dispatcher rather than of one caller.
        #
        # Idempotent: the CLI path runs the same checks before calling run(), and re-running them is
        # a re-registration of the same identity plus at most one extra round-trip, both cheap and
        # both harmless. Cheaper than the alternative, which is two entrypoints that must be kept in
        # step by hand -- a shape this branch has now been bitten by five times.
        self._startup_gate()
        logger.info("vm_dispatch: claiming from %s (%d workers)", type(self._store).__name__,
                    self._concurrency)
        with ThreadPoolExecutor(max_workers=self._concurrency + 1, thread_name_prefix="vmclaim") as ex:
            for _ in range(self._concurrency):
                ex.submit(self._worker_loop)
            # EITHER timer is reason enough to run the loop. Gating solely on maintenance meant
            # a deployment that disables it (the constructor explicitly supports that) silently
            # got no periodic canary either, however it was configured.
            if self._maintenance_interval_s > 0 or (
                    self._canary_cb is not None and self._canary_interval_s > 0):
                ex.submit(self._maintenance_loop)
            try:
                self._stop.wait()
            finally:
                # Release the worker/maintenance loops BEFORE the ThreadPoolExecutor's __exit__ joins them.
                # A KeyboardInterrupt out of _stop.wait() would otherwise deadlock: __exit__ waits for the
                # loops, but the loops only exit once _stop is set -- which the caller's `except` can't do
                # until run() returns. Setting it here (idempotent on a normal stop()) breaks that cycle,
                # so the interrupt propagates to the CLI where vm.stop()/pool.stop() reap live cloud slots.
                self._stop.set()

    def stop(self, *_: object) -> None:
        self._stop.set()


def _accepts_budget_kwarg(fn: "Callable[..., Any]") -> bool:
    """Whether a runtime's resume() takes the optional budget_s kwarg (external runtimes may not)."""
    try:
        return "budget_s" in inspect.signature(fn).parameters
    except (TypeError, ValueError):
        return False


def _is_unknown_not_dead(exc: BaseException) -> bool:
    """True if this failure means "the control plane didn't tell us", not "the worker is gone".

    issue #77: resume() destroying a PARKED warm slot — already booted and engine-warmed, the most
    expensive kind — because a describe was throttled for a minute is the worst trade in the system.
    Only a CONFIRMED dead state should cost the slot.

    The TYPE is now authoritative and no string matching is left here. The AWS runtime classifies at
    the point of failure against an allowlist of confirmed-dead answers and raises AwsUnknownState
    for everything else, so anything that reaches us as a plain AwsWorkerError has already been
    judged a real verdict (a definitive "no such resource", or a local failure like an agent that
    never came up). Re-deciding that here from the message text is what let four review rounds each
    find another retryable error read as death (issue #77 round 4). The cause chain is walked
    because resume() re-raises its own summary error over the last one it saw."""
    names = {c.__name__ for c in type(exc).__mro__}
    if "AwsUnknownState" in names or "AwsProbeTimeout" in names:
        return True
    if "AwsWorkerError" in names:
        # OUR type, chosen deliberately at the raise site: a definitive verdict. Do NOT walk the
        # cause chain here -- resume() chains the last error it saw for debuggability, and that is
        # often a trailing budget expiry. Letting the chain win would flip a verdict we established
        # by observation ("the control plane confirmed it running and its agent stayed silent for a
        # fair window") back into UNKNOWN, leaking the husk forever (issue #77 marla-loop 3).
        return False
    # A FOREIGN exception: it carries no verdict of its own, so look for one it may be wrapping.
    seen: set[int] = set()
    cur: BaseException | None = exc.__cause__ or exc.__context__
    while cur is not None and id(cur) not in seen:
        seen.add(id(cur))
        if any(c.__name__ in ("AwsUnknownState", "AwsProbeTimeout") for c in type(cur).__mro__):
            return True
        cur = cur.__cause__ or cur.__context__
    return False


def _resume_on_claim(pool: Any, slot: Any, *, budget_s: float | None = None) -> None:
    """Optional per-claim resume seam (aws-lambda-snapstart): wake a parked/suspended warm slot and
    block until its agent answers BEFORE the transport POSTs (which has no retry). The runtime
    repopulates slot.url/auth_token in place; slot_base_url + the POST read them dynamically after claim,
    so no transport change is needed. On resume failure release the slot DIRTY (retire the un-resumable
    worker) rather than leak it, then re-raise so the job fails. A runtime without resume() is a no-op."""
    resume = getattr(getattr(pool, "runtime", None), "resume", None)
    if not callable(resume):
        return
    try:
        # Hand the runtime the claim window's REMAINING time when it accepts one, so a single
        # unreachable slot cannot burn the whole window (its own resume_timeout_s may be far
        # larger) and starve the healthy slots behind it (issue #77 round 4).
        if budget_s is not None and _accepts_budget_kwarg(resume):
            resume(slot, budget_s=budget_s)
        else:
            resume(slot)
    except Exception as exc:
        # UNKNOWN (the control plane never answered) is NOT "un-resumable": handing the slot back
        # unused keeps a healthy PARKED worker alive through a brownout, where release(dirty=True)
        # would terminate it — and concurrent dispatch threads would then walk the whole tier
        # doing the same (issue #77). The job still requeues via the re-raise.
        # UNKNOWN covers BOTH shapes: an explicit AwsProbeTimeout, and a plain runtime error whose
        # message is a transient control-plane answer (a throttle/5xx exits non-zero, so it is not a
        # timeout — resume() has no probe budget of its own, so it surfaces as AwsWorkerError).
        if _is_unknown_not_dead(exc):
            unclaim = getattr(pool, "unclaim", None)
            if callable(unclaim):
                with contextlib.suppress(Exception):
                    unclaim(slot)
                raise
        try:
            # A CONFIRMED-dead resume verdict (AWS says the resource is gone / the state is
            # terminal) is evidence about the WORKER, so it counts toward wedge eviction.
            pool.release(slot, **release_kwargs(pool.release, dirty=True, fault="worker"))
        except Exception:   # noqa: BLE001 -- release failure must not mask the resume error
            logger.warning("vm_dispatch: releasing un-resumable slot failed", exc_info=True)
        raise


_RETRY_SLOT_COOLDOWN_S = 3.0   # how long a slot that just failed to resume is passed over


def _claim_resumable_slot(pool: Any, timeout_s: float, *,
                          thaw_budget_s: float | None = None,
                          clock: "Callable[[], float]" = time.monotonic) -> Any:
    """Claim a warm slot and resume it, trying OTHER slots when one can't be woken.

    Returns the claimed+resumed slot, or None if the window closed without one.

    ``timeout_s`` bounds how long we SCAN for a claimable slot. ``thaw_budget_s`` -- the tier's own
    ``resume_timeout_s`` -- is the separate budget a claimed slot gets to wake up in, deliberately
    NOT taken from the claim window (issue #81). One fair thaw may therefore overrun the claim
    window; the loop's own deadline check then ends the scan, so the worst case is bounded at
    roughly one claim window plus one thaw, and the job requeues rather than convicting a worker
    that was merely slow.

    issue #77 round 2: this loop used to rely on a failed resume having REMOVED the slot from the
    pool (``release(dirty=True)``), so "try the next one" happened for free. Making the UNKNOWN
    case non-destructive (``unclaim`` -> IDLE) broke that premise: ``pool.claim`` is
    insertion-ordered, so the slot we just handed back is the very next one handed out, and a
    single throttled slot spun until the deadline while a healthy slot sat idle behind it — the
    job then requeued with NoWarmSlot despite live capacity. Track what we've tried and HOLD those
    slots ASSIGNED so the scan advances; hand them all back when the window ends.
    """
    deadline = clock() + timeout_s
    last_exc: Exception | None = None
    tried: dict[str, float] = {}     # slot_id -> when its resume last failed
    held: dict[str, Any] = {}        # slot_id -> slot, withheld (ASSIGNED) during its cooldown

    def _release(sid: str) -> None:
        slot_ = held.pop(sid, None)
        if slot_ is None:
            return
        unclaim_ = getattr(pool, "unclaim", None)
        if callable(unclaim_):
            with contextlib.suppress(Exception):
                unclaim_(slot_)

    try:
        while True:
            # Release anything whose cooldown has expired FIRST, so it is claimable again this pass.
            # Holding to the end of the window was the bug the cooldown was meant to fix but didn't:
            # the cooldown gated only the retry DECISION, while `held` stayed ASSIGNED until the
            # finally -- so one transient failure made a warm_size=1 tier unclaimable for the whole
            # window, and _spawn_to_deficit counts ASSIGNED as active so nothing replaced it either.
            for sid_h in [s for s, _ in list(held.items())
                          if clock() - tried.get(s, -1e18) >= _RETRY_SLOT_COOLDOWN_S]:
                _release(sid_h)

            remaining = deadline - clock()
            if remaining <= 0:
                break
            # Cap the wait at the next cooldown expiry. WarmPool.claim BLOCKS until its deadline and
            # never returns early, so waiting the whole remaining window meant the release loop above
            # never regained control and a held slot stayed ASSIGNED for the entire claim -- the very
            # bug the cooldown exists to prevent (issue #77 marla-loop 3). Only a fake pool that
            # returns None instantly ever exercised the release path.
            wait = remaining
            if held:
                next_free = min(tried.get(s, -1e18) + _RETRY_SLOT_COOLDOWN_S for s in held)
                wait = min(wait, max(0.0, next_free - clock()))
            slot = pool.claim(timeout_s=wait)
            if slot is None:
                # Nothing claimable right now. If we are withholding slots, their cooldown is the
                # only thing that will change that, so keep looping until one frees up.
                if held and deadline - clock() > 0:
                    continue
                break
            sid = getattr(slot, "slot_id", None)
            if sid is not None and (clock() - tried.get(sid, -1e18)) < _RETRY_SLOT_COOLDOWN_S:
                # Failed recently: withhold it so the scan reaches the slots behind it, and release
                # it again as soon as its cooldown expires (above).
                held[sid] = slot
                continue
            if sid is not None:
                tried[sid] = clock()
            # THE THAW IS NOT PART OF THE CLAIM WINDOW (issue #81).
            #
            # This used to hand the resume whatever was LEFT of the claim window. ec2-hibernate
            # declares resume_timeout_s=180 -- its own statement of how long a healthy hibernated
            # instance may take to thaw -- while warm_claim_timeout_s defaults to 60, so the tier
            # could NEVER receive the budget it says it needs. Every window was truncated, and a
            # truncated window ending in silence was then read as a confirmed failure and the
            # instance terminated. Three attempts to fix that in the VERDICT logic each produced
            # the mirror image of the previous bug, because the rule cannot distinguish "the agent
            # is dead" from "the agent needed more time than we gave it" when we never give it the
            # time it declared. It is a configuration contradiction, not a classification problem.
            #
            # So the thaw gets its OWN budget, granted outside the claim window: the slot stays
            # ASSIGNED and the job waits. The claim window keeps bounding how long we SCAN for a
            # slot; it no longer bounds how long a worker is allowed to wake up.
            # ...but a thaw may not START outside the window either. pool.claim BLOCKS to its own
            # deadline and never returns early, so it can hand back a slot exactly as the scan
            # window closes -- and the declared-budget branch then began a fresh resume_timeout_s
            # (180s for ec2-hibernate) for a caller whose window was already gone. The
            # no-declared-budget branch refused precisely that, so whether the guard applied
            # depended on which TIER you were on rather than on the clock. Overrunning the window
            # is the deliberate part; starting after it is not.
            remaining_window = deadline - clock()
            if remaining_window <= 0:
                # Hand the slot back untouched rather than starting a resume we cannot afford --
                # attempting one with no budget is how a never-probed healthy slot got destroyed
                # (issue #77 round 5).
                unclaim = getattr(pool, "unclaim", None)
                if callable(unclaim):
                    with contextlib.suppress(Exception):
                        unclaim(slot)
                break
            if thaw_budget_s is not None:
                budget_for_resume = float(thaw_budget_s)
            else:
                # No declared thaw budget (a tier with no resume seam, or a fast one): unchanged --
                # whatever is left of the window, which the check above has proven is positive.
                budget_for_resume = remaining_window
            try:
                _resume_on_claim(pool, slot, budget_s=budget_for_resume)
                return slot
            except Exception as exc:  # noqa: BLE001 -- dead slots are already retired dirty by
                last_exc = exc        # _resume_on_claim; UNKNOWN ones were handed back. Try another.
                if sid is not None:
                    tried[sid] = clock()
    finally:
        for sid_h in list(held):
            _release(sid_h)

    if last_exc is not None:
        raise NoWarmSlot("no resumable warm slot within claim timeout") from last_exc
    return None


def _place_egress(runtime: Any, tier: str) -> None:
    """This tier's policy grants egress: only place its jobs on workers that can provide it.

    Any runtime that places per worker is told (``require_egress``): a static pool claims only
    workers whose /healthz advertises ``"egress": true``, and a CASCADE forwards that to every
    static tier it holds, including tiers it admits later -- so an egress job skips a macOS
    worker and falls through to capable capacity rather than being refused by it. Then the
    fleet is asked once, now: if every worker ANSWERED and none can, no job of this tier could
    ever be placed, so refuse to start rather than requeue every job until it ages out. Unknown
    answers (unreachable now) are not a verdict and do not block startup.

    Runtimes that do not advertise per worker (AWS; a cascade containing one, or with a tier
    still deferred) give no fleet-wide verdict; there the agent's own refusal (HTTP 422
    ``egress_unavailable``, surfaced as ``remote_http.EGRESS_PLACEMENT_ERROR``) is the backstop,
    and it fails the job with that reason rather than letting it run without a network.
    """
    require = getattr(runtime, "require_egress", None)
    if not callable(require):
        logger.info("vm_dispatch: %s grants egress; this runtime does not advertise per-worker "
                    "egress, so a worker that cannot provide it refuses the job (422)", tier)
        return
    require()
    census = getattr(runtime, "egress_census", None)
    counts = census() if callable(census) else None
    if counts is None:
        logger.info("vm_dispatch: %s grants egress; static members place only on workers that "
                    "advertise it, other tiers rely on the agent's refusal (422)", tier)
        return
    yes, no, unknown = counts
    if yes == 0 and unknown == 0 and no > 0:
        raise ValueError(
            f"{tier}: this tier's net policy grants egress, but none of its {no} static "
            "worker(s) advertises egress (macOS workers never do; a Linux agent may run with "
            "BLASTBOX_WORKER_AGENT_EGRESS=0). Serve this policy from workers that can, or give "
            "this engine a sealed policy.")
    if no:
        logger.warning("vm_dispatch: %s grants egress; %d of %d static worker(s) do not "
                       "advertise it and will not be given this tier's jobs", tier, no,
                       yes + no + unknown)


def build_remote_vm_dispatcher(
    store: JobStore,
    job_root: str | Path,
    pool: Any,
    *,
    tier: str,
    engine: str | None = None,
    engine_spec: Any = None,
    limits: Any = None,
    worker_timeout_s: float = 300.0,
    warm_claim_timeout_s: float = 60.0,
    concurrency: int = 1,
    job_retention_s: int = 0,
) -> "VmJobDispatcher":
    """Assemble a VmJobDispatcher that drives a NETWORK-ENDPOINT warm pool (aws/static/cascade) over the
    remote_http transport: claim a warm slot -> POST the job to its http_agent -> HOST-TRUST-GATE the
    extracted output (re-seal + verify engine/input-SHA/caps) -> DONE. The runtime's client (m)TLS
    context flows through; per-job params are gated through the engine's allowlist and forwarded; the
    engine's egress personality is CHECKED fail-closed against the pool's declared egress (a
    declaration match, not host-side enforcement -- see _process, and why the execution receipt
    omits the policy on this tier). Selection is capability-based
    (``runtime.dispatch_style``), not tier-name matching -- this is the single typed CLI seam."""
    from blastbox.host.runtime.remote_http import make_remote_validate

    # FAIL CLOSED on an unsafe trust configuration. This path sets trust_output_metadata=True (it PRESERVES
    # the worker-supplied metadata.json + artifact list), which is only safe when the host trust gate re-
    # seals/hashes/caps that output first. The gate needs BOTH: `limits` (without it output_trust is never
    # installed -> a compromised worker's untrusted artifacts get marked DONE unvalidated) and `engine`
    # (validate_worker_output requires an exact engine match -> engine=None validates against "" and every
    # real envelope deterministically fails). The CLI always supplies both; a direct caller must too.
    if limits is None:
        raise ValueError("build_remote_vm_dispatcher requires limits: the trust-gated remote path preserves "
                         "worker metadata and MUST re-validate it (caps/hashes). Pass Limits.")
    if not engine:
        raise ValueError("build_remote_vm_dispatcher requires engine: the host trust gate validates each "
                         "worker envelope against an exact engine. Pass the tier's engine name.")

    # Fail-closed per-engine tier gate, applied here so the network-endpoint/cascade path — and any
    # embedder calling this factory directly — can't route the engine onto a tier its allowed_runtimes
    # excludes. Network tiers requeue rather than cold-fall-back, so reachable_tiers folds in only the
    # concrete cascade members here (no "cold"). Runs before the CLI's pool.start().
    if engine_spec is not None:
        from blastbox.host.dispatch import enforce_allowed_runtimes, reachable_tiers

        enforce_allowed_runtimes({engine: engine_spec}, reachable_tiers(pool, tier, warm_only=True))

    ssl_context = getattr(pool.runtime, "ssl_context", None)
    max_output_bytes = getattr(limits, "max_total_artifact_bytes", None)
    # A resume seam (snapstart) runs INSIDE the claim, before the transport's timeout guard -- if its
    # budget outlasts the per-job budget a slow wake can abandon the claim thread with a live billing
    # slot. Warn (don't fail) if the operator sized them backwards.
    # A tier's cfg carries it directly; a CascadingRuntime aggregates it across its wrapped tiers and
    # exposes the max as a plain attribute (it has no single cfg), so honor both.
    _resume_to = getattr(getattr(pool.runtime, "cfg", None), "resume_timeout_s", None)
    if _resume_to is None:
        _resume_to = getattr(pool.runtime, "resume_timeout_s", None)
    if _resume_to is not None and not math.isfinite(float(_resume_to)):
        # Sanitize ONCE, here, because _resume_to feeds THREE consumers -- the sizing warning
        # below, _thaw_budget, and the _validate_timeout_s watchdog allowance -- and a non-finite
        # value breaks each differently. `inf > 0` is True, so it passed the thaw guard and became
        # an infinite resume deadline; it then also made _validate_timeout_s infinite, which
        # disables the heartbeat watchdog outright -- a wedged resume is then unrecoverable rather
        # than merely slow. Guarding only the thaw site would have left that second one live.
        # Treat it as UNDECLARED: that path is bounded (the claim remainder) and recoverable.
        logger.warning(
            "vm_dispatch: %s declares a non-finite resume_timeout_s=%r -- ignoring it; the thaw "
            "falls back to the claim remainder. A resume budget must be a finite number of seconds.",
            tier, _resume_to)
        _resume_to = None
    if _resume_to is not None and float(_resume_to) >= worker_timeout_s:
        # Informational, not a defect. The premise -- "a slow wake can abandon the claim thread with
        # a live billing slot" -- was true when the thaw ran on the claim window's remainder; the
        # thaw now has its own budget and validate_timeout_s reserves the FULL resume_timeout_s on
        # top of the job budget, so the watchdog covers it whatever its size (issue #81).
        logger.debug("vm_dispatch: resume_timeout_s=%.0f >= worker_timeout_s=%.0f -- supported; the "
                     "thaw is budgeted separately and the watchdog allowance already reserves it",
                     float(_resume_to), worker_timeout_s)
    # The thaw budget the claim seam grants OUTSIDE the claim window (issue #81).
    # Granted for ANY declared resume_timeout_s, including one at or above worker_timeout_s.
    # Withholding it there did not withhold a budget -- it fell back to the CLAIM REMAINDER (see
    # _claim_resumable_slot), i.e. exactly the truncation this change exists to remove, and the
    # strictly worse of the two options: a hibernate tier resuming inside a 60s remainder gets one
    # full-duration silent probe while describe still says `running`, which is `silent_while_up` in
    # aws_worker.resume -- a CONVICTING verdict -- so the healthy parked instance is released dirty
    # and terminated. The thaw cannot eat the job either way: detonation is bounded separately by
    # timeout=worker_timeout_s, and validate_timeout_s below already reserves the FULL _resume_to on
    # top of the claim wait and the job budget, whatever its size. Sizing them backwards is still
    # worth telling the operator about, but the answer to a badly sized budget is not to substitute
    # an even smaller one.
    _thaw_budget: float | None = None
    if _resume_to is not None and float(_resume_to) > 0:
        _thaw_budget = float(_resume_to)
    # Disposable AWS tiers have no recycle(), so make_remote_validate's finally release() runs a
    # SYNCHRONOUS terminate-instances/terminate-microvm (bounded by the aws-cli timeout) BEFORE validate()
    # returns -- i.e. INSIDE the heartbeat watchdog. Budget that cleanup too, else a job that used most of
    # worker_timeout_s gets watchdog-killed (marked FAILED) while terminating, after its output was already
    # received + trusted.
    # honor a tier's cfg directly; a CascadingRuntime has no single cfg but aggregates the max across its
    # wrapped tiers as a plain attribute (mirrors the resume_timeout_s fallback above).
    _cleanup_to = getattr(getattr(pool.runtime, "cfg", None), "cli_timeout_s", None)
    if _cleanup_to is None:
        _cleanup_to = getattr(pool.runtime, "cli_timeout_s", None)
    _cleanup_budget = float(_cleanup_to) if _cleanup_to is not None else 0.0
    # Post-read HOST sealing runs INSIDE the watchdog AFTER detonate_remote's network read may have
    # consumed the whole worker_timeout_s: _safe_extract_tar (write up to max_total_artifact_bytes) +
    # output_trust re-SHA-256 of every artifact + validate_envelope. It's CPU/disk-bound and scales with
    # the artifact cap; it must NOT borrow from _cleanup_budget (sized for the terminate; 0 on recycle-only
    # VM/static tiers), else a slow-but-VALID job is watchdog-FAILED during sealing. Base covers parse +
    # small-file overhead; ~50MB/s floor covers the extract-write + hash-read passes. Cap may be None
    # (unbounded) -> base only. This is purely additive; the transport still bounds the network read.
    _seal_slack = 30.0 + (max_output_bytes or 0) / (50 * 1024 * 1024)
    # DoS backstops for the untrusted worker tar, BEFORE the host trust gate parses/validates it:
    # a member (inode) cap ~ the artifact ceiling (+slack for metadata.json/control files), and a
    # metadata.json size cap so a huge JSON isn't parsed before max_metadata_bytes is enforced.
    _max_artifacts = getattr(limits, "max_artifacts", None)
    max_members = (_max_artifacts + 16) if _max_artifacts is not None else None
    max_metadata_bytes = getattr(limits, "max_metadata_bytes", None)

    def _claim() -> Any:
        # Claim + (optionally) resume within a BOUNDED claim budget -- NOT the whole worker_timeout_s.
        # The claim wait and the detonation must not share one budget: if the wait could burn all of
        # worker_timeout_s, a slot appearing near the deadline would start detonating just as the parent
        # heartbeat watchdog (validate_timeout_s) fired, marking the job failed + deleting its input while
        # the daemon keeps a LIVE claimed slot. Capping the wait at warm_claim_timeout_s reserves the full
        # worker_timeout_s for the detonation (validate_timeout_s = claim + detonate).
        #
        # Exhausting the window on un-resumable slots is the SAME "no usable warm slot; the job never
        # ran" condition as a plain capacity miss -- resume only wakes the SLOT, it never touched the
        # job's input/content. So REQUEUE (NoWarmSlot), don't FAIL+delete-input: AWS auto-terminates
        # parked slots in correlated batches, so a whole claim window can be stale at once and that
        # must not fail jobs.
        # Hand the tier's DECLARED thaw budget through, separately from the claim window (issue
        # #81). _resume_to is resume_timeout_s: for a cascade, the max across its wrapped tiers,
        # which is exactly the "can this tier ever get a fair window?" number.
        slot = _claim_resumable_slot(pool, warm_claim_timeout_s, thaw_budget_s=_thaw_budget)
        if slot is None:
            raise NoWarmSlot("no warm slot available within claim timeout")   # capacity -> REQUEUE
        return slot

    def _release(slot: Any, dirty: bool = False, fault: str | None = None) -> None:
        # Forward the transport's attribution through to the pool -- dropping it here would put the
        # conflated signal straight back (job failures counting as worker evidence). But degrade
        # HERE rather than making the caller retry: this seam always passed fault= through, so
        # against a pool predating fault attribution EVERY retry in remote_http's fallback ladder
        # raised TypeError again and the slot was never released at all (upstream, PR #82).
        pool.release(slot, **release_kwargs(pool.release, dirty=dirty, fault=fault))

    sanitize: Callable[[dict[str, str]], dict[str, str]] | None = None
    # the RESOLVED policy the worker's egress is actually provisioned to (None = enforcement opt-out, i.e.
    # engine declared no policy). Set from _personality below so a malformed/missing BLASTBOX_NETPOLICY_*
    # -- which resolve_net_policy fails-closed to 'none' -- is what _process compares against, not the raw
    # spec name (else a job matching the raw name runs on a sealed worker instead of being rejected).
    _resolved_net_policy: str | None = None
    if engine_spec is not None:
        from blastbox.host.dispatch import Dispatcher   # lazy: dispatch<->vm_dispatch are independent
        from blastbox.host.netpolicy import parse_personalities, resolve_net_policy

        # The remote tier's egress is FIXED at the engine's provisioned personality (the dispatcher
        # already FAILs jobs whose effective policy != this). Tell the remote worker's inner sandbox
        # whether that personality grants egress by injecting BLASTBOX_NET_EGRESS -- the SAME dispatcher-
        # owned env the cold path sets. Without it a bwrap/nsjail/nono inner sandbox on the remote box
        # keeps the image default (sealed) and fails closed even on an egress-provisioned tier.
        _registry = parse_personalities(os.environ)
        _personality = resolve_net_policy(
            job_net_policy=None, engine_default=(getattr(engine_spec, "net_policy", None) or "none"),
            registry=_registry, allow_override=False,
        )
        # resolved name to enforce against -- but ONLY when the engine actually declared a policy, so an
        # UNdeclared engine (net_policy None) stays enforcement-opt-out exactly as before.
        _resolved_net_policy = _personality.name if getattr(engine_spec, "net_policy", None) else None
        _net_env = {"BLASTBOX_NET_EGRESS": "1" if _personality.exit_driver not in ("none", "drop") else "0"}
        if _net_env["BLASTBOX_NET_EGRESS"] == "1":
            _place_egress(pool.runtime, tier)
        # For an httpproxy personality, inject the SAME validated HTTP_PROXY/HTTPS_PROXY the cold dispatcher
        # sets (Dispatcher._httpproxy_env) into the worker env -- else the inner sandbox is opened for egress
        # but proxy-aware clients get no proxy and go direct / fail, silently differing from the cold tier.
        # (Returns {} for non-httpproxy personalities, so it's a no-op for none/direct/inetsim.)
        _net_env.update(Dispatcher._httpproxy_env(_personality))
        # Forward the HOST-owned output caps to the worker. http_agent builds Limits.from_env() PER JOB and
        # rejects a result over ITS OWN metadata/artifact-bytes/file caps (HTTP 500) BEFORE returning the
        # tar -- so a cap the operator raised only on the DISPATCHER (for the host trust gate + extractor)
        # would still 500 at the agent unless it's also raised in the worker image. Forwarding closes that
        # drift: these are dispatcher-owned (merged LAST, a job param can't flip them).
        for _env_key, _cap in (("BLASTBOX_MAX_METADATA", max_metadata_bytes),
                               ("BLASTBOX_MAX_TOTAL_ARTIFACTS", max_output_bytes),
                               ("BLASTBOX_MAX_ARTIFACTS", getattr(limits, "max_artifacts", None)),
                               # per-artifact cap too: engines (detonate/urlgrab) read max_artifact_bytes
                               # during detonation, so an unforwarded raise silently TRUNCATES on the worker.
                               ("BLASTBOX_MAX_ARTIFACT", getattr(limits, "max_artifact_bytes", None))):
            if _cap is not None:
                _net_env[_env_key] = str(_cap)

        def sanitize(p: dict[str, str]) -> dict[str, str]:
            out = Dispatcher._sanitize_params(
                p, engine_spec.allowed_param_keys, engine_spec.reserved_param_keys,
                getattr(engine_spec, "default_params", None),
            )
            return {**out, **_net_env}   # dispatcher-owned, merged LAST so a job param can't flip it

    # host trust gate: re-seal the extracted output + verify engine/input-SHA/caps, then overwrite
    # metadata.json with the host-sealed envelope (recomputed hashes). Same gate the cold path runs.
    # It runs INSIDE the transport (make_remote_validate) BEFORE the slot is released clean, so a worker
    # that fails trust keeps its slot dirty and is retired instead of re-offered. The transport hands it
    # (input_path, out_dir); recompute the input SHA from the bytes actually POSTed (== job.input_sha256).
    # limits + engine are guaranteed non-None (fail-closed guard at the top), so the trust gate is ALWAYS
    # installed on this path -- trust_output_metadata=True is never set without it.
    def output_trust(input_path: Path, out_dir: Path, expected_sha: str | None,
                     owns: Callable[[], bool] | None = None) -> None:
        from blastbox.errors import EngineErrorEnvelope
        from blastbox.host.runtime.remote_http import ClaimLost
        from blastbox.host.trust import validate_worker_output
        # Compare the worker's sealed envelope against the AUTHORITATIVE ingress-recorded input SHA
        # (job.input_sha256), matching the cold/file-warm paths -- so a staged input that was
        # corrupted/replaced after submission is caught (the worker hashed different bytes). Fall
        # back to hashing the POSTed file only if the dispatcher didn't supply one.
        if not expected_sha:
            import hashlib
            h = hashlib.sha256()
            with open(input_path, "rb") as fh:
                for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                    h.update(chunk)
            expected_sha = h.hexdigest()
        env = validate_worker_output(output_dir=out_dir, input_sha256=expected_sha,
                                     engine=engine, limits=limits)
        if env.status == "engine_error":
            # the envelope VALIDATED (structure/hashes/input-sha) -> a healthy worker, a failed SAMPLE.
            # Distinct exception so the transport can release the slot clean (a malformed/unvalidatable
            # envelope raised a plain OutputTrustError above and stays dirty).
            detail = env.warnings[0].message if env.warnings else "engine_error"
            raise EngineErrorEnvelope(f"engine_error: {detail}")
        # Fence the metadata WRITE by claim ownership: if this (possibly long) remote attempt
        # outlived its claim and a peer recovered the job, DON'T overwrite the new owner's
        # metadata.json in the shared output dir. Raise -> job fails for this stale attempt, slot
        # retired dirty. Checked immediately before the write to shrink the TOCTOU to ~nothing.
        if owns is not None and not owns():
            # ClaimLost, NOT OutputTrustError: a peer owning the job says nothing about this
            # worker's output, which validated fine. Raising a trust error routed it into the
            # generic handler and convicted a healthy slot on every reclaim race (upstream, PR #82).
            # validated=True: the trust gate has ALREADY accepted this worker's output above, so
            # the run is positive evidence about the worker -- not merely "nothing was proven".
            raise ClaimLost("claim lost before host metadata write (peer recovered the job)",
                            validated=True)
        atomic_write_confined(out_dir, "metadata.json",
                              env.model_dump_json(by_alias=True).encode("utf-8"), mode=0o644)

    # A tier that declares it needs longer to resume than the claim window can ever grant is a
    # CONFIGURATION contradiction, not something the verdict logic can resolve: the hibernate tier
    # defaults to resume_timeout_s=180 against warm_claim_timeout_s=60, so a 90s thaw accumulates
    # full-duration failed probes for 60s and is convicted -- even though the tier budgeted 180 and
    # the watchdog reserves it. Three attempts to express this as a rule inside resume() each
    # produced the mirror of the previous bug (always-true, then almost-always-false, then
    # unreachable), because the rule was standing in for a config that cannot be satisfied. Say so
    # here instead, where it can actually be fixed. See issue #81.
    _tier_resume = getattr(getattr(pool.runtime, "cfg", None), "resume_timeout_s", None)
    if _tier_resume is None:
        _tier_resume = getattr(pool.runtime, "resume_timeout_s", None)
    if _tier_resume is not None and float(_tier_resume) > float(warm_claim_timeout_s):
        # Was a WARNING whose formula ("min(resume_timeout_s, remaining claim window)") is no longer
        # true and whose advice -- lower the tier's resume_timeout_s -- now directly SHRINKS
        # _thaw_budget, i.e. re-creates the truncation it was warning about. It also fired on the
        # shipped default (180 vs 60) at every dispatcher start. This shape is supported now.
        logger.debug(
            "vm_dispatch: %s declares resume_timeout_s=%.0fs against warm_claim_timeout_s=%.0fs -- "
            "expected; the thaw is granted in full outside the claim window (issue #81), so a slow "
            "wake is bounded at roughly one claim window plus one thaw and the job requeues rather "
            "than convicting a worker that was merely slow.",
            tier, float(_tier_resume), float(warm_claim_timeout_s),
        )

    validate = make_remote_validate(
        _claim, _release,
        output_dir_for=lambda in_path: in_path.parent.parent / "output",
        ssl_context=ssl_context,
        max_output_bytes=max_output_bytes,
        max_members=max_members,
        max_metadata_bytes=max_metadata_bytes,
        output_trust=output_trust,   # trust gate runs pre-release so a failed slot stays dirty
        timeout=worker_timeout_s,   # bound the transport by the operator's worker timeout, not the 600s default
    )
    return VmJobDispatcher(
        store, str(job_root), validate,
        engine=engine, worker_tier=tier,
        trust_output_metadata=True,   # preserve the host-sealed metadata.json the validator wrote
        sanitize_params=sanitize,
        fixed_net_policy=_resolved_net_policy,   # enforce against the RESOLVED (fail-closed) egress, not raw
        # the job's DEFAULT policy must ALSO be the RESOLVED name, matching fixed_net_policy + the worker's
        # actual egress: a malformed/undeclared BLASTBOX_NETPOLICY_* fails closed to "none" (worker sealed),
        # so an untargeted job should run SEALED (effective "none" == fixed "none"), as resolve_net_policy
        # intends -- NOT be rejected (raw "inspect" != "none"). In the normal case resolved == raw.
        engine_net_policy=_resolved_net_policy,
        # the parent heartbeat watchdog must cover the bounded claim WAIT + the in-claim RESUME (snapstart/
        # hibernate wake, up to the tier's resume_timeout_s) + the full detonation budget + the synchronous
        # post-job cleanup terminate (disposable AWS tiers, up to cli_timeout_s), so a slot claimed late,
        # slow to wake, or slow to terminate still gets its whole worker_timeout_s to run without a
        # post-success watchdog kill.
        validate_timeout_s=(warm_claim_timeout_s
                            + (float(_resume_to) if _resume_to is not None else 0.0)
                            + worker_timeout_s
                            + _seal_slack
                            + _cleanup_budget),
        # sole_owner recovers a claim that crashed in the tiny window BETWEEN claim and the
        # worker_runtime="warm" stamp -- but it makes maintenance FAIL any stale RUNNING job for this
        # engine, which would clobber a COLD dispatcher's live jobs if one shares the store. Default OFF
        # (shared-store safe); opt in with BLASTBOX_DISPATCH_SOLE_OWNER=1 ONLY for a network-ONLY store.
        sole_owner=(os.environ.get("BLASTBOX_DISPATCH_SOLE_OWNER") or "").strip().lower()
                   in ("1", "true", "yes", "on"),
        # same stale-queued TTL the cold Dispatcher honors -- bounds a job pinned to a tier no remote
        # dispatcher serves (else its untrusted input lingers forever in a remote-only deployment).
        max_queued_age_s=float(os.environ.get("BLASTBOX_MAX_QUEUED_AGE_S") or "0"),
        concurrency=concurrency,
        job_retention_s=job_retention_s,
    )
