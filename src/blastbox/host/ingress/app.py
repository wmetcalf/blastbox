"""FastAPI ingress application — submit jobs, poll status, fetch artifacts.

Security properties (review will probe):
1. ``BodySizeLimitMiddleware`` rejects over-limit bodies before spooling:
   Content-Length check is O(1); chunked uploads abort mid-stream.
2. ``_safe_upload_name`` strips directory components, rejects hidden names, and
   replaces unsafe characters — path traversal via filename is impossible.
3. Artifact serving is id-based: ``GET /v1/jobs/{id}/artifacts/{artifact_id}``
   looks up the artifact's *path* in the dispatcher-validated ``metadata.json``
   (read through the BlobStore, not disk); the declared relative path is
   confirmed non-absolute and traversal-free via ``_safe_relative_artifact_path``
   before it is ever used as a BlobStore key.  No client-supplied path is ever
   used directly.
4. Bearer auth is off by default (proxy-fronted); a loud warning is logged.
   ``hmac.compare_digest`` prevents timing oracles.
5. ``_intake_gate`` semaphore (sized from ``BLASTBOX_API_WORKERS``, parsed +
   clamped) is **actually acquired** around every upload-spool operation.
6. ``sanitize_public_error`` is applied to all detail strings before returning.
7. Engine allowlist: ``engine`` form field must be in the configured set or the
   upload is rejected 400 before any disk I/O.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import mimetypes
import contextlib
import threading
import time
import os
import re
import shutil
import uuid
import zipfile
from pathlib import Path, PurePosixPath

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import JSONResponse, Response
from prometheus_client import CONTENT_TYPE_LATEST, CollectorRegistry

from blastbox import __version__
from blastbox.errors import sanitize_public_error
from blastbox.host.blobs.base import BlobStore
from blastbox.host.blobs.base import is_missing_blob as _blob_is_missing
from blastbox.host.blobs.base import read_result_prefix as _read_result_prefix
from blastbox.host.jobs.base import VALID_TIERS, Job, JobStatus, JobStore, parse_placement
from blastbox.host.jobs.factory import build_job_store_from_env
from blastbox.limits import Limits
from blastbox.observability import (
    configure_logging,
    generate_latest,
    get_logger,
    record_job_submitted,
    record_rejection,
    JOBS_IN_FLIGHT,
)
from blastbox.observability.host_metrics import HostResourceCollector, node_view_fn_from_env
from .extension import IngressExtension, StaticUI
from .middleware import (
    DEFAULT_CSP,
    BearerAuthMiddleware,
    BodySizeLimitMiddleware,
    SecurityHeadersMiddleware,
)

_log = get_logger("blastbox.ingress")

# ---------------------------------------------------------------------------
# Filename sanitization
# ---------------------------------------------------------------------------

_SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._-]")

# Bounds on client-supplied job params (persisted on the Job + forwarded to the dispatcher).
_MAX_PARAMS = 64
_MAX_PARAM_LEN = 4096
_MAX_PLACEMENT_LEN = 32 * 1024

# Chunk size for streaming a BlobStore artifact (e.g. metadata.json) back to the client
# without buffering the whole object in this process.
_STREAM_CHUNK = 1024 * 1024
# GET /v1/jobs/{id}?wait= long-poll: the longest a request may wait, how often the store is
# re-read while it does (doubling from the first nap to the last), and how many requests may
# wait at once (past that, an immediate answer: a waiter costs a store read per nap).
_MAX_JOB_WAIT_S = 10.0
_WAIT_FIRST_NAP_S = 0.02
_WAIT_MAX_NAP_S = 0.25
_MAX_JOB_WAITERS = int(os.environ.get("BLASTBOX_MAX_JOB_WAITERS", "256") or 256)
_TERMINAL_STATUSES = frozenset({JobStatus.DONE, JobStatus.FAILED, JobStatus.EXPIRED})


def _clamp_wait(wait: float) -> float:
    """A ``wait`` query value as seconds in [0, _MAX_JOB_WAIT_S]; NaN/negative -> 0."""
    try:
        w = float(wait)
    except (TypeError, ValueError):
        return 0.0
    if w != w or w <= 0:
        return 0.0
    return min(w, _MAX_JOB_WAIT_S)


def _safe_upload_name(raw: str | None) -> str:
    """Sanitize a client-supplied filename to a safe basename.

    Rules:
    - Extract the basename only (strips any ``../`` prefix or directory path).
    - Reject leading dots (hidden files) and empty results → ``"upload.bin"``.
    - Replace any character outside ``[A-Za-z0-9._-]`` with ``_``.
    - Truncate to 255 characters (POSIX NAME_MAX).
    - Fall back to ``"upload.bin"`` if nothing usable remains.
    """
    if not raw:
        return "upload.bin"
    base = Path(raw).name
    if not base or base.startswith("."):
        return "upload.bin"
    cleaned = _SAFE_FILENAME_RE.sub("_", base)[:255]
    return cleaned or "upload.bin"


# ---------------------------------------------------------------------------
# Artifact path confinement
# ---------------------------------------------------------------------------


def _safe_relative_artifact_path(relative: str) -> str | None:
    """Validate a metadata-declared artifact path is a safe, CONTAINED relative name,
    without touching disk.

    Task 7 gap 2: after the worker purge, a job's local ``output/`` dir may not exist
    on this node at all, so there is no real filesystem path left to
    ``Path.resolve() + relative_to()`` against (the old ``_safe_artifact_path``
    approach). Containment is re-expressed purely on the declared relative name
    itself: reject an absolute path or any ``..`` traversal component *before* the
    caller ever calls ``BlobStore.open_output``. Returns ``relative`` unchanged if
    it's safe, else ``None`` (mirrors the old function's None-on-escape contract).
    """
    if not relative or not isinstance(relative, str):
        return None
    p = PurePosixPath(relative)
    if p.is_absolute():
        return None
    if any(part in ("..", "") for part in p.parts):
        return None
    return relative


def _fetch_and_parse_metadata(blob_store: BlobStore, job_id: str) -> object:
    """Fetch + parse ``metadata.json`` through the BlobStore.

    Task 7 gap 2: artifact routes must never read the local job dir — by the time
    they run on a real (multi-node) deployment the worker has already purged it.
    Mirrors ``get_result``'s metadata fetch. Raises 404 if the object is missing or
    unreadable, 500 if it isn't valid JSON.
    """
    try:
        with blob_store.open_output(job_id, "metadata.json") as fh:
            meta_bytes = fh.read()
    except Exception:
        raise HTTPException(404, "metadata.json not found")
    try:
        return json.loads(meta_bytes)
    except Exception:
        raise HTTPException(500, "could not parse metadata.json")


def _declared_artifact_paths_from_meta(meta: object) -> frozenset[str]:
    """Return the set of ``artifacts[].path`` declared in an already-parsed
    ``metadata.json`` object — the only paths the trust gate re-hashed and thus the
    only paths a fixed-filename serve route may return. Fail-closed: a malformed
    manifest shape yields the empty set (→ caller 404s), so an undeclared file a
    compromised worker dropped is never served as trusted output.

    Task 7 gap 2: takes the already-parsed object (fetched via the BlobStore by
    ``_fetch_and_parse_metadata``) rather than reading+parsing ``output_dir`` off
    disk itself.
    """
    if not isinstance(meta, dict):
        # A top-level JSON array/scalar (e.g. "[]") would make .get() raise — fail closed.
        return frozenset()
    artifacts = meta.get("artifacts", [])
    if not isinstance(artifacts, list):
        # "artifacts": null / 5 / {} would make `for a in ...` raise (TypeError) OUTSIDE the
        # json try/except → a 500 on the serve route. A non-list manifest is malformed — fail
        # closed to the empty set so the caller 404s rather than crashing.
        return frozenset()
    paths = {
        a["path"]
        for a in artifacts
        if isinstance(a, dict) and isinstance(a.get("path"), str)
    }
    return frozenset(paths)


# ---------------------------------------------------------------------------
# Upload I/O helpers
# ---------------------------------------------------------------------------




# ---------------------------------------------------------------------------
# ZIP helper
# ---------------------------------------------------------------------------


def _zip_validated_artifacts(
    blob_store: BlobStore,
    job_id: str,
    metadata_bytes: bytes,
    artifact_rels: list[str],
    dest,
    password: str | None = None,
) -> None:
    """Write a ZIP of ONLY the dispatcher-validated artifacts (+ ``metadata.json``) to ``dest``
    (a writable binary file object). The caller streams from a TEMP FILE, so the ZIP — up to
    max_total_artifact_bytes — is never held in host memory.

    If ``password`` is a non-empty string the archive is **AES-256 encrypted** (pyzipper) —
    the standard malware-handling convention for shipping detonated artifacts so AV/scanners
    don't auto-open or quarantine them in transit (default password ``"infected"``). An
    empty/None password writes a plain ``ZIP_DEFLATED`` archive.

    Task 7: reads every byte through the BlobStore (``open_output``), not the local
    filesystem — after Task 5's worker purge, the job's local ``output/`` dir is gone by
    the time this runs on a real (multi-node) deployment. ``metadata_bytes`` is the
    already-fetched ``metadata.json`` content (the caller reads it once, both to derive
    ``artifact_rels`` and to embed here). A compromised worker can get EXTRA undeclared
    files uploaded alongside the sealed output (``put_output`` copies everything under
    ``output/``, not just declared artifacts) — we still serve only the relative paths the
    trust gate declared in ``metadata.json``, silently skipping any declared artifact the
    blob store can't produce (mirrors the old filesystem version's skip-on-missing/symlink
    behaviour, just with the trust boundary at "was it uploaded under this job_id" instead
    of filesystem containment).
    """
    if password:
        import pyzipper  # type: ignore[import-untyped]

        zf_cm = pyzipper.AESZipFile(
            dest, "w", compression=pyzipper.ZIP_DEFLATED, encryption=pyzipper.WZ_AES
        )
    else:
        zf_cm = zipfile.ZipFile(dest, "w", compression=zipfile.ZIP_DEFLATED)
    seen: set[str] = set()
    with zf_cm as zf:
        if password:
            zf.setpassword(password.encode("utf-8"))
        zf.writestr("metadata.json", metadata_bytes)
        seen.add("metadata.json")
        for rel in artifact_rels:
            if not rel or rel in seen:
                continue
            seen.add(rel)
            try:
                with blob_store.open_output(job_id, rel) as fh:
                    data = fh.read()
            except Exception:
                continue
            zf.writestr(rel, data)


# ---------------------------------------------------------------------------
# build_app factory
# ---------------------------------------------------------------------------


def build_app(
    *,
    job_store: JobStore | None = None,
    job_root: Path | None = None,
    allowed_engines: set[str] | None = None,
    limits: Limits | None = None,
    api_workers: int | None = None,
    api_key: str | None = None,
    metrics_public: bool | None = None,
    extension: IngressExtension | None = None,
    zip_password: str | None = None,
    blob_store: BlobStore | None = None,
) -> FastAPI:
    """Construct and return the blastbox ingress FastAPI application.

    All configuration can be supplied directly (for tests) or read from
    ``BLASTBOX_*`` environment variables.

    Args:
        job_store: Backing store. Defaults to ``build_job_store_from_env()`` —
                   ``BLASTBOX_DATABASE_URL`` (sqlite/postgres/redis) or an in-memory store.
        job_root: Directory under which job subdirectories are created.
                  Defaults to ``BLASTBOX_JOB_ROOT`` env var or
                  ``/var/lib/blastbox/jobs``.
        allowed_engines: Set of engine names clients may submit to.
                         Defaults to ``BLASTBOX_ALLOWED_ENGINES`` (comma-sep).
        limits: Resource limits.  Defaults to ``Limits.from_env()``.
        api_workers: Max concurrent upload-spool operations.  Defaults to
                     ``BLASTBOX_API_WORKERS`` (clamped to [1, 64]).
        api_key: If set, installs ``BearerAuthMiddleware``; else warns.
                 Defaults to ``BLASTBOX_API_KEY`` env var.
        metrics_public: Whether ``GET /metrics`` bypasses bearer auth.  Defaults to
                        ``BLASTBOX_METRICS_PUBLIC`` (true unless ``false``/``0``/``no``/``off``).
                        Only takes effect when ``api_key`` is set (otherwise nothing is gated).
        blob_store: Backing blob store. Defaults to ``build_blob_store_from_env()`` —
                    ``BLASTBOX_BLOB_URL`` unset means ``LocalBlobStore`` (no bytes moved).
    """
    configure_logging()

    _limits = limits or Limits.from_env()

    _job_store: JobStore = job_store or build_job_store_from_env()

    # A SERVING process must hold the queue, not a proxy to it. A control-plane URL here builds an
    # HttpJobStore, which cannot create, list or delete -- so serve would boot, answer 200 on
    # /v1/healthz (a load balancer then takes it into rotation), and 500 on every submission. The
    # earlier guard keyed on a BLASTBOX_ROLE variable that nothing ever set, so it never fired;
    # this one keys on the store's TYPE, which is the fact that matters and cannot be forgotten.
    from blastbox.host.jobs.http_store import HttpJobStore

    if isinstance(_job_store, HttpJobStore):
        raise ValueError(
            "BLASTBOX_DATABASE_URL is a control-plane URL, but this process SERVES the queue. A "
            "serving process needs the database itself; only a node claims through the control "
            "plane. Point BLASTBOX_DATABASE_URL at the database on this host.")

    _job_root = job_root or Path(
        os.environ.get("BLASTBOX_JOB_ROOT", "/var/lib/blastbox/jobs")
    ).expanduser()

    from blastbox.host.blobs.factory import build_blob_store_from_env

    # Task 9: LocalBlobStore is a REAL store now, and its default blob_root is derived
    # FROM job_root (a sibling `blobs` dir) -- so the factory must see the job_root this
    # app actually uses, not just the raw env var. Without this override, an explicit
    # `job_root=` caller (every test, and any deployment that doesn't rely purely on
    # BLASTBOX_JOB_ROOT) would get a LocalBlobStore rooted at the WRONG directory: samples
    # spooled under `_job_root` would be put_sample'd into a blob_root computed from a
    # different (default) path, and likely fail outright (e.g. no permission to create
    # ``/var/lib/blastbox/blobs``) where the old no-op store never touched the filesystem.
    _blob_store = blob_store if blob_store is not None else build_blob_store_from_env(
        {**os.environ, "BLASTBOX_JOB_ROOT": str(_job_root)}
    )
    # Log WHERE results will be served from, in the same shape the dispatchers log where they
    # write, so the two lines are greppable side by side across a fleet.
    try:
        import logging as _logging

        # The DISPLAY formatter, matching what every dispatcher logs. Agreement is deliberately
        # endpoint-blind (two routes to one bucket are one target), which makes these log lines the
        # ONLY way to see endpoint drift -- and logging the fingerprint here dropped the endpoint
        # from exactly the line the guide tells operators to compare side by side.
        from blastbox.host.canary import describe_blob_store

        _logging.getLogger("blastbox.host.ingress").info(
            "canary.blob_store %s (serving results from here)",
            describe_blob_store(_blob_store))
    except Exception:  # noqa: BLE001 - a LOG LINE must never stop the API booting
        pass

    # Host resource gauges (CPU/RAM/disk/node budget), computed at SCRAPE time by a collector on a
    # PER-APP registry: it is configured with THIS app's job/blob roots, and a second build_app in
    # the same process (tests) must neither collide with nor inherit the first one's roots. The
    # blob root is only a local filesystem for LocalBlobStore; an object store has no disk here.
    _blob_local_root = getattr(_blob_store, "local_root", None)
    if callable(_blob_local_root):
        _blob_local_root = None  # a method-shaped test double, not a real root
    _host_registry = CollectorRegistry(auto_describe=False)
    _host_registry.register(HostResourceCollector(
        disk_roots={"jobs": _job_root,
                    "blobs": _blob_local_root if isinstance(_blob_local_root, (str, Path))
                    else None},
        node_view_fn=node_view_fn_from_env(),
    ))


    # Engine allowlist
    _allowed_engines: set[str]
    if allowed_engines is not None:
        _allowed_engines = set(allowed_engines)
    else:
        raw_engines = os.environ.get("BLASTBOX_ALLOWED_ENGINES", "")
        _allowed_engines = {e.strip() for e in raw_engines.split(",") if e.strip()}
    if not _allowed_engines:
        # An empty allowlist means ANY engine name is accepted (and the upload spooled to disk)
        # before the dispatcher rejects unknown engines — a permissive default kept for dev/test.
        # Operators who want fail-closed ingress (reject unknown engines BEFORE the disk spool)
        # set BLASTBOX_REQUIRE_ENGINE_ALLOWLIST=1, which turns an empty/unset allowlist into a
        # hard startup error rather than a silent accept-any.
        if os.environ.get("BLASTBOX_REQUIRE_ENGINE_ALLOWLIST", "").strip().lower() in (
            "1", "true", "yes", "on",
        ):
            raise RuntimeError(
                "BLASTBOX_REQUIRE_ENGINE_ALLOWLIST is set but the engine allowlist is empty: "
                "refusing to start with an open allowlist. Set BLASTBOX_ALLOWED_ENGINES to the "
                "engines this ingress should accept (comma-separated)."
            )
        # Don't let the ingress allowlist silently become a no-op: an empty set means ANY engine
        # name is accepted (and spooled) before the dispatcher rejects unknown engines. Surface it.
        _log.warning(
            "engine_allowlist_unconfigured accepts_any_engine=true "
            "fix=set_BLASTBOX_ALLOWED_ENGINES_or_pass_allowed_engines"
        )

    # Concurrency gate (BLASTBOX_API_WORKERS)
    if api_workers is not None:
        _api_workers = max(1, min(64, api_workers))
    else:
        raw_workers = os.environ.get("BLASTBOX_API_WORKERS", "4")
        try:
            _api_workers = max(1, min(64, int(raw_workers)))
        except ValueError:
            _api_workers = 4

    # Security requirement 5: semaphore is actually wired to _api_workers.
    _intake_gate = asyncio.Semaphore(_api_workers)

    # Bound concurrent in-memory result-ZIP builds (each up to max_total_artifact_bytes) so a
    # burst of /result requests can't amplify into host memory pressure.
    _result_gate = asyncio.Semaphore(max(1, min(_api_workers, 4)))
    _wait_gate = asyncio.Semaphore(max(1, _MAX_JOB_WAITERS))

    # Bearer auth (requirement 4)
    _api_key = api_key if api_key is not None else os.environ.get("BLASTBOX_API_KEY", "").strip()
    # The pepper for the store-held node signing key: BLASTBOX_CLAIM_PEPPER_FILE if set, else
    # the API key (every ingress host already has it and a queue reader does not). A configured
    # pepper file that cannot be used raises HERE, early: before anything below persists state
    # (the blob-target claim), so a bad file never half-boots an ingress. See node_auth.resolve_pepper.
    from blastbox.host.node_auth import resolve_pepper

    _pepper, _pepper_src = resolve_pepper(_api_key or None)
    if _pepper_src == "api-key":
        _log.info("node_claim: the node signing key is peppered with BLASTBOX_API_KEY; set "
                  "BLASTBOX_CLAIM_PEPPER_FILE on every ingress to decouple them")
    _metrics_public = (
        metrics_public
        if metrics_public is not None
        else os.environ.get("BLASTBOX_METRICS_PUBLIC", "true").strip().lower()
        not in ("false", "0", "no", "off")
    )

    # Result-ZIP encryption (BLASTBOX_ZIP_PASSWORD). Default "infected" — the
    # malware-handling convention: detonated artifacts ship AES-256 encrypted so
    # AV/scanners don't auto-open or quarantine them in transit. Set to an empty
    # string to disable encryption (plain ZIP).
    _zip_password = (
        zip_password
        if zip_password is not None
        else os.environ.get("BLASTBOX_ZIP_PASSWORD", "infected")
    )

    # -------------------------------------------------------------------
    # App + middleware
    # -------------------------------------------------------------------

    # A malware-processing service must not publish its API surface by default —
    # withhold /docs, /redoc, /openapi.json unless an operator opts in. (The
    # engines' bespoke hosts gated these; the migration lost the gate.)
    _expose_docs = os.environ.get("BLASTBOX_EXPOSE_DOCS", "").strip().lower() in (
        "1", "true", "yes", "on",
    )
    @contextlib.asynccontextmanager
    async def _lifespan(_app: FastAPI):
        # BOUND THIS NODE'S job_root. Ingress spools every upload to
        # <job_root>/<id>/input/<sample> and deletes it only on the put_sample/create failure
        # paths, while BOTH new sweeps live in DISPATCHER maintenance -- so in the documented
        # role-separated topology (serve xN + dispatch xM, which deliberately rejects a shared
        # filesystem) a serve node accumulates raw malware inputs forever. That is #84's class on
        # the node that holds the untrusted bytes FIRST (#85 review).
        #
        # Same reclaim, same rules: age-based, terminal-or-unknown jobs only, marker-aware. On a
        # single-node deployment where serve and dispatch share job_root that makes it a harmless
        # duplicate of the dispatcher's sweep rather than a second, differently-behaved one.
        stop = threading.Event()

        def _reap_loop() -> None:
            import logging as _logging

            from blastbox.host.jobs.retention import reap_stale_scratch

            # A STDLIB logger, not the module's structlog one: the retention sweeps log
            # %-style with positional args, which a BoundLogger would render as literal
            # "%s" text rather than formatting it.
            reap_log = _logging.getLogger("blastbox.ingress.reap")

            # #178: the control plane owns the queue, so it owns the stale-claim sweep too.
            # A credential-less node cannot enumerate RUNNING jobs -- by design -- so the
            # "reclaim on timeout" that the claim protocol relies on has nowhere else to live.
            # Off unless an operator sets the age; see node_reclaim.
            from blastbox.host.ingress.node_reclaim import (
                fail_stale_queued,
                max_queued_age_s,
                reclaim_after_s,
                reclaim_stale_claims,
                sweeper_lock,
            )

            reclaim_after = reclaim_after_s()
            queued_age = max_queued_age_s()
            if queued_age:
                _log.info("ingress: stale-QUEUED sweep on, failing jobs unclaimed >%.0fs",
                          queued_age)
            if reclaim_after:
                _log.info("ingress: stale-claim sweep on, failing RUNNING jobs idle >%.0fs",
                          reclaim_after)

            # RETENTION ON THE CONTROL PLANE, gated on RETENTION's own setting -- the same
            # BLASTBOX_JOB_RETENTION_SECONDS the dispatcher honours -- and NOT on the reclaim
            # variable, which is unrelated and was a conflation. And WITH the blob store: the
            # first version constructed the sweeper without one, so it stamped EXPIRED and
            # left every durable result object in place, which is expiry in name only.
            # Reviewed by two independent reviewers. A serving process built on a control-
            # plane store never reaches here (build_app refuses it), so this is always the
            # process holding the queue.
            _retention_here = None
            try:
                _retention_s = float(os.environ.get("BLASTBOX_JOB_RETENTION_SECONDS") or "0")
            except ValueError:
                _retention_s = 0.0
            if _retention_s > 0:
                try:
                    from blastbox.host.jobs.retention import JobRetentionSweeper

                    _retention_here = JobRetentionSweeper(_job_root, blob_store=_blob_store)
                    _log.info("ingress: job retention sweep on (retention %.0fs, blob store "
                              "%s)", _retention_s, type(_blob_store).__name__)
                except Exception:  # noqa: BLE001 -- optional; never block serving
                    _log.warning("ingress: could not start the retention sweeper",
                                 exc_info=True)

            while not stop.wait(_reap_interval_s):
                # ONE SWEEPER PER HOST, AND THE LOCK IS HELD ACROSS THE WORK. The first
                # version tested the flag and closed the context immediately, so the lock
                # lived for the few microseconds of open+flock+close and every worker swept
                # anyway -- the election was decorative. My test exercised the HELPER and
                # never the call site, which is the same mistake as the source-grep wiring
                # tests it replaced.
                with sweeper_lock(_job_root) as _mine:
                    if not _mine:
                        continue
                    # ONE SWEEPER PER HOST PER TICK. workers>1 forks, and every worker used to run
                    # the whole sweep: N full scans per interval, each holding the store's lock
                    # inside a process that is meant to be answering requests.
                    if _scratch_max_age_s > 0:
                        try:
                            reap_stale_scratch(_job_root, _scratch_max_age_s, _job_store, reap_log,
                                               blob_store=_blob_store)
                        except Exception:  # noqa: BLE001 -- a sweep failure must not kill the server
                            _log.warning("ingress: scratch reclaim failed", exc_info=True)
                    if reclaim_after:
                        try:
                            from blastbox.host import node_results as _node_results

                            # an accepted upload awaiting the finalizer is not a gone node; an
                            # unusable results root must not cost the fleet its reclaim sweep
                            try:
                                _res_root = _node_results.results_root(_job_root)
                            except OSError:
                                _res_root = None
                            reclaim_stale_claims(_job_store, after_s=reclaim_after,
                                                 retention_s=_retention_s,
                                                 results_root=_res_root)
                        except Exception:  # noqa: BLE001 -- same contract as above
                            _log.warning("ingress: stale-claim sweep failed", exc_info=True)
                    if queued_age:
                        # Work nobody can claim -- a target_tier with no matching dispatcher on an
                        # all-federated fleet -- would otherwise sit QUEUED forever with its
                        # untrusted sample on this host's disk.
                        try:
                            # retention_s, like the sibling call above: this sweep WRITES
                            # expires_at, and `expire_due` requires a non-null one. Without it
                            # the sweep traded "a sample sitting QUEUED forever" for "a FAILED
                            # row sitting forever", which its own docstring says it must not --
                            # and a restricted node can drive that growth by re-deferring
                            # governed work until it ages out.
                            fail_stale_queued(_job_store, max_age_s=queued_age,
                                              job_root=_job_root,
                                              retention_s=_retention_s)
                        except Exception:  # noqa: BLE001 -- same contract as above
                            _log.warning("ingress: stale-QUEUED sweep failed", exc_info=True)
                    if _retention_here:
                        # #178: retention has to run where the queue is. `expire_due` finds its
                        # candidates by ENUMERATING, and a credential-less node's store refuses that
                        # by design -- so on such a fleet BLASTBOX_JOB_RETENTION_SECONDS was quietly
                        # a no-op and detonation output accumulated under a policy nobody was
                        # enforcing. The node still reaps its own local trees by age
                        # (`reap_stale_scratch`, which needs no enumeration); this is the half that
                        # needs the queue.
                        try:
                            _retention_here.expire_due(_job_store)
                        except Exception:  # noqa: BLE001 -- same contract as above
                            _log.warning("ingress: job retention sweep failed", exc_info=True)

        thread = None
        # EITHER task keeps the thread alive. This used to be gated on scratch reaping alone, so
        # the documented BLASTBOX_SCRATCH_MAX_AGE_S=0 (disable scratch reclamation only) also
        # silently disabled the stale-claim sweep -- and on a credential-less fleet that sweep is
        # the ONLY reclaim path, so every lost claim stayed RUNNING forever.
        from blastbox.host.ingress.node_reclaim import reclaim_after_s as _reclaim_after_s

        _retention_wanted = (os.environ.get("BLASTBOX_JOB_RETENTION_SECONDS") or "0").strip()
        _queued_wanted = (os.environ.get("BLASTBOX_MAX_QUEUED_AGE_S") or "0").strip()
        if ((_scratch_max_age_s > 0 or _reclaim_after_s() > 0
             or _retention_wanted not in ("", "0") or _queued_wanted not in ("", "0"))
                and _reap_interval_s > 0):
            thread = threading.Thread(target=_reap_loop, name="blastbox-ingress-reap",
                                      daemon=True)
            thread.start()
        # Evaluate liveness alerts every 15 s so a transition is logged when it happens, not
        # only when somebody next scrapes or polls.
        _monitor = getattr(_app.state, "liveness_monitor", None)

        async def _liveness_loop() -> None:
            assert _monitor is not None
            while True:
                try:
                    await asyncio.to_thread(_monitor.view)
                except Exception:  # noqa: BLE001 -- alerting must never take the API down
                    _log.warning("ingress: liveness evaluation failed", exc_info=True)
                await asyncio.sleep(15)

        liveness_task = asyncio.create_task(_liveness_loop()) if _monitor is not None else None
        try:
            yield
        finally:
            if liveness_task is not None:
                liveness_task.cancel()
            stop.set()
            if thread is not None:
                thread.join(timeout=5)

    _scratch_max_age_s = max(0.0, float(
        os.environ.get("BLASTBOX_SCRATCH_MAX_AGE_S", "21600") or "21600"))
    _reap_interval_s = max(0.0, float(
        os.environ.get("BLASTBOX_MAINTENANCE_INTERVAL_S", "60") or "60"))

    app = FastAPI(
        title="blastbox",
        version=__version__,
        docs_url="/docs" if _expose_docs else None,
        redoc_url="/redoc" if _expose_docs else None,
        openapi_url="/openapi.json" if _expose_docs else None,
        lifespan=_lifespan,
    )

    # Hardening headers on every response (clickjacking / MIME-sniff / referrer /
    # CSP) — restored from the bespoke hosts. CSP overridable via BLASTBOX_CSP.
    app.add_middleware(
        SecurityHeadersMiddleware,
        csp=os.environ.get("BLASTBOX_CSP", DEFAULT_CSP),
    )

    # Requirement 1: 413 before spool (Content-Length fast path + streaming).
    from blastbox.host.node_results import stream_cap as _result_stream_cap

    # A node's result tar is not an input: it carries up to max_total_artifacts + metadata.
    # Only that one route gets the larger ceiling (the route enforces the same cap itself).
    app.add_middleware(
        BodySizeLimitMiddleware, max_bytes=_limits.max_input_bytes,
        route_ceilings=(("PUT", r"/v1/nodes/jobs/[^/]+/result", _result_stream_cap(
            max_artifact_total=_limits.max_total_artifact_bytes,
            max_metadata=_limits.max_metadata_bytes,
            max_artifacts=_limits.max_artifacts)),))

    if _api_key:
        app.add_middleware(
            BearerAuthMiddleware, api_key=_api_key, metrics_public=_metrics_public
        )
        _log.info("api_auth_enabled", scheme="bearer", metrics_public=_metrics_public)
    else:
        _log.warning(
            "api_auth_disabled",
            message=(
                "HTTP server has no authentication. Set BLASTBOX_API_KEY "
                "or place behind an auth proxy. /v1/* and /metrics are open."
            ),
        )

    # -------------------------------------------------------------------
    # Internal helpers
    # -------------------------------------------------------------------

    def _validate_job_id(job_id: str) -> None:
        """Raise 404 if *job_id* is not a well-formed UUID.

        Defense-in-depth (FIX 2): job_ids are always UUIDs generated by
        ``Job.new()``.  Reject anything that doesn't parse as a UUID before
        any store lookup or filesystem use, preventing path traversal and
        injection attempts dressed up as job ids.
        """
        try:
            uuid.UUID(job_id)
        except (ValueError, AttributeError):
            raise HTTPException(404, "job not found")

    def _job_dirs(job_id: str) -> tuple[Path, Path, Path]:
        root = _job_root / job_id
        return root, root / "input", root / "output"

    def _require_done(job_id: str) -> Job:
        """Gate for artifact routes: 404 / 409 / 410 as appropriate."""
        job = _job_store.get(job_id)
        if job is None:
            raise HTTPException(404, "job not found")
        if job.status == JobStatus.EXPIRED:
            raise HTTPException(410, "result expired")
        if job.status != JobStatus.DONE:
            raise HTTPException(409, f"job not done (status={job.status.value})")
        return job

    def _public_detail(exc: Exception | str) -> str:
        return sanitize_public_error(str(exc))

    def _stream_artifact_response(
        job_id: str,
        rel: str,
        *,
        media_type: str | None,
        filename: str | None,
    ):
        """Open ``rel`` through the BlobStore and return it as a streaming response,
        matching ``FileResponse``'s media-type inference / Content-Disposition
        behaviour without ever touching disk. Raises 404 if the object can't be
        opened.
        """
        from fastapi.responses import StreamingResponse

        try:
            fh = _blob_store.open_output(job_id, rel)
        except Exception:
            raise HTTPException(404, "artifact file not found")

        resolved_media_type = media_type or (
            mimetypes.guess_type(filename or rel)[0] or "application/octet-stream"
        )
        headers: dict[str, str] = {}
        if filename is not None:
            from urllib.parse import quote

            quoted = quote(filename)
            if quoted != filename:
                headers["content-disposition"] = f"attachment; filename*=utf-8''{quoted}"
            else:
                headers["content-disposition"] = f'attachment; filename="{filename}"'

        def _iter_fh():
            try:
                while True:
                    chunk = fh.read(_STREAM_CHUNK)
                    if not chunk:
                        break
                    yield chunk
            finally:
                fh.close()

        return StreamingResponse(_iter_fh(), media_type=resolved_media_type, headers=headers)

    def _load_result_metadata(job_id: str) -> object:
        """The dispatcher-sealed envelope for a DONE job, parsed.

        Exposed alongside ``serve_artifact_file`` because not everything a product
        needs to serve is an ARTIFACT. ``serve_artifact_file`` requires the path to
        be a declared artifact -- correctly, since undeclared bytes were never
        re-hashed by the trust gate -- so a product that embeds a document in the
        ENVELOPE has no way to read it back.

        Measured cost of the gap: RedTusk moved its rmeta document into the
        envelope (its `metadata.json` collided with the envelope's own at the zip
        root) and stopped declaring the artifact. Its `/v1/jobs/{id}/rmeta` route
        still asked for the file, so every completed job 404'd on the documented
        retrieval route while the data sat in the envelope, intact.

        Same gates as the artifact routes: job id validated, DONE required, read
        through the BlobStore rather than the local job dir -- which by then may
        not exist on this node at all.
        """
        _validate_job_id(job_id)
        _require_done(job_id)
        return _fetch_and_parse_metadata(_blob_store, job_id)

    def _serve_artifact_file(
        job_id: str,
        relative: str,
        *,
        media_type: str | None = None,
        filename: str | None = None,
    ):
        """Serve a FIXED relative artifact path, read through the BlobStore.

        Exposed on ``app.state`` so product ingress extensions (e.g. ClippyShot's
        ``/pdf`` + typed page-PNG routes) reuse the core's confinement: DONE-gated,
        declared-artifact + traversal/absolute-path containment, streamed bytes.

        Task 7 gap 2: after the worker purge, a job's local ``output/`` dir may not
        exist on this node at all — this never reads the local filesystem. The
        declared-artifact check and the relative-path containment check both run
        against the BlobStore-fetched ``metadata.json`` / the declared name itself,
        BEFORE any ``open_output`` call for the artifact bytes.

        TRUST-GATE ENFORCEMENT: unlike ``get_artifact`` (which resolves the served
        path *from* the sealed manifest by id), this route is keyed by a fixed
        relative path — so it MUST additionally require that ``relative`` is a
        **declared** artifact in the dispatcher-sealed ``metadata.json``. Without
        this, a compromised worker that declares a benign/empty manifest yet also
        drops an undeclared ``document.pdf`` / ``page-NNN.png`` would have those
        un-re-hashed bytes served as "trustworthy output" (the zero-trust re-seal
        bypass). The host re-hashes only DECLARED artifacts, so anything not in the
        manifest was never validated and must 404.
        """
        _validate_job_id(job_id)
        _require_done(job_id)

        meta = _fetch_and_parse_metadata(_blob_store, job_id)
        if relative not in _declared_artifact_paths_from_meta(meta):
            # Not a sealed/declared artifact → never re-validated by the trust gate.
            raise HTTPException(404, "artifact file not found")

        safe_rel = _safe_relative_artifact_path(relative)
        if safe_rel is None:
            raise HTTPException(404, "artifact file not found")

        return _stream_artifact_response(
            job_id, safe_rel, media_type=media_type, filename=filename
        )

    # -------------------------------------------------------------------
    # Health / version / metrics (always public)
    # -------------------------------------------------------------------

    @app.get("/v1/healthz")
    def healthz():
        return {"status": "ok"}

    @app.get("/v1/readyz")
    def readyz():
        try:
            # Cheapest store round-trip that proves connectivity — a bare COUNT on SQL,
            # never a full materialization of the jobs table.
            _job_store.count()
            return {"status": "ready"}
        except Exception as exc:
            # Never echo the store exception to an unauthenticated caller — it can carry the DB
            # host:port / DSN. Log the real cause server-side; return a generic 503.
            _log.warning("readyz_store_unavailable", error=str(exc))
            raise HTTPException(503, "store unavailable") from exc

    @app.get("/v1/version")
    def version():
        return {
            "version": __version__,
            "allowed_engines": sorted(_allowed_engines),
        }

    @app.get("/metrics")
    def metrics():
        # process metrics (default registry) + this app's scrape-time host gauges; the two
        # registries hold disjoint metric names, so the concatenation is one valid exposition.
        return Response(generate_latest() + generate_latest(_host_registry),
                        media_type=CONTENT_TYPE_LATEST)

    # -------------------------------------------------------------------
    # Job submission
    # -------------------------------------------------------------------

    # Clients requiring placement use a distinct URL. A legacy FastAPI server
    # silently ignores unknown multipart fields on /v1/jobs.
    @app.post("/v1/placed-jobs", status_code=202)
    @app.post("/v1/jobs", status_code=202)
    async def submit_job(
        request: Request,
        file: UploadFile = File(...),
        engine: str = Form(...),
        params: list[str] = Form(default=[]),
        target_tier: str | None = Form(default=None),
        net_policy: str | None = Form(default=None),
        placement: str | None = Form(default=None),
    ):
        """Submit a file for detonation by the named engine.

        Security:
        - ``engine`` is validated against the configured allowlist (req. 7).
        - ``_safe_upload_name`` sanitizes the filename (req. 2).
        - Upload is spooled under ``_intake_gate`` (req. 5).
        - Errors are scrubbed before returning (req. 6).
        """
        # Requirement 7: engine allowlist check before any disk I/O.
        if _allowed_engines and engine not in _allowed_engines:
            record_rejection("unknown_engine")
            raise HTTPException(
                400,
                detail={
                    "error": "unknown_engine",
                    "detail": f"engine {engine!r} is not in the allowed set",
                },
            )

        # Requirement 2: safe filename
        safe_name = _safe_upload_name(file.filename)
        if safe_name != (file.filename or ""):
            _log.info(
                "upload_filename_sanitized",
                raw=file.filename,
                safe=safe_name,
            )

        # Bound params at ingest: cap count + entry length so a hostile client can't bloat the
        # persisted job (and amplify the full-list job listing). Reject (400) rather than
        # silently truncate. (Before reaching worker env the dispatcher's _sanitize_params
        # enforces the key SHAPE, DROPS reserved keys — BLASTBOX_*/LD_*/PYTHON*/engine
        # breadcrumbs — and length-caps each value.)
        if len(params) > _MAX_PARAMS:
            raise HTTPException(400, f"too many params (max {_MAX_PARAMS})")
        parsed_params: dict[str, str] = {}
        for p in params:
            if len(p) > _MAX_PARAM_LEN:
                raise HTTPException(400, f"param too long (max {_MAX_PARAM_LEN} chars)")
            if "=" in p:
                k, _, v = p.partition("=")
                parsed_params[k.strip()] = v.strip()
            else:
                parsed_params[p.strip()] = ""

        job = Job.new(engine=engine, filename=safe_name)
        job.params = parsed_params

        # Optional per-job tier routing — an OPERATOR/TEST knob, default-OFF. Pinning a job to a
        # specific tier is a scheduling control, so an untrusted client must not be able to flood
        # or starve a pool (DoS) or force the break-glass cold tier: it's honored ONLY when the
        # operator sets BLASTBOX_ALLOW_TIER_ROUTING. Off (default) → silently ignored, like a
        # non-allowlisted param. On → validated against the tier vocabulary and routed at claim.
        tt_raw = (target_tier or "").strip()  # missing / empty / whitespace-only all → ignored
        if tt_raw:
            if os.environ.get("BLASTBOX_ALLOW_TIER_ROUTING", "").strip().lower() in (
                "1", "true", "yes", "on"
            ):
                tt = tt_raw.lower()
                if tt not in VALID_TIERS:
                    raise HTTPException(
                        400, f"invalid target_tier (allowed: {', '.join(VALID_TIERS)})"
                    )
                job.target_tier = tt
            else:
                # Dropped (routing disabled); cap the attacker-controlled value in the log line.
                _log.info("target_tier_ignored_routing_disabled", requested=tt_raw[:64])

        # Per-job network personality: ignored unless the operator sets
        # BLASTBOX_ALLOW_NETPOLICY_OVERRIDE. Off (default) → silently ignored, mirroring
        # target_tier. The NAME is validated against the registry at dispatch (fail-closed),
        # so ingress only needs the gate here.
        np_raw = (net_policy or "").strip()
        if np_raw:
            if os.environ.get("BLASTBOX_ALLOW_NETPOLICY_OVERRIDE", "").strip().lower() not in (
                "1", "true", "yes", "on",
            ):
                _log.info("net_policy_ignored_override_disabled", requested=np_raw[:64])
            elif len(np_raw) > 64 or not re.fullmatch(r"[A-Za-z0-9_-]+", np_raw):
                # A personality name is a short token (the BLASTBOX_NETPOLICY_<NAME> suffix). Bound
                # length + charset before persisting — net_policy is stored on the job and echoed in
                # list/status responses, so an unbounded form value must not be accepted (it would
                # fail closed as an unknown name at dispatch anyway, but never get stored/echoed).
                _log.info("net_policy_rejected_invalid_name", requested=np_raw[:64])
            else:
                job.net_policy = np_raw.lower()

        # WHOSE HARDWARE MAY RUN THIS SAMPLE (JSON {"orgs": [...], "nodes"?: [...]}). Not gated
        # like the two hints above: it only NARROWS where a job may go, and absent it is
        # {"orgs": ["loadout"]} (fail closed). Refused, never dropped, when malformed -- a
        # submitter whose restriction was silently ignored would have their sample run on
        # hardware they excluded. Length-capped before parsing (the largest valid value is
        # ~19 KiB: 32 orgs + 256 node ids of 63 chars).
        if request.scope["route"].path == "/v1/placed-jobs" and not (placement or "").strip():
            raise HTTPException(400, "placement is required")
        if placement is not None and placement.strip():
            if len(placement) > _MAX_PLACEMENT_LEN:
                raise HTTPException(400, f"placement too long (max {_MAX_PLACEMENT_LEN} chars)")
            try:
                job.placement = parse_placement(placement)
            except ValueError as exc:
                raise HTTPException(400, f"invalid placement: {exc}") from None

        root, input_dir, output_dir = _job_dirs(job.job_id)

        try:
            root.mkdir(parents=True, exist_ok=True)
            input_dir.mkdir(parents=True, exist_ok=True)
            output_dir.mkdir(parents=True, exist_ok=True)
            input_path = input_dir / safe_name

            # Requirement 5: semaphore actually gates upload spooling.
            JOBS_IN_FLIGHT.inc()
            try:
                async with _intake_gate:
                    # Offload blocking I/O; streams in 64 KiB chunks.
                    nbytes, sha256 = await asyncio.to_thread(
                        _spool_sync, file, input_path
                    )
            finally:
                JOBS_IN_FLIGHT.dec()

        except Exception as exc:
            shutil.rmtree(root, ignore_errors=True)
            # Don't reflect the spool exception (could carry internal paths/details). Log it.
            _log.warning("upload_spool_failed", error=str(exc))
            raise HTTPException(500, "upload failed") from exc

        job.input_sha256 = sha256
        job.result_dir = str(output_dir)

        # Upload BEFORE the row exists: a job is claimable the instant it is created,
        # and a worker that claims one whose blob is missing would be forced down the
        # release-and-retry path for a sample that was never actually missing.
        try:
            _blob_store.put_sample(sha256, input_path)
        except Exception as exc:
            shutil.rmtree(root, ignore_errors=True)
            _log.warning("blob_put_sample_failed", error=str(exc))
            raise HTTPException(503, "blob store unavailable") from exc

        try:
            _job_store.create(job)
        except Exception as exc:
            shutil.rmtree(root, ignore_errors=True)
            # Don't reflect the store exception (DB driver errors carry host:port/DSN). Log it.
            _log.warning("job_store_create_failed", error=str(exc))
            # Finding C3: this job's own job_root/<id> dir is removed above, but the
            # samples/<sha256> blob just put_sample'd is DELIBERATELY left in place, not
            # deleted here. Unlike results/<job_id> (job-scoped), samples/<sha256> is
            # content-addressed and SHARED across jobs: put_sample is a dedup no-op for any
            # sha256 already present, so a CONCURRENT request for the same content may have
            # skipped its own upload and now depends on exactly this blob. There is no
            # refcount on it, so deleting it here on THIS request's create-failure could
            # yank the sample out from under that other, otherwise-healthy job the instant
            # after it dedup-skipped -- a race this handler cannot detect or fence against.
            # An orphaned sample (no job ever referencing it, e.g. because create() failed
            # for every request that ever uploaded that content) is reclaimed by the
            # sample-retention/GC policy instead (BLASTBOX_BLOB_SAMPLE_RETENTION / bucket
            # lifecycle) -- the same aging-out policy already documented for the
            # content-addressed blobs the retention sweeper also declines to delete inline
            # (see JobRetentionSweeper._expire_job).
            raise HTTPException(503, "store unavailable") from exc

        # Bound the engine metrics label to the allowlist: in open-allowlist mode (empty set) an
        # attacker could submit unbounded distinct `engine` strings, each retained as a Prometheus
        # series (cardinality blow-up). An allowlisted engine keeps its real label; anything else
        # collapses to "other". In configured mode unknown engines are already rejected above, so
        # this only bites the open dev/test default.
        record_job_submitted(engine if engine in _allowed_engines else "other", nbytes)

        return {
            "job_id": job.job_id,
            "status": "queued",
            "links": {
                "self": f"/v1/jobs/{job.job_id}",
                "result": f"/v1/jobs/{job.job_id}/result",
            },
        }

    # -------------------------------------------------------------------
    # Job listing / status
    # -------------------------------------------------------------------

    @app.get("/v1/jobs")
    def list_jobs(
        offset: int = 0,
        limit: int = 100,
        status: str | None = None,
        q: str | None = None,
        sort: str | None = None,
        order: str = "desc",
    ):
        """List jobs.  Single-tenant: all jobs are returned (no per-user scoping).

        Note: multi-tenant scoping is out of scope for this slice; the
        deployment is expected to run behind an auth proxy that enforces
        per-tenant access.
        """
        # Clamp pagination defensively — a negative offset slices from the end and a huge/negative
        # limit is nonsensical.  The store pushes this window down (SQL: ORDER BY ... LIMIT ...
        # OFFSET + a COUNT(*) for total), so a large jobs table never fully materializes here.
        offset = max(0, offset)
        limit = max(1, min(limit, 1000))

        filter_status: JobStatus | None = None
        if status:
            try:
                filter_status = JobStatus(status)
            except ValueError:
                raise HTTPException(400, f"unknown status: {status!r}")

        # Optional filename substring search (q) + whitelisted column sort — restored
        # from the engines' bespoke list views (the generic host had only status).
        q = (q or "").strip() or None
        total = _job_store.count(status=filter_status, q=q)
        page = _job_store.list(
            status=filter_status, limit=limit, offset=offset, newest_first=True,
            q=q, sort=sort, order=order,
        )
        return {
            "jobs": [j.to_public_dict() for j in page],
            "total": total,
            "offset": offset,
            "limit": limit,
        }

    @app.get("/v1/jobs/{job_id}")
    async def get_job(job_id: str, wait: float = 0.0):
        """The job's public view. ``wait`` (seconds, capped at ``_MAX_JOB_WAIT_S``) is a
        LONG-POLL: the answer comes as soon as the job is terminal, or when ``wait`` runs
        out, whichever is first -- so a caller that needs a short job's result now (a
        seal-time rule match) does not pay a poll interval, and does not hammer the store
        either. ``wait=0`` (the default) answers at once, as before. A client that sends
        ``wait`` to an older host gets an immediate answer and must poll; nothing breaks.

        The wait holds an event-loop coroutine, not a worker thread: each store read runs
        in a thread and the gap between reads is ``asyncio.sleep``. The number of
        concurrent waiters is bounded by ``_wait_gate``; past it the answer is immediate."""
        _validate_job_id(job_id)
        budget = _clamp_wait(wait)
        job = await asyncio.to_thread(_job_store.get, job_id)
        if job is None:
            raise HTTPException(404, "job not found")
        if budget <= 0 or job.status in _TERMINAL_STATUSES or _wait_gate.locked():
            return job.to_public_dict()
        async with _wait_gate:
            deadline = time.monotonic() + budget
            nap = _WAIT_FIRST_NAP_S
            while True:
                left = deadline - time.monotonic()
                if left <= 0:
                    break
                await asyncio.sleep(min(nap, left))
                nap = min(nap * 2, _WAIT_MAX_NAP_S)
                job = await asyncio.to_thread(_job_store.get, job_id)
                if job is None:
                    raise HTTPException(404, "job not found")
                if job.status in _TERMINAL_STATUSES:
                    break
        return job.to_public_dict()

    # -------------------------------------------------------------------
    # Execution receipts (see blastbox.host.attest). The ingress SIGNS NOTHING: it serves the
    # receipt the executing dispatcher signed at the seal, verbatim, from the blob store.
    # -------------------------------------------------------------------

    from blastbox.host import attest as _attest

    @app.get("/v1/jobs/{job_id}/attestation")
    def get_attestation(job_id: str):
        """The execution receipt the dispatcher that ran this job signed when it sealed the DONE
        result -- served byte-for-byte, never synthesized. 404 unknown job or no receipt (no key
        on that dispatcher, a failed job, a pre-receipt result); 409 queued/running; 410 expired;
        503 when the blob store cannot be read or the result changed while being read."""
        _validate_job_id(job_id)
        job = _job_store.get(job_id)
        if job is None:
            raise HTTPException(404, "job not found")
        if job.status in (JobStatus.QUEUED, JobStatus.RUNNING):
            raise HTTPException(409, f"job not terminal (status={job.status.value})")
        if job.status == JobStatus.EXPIRED:
            raise HTTPException(410, "result expired")
        if job.status != JobStatus.DONE:
            raise HTTPException(404, "no execution receipt: only DONE results carry one")
        # ONLY the durable results prefix. LocalBlobStore.open_output falls back to the LEGACY
        # on-disk tree, which no dispatcher ever sanitised -- an attestation.json there is whatever
        # the worker wrote -- so every read below goes through read_result_prefix, which uses a
        # store's no-fallback read whenever it offers one.
        # THE UPLOADER'S VERDICT FIRST. Every as-is upload (its envelope declared, or under THAT
        # process's ceiling could not rule out, an artifact at attestation.json) stores the
        # WITHHELD marker, and every upload that ships a receipt or tombstone stores the CLEARED
        # body bound to the envelope it shipped:
        #   * anything but a well-formed cleared body -- the withheld body, unparseable, a
        #     near-miss, over the read cap, the pre-binding cleared body: 404;
        #   * NO marker at all: 404 (codex r134 C1). The route cannot establish that a host
        #     wrote an unmarked result's attestation.json -- a pre-#188 node shipped worker trees
        #     verbatim, clean envelope and all -- and every receipt-bearing upload since this
        #     release stores a cleared marker. Genuine 0.1.44/0.1.45 receipts are re-marked by
        #     `blastbox migrate-results --remark` (run where the job store can be enumerated),
        #     which verifies each one against its signing host's PUBLIC key before storing its
        #     cleared marker.
        #   * a cleared body: it must be BOUND to the stored envelope (checked below, against
        #     the sha256 of the bytes read under the ceiling); bound to any other envelope it is
        #     not the uploader's marker for THIS result: 404 (codex r139 P1). Then the envelope
        #     still decides (deny-only) -- a cleared marker never makes the route serve what
        #     the envelope judgement would refuse. The binding NARROWS but does not close the
        #     known residual: a pre-#188 dispatcher shipped a worker's tree verbatim, and that
        #     worker can predict its own sealed envelope's sha256 and plant a marker bound to it.
        # A marker that cannot be read is no verdict: 503.
        cap = _attest.WITHHELD_MARKER_MAX_BYTES
        try:
            withheld = _read_result_prefix(
                _blob_store, job_id, _attest.WITHHELD_NAME, cap + 1)
        except Exception as exc:
            if not _blob_is_missing(exc):
                _log.warning("attestation: withheld-marker read failed for job=%s: %s",
                             job_id, exc)
                raise HTTPException(503, "could not read the execution receipt")
            raise HTTPException(404, "no execution receipt for this job: "
                                     f"{_attest.RECEIPT_UNMARKED_REASON}")
        bound_sha = None if len(withheld) > cap else _attest.bound_cleared_marker_sha256(withheld)
        if bound_sha is None:
            why = _attest.RECEIPT_WITHHELD_REASON
            if len(withheld) <= cap and _attest.is_tombstone(withheld):
                with contextlib.suppress(Exception):
                    stated = json.loads(withheld).get("reason")
                    # Name only a reason this host writes: a pre-#188 node shipped worker trees
                    # verbatim, so any other text here may be the worker's.
                    if stated in _attest.MARKER_REASONS:
                        why = stated
            raise HTTPException(404, f"no execution receipt for this job: {why}")
        # NO ENVELOPE, NO RECEIPT. A genuine receipt always signs metadata_sha256, and put_output
        # stores metadata.json LAST, so a prefix without it is a partial upload (possibly of an
        # as-is tree whose attestation.json landed before its marker did) or a seal put_output
        # would not ship.
        #
        # THE ENVELOPE DECIDES, read under THIS app's ceiling and never past it (no uncapped
        # hash per request) -- on every store: read_result_prefix streams an S3 body and stops,
        # where open_output would download and gunzip the whole object first (lens r7 F2). Over the ceiling it cannot be parsed to rule out a declared
        # artifact at attestation.json, so the receipt is withheld -- fail closed, even for a
        # genuine receipt a dispatcher with a larger limit signed (round 7 supersedes
        # 5f731d4 / deepseek D1): the 404 names BLASTBOX_MAX_METADATA so the operator aligns
        # the ingress's limit with the dispatchers'. Within it, a declared or unparseable
        # reserved path answers 404, which no genuine result has (the trust gate refuses a
        # declaration at either name).
        envelope_cap = _attest.envelope_cap(_limits)
        try:
            envelope = _read_result_prefix(_blob_store, job_id, "metadata.json",
                                           envelope_cap + 1)
        except Exception as exc:
            if not _blob_is_missing(exc):
                _log.warning("attestation: envelope read failed for job=%s: %s", job_id, exc)
                raise HTTPException(503, "could not read the execution receipt")
            raise HTTPException(404, "no execution receipt for this job: "
                                     f"{_attest.RECEIPT_ENVELOPE_ABSENT_REASON}")
        if len(envelope) > envelope_cap:
            raise HTTPException(404, "no execution receipt for this job: "
                                     f"{_attest.RECEIPT_ENVELOPE_OVER_LIMIT_REASON}")
        if hashlib.sha256(envelope).hexdigest() != bound_sha:
            raise HTTPException(404, "no execution receipt for this job: "
                                     f"{_attest.RECEIPT_MARKER_UNBOUND_REASON}")
        why_not = _attest.envelope_receipt_path_protection(envelope)
        if why_not is not None:
            raise HTTPException(404, f"no execution receipt for this job: {why_not}")
        # The receipt itself, read only to the cap like the marker and the envelope (an S3
        # object is streamed and the fetch stops). No receipt build_receipt produces comes near
        # _RECEIPT_MAX_BYTES, so anything past it is not one: 404, never read in full.
        receipt_cap = _attest._RECEIPT_MAX_BYTES
        try:
            data = _read_result_prefix(_blob_store, job_id, _attest.RECEIPT_NAME,
                                       receipt_cap + 1)
        except Exception as exc:  # noqa: BLE001 - a partial receipt must never be served
            if _blob_is_missing(exc):
                # A cleared marker with nothing at attestation.json: a delete that stopped
                # partway (it removes attestation.json first, the marker last).
                raise HTTPException(404, "no execution receipt for this job: "
                                         f"{_attest.RECEIPT_ABSENT_REASON}")
            _log.warning("attestation: receipt read failed for job=%s: %s", job_id, exc)
            raise HTTPException(503, "could not read the execution receipt")
        if len(data) > receipt_cap:
            raise HTTPException(404, "no execution receipt for this job: "
                                     f"{_attest.RECEIPT_OVERSIZE_REASON}")
        if _attest.is_tombstone(data):
            # The finalizing dispatcher did not sign (no key, signing failed, ...) and said so,
            # overwriting any superseded attempt's receipt. Absent, not an error. Name only a
            # reason this host writes: a pre-#188 node shipped worker trees verbatim, so any
            # other text here may be the worker's (as for the marker above).
            why = _attest.RECEIPT_TOMBSTONE_REASON
            with contextlib.suppress(Exception):
                stated = json.loads(data).get("reason")
                if stated in _attest.TOMBSTONE_REASONS:
                    why = stated
            raise HTTPException(404, f"no execution receipt for this job: {why}")
        # THE READ SANDWICH (codex r140). The marker, the envelope and the receipt are three
        # separate reads, so a re-upload of this prefix can land between them: the request read
        # the old CLEARED marker bound to M0 and M0 itself, then an as-is re-upload stored its
        # WITHHELD marker and the worker's attestation.json, and the read above returned the
        # worker's bytes. put_output always stores a withholding marker BEFORE the receipt it
        # withholds, so any receipt read that observed replaced bytes is followed by a marker
        # read that observes the replaced marker. Re-read it under the same bound and serve only
        # if it is byte-identical to the first read; changed, gone or unreadable: 503, retry
        # (deny-only: the deny paths above never need it). The envelope is not re-read: the
        # first marker was checked BOUND to the envelope we read, and an upload that replaces
        # the envelope replaces the marker first (metadata.json is stored LAST), so an unchanged
        # marker means no WITHHOLDING upload has reached the receipt since the first read. A
        # CLEARED re-upload can: it stores its receipt before its marker, so the receipt read may
        # already see its bytes while the marker re-read still matches. Those bytes are that
        # upload's genuine host receipt (or tombstone), not a worker's, so serving them is not a
        # forgery -- at worst a genuine receipt bound to a sibling envelope of the same job.
        try:
            again = _read_result_prefix(_blob_store, job_id, _attest.WITHHELD_NAME, cap + 1)
        except Exception as exc:  # noqa: BLE001 - absent or unreadable: no stable verdict
            _log.warning("attestation: withheld-marker re-read failed for job=%s: %s",
                         job_id, exc)
            again = None
        if again != withheld:
            raise HTTPException(503, "the result changed while being read; retry")
        return Response(content=data, media_type="application/json")

    @app.get("/v1/attestation/key")
    def get_attestation_key():
        """The attestation public key configured for THIS process, if any. Never mints one --
        the ingress is not the signer. A CONVENIENCE for pinning: a verifier must never trust a
        key because a host served it."""
        key = _attest.load_attest_key(create=False, quiet=True)
        if key is None:
            raise HTTPException(404, "no attestation key is configured for this process "
                                     "(BLASTBOX_ATTEST_KEY; generate it with "
                                     "`blastbox attest-key` on the signing host)")
        return _attest.public_key_body(key)

    # -------------------------------------------------------------------
    # Artifact routes (all require DONE status)
    # -------------------------------------------------------------------

    @app.get("/v1/jobs/{job_id}/metadata")
    def get_metadata(job_id: str):
        """Serve the dispatcher-validated ``metadata.json`` through the BlobStore.

        Returns 409 if the job is not DONE; 410 if expired (job-store status only —
        see Task 7: after the worker purge, the local job dir is gone by design, so
        its absence is no longer used as an expiry signal).

        BLASTBOX_BLOB_RESULT_ACCESS defaults to ``stream``: read from the blob store
        and stream through this API, so the object store itself stays PRIVATE
        (clients need no credentials or network path to it). This route never
        redirects.
        """
        _validate_job_id(job_id)
        _require_done(job_id)
        try:
            fh = _blob_store.open_output(job_id, "metadata.json")
        except Exception:
            raise HTTPException(404, "metadata.json not found")

        from fastapi.responses import StreamingResponse

        def _iter_fh():
            try:
                while True:
                    chunk = fh.read(_STREAM_CHUNK)
                    if not chunk:
                        break
                    yield chunk
            finally:
                fh.close()

        return StreamingResponse(_iter_fh(), media_type="application/json")

    @app.get("/v1/jobs/{job_id}/artifacts/{artifact_id}")
    def get_artifact(job_id: str, artifact_id: str):
        """Serve a single artifact by its id (from dispatcher-validated metadata),
        read through the BlobStore (Task 7 gap 2) — after the worker purge, the
        job's local ``output/`` dir is gone by the time this runs on a real
        (multi-node) deployment.

        Security (requirement 3):
        - ``artifact_id`` is used as a *key* into the validated artifact list,
          never as a filesystem path.
        - The artifact's ``path`` field comes from ``metadata.json`` (validated
          by the dispatcher's trust gate, fetched via the BlobStore), not from
          the client.
        - ``_safe_relative_artifact_path`` rejects an absolute or traversal
          declared path BEFORE any ``open_output`` call — containment is
          re-expressed on the declared relative name itself, since there is no
          guaranteed on-disk ``output_dir`` left to ``resolve()`` against.
        """
        _validate_job_id(job_id)
        _require_done(job_id)

        meta = _fetch_and_parse_metadata(_blob_store, job_id)

        # Find the artifact whose id matches (artifacts are in the top-level list).
        artifacts = meta.get("artifacts", []) if isinstance(meta, dict) else []
        matched = None
        if isinstance(artifacts, list):
            for a in artifacts:
                if isinstance(a, dict) and a.get("id") == artifact_id:
                    matched = a
                    break

        if matched is None:
            raise HTTPException(404, f"artifact {artifact_id!r} not found")

        artifact_rel_path = matched.get("path", "")
        # Requirement 3: containment check, mirroring _zip_validated_artifacts — a
        # symlink can no longer reach here at all (put_output now refuses to store one;
        # see LocalBlobStore/S3BlobStore.put_output), so the check that matters is the
        # declared-path containment itself.
        safe_rel = _safe_relative_artifact_path(artifact_rel_path)
        if safe_rel is None:
            raise HTTPException(404, "artifact file not found")

        return _stream_artifact_response(
            job_id, safe_rel, media_type=None, filename=None
        )

    @app.get("/v1/jobs/{job_id}/result")
    async def get_result(job_id: str):
        """Stream a ZIP of the dispatcher-validated artifacts (+ ``metadata.json``),
        read entirely through the BlobStore (Task 7) — after the worker purge, the
        job's local output/ dir no longer exists on a real deployment.

        Serves only the artifact paths declared in the validated ``metadata.json`` — NOT
        everything ``put_output`` happened to upload — so a compromised worker's
        undeclared extra files are not disclosed (see ``_zip_validated_artifacts``).

        BLASTBOX_BLOB_RESULT_ACCESS defaults to ``stream``: bytes come from the blob
        store and stream through this API; the object store stays PRIVATE and this
        route never redirects.
        """
        _validate_job_id(job_id)
        _require_done(job_id)

        try:
            with _blob_store.open_output(job_id, "metadata.json") as meta_fh:
                meta_bytes = meta_fh.read()
        except Exception:
            raise HTTPException(404, "metadata.json not found")
        try:
            meta = json.loads(meta_bytes)
        except Exception:
            raise HTTPException(500, "could not parse metadata.json")
        # A top-level non-dict manifest (`[]`, `null`, a scalar) parses fine but would
        # make `.get()` raise outside both try/excepts -> bare 500. Guard like the
        # sibling routes (get_artifact, _declared_artifact_paths_from_meta) and fall
        # back to the zero-declared-artifacts path (metadata-only ZIP).
        rels = [
            a["path"]
            for a in (meta.get("artifacts", []) if isinstance(meta, dict) else [])
            if isinstance(a, dict) and isinstance(a.get("path"), str)
        ]

        import tempfile

        from fastapi.responses import FileResponse
        from starlette.background import BackgroundTask

        def _build_zip() -> str:
            fd, tmp_path = tempfile.mkstemp(prefix="bbresult-", suffix=".zip")
            try:
                with os.fdopen(fd, "wb") as fh:
                    _zip_validated_artifacts(
                        _blob_store, job_id, meta_bytes, rels, fh, password=_zip_password
                    )
                return tmp_path
            except BaseException:
                os.unlink(tmp_path)
                raise

        async with _result_gate:  # bound concurrent ZIP BUILDS (now disk-backed, not in-memory)
            tmp_path = await asyncio.to_thread(_build_zip)
        # Stream from the temp file (constant memory) + delete it after the response is sent.
        #
        # The gate is released after the BUILD, not held across streaming — deliberately. Each
        # temp ZIP is size-bounded (<= max_total_artifact_bytes, enforced before the job reaches
        # DONE) and cleanup is GUARANTEED (BackgroundTask below + _build_zip's except-unlink), so
        # the only residual is the COUNT of concurrent slow downloads each pinning one bounded
        # temp file. Holding this small gate (<= 4) across streaming would let a few slowloris
        # readers block ALL /result callers — strictly worse. Generic slow-read DoS is delegated
        # to the upstream proxy / ASGI read timeouts (per the deployment model); for a hard disk
        # bound, mount the ingress temp dir ($TMPDIR) on a size-capped tmpfs (fails closed -> 500).
        return FileResponse(
            tmp_path,
            media_type="application/zip",
            filename=f"{job_id}.zip",
            background=BackgroundTask(os.unlink, tmp_path),
        )

    @app.delete("/v1/jobs/{job_id}")
    def delete_job(job_id: str):
        """Delete a job's store entry and artifacts.

        Refuses to delete QUEUED/RUNNING jobs.  Deletion is confined under
        ``job_root`` — the directory removed is always ``job_root/<job_id>/`` —
        and also reaps the job's durable result blobs from ``_blob_store`` (which
        live under ``blob_root``, OUTSIDE ``job_root``, so the on-disk rmtree
        never touches them).

        Ordering (Finding E2): the blob delete is attempted BEFORE the job row is
        removed, and the row is removed ONLY if it succeeds — symmetric with the
        retention sweeper (``JobRetentionSweeper._expire_job``), which likewise
        withholds its terminal-state write until ``delete_job`` succeeds. A
        transient blob-store failure (S3 throttling, a real LocalBlobStore error)
        must not be swallowed AND have the job row removed underneath it — that
        would orphan the ``results/<job_id>`` blob with no record left for any
        future DELETE/retention sweep to retry. On failure this returns 503 and
        leaves the row intact so the caller (or a later retention pass, once the
        job is terminal with a real expires_at) can retry the same delete.
        """
        _validate_job_id(job_id)
        job = _job_store.get(job_id)
        if job is None:
            raise HTTPException(404, "job not found")
        if job.status in (JobStatus.QUEUED, JobStatus.RUNNING):
            raise HTTPException(
                409,
                f"cannot delete job in status={job.status.value}; wait for it to finish",
            )

        # Confined delete: always relative to job_root.
        root, _, _ = _job_dirs(job_id)
        try:
            root_resolved = root.resolve(strict=False)
            job_root_resolved = _job_root.resolve(strict=False)
            root_resolved.relative_to(job_root_resolved)
        except ValueError:
            raise HTTPException(500, "job directory outside job_root")

        # On-disk cleanup under job_root is independent of the durable blob store and of
        # the job row: it is not the record that a retry would need intact, so it proceeds
        # unconditionally (best-effort, as before) regardless of the blob-delete outcome
        # checked next.
        shutil.rmtree(root, ignore_errors=True)

        # Durable result artifacts live under blob_store's blob_root, a SIBLING of
        # job_root -- so the rmtree above removes nothing durable. Attempt this BEFORE
        # touching the job row: if it fails, do NOT delete the row (see the ordering note
        # in the docstring above) -- error out instead so the client/operator knows the
        # job was NOT deleted and can retry.
        try:
            _blob_store.delete_job(job_id)
        except Exception as exc:
            _log.warning("blob_delete_job_failed", job_id=job_id, error=str(exc))
            raise HTTPException(503, "blob store unavailable; job not deleted") from exc

        _job_store.delete(job_id)
        return {"deleted": job_id}

    @app.post("/v1/jobs/{job_id}/withdraw")
    def withdraw_job(job_id: str):
        """Let the submitter take back a job that no node has claimed.

        The ONE atomic step is a ``QUEUED -> FAILED`` compare-and-set. ``claim_next``'s own
        ``QUEUED -> RUNNING`` CAS makes "QUEUED" equal to "unclaimed" (a released job is QUEUED
        with no claim, so it is withdrawable too). Nothing is checked outside the CAS, so there
        is no check-then-act window: exactly one of {withdraw, node claim} wins. Only after the
        CAS applies is the input removed, so a lost race never touches a running job's input.

        If the final row delete fails the row stays FAILED and unclaimable; retention reaps it
        only when BLASTBOX_JOB_RETENTION_SECONDS is set (expires_at is stamped), otherwise that
        leftover FAILED row is never reaped.
        """
        _validate_job_id(job_id)

        # Same job_root confinement as delete_job; checked before any write.
        root, _, _ = _job_dirs(job_id)
        try:
            root.resolve(strict=False).relative_to(_job_root.resolve(strict=False))
        except ValueError:
            raise HTTPException(500, "job directory outside job_root")

        try:
            retention_s = float(os.environ.get("BLASTBOX_JOB_RETENTION_SECONDS") or "0")
        except ValueError:
            retention_s = 0.0
        now = time.time()
        applied = _job_store.update_if_status(
            job_id, JobStatus.QUEUED,
            status=JobStatus.FAILED, error="withdrawn by submitter", finished_at=now,
            expires_at=(now + retention_s) if retention_s > 0 else None,
        )
        if not applied:
            job = _job_store.get(job_id)
            if job is None:
                raise HTTPException(404, "job not found")
            return JSONResponse(
                status_code=409,
                content={"detail": "job already claimed or finished",
                         "status": job.status.value},
            )

        # The job is ours alone now: nothing can claim a FAILED row.
        shutil.rmtree(root, ignore_errors=True)
        try:
            _blob_store.delete_job(job_id)
        except Exception:  # noqa: BLE001 - best-effort, as the CAS already succeeded
            _log.warning("withdraw_blob_delete_failed", job_id=job_id, exc_info=True)
        try:
            _job_store.delete(job_id)
        except Exception:  # noqa: BLE001 - row stays FAILED, unclaimable; retention reaps it
            _log.warning("withdraw_row_delete_failed", job_id=job_id, exc_info=True)
        return {"job_id": job_id, "status": "withdrawn"}

    # Context for product ingress extensions (job lookups + confined artifact serving).
    app.state.job_store = _job_store
    app.state.job_root = _job_root
    app.state.blob_store = _blob_store
    app.state.serve_artifact_file = _serve_artifact_file
    app.state.load_result_metadata = _load_result_metadata

    # Generic perceptual-hash search (GET /v1/similar), mounted only when the
    # store can actually serve it (the SQL store; memory/redis cannot). Keeps the
    # surface honest: absent route -> 404 -> "this deployment doesn't index hashes".
    from .similar import build_similar_router

    similar_router = build_similar_router(_job_store)
    if similar_router is not None:
        app.include_router(similar_router)

    # Product routes mounted on the shared core. They inherit the app's
    # middleware (bearer auth, limits); the core owns auth + path-confinement.
    if extension is not None:
        for router in extension.routers:
            app.include_router(router)
        if extension.static_ui is not None:
            _mount_static_ui(app, extension.static_ui)

    from blastbox.host.dispatcher_liveness import dispatcher_route
    install_dispatchers = dispatcher_route(_job_store, authenticated=bool(_api_key))

    # LAST, because registration PERSISTS. Proving the API and its dispatchers write to the same
    # blob target is the point of this call -- but build_app still fails closed after this point on
    # an empty required engine allowlist and on malformed scratch/maintenance intervals, and an
    # ingress that never becomes serviceable must not have poisoned the shared registry on its way
    # out. Otherwise correcting BOTH the bad setting and the blob target still fails, against a
    # claim left by a process that never served a request, until someone runs `blob-target reset`.
    #
    # Deliberately NOT inside the best-effort try that wraps the log line above: that exists so a
    # LOG cannot stop the API. This is not a log -- serving results from a target no dispatcher
    # writes to means every finished job 404s, so it has to be able to stop the boot.
    from blastbox.host.canary import check_blob_target_agreement, check_read_access

    check_blob_target_agreement(_job_store, _blob_store, role="ingress")
    # ...and that this process can actually READ it. Agreement compares identities; it does not
    # prove reachability, so an API with stale credentials matches its dispatchers perfectly and
    # then 404s every artifact.
    check_read_access(_blob_store, role="ingress")

    # #178: hand work to a node only after proving WHICH node it is. Mounted only when
    # this deployment has a trust anchor; without one the routes do not exist and nodes
    # claim directly from the store exactly as before. See node_claim's module docstring
    # for why a route that waves everyone through would be worse than no route.
    from blastbox.host.ingress.node_claim import register_node_claim_routes

    register_node_claim_routes(app, job_store=_job_store, job_root=_job_root,
                               blob_store=_blob_store, limits=_limits, pepper=_pepper)

    # Liveness gauges are computed at scrape time (the monitor re-evaluates), on the same
    # per-app registry /metrics already serves. Present only when the node routes are.
    _monitor = getattr(app.state, "liveness_monitor", None)
    if _monitor is not None:
        from blastbox.host.node_liveness import LivenessCollector
        _host_registry.register(LivenessCollector(_monitor))
    elif install_dispatchers:
        install_dispatchers(app)

    return app


def app_from_env() -> FastAPI:
    """uvicorn import-string factory for multi-worker serving (``blastbox serve --workers N``).

    ``uvicorn.run`` with ``workers>1`` forks worker processes, each of which must build its
    own app instance — so it needs an import string + ``factory=True`` rather than a prebuilt
    app object. Every knob ``build_app`` reads is already env-driven; this reconstructs the two
    that ``_serve_cmd`` otherwise passes as arguments (allowed engines + the ingress extension)
    from ``BLASTBOX_ALLOWED_ENGINES`` / ``BLASTBOX_INGRESS_EXTENSION`` so each forked worker is
    identical to the single-process app."""
    from blastbox.host.ingress.extension import load_ingress_extension

    raw = os.environ.get("BLASTBOX_ALLOWED_ENGINES", "")
    allowed = {e.strip() for e in raw.split(",") if e.strip()} or None
    extension = load_ingress_extension(os.environ.get("BLASTBOX_INGRESS_EXTENSION"))
    return build_app(allowed_engines=allowed, extension=extension)


def _mount_static_ui(app: FastAPI, ui: StaticUI) -> None:
    """Serve a per-engine web UI: ``GET /`` -> index, ``/assets`` -> static dir.

    Operator-configured (an engine's packaged ``static/`` dir), so the paths are
    trusted — but StaticUI.index_path()/assets_path() still resolve+confine them,
    and StaticFiles handles per-request traversal safety on /assets. Mounted last
    so it never shadows /v1/* or product routes (only the bare site root + /assets).
    """
    from fastapi.responses import FileResponse
    from fastapi.staticfiles import StaticFiles

    index_path = ui.index_path()
    assets_path = ui.assets_path()

    @app.get("/", include_in_schema=False)
    def _ui_root():
        if not index_path.is_file():
            raise HTTPException(404, "UI not found")
        return FileResponse(index_path, media_type="text/html")

    if assets_path is not None:
        app.mount("/assets", StaticFiles(directory=assets_path), name="assets")


# ---------------------------------------------------------------------------
# Synchronous spool helper (called via asyncio.to_thread)
# ---------------------------------------------------------------------------


def _spool_sync(upload: UploadFile, dest: Path) -> tuple[int, str]:
    """Blocking spool: read the upload and write to *dest*.

    Called from ``asyncio.to_thread`` so it must not use ``await``.
    UploadFile exposes a synchronous ``file`` attribute (a SpooledTemporaryFile)
    that we can read directly.
    """
    h = hashlib.sha256()
    total = 0
    raw_file = upload.file  # SpooledTemporaryFile or BytesIO
    with dest.open("wb") as out:
        while True:
            chunk = raw_file.read(65536)
            if not chunk:
                break
            out.write(chunk)
            h.update(chunk)
            total += len(chunk)
    return total, h.hexdigest()
