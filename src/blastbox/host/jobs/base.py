"""Generic Job model and JobStore protocol for the blastbox framework."""

from __future__ import annotations

import enum
import json
import math
import re
import time
import uuid
from builtins import list as _list  # explicit ref: JobStore.list shadows the builtin
from collections.abc import Collection
from dataclasses import asdict, dataclass, field
from typing import TYPE_CHECKING, Protocol, runtime_checkable

from blastbox.errors import sanitize_public_error

if TYPE_CHECKING:
    from blastbox.contract import Envelope


class JobStatus(str, enum.Enum):
    QUEUED = "queued"
    RUNNING = "running"
    DONE = "done"
    FAILED = "failed"
    EXPIRED = "expired"


@dataclass
class Job:
    """Engine-agnostic job record.

    ``params`` carries per-job engine options (analogous to ClippyShot's
    ``scan_options``).  ``result_summary`` carries a small engine-provided
    summary for listing endpoints (analogous to ClippyShot's ``pages_*`` /
    ``detected`` fields).  Neither leaks engine-specific concepts into the
    generic layer.
    """

    job_id: str
    engine: str                         # which engine handles this job
    filename: str                        # sanitized input basename
    status: JobStatus
    created_at: float
    started_at: float | None = None
    finished_at: float | None = None
    expires_at: float | None = None
    input_sha256: str | None = None
    result_dir: str | None = None       # server-set; stripped from public dict
    worker_runtime: str | None = None
    # The specific warm backend that ran the job ("firecracker"/"gvisor"); None for cold
    # (worker_runtime already carries the cold OCI runtime, runc/runsc). Both warm tiers
    # otherwise report worker_runtime="warm" indistinguishably — this disambiguates them.
    worker_tier: str | None = None
    # OPERATOR/TEST routing hint: when set, ONLY a dispatcher whose tier matches claims this
    # job ("cold"/"firecracker"/"gvisor"); None = any dispatcher (default). Honored at claim
    # by every backend; only settable at submit when BLASTBOX_ALLOW_TIER_ROUTING is on.
    target_tier: str | None = None
    # OPERATOR/CLIENT routing hint: the requested network personality name (a key in the
    # operator's BLASTBOX_NETPOLICY_<NAME> registry). None = use the engine default. Only
    # honored at submit when BLASTBOX_ALLOW_NETPOLICY_OVERRIDE is on; resolved fail-closed at
    # dispatch. Mirrors target_tier.
    net_policy: str | None = None
    # Eligibility timestamp: a job is only CLAIMABLE once wall-clock >= claimable_after (None =
    # immediately, the default). Set when a dispatcher DEFERS a job it can't run right now (e.g. a
    # cold job with no node-budget headroom) so it moves temporarily behind claimable work WITHOUT
    # mutating created_at (which is the submission time used for public ordering + max_queued_age).
    claimable_after: float | None = None
    # Durable count of on-demand sample-materialisation attempts (Task 4/5): incremented each
    # time the dispatcher releases a claim back to QUEUED after a BlobFetchError. Bounds that
    # release-retry loop -- once it reaches MAX_MATERIALISE_ATTEMPTS the dispatcher marks the
    # job FAILED instead of releasing again, so a PERMANENTLY missing sample reaches a terminal
    # state rather than looping release->reclaim->release forever. Must persist across releases
    # (hence a Job field, not an in-memory dispatcher counter) since a different node/thread may
    # reclaim the job on each attempt. 0 = no failed materialisation attempt yet.
    materialise_attempts: int = 0
    # LIFETIME pre-GO network setup failures of a networked warm job (net/1, DQ1), and whether
    # a guest already refused it (it convicts the base at most once per job). Persisted for the
    # same reason as materialise_attempts: any dispatcher -- or a restarted one -- may take the
    # next attempt. Never reset (a node write cannot lower either; the server clamps them).
    net_setup_attempts: int = 0
    net_refused: bool = False
    # How many times NODES released this job back to QUEUED (counted by the ingress, never
    # written by a node). The ingress FAILs the job on the release past
    # BLASTBOX_NODE_MAX_RELEASES, so a sample no node can run cannot bounce forever.
    node_releases: int = 0
    error: str | None = None
    # Per-claim ownership token: claim_next() stamps a fresh value on each QUEUED->RUNNING
    # transition; requeue clears it. Terminal/recovery writes CAS on (status, claim_id) so a
    # stale owner can't clobber a RECLAIMED job (status alone has an ABA hole across
    # RUNNING->QUEUED->RUNNING under multiple dispatchers).
    claim_id: str | None = None
    security_warnings: list[str] = field(default_factory=list)
    params: dict[str, str] = field(default_factory=dict)       # engine per-job options
    result_summary: dict | None = None  # small engine result summary for listing
    # WHOSE HARDWARE MAY RUN THIS SAMPLE: {"orgs": [...]} or {"orgs": [...], "nodes": [...]},
    # normalised by `parse_placement`. None means {"orgs": [DEFAULT_ORG]} -- fail closed, never
    # "anywhere". Set by the SUBMITTER only; deliberately not in node_claim.NODE_WRITABLE_FIELDS.
    # Read it through `placement_orgs` / `placement_nodes`, never directly.
    placement: dict | None = None

    @classmethod
    def new(cls, *, engine: str, filename: str) -> "Job":
        return cls(
            job_id=str(uuid.uuid4()),
            engine=engine,
            filename=filename,
            status=JobStatus.QUEUED,
            created_at=time.time(),
        )

    def to_dict(self) -> dict:
        d = asdict(self)
        d["status"] = self.status.value
        return d

    def to_node_dict(self) -> dict:
        """``to_dict`` minus ``result_dir`` (an ingress-internal path) and ``placement``."""
        d = self.to_dict()
        d.pop("result_dir", None)
        # The ingress already judged placement against the node's verified org before the
        # hand-over; the node has no use for the submitter's list of whose hardware is allowed.
        d.pop("placement", None)
        # Server-side bookkeeping only, and kept off the node wire (conformance vectors).
        d.pop("node_releases", None)
        return d

    def to_public_dict(self) -> dict:
        """Return a dict safe to expose publicly.

        Strips ``result_dir`` (internal server path), ``params`` (may contain
        sensitive engine options), ``claim_id`` (an internal ownership token),
        ``claimable_after`` (an internal capacity-deferral scheduling timestamp),
        and ``materialise_attempts`` (an internal bounded-retry scheduling counter,
        a sibling of ``claimable_after``), and sanitizes the ``error`` field to
        remove internal filesystem paths.

        ``worker_tier`` and ``target_tier`` are INTENTIONALLY kept public: this is
        observability for the testing the feature exists for (read back which warm
        backend ran a job, and that a routed request was honored). It exposes only
        backend identity — strictly finer-grained than the already-public
        ``worker_runtime`` — not paths/secrets/credentials.
        """
        d = self.to_dict()
        d.pop("result_dir", None)
        d.pop("params", None)
        d.pop("claim_id", None)
        d.pop("claimable_after", None)   # internal capacity-deferral scheduling detail
        d.pop("materialise_attempts", None)   # internal bounded-retry scheduling counter
        d.pop("net_setup_attempts", None)     # internal bounded-retry scheduling counter
        d.pop("net_refused", None)
        d.pop("node_releases", None)
        if isinstance(d.get("error"), str):
            d["error"] = sanitize_public_error(d["error"])
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "Job":
        return cls(
            job_id=d["job_id"],
            engine=d["engine"],
            filename=d["filename"],
            status=JobStatus(d["status"]),
            created_at=float(d["created_at"]),
            started_at=float(d["started_at"]) if d.get("started_at") else None,
            finished_at=float(d["finished_at"]) if d.get("finished_at") else None,
            expires_at=float(d["expires_at"]) if d.get("expires_at") else None,
            input_sha256=d.get("input_sha256"),
            result_dir=d.get("result_dir"),
            worker_runtime=d.get("worker_runtime"),
            worker_tier=d.get("worker_tier"),
            target_tier=d.get("target_tier"),
            net_policy=d.get("net_policy"),
            claimable_after=float(d["claimable_after"]) if d.get("claimable_after") else None,
            materialise_attempts=int(d.get("materialise_attempts") or 0),
            net_setup_attempts=int(d.get("net_setup_attempts") or 0),
            net_refused=bool(d.get("net_refused") or False),
            node_releases=int(d.get("node_releases") or 0),
            error=d.get("error"),
            claim_id=d.get("claim_id"),
            security_warnings=(
                list(d.get("security_warnings", []))
                if d.get("security_warnings") is not None
                else []
            ),
            params=dict(d.get("params") or {}),
            result_summary=d.get("result_summary"),
            placement=d.get("placement"),
        )


#: The node-id shape (``pki._NODE_ID_RE``); org ids share it. Restated rather than imported so
#: this module does not pull in the X.509 stack; test_job_placement pins the two together.
_PLACEMENT_ID_RE = re.compile(r"[a-z0-9][a-z0-9._-]{0,62}")    # always fullmatch()
_MAX_PLACEMENT_ORGS = 32
_MAX_PLACEMENT_NODES = 256
#: A member of a malformed record's node set that matches no real node id.
_NO_NODE = "\x00"


def _placement_ids(raw: object, what: str, lo: int, hi: int) -> list[str]:
    if not isinstance(raw, list):
        raise ValueError(f"placement {what} must be a list")
    for v in raw:
        # fullmatch: `$` in a `match` admits one trailing newline ("acme\n")
        if not isinstance(v, str) or not _PLACEMENT_ID_RE.fullmatch(v):
            raise ValueError(f"placement {what} holds an invalid id")
    ids = sorted(set(raw))              # dedupe BEFORE the bound: it is on distinct ids
    if not lo <= len(ids) <= hi:
        raise ValueError(f"placement {what} must hold {lo}-{hi} ids")
    return ids


def parse_placement(raw: "str | dict | None") -> dict | None:
    """Validate and normalise a submitter's placement, or raise ``ValueError``.

    ``{"orgs": [1-32 org ids]}``, optionally with ``"nodes": [0-256 node ids]``; each list is
    returned sorted and unique and an empty ``nodes`` is dropped (org-only). Unknown keys are
    REFUSED rather than ignored: a key this layer does not enforce must not look honoured.
    A ``str`` is parsed as JSON (the submit form field); ``None`` stays ``None``.
    """
    if raw is None:
        return None
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except ValueError:
            raise ValueError("placement is not valid JSON") from None
    if not isinstance(raw, dict):
        raise ValueError("placement must be an object")
    unknown = set(raw) - {"orgs", "nodes"}
    if unknown:
        raise ValueError(
            f"placement has unknown keys: {[k[:32] for k in sorted(map(str, unknown))[:4]]}")
    if "orgs" not in raw:
        raise ValueError("placement requires orgs")
    out: dict = {"orgs": _placement_ids(raw["orgs"], "orgs", 1, _MAX_PLACEMENT_ORGS)}
    if "nodes" in raw:
        nodes = _placement_ids(raw["nodes"], "nodes", 0, _MAX_PLACEMENT_NODES)
        if nodes:
            out["nodes"] = nodes
    return out


def placement_orgs(job: "Job") -> frozenset[str]:
    """The orgs whose nodes may run ``job``. Absent placement is the default org ONLY."""
    from blastbox.host.pki import DEFAULT_ORG

    if job.placement is None:
        return frozenset({DEFAULT_ORG})
    orgs = job.placement.get("orgs") if isinstance(job.placement, dict) else None
    if not isinstance(orgs, list):
        return frozenset()          # a malformed record admits nobody, never everybody
    return frozenset(o for o in orgs if isinstance(o, str))


def placement_nodes(job: "Job") -> frozenset[str]:
    """The node ids that may run ``job``; empty means any node of an allowed org."""
    if job.placement is None:
        return frozenset()
    nodes = job.placement.get("nodes") if isinstance(job.placement, dict) else _NO_NODE
    if nodes is None or nodes == []:
        return frozenset()
    if not isinstance(nodes, list):
        # Malformed: NOT "empty" (that would widen to the whole org). The sentinel is no
        # node's id (NUL cannot be in an id, a certificate CN or an env var), so it admits none.
        return frozenset({_NO_NODE})
    return frozenset(n for n in nodes if isinstance(n, str)) or frozenset({_NO_NODE})


def placement_refusal(job: "Job", *, org: str, node_id: str) -> str | None:
    """Why a node ``node_id`` of ``org`` may not run ``job``, or None. Org first, then node."""
    if org not in placement_orgs(job):
        return f"placement excludes org {org!r}"
    nodes = placement_nodes(job)
    if nodes and node_id not in nodes:
        return f"placement excludes node {node_id!r}"
    return None


def local_placement_refusal(job: "Job") -> str | None:
    """`placement_refusal` for a dispatcher that claimed ``job`` from the store DIRECTLY.

    Such a host never passes the ingress /claim check, so it judges itself: its org is
    ``BLASTBOX_NODE_ORG`` (default :data:`pki.DEFAULT_ORG`), its id `placement_node_id` (unset
    = listed in no ``nodes``). A NODE claim (``node:`` prefix) is exempt: the ingress already
    judged it against the org the node's certificate was verified under, which outranks this
    host's env -- and an acme node that never set BLASTBOX_NODE_ORG would bounce its own work.
    """
    return local_placement_check(job)[0]


def local_placement_check(job: "Job") -> tuple[str | None, str | None]:
    """``(refusal, node_id)``: `local_placement_refusal`'s verdict, plus the node id this host
    was ADMITTED under -- set only when ``job`` lists ``nodes`` and this host's id passed that
    fence. That id, captured here at claim, is what the run's receipt signs as ``node_id``;
    nothing else may be (an unfenced job never resolved an id, and a node claim was judged by
    the ingress against the node's certificate, not by this host)."""
    import os

    from blastbox.host.pki import DEFAULT_ORG

    if is_node_claim(job.claim_id):
        return None, None
    org = os.environ.get("BLASTBOX_NODE_ORG", "").strip() or DEFAULT_ORG
    # The identity only matters when the job lists nodes: don't resolve it (a cert read) otherwise.
    fenced = bool(placement_nodes(job))
    node_id = placement_node_id() if fenced else ""
    why = placement_refusal(job, org=org, node_id=node_id)
    if why is not None:
        return why, None
    return None, (node_id if fenced and node_id else None)


#: This host's placement identity when it has no node certificate. Deliberately NOT
#: BLASTBOX_NODE_ID: that is the sizer's host slug, set for unrelated reasons, and a host must
#: not become a listed placement node by setting it.
PLACEMENT_NODE_ID_ENV = "BLASTBOX_PLACEMENT_NODE_ID"


def placement_node_id() -> str:
    """The node id a DB-backed dispatcher is judged as for ``placement.nodes``; "" = listed nowhere.

    ``BLASTBOX_NODE_CERT`` set -> that certificate's CN (it is this host's issued identity); set
    but unreadable/unparseable -> "" (fail closed, never a fall-back to the env id). Otherwise
    ``BLASTBOX_PLACEMENT_NODE_ID``. Anything not shaped like a node id -> "".
    """
    import os

    if "BLASTBOX_NODE_CERT" in os.environ:
        node_id = _cert_cn(os.environ["BLASTBOX_NODE_CERT"].strip())
    else:
        node_id = os.environ.get(PLACEMENT_NODE_ID_ENV, "").strip()
    return node_id if _PLACEMENT_ID_RE.fullmatch(node_id) else ""


#: (path, mtime_ns, size) -> CN. A renewed certificate changes the key, so it is re-read.
_CN_CACHE: dict[tuple[str, int, int], str] = {}


def _cert_cn(path: str) -> str:
    import os

    if not path:
        return ""
    try:
        st = os.stat(path)
    except OSError:
        return ""
    key = (path, st.st_mtime_ns, st.st_size)
    cn = _CN_CACHE.get(key)
    if cn is None:
        cn = _read_cert_cn(path)
        if len(_CN_CACHE) >= 16:        # one host, one cert: bounded against path churn
            _CN_CACHE.clear()
        _CN_CACHE[key] = cn
    return cn


def _read_cert_cn(path: str) -> str:
    try:
        from cryptography import x509
        from cryptography.x509.oid import NameOID

        with open(path, "rb") as fh:
            cert = x509.load_pem_x509_certificate(fh.read(64 * 1024))
        cns = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        value = cns[0].value if len(cns) == 1 else ""
        return value if isinstance(value, str) else ""
    except Exception:       # noqa: BLE001 - any failure is "no identity", i.e. listed nowhere
        return ""


class PlacementRefusedSet:
    """Jobs THIS dispatcher has refused on placement, fed to ``claim_next(exclude=...)``.

    Placement never changes after submit, so a refusal is permanent for (job, host). Without
    this a DB-backed dispatcher re-claimed the same foreign wall every defer window and never
    reached local work behind it. Bounded, oldest kept (see :meth:`add`); ids are pruned once their
    job is no longer QUEUED (taken by a peer, finished, gone), checked in rotating batches at
    most every ``prune_every_s`` so the cost is bounded. Thread-safe.
    """

    def __init__(self, limit: int = 4096, *, prune_every_s: float = 30.0,
                 prune_batch: int = 256) -> None:
        import threading
        from collections import OrderedDict

        self._ids: "OrderedDict[str, None]" = OrderedDict()
        self._limit = limit
        self._prune_every_s = prune_every_s
        self._prune_batch = prune_batch
        self._next_prune = 0.0
        self._cursor = 0
        self._lock = threading.Lock()

    def add(self, job_id: str) -> None:
        """Remember a refusal. FULL MEANS STOP ADDING -- never evict: the oldest refused ids are
        the queue prefix oldest-first `claim_next` offers next, so evicting them put the head
        of the wall back in front of local work. A new id past the limit stays deferred-only
        until pruning (its peers being taken or finishing) frees room."""
        with self._lock:
            if job_id in self._ids or len(self._ids) >= self._limit:
                return
            self._ids[job_id] = None

    def __contains__(self, job_id: object) -> bool:
        with self._lock:
            return job_id in self._ids

    def ids(self) -> tuple[str, ...]:
        """Oldest first: a store that trims an exclusion keeps the front."""
        with self._lock:
            return tuple(self._ids)

    def prune(self, store: "JobStore", *, force: bool = False) -> None:
        now = time.monotonic()
        with self._lock:
            if not self._ids or (not force and now < self._next_prune):
                return
            self._next_prune = now + self._prune_every_s
            ids = list(self._ids)
            start = self._cursor % len(ids)
            batch = (ids if force else (ids[start:] + ids[:start])[:self._prune_batch])
            self._cursor = start + len(batch)
        gone = []
        for jid in batch:
            try:
                job = store.get(jid)
            except Exception:       # noqa: BLE001 - a store blip keeps the entry (safe side)
                continue
            if job is None or job.status != JobStatus.QUEUED:
                gone.append(jid)
        with self._lock:
            for jid in gone:
                self._ids.pop(jid, None)


# Canonical dispatcher tier names. A warm sidecar's tier is its BLASTBOX_POOL_RUNTIME
# (one of WARM_TIERS); the cold dispatcher is "cold". A job's target_tier (when set) and a
# claimant's tier are matched against this vocabulary.
# NETWORK_ENDPOINT_TIERS drive workers over HTTP (the generic http_agent + remote_http transport)
# via VmJobDispatcher, rather than the file-handshake path fc/gvisor use.
NETWORK_ENDPOINT_TIERS = ("aws-ec2", "aws-ec2-hibernate", "aws-lambda-microvm", "aws-lambda-snapstart",
                          "static", "cascade")
WARM_TIERS = ("firecracker", "gvisor", "libvirt-vm", *NETWORK_ENDPOINT_TIERS)
VALID_TIERS = ("cold", *WARM_TIERS)


def normalize_tier_filter(claimant_tier: "str | None",
                          claimant_tiers: "Collection[str] | None") -> frozenset[str]:
    """The target_tier values a claimant may take, besides untargeted jobs (always eligible).

    ``claimant_tier`` is one runtime; ``claimant_tiers`` is a SET of them, matched in ONE
    oldest-first pass (a pass per runtime starves the later ones whenever untargeted work keeps
    arriving). They are mutually exclusive. Neither = untargeted jobs only."""
    if claimant_tier is not None and claimant_tiers is not None:
        raise ValueError("claim_next: claimant_tier and claimant_tiers are mutually exclusive")
    if claimant_tiers is not None:
        return frozenset(claimant_tiers)
    return frozenset() if claimant_tier is None else frozenset({claimant_tier})


def normalize_engine_filter(engine: "str | Collection[str] | None") -> tuple[str, ...] | None:
    """Normalize a ``claim_next`` engine filter to a tuple of engine names, or None for "any engine".
    Accepts a single engine name or a collection (the set of engines a claimant handles). An empty
    collection normalizes to None (no filter) — callers pass the engines they handle, or None."""
    if engine is None:
        return None
    if isinstance(engine, str):
        return (engine,)
    return tuple(engine) or None


def untargeted_cutoff(untargeted_min_age_s: float, now: float) -> float | None:
    """The ``created_at`` an UNTARGETED job must be at or before for a delayed claimant to take it,
    or None when there is no delay (``0`` -- every store's default, and the old behaviour).

    ``now`` is the claiming host's epoch ``time.time()`` (what each store compares
    ``claimable_after`` against); ``created_at`` is epoch seconds stamped by the SUBMITTING host
    (``Job.new``). Those are two hosts' clocks, unlike ``claimable_after`` (written by dispatchers):
    submitter-vs-claimant skew shifts the effective delay by the skew, and a submitter running
    N seconds behind cancels it. Keep hosts NTP-synced. Never host-monotonic time.

    Raises ValueError for ``nan``/``inf``/negatives rather than coercing: ``nan`` compares false
    against every age, so it would silently stop the claimant from ever taking an untargeted job,
    and ``inf`` does the same on purpose-looking terms. The CLI refuses such an env value at
    startup too (before the pool spawns anything); a direct caller passing nonsense is a bug and
    should hear about it."""
    value = float(untargeted_min_age_s)
    if not math.isfinite(value) or value < 0:
        raise ValueError(
            f"untargeted_min_age_s must be a finite value >= 0, got {untargeted_min_age_s!r}")
    if value == 0:
        return None
    return now - value


# Whitelist of fields ``list(sort=...)`` accepts. A whitelist (not a free column
# name) keeps the SQL backend injection-safe and the in-memory/Redis backends
# uniform. Anything else falls back to newest-first.
#: Prefix the ingress control plane stamps onto the claim id of every job it claims on behalf
#: of a federated node (#178). It lives HERE, not in the ingress package, because it is a
#: contract between TWO reclaim paths that share one queue and neither may import the other:
#: `node_reclaim.reclaim_stale_claims` (which must judge only its own claims) and
#: `Dispatcher.requeue_orphaned_jobs` (which must leave a node's live claim alone -- it has no
#: docker-ps liveness for a job running on another host, so on a mixed fleet it requeued a
#: node's live job after `requeue_grace_s`, detonating one untrusted sample twice, and
#: terminally FAILED a warm one, discarding the node's result when its own write lost the CAS).
#: claim_id is opaque everywhere, so a prefix is safe.
NODE_CLAIM_PREFIX = "node:"


def is_node_claim(claim_id: "str | None") -> bool:
    """True if this claim is held by a federated node through the control plane, not by a
    dispatcher that shares this queue. Both reclaim paths gate on it, in opposite directions."""
    return (claim_id or "").startswith(NODE_CLAIM_PREFIX)


LISTABLE_SORT_FIELDS = ("created_at", "filename", "status", "finished_at")


def _job_sort_key(field: str):
    if field == "filename":
        return lambda j: ((j.filename or "").lower(), j.job_id)
    if field == "status":
        return lambda j: (str(j.status.value), j.job_id)
    if field == "finished_at":
        return lambda j: (j.finished_at or 0.0, j.job_id)
    return lambda j: (j.created_at or 0.0, j.job_id)  # created_at / default


def filter_sort_window(
    jobs: _list[Job],
    *,
    q: str | None = None,
    sort: str | None = None,
    order: str = "desc",
    newest_first: bool = False,
    offset: int = 0,
    limit: int | None = None,
) -> _list[Job]:
    """In-process q-filter (filename substring, case-insensitive) + whitelist sort
    + page window. Shared by the in-memory and Redis backends (the SQL backend
    pushes the same semantics into the query)."""
    if q:
        ql = q.lower()
        jobs = [j for j in jobs if ql in (j.filename or "").lower()]
    if sort in LISTABLE_SORT_FIELDS:
        jobs = sorted(jobs, key=_job_sort_key(sort), reverse=(order or "desc").lower() != "asc")
    elif newest_first:
        jobs = sorted(jobs, key=lambda j: (j.created_at or 0.0, j.job_id), reverse=True)
    if offset:
        jobs = jobs[offset:]
    if limit is not None:
        jobs = jobs[:limit]
    return jobs


@runtime_checkable
class JobStore(Protocol):
    def create(self, job: Job) -> None: ...
    def get(self, job_id: str) -> Job | None: ...
    def update(self, job_id: str, **fields) -> Job: ...
    def update_if_status(
        self,
        job_id: str,
        expect_status: JobStatus,
        *,
        expect_claim_id: str | None = None,
        **fields,
    ) -> bool:
        """Atomically apply ``fields`` ONLY if the job's current status is ``expect_status`` (and,
        when ``expect_claim_id`` is given, its ``claim_id`` still matches); return whether it
        applied (a compare-and-set, like ``claim_next``'s QUEUED guard).

        Used to fence a transition against a concurrent writer. ``expect_claim_id`` closes the ABA
        hole: a terminal/recovery write keyed on (status, claim_id) can't clobber a job that was
        RECLAIMED (RUNNING->QUEUED->RUNNING with a new claim) — status alone can't tell. Missing
        job, status mismatch, or claim_id mismatch returns ``False`` without modifying anything.
        """
        ...
    def list(
        self,
        status: JobStatus | None = None,
        *,
        limit: int | None = None,
        offset: int = 0,
        newest_first: bool = False,
        q: str | None = None,
        sort: str | None = None,
        order: str = "desc",
    ) -> list[Job]:
        """Return jobs, optionally filtered by ``status`` and a filename substring
        ``q`` (case-insensitive), ordered by ``sort`` (one of LISTABLE_SORT_FIELDS;
        else newest-first) ``order`` asc/desc.

        ``limit``/``offset`` page the result and ``newest_first`` orders by
        ``created_at`` descending.  SQL backends push these down into the query
        (``ORDER BY ... LIMIT ... OFFSET``) so a listing endpoint never loads
        the whole table.  The in-memory backend windows after a cheap in-process
        scan.  The Redis backend has NO server-side ordering/limit over a scanned
        key space, so it still fetches+decodes every key and windows in-process —
        i.e. **O(N) per call**, so it is unsuitable for very large job histories
        (prefer Postgres there; see ``factory`` / README).  Callers that iterate
        every job (dispatcher, retention) omit all three and get the full set,
        unordered.
        """
        ...

    def count(self, status: JobStatus | None = None, *, q: str | None = None,
              engine: "str | Collection[str] | None" = None,
              claimant_tier: str | None = None, untargeted_only: bool = False) -> int:
        """Total number of jobs (optionally filtered by ``status`` + filename ``q`` +
        ``engine`` — the last scopes a SHARED multi-engine store to one engine's queue, or a
        COLLECTION of engines counted in a SINGLE pass so a multi-engine dispatcher's backlog
        isn't one full store scan per engine).

        ``untargeted_only`` (overrides ``claimant_tier``): count ONLY jobs with ``target_tier``
        unset — the queue shared by EVERY tier of the engine. The node sizer uses this to
        de-duplicate the untargeted backlog across a multi-tier engine's pools (each tier drains
        the same untargeted jobs, so counting them once avoids doubling that engine's demand).

        ``claimant_tier`` mirrors ``claim_next``'s tier routing so a caller can count only
        the jobs THIS claimant could actually claim: when set, restrict to jobs whose
        ``target_tier`` is unset OR equals ``claimant_tier`` (used by the node sizer so a
        warm dispatcher doesn't size its pool for jobs pinned to another tier it can never
        drain). NOTE the default differs from ``claim_next``: ``claimant_tier=None`` here
        means "count ALL tiers" (the listing endpoint's total), NOT "untargeted only".

        Paired with ``list(..., limit=, offset=)`` so the listing endpoint can
        report ``total`` without materializing every row.
        """
        ...

    def claim_next(self, *, claimant_tier: str | None = None,
                   engine: str | Collection[str] | None = None,
                   exclude: Collection[str] = (),
                   untargeted_min_age_s: float = 0.0,
                   claimant_tiers: Collection[str] | None = None) -> Job | None:
        """Atomically claim the oldest eligible QUEUED job → RUNNING. ``claimant_tier`` routes by
        ``target_tier``; ``engine`` (when set) restricts the claim to jobs for that engine — a single
        name OR the SET of engines this claimant handles. So a VM dispatcher (``engine="authenticode"``)
        and a cold dispatcher (``engine=set(self._engines)``) sharing one store each claim only their
        own jobs, instead of the cold one grabbing a VM-engine job first and failing it ``unknown
        engine``. ``engine=None`` = any engine (default; unchanged behaviour).

        ``claimant_tiers`` is the SET form of ``claimant_tier`` (mutually exclusive with it): it
        matches ``target_tier IS NULL OR target_tier IN (...)`` in ONE oldest-first pass.

        ``exclude`` names jobs this claimant must NOT be handed, even when they are the oldest
        eligible. The ingress control plane passes the jobs a node has already been refused
        (#178): `claim_next` is strictly oldest-first, so stepping over them AFTER they were
        handed out meant a wall of refused jobs deeper than the walk's budget was the same
        prefix on every poll, and nothing behind it was ever reached. Empty = no exclusion
        (every existing caller; unchanged behaviour).

        ``untargeted_min_age_s`` makes this claimant DECLINE an UNTARGETED job (``target_tier``
        NULL) until it is at least that many seconds old, measured from ``created_at`` against the
        same epoch clock the store compares ``claimable_after`` with (see ``untargeted_cutoff``).
        Jobs targeted at ``claimant_tier`` are claimable immediately regardless; jobs targeted at
        another tier stay unclaimable as always; ``claimable_after`` and ``engine`` still apply
        (all conditions must hold). It lets a cold dispatcher sharing a store with a warm one leave
        fresh work for a free warm slot and take it only as overflow. ``0`` (default) = no delay,
        unchanged behaviour. ``nan``/``inf``/negative raise ValueError."""
        ...
    def delete(self, job_id: str) -> None: ...


@runtime_checkable
class BlobTargetRegistry(Protocol):
    """OPTIONAL registry proving every process on one queue writes results to the SAME blob target.

    A SEPARATE Protocol that ``JobStore`` does NOT inherit, for the same reason ``PageHashSearch``
    is separate: an optional capability folded into the base contract makes every backend that
    lacks it fail the structural check. All three shipped stores do implement this one, but a
    third-party store satisfying ``JobStore`` must not be broken by its absence -- consumers gate
    on ``isinstance(store, BlobTargetRegistry)``.

    WHY THE JOB STORE. `blob_roundtrip` proves a process can write and read ITS OWN store, and
    `check_store_coherence` catches a private local store behind a shared queue. Neither can prove
    two processes point at the same place: dispatch on `s3://results/stack-b` and serve on
    `s3://results/stack-a` both pass their own checks while every finished job 404s -- the original
    17,626-job incident with a different cause. Proving it needs an identity the two exchange
    through something they already share, and the queue is the only such thing by definition: if
    they do not share it, they are not the same deployment.

    CLAIM, NOT GET-THEN-PUT. `claim_blob_target` is a compare-and-swap, not a read followed by a
    write, because two processes starting together would otherwise both read an empty registry,
    both write, and neither would see a mismatch -- the check-then-act shape that would defeat the
    whole check on exactly the boot-storm this is meant to catch. Each backend has the primitive:
    ``INSERT ... ON CONFLICT DO NOTHING`` on SQL, ``SET NX`` on Redis, the existing lock in memory.
    """

    def claim_blob_target(self, fingerprint: str) -> "str | None":
        """Register ``fingerprint`` if none is recorded, and return what is NOW recorded.

        Returns ``fingerprint`` when this process won the race (or re-registered the same value),
        the OTHER value when a different process got there first, and ``None`` when the registry
        could not be read back at all.

        NONE IS NOT AGREEMENT. Both backends originally returned the caller's own fingerprint when
        the read-back came up empty -- "assume I won" -- which the caller cannot distinguish from
        actually winning. That is reachable: a `clear_blob_target()` (the documented migration
        remedy, which an operator runs precisely while a mismatched process is crash-looping) can
        commit between a losing write and the read, and on Redis an `allkeys-*` eviction does the
        same with nobody involved. The losing process then logs agreement and boots on the wrong
        target -- the exact silent split this seam exists to prevent, produced by the seam. UNKNOWN
        gets its own value, and the caller treats it as unverified rather than as a verdict.

        Atomic: concurrent callers must all observe the same winner.
        """
        ...

    def get_blob_target(self) -> str | None:
        """The recorded target, or None. READ-ONLY -- must never register anything.

        Separate from ``claim_blob_target`` because a diagnostic that writes is not a diagnostic:
        `blastbox blob-target show` reaching for the claim would register its own argument on an
        empty queue, and every real process would then mismatch it. A command for inspecting the
        registry must not be able to poison it.
        """
        ...

    def clear_blob_target(self) -> None:
        """Forget the recorded target, for a deliberate migration. See ``blastbox blob-target``."""
        ...


@runtime_checkable
class ClaimKeyRegistry(Protocol):
    """OPTIONAL registry holding the ONE key every ingress process signs node credentials with.

    WHY THE JOB STORE. Node challenges, session tokens and claim receipts (#178) are MACs, and a
    MAC is only worth anything if every process that verifies it holds the key that minted it.
    Two ingress hosts behind a load balancer each generating their own key mint credentials the
    other rejects -- a node's handshake fails whenever the challenge and the session land on
    different hosts, which is most of the time. A shared FILE cannot fix that in the documented
    role-separated topology, which deliberately rejects a shared filesystem. The queue is the only
    thing those processes share by definition, so the key lives here -- exactly the argument
    :class:`BlobTargetRegistry` already makes for proving two processes agree.

    SAME SHAPE AS BlobTargetRegistry, ON PURPOSE. Separate Protocol that ``JobStore`` does not
    inherit, so a third-party store is not broken by its absence (consumers fall back to a
    per-host file and say so). Claim is a compare-and-swap, not get-then-put, because two ingress
    hosts booting together would otherwise both read empty, both write, and each sign with its own
    key while believing it agreed. And ``None`` from the claim means UNKNOWN, never "I won": a
    caller that assumed it had won on an empty read-back would sign with a key nobody else holds,
    which is the split this exists to prevent, produced by the registry.

    WHO MAY READ IT. Ingress processes hold database credentials; nodes, by construction, do not
    (`HttpJobStore` implements no part of this). So the key is exactly as private as the queue,
    and the queue already holds every job and result. Storing it here widens nothing.

    ROTATION is ``clear_signing_key`` then a restart of EVERY ingress process, so each re-claims
    and the first one up wins. Live processes cache the key they resolved at boot, so clearing
    without restarting them is the divergence again, for as long as they run. Sessions are
    ten minutes and challenges one, so a rotation costs at most that.
    """

    def claim_signing_key(self, candidate: str) -> "str | None":
        """Register ``candidate`` if none is recorded, and return what is NOW recorded --
        ``candidate`` when this process won, the OTHER value when a peer got there first, and
        ``None`` when the registry could not be read back at all. NONE IS NOT AGREEMENT."""
        ...

    def get_signing_key(self) -> "str | None":
        """The recorded key, or None. READ-ONLY -- must never register anything."""
        ...

    def clear_signing_key(self) -> None:
        """Forget the recorded key, for a deliberate rotation. Restart every ingress after."""
        ...


@runtime_checkable
class PageHashSearch(Protocol):
    """OPTIONAL per-page perceptual-hash index + similarity search surface.

    This is deliberately a SEPARATE Protocol that ``JobStore`` does NOT inherit:
    only SQL-backed stores implement it (Hamming / L1 search needs a queryable
    index the in-memory and Redis backends can't provide), so folding it into
    ``JobStore`` would make those backends fail the structural contract.

    Search is **Postgres + pg_bktree only** — the SP-GiST BK-tree index is the
    single supported phash backend.  Structural presence is therefore necessary
    but NOT sufficient: a SQL store opened on SQLite (or on Postgres without the
    extension) still satisfies this Protocol's shape, but its capability methods
    raise.  Consumers MUST gate on the runtime ``supports_hash_search()`` flag,
    not merely ``isinstance(store, PageHashSearch)`` / ``hasattr`` — the
    dispatcher's on-DONE indexer and the ``/v1/similar`` route both do.
    """

    def supports_hash_search(self) -> bool:
        """Whether this store can actually serve search right now (PG + pg_bktree).

        ``False`` for SQLite and for Postgres without the extension; the other
        methods on this Protocol raise when this is ``False``."""
        ...

    def index_page_hashes(self, job_id: str, envelope: "Envelope") -> int:
        """Extract per-page hashes from a sealed ``envelope`` and persist them
        for similarity search; return the number of rows written."""
        ...

    def find_similar_phash(
        self, target_int8: int, max_distance: int, limit: int = 50
    ) -> _list[dict]:
        """Pages within Hamming distance ``max_distance`` of the signed-int64
        query phash."""
        ...

    def find_similar_colorhash(
        self,
        target: str,
        *,
        total_max: int | None = None,
        frac_max: int | None = None,
        faint_max: int | None = None,
        bright_max: int | None = None,
        limit: int = 50,
    ) -> _list[dict]:
        """Pages within the given per-bin L1 colorhash distances."""
        ...

    def find_by_colorhash(self, colorhash: str, limit: int = 50) -> _list[dict]:
        """Pages whose colorhash matches exactly."""
        ...

    def find_by_page_sha256(self, sha256: str, limit: int = 50) -> _list[dict]:
        """Pages whose rendered-image sha256 matches exactly."""
        ...
