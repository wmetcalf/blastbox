"""A JobStore that asks the control plane instead of holding database credentials (#178).

WHY THIS IS THE FIX RATHER THAN A GATE IN FRONT OF ONE. `JobStore` is a ``Protocol`` and
`dispatch` depends on nothing else, so a node configured with an ``https://`` control plane
gets no database credentials at all -- and a node with no database credentials has no path
to ``claim_next`` except the authenticated one. Every earlier attempt at this issue layered
a check on top of a path the node could still walk around; this removes the path.

    # on a federated node
    BLASTBOX_DATABASE_URL=https://control-plane.example:8443

`dispatch.py` is untouched. The thing it holds simply resolves differently.

A NODE'S SURFACE IS SMALLER THAN A DISPATCHER'S, AND THAT IS DELIBERATE. ``create``,
``delete``, ``list`` and ``count`` RAISE here. A node with database credentials can today
submit jobs and destroy other nodes' records; it has no business doing either, and the way
to ensure that is for the capability to be absent rather than merely unused. They raise
loudly rather than returning empty, because a silent no-op would make a mis-deployed
serve/retention process look healthy while doing nothing.

KNOWN RESIDUAL: NO BLOB-TARGET AGREEMENT CHECK. `canary.check_blob_target_agreement` gates
on ``isinstance(store, BlobTargetRegistry)`` and this store does not implement it, so a
credential-less dispatcher loses the check that proves it writes results where the ingress
reads them -- the protection added after a 17,626-job incident. It is NOT silent: the canary
already logs ``canary.blob_target_unverified ... agreement is NOT being checked``, naming
this class. Closing it properly means another authenticated route mirroring the
compare-and-swap, which is follow-up work; until then the warning is the operator's signal
and this paragraph is why it fires.

WHAT A LOST CLAIM COSTS, AND WHY IT IS BOUNDED. The claim receipt (see
`node_auth.claim_receipt`) is PROCESS-LOCAL by design -- it is the proof this server handed
this job to this node, and the server keeps no table of that. Three situations end with a
job claimed and no local receipt, and they are ALL the same situation:

* the node restarts mid-job;
* the claim response is lost in flight, so the job is RUNNING and this process never learned
  its id -- a later claim then takes a DIFFERENT job while the first sits orphaned;
* the process is killed between claiming and recording.

None of them is recoverable here, and none should be. In every case the worker that was
running the job is gone too, so "recovering" the claim would mean reporting on work nobody
did. The existing reclaim-on-timeout path is exactly what picks these up, and it is the same
path a crashed dispatcher has always relied on -- the bound on the damage is that timeout,
not this module. Making the claim idempotent instead would need a server-side table of which
node holds what, which is the stateful design the session and receipt were built to avoid.
Nothing here tries to be cleverer than the reclaim path.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import io
import json as _json
import logging
import math
import os
import re
import socket
import ssl
import stat
import tempfile
import threading
import time
import http.client
import urllib.parse
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, BinaryIO, Callable, Iterator, Literal, Protocol

from blastbox.host import node_auth

if TYPE_CHECKING:                       # pragma: no cover - typing only
    from blastbox.host.jobs.base import Job, JobStatus

_log = logging.getLogger("blastbox.host.jobs.http_store")

#: (status, parsed body or None)
Response = tuple[int, "dict[str, Any] | None"]
Transport = Callable[..., Response]


class StreamResponse(Protocol):
    """One streamed response: its status, case-insensitive headers and the body in chunks."""

    status: int
    headers: Any

    def chunks(self) -> Iterator[bytes]: ...


#: ``stream(method, path, *, headers, body, content_length)`` -> a context manager yielding a
#: :class:`StreamResponse`. The data plane's seam: inputs and result tars are streamed, never
#: held in memory, and the default implementation never follows a redirect.
StreamTransport = Callable[..., "contextlib.AbstractContextManager[StreamResponse]"]

DEFAULT_TIMEOUT_S = 30.0
#: Socket timeout for the streamed routes. A result PUT is answered only after the control
#: plane has spooled, vetted, extracted and fsynced the whole tree, so the JSON timeout is too
#: short for it.
STREAM_TIMEOUT_S = 300.0

#: The same job-id shape the Go agent accepts (`wire.ValidJobID`). It names a path segment on
#: the wire and a file under claims_dir here, so anything else is refused before either.
_JOB_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")

#: put_result: retries after the first attempt, and the ceiling on any one Retry-After.
_PUT_RETRIES = 5
_RETRY_AFTER_CAP_S = 30.0
_RETRY_AFTER_DEFAULT_S = 2.0
#: A JSON answer on a streamed route is a few dozen bytes; refuse to buffer more than this.
_MAX_STREAM_JSON = 64 * 1024
#: Names the cert (sha256 hex of its DER) whose key signed the node observation.
NODE_CERT_SHA256_HEADER = "x-blastbox-node-cert-sha256"
#: The largest JSON answer the control-plane transport reads (a claim carries a run block).
_MAX_JSON_BODY = 16 * 1024 * 1024
#: A persisted claim file is a few hundred bytes; anything bigger is not one of ours.
_MAX_CLAIM_FILE = 64 * 1024
_CLAIM_TMP_PREFIX = ".claim-"
_STREAM_CHUNK = 64 * 1024
#: The default wall-clock budget for one fetch_input or one put_result, retries included.
DEFAULT_DATA_DEADLINE_S = 900.0

#: How many claims to remember. Bounds the map while keeping a settled job readable long
#: enough for dispatch's terminal `finally` to read it back three times. A dispatcher does not
#: have hundreds of jobs in flight; this is headroom, not a working set.
_MAX_TRACKED_CLAIMS = 512

#: Renew a session this long before it actually expires, so a request never races the
#: expiry it was authorised under. A clock skew between node and control plane inside this
#: margin costs one extra handshake; outside it, a 403 triggers a renew-and-retry anyway.
_RENEW_MARGIN_S = 30.0


class NodeIdentityRefused(PermissionError):
    """The control plane REFUSED this node's identity (401/403 from ``/v1/nodes/session``).

    The only terminal handshake outcome. Everything else -- a 5xx, a 429, a dropped link --
    is transient and raised as RuntimeError/OSError so callers retry. A bare PermissionError
    (an EACCES reading a local file) is NOT this.
    """


class ClaimNotHeld(RuntimeError):
    """This node cannot speak for this job -- it never held the claim, or has lost it.

    RAISED, NEVER RETURNED AS None, and that distinction destroyed data before it was fixed.
    In every other store `get() -> None` means THE ROW DOES NOT EXIST, and `dispatch` relies
    on exactly that: ``_delete_input_if_owned`` and ``_purge_job_dir_if_owned`` both treat
    None as "nobody needs these bytes" and delete. Returning None for "not mine" made those
    gates delete a PEER's staged malware sample and its whole job tree mid-detonation --
    reproduced, not theorised.

    Dispatch already has the correct path for this: both gates catch exceptions and leave the
    bytes alone, because "if we cannot PROVE we still own the tree we leave it alone. A leaked
    dir is recoverable; a job whose input vanished under it is not." So this raises into that
    contract rather than inventing a new one, and a genuinely-deleted job leaks a directory
    instead of destroying a live one. That is the safe direction of the same trade.
    """


class ClaimsDirLocked(RuntimeError):
    """Another live process holds this claims dir: this one must not start (it would settle
    the other's live claims as restart orphans)."""


#: The flock file inside a claims dir (not ``*.json``, so the claim loader never reads it).
_CLAIMS_LOCK_NAME = ".lock"
#: A node id names its claims subdirectory: no separators, no dot-leading names.
_NODE_DIR_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$")


class NodeStoreUnsupported(NotImplementedError):
    """This operation is not something a NODE may do. Not a gap -- a boundary.

    Its own exception type so a caller can tell "the control plane does not expose this"
    from "this store is broken", and so a test can assert the boundary exists rather than
    matching on a message.
    """


#: How many ``exclude`` ids one claim carries -- ClaimRequest's own cap. The control plane
#: rejects a longer list (422), so the client trims; the dispatcher's gate-level cooldown
#: bounce still covers anything past the cap.
_MAX_SENT_EXCLUDE = 256


@dataclass(frozen=True)
class PutResult:
    """What the control plane said about an uploaded result tar.

    ``accepted`` (stored, the finalizer will judge it), ``done`` / ``failed`` (a replay of an
    upload the finalizer has already judged), ``retry`` (the retries ran out: nothing is known
    to be stored), ``lost`` (403/409: this node no longer holds the claim).
    """

    status: Literal["accepted", "done", "failed", "retry", "lost"]
    reason: str | None = None


@dataclass(frozen=True)
class PersistedClaim:
    """A claim this node wrote to ``claims_dir`` so a restart can release or fail it."""

    job_id: str
    claim_id: str
    receipt: str
    claimed_at: float
    #: The claim's ``run.input``: what the control plane said the input is. None if unknown.
    input_sha256: str | None = None
    input_bytes: int | None = None
    #: The sample reached a sandbox under this claim (`mark_sandboxed`): a restart must FAIL
    #: it, never release it. Absent in an older file = False.
    sandboxed: bool = False
    #: The node that wrote the file (absent in files from before per-node claims dirs).
    node_id: str | None = None


class _HttpClientStream:
    """An `http.client` response read with `read1`, each read bounded by the deadline."""

    def __init__(self, resp: "http.client.HTTPResponse", sock: Any,
                 deadline: float | None, clock: Callable[[], float]) -> None:
        self._resp = resp
        self._sock = sock
        self._deadline = deadline
        self._clock = clock
        self.status: int = resp.status
        self.headers = resp.headers

    def chunks(self) -> Iterator[bytes]:
        while True:
            _bound_socket(self._sock, self._deadline, self._clock)
            chunk = self._resp.read1(_STREAM_CHUNK)
            if not chunk:
                # An end cut by the deadline watchdog is a timeout, never a complete answer.
                if self._deadline is not None and self._clock() >= self._deadline:
                    raise TimeoutError("deadline exceeded")
                return
            yield chunk


class _DeadlineWatchdog:
    """Shut the socket down at the wall-clock deadline, whatever is blocked on it.

    Per-operation timeouts cannot bound a peer that trickles: every recv returns in time and
    the total is unbounded -- inside `getresponse()` (status line and headers) as much as in
    the body. A shutdown wakes any blocked read or write with EOF or an error.
    """

    def __init__(self, sock: Any, deadline: float | None, clock: Callable[[], float]) -> None:
        self._timer: threading.Timer | None = None
        if deadline is None or sock is None:
            return
        left = max(0.0, deadline - clock())

        def _fire() -> None:
            with contextlib.suppress(OSError):
                sock.shutdown(socket.SHUT_RDWR)

        self._timer = threading.Timer(left, _fire)
        self._timer.daemon = True
        self._timer.start()

    def cancel(self) -> None:
        if self._timer is not None:
            self._timer.cancel()


def _bound_socket(sock: Any, deadline: float | None, clock: Callable[[], float]) -> None:
    """Clamp the next blocking socket operation to what is left of the deadline.

    The deadline is checked even with no socket to clamp: `getresponse()` drops ``conn.sock``
    on an HTTP/1.0 or ``Connection: close`` answer, and skipping the check then let a trickled
    body run past the deadline.
    """
    if deadline is None:
        return
    left = deadline - clock()
    if left <= 0:
        raise TimeoutError("deadline exceeded")
    if sock is not None:
        with contextlib.suppress(OSError):
            sock.settimeout(min(left, STREAM_TIMEOUT_S))


class HttpJobStore:
    """A node's view of the queue: only what it is entitled to, over an authenticated link."""

    #: DECLARES claim_next(untargeted_min_age_s=) only to refuse a non-zero value: /v1/nodes/claim
    #: cannot carry it. Stated here so the Dispatcher refuses at construction, not on every poll.
    supports_untargeted_delay = False


    def __init__(
        self,
        base_url: str,
        *,
        cert_path: "Path | str | None" = None,
        key_path: "Path | str | None" = None,
        ca_path: "Path | str | None" = None,
        transport: Transport | None = None,
        stream_transport: StreamTransport | None = None,
        timeout_s: float = DEFAULT_TIMEOUT_S,
        env_only: bool = True,
        claims_dir: "Path | str | None" = None,
        claims_dir_per_node: bool = False,
    ) -> None:
        self._base = base_url.rstrip("/")
        self._timeout = timeout_s
        # env_only=False means a caller passed an explicit mapping: do NOT reach for
        # os.environ for the pieces it omitted. Pairing an injected certificate with the
        # ambient key produced a signature that could not verify, and the server's
        # deliberately-opaque 403 made it look like the node was simply ungranted.
        cert = cert_path or (os.environ.get("BLASTBOX_NODE_CERT", "") if env_only else "")
        if not cert:
            raise ValueError(
                "a control-plane JobStore needs this node's identity: set "
                "BLASTBOX_NODE_CERT to the node-*.crt issued by `blastbox pki issue-node`")
        self._cert_path = Path(cert)
        # The key is the sibling of the cert, which is how `IssuedCert.write` puts it there.
        # Overridable because an operator may have split them across mounts.
        self._key_path = Path(
            key_path or (os.environ.get("BLASTBOX_NODE_KEY", "") if env_only else "")
            or self._cert_path.with_suffix(".key"))
        self._ca_path = Path(
            ca_path or (os.environ.get("BLASTBOX_NODE_CA", "") if env_only else "")
            or (Path(os.environ.get("BLASTBOX_PKI_DIR", "/var/lib/blastbox/pki")
                     if env_only else self._cert_path.parent) / "ca.crt"))
        self._transport = transport or self._urllib_transport
        self._stream_transport: StreamTransport = stream_transport or self._http_stream
        #: job_id -> (sha256, bytes) from the claim's ``run.input``: what the control plane
        #: SAID this job's input is, checked against what the input route then serves.
        self._claim_inputs: dict[str, tuple[str | None, int | None]] = {}
        #: Where each held claim is persisted (``<job_id>.json``, 0600) so a restarted node
        #: can release or fail what it held. None: not persisted (embedders, tests). Created
        #: on the first claim, never at construction.
        self._claims_root: Path | None = Path(claims_dir) if claims_dir is not None else None
        #: True: the claims live in ``<claims_dir>/<node_id>`` (the factory's default), so
        #: dispatchers of different identities sharing a job_root never see each other's
        #: claims. Resolved on first use: construction never reads the certificate.
        self._claims_per_node = bool(claims_dir_per_node)
        self._claims_resolved: Path | None = None
        #: The flock on the claims dir, held for the process lifetime (`lock_claims_dir`).
        self._claims_lock_fd: int | None = None
        #: Serialises claim-FILE writes and removals, so a release of one generation cannot
        #: delete the file a concurrent re-claim just wrote. Never held across a request.
        self._claims_io_lock = threading.Lock()
        #: put_result's back-off sleep and the data-plane deadline clock; seams for tests.
        self._sleep: Callable[[float], None] = time.sleep
        self._clock: Callable[[], float] = time.monotonic
        # ONE lock over the session, because a dispatcher claims from several threads and
        # an unsynchronised renew would have each of them open its own session -- N
        # handshakes per expiry instead of one, and a thundering herd every 10 minutes.
        self._lock = threading.Lock()
        self._token: str | None = None
        self._token_expires_at = 0.0
        #: job_id -> (claim_id, receipt). BOTH are needed on every write: the server
        #: matches the claim id against the job's current one (so a reclaimed job refuses a
        #: stale owner) and the receipt against this node's identity. Process-local; see the
        #: module docstring on what a restart costs.
        self._claims: dict[str, tuple[str, str]] = {}
        #: job ids whose terminal write has gone through: evictable before live ones.
        self._settled: set[str] = set()
        self._tier_hint_noted = False

    # -- transport ---------------------------------------------------------------
    def _urllib_transport(self, method: str, path: str, *, json: dict | None = None,
                          params: dict | None = None,
                          headers: dict | None = None,
                          deadline: float | None = None) -> Response:
        """One JSON request, under a WALL-CLOCK deadline of the store's timeout.

        On `http.client` (via `_http_stream`), like the data plane: it never follows a
        redirect, and a peer trickling the status line, headers or body is cut off at the
        deadline (TimeoutError) instead of holding the call open for ever, which per-operation
        socket timeouts allowed. The answer is capped at `_MAX_JSON_BODY`. Link failures
        surface as OSError (http.client's own errors are wrapped), as they did on urllib.
        """
        target = path + ("?" + urllib.parse.urlencode(params) if params else "")
        body = None if json is None else _json.dumps(json).encode()
        h = {"content-type": "application/json", **(headers or {})}
        # The store's timeout, or the CALLER's deadline when that is sooner (a handshake
        # inside an upload must not outlive the upload).
        own = self._clock() + self._timeout
        deadline = own if deadline is None else min(own, deadline)
        raw = bytearray()
        try:
            with self._http_stream(method, target, headers=h,
                                   body=None if body is None else io.BytesIO(body),
                                   content_length=None if body is None else len(body),
                                   deadline=deadline) as resp:
                status = resp.status
                for chunk in resp.chunks():
                    raw += chunk
                    if len(raw) > _MAX_JSON_BODY:
                        raise RuntimeError(
                            f"control plane answer to {method} {path} exceeds "
                            f"{_MAX_JSON_BODY} bytes")
        except http.client.HTTPException as exc:
            raise ConnectionError(
                f"control plane link failed ({type(exc).__name__})") from None
        try:
            return status, (_json.loads(bytes(raw)) if raw else None)
        except ValueError:
            return status, None

    def _ssl_context(self):  # noqa: ANN202 - ssl.SSLContext
        """A fresh context per request, from the private CA only.

        The CA is REQUIRED for https, never the system trust store: this link authenticates
        a control plane issued by our own private CA, and falling back to public roots would
        trust any valid certificate on the internet for it.
        """
        from blastbox.tls import client_ssl_context

        if not self._ca_path.exists():
            raise ValueError(
                f"control-plane CA {self._ca_path} not found; copy ca.crt from the "
                "issuing host (the PUBLIC half only) or set BLASTBOX_NODE_CA")
        return client_ssl_context(str(self._ca_path))

    @contextlib.contextmanager
    def _http_stream(self, method: str, path: str, *, headers: dict | None = None,
                     body: "BinaryIO | None" = None, content_length: int | None = None,
                     deadline: float | None = None) -> Iterator[StreamResponse]:
        """One streamed request on `http.client`, which never follows a redirect.

        WHY NOT urllib: it sends the WHOLE body before it reads a byte of the response. The
        ingress answers 403 (claim lost), 413 (too large) or a stored-outcome replay WITHOUT
        reading the body, then closes -- so a multi-MB upload saw EPIPE/ECONNRESET instead of
        the answer and retried a lost claim into ``retry``. Here a pipe broken mid-send (the
        server answered and closed) is followed by `getresponse()`, and its answer is used.

        NOT "the socket became readable, so the server answered": over TLS 1.3 the server's
        post-handshake NewSessionTicket records make the raw socket readable while the body is
        still going out, and that heuristic stopped sending and stalled every TLS upload until
        its deadline. Readability says nothing about an HTTP answer; a closed pipe does.
        """
        u = urllib.parse.urlsplit(self._base + path)
        timeout = max(self._timeout, STREAM_TIMEOUT_S)
        if deadline is not None:
            left = deadline - self._clock()
            if left <= 0:
                raise TimeoutError("deadline exceeded")
            timeout = min(timeout, left)
        conn: http.client.HTTPConnection
        if u.scheme.lower() == "https":
            conn = http.client.HTTPSConnection(u.hostname or "", u.port, timeout=timeout,
                                               context=self._ssl_context())
        elif u.scheme.lower() == "http":
            conn = http.client.HTTPConnection(u.hostname or "", u.port, timeout=timeout)
        else:
            raise ValueError(f"unsupported control-plane scheme {u.scheme!r}")
        watchdog: "_DeadlineWatchdog | None" = None
        try:
            conn.connect()
            # The socket is CAPTURED here: getresponse() clears conn.sock on a closing answer
            # (HTTP/1.0, Connection: close), and every later read must still be bounded.
            sock = conn.sock
            watchdog = _DeadlineWatchdog(sock, deadline, self._clock)
            target = u.path + (f"?{u.query}" if u.query else "")
            conn.putrequest(method, target, skip_accept_encoding=True)
            for k, v in (headers or {}).items():
                conn.putheader(k, v)
            if body is not None:
                conn.putheader("content-length", str(content_length or 0))
            conn.endheaders()
            if body is not None:
                self._send_body(conn, body, deadline)
            _bound_socket(sock, deadline, self._clock)
            try:
                resp = conn.getresponse()
            except (OSError, http.client.HTTPException):
                if deadline is not None and self._clock() >= deadline:
                    raise TimeoutError("deadline exceeded") from None
                raise
            yield _HttpClientStream(resp, sock, deadline, self._clock)
        finally:
            if watchdog is not None:
                watchdog.cancel()
            conn.close()

    def _send_body(self, conn: http.client.HTTPConnection, body: BinaryIO,
                   deadline: float | None) -> None:
        """Send *body*; a pipe the server closed (it has answered) ends the send quietly."""
        try:
            while True:
                chunk = body.read(_STREAM_CHUNK)
                if not chunk:
                    return
                _bound_socket(conn.sock, deadline, self._clock)
                conn.send(chunk)
        except (BrokenPipeError, ConnectionResetError, ssl.SSLEOFError,
                ssl.SSLZeroReturnError):
            # The server stopped reading -- typically because it has already answered. Over
            # TLS the same close surfaces as an SSL EOF rather than EPIPE.
            # getresponse() decides: a status if one arrived, an OSError (retryable) if not.
            return

    # -- session -----------------------------------------------------------------
    def _json(self, method: str, path: str, *, deadline: float | None = None,
              **kw: Any) -> Response:
        """One JSON request inside *deadline* (monotonic, from `_clock`). The built-in
        transport is handed the deadline (its timeout becomes ``min(timeout, remaining)``); an
        injected one is checked before and after."""
        if deadline is None:
            return self._transport(method, path, **kw)
        if deadline - self._clock() <= 0:
            raise TimeoutError("deadline exceeded")
        if self._transport == self._urllib_transport:
            return self._urllib_transport(method, path, deadline=deadline, **kw)
        out = self._transport(method, path, **kw)
        if self._clock() > deadline:
            raise TimeoutError("deadline exceeded")
        return out

    def _handshake(self, deadline: float | None = None) -> str:
        status, body = self._json("GET", "/v1/nodes/challenge", deadline=deadline)
        if status != 200 or not body:
            raise RuntimeError(
                f"control plane did not issue a challenge (HTTP {status}). If this is a 404 "
                "the control plane has no PKI and is not enforcing node grants; point "
                "BLASTBOX_DATABASE_URL at the database instead.")
        challenge = body["challenge"]
        scope = body.get("scope", node_auth.SCOPE_CLAIM_NEXT)
        cert_pem = self._cert_path.read_bytes()
        # The node id comes from OUR OWN certificate, parsed and not verified -- we are not
        # authorising ourselves here, only reading which name to sign under. The control
        # plane re-derives it from the certificate we present and will not take our word.
        node_id = _node_id_from_cert(cert_pem)
        signature = node_auth.sign_claim(self._key_path.read_bytes(), challenge, scope,
                                         node_id)
        status, body = self._json(
            "POST", "/v1/nodes/session", deadline=deadline,
            json={"cert_pem": cert_pem.decode(), "challenge": challenge,
                  "signature": base64.b64encode(signature).decode()})
        if status in (401, 403):
            raise NodeIdentityRefused(
                f"control plane refused this node's identity (HTTP {status}). Check the "
                f"certificate {self._cert_path} verifies against the control plane's CA and "
                "has not expired -- `blastbox pki node-status` says which.")
        if status != 200 or not isinstance(body, dict) or not body.get("token"):
            # A 5xx, 429, a proxy's page: the identity was not judged. Retryable.
            raise RuntimeError(
                f"control plane did not open a session (HTTP {status}); retrying")
        self._token = body["token"]
        self._token_expires_at = time.time() + float(
            body.get("expires_in", node_auth.SESSION_TTL_S))
        _log.info("http_store: session opened as node=%s", body.get("node_id"))
        return self._token

    def _auth(self, deadline: float | None = None) -> dict[str, str]:
        """The session header, handshaking first if needed. With *deadline* (monotonic), the
        wait for the session lock (another thread may be mid-handshake) and both handshake
        requests are bounded by it: TimeoutError, which every caller retries."""
        from blastbox.host.ingress.node_claim import SESSION_HEADER

        if deadline is None:
            self._lock.acquire()
        else:
            left = deadline - self._clock()
            if left <= 0 or not self._lock.acquire(timeout=left):
                raise TimeoutError("deadline exceeded waiting for the node session")
        try:
            if self._token is None or time.time() >= self._token_expires_at - _RENEW_MARGIN_S:
                self._handshake(deadline)
            # A DEDICATED header, not Authorization: an API-keyed control plane needs
            # `Authorization: Bearer <api key>` and rejects anything else with 401 before the
            # request reaches the node routes at all. One header cannot carry both
            # credentials, so they get one each and coexist.
            return {SESSION_HEADER: self._token or ""}
        finally:
            self._lock.release()

    def _call(self, method: str, path: str, **kw) -> Response:
        """One retry, and only when the SESSION is the problem.

        RETRY ON 401, NOT 403. The first version retried on 403, which conflates "your session
        is no good" with "you may not have this" -- so a node that was simply not granted
        something discarded a valid session and paid a full challenge+session handshake on
        EVERY refused request. Measured at 22 requests where 5 were correct: the amplification
        the retry was written to prevent. The control plane now answers 401 for a session
        problem and 403 for an authorisation one, so this retries exactly the recoverable case.
        """
        headers = dict(kw.pop("headers", {}) or {})
        headers.update(self._auth())
        status, body = self._transport(method, path, headers=headers, **kw)
        if status != 401:
            return status, body
        with self._lock:
            self._token = None
        headers.update(self._auth())
        return self._transport(method, path, headers=headers, **kw)

    # -- the JobStore surface a node needs ---------------------------------------
    def claim_next(self, *, claimant_tier: str | None = None,
                   engine: "str | Any | None" = None,
                   exclude: "Any" = (),
                   untargeted_min_age_s: float = 0.0,
                   claimant_tiers: "Any" = None) -> "Job | None":
        # claimant_tier / claimant_tiers ARE SENT, as `runtimes`: the runtimes THIS dispatcher
        # runs. The control plane intersects them with the certificate's `runtimes` grant, so
        # they only NARROW which pinned jobs are offered (a node granted firecracker whose cold
        # dispatcher polls must not be handed firecracker-pinned work). The body's
        # `claimant_tier` field stays a 400; an older control plane ignores `runtimes`.
        # `exclude` IS SENT (the first _MAX_SENT_EXCLUDE ids, order kept: callers pass the
        # head of a wall first). It used to be dropped, so a node cooling down from jobs it
        # could not run locally (a bridge= inspect error) was handed those same jobs on every
        # poll while newer work waited. The control plane appends these AFTER its own refusal
        # memory, so a node can only narrow what it is offered -- never widen it. An older
        # control plane ignores the unknown field (pydantic's default), so this degrades to
        # the previous behaviour rather than failing the claim.
        """Claim work this node is granted. The control plane decides, not this process."""
        from blastbox.host.jobs.base import Job, normalize_tier_filter, untargeted_cutoff

        # `untargeted_min_age_s` (BLASTBOX_CLAIM_UNTARGETED_AFTER_S) is REFUSED, not dropped.
        # /v1/nodes/claim does not carry it, so this store cannot honour it -- and silently
        # ignoring it would hand an overflow-only claimant exactly the fresh work it was
        # configured to leave for a warm slot, while it looked configured. The CLI refuses the
        # combination at startup; this is the backstop for embedders. Validated first so nan/inf
        # get the same message every store gives.
        if untargeted_cutoff(untargeted_min_age_s, 0.0) is not None:
            raise ValueError(
                "untargeted_min_age_s is not supported by the control-plane node store: "
                "/v1/nodes/claim does not carry it. Unset BLASTBOX_CLAIM_UNTARGETED_AFTER_S on a "
                "credential-less dispatcher.")

        # engine=None is LEGITIMATE and must not raise: `dispatch.py` calls
        # claim_next(claimant_tier=...) with no engine whenever engine scoping is off, which
        # is the DEFAULT -- an earlier version raised here, so a credential-less dispatcher
        # on default configuration failed on every claim. Omitting the engine asks the
        # control plane for anything this certificate grants, which it can answer because it
        # holds the certificate store.
        runtimes: "list[str] | None" = (
            None if claimant_tier is None and claimant_tiers is None
            else sorted(normalize_tier_filter(claimant_tier, claimant_tiers)))
        engines: list[str | None] = list(_as_engine_list(engine)) or [None]
        # An id the control plane would reject (over its 128-char item cap) is not a job id;
        # dropping it keeps one bad entry from failing the whole claim with a 422.
        sent_exclude = [x for x in dict.fromkeys(str(x) for x in exclude)
                        if len(x) <= 128][:_MAX_SENT_EXCLUDE]
        for name in engines:
            body_out: dict[str, Any] = {}
            if name is not None:
                body_out["engine"] = name
            if sent_exclude:
                body_out["exclude"] = sent_exclude
            if runtimes is not None:
                body_out["runtimes"] = runtimes
            status, body = self._call("POST", "/v1/nodes/claim", json=body_out)
            if status == 204:
                continue                # entitled, nothing queued for this engine
            if status == 403:
                # Not an error to log loudly per claim: a node asking for an engine it is
                # not granted is a configuration mismatch, and the dispatcher will ask
                # again in a moment. Said once per engine at INFO, not per attempt.
                _log.info("http_store: not authorised for engine=%s", name)
                continue
            if status != 200 or not body:
                raise RuntimeError(f"control plane claim failed (HTTP {status})")
            job = _job_from_dict(body["job"], Job)
            receipt = body.get("receipt")
            if not receipt:
                raise RuntimeError(
                    "control plane handed over a job without a claim receipt; this node "
                    "could not then report on it. Refusing the job rather than running "
                    "work whose result cannot be delivered.")
            if not job.claim_id:
                raise RuntimeError(
                    "control plane handed over a job with no claim id; every write would "
                    "then be refused, so the job is declined rather than started")
            self._record_claim(job.job_id, job.claim_id, receipt,
                               run_input=_run_input(body.get("run")))
            return job
        return None

    def _record_claim(self, job_id: str, claim_id: str, receipt: str, *,
                      run_input: "tuple[str | None, int | None]" = (None, None)) -> None:
        """Take ownership of a job, UNDER THE LOCK.

        The lock is not about the two statements agreeing with each other. `_evict_locked`
        SCANS `_claims` for a victim, and this insert used to run outside the lock -- so a
        dispatcher's claiming thread could change the dict's size while a reporting thread was
        iterating it, which surfaces as "dictionary changed size during iteration" raised from
        `_evict_tracked` AFTER the terminal write already landed: the job is terminal in the
        store and `dispatch_once` unwinds past every post-write step (page-hash indexing, the
        pending-upload marker, the job-dir purge) with no CAS-fenced retry able to repair it.
        Holding the lock for two dict operations costs nothing; there is no I/O in here, and
        `_call`/`_auth` take the same lock, so nothing may hold it across a request.

        AND THE SETTLED FLAG IS DISCARDED FIRST. A job released back to QUEUED and claimed
        again -- an ordinary requeue, or a refusal deferral that expired -- was still in
        `_settled` from its previous life, so the fresh receipt of a LIVE job was the preferred
        eviction victim from the moment it was recorded. Membership describes the CLAIM, not
        the job id.
        """
        with self._lock:
            self._settled.discard(job_id)
            # POP BEFORE INSERT. Assigning an existing key keeps its ORIGINAL insertion
            # position, and `_evict_locked`'s live-entry fallback is `next(iter(self._claims))`
            # -- documented as oldest-first. So a re-claimed job's fresh, LIVE receipt stayed at
            # position 0 and was the first live entry thrown away, ahead of hundreds of older
            # claims. Position describes the claim, exactly as membership does.
            self._claims.pop(job_id, None)
            self._claims[job_id] = (claim_id, receipt)
            self._claim_inputs[job_id] = run_input
        # OUTSIDE the session lock (file I/O), under the claim-file lock.
        self._persist_claim(job_id, claim_id, receipt, run_input=run_input)

    def get(self, job_id: str) -> "Job | None":
        """The job, if this node can prove it holds it. Otherwise RAISE -- never None.

        See :class:`ClaimNotHeld` for why the distinction is load-bearing: None means "no such
        row" to every caller in this codebase, and two of them delete files on the strength of
        it.
        """
        from blastbox.host.jobs.base import Job

        held = self._claims.get(job_id)
        if held is None:
            # NO RECEIPT -- but "I cannot speak for this job" is not the same as "I know
            # nothing about it". Raising for everything made the node's ONLY disk bound
            # (`reap_stale_scratch`, which asks about each tree it finds) treat every job as
            # unconfirmed after a restart, so nothing was ever reclaimed and job_root grew
            # without bound with untrusted samples on disk. So ask the control plane for the
            # disposition: a TRUTHFUL answer, which is what the original defect lacked.
            # A real claim_id comes back, so dispatch's ownership gates still see the mismatch
            # and still leave a peer's files alone; None still means genuinely gone.
            status, body = self._call("GET", f"/v1/nodes/jobs/{job_id}/disposition")
            if status == 403:
                raise ClaimNotHeld(
                    f"the control plane will not answer for job {job_id}")
            if status != 200 or body is None:
                raise RuntimeError(f"control plane disposition failed (HTTP {status})")
            row = body.get("job")
            if row is None:
                return None
            return _job_from_dict(
                {"job_id": row["job_id"], "engine": "", "filename": "",
                 "status": row["status"], "created_at": 0.0,
                 "claim_id": row.get("claim_id"), "expires_at": row.get("expires_at")}, Job)
        claim_id, receipt = held
        # HEADERS, not query parameters: a query string lands in every access log and proxy
        # log on the path, and the receipt is the proof of ownership.
        status, body = self._call("GET", f"/v1/nodes/jobs/{job_id}",
                                 headers={"x-blastbox-claim-id": claim_id,
                                          "x-blastbox-receipt": receipt})
        if status == 403:
            raise ClaimNotHeld(
                f"the control plane will not confirm this node's claim on {job_id}; it was "
                "most likely reclaimed. Leaving its files to whoever owns them now.")
        if status != 200 or not body:
            raise RuntimeError(f"control plane get failed (HTTP {status})")
        return _job_from_dict(body["job"], Job)

    def update(self, job_id: str, **fields) -> "Job":
        from blastbox.host.jobs.base import Job

        generation = self._claims.get(job_id)
        status, body = self._write(job_id, fields, expect_status=None)
        if status != 200 or not body:
            raise RuntimeError(f"control plane update failed (HTTP {status})")
        job = _job_from_dict(body["job"], Job)
        from blastbox.host.jobs.base import JobStatus

        if job.status in (JobStatus.DONE, JobStatus.FAILED, JobStatus.EXPIRED,
                          JobStatus.QUEUED):
            self._mark_settled(job_id, generation)
            self._forget_generation(job_id, generation)
        self._evict_tracked()
        return job

    def _mark_settled(self, job_id: str, generation: "tuple[str, str] | None") -> None:
        """Record that THIS claim is settled -- under the lock, and only if it is still current.

        `_settled` membership decides which receipts eviction throws away first, so a marker
        that lands on the WRONG claim is a live job orphaned by bookkeeping. Keying on the job
        id alone (and adding outside the lock) made that reachable with two ordinary dispatcher
        threads: A releases job J to QUEUED while B immediately reclaims it, and if A's marker
        lands after B's `_record_claim` it settles B's brand-new live receipt. Eviction then
        discards it first and B's terminal write is refused as "no claim receipt".

        `generation` is the (claim_id, receipt) the caller's write actually used; a marker for a
        superseded generation is dropped.
        """
        with self._lock:
            if generation is not None and self._claims.get(job_id) != generation:
                return
            self._settled.add(job_id)

    def _evict_tracked(self) -> None:
        """Bound the claim map WITHOUT breaking the read-back that follows a terminal write.

        The first version popped the entry the moment a terminal status was written. That is
        wrong: dispatch reads the job back from its terminal `finally` three times -- for the
        outcome metric and for both ownership gates -- so popping immediately made every
        completed job unreadable by the process that had just completed it. The metric would
        have recorded `outcome="failed"` for every successful job on a federated node.

        So entries are EVICTED BY AGE, oldest first, once the map exceeds a bound. A settled
        job stays readable for as long as anything plausibly looks at it, and the map cannot
        grow for the life of the process. Python dicts preserve insertion order, which is the
        eviction order wanted here.
        """
        # UNDER THE LOCK. A dispatcher claims and reports from several threads, and this scans
        # _claims for a victim -- "dictionary changed size during iteration" would surface as a
        # RuntimeError inside a terminal write, losing the job's result. The lock is the one
        # already guarding the session, so this cannot deadlock with it.
        with self._lock:
            self._evict_locked()

    def _evict_locked(self) -> None:
        while len(self._claims) > _MAX_TRACKED_CLAIMS:
            # SETTLED FIRST. A status-blind oldest-first eviction could drop the receipt of a
            # job that is still RUNNING once enough newer claims arrived, after which its own
            # terminal write would be refused as "no claim receipt" -- a live job orphaned by
            # bookkeeping. Settled entries are only kept for the post-terminal read-back, so they
            # go first; a live entry is evicted only past the hard cap, and that is logged.
            victim = next((k for k in self._claims if k in self._settled), None)
            if victim is None:
                victim = next(iter(self._claims))
                _log.warning("http_store: evicting the receipt of a LIVE job %s (more than %d "
                             "claims tracked); its terminal write will be refused", victim,
                             _MAX_TRACKED_CLAIMS)
            self._claims.pop(victim, None)
            self._claim_inputs.pop(victim, None)
            self._settled.discard(victim)

    def update_if_status(self, job_id: str, expect_status: "JobStatus", *,
                         expect_claim_id: str | None = None, **fields) -> bool:
        generation = self._claims.get(job_id)
        if (generation is not None and expect_claim_id is not None
                and expect_claim_id != generation[0]):
            # A LOCAL fence miss: the caller fenced on a claim we do not hold. Nothing was
            # asked of the control plane, so it says nothing about the claim we DO hold.
            return False
        status, _body = self._write(job_id, fields,
                                   expect_status=getattr(expect_status, "value",
                                                         str(expect_status)),
                                   claim_id=expect_claim_id)
        if status in (403, 409):
            # The control plane's definitive answer: no longer ours to write (403), or the
            # CAS on (status, our claim) failed (409) -- the job left the state our claim was
            # running it in. Either way a restart has nothing to release, so the claim file
            # of THIS generation goes (fenced, as on every forget) -- AND the generation is
            # settled with it, here in the store so every caller (a capacity release, a fail
            # write) is covered: left live, its stale receipt was heartbeated for ever and
            # `claim_held` pinned the job's scratch.
            self._lose_generation(job_id, generation)
            return False                # "did not apply": the caller's normal branch
        if status != 200:
            raise RuntimeError(f"control plane conditional update failed (HTTP {status})")
        from blastbox.host.jobs.base import JobStatus

        if isinstance(fields.get("status"), (str, JobStatus)):
            raw = fields["status"]
            if (raw if isinstance(raw, JobStatus) else JobStatus(str(raw))) in (
                    JobStatus.DONE, JobStatus.FAILED, JobStatus.EXPIRED, JobStatus.QUEUED):
                self._mark_settled(job_id, generation)
                self._forget_generation(job_id, generation)
        self._evict_tracked()
        return True

    @staticmethod
    def _wire_fields(fields: dict) -> dict:
        """Enums as their values. `json.dumps` cannot serialise a `JobStatus`, and `JobStatus`
        subclasses `str` so it would silently encode as the enum's REPR on some paths -- the
        control plane then rejects it as an unknown status, which reads as a server bug."""
        return {k: (v.value if hasattr(v, "value") else v) for k, v in fields.items()}

    def _write(self, job_id: str, fields: dict, *, expect_status: str | None,
               claim_id: str | None = None) -> Response:
        held = self._claims.get(job_id)
        if held is None:
            raise PermissionError(
                f"no claim receipt for job {job_id}: this process did not claim it (or was "
                "restarted since). The job will be reclaimed by the control plane's normal "
                "timeout path; see http_store's module docstring.")
        held_claim_id, receipt = held
        # `release_reason` is the dispatcher's word for the wire's top-level release `reason`
        # (capacity | error), never a Job field.
        fields = dict(fields)
        release_reason = fields.pop("release_reason", None)
        if claim_id is not None and claim_id != held_claim_id:
            # The caller is fencing against a claim id that is not the one we hold. That is
            # a lost race by definition -- report it as such rather than sending a write the
            # server would refuse for a different-looking reason.
            return 409, None
        payload: dict[str, Any] = {"claim_id": held_claim_id, "receipt": receipt,
                                   "fields": self._wire_fields(fields)}
        if expect_status is not None:
            payload["expect_status"] = expect_status
        if release_reason is not None:
            payload["reason"] = release_reason
        return self._call("POST", f"/v1/nodes/jobs/{job_id}", json=payload)

    # -- the data plane ------------------------------------------------------------
    @property
    def node_id(self) -> str:
        """This node's id, parsed from its own certificate (see `_node_id_from_cert`)."""
        return _node_id_from_cert(self._cert_path.read_bytes())

    def signing_identity(self) -> "tuple[bytes, str | None]":
        """(this node's private key, sha256 hex of the DER of the cert whose key it is), read
        together UNDER THE SESSION LOCK so a renewal swap (`identity_swap`) cannot pair one
        generation's key with the other's cert. The sha is None when the files on disk do not
        pair (a torn swap): the ingress then falls back to its latest cert, as with no header.
        Key material is never logged."""
        from cryptography import x509
        from cryptography.hazmat.primitives import serialization

        with self._lock:
            key_pem = self._key_path.read_bytes()
            cert_pem = self._cert_path.read_bytes()
        try:
            cert = x509.load_pem_x509_certificate(cert_pem)
            key = serialization.load_pem_private_key(key_pem, password=None)
            spki = serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
            if cert.public_key().public_bytes(*spki) != key.public_key().public_bytes(*spki):
                return key_pem, None
            return key_pem, hashlib.sha256(
                cert.public_bytes(serialization.Encoding.DER)).hexdigest()
        except (ValueError, TypeError):
            return key_pem, None

    def node_key_pem(self) -> bytes:
        """This node's private key, for signing observations. Never logged."""
        return self._key_path.read_bytes()

    # -- identity, for the online renewal (`blastbox.host.node_renew_client`) -------
    @property
    def cert_path(self) -> Path:
        return self._cert_path

    @property
    def key_path(self) -> Path:
        return self._key_path

    @property
    def ca_path(self) -> Path:
        return self._ca_path

    def node_call(self, method: str, path: str, *, json: dict | None = None) -> Response:
        """One authenticated JSON request on this store's session and transport (no
        redirects, the private CA), re-handshaking once on 401 like every node call."""
        return self._call(method, path, json=json)

    def open_session(self, *, fresh: bool = False) -> None:
        """Handshake now (or keep a live session): proves the ingress accepts this node's
        identity. ``fresh``: drop the cached token first, so the ingress re-checks the
        certificate NOW (a cached session can outlive a revocation). Raises what the handshake
        raises; the token is never returned or logged."""
        if fresh:
            with self._lock:
                self._token = None
                self._token_expires_at = 0.0
        self._auth()

    def challenge_status(self) -> int:
        """The HTTP status of ``GET /v1/nodes/challenge`` -- unauthenticated, so it opens no
        session -- or 0 when the request did not complete. 200: the ingress is reachable and
        issues node challenges. For `blastbox doctor`."""
        try:
            status, body = self._transport("GET", "/v1/nodes/challenge")
        except Exception:  # noqa: BLE001 - "could not reach it" is the answer
            return 0
        return status if status != 200 or isinstance(body, dict) else 0

    @contextlib.contextmanager
    def identity_swap(self) -> Iterator[None]:
        """Hold the session lock while the key/cert files are replaced, then drop the token.

        The handshake reads the cert and the key as two files under this lock, so no
        handshake in this process can pair the new key with the old cert mid-swap; the
        next call opens a session with whatever pair is on disk afterwards.
        """
        with self._lock:
            try:
                yield
            finally:
                self._token = None
                self._token_expires_at = 0.0

    @property
    def claims_dir(self) -> "Path | None":
        return self._claims_dir

    @property
    def _claims_dir(self) -> "Path | None":
        root = self._claims_root
        if root is None or not self._claims_per_node:
            return root
        if self._claims_resolved is None:
            nid = self.node_id
            if not _NODE_DIR_RE.match(nid):
                raise ValueError(f"node id {nid[:64]!r} cannot name a claims directory")
            self._claims_resolved = root / nid
        return self._claims_resolved

    @_claims_dir.setter
    def _claims_dir(self, value: "Path | None") -> None:
        self._claims_root = Path(value) if value is not None else None
        self._claims_per_node = False
        self._claims_resolved = None

    def lock_claims_dir(self) -> None:
        """Take an exclusive flock on the claims dir for the life of this process.

        Two live processes settling ONE claims dir would each treat the other's live claims as
        restart orphans and release or fail them. So the second refuses to start
        (`ClaimsDirLocked`). Idempotent. On the first lock of a per-node dir, claim files left in
        the un-namespaced parent dir are logged once and never settled (`_note_legacy_claims`).
        """
        if self._claims_lock_fd is not None:
            return
        d = self._claims_dir
        if d is None:
            return
        import fcntl

        d.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd = os.open(d / _CLAIMS_LOCK_NAME,
                     os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0), 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(fd)
            raise ClaimsDirLocked(
                f"another live process holds the claims dir {d}: two dispatchers with the same "
                "node identity would settle each other's live claims. Give each dispatcher "
                "stack its own node certificate, or set BLASTBOX_NODE_CLAIMS_DIR apart.") from None
        except OSError:
            os.close(fd)
            raise
        self._claims_lock_fd = fd
        if self._claims_per_node and self._claims_root is not None:
            self._note_legacy_claims(self._claims_root)

    def release_claims_lock(self) -> None:
        """Drop the claims-dir lock (process exit does this too)."""
        fd, self._claims_lock_fd = self._claims_lock_fd, None
        if fd is not None:
            os.close(fd)

    @staticmethod
    def _note_legacy_claims(legacy: Path) -> None:
        """Say ONCE, at startup, that claim files sit in the un-namespaced parent dir.

        They are NEVER settled: they carry no node id, so this process cannot tell its own from
        a peer's live claims, and releasing or failing a peer's would re-detonate or lose its
        sample. Python pull mode was never released before per-node dirs, so none should exist;
        the ingress's reclaim bounds whatever jobs they name.
        """
        try:
            names = sorted(e.name for e in os.scandir(legacy)
                           if e.name.endswith(".json") and not e.name.startswith("."))
        except OSError:
            return
        if names:
            _log.warning("http_store: %d ignored legacy claim file(s) in %s (%s); stop all "
                         "dispatchers on this job_root and remove them", len(names), legacy,
                         ", ".join(names[:8]) + (" ..." if len(names) > 8 else ""))

    def restore_claim(self, job_id: str, generation: "tuple[str, str]") -> bool:
        """Re-track a claim whose receipt was EVICTED from the map (e.g. a pending restart
        orphan pushed out by newer settled claims), so its settle write can be sent. Never
        replaces a different live claim. True when *generation* is (now) the tracked one."""
        with self._lock:
            cur = self._claims.get(job_id)
            if cur is None:
                self._claims[job_id] = generation
                self._settled.add(job_id)        # an orphan: never leased again
                return True
            return cur == generation

    def _node_id_quiet(self) -> "str | None":
        try:
            return self.node_id
        except Exception:  # noqa: BLE001 - provenance only
            return None

    def _claim_headers(self, job_id: str) -> "dict[str, str] | None":
        held = self._claims.get(job_id)
        if held is None:
            return None
        return {"x-blastbox-claim-id": held[0], "x-blastbox-receipt": held[1]}

    @contextlib.contextmanager
    def _stream_call(self, method: str, path: str, *, headers: dict[str, str],
                     body_path: "Path | None" = None,
                     deadline: float | None = None) -> Iterator[StreamResponse]:
        """A streamed request with the session header, re-handshaking ONCE on 401 (as `_call`).

        The body is re-opened for the retry: a file half-sent on the first attempt cannot be
        rewound reliably by every transport.
        """
        for attempt in (0, 1):
            h = dict(headers)
            h.update(self._auth(deadline))
            with contextlib.ExitStack() as stack:
                body: "BinaryIO | None" = None
                length: int | None = None
                if body_path is not None:
                    body = stack.enter_context(open(body_path, "rb"))
                    st = os.fstat(body.fileno())
                    if not stat.S_ISREG(st.st_mode):
                        raise ValueError(f"{body_path} is not a regular file")
                    length = st.st_size
                resp = stack.enter_context(self._stream_transport(
                    method, path, headers=h, body=body, content_length=length,
                    deadline=deadline))
                if resp.status == 401 and attempt == 0:
                    with self._lock:
                        self._token = None
                    continue
                yield resp
                return

    def fetch_input(self, job_id: str, dest: Path, *, max_bytes: int,
                    deadline_s: float = DEFAULT_DATA_DEADLINE_S) -> str:
        """Stream this job's input to *dest* and return its sha256.

        Every failure is a :class:`BlobFetchError`, so dispatch's bounded release applies
        exactly as it does to a blob store. The body is refused when it is longer than
        `Content-Length` or *max_bytes*, shorter than `Content-Length`, does not hash to the
        `x-blastbox-input-sha256` header, or disagrees with the sha256/byte count the CLAIM
        named (``run.input``, as the Go agent checks) -- the header alone is the same response
        vouching for itself. A redirect is never followed, and the whole fetch is bounded by
        *deadline_s* of wall clock, so a trickling server cannot hold it forever.

        *dest* is created exclusively: an existing file is refused, never replaced. It
        appears only complete (written beside it, fsynced, hard-linked into place) and 0600.
        """
        from blastbox.host.blobs.base import BlobFetchError

        dest = Path(dest)
        try:
            return self._fetch_input(job_id, dest, max_bytes, self._clock() + deadline_s)
        except BlobFetchError:
            raise
        except Exception as exc:        # noqa: BLE001 - one failure type for the caller
            raise BlobFetchError(
                f"input for job {job_id} could not be fetched ({type(exc).__name__})") from exc

    def _fetch_input(self, job_id: str, dest: Path, max_bytes: int, deadline: float) -> str:
        from blastbox.host.blobs.base import BlobFetchError, BlobIntegrityError

        if not _valid_job_id(job_id):
            raise BlobFetchError("invalid job id")
        if max_bytes <= 0:
            raise BlobFetchError("no input size limit")
        claim = self._claim_headers(job_id)
        if claim is None:
            raise BlobFetchError(f"no claim receipt held for job {job_id}")
        claim_sha, claim_bytes = self._claim_inputs.get(job_id, (None, None))
        if os.path.lexists(dest):
            raise BlobFetchError(f"input destination {dest.name} already exists")
        dest.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        with self._stream_call("GET", f"/v1/nodes/jobs/{job_id}/input", headers=claim,
                               deadline=deadline) as resp:
            if 300 <= resp.status < 400:
                raise BlobFetchError(
                    f"control plane answered the input route with a redirect (HTTP "
                    f"{resp.status}); redirects are never followed")
            if resp.status != 200:
                raise BlobFetchError(f"input route answered HTTP {resp.status}")
            declared: int | None = None
            raw_len = resp.headers.get("content-length")
            if raw_len is not None:
                if not str(raw_len).strip().isdigit():
                    raise BlobFetchError("malformed Content-Length")
                declared = int(raw_len)
                if declared > max_bytes:
                    raise BlobFetchError(f"input larger than the {max_bytes}-byte limit")
                if claim_bytes is not None and declared != claim_bytes:
                    raise BlobIntegrityError(
                        f"input length {declared} differs from the claim's {claim_bytes}")
            want = str(resp.headers.get("x-blastbox-input-sha256") or "").strip().lower()
            if not re.fullmatch(r"[0-9a-f]{64}", want):
                raise BlobFetchError("input route sent no usable x-blastbox-input-sha256")
            if claim_sha is not None and want != claim_sha:
                raise BlobIntegrityError("input hash header differs from the claim")
            limit = max_bytes if declared is None else declared
            fd, tmp = tempfile.mkstemp(dir=dest.parent, prefix=f".{dest.name}.",
                                       suffix=".part")
            try:
                h = hashlib.sha256()
                got = 0
                with os.fdopen(fd, "wb") as f:
                    for chunk in resp.chunks():
                        if self._clock() > deadline:
                            raise BlobFetchError("input fetch exceeded its deadline")
                        got += len(chunk)
                        if got > limit:
                            raise BlobFetchError(
                                "input body longer than Content-Length" if declared is not None
                                else f"input larger than the {max_bytes}-byte limit")
                        h.update(chunk)
                        f.write(chunk)
                    if declared is not None and got != declared:
                        raise BlobFetchError("input body shorter than Content-Length")
                    if claim_bytes is not None and got != claim_bytes:
                        raise BlobIntegrityError(
                            f"input length {got} differs from the claim's {claim_bytes}")
                    if h.hexdigest() != want:
                        raise BlobIntegrityError("input hash differs from the header")
                    f.flush()
                    os.fsync(f.fileno())
                # link, not replace: O_EXCL semantics, so a dest that appeared meanwhile is
                # refused rather than overwritten
                try:
                    os.link(tmp, dest)
                except FileExistsError:
                    raise BlobFetchError(
                        f"input destination {dest.name} already exists") from None
            finally:
                with contextlib.suppress(OSError):
                    os.unlink(tmp)
        _fsync_dir_quietly(dest.parent)
        return want

    def put_result(self, job_id: str, tar_path: Path, *, observation: str | None,
                   worker_runtime: str, started_at_ms: int, finished_at_ms: int,
                   deadline_s: float = DEFAULT_DATA_DEADLINE_S,
                   observation_cert_sha256: str | None = None) -> PutResult:
        """Upload the raw result tar for the finalizer to judge, and say what became of it.

        * 200/202/422 are the stored answer: ``done`` / ``accepted`` / ``failed`` (a 422 is
          ``failed`` whatever its body says, and never retried).
        * 403/409 are ``lost`` at once and NEVER retried: the claim is someone else's now, so
          its persisted file is forgotten too (for this generation only).
        * A redirect is refused (``failed``), as is any other 4xx (400, 413): the control plane
          judged this request and a resend cannot change that.
        * 401 re-handshakes once (as every call does). A handshake that fails transiently
          (RuntimeError/KeyError, or the link) is retried; one REFUSED (PermissionError: the
          certificate) is ``failed``.
        * 503 -- and any 5xx, 404 from whatever fronts the ingress, 408, 429, a persistent
          401, or a dropped connection -- is retried up to `_PUT_RETRIES` times, sleeping for
          `Retry-After` capped at 30 s.

        All of it inside *deadline_s* of wall clock: checked before each retry, every sleep
        clamped to it, and every socket operation bounded by it. When retries or time run
        out the answer is ``retry`` and nothing is known to be stored.
        """
        if not _valid_job_id(job_id):
            raise ValueError("invalid job id")
        if not Path(tar_path).is_file():
            # Checked once, up front: a missing tar is our bug, not the link's, and must not
            # burn the retry budget as if it were transient.
            raise ValueError(f"result tar {tar_path} is not a regular file")
        generation = self._claims.get(job_id)
        claim = self._claim_headers(job_id)
        if claim is None or generation is None:
            _log.warning("http_store: no claim receipt held for job=%s; its result cannot be "
                         "delivered", job_id)
            return PutResult("lost", "no claim receipt held")
        headers = {**claim, "content-type": "application/x-tar",
                   "x-blastbox-worker-runtime": worker_runtime,
                   "x-blastbox-started-at-ms": str(int(started_at_ms)),
                   "x-blastbox-finished-at-ms": str(int(finished_at_ms))}
        if observation is not None:
            headers["x-blastbox-node-observation"] = observation
            if observation_cert_sha256:
                # WHICH of this node's enrolled certs signed it: during a renewal overlap the
                # signing key may be the old one while the ingress's latest cert is the new.
                # A selector among certs the ingress already trusts, never a new cert.
                headers[NODE_CERT_SHA256_HEADER] = observation_cert_sha256
        path = f"/v1/nodes/jobs/{job_id}/result"
        deadline = self._clock() + deadline_s
        reason = "no attempt made"
        for attempt in range(_PUT_RETRIES + 1):
            delay = _RETRY_AFTER_DEFAULT_S
            try:
                with self._stream_call("PUT", path, headers=headers, body_path=Path(tar_path),
                                       deadline=deadline) as resp:
                    code = resp.status
                    retry_after = resp.headers.get("retry-after")
                    body = _read_small_json(resp)
            except NodeIdentityRefused as exc:
                # The control plane REFUSED this node's identity (401/403 on the session):
                # no retry will change that. Only that -- a 503 from the session route, or an
                # EACCES on a local file, is transient and retried below.
                return PutResult("failed", str(exc)[:200] or "identity refused")
            except (OSError, RuntimeError, KeyError, http.client.HTTPException) as exc:
                # the link or a transient handshake failure, not an answer: retryable. Including
                # http.client's own errors (IncompleteRead reading a truncated 503 body,
                # BadStatusLine, RemoteDisconnected): those are the link too.
                reason = f"transport error ({type(exc).__name__})"
            else:
                done = self._put_outcome(job_id, code, body, generation)
                if done is not None:
                    return done
                reason = f"HTTP {code}"
                delay = _retry_after_s(retry_after)
            left = deadline - self._clock()
            if attempt == _PUT_RETRIES or left <= 0:
                break
            delay = min(delay, left)
            _log.info("http_store: result upload for job=%s not taken (%s); retrying in %.0fs "
                      "(%d/%d)", job_id, reason, delay, attempt + 1, _PUT_RETRIES)
            self._sleep(delay)
            if self._clock() >= deadline:
                break
        _log.warning("http_store: result upload for job=%s gave up (%s)", job_id, reason)
        return PutResult("retry", reason)

    def _put_outcome(self, job_id: str, code: int, body: "dict[str, Any] | None",
                     generation: tuple[str, str]) -> "PutResult | None":
        """The definitive outcome of one PUT answer, or None when it is worth retrying."""
        status = body.get("status") if body else None
        if code == 200 and status == "done":
            return PutResult("done")
        if code == 202 and status == "accepted":
            return PutResult("accepted")
        if code == 422:
            r = body.get("reason") if body else None
            return PutResult("failed", r if isinstance(r, str) else "HTTP 422")
        if code in (403, 409):
            _log.warning("http_store: result for job=%s refused with HTTP %d: the claim is "
                         "lost", job_id, code)
            self._lose_generation(job_id, generation)
            return PutResult("lost", f"HTTP {code}")
        if 300 <= code < 400:
            return PutResult("failed", f"HTTP {code}: redirect refused")
        if 400 <= code < 500 and code not in (401, 404, 408, 429):
            detail = body.get("detail") if body else None
            return PutResult("failed", f"HTTP {code}" + (
                f": {detail[:200]}" if isinstance(detail, str) else ""))
        return None

    def heartbeat(self, body: dict) -> dict:
        """POST /v1/nodes/heartbeat. *body* carries lease receipts, so it is never logged."""
        status, out = self._call("POST", "/v1/nodes/heartbeat", json=body)
        if status != 200 or not isinstance(out, dict):
            raise RuntimeError(f"control plane heartbeat failed (HTTP {status})")
        return out

    # -- persisted claims ------------------------------------------------------------
    def _claim_file(self, job_id: str) -> "Path | None":
        # No dot-leading ids: they would be hidden files, and `.claim-*` would collide with
        # this store's own temp-file namespace, which the loader skips.
        if self._claims_dir is None or not _valid_job_id(job_id) or job_id.startswith("."):
            return None
        return self._claims_dir / f"{job_id}.json"

    def _persist_claim(self, job_id: str, claim_id: str, receipt: str, *,
                       run_input: "tuple[str | None, int | None]" = (None, None)) -> None:
        """Write ``<claims_dir>/<job_id>.json`` atomically, mode 0600.

        A failure is LOGGED, not raised: the job is already ours on the control plane, and
        refusing to run it would orphan it exactly as a lost file does. The cost of a lost file
        is the pre-existing one -- the reclaim timeout picks the job up after a restart.
        """
        if self._claims_dir is None:
            return
        path = self._claim_file(job_id)
        if path is None:
            _log.warning("http_store: job id %r cannot name a claim file; claim not persisted",
                         job_id[:64])
            return
        doc = {"job_id": job_id, "claim_id": claim_id, "receipt": receipt,
               "claimed_at": time.time(),
               "input": {"sha256": run_input[0], "bytes": run_input[1]},
               "sandboxed": False, "node_id": self._node_id_quiet()}
        with self._claims_io_lock:
            if self._claims.get(job_id) != (claim_id, receipt):
                return                  # superseded by a newer claim before we got here
            try:
                self._write_claim_doc(path, doc)
            except OSError as exc:
                _log.warning("http_store: could not persist the claim on job=%s in %s "
                             "(errno=%s); a restart will lose it", job_id, self._claims_dir,
                             exc.errno)

    def _write_claim_doc(self, path: Path, doc: dict[str, Any]) -> None:
        """Atomically (temp + fsync + rename + dir fsync) write one claim file, 0600.
        Caller holds `_claims_io_lock`. Raises OSError."""
        assert self._claims_dir is not None
        tmp: str | None = None
        try:
            d = self._claims_dir
            d.mkdir(parents=True, exist_ok=True, mode=0o700)
            st = d.lstat()
            if not stat.S_ISDIR(st.st_mode):
                raise NotADirectoryError(str(d))
            if stat.S_IMODE(st.st_mode) != 0o700:
                os.chmod(d, 0o700)
            fd, tmp = tempfile.mkstemp(dir=d, prefix=_CLAIM_TMP_PREFIX, suffix=".tmp")
            with os.fdopen(fd, "w") as f:
                _json.dump(doc, f)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, path)
            tmp = None
            _fsync_dir_quietly(d)
        finally:
            if tmp is not None:
                with contextlib.suppress(OSError):
                    os.unlink(tmp)

    def claim_generation(self, job_id: str) -> "tuple[str, str] | None":
        """The (claim_id, receipt) this process holds for *job_id*, or None. Pass it back to
        `mark_sandboxed` / `abandon` / `forget_claim` so they act on THIS claim only."""
        with self._lock:
            return self._claims.get(job_id)

    def mark_sandboxed(self, job_id: str, generation: "tuple[str, str] | None") -> bool:
        """Record IN THE CLAIM FILE that this claim's sample is about to reach a sandbox.

        The source of truth for a restart: a claim persisted with ``sandboxed: true`` is
        failed, never released. True only when the rewrite is durable (or nothing is
        persisted at all: no claims_dir, so no restart path exists to get it wrong). A missing
        file (the claim-time persist failed) is written whole. False -- and the caller must NOT
        launch -- for a superseded generation, a foreign file, or any write error.
        """
        if self._claims_dir is None:
            return True
        path = self._claim_file(job_id)
        if path is None or generation is None:
            return False
        with self._claims_io_lock:
            if self._claims.get(job_id) != generation:
                return False
            try:
                try:
                    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
                except FileNotFoundError:
                    # The claim-time persist failed (it only logs). Write the whole claim now:
                    # a sandboxed claim must exist on disk before the sample runs.
                    run_input = self._claim_inputs.get(job_id, (None, None))
                    self._write_claim_doc(path, {
                        "job_id": job_id, "claim_id": generation[0],
                        "receipt": generation[1], "claimed_at": time.time(),
                        "input": {"sha256": run_input[0], "bytes": run_input[1]},
                        "sandboxed": True, "node_id": self._node_id_quiet()})
                    return True
                with os.fdopen(fd, "rb") as f:
                    raw = f.read(_MAX_CLAIM_FILE + 1)
                doc = _json.loads(raw)
                if (not isinstance(doc, dict) or len(raw) > _MAX_CLAIM_FILE
                        or doc.get("claim_id") != generation[0]
                        or doc.get("receipt") != generation[1]):
                    _log.error("http_store: the claim file for job=%s is not this claim's; "
                               "not marking it sandboxed", job_id)
                    return False
                doc["sandboxed"] = True
                self._write_claim_doc(path, doc)
            except (OSError, ValueError) as exc:
                _log.error("http_store: could not mark the claim on job=%s sandboxed (%s)",
                           job_id, type(exc).__name__)
                return False
        return True

    def persisted_sandboxed(self, job_id: str) -> "bool | None":
        """What this job's claim FILE says about ``sandboxed``, read from disk now.

        None only when nothing is persisted (no claims_dir). A missing, unreadable or
        malformed file is True: the caller must FAIL the claim, never release it -- a
        release of a sample that ran is a re-detonation.
        """
        if self._claims_dir is None:
            return None
        path = self._claim_file(job_id)
        if path is None:
            return True
        try:
            return _read_claim_file(path).sandboxed
        except (OSError, ValueError, KeyError, TypeError):
            return True

    def abandon(self, job_id: str, generation: "tuple[str, str] | None") -> None:
        """Stop leasing this claim: it is settled as far as this node's heartbeats go, so the
        ingress's own reclaim bounds it from here. The claim FILE is left alone (a restart may
        still need to fail it); `forget_claim` removes that."""
        self._mark_settled(job_id, generation)
        # BOUNDED HERE TOO: this is the pull path's settlement, and only update() /
        # update_if_status() evicted before, so a node whose results all went through
        # put_result grew the map for ever (and every heartbeat rescanned it). Settled entries
        # go first, oldest first, so the read-back window after a terminal write is kept.
        self._evict_tracked()

    def claim_held(self, job_id: str) -> bool:
        """Does this node still hold a claim on *job_id* -- a claim FILE (live, sandboxed or a
        restart orphan) or a live in-memory claim (its persist may have failed)? Any doubt is
        True: the scratch reaper deletes on False. No claims dir (nothing persisted) is True:
        then this node cannot prove it holds nothing."""
        with self._lock:
            if job_id in self._claims and job_id not in self._settled:
                return True
        if self._claims_root is None:
            return True
        try:
            path = self._claim_file(job_id)
        except Exception:  # noqa: BLE001 -- the dir is named by the cert; unreadable = held
            return True
        if path is None:
            return True
        try:
            os.lstat(path)
        except FileNotFoundError:
            return False
        except OSError:
            return True
        return True

    def leased_job_ids(self) -> "list[str]":
        """Job ids whose claims this node still holds and has not settled or abandoned."""
        with self._lock:
            return [k for k in self._claims if k not in self._settled]

    def forget_claim(self, job_id: str,
                     generation: "tuple[str, str] | None" = None) -> None:
        """Remove this job's claim file. Quiet when there is none. With *generation*, only if
        that claim is still the current one (a re-claim's file is never removed)."""
        self._forget_generation(job_id, generation)
        self._evict_tracked()

    def _lose_generation(self, job_id: str, generation: "tuple[str, str] | None") -> None:
        """OWNERSHIP LOST (a 403/409 from the control plane): settle the generation -- out of
        the lease set, `claim_held` False -- and remove its claim file, in one place. Both
        are fenced on *generation*, so a newer claim on the job is untouched."""
        self._mark_settled(job_id, generation)
        self._forget_generation(job_id, generation)
        self._evict_tracked()

    def _forget_generation(self, job_id: str, generation: "tuple[str, str] | None") -> None:
        """Remove the claim file -- unless *generation* is given and is no longer current.

        The same race `_mark_settled` guards: thread A releases job J while thread B re-claims
        it, and A's removal landing after B's write would delete the file of B's LIVE claim.
        """
        path = self._claim_file(job_id)
        if path is None:
            return
        with self._claims_io_lock:
            if generation is not None:
                cur = self._claims.get(job_id)
                if cur is not None and cur != generation:
                    return                  # a newer claim is live: its file stays
                if cur is None:
                    # EVICTED from the bounded map (settled claims go first) before this ran.
                    # Removal must not depend on the map: fence on the claim id recorded IN
                    # THE FILE instead. Left behind, a sandboxed claim's file would make a
                    # restart FAIL a job whose result was already delivered.
                    try:
                        on_disk = _read_claim_file(path)
                    except FileNotFoundError:
                        return
                    except (OSError, ValueError, KeyError, TypeError) as exc:
                        _log.warning("http_store: cannot read the claim file for job=%s to "
                                     "fence its removal (%s); left", job_id,
                                     type(exc).__name__)
                        return
                    if on_disk.claim_id != generation[0]:
                        return
            try:
                path.unlink(missing_ok=True)
            except OSError as exc:
                _log.warning("http_store: could not remove the claim file for job=%s "
                             "(errno=%s)", job_id, exc.errno)

    def load_persisted_claims(self) -> "list[PersistedClaim]":
        """Every readable claim file, restored into this store so writes can use it.

        An unreadable file is skipped and LOGGED by name (never by content: it holds a
        receipt). Restored claims are live, so a restarted node can release or fail them.
        """
        d = self._claims_dir
        if d is None:
            return []
        try:
            names = sorted(e.name for e in os.scandir(d))
        except FileNotFoundError:
            return []
        except OSError as exc:
            _log.warning("http_store: cannot list claims dir %s (errno=%s)", d, exc.errno)
            return []
        out: list[PersistedClaim] = []
        for name in names:
            if not name.endswith(".json") or name.startswith(_CLAIM_TMP_PREFIX):
                continue
            try:
                pc = _read_claim_file(d / name)
            except OSError as exc:
                # Could not READ it (permissions, a symlink, I/O): left where it is.
                _log.warning("http_store: skipping unreadable claim file %s (%s)", name,
                             type(exc).__name__)
                continue
            except (ValueError, KeyError, TypeError) as exc:
                # Read but CORRUPT: logged, then set aside under the temp prefix the loader
                # skips, so it is kept for an operator and not re-reported every restart.
                aside = f"{_CLAIM_TMP_PREFIX}corrupt-{time.time_ns()}-{name}"
                _log.warning("http_store: claim file %s is corrupt (%s); set aside as %s",
                             name, type(exc).__name__, aside)
                try:
                    os.replace(d / name, d / aside)
                except OSError as rexc:
                    _log.warning("http_store: could not set aside %s (errno=%s)", name,
                                 rexc.errno)
                continue
            out.append(pc)
        with self._lock:
            for pc in out:
                if pc.job_id not in self._claims:
                    self._claims[pc.job_id] = (pc.claim_id, pc.receipt)
                    self._claim_inputs[pc.job_id] = (pc.input_sha256, pc.input_bytes)
            self._evict_locked()
        return out

    # -- the surface a node must NOT have ----------------------------------------
    def create(self, job: "Job") -> None:
        raise NodeStoreUnsupported(
            "a node may not submit jobs. Submission is the ingress API's job; if this "
            "process is meant to serve submissions it needs the database, not a "
            "control-plane URL, in BLASTBOX_DATABASE_URL")

    def delete(self, job_id: str) -> None:
        raise NodeStoreUnsupported(
            "a node may not delete jobs. Retention runs where the database is")

    def list(self, *args, **kw):
        """Refused -- a node may not enumerate the queue.

        WHAT THIS BREAKS, SAID OUT LOUD, because three consumers call it and each fails
        differently:

        * `requeue_orphaned_jobs` / `_fail_stale_queued_jobs` -- the reclaim sweep. Moved to the
          control plane (`ingress.node_reclaim`), which is where the queue lives. Nothing to do
          here.
        * `JobRetentionSweeper.expire_due` -- retention. Expiring needs to FIND candidates, and
          a node scanning the fleet's queue is the thing this store exists to prevent. So it runs
          on the CONTROL PLANE now (`ingress.app`'s maintenance thread), which is where the queue
          is -- the same reasoning that moved the stale-claim sweep. The node keeps the half it
          can do without enumerating: `reap_stale_scratch` walks its OWN job_root by age, and
          since `get()` raises rather than returning None it now fails SAFE there, retaining a
          sealed last copy instead of reclaiming it as a "genuine orphan".
        * the node sizer's backlog -- answered by :meth:`count` over a scoped route.
        """
        raise NodeStoreUnsupported(
            "a node may not enumerate the queue; it claims what it is granted. Retention and "
            "the reclaim sweep must run where the database is (the control plane runs the "
            "stale-claim sweep; see BLASTBOX_NODE_CLAIM_RECLAIM_AFTER_S)")

    def count(self, status: "JobStatus | None" = None, *, q: str | None = None,
              engine: "str | Any | None" = None, claimant_tier: str | None = None,
              untargeted_only: bool = False) -> int:
        """QUEUED work waiting for the engines this node is granted, over the backlog route.

        A COUNT IS NOT AN ENUMERATION -- one integer, scoped server-side to engines this
        certificate already grants -- which is why this is answerable while `list` is not.

        THE NARROW CONTRACT IS DELIBERATE, and each unsupported argument is handled the way its
        consequence deserves -- the earlier version of this paragraph said all three "raise",
        which two of them do not:

        * `q` (a filename search) and any status but QUEUED RAISE. Both would need the server to
          search the fleet's queue, which is the thing a node may not do, and a number computed
          from a DIFFERENT question than the caller asked is worse than a refusal -- a sizer
          acting on a silently-wrong backlog has no symptom.
        * `claimant_tier` is DROPPED with one INFO line: the sizer passes it on every call, so
          raising starved every credential-less node, and the control plane takes a node's
          runtimes from its certificate's `runtimes` grant, never from the caller.
        * `untargeted_only` is IGNORED because the count is ALWAYS of untargeted work -- see the
          request below. A pinned job is never handed over this path, so counting one would be
          reporting demand this node cannot drain.

        And the reason this route had to exist rather than leaving `count` refused:
        `DispatcherSizer` catches any store error and falls back to a last-known backlog that
        starts at 0 and never advances, so a permanent refusal was indistinguishable from an
        empty queue -- floors everywhere, silently. Raising was necessary and not sufficient.
        """
        from blastbox.host.jobs.base import JobStatus

        if status is not None and status is not JobStatus.QUEUED:
            raise NodeStoreUnsupported(
                f"a node may only count QUEUED work, not {status}: counting other states means "
                "reading the fleet's queue, which is what it may not do")
        if q is not None:
            raise NodeStoreUnsupported(
                "a node's backlog count cannot filter by filename: that is a search over the "
                "fleet's queue, and a number computed from a different question than you asked "
                "is worse than a refusal -- a sizer acting on a silently-wrong backlog has no "
                "symptom")
        # claimant_tier is DROPPED, not refused. The sizer passes it on every call
        # (cli.py builds local_backlog_fn(store, served, claimant_tier=tier)), so refusing it
        # starved every credential-less node's sizer -- and my test passed only because it
        # called local_backlog_fn WITHOUT the arguments the real caller uses. The control plane
        # reads runtimes from the certificate, never from this hint, so the count is of unpinned
        # work for the granted engines (pinned work the node IS granted is not counted yet; a
        # known follow-up). untargeted_only=True narrows to
        # unpinned work explicitly and is passed through: it is a SUBSET, never a widening.
        if claimant_tier and not self._tier_hint_noted:
            self._tier_hint_noted = True
            _log.info("http_store: claimant_tier=%r is not sent to the control plane for the "
                      "backlog count either; the count is of unpinned work for granted engines",
                      claimant_tier)
        # ALWAYS untargeted, not only when the caller asks: the backlog route counts unpinned
        # work only (pinned work a node IS granted by `runtimes` is a known follow-up), and
        # `DispatcherSizer` takes TWO backlog callables, of which only `untargeted_backlog_fn`
        # passes the flag, so the request itself carries the property.
        params: list[tuple[str, str]] = [("engine", name) for name in _as_engine_list(engine)]
        params.append(("untargeted_only", "1"))
        status_code, body = self._call("GET", "/v1/nodes/backlog",
                                       params=params or None)
        if status_code != 200 or not body:
            raise RuntimeError(f"control plane backlog failed (HTTP {status_code})")
        return int(body["queued"])


def _valid_job_id(job_id: str) -> bool:
    return bool(_JOB_ID_RE.fullmatch(job_id)) and job_id not in (".", "..")


def _retry_after_s(raw: "str | None") -> float:
    """Retry-After in seconds, clamped to [0, 30]. A missing or HTTP-date value gets the
    default: the control plane only ever sends delta-seconds."""
    try:
        v = float(str(raw).strip()) if raw is not None else _RETRY_AFTER_DEFAULT_S
    except ValueError:
        v = _RETRY_AFTER_DEFAULT_S
    if not math.isfinite(v):
        v = _RETRY_AFTER_DEFAULT_S
    return min(max(v, 0.0), _RETRY_AFTER_CAP_S)


def _read_small_json(resp: StreamResponse) -> "dict[str, Any] | None":
    buf = bytearray()
    for chunk in resp.chunks():
        buf += chunk
        if len(buf) > _MAX_STREAM_JSON:
            return None
    try:
        doc = _json.loads(bytes(buf)) if buf else None
    except ValueError:
        return None
    return doc if isinstance(doc, dict) else None


def _fsync_dir_quietly(d: Path) -> None:
    with contextlib.suppress(OSError):
        fd = os.open(d, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def _read_claim_file(path: Path) -> PersistedClaim:
    """One claim file, strictly: regular (never through a symlink), small, and well-formed."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            raise ValueError("not a regular file")
        raw = f.read(_MAX_CLAIM_FILE + 1)
    if len(raw) > _MAX_CLAIM_FILE:
        raise ValueError("too large")
    doc = _json.loads(raw)
    if not isinstance(doc, dict):
        raise TypeError("not an object")
    job_id, claim_id, receipt = doc["job_id"], doc["claim_id"], doc["receipt"]
    claimed_at = doc["claimed_at"]
    if not all(isinstance(x, str) and x for x in (job_id, claim_id, receipt)):
        raise TypeError("ids must be non-empty strings")
    if not _valid_job_id(job_id) or job_id.startswith(".") or path.name != f"{job_id}.json":
        raise ValueError("job id does not match the file name")
    if isinstance(claimed_at, bool) or not isinstance(claimed_at, (int, float)) \
            or not math.isfinite(claimed_at):
        raise TypeError("claimed_at must be a number")
    sha, size = _run_input({"input": doc.get("input")})
    sandboxed = doc.get("sandboxed", False)
    if not isinstance(sandboxed, bool):
        # Fail toward "it ran": a mangled flag must never let a restart release a sample.
        sandboxed = True
    node_id = doc.get("node_id")
    if not isinstance(node_id, str) or not node_id:
        node_id = None
    return PersistedClaim(job_id=job_id, claim_id=claim_id, receipt=receipt,
                          claimed_at=float(claimed_at), input_sha256=sha, input_bytes=size,
                          sandboxed=sandboxed, node_id=node_id)


def _run_input(run: Any) -> "tuple[str | None, int | None]":
    """``(sha256, bytes)`` from a claim's ``run`` block; anything malformed is None."""
    inp = run.get("input") if isinstance(run, dict) else None
    if not isinstance(inp, dict):
        return None, None
    sha = inp.get("sha256")
    size = inp.get("bytes")
    sha = sha.lower() if isinstance(sha, str) and re.fullmatch(r"[0-9a-fA-F]{64}", sha) \
        else None
    size = size if isinstance(size, int) and not isinstance(size, bool) and size >= 0 \
        else None
    return sha, size


def _node_id_from_cert(cert_pem: bytes) -> str:
    """This node's own id, read from its certificate's subject.

    PARSE-ONLY, and that is safe here precisely because it authorises nothing: it selects
    which name to SIGN under. The control plane re-derives the identity from the
    certificate presented and verifies it against its own CA, so a node lying to itself
    here simply fails the signature check there.
    """
    from cryptography import x509
    from cryptography.x509.oid import NameOID

    cert = x509.load_pem_x509_certificate(cert_pem)
    cn = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    if not cn:
        raise ValueError("this node's certificate has no common name")
    return str(cn[0].value)


def _as_engine_list(engine: Any) -> list[str]:
    if engine is None:
        return []
    if isinstance(engine, str):
        return [engine]
    return sorted(str(e) for e in engine)


def _job_from_dict(d: dict, job_cls) -> "Job":
    """Rebuild a Job from the wire, ignoring fields this version does not know.

    TOLERANT ON PURPOSE, in this direction only: a control plane upgraded before its nodes
    will send fields an older node has never heard of, and refusing them would make every
    rolling upgrade an outage. Unknown fields are dropped rather than guessed.
    """
    from blastbox.host.jobs.base import JobStatus

    known = {f for f in job_cls.__dataclass_fields__}
    kw = {k: v for k, v in d.items() if k in known}
    if isinstance(kw.get("status"), str):
        kw["status"] = JobStatus(kw["status"])
    return job_cls(**kw)
