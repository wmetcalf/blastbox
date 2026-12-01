"""Retention sweeper for job artifacts.

Security properties:
- ``shutil.rmtree`` is confined to paths that resolve under ``job_root``
  (re-resolved + containment check before every delete).
- Symlinks are NOT followed out of ``job_root``: ``shutil.rmtree`` is called
  with ``dir_fd`` unavailable, but we pass the job-subdirectory path (not the
  symlink target); ``onexc`` logs failures rather than swallowing them with
  ``ignore_errors=True``.
- Only terminal-status jobs (DONE / FAILED / EXPIRED) are expired.
  QUEUED and RUNNING jobs are never touched regardless of ``expires_at``.
- Individual failures are logged and do not abort the sweep.
"""

from __future__ import annotations

import contextlib
import errno
import itertools
import logging
import os
import re
import shutil
import stat
import time
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import TYPE_CHECKING, Any

from blastbox.host.blobs.base import BlobStore, upload_output_with_retry
from blastbox.host.jobs.base import JobStatus, JobStore

if TYPE_CHECKING:
    from blastbox.host.attest import AttestKey, VerifyKey
    from blastbox.limits import Limits

_log = logging.getLogger("blastbox.host.jobs.retention")

# A scratch dir must LOOK like a job dir before it can be considered for deletion.
# Ingress mints uuid4 job ids, so require that shape.
# Where the last capped sweep of each job_root stopped, so the next one starts there instead of
# re-examining the same prefix. Process-local and purely an ordering hint: losing it on restart
# costs one repeated sweep, never correctness.
_sweep_cursor: dict[str, int] = {}
_upload_cursor: dict[str, int] = {}

_JOB_ID_RE = re.compile(
    r"\A[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\Z")


def _holds_local_seal(d: Path) -> bool:
    """Whether job tree ``d`` holds a sealed result on local disk: ``output/`` a real directory and
    ``output/metadata.json`` a real file in it.

    lstat, never stat: the host writes the seal with a confined atomic rename, so it is always a
    regular file in a regular directory, and a symlink in either place was planted by the worker
    (output/ is its 0o777 bind mount). Following it would let a sample buy its tree immortality.
    Only "it is not there" answers False; any other error cannot rule a seal out, so it answers
    True and the caller keeps the tree.
    """
    try:
        if not stat.S_ISDIR((d / "output").lstat().st_mode):
            return False
        return stat.S_ISREG((d / "output" / "metadata.json").lstat().st_mode)
    except (FileNotFoundError, NotADirectoryError):
        return False
    except OSError:
        return True


# Only these statuses are eligible for expiry.
_TERMINAL = frozenset({JobStatus.DONE, JobStatus.FAILED, JobStatus.EXPIRED})

# The one marker that identifies "the analysis finished; only its upload didn't". Both
# dispatchers build their failure message with it and retry_pending_uploads matches on it, so
# there is a SINGLE definition rather than a literal duplicated across three call sites.
RESULT_RETAINED_MARKER = "result retained on this worker (no durable copy)"

# The HOST-ONLY record that a tree holds a sealed result whose upload failed.
#
# It is a file in the JOB DIR, deliberately a sibling of output/ and never inside it. The worker
# owns output/ (a 0o777 bind mount) and nothing else: the job dir itself is host-only, which is
# already why the egress resolv.conf is staged there rather than under output/.
#
# The previous gate -- RESULT_RETAINED_MARKER appearing in job.error -- was NOT host-only, and
# that was a real hole, not a theoretical one. job.error carries verbatim worker text on the
# engine-error path (`f"engine_error: {detail}"`), so a worker could put the marker string in its
# own envelope warning, get it copied into the row, and have this sweep upload its untrusted
# output/ as the job's result and CAS the job to DONE. Demonstrated end-to-end in review of #85.
#
# A file also makes the sweep cheap: one stat per job dir instead of a store round-trip per dir,
# which matters at the 97,681-dir fleet state this PR exists to clean up.
PENDING_UPLOAD_SENTINEL = ".pending-upload"

# The same trick for the other tree a sweep must not touch: one whose worker container was never
# confirmed dead. That knowledge lived in a PROCESS-LOCAL set, which is where the danger is --
# two dispatcher containers share one job_root, VmJobDispatcher has no docker access at all to
# probe with, and a restart empties the set. A file in the host-only job dir is visible to every
# sweeper in every process and survives restarts.
RETAINED_ORPHAN_SENTINEL = ".retained-orphan"


def mark_retained_orphan(job_root: "Path", job_id: str, log: "logging.Logger") -> None:
    """Record that this job's worker container was NOT confirmed dead, so its tree must not be
    rmtree'd out from under a possibly-live 0o777 bind mount. Best-effort."""
    try:
        (job_root / job_id / RETAINED_ORPHAN_SENTINEL).write_text("")
    except OSError as exc:
        log.warning("could not mark %s as a retained orphan (%s)", job_id, exc)


def clear_retained_orphan(job_root: "Path", job_id: str) -> None:
    with contextlib.suppress(OSError):
        (job_root / job_id / RETAINED_ORPHAN_SENTINEL).unlink()


def mark_pending_upload(job_root: "Path", job_id: str, log: "logging.Logger",
                        claim_id: str | None = None) -> None:
    """Record that this job's sealed result is on local disk with no durable copy.

    Written BEFORE the terminal store write, so a crash in between cannot lose it: without the
    marker the tree is ordinary scratch and the reclaim deletes the only copy of a sealed result.
    That ordering needs an ownership fence of its own, hence *claim_id*: the sweep will only act
    on a marker whose claim still matches the row, so a marker left behind by an attempt that
    LOST its terminal CAS can never license publishing that attempt's stale bytes over the peer's
    result (#85 review).
    """
    try:
        (job_root / job_id / PENDING_UPLOAD_SENTINEL).write_text(claim_id or "")
    except OSError as exc:
        # NOT best-effort. This file is the ONLY durable record that the tree holds the last copy
        # of a result: the in-memory carve-out protects just the immediate terminal purge, and
        # once that is consumed the age reclaim sees an ordinary FAILED job and deletes it. So a
        # failure here is a pending DATA LOSS, not a missed optimisation, and it says so (#85).
        log.error("CANNOT MARK %s as pending-upload (%s) — its result is the only copy and the "
                  "scratch reclaim will not recognise it; the result may be lost when the tree "
                  "ages out", job_id, exc)


def clear_pending_upload(job_root: "Path", job_id: str,
                         claim_id: str | None = None) -> None:
    """Withdraw a pending-upload marker.

    With *claim_id*, withdraw ONLY a marker this claim wrote. The marker is one shared pathname
    under a job_root two dispatchers share, so an attempt that lost its CAS and cleared
    unconditionally would delete the WINNER's marker -- leaving the winner's tree unprotected and
    its result undiscoverable by the recovery sweep (#85 review).
    """
    p = job_root / job_id / PENDING_UPLOAD_SENTINEL
    if claim_id is not None:
        try:
            if p.read_text().strip() != claim_id:
                return                       # not ours to withdraw
        except OSError:
            return
    with contextlib.suppress(OSError):
        p.unlink()


# How many directory fds the removal below may hold at once. Bounded because a hostile worker
# controls the depth: holding one fd per level hit EMFILE ("Too many open files") at the default
# 1024 ulimit, which is just RecursionError wearing a different hat -- the tree stayed immortal.
_RM_FD_BUDGET = 64


def _rmtree_iterative(root: "Path") -> None:
    """Remove *root* with bounded resources, whatever shape it has.

    A worker owns output/ (a 0o777 bind mount), so every limit here is one it can aim at:
      * shutil.rmtree's fd walk RECURSES -- RecursionError at ~1000 levels;
      * a path-based walk (os.walk, rglob) silently stops at PATH_MAX;
      * one fd per level -- the obvious iterative rewrite -- hits EMFILE at ~1024.

    So: a post-order walk over openat/unlinkat (no absolute paths, so PATH_MAX never applies)
    holding at most _RM_FD_BUDGET fds, and when the budget runs out, whatever is still below is
    RENAMED up into the root and picked up by a later pass.

    Three properties this needs, each of which an earlier version got wrong:
      * TERMINATION. Every pass must remove something. A directory the host cannot rmdir (the
        worker chmods 0555 a dir it owns; a still-mounted bind mount gives EBUSY) used to be
        swallowed by a bare suppress(), leaving root non-empty forever -- a 100% CPU spin inside
        a dispatch `finally` (measured: 369,871 passes in 8s), which is far worse than the clean
        "PURGE FAILED" shutil.rmtree would have produced. A pass that removes nothing now raises.
      * FRESH HOIST NAMES. Renaming onto a fixed `.rm-0` meant residue from an interrupted purge
        (likely, given the spin above) collided with a NON-EMPTY dir -> ENOTEMPTY on every later
        attempt -> zero progress, forever.
      * WIDTH. Descending only the first child per pass made the cost quadratic in sibling count
        (16k dirs = 24s, and 4x per doubling) inside the single maintenance thread. Iterators are
        kept per frame, so one pass clears everything within the budget depth at any width.
    """
    parent_fd = os.open(root.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        root_fd = os.open(root.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                          dir_fd=parent_fd)
        try:
            counter = itertools.count()
            while True:
                removed, remaining = _rm_one_pass(root_fd, counter)
                if not remaining:
                    break
                if not removed:
                    # Nothing left that we are able to remove. Report it the way shutil.rmtree
                    # would have, instead of looping on it.
                    raise OSError(errno.ENOTEMPTY,
                                  "cannot remove every entry (permissions, or a live mount)",
                                  str(root))
        finally:
            os.close(root_fd)
        os.rmdir(root.name, dir_fd=parent_fd)
    finally:
        os.close(parent_fd)


def _hoist_name(root_fd: int, counter: "itertools.count") -> str:
    """An unused `.rm-N` in the root, so a hoist never lands on residue from an earlier purge."""
    for _ in range(10_000):
        name = f".rm-{next(counter)}"
        try:
            os.stat(name, dir_fd=root_fd, follow_symlinks=False)
        except FileNotFoundError:
            return name
        except OSError:
            continue
    raise OSError(errno.EEXIST, "no free hoist name under job dir")


def _rm_one_pass(root_fd: int, counter: "itertools.count") -> "tuple[bool, bool]":
    """One bounded post-order pass. Returns (removed_anything, root_still_has_entries)."""
    removed = False
    # (parent_fd or None for the root, own name or None, own fd, its scandir iterator)
    stack: list[tuple[int | None, str | None, int, "Any"]] = [
        (None, None, root_fd, os.scandir(root_fd)),
    ]
    try:
        while stack:
            pfd, name, fd, it = stack[-1]
            descended = False
            for entry in it:                      # the iterator LIVES on the frame, so returning
                try:                              # to a parent resumes rather than re-scanning
                    if entry.is_dir(follow_symlinks=False):
                        if len(stack) >= _RM_FD_BUDGET:
                            os.rename(entry.name, _hoist_name(root_fd, counter),
                                      src_dir_fd=fd, dst_dir_fd=root_fd)
                            removed = True        # depth fell by a budget: real progress
                            continue
                        cfd = os.open(entry.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                                      dir_fd=fd)
                        stack.append((fd, entry.name, cfd, os.scandir(cfd)))
                        descended = True
                        break
                    os.unlink(entry.name, dir_fd=fd)
                    removed = True
                except FileNotFoundError:
                    continue                      # a peer got there first
            if descended:
                continue
            it.close()
            stack.pop()
            if pfd is not None:
                os.close(fd)
                try:
                    os.rmdir(name, dir_fd=pfd)    # type: ignore[arg-type]
                    removed = True
                except OSError:
                    pass                          # not empty yet, or not ours to remove
    finally:
        for _pfd, _name, fd, it in stack:         # only reached on an exception mid-walk
            with contextlib.suppress(Exception):
                it.close()
            if _pfd is not None:
                with contextlib.suppress(OSError):
                    os.close(fd)
    with os.scandir(root_fd) as it2:
        return removed, any(True for _ in it2)


def purge_job_dir(job_root: "Path", job_id: str, log: "logging.Logger") -> bool:
    """Remove a job's ENTIRE per-job dir (input AND output) from this worker's disk.

    SECURITY INVARIANT, not housekeeping: a worker is a malware-analysis node, frequently
    spare hardware that is not a hardened sample repository. Nothing may survive a terminal
    state, and there is deliberately no setting that disables this. The durable copy lives in
    the blob store (``results/<job_id>/``), so removing the local tree loses nothing.

    Shared by BOTH dispatchers on purpose. It previously existed only in VmJobDispatcher, so
    the file-handshake path (firecracker/gvisor -- every local warm worker) deleted just the
    input and left output/ forever: 97,681 dirs / 184 GiB across a 3-node fleet, one node's
    root filesystem at 100%, and its warm pool collapsed 16 guests -> 3 (issue #84). Keeping
    one implementation is what stops the two from drifting apart again.

    Best-effort by design -- a purge failure must never mask the job's real outcome -- but it
    is logged loudly, never silently swallowed, so an operator can see a worker failing to
    clean up after itself. Containment: resolve first, then refuse anything that does not land
    strictly under ``job_root`` (guards a job_id carrying traversal components).
    """
    # ONE canonical path component, decided BEFORE touching the filesystem. Containment alone
    # is not enough: "victim/child/.." is strictly under job_root yet resolves to a DIFFERENT
    # job's tree, so a malformed store row could rmtree a live peer's working directory. Job IDs
    # are server-side uuid4 and ingress validates them, but Job.from_dict() does not, so an
    # imported or corrupted row reaches here unvalidated (#85 review).
    # A job_id must be ONE path component. Containment alone is not enough: "victim/child/.."
    # is strictly under job_root yet resolves to a DIFFERENT job's tree, so a malformed store
    # row could rmtree a live peer's working directory. (Degenerate ids like "" / "." / ".."
    # are left to the root-equality and containment guards below, which already reject them --
    # a duplicate pre-check here is unreachable and mutation-testing cannot justify it.)
    if not job_id or "/" in job_id or "\\" in job_id:
        log.error("refusing to purge: job_id %r is not a single path component", job_id)
        return False
    # A job dir is NEVER a symlink: both dispatchers create it with mkdir(). Refuse one here,
    # because the dangerous alias is the one that stays INSIDE job_root -- "jobs/<id> ->
    # jobs/<peer>" resolves strictly under job_root, so every containment check below passes
    # and rmtree takes out a LIVE PEER's tree while the named job loses nothing and the call
    # reports success. Containment only catches links that escape. The reclaim already refuses
    # symlinks; this is the same rule on the path both dispatchers take for every terminal job
    # (#85 review, matching an upstream codex comment).
    try:
        if (job_root / job_id).is_symlink():
            log.error("refusing to purge job %s: %s is a symlink, not a job dir — sample bytes "
                      "may remain on this worker's disk", job_id, job_root / job_id)
            return False
    except OSError as exc:
        log.error("PURGE FAILED for job %s: cannot stat under %s: %s — sample bytes may remain "
                  "on this worker's disk", job_id, job_root, exc)
        return False
    # Canonicalisation itself can raise -- a symlink loop makes Path.resolve() raise RuntimeError
    # on 3.12, and other filesystem errors escape too. Both dispatchers call this from terminal
    # cleanup, so an escape here masks the job's outcome and skips its metrics. The docstring
    # promises best-effort; make the boundary cover the whole operation, not just the rmtree.
    try:
        root = (job_root / job_id).resolve()
        jr = job_root.resolve()
    except (OSError, RuntimeError, ValueError) as exc:
        # ValueError too: Path.resolve() raises it on an embedded NUL, which the component
        # guard above does not reject, and an escape here masks the job's terminal outcome.
        log.error("PURGE FAILED for job %s: cannot canonicalise under %s: %s — sample bytes may "
                  "remain on this worker's disk", job_id, job_root, exc)
        return False
    if root == jr:
        # STRICTLY under, not equal: Path.relative_to(itself) returns "." rather than raising.
        log.error("refusing to purge job_root itself (%s) — degenerate job_id %r", jr, job_id)
        return False
    try:
        root.relative_to(jr)
    except ValueError:
        log.error("refusing to purge %s (outside job_root %s)", root, job_root)
        return False
    if not root.exists():
        return True
    try:
        try:
            shutil.rmtree(root)
        except (RecursionError, OSError) as exc:
            # DEPTH ATTACK. The worker owns output/ (0o777) and `for i in $(seq 1500); do mkdir a;
            # cd a; done` is unprivileged, instant, and stays well inside PATH_MAX -- so it can
            # make its own tree undeletable and reproduce #84 on demand. shutil.rmtree gives up
            # in whichever way the box runs out first: RecursionError (its fd walk recurses),
            # EMFILE/ENFILE (one held fd per level against the ulimit), or ENAMETOOLONG. Catching
            # the error is not enough -- the tree has to actually go -- so retry with the bounded
            # iterative removal below. Anything else (EACCES, EROFS, EBUSY) is a real failure and
            # is reported (#85 review; the EMFILE case was found in end-to-end testing, where the
            # container's 1024 ulimit was reached long before the recursion limit).
            if not isinstance(exc, RecursionError) and getattr(exc, "errno", None) not in (
                    errno.EMFILE, errno.ENFILE, errno.ENAMETOOLONG):
                raise
            _rmtree_iterative(root)
        return True
    except FileNotFoundError:
        # A peer reaped the same tree concurrently. Two dispatchers share one job_root, and the
        # age-based reclaim is not claim-fenced, so this is the NORMAL two-node case -- not a
        # failure. Reporting it as one fired the module's loudest operator-facing string ("sample
        # bytes may remain") on every reap cycle that actually succeeded (#85 review).
        return True
    except (OSError, RecursionError) as exc:
        # RecursionError too: shutil.rmtree descends recursively, and the tree is written by an
        # untrusted worker into a 0o777 bind mount. A few thousand nested dirs stay well inside
        # PATH_MAX while blowing Python's stack -- so a sample could make its own tree
        # undeletable AND, without this, escape a terminal `finally` and mask the job's outcome.
        log.error("PURGE FAILED for job %s at %s: %s — sample bytes may remain on this "
                  "worker's disk", job_id, root, exc)
        return False


def _blob_local_roots() -> "tuple[Path, ...]":
    """Paths the local blob backend may be rooted at, for protect_paths above.

    BLASTBOX_BLOB_LOCAL_ROOT is operator-set, so it can legitimately live under job_root -- a
    documented layout -- and can be named anything, including a uuid.
    """
    raw = os.environ.get("BLASTBOX_BLOB_LOCAL_ROOT", "").strip()
    return (Path(raw),) if raw else ()


def retry_pending_uploads(
    job_root: Path,
    blob_store: BlobStore | None,
    job_store: JobStore,
    log: logging.Logger,
    *,
    attempts: int = 1,
    on_repaired: "Callable[[str, Path, str], None] | None" = None,
    retention_seconds: float = 0.0,
    max_per_sweep: int = 2000,
    attest_key: "AttestKey | None" = None,
) -> int:
    """Re-attempt ``put_output`` for every local tree holding a sealed result with no durable copy.

    THIS is what makes retaining such a tree legitimate. Without it the two dispatchers were
    forced to choose between two wrong answers on upload exhaustion -- discard a host-sealed,
    trust-gate-passed, unreproducible result (detonation is not deterministic run-to-run, and the
    C2 pcap is MOVED into the tree), or keep it forever as bytes no consumer can reach, since the
    API serves results from the blob store alone. Neither ever gets the result durable.

    A retained tree is a PENDING UPLOAD, not a leak: this sweep drains it, and once the seal lands
    the ordinary age reclaim collects the tree like any other. The inline retry inside a dispatch
    is deliberately bounded (it must not hold a claim open across an outage); this is the
    unbounded-in-time half, and an outage that outlives the process is exactly the case the
    in-memory bookkeeping could never survive -- which is why the durability oracle is the store
    itself (has_output) rather than a set of job ids.

    Best-effort and idempotent: put_output overwrites, and every failure is logged, not raised.
    """
    if blob_store is None or not job_root.is_dir():
        return 0
    n = 0
    try:
        entries = sorted(job_root.iterdir(), key=lambda p: p.name)
    except OSError as exc:
        log.warning("pending-upload sweep: cannot list %s: %s", job_root, exc)
        return 0
    # BOUNDED and ROTATING, like the reclaim. This runs FIRST in the maintenance tick and, at
    # default BLASTBOX_DISPATCH_CONCURRENCY=1, maintenance runs inline between dispatch_once()
    # calls -- so on the fleet state this PR targets (97,681 dirs) an uncapped scan stats every
    # entry on every tick before a single job can be claimed. The sentinel check is one stat, so
    # the scan is cheap per entry, but 97k of them per tick is not free (#85 review).
    if entries and max_per_sweep > 0:
        start = _upload_cursor.get(str(job_root), 0) % len(entries)
        entries = entries[start:] + entries[:start]
        _upload_cursor[str(job_root)] = (start + max_per_sweep) % len(entries)
        entries = entries[:max_per_sweep]
    for d in entries:
        # ISOLATED per tree. A worker shapes everything under output/, and anything one tree
        # raises that is not an OSError (a RecursionError from a deep chain, say) used to leave
        # this function and abort the whole tick -- starving every retained result after it in
        # the window, permanently when the rotation step divides the tree count. Log it, leave
        # that tree retained for the next tick, and carry on.
        try:
            n += _retry_pending_one(
                job_root, d, blob_store, job_store, log, attempts=attempts,
                on_repaired=on_repaired, retention_seconds=retention_seconds,
                attest_key=attest_key)
        except Exception:  # noqa: BLE001 -- one tree must never abort the sweep
            log.exception("pending-upload sweep: %s: unexpected error; leaving it retained",
                          d.name)
    if n:
        log.info("pending-upload sweep: uploaded %d retained result(s)", n)
    return n


def _retry_pending_one(
    job_root: Path,
    d: Path,
    blob_store: BlobStore,
    job_store: JobStore,
    log: logging.Logger,
    *,
    attempts: int,
    on_repaired: "Callable[[str, Path, str], None] | None",
    retention_seconds: float,
    attest_key: "AttestKey | None",
) -> int:
    """One tree of :func:`retry_pending_uploads`: 1 when it uploaded a result, else 0."""
    uploaded = 0
    try:
        if d.is_symlink() or not d.is_dir() or not _JOB_ID_RE.match(d.name):
            return 0
        out_dir = d / "output"
        # The host-only sentinel FIRST: it is one stat, it is unforgeable by the worker, and
        # it means almost no directory reaches the store round-trip below.
        if not (d / PENDING_UPLOAD_SENTINEL).is_file():
            return 0
        if not (out_dir / "metadata.json").is_file():
            return 0          # sentinel without a result: nothing to upload
    except OSError:
        return 0
    # THE GATE: the JOB ROW must say this tree is a host-sealed result whose upload failed.
    #
    # A root metadata.json does NOT prove that. The WORKER writes output/metadata.json
    # (worker/harness.py) and the host only OVERWRITES it when the trust gate passes, so a
    # tree abandoned before sealing -- gate rejection, worker timeout, a dispatcher killed
    # between worker exit and _write_sealed_metadata -- still has one, full of
    # worker-controlled bytes. Uploading that would publish untrusted output into the
    # results namespace under a job id (upstream review of #85).
    #
    # RESULT_RETAINED_MARKER is written by the dispatcher ONLY after the seal, when the
    # upload exhausted, so it is a host-only fact. It also subsumes the claim fence: a peer
    # that reclaimed and finished the job overwrites the row, marker gone. And a row that is
    # missing or unreadable -- a peer's delete, a Redis key past its 24h TTL, a store outage
    # -- yields no marker and no upload, which is the safe direction.
    try:
        row = job_store.get(d.name)
    except Exception:  # noqa: BLE001 -- store trouble must not turn into a bad upload
        log.warning("pending-upload sweep: cannot confirm %s is ours; skipping", d.name)
        return 0
    # The row must still be the FAILED job we retained. Not DONE (a peer won it, and its
    # result is authoritative at the same prefix), not EXPIRED (retention deleted the result
    # on an operator's instruction -- re-uploading would silently undo that, and with
    # expires_at cleared nothing would ever collect it again), and not missing.
    if row is None or row.status is not JobStatus.FAILED:
        return 0
    # OWNERSHIP. The marker is written before the terminal CAS (so a crash cannot lose it),
    # which means one can survive an attempt that LOST that CAS. It records the claim it was
    # written under; if the row has moved to a different claim, this tree is a stale attempt
    # and its bytes must never be published over the current owner's result. An empty marker
    # is from a caller that had no claim to record and is accepted as before.
    try:
        marker_claim = (d / PENDING_UPLOAD_SENTINEL).read_text().strip()
    except OSError:
        return 0
    # A claim-bound marker requires an EXACT match, and `row.claim_id is None` is not a
    # wildcard -- it is a row that was REQUEUED (_requeue_claimed clears the claim). Treating
    # it as "no objection" meant: our attempt marks under claim A, loses, the job is requeued
    # (claim cleared) and later fails for an unrelated reason, and the sweep then publishes
    # our superseded bytes over that job. Only a marker with no claim recorded at all -- from
    # a caller that had none -- is accepted without a match (#85 review).
    if marker_claim and marker_claim != (row.claim_id or ""):
        log.warning("pending-upload sweep: %s was marked under claim %s but the row now has "
                    "%s; leaving it to its owner", d.name, marker_claim[:8],
                    (row.claim_id or "none")[:8])
        return 0
    try:
        durable = blob_store.has_output(d.name)
    except Exception:  # noqa: BLE001 -- unknown is NOT durable, so try the upload
        durable = False
    # Already durable but still FAILED: a previous sweep uploaded the bytes and then could
    # not write the status (store blip), or the dispatcher's own upload landed after it had
    # given up. Skipping here would strand that job FAILED forever with its result sitting
    # in the store -- so fall through to the repair with no upload (upstream review of #85).
    # Read the seal while the tree is still definitely ours, for the post-repair hook below.
    try:
        seal_text = (out_dir / "metadata.json").read_text()
    except OSError:
        seal_text = ""
    if not durable:
        # The receipt in a retained tree ships with it. Keep it only if it is one THIS host's
        # key signed for this job over this metadata; anything else (a worker-planted file in
        # a tree retained by pre-receipt code, a stale or foreign receipt) becomes a tombstone,
        # which also overwrites any superseded receipt already in the store.
        #
        # EXCEPT a tree whose envelope DECLARES an artifact at attestation.json (a file, or a
        # directory of them -- only possible if accepted before the trust gate reserved the
        # name) or cannot be parsed to rule that out. Whatever is there may be accepted
        # output: a tombstone would destroy it, and refusing strands the job FAILED until the
        # reaper reclaims the whole tree. Upload it AS-IS -- no receipt, no tombstone, nothing
        # deleted -- WITH the withheld marker: this verdict is THIS process's, under ITS
        # envelope ceiling, and the attestation route must never re-derive it under another
        # (an ingress with a larger limit would parse the envelope, see nothing declared and
        # serve a planted attestation.json). No marker, no as-is upload: it stays retained.
        # A transient envelope read error is no verdict: it raises below.
        from blastbox.host import attest as _attest

        try:
            as_is = _attest.tree_receipt_path_protection(out_dir)
            if as_is is not None:
                _attest.write_withheld_marker(out_dir, as_is)
                log.warning("pending-upload sweep: %s: %s; uploading it as-is, with no "
                            "receipt", d.name, as_is)
            elif _attest.tree_receipt_is_ours(out_dir, key=attest_key, job_id=d.name):
                # Ours ships, with the CLEARED marker written over whatever is at the marker's
                # name. An overwrite, not a strip: an earlier tick may already have stored a
                # marker for this job (an as-is upload under a lower limit, interrupted before
                # its envelope landed), and the store never deletes a single object -- a local
                # strip left that marker withholding this genuine receipt forever. Any stored
                # attestation.json it could unmask came from this same tree, untouched since.
                _attest.write_cleared_marker(out_dir)
            else:
                _attest.write_tombstone(out_dir, _attest.RETAINED_REUPLOAD_REASON)
        except OSError as exc:
            if isinstance(exc, _attest.ReceiptPathOccupied):
                # The accepted strand (write_withheld_marker): an old tree that may declare an
                # artifact at the marker's name. Never shipped in the marker's place.
                log.error("pending-upload sweep: job %s: %s; NOT uploading it, leaving it "
                          "retained", d.name, exc)
            else:
                log.warning("pending-upload sweep: %s: cannot sanitise its receipt (%s); "
                            "leaving it retained", d.name, exc)
            return 0
    upload_exc = None if durable else upload_output_with_retry(
        blob_store, d.name, out_dir, attempts=attempts)
    if upload_exc is None:
        if not durable:
            uploaded = 1
            log.info("pending-upload sweep: result for %s is now durably stored", d.name)

        # REPAIR THE JOB. Uploading the bytes is only half of it: the job was FAILED because
        # its upload exhausted, and open_output is DONE-gated, so a recovered result stays
        # unreachable -- from a client's view the outcome is identical to having discarded it.
        # The analysis DID finish and its result is now durable, so DONE is the honest status.
        # CAS-fenced on FAILED and gated on OUR marker, so it can only ever repair the failure
        # this sweep just undid -- never a job that failed for any other reason, and never a
        # peer's terminal state (#85, found by end-to-end testing: the sweep reported success
        # while the API still answered 409).
        repaired = False
        try:
            # finished_at/expires_at are re-stamped from NOW. The row still carried the
            # clock _fail_job set at the ORIGINAL failure, so after any outage longer than
            # job_retention_seconds the repaired job was already past its expiry: expire_due
            # would delete the freshly recovered result later in this same tick, before any
            # client could fetch it (it was never servable while FAILED). Recovery has to
            # restart the retention clock, not inherit a dead one (#85 review).
            now_ts = time.time()
            repaired = job_store.update_if_status(
                d.name, JobStatus.FAILED, status=JobStatus.DONE, error=None,
                finished_at=now_ts,
                expires_at=(now_ts + retention_seconds) if retention_seconds > 0 else None,
            )
        except PermissionError:
            # A CREDENTIAL-LESS NODE AFTER A RESTART, specifically (#178). The repair is a
            # CAS on the row, and this store may only write to a job it can prove it holds
            # -- and a marker exists precisely because the process that sealed the result is
            # gone, taking its claim receipt with it. NOT a traceback, and not "the store is
            # broken": the bytes are durable, the tree is retained, and nothing is lost --
            # but the row stays FAILED and the result is unfetchable until someone with
            # queue access repairs it. Said plainly, every tick, because it stays true until
            # someone acts. KNOWN RESIDUAL, recorded in docs/DEPLOYMENT.md.
            log.warning(
                "pending-upload sweep: %s has a durable result but this node cannot repair "
                "its FAILED row -- it no longer holds the claim (restarted since), and a "
                "credential-less node may only write to jobs it holds. The result is safe "
                "in the blob store; the row needs repairing where the queue lives.", d.name)
        except Exception:  # noqa: BLE001 -- the bytes are safe; the status can retry
            log.warning("pending-upload sweep: uploaded %s but could not repair its "
                        "status", d.name, exc_info=True)
        if repaired:
            log.info("pending-upload sweep: job %s repaired to DONE (its result is "
                     "durable now)", d.name)
        # SEPARATE boundary, deliberately outside the store's. Nesting the hook inside the
        # update's try meant a hook failure was reported as "could not repair its status"
        # when the status HAD been repaired -- an operator chasing a store problem that does
        # not exist. Different failure, different message.
        #
        # This is everything the job's own DONE path would have done and never got to:
        # page-hash indexing for similarity search, keyed off the sealed envelope. Without
        # it a recovered job is DONE and servable but permanently invisible to /similar,
        # because nothing re-walks DONE jobs (upstream review of #85). Best-effort -- an
        # indexing problem must never undo a good repair.
        # Only NOW is the tree redundant. Clearing the sentinel on upload alone meant a
        # failed status CAS left no marker for the next sweep to find, so the job stayed
        # FAILED forever with its result durable and every result route answering 409 -- the
        # fall-through repair exists precisely for that case and could never run (#85 review).
        if repaired and on_repaired is not None:
            try:
                # seal_text was read BEFORE the CAS. Once the row is DONE the tree is no
                # longer held by the last-copy rule, so another dispatcher sharing job_root
                # can reclaim it between the CAS and this call -- and then the hook reads a
                # tree that is already gone. Handing it the bytes removes the dependency
                # entirely (#85 review).
                on_repaired(d.name, out_dir, seal_text)
            except Exception:  # noqa: BLE001
                # ACCEPTED RESIDUAL, stated plainly rather than papered over. Keeping the
                # sentinel here would NOT buy a retry: this sweep only looks at FAILED rows,
                # and the row is DONE now, so no later tick would act on the marker -- it
                # would just hold a stat forever and read like a mechanism that does not
                # exist. The result itself is durable and servable; what is lost is the
                # /similar index entry and the artifact/warning counts, which are cosmetic
                # and separately rebuildable. Logged at WARNING so it is visible (#85 review).
                log.warning("pending-upload sweep: %s was repaired and its result is durable, "
                            "but post-repair indexing failed; the job is servable with a null "
                            "summary and no /similar entry", d.name, exc_info=True)
        # LAST: after the CAS and after the hook, so a crash mid-recovery leaves the marker
        # (and therefore the tree, and therefore another attempt) rather than a half-done job.
        if not repaired:
            # The CAS lost. Either a peer repaired it first (fine), or retention EXPIRED the
            # row while we were uploading -- and in THAT case we have just re-created the
            # result bytes the operator's retention policy deleted, under a row with
            # expires_at cleared, so nothing will ever select it for deletion again. Undo our
            # own write rather than leave permanently orphaned bytes in the store (#85 review).
            try:
                after = job_store.get(d.name)
            except Exception:  # noqa: BLE001
                after = None
            if after is not None and after.status is JobStatus.EXPIRED:
                log.warning("pending-upload sweep: %s expired while its result was uploading; "
                            "removing the bytes we just wrote so they are not orphaned",
                            d.name)
                with contextlib.suppress(Exception):
                    blob_store.delete_job(d.name)
                clear_pending_upload(job_root, d.name)
        if repaired:
            clear_pending_upload(job_root, d.name)
    else:
        log.warning("pending-upload sweep: %s still has no durable copy (%s); retaining "
                    "the local tree", d.name, upload_exc)
    return uploaded


def migrate_legacy_results(
    job_root: Path,
    blob_store: BlobStore,
    job_store: JobStore,
    log: logging.Logger,
    *,
    limit: int = 0,
    dry_run: bool = False,
    limits: "Limits | None" = None,
) -> "tuple[int, int, int]":
    """Upload the results of DONE jobs that predate the blob store, so the reclaim can free them.

    The last-copy rule deliberately refuses to delete a DONE job whose result is not in the store:
    those are pre-blob-store jobs whose ONLY copy is the legacy ``<job_root>/<id>/output`` path
    that ``LocalBlobStore.open_output`` still serves, and the first tick after an upgrade would
    otherwise destroy every one of them. Correct -- and permanent, because nothing ever uploads
    them: the recovery sweep only touches FAILED rows carrying the host's pending-upload marker.

    Measured on a real node: ~82k such trees, every sweep retaining rather than removing. The
    reclaim alone cannot bound that disk, and the operator has no way to resolve it. Uploading a
    legacy result makes it durable, servable from the store like any other, and finally
    reclaimable -- which is the only ending where the disk actually recovers.

    OPT-IN and offline by design: this is an operator action with real I/O cost against the object
    store, not something a maintenance tick should start doing unannounced. Returns
    (migrated, skipped, failed).

    ``limits``: the SERVICE's limits (``--max-metadata``), else BLASTBOX_MAX_METADATA when this
    process has it. An envelope this run cannot parse whole is uploaded as-is with the withheld
    marker, which the attestation route honours before anything else -- so a ceiling mismatch
    can no longer make the route serve the worker's attestation.json as a receipt; it can only
    ship a tree as-is (planted file and all, withheld) that the service's limit would have
    tombstoned. To avoid that, with NEITHER limit known an envelope past the fixed floor
    (ENVELOPE_MAX_BYTES, which every ceiling is at least) is refused -- left in place, counted
    failed -- rather than judged against a limit the service may not share.
    """
    if limits is None and os.environ.get("BLASTBOX_MAX_METADATA") is not None:
        from blastbox.limits import Limits as _Limits

        limits = _Limits.from_env()
    migrated = skipped = failed = 0
    try:
        entries = sorted(job_root.iterdir(), key=lambda p: p.name)
    except OSError as exc:
        log.error("legacy migration: cannot list %s: %s", job_root, exc)
        return (0, 0, 0)

    for d in entries:
        if limit and migrated + failed >= limit:
            break
        # ISOLATED per tree, as in retry_pending_uploads: whatever one worker-shaped tree raises,
        # it is counted failed and left in place, and the run carries on.
        try:
            outcome = _migrate_legacy_one(d, blob_store, job_store, log, dry_run=dry_run,
                                          limits=limits)
        except Exception:  # noqa: BLE001 -- one tree must never abort the migration
            log.exception("legacy migration: %s: unexpected error; leaving it in place", d.name)
            outcome = "failed"
        if outcome == "migrated":
            migrated += 1
        elif outcome == "skipped":
            skipped += 1
        elif outcome == "failed":
            failed += 1
    log.info("legacy migration: %d migrated, %d already durable, %d failed%s",
             migrated, skipped, failed, " (dry run)" if dry_run else "")
    return (migrated, skipped, failed)


def _migrate_legacy_one(
    d: Path,
    blob_store: BlobStore,
    job_store: JobStore,
    log: logging.Logger,
    *,
    dry_run: bool,
    limits: "Limits | None",
) -> str | None:
    """One tree of :func:`migrate_legacy_results`: "migrated", "skipped", "failed", or None when
    it is not a legacy DONE result at all."""
    try:
        if d.is_symlink() or not d.is_dir() or not _JOB_ID_RE.match(d.name):
            return None
        out_dir = d / "output"
        if not (out_dir / "metadata.json").is_file():
            return None
    except OSError:
        return None
    try:
        row = job_store.get(d.name)
    except Exception:  # noqa: BLE001
        return "skipped"
    # ONLY a DONE job. A FAILED one is the recovery sweep's business (it owns the marker and
    # the claim fence), and anything else has no result worth publishing.
    if row is None or row.status is not JobStatus.DONE:
        return None
    try:
        if blob_store.has_output(d.name):
            return "skipped"                      # already durable; the reclaim will collect it
    except Exception:  # noqa: BLE001 -- unknown is NOT durable, so try the upload
        pass
    # A pre-blob-store tree was never stripped by a dispatcher, so an attestation.json in it
    # is whatever the worker wrote; these results carry no execution receipt by construction.
    # Unless the envelope DECLARES an artifact there (a tree accepted before the name was
    # reserved) or cannot be parsed to rule that out: then it may be accepted output, uploaded
    # as-is WITH the withheld marker, so the route never re-derives this run's verdict under
    # its own ceiling. No marker, no upload.
    from blastbox.host import attest as _attest

    try:
        if limits is None and _attest.ENVELOPE_MAX_BYTES < os.stat(
                out_dir / "metadata.json", follow_symlinks=False).st_size:
            # Unknown service limit: only the floor is common to every ceiling, and this run's
            # "cannot rule out" may be the route's "nothing declared" (see the docstring).
            log.warning("legacy migration: %s: its envelope is larger than %d bytes and the "
                        "service's metadata limit is unknown; rerun with --max-metadata set to "
                        "the service's BLASTBOX_MAX_METADATA. Leaving it in place", d.name,
                        _attest.ENVELOPE_MAX_BYTES)
            return "failed"
        as_is = _attest.tree_receipt_path_protection(out_dir, limits=limits)
        if dry_run:
            # Every refusal above and below, none of the writes (codex r139 P3): the same
            # verdict as the real run, so the dry run's counts are the real run's. A tombstone
            # refuses only where the as-is verdict is not None; a withheld marker refuses
            # exactly where check_withheld_marker_writable does.
            if as_is is not None:
                _attest.check_withheld_marker_writable(out_dir, limits=limits)
            return "migrated"
        if as_is is None:
            # A TOMBSTONE over whatever the worker left at attestation.json, never a local
            # strip: the store never deletes a single object, so an earlier run that shipped
            # this tree as-is and died before its envelope landed left the worker's
            # attestation.json stored, and an upload carrying nothing at that name would leave
            # it there beside the cleared marker the tombstone write vouches with -- served 200.
            # The tombstone OVERWRITES it; the cleared marker ships only beside it.
            _attest.write_tombstone(out_dir, _attest.RECEIPT_LEGACY_MIGRATED_REASON,
                                    limits=limits)
        else:
            _attest.write_withheld_marker(out_dir, as_is, limits=limits)
            log.warning("legacy migration: %s: %s; uploading it as-is, with no receipt",
                        d.name, as_is)
    except OSError as exc:
        if isinstance(exc, _attest.ReceiptPathOccupied):
            # The accepted strand (write_withheld_marker): it may declare an artifact at the
            # marker's name, whose bytes must never stand in for the marker.
            log.error("legacy migration: job %s: %s; NOT uploading it, leaving it in place",
                      d.name, exc)
        else:
            log.warning("legacy migration: %s: could not remove a worker-written receipt "
                        "(%s); leaving it in place", d.name, exc)
        return "failed"
    up_exc = upload_output_with_retry(blob_store, d.name, out_dir, attempts=2)
    if up_exc is None:
        log.info("legacy migration: %s is now durably stored", d.name)
        return "migrated"
    log.warning("legacy migration: %s could not be uploaded (%s); leaving it in place",
                d.name, up_exc)
    return "failed"


class JobEnumerationFailed(RuntimeError):
    """``remark_stored_receipts`` could not list the job store's DONE jobs -- e.g. a federated
    node's HttpJobStore, which may not enumerate the queue. Run it where the store can be
    enumerated (the control plane), with each signing node's public key."""


def remark_stored_receipts(
    blob_store: BlobStore,
    job_store: JobStore,
    keys: "AttestKey | VerifyKey | Iterable[AttestKey | VerifyKey]",
    log: logging.Logger,
    *,
    limit: int = 0,
    dry_run: bool = False,
    limits: "Limits | None" = None,
) -> tuple[int, int, int, int, int]:
    """Store the cleared marker beside every genuine receipt signed by one of ``keys`` that
    sits in the store unmarked (uploaded by 0.1.44/0.1.45, before markers), or beside a marker
    this host never writes (planted by a worker under a 0.1.45 dispatcher during the rollout). The attestation
    route answers 404 for an unmarked result (codex r134 C1): it cannot tell a host-written
    attestation.json from a worker's in a tree a pre-#188 node shipped verbatim. Verifying
    needs only PUBLIC keys, so run it once where the job store can be enumerated (the control
    plane; a federated node's store refuses list()) with every signing host's public key.
    ``keys`` is one key or several (private AttestKey or public VerifyKey); a receipt is checked
    only against the key its own key_id names. Raises JobEnumerationFailed when the DONE jobs
    cannot be listed. Returns (remarked, already_marked, unverified, failed, replaced).

    For each DONE job, all reads bounded (read_result_prefix):

    * a marker this host writes already stored -- exactly the canonical cleared body bound to
      the sha256 of the stored metadata.json, or exactly the canonical withheld body for one of
      MARKER_REASONS: already marked, never touched, so a rerun is a no-op and an as-is upload's
      withheld verdict is never overwritten;
    * any OTHER marker is foreign: a 0.1.45 dispatcher neither reserved nor stripped the name,
      so its worker could plant bytes there beside a genuine receipt, which the upgraded route
      then withholds. It is judged exactly like a missing marker below, and REPLACED by the
      cleared marker (counted ``replaced``) only when the receipt verifies -- which also requires
      an envelope that parses and declares nothing at either reserved name, so the stored bytes
      cannot be a declared artifact. Otherwise it is left alone (unverified), never destroyed.
      An exact copy of a host-written withheld body cannot be told from the host's own and stays
      (it can only suppress that job's receipt, never get one served);
    * else the stored attestation.json must be a receipt whose key_id names one of ``keys``
      and that verifies under that key, for this job_id, whose metadata_sha256 is the sha256 of the STORED metadata.json (read
      under the envelope ceiling, and not declaring or hiding an artifact at a reserved name).
      Only then is the cleared marker bound to that metadata stored (not with ``dry_run``);
    * anything else -- another host's receipt, a tombstone, worker bytes, no receipt or
      envelope, over a cap -- is LEFT ALONE and counted unverified: the result stays unmarked,
      which the route already answers with the no-receipt 404 (pass that host's public key
      to re-mark its receipts). Writing a withheld marker there would make that permanent.
    * a read or write error is counted failed (no verdict), and the run carries on.

    ``limit`` stops after that many re-marked plus replaced (0 = all)."""
    import hashlib
    import json
    import tempfile

    from blastbox.host import attest as _attest
    from blastbox.host.blobs.base import is_missing_blob, read_result_prefix

    if limits is None and os.environ.get("BLASTBOX_MAX_METADATA") is not None:
        from blastbox.limits import Limits as _Limits

        limits = _Limits.from_env()
    envelope_cap = _attest.envelope_cap(limits)
    if isinstance(keys, (_attest.AttestKey, _attest.VerifyKey)):
        keys = [keys]
    by_id = {k.key_id: k for k in keys}
    remarked = already = unverified = failed = replaced = 0
    host_withheld = {_attest.canonical(_attest.tombstone_body(r)) for r in _attest.MARKER_REASONS}

    def fetch(job_id: str, name: str, cap: int) -> bytes | None:
        """At most cap + 1 bytes, or None when absent; raises on a read error."""
        try:
            return read_result_prefix(blob_store, job_id, name, cap + 1)
        except Exception as exc:
            if is_missing_blob(exc):
                return None
            raise

    try:
        done_jobs = job_store.list(status=JobStatus.DONE)
    except Exception as exc:  # noqa: BLE001 -- surfaced as one named, reportable failure
        raise JobEnumerationFailed(
            f"cannot enumerate the job store's DONE jobs ({type(exc).__name__}: {exc})") from exc
    for job in done_jobs:
        if limit and remarked + replaced >= limit:
            break
        job_id = job.job_id
        try:
            marker = fetch(job_id, _attest.WITHHELD_NAME, _attest.WITHHELD_MARKER_MAX_BYTES)
            if marker is not None and marker in host_withheld:
                already += 1
                continue
            envelope = fetch(job_id, "metadata.json", envelope_cap)
            if (marker is not None and envelope is not None and len(envelope) <= envelope_cap
                    and _attest.is_cleared_marker(marker,
                                                  hashlib.sha256(envelope).hexdigest())):
                already += 1
                continue
            receipt = fetch(job_id, _attest.RECEIPT_NAME, _attest._RECEIPT_MAX_BYTES)
        except Exception as exc:  # noqa: BLE001 -- one result must never abort the run
            log.warning("receipt re-mark: %s: read failed (%s); not re-marked", job_id, exc)
            failed += 1
            continue
        why = None
        metadata_sha256 = ""
        if receipt is None or len(receipt) > _attest._RECEIPT_MAX_BYTES:
            why = "no receipt of a receipt's size"
        elif envelope is None or len(envelope) > envelope_cap:
            why = "no envelope within the ceiling"
        elif _attest.envelope_receipt_path_protection(envelope) is not None:
            why = "its envelope declares (or cannot rule out) an artifact at a reserved name"
        else:
            metadata_sha256 = hashlib.sha256(envelope).hexdigest()
            try:
                body = json.loads(receipt)
                doc = body["attestation"]
                signer = by_id.get(doc.get("key_id"))
                ok = (signer is not None and _attest.verify_body(signer, body)
                      and doc.get("job_id") == job_id
                      and doc.get("metadata_sha256") == metadata_sha256)
            except Exception:  # noqa: BLE001 -- bytes that are not our receipt: a verdict
                ok = False
            if not ok:
                why = "not a receipt a listed key signed for this job and envelope"
        if why is not None:
            log.info("receipt re-mark: %s: %s; left %s", job_id, why,
                     "unmarked" if marker is None else "with its foreign marker")
            unverified += 1
            continue
        if not dry_run:
            try:
                with tempfile.TemporaryDirectory(prefix="bb-remark-") as tmp:
                    (Path(tmp) / _attest.WITHHELD_NAME).write_bytes(
                        _attest.canonical(_attest.cleared_marker_body(metadata_sha256)))
                    blob_store.put_output(job_id, Path(tmp))
            except Exception as exc:  # noqa: BLE001
                log.warning("receipt re-mark: %s: could not store the marker (%s)", job_id, exc)
                failed += 1
                continue
            log.info("receipt re-mark: %s: genuine receipt re-marked%s", job_id,
                     "" if marker is None else " (foreign marker replaced)")
        if marker is None:
            remarked += 1
        else:
            replaced += 1
    log.info("receipt re-mark: %d re-marked, %d already marked, %d unverified, %d failed, "
             "%d foreign markers replaced%s", remarked, already, unverified, failed, replaced,
             " (dry run)" if dry_run else "")
    return (remarked, already, unverified, failed, replaced)


#: Where pull nodes persist their claims, by default: ``<job_root>/.node-claims/<node_id>/``.
NODE_CLAIMS_DIRNAME = ".node-claims"


def any_node_claim(job_root: Path, job_id: str) -> bool:
    """Does ANY pull node sharing *job_root* hold a claim file for *job_id* -- under any
    ``.node-claims/<node_id>/`` namespace, or un-namespaced in ``.node-claims/`` itself?

    Fail safe: anything but a clean "no" (an unlistable dir, an unexpected error) is True.
    A dispatcher with an explicit BLASTBOX_NODE_CLAIMS_DIR outside job_root is not visible
    here; that is why the default lives under job_root.
    """
    base = Path(job_root) / NODE_CLAIMS_DIRNAME
    name = f"{job_id}.json"

    def _exists(p: Path) -> bool:
        try:
            os.lstat(p)
        except (FileNotFoundError, NotADirectoryError):
            return False
        return True                      # exists, or could not tell: held

    try:
        if _exists(base / name):
            return True
        with os.scandir(base) as it:
            namespaces = [e.name for e in it if not e.name.startswith(".")]
    except (FileNotFoundError, NotADirectoryError):
        return False
    except OSError:
        return True
    return any(_exists(base / ns / name) for ns in namespaces)


def reap_stale_scratch(
    job_root: Path,
    max_age_s: float,
    job_store: JobStore,
    log: logging.Logger,
    *,
    skip_job_ids: "frozenset[str] | set[str]" = frozenset(),
    blob_store: BlobStore | None = None,
    protect_paths: "tuple[Path, ...]" = (),
    max_per_sweep: int = 200,
    live_job_ids: "Callable[[], set[str] | None] | None" = None,
    recovery_enabled: bool = True,
    yield_to_work: "Callable[[], bool] | None" = None,
    claim_held: "Callable[[str], bool] | None" = None,
) -> int:
    """Reclaim per-job scratch dirs older than ``BLASTBOX_SCRATCH_MAX_AGE_S``.

    ``claim_held`` switches on PULL MODE: the node's durable results live on the INGRESS, never
    in its own (unused) blob store, so the store-and-last-copy rules below do not apply. A dir
    is reapable once ``claim_held(job_id)`` is False -- this node holds no claim file and no
    live claim for it -- on the same age rule; while it is True (a live, sandboxed or orphaned
    claim) the dir is never touched. The blob store and the job store are not consulted.

    The terminal purge handles the normal case. This bounds the ones it deliberately
    SKIPS -- a tree whose worker container was never confirmed dead, and a result whose
    upload exhausted its retries (which must be retained, since it is then the only copy).
    Without this they leak forever, because the retention sweeper is gated on
    job_retention_seconds > 0 and that knob also deletes results from the blob store.

    Age-based on purpose: it needs no store lookup, so it cannot be fooled by a corrupt
    row, and mtime rises whenever a live writer touches the tree -- a job still being
    worked on is never old enough to qualify. SCRATCH ONLY: the blob store is untouched.
    """
    if max_age_s <= 0 or not job_root.is_dir():
        return 0
    # HOUSEKEEPING YIELDS TO WORK. Measured on a real 190k-dir backlog while a corpus ran: a
    # 2000-candidate sweep costs ~7.1s of rglob plus ~6.1s of has_output round trips -- 13s of
    # saturating disk and object-store I/O every tick, on exactly the disk and MinIO the job
    # pipeline needs. The effect was not subtle: concurrent jobs 11 -> 6, median job latency
    # 0.49s -> 0.99s, completions 70/min -> 48/min, all from the sweep alone. A malware pipeline
    # exists to process samples; reclaiming disk is never the more urgent of the two at minute
    # granularity, and the sweep is idempotent, so a skipped tick costs only time. Hence both a
    # much smaller default batch AND an explicit backpressure check (#85, from the fleet soak).
    if yield_to_work is not None:
        try:
            if yield_to_work():
                return 0
        except Exception:  # noqa: BLE001 -- a probe failure must not stop the sweep forever
            pass
    now = time.time()
    cutoff = now - max_age_s
    n = 0
    # Trees whose worker container THIS PROCESS still believes is alive. The inline purge
    # refuses to rmtree under an unconfirmed-kill orphan for good reasons -- it half-deletes
    # the tree, fires a spurious "PURGE FAILED", and frees nothing because the container's
    # open fds pin the blocks -- and those reasons do not expire just because the tree got
    # old. A wedged container writes nothing, so its mtime stops advancing and it ages into
    # this sweep while _reconcile_cold_orphans, running LATER in this same tick, is still
    # deliberately retaining it. _reconcile_cold_orphans purges it the moment docker ps
    # confirms it is gone; until then it is not ours to delete (#85 review).
    retained = set(skip_job_ids)
    # skip_job_ids is a PROCESS-LOCAL memory of failed kills, which is not where the danger lives:
    # two dispatcher containers share one job_root, VmJobDispatcher keeps no such set, and a
    # restart empties it -- so the other sweeper deletes exactly the trees this guard exists to
    # spare, under a live 0o777 bind mount. `docker ps` is node-wide and survives restarts, so ask
    # it too. Unreadable (None) changes nothing: we keep whatever we already knew.
    if live_job_ids is not None:
        try:
            in_flight = live_job_ids()
        except Exception:  # noqa: BLE001 -- never turn a probe failure into a deletion
            in_flight = None
        if in_flight:
            retained |= in_flight
    try:
        entries = sorted(job_root.iterdir(), key=lambda p: p.name)
    except OSError as exc:
        log.warning("scratch reclaim: cannot list %s: %s", job_root, exc)
        return 0
    # ROTATE the starting point. iterdir order is stable, so a capped sweep examined the same
    # prefix every tick -- and a prefix of permanently-held trees (a legacy result with no durable
    # copy, a retained orphan) would consume the whole cap forever and starve every candidate
    # behind it, which is exactly the unbounded growth the cap was added to prevent. Deterministic
    # (no clock, no randomness): advance by the cap each sweep so successive ticks cover the whole
    # directory (#85 review).
    if entries and max_per_sweep > 0:
        start = _sweep_cursor.get(str(job_root), 0) % len(entries)
        entries = entries[start:] + entries[:start]
        _sweep_cursor[str(job_root)] = (start + max_per_sweep) % len(entries)
    # Canonical paths this sweep must never delete whatever they are named. The uuid4 shape
    # check protects a conventionally-named blob root ("blobs"), but BLASTBOX_BLOB_LOCAL_ROOT is
    # operator-set and may itself be a uuid-shaped directory directly beneath job_root -- in which
    # case the shape check waves it through and the sweep deletes every durable result on the node
    # (upstream review of #85). Compare canonically so a symlinked or ..-laden setting still
    # matches.
    protected: set[Path] = set()
    for p in protect_paths:
        try:
            protected.add(Path(p).resolve())
        except (OSError, RuntimeError, ValueError):
            continue
    # ...and whatever the blob store ITSELF says it is rooted at. Reading only the environment
    # meant a store constructed in code (`Dispatcher(blob_store=LocalBlobStore(..., blob_root=X))`
    # -- a public kwarg) or a process with drifted env was protected by nothing at all, and the
    # uuid-shape check does not save a uuid-named blob root (#85 review).
    local_root = getattr(blob_store, "local_root", None)
    if local_root is not None:
        try:
            protected.add(Path(local_root).resolve())
        except (OSError, RuntimeError, ValueError):
            pass
    retained_last_copy: list[str] = []
    unreachable_last_copy: list[str] = []
    unsealed_done: list[str] = []
    unconfirmed: list[str] = []
    clock_suspect: list[str] = []
    # Counts WORK, not deletions. Capping on removals alone never bounded anything in the state
    # this was written for: a retained or undeletable tree still costs a full rglob walk, a store
    # round-trip and a has_output() call, none of which advanced the counter -- so the sweep
    # re-walked all 97,681 candidates every tick and the cap message never fired (#85 review).
    examined = 0
    for i, d in enumerate(entries):
        try:
            # Must LOOK like a job dir before it can be considered for deletion. "the store
            # has never heard of it" is not evidence of an orphan -- job_root can legitimately
            # contain a co-located blob store (BLASTBOX_BLOB_LOCAL_ROOT under job_root is a
            # documented mode-2 layout), lost+found when it is its own filesystem, or an
            # operator's scratch. Deleting those would destroy the durable results this whole
            # design depends on. Ingress mints uuid4 job ids, so require that shape.
            if d.is_symlink():
                continue          # resolve() would dereference to a SIBLING's real tree
            if not d.is_dir() or not _JOB_ID_RE.match(d.name):
                continue
            # A container this node never confirmed dead may still hold output/ bind-mounted
            # 0o777; rmtree'ing under it half-deletes the tree, frees nothing (its fds pin the
            # blocks) and fires the spurious "PURGE FAILED". Honoured across processes and
            # restarts -- but NOT forever: past twice the reclaim age, a container that still has
            # not died is an operator problem, and the disk bound has to win (#85 review).
            try:
                orphan_marked = (d / RETAINED_ORPHAN_SENTINEL).lstat().st_mtime
            except OSError:
                orphan_marked = None
            # The ceiling exists so a hold cannot last forever when nobody can confirm the
            # container died. It is NOT the only thing protecting a live container: a tree whose
            # id docker still reports is skipped by the `retained` check below whatever the
            # marker's age says, so the ceiling firing cannot rmtree a live 0o777 bind mount.
            # (Upstream raised exactly that risk; adding a second guard here would have been dead
            # logic no mutation could kill -- the test below pins the real one instead.)
            if orphan_marked is not None and orphan_marked > now - (max_age_s * 2):
                continue
            # CONTAINMENT, not equality: a blob root NESTED under a candidate
            # (<job_root>/<uuid>/blobs) is destroyed by deleting the candidate, so equality
            # protected it not at all.
            if protected:
                rd = d.resolve()
                # Only paths deleting THIS candidate would destroy: the candidate itself, or a
                # protected root nested inside it. NOT the reverse -- a protected path that is an
                # ANCESTOR of job_root (e.g. blob_root=<job_root>/.., the parent that holds both
                # `jobs/` and `blobs/`) made every job dir "protected" and silently disabled the
                # entire reclaim, which is the leak this exists to stop (#85 review).
                if any(rd == p or p.is_relative_to(rd) for p in protected):
                    continue
        except (OSError, RuntimeError, ValueError):
            continue
        # BOUNDED per tick, checked HERE. Everything above is a couple of cheap stats;
        # everything below is the expensive half -- a full recursive walk, a store round-trip and
        # a has_output() call per candidate. The state this exists to clean up is 97,681 dirs /
        # 184 GiB, and doing it in one pass runs all of that ahead of every other maintenance
        # task, including the cold-permit reclaim and crash recovery. Placing the check after the
        # work (and counting only REMOVALS) bounded nothing: a retained or undeletable tree costs
        # the same work, never advanced the counter, and `continue`d straight past the check. The
        # sweep is idempotent and runs every tick, so the backlog still drains -- just without one
        # tick owning the process. Announced, never silent: a cap you cannot see reads as "fully
        # cleaned" (#85 review).
        if examined >= max_per_sweep:
            log.info("scratch reclaim: hit the %d-candidate cap this sweep (%d removed); %d not "
                     "examined, continuing next tick", max_per_sweep, n, len(entries) - i)
            break
        examined += 1
        # NEWEST mtime anywhere in the tree, not just the top-level dir. A live worker writes
        # INTO output/, and on Linux that does not touch the PARENT's mtime -- so a job that
        # has been running for hours (a cold run with BLASTBOX_WORKER_TIMEOUT_S above this
        # cutoff is supported) looks arbitrarily stale by the parent alone, and this sweep
        # would delete the tree out from under it (#85 review).
        try:
            # A future mtime is NO EVIDENCE, not fresh evidence. The worker owns files under
            # output/ (a 0o777 bind mount) and utime() is unprivileged, so a detonated sample
            # could stamp the far future and make its tree immortal -- defeating the only
            # bound on job_root and reproducing #84 deliberately. Clamping such a stamp to
            # `now` would still read as "just touched", so ignore it outright. The small
            # tolerance keeps ordinary clock skew from discarding honest timestamps.
            # CTIME, not mtime, and no future-clamp. The worker owns output/ (a 0o777 bind
            # mount) and utime() is unprivileged, so it can stamp mtime anywhere it likes --
            # which is why an earlier version discarded a future mtime as "no evidence". That
            # traded one bug for a worse one: after a backward clock step (an ordinary NTP
            # correction) EVERY honest timestamp looks like the future, so a node's live trees
            # read as ancient and were deleted seconds after being created -- reproduced with a
            # 1h rollback.
            #
            # ctime has no setter. No syscall backdates or forward-dates it, and any metadata
            # change bumps it to now, so a sample cannot forge it at all -- the anti-evasion
            # property comes for free instead of from a clamp. A ctime in the FUTURE therefore
            # means the CLOCK is wrong, not that we are under attack, and the safe reading of
            # "I cannot tell how old this is" is to leave it alone and say so once, not to
            # delete it (#85 review, from an untriaged round-6 codex finding).
            horizon = now + 60.0

            def _evidence(st: "os.stat_result") -> float:
                if st.st_mtime <= horizon:
                    return st.st_mtime          # an ordinary, plausible stamp
                # A future mtime is either an evasion attempt or a clock that moved. ctime tells
                # them apart, because nothing can set it: if ctime is sane, the mtime was forged
                # and ctime is the honest age; if ctime is ALSO in the future, the clock is wrong
                # and this tree's age is simply unknowable.
                return st.st_ctime if st.st_ctime <= horizon else float("inf")

            newest = _evidence(d.lstat())
            live = newest > cutoff
            for child in d.rglob("*"):
                if live:
                    break     # already proven active -- no reason to walk the rest
                try:
                    # lstat, NOT stat: stat() DEREFERENCES, and the worker owns output/
                    # (0o777 bind mount). One `ln -s /tmp output/notes` borrows a busy host
                    # path's continuously-refreshed mtime and pins the tree live forever --
                    # permanently defeating the only bound on job_root and reproducing #84
                    # on demand. The stamp is honest, so the future-mtime guard above cannot
                    # see it. rglob already refuses to descend INTO a symlinked dir, so the
                    # link's own mtime is the only evidence it gets to offer (#85 review).
                    newest = max(newest, _evidence(child.lstat()))
                    live = newest > cutoff
                except OSError:
                    continue
        except (OSError, RuntimeError):
            continue
        if newest == float("inf"):
            clock_suspect.append(d.name)
        if live:
            continue
        if d.name in retained:
            continue
        if claim_held is not None:
            # PULL MODE: the claim file is the fact -- THIS node's, or ANY node's sharing this
            # job_root (a cold and a warm dispatcher on one root each have their own
            # `.node-claims/<node_id>/`), or a pre-namespacing one. A DB-mode peer's pending
            # upload (its last copy) is held too. Any doubt reads as held.
            try:
                held = (claim_held(d.name) or any_node_claim(job_root, d.name)
                        or os.path.lexists(d / PENDING_UPLOAD_SENTINEL))
            except Exception:  # noqa: BLE001 -- never turn a probe failure into a deletion
                held = True
            if held:
                continue
            if purge_job_dir(job_root, d.name, log):
                n += 1
            continue
        # Belt and braces: age is a heuristic, job state is a fact. Never reclaim a tree whose
        # job is still live. A job unknown to the store is a genuine orphan and IS reclaimable.
        try:
            job = job_store.get(d.name)
        except Exception:  # noqa: BLE001 -- store trouble must not turn into deletion
            unconfirmed.append(d.name)      # aggregated: see below
            continue
        if job is not None and job.status not in (JobStatus.DONE, JobStatus.FAILED,
                                                  JobStatus.EXPIRED):
            continue
        # NEVER delete the last copy. This whole sweep rests on "the durable copy lives in the
        # blob store, so removing the local tree loses nothing" -- and there are two states where
        # that is simply false. (1) A job completed BEFORE the blob store shipped was never
        # put_output'd: LocalBlobStore.open_output still serves it from the legacy
        # <job_root>/<id>/output path, which is exactly the tree we are about to rmtree, so the
        # first tick after an upgrade would destroy every pre-migration result the API can still
        # serve. (2) A result whose upload exhausted its retries is host-sealed, trust-gate-passed,
        # and unreproducible (the C2 pcap is MOVED into it, and detonation is not deterministic
        # run-to-run). has_output() may only answer True on positively observed bytes -- an error
        # or an outage answers False -- so the failure mode is a retained tree, which the operator
        # can see and this sweep will collect once the store recovers (#85 review).
        # ...but ONLY for a tree the HOST vouches for. output/metadata.json cannot be that
        # evidence: the WORKER writes it (worker/harness.py) and the host merely OVERWRITES it
        # once the trust gate passes, so keying on its presence retained every crash-orphaned
        # tree forever -- has_output() is False, no sweep drains it, and #84's unbounded
        # accumulation comes straight back with the malware input still on disk. Two host-only
        # facts qualify instead:
        #   * the pending-upload sentinel -- the host sealed a result and its upload failed; or
        #   * a DONE row with nothing durable -- a pre-blob-store job whose only copy is the
        #     legacy <job_root>/<id>/output path LocalBlobStore.open_output still falls back to.
        # Anything else is scratch, and reclaiming it on age is the entire point (#85 review).
        # A pending-upload hold is only meaningful while the job is FAILED and awaiting its
        # retry. If retention EXPIRED it (the operator's schedule deliberately dropped that
        # result, and expire_due clears expires_at so it is never selected again) or the row is
        # gone entirely (DELETE /v1/jobs), nothing will ever upload the tree -- retry_pending_
        # uploads requires a FAILED row -- so holding it is an immortal leak, not protection.
        marked = (d / PENDING_UPLOAD_SENTINEL).is_file()
        # The hold only means anything while the retry is genuinely outstanding: the sweep needs a
        # FAILED row, so once the row is EXPIRED (retention dropped it) or gone (deleted, or a
        # Redis key past its TTL) nothing will ever upload this tree and holding it is an
        # immortal leak. But deleting the only copy of a sealed result is not routine hygiene
        # either -- it is data loss, and it says so, once, at ERROR (#85 review).
        # ...and only while something can still ACT on it. With BLASTBOX_PENDING_UPLOAD_RETRY=0
        # the operator has switched the drainer off, so a marked tree would be held by a rule
        # whose escape hatch no longer runs -- an unbounded leak dressed as protection. The tree
        # is reclaimed on the ordinary age instead, and because that destroys the only copy of a
        # sealed result it is reported as data loss, exactly like the expired/deleted case.
        pending = (marked and recovery_enabled
                   and job is not None and job.status is JobStatus.FAILED)
        if marked and not pending:
            unreachable_last_copy.append(d.name)
        if pending or (job is not None and job.status is JobStatus.DONE):
            # NOT gated on having a blob store. Without one there is no durable copy to check --
            # which means we cannot prove this tree is redundant, so it is the LAST copy by
            # definition and deleting it is unconditional data loss. Gating the whole protection
            # on `blob_store is not None` meant the DEFAULT argument silently disabled it: every
            # production caller passes a store, so this never bit, but any new caller inherited a
            # sweep that deletes sealed results (#85 review, full-PR sweep).
            try:
                durable = blob_store.has_output(d.name) if blob_store is not None else False
            except Exception:  # noqa: BLE001 -- unknown is NOT durable
                durable = False
            # AGGREGATED, not per-tree: a fleet mid-migration can hold thousands of these, and one
            # WARNING each per tick buries every other line. One count per sweep says it.
            if not durable:
                # ...and only if this tree actually IS that copy. A DONE tree with no local seal
                # holds no result at all (its bytes were lost elsewhere; typically just input/ and
                # an empty output/), migrate_legacy_results cannot ship it (it needs
                # output/metadata.json), and retaining it made it immortal: 46,407 such trees on
                # one dev node, re-walked every tick under a warning calling them "a sealed
                # result". Nothing to preserve, so it is reclaimed -- and said so, once.
                if pending or _holds_local_seal(d):
                    retained_last_copy.append(d.name)
                    continue
                unsealed_done.append(d.name)
            # Durable, but the job is still not DONE: the status repair has not landed (a store
            # blip mid-sweep). Deleting now strands the job FAILED forever with bytes it can
            # never serve, because the repair's fall-through needs this tree next tick.
            if pending and (job is None or job.status is not JobStatus.DONE):
                retained_last_copy.append(d.name)
                continue
        # Count only what was actually removed: purge_job_dir refuses and fails
        # best-effort, and an unconditional increment made the operator-facing
        # "removed N job dir(s)" line report directories still on disk, forever.
        if purge_job_dir(job_root, d.name, log):
            n += 1
    if clock_suspect:
        log.warning("scratch reclaim: %d tree(s) carry timestamps in the future — the clock has "
                    "moved backwards, so their age cannot be judged and they were left alone "
                    "(e.g. %s)", len(clock_suspect), ", ".join(sorted(clock_suspect)[:3]))
    if unconfirmed:
        # ONE line, not up to max_per_sweep of them. A store outage on a node holding the #84
        # backlog emitted 2000 identical warnings per tick, burying the store error itself --
        # the same reason the last-copy warning below is aggregated.
        log.warning("scratch reclaim: could not confirm %d job(s) are terminal (store error); "
                    "leaving them (e.g. %s)", len(unconfirmed), ", ".join(sorted(unconfirmed)[:3]))
    if unreachable_last_copy:
        log.error("scratch reclaim: DELETING %d tree(s) whose result was never durably stored and "
                  "whose job row is gone or expired — nothing can upload them and nothing can "
                  "serve them, so this is data loss, not hygiene (e.g. %s)",
                  len(unreachable_last_copy), ", ".join(sorted(unreachable_last_copy)[:3]))
    if unsealed_done:
        log.warning("scratch reclaim: removing %d tree(s) whose DONE job's result exists nowhere "
                    "(no local seal, no durable copy) — nothing to preserve (e.g. %s)",
                    len(unsealed_done), ", ".join(sorted(unsealed_done)[:3]))
    if retained_last_copy:
        log.warning("scratch reclaim: retained %d tree(s) holding a sealed result with no durable "
                    "copy in the blob store — deleting them would destroy the last copy (e.g. %s)",
                    len(retained_last_copy), ", ".join(sorted(retained_last_copy)[:3]))
    if n:
        log.info("scratch reclaim: removed %d job dir(s) older than %.0fs from %s",
                  n, max_age_s, job_root)
    return n


class JobRetentionSweeper:
    """Sweeps expired terminal-status jobs and deletes their artifacts.

    ``job_root`` is the base directory under which all per-job artifact
    subdirectories live.  Any ``result_dir`` that does not resolve strictly
    inside ``job_root`` is refused — this prevents a malicious or misconfigured
    ``result_dir`` from deleting arbitrary paths on the host.

    ``blob_store``, if given, is also reaped per expired job (``delete_job``)
    so result bytes uploaded via ``BlobStore.put_output`` don't outlive the
    on-disk copy this sweeper already deletes. Defaults to ``None`` — every
    existing call site (mode 1, no object storage) is unaffected.
    """

    def __init__(
        self,
        job_root: Path | str,
        *,
        clock=None,
        blob_store: BlobStore | None = None,
    ) -> None:
        self._job_root = Path(job_root).resolve()
        self._clock = clock or time.time
        self._blobs = blob_store

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def expire_due(self, job_store: JobStore) -> list[str]:
        """Expire all terminal jobs whose ``expires_at`` is in the past.

        Returns the list of job IDs that were expired this sweep.
        Each job is processed independently; a failure on one is logged
        and does not prevent others from being expired.
        """
        now = self._clock()
        expired: list[str] = []

        for job in job_store.list():
            if job.status not in _TERMINAL:
                continue
            if job.expires_at is None or job.expires_at > now:
                continue
            try:
                self._expire_job(job_store, job.job_id, job.result_dir,
                                 expect_status=job.status)
                expired.append(job.job_id)
            except Exception:
                _log.exception("failed to expire job %s", job.job_id)

        return expired

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _expire_job(
        self,
        job_store: JobStore,
        job_id: str,
        result_dir: str | None,
        *,
        expect_status: "JobStatus | None" = None,
    ) -> None:
        """Delete artifacts and mark the job EXPIRED in the store.

        ``expect_status`` is the status this row had when the sweep SELECTED it, and the whole
        of this method is fenced on it: re-checked before anything is destroyed, and used as the
        CAS on the terminal write. #178 made this concurrent -- `expire_due` now runs on every
        ingress host, against a queue whose rows a node's `retry_pending_uploads` repairs with a
        FAILED->DONE CAS -- and unfenced, the losing sequence deleted a result that had just been
        recovered and then clobbered DONE back to EXPIRED with a null `expires_at`, so the row
        could never be selected again and its bytes were orphaned for good.
        """
        if expect_status is not None:
            fresh = job_store.get(job_id)
            if fresh is None or fresh.status is not expect_status or fresh.expires_at is None \
                    or fresh.expires_at > self._clock():
                # Repaired, re-dated, or already expired by a peer sweeper since selection.
                # Nothing is destroyed on this path.
                _log.info("retention: %s changed since the sweep selected it; leaving it alone",
                          job_id)
                return
            # RESERVE THE ROW BEFORE DESTROYING ANYTHING. The read above is not a fence: a
            # node's `retry_pending_uploads` can upload a fresh result and win its FAILED->DONE
            # CAS in the window between that read and the delete below, and then this sweep had
            # already destroyed the bytes -- a DONE job whose result 404s, which is worse than
            # either outcome the race could have had. Taking the row out of `expect_status`
            # atomically FIRST means the repair's CAS loses instead, and its own undo path
            # ("expired while its result was uploading") removes the copy it just wrote.
            #
            # expires_at is DELIBERATELY LEFT SET here: EXPIRED is terminal, so a row whose
            # blob delete then fails is re-selected on the next tick and retried. Only the
            # final write clears it, once there is nothing left to retry.
            if not job_store.update_if_status(job_id, expect_status,
                                             status=JobStatus.EXPIRED):
                _log.info("retention: %s was repaired or expired by a peer before this sweep "
                          "could reserve it; nothing was destroyed", job_id)
                return
            expect_status = JobStatus.EXPIRED
        # NEVER delete a pending-upload tree. The reclaim two blocks earlier in this same
        # maintenance tick deliberately spares it as the only copy of a host-sealed result, and
        # this sweeper would then rmtree it a few lines later -- with the operator's own
        # BLASTBOX_JOB_RETENTION_SECONDS as the trigger, and with the docs promising the exact
        # opposite. Expiry is a RESULT lifecycle policy; it has no business destroying bytes that
        # were never durably stored in the first place (#85 review). The blob delete below still
        # runs (it is a no-op when nothing landed) and the row still advances, so a later sweep
        # after the upload finally succeeds collects the tree normally.
        pending = (self._job_root / job_id / PENDING_UPLOAD_SENTINEL).is_file()
        if pending:
            _log.warning("retention: %s has a sealed result with no durable copy; expiring the "
                         "row but KEEPING the local tree (it is the only copy)", job_id)
        if result_dir is not None and not pending:
            self._safe_rmtree(job_id, Path(result_dir))

        blob_delete_ok = True
        if self._blobs is not None:
            # Result blobs only. Sample blobs are content-addressed and shared
            # between jobs, so deleting them here would break every other job
            # referencing the same bytes; they age out on their own policy
            # (BLASTBOX_BLOB_SAMPLE_RETENTION / bucket lifecycle).
            try:
                self._blobs.delete_job(job_id)
            except Exception as exc:
                # A transient blob-store delete failure must NOT advance the job to
                # EXPIRED with expires_at=None: an EXPIRED job with a null expires_at
                # is never re-selected, so the result blob would be orphaned forever.
                # Leave the job in its terminal state with expires_at intact so the
                # NEXT sweep retries the (idempotent) delete. The on-disk rmtree above
                # may already have run; that is fine — both rmtree and delete_job are
                # idempotent.
                _log.warning(
                    "retention: blob delete failed for %s: %s; leaving expires_at "
                    "intact so the next sweep retries", job_id, exc,
                )
                blob_delete_ok = False

        # Only advance to EXPIRED once the blob delete has succeeded (or there is no blob store).
        # Clearing expires_at is safe only then: the durable bytes are gone, so there is nothing
        # left to retry, and the now-EXPIRED job (EXPIRED is in _TERMINAL) is not re-selected +
        # re-swept on every subsequent pass. If the delete failed, do NOT touch the store — the
        # job stays sweepable and a later sweep finishes the expiry.
        if not blob_delete_ok:
            return
        job = job_store.get(job_id)
        if job is None:
            return
        # CAS ON THE STATUS WE JUST READ, not a plain update. This is the only terminal write in
        # the retention/reclaim family that was unfenced, and #178 made it concurrent: expire_due
        # now runs on EVERY ingress host, against a queue whose rows a node's
        # `retry_pending_uploads` repairs with a FAILED->DONE CAS. Unfenced, the losing sequence
        # was: this sweep deletes the durable bytes, the repair then uploads a fresh copy and
        # wins its CAS to DONE, and this write clobbered DONE back to EXPIRED with expires_at
        # NULL -- so the row could never be selected again and the freshly uploaded bytes were
        # orphaned for good, while the client lost a result that had just been recovered. With
        # the fence this sweep simply loses, which is the right outcome: the repaired result
        # stands and the next sweep will expire it on its own schedule.
        if not job_store.update_if_status(job_id, expect_status or job.status,
                                         status=JobStatus.EXPIRED, result_dir=None,
                                         expires_at=None):
            _log.info("retention: job %s changed under the expiry sweep (now not %s); leaving "
                      "it to the writer that won", job_id, getattr(job.status, "value",
                                                                   job.status))

    def _safe_rmtree(self, job_id: str, result_dir: Path) -> None:
        """Delete the artifact tree, confined to ``job_root``.

        Security:
        - Resolves ``result_dir`` without following symlinks for the final
          component (we check the path, not what the symlink points to).
        - Uses ``Path.resolve()`` to canonicalise before the containment check
          so ``../`` traversals are detected.
        - Passes the resolved directory path (not any symlink target) to
          ``shutil.rmtree``, with ``onexc`` logging each error rather than
          silently swallowing them via ``ignore_errors=True``.
        - Deletes the *parent* of ``result_dir`` so per-job subdirectories
          are removed cleanly (``result_dir`` may be ``job_root/<id>/result``,
          and we want to remove ``job_root/<id>/``).
        """
        # Determine the directory to remove: the parent of result_dir if it
        # is a direct child subdir, otherwise result_dir itself.  We resolve
        # the parent (which exists on disk) to get a canonical path.
        try:
            parent = result_dir.parent.resolve()
        except OSError:
            parent = result_dir.parent

        # Pick the most specific path that still lies under job_root.
        # If the parent is job_root itself, fall back to result_dir.
        if parent == self._job_root:
            target = result_dir.resolve() if result_dir.exists() else result_dir
        else:
            target = parent

        # Containment check: the target must resolve to a path strictly
        # inside job_root.  This defends against both symlink escapes and
        # absolute paths that happen to be outside the base.
        try:
            target_resolved = target.resolve()
        except OSError:
            _log.warning(
                "job %s: result_dir %r could not be resolved; skipping delete",
                job_id,
                str(result_dir),
            )
            return

        try:
            target_resolved.relative_to(self._job_root)
        except ValueError:
            _log.warning(
                "job %s: result_dir %r resolves to %r which is outside "
                "job_root %r; refusing to delete",
                job_id,
                str(result_dir),
                str(target_resolved),
                str(self._job_root),
            )
            return

        if not target.exists():
            _log.debug("job %s: target %r does not exist; nothing to delete", job_id, str(target))
            return

        errors: list[str] = []

        def _on_exc(func, path, exc):
            errors.append(f"{func.__name__}({path!r}): {exc}")

        shutil.rmtree(target, onexc=_on_exc)

        if errors:
            for err in errors:
                _log.warning("job %s: rmtree error: %s", job_id, err)
