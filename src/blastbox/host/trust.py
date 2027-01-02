"""Host-side output-trust validator.

The single public function ``validate_worker_output`` reads a worker's
``metadata.json`` + output directory, re-seals every artifact hash from disk
(discarding whatever the worker claimed), enforces Limits caps, and returns a
host-trusted ``Envelope`` — or raises ``OutputTrustError`` on any violation.

**No worker-controlled string is ever propagated raw**; every exception message
is scrubbed through ``sanitize_public_error`` before being surfaced.
"""
from __future__ import annotations


import logging
from pathlib import Path

from blastbox.contract.envelope import (
    DeclaredArtifact,
    Envelope,
    envelope_from_json,
    read_confined_regular_bytes,
    seal_envelope,
    validate_envelope,
)
from blastbox.errors import HOST_RESOURCE_ERRNOS, OutputTrustError, OutputTrustUnknown, sanitize_public_error
from blastbox.limits import Limits

_log = logging.getLogger("blastbox.host.trust")




def validate_worker_output(
    *,
    output_dir: Path,
    input_sha256: str,
    engine: str,
    limits: Limits,
) -> Envelope:
    """Read + validate a worker's output.

    Returns a host-trusted ``Envelope`` or raises ``OutputTrustError``.

    Steps (each step rejects on violation):
    1. Metadata path safety: must exist, be a regular non-symlink file, and be
       within ``limits.max_metadata_bytes``.
    2. Parse: ``envelope_from_json`` validates the typed payload tree + bounds.
    3. Engine match: ``parsed.engine`` must equal the ``engine`` arg.
    4. Re-seal from disk: rebuild ``DeclaredArtifact`` list from id/path/kind
       only (discard worker-reported sha256/bytes), call ``seal_envelope`` so
       hashes + sizes are recomputed from real files and paths are re-confined.
    5. Input-SHA round-trip: ``parsed.input_sha256`` must equal ``input_sha256``.
    6. Caps: ``validate_envelope`` enforces count/size bounds.
    7. Return the sealed (host-trusted) Envelope.
    """
    # ------------------------------------------------------------------
    # Step 1: metadata path safety
    # ------------------------------------------------------------------
    # Read metadata.json TOCTOU-safely: one fd opened O_NOFOLLOW|O_NONBLOCK, required to be a
    # regular file within output_dir and <= max_metadata_bytes — so a worker on a still-live
    # shared dir cannot swap it for a symlink (read a host file) or a FIFO (block the dispatcher)
    # between an is_symlink() check and a read_bytes(). Confinement + type + size + read are one
    # operation on one inode.
    try:
        raw = read_confined_regular_bytes(
            output_dir, "metadata.json", max_bytes=limits.max_metadata_bytes
        )
    except FileNotFoundError as exc:
        raise OutputTrustError("metadata.json not found in output directory") from exc
    except ValueError as exc:
        # A ValueError here IS a verdict: the worker wrote something that is not a regular file
        # inside the output dir, or exceeded the declared size.
        raise OutputTrustError(
            sanitize_public_error(
                "metadata.json must be a regular file inside the output dir within the size "
                f"limit ({exc})"
            )
        ) from exc
    except OSError as exc:
        # ...but only a HOST-RESOURCE errno is unknown. A worker that replaces metadata.json with
        # a symlink, or puts a symlink/non-directory in the path, produces ELOOP/ENOTDIR from the
        # confinement check -- a concrete violation, and classifying it as unknown meant recurring
        # malformed output never advanced burnout and a reusable broken worker could be recycled
        # forever (PR #82).
        if exc.errno not in HOST_RESOURCE_ERRNOS:
            raise OutputTrustError(
                sanitize_public_error(f"metadata.json failed the confinement check ({exc})")
            ) from exc
        raise OutputTrustUnknown(
            sanitize_public_error(f"could not read metadata.json ({exc})")
        ) from exc

    # ------------------------------------------------------------------
    # Step 2: parse
    # ------------------------------------------------------------------
    try:
        parsed = envelope_from_json(raw, max_bytes=limits.max_metadata_bytes)
    except Exception as exc:
        # Do NOT echo the exception: a pydantic ValidationError embeds the worker's input_value
        # verbatim (worker-controlled). Log the detail server-side; surface a fixed message.
        _log.warning("metadata.json parse/validation failed: %s", exc)
        raise OutputTrustError("metadata.json failed schema validation") from exc

    # ------------------------------------------------------------------
    # Step 3: engine match
    # ------------------------------------------------------------------
    if parsed.engine != engine:
        raise OutputTrustError(
            f"engine mismatch: expected {engine!r}, worker reported {parsed.engine!r}"
        )

    # ------------------------------------------------------------------
    # Step 3b: reserved names. <output>/attestation.json is where the dispatcher writes its
    # SIGNED execution receipt (host/attest.py). A declared artifact there would be served as
    # the host's receipt -- or, once the dispatcher strips it, go missing from the upload.
    # ------------------------------------------------------------------
    # The WHOLE name is reserved, nested paths included: an artifact at attestation.json/x lives
    # in a directory the receipt write would have to replace, deleting an accepted artifact.
    # attestation.withheld.json is the uploader's "no receipt" marker (its presence alone makes
    # the attestation route withhold), reserved the same way.
    from blastbox.host.attest import RESERVED_NAMES, is_reserved_path

    for a in parsed.artifacts:
        for name in RESERVED_NAMES:
            if is_reserved_path(str(a.path), (name,)):
                raise OutputTrustError(
                    f"artifact {a.id!r} declares the reserved path {name!r}")

    # ------------------------------------------------------------------
    # Step 4: re-seal from disk (do NOT trust worker-reported sha256/bytes)
    # ------------------------------------------------------------------
    # Build DeclaredArtifact list using only id/path/kind — drop sha256/bytes.
    try:
        declared = [
            DeclaredArtifact(id=a.id, path=a.path, kind=a.kind)
            for a in parsed.artifacts
        ]
    except ValueError as exc:       # bounds that Artifact lacks; it quotes the worker, as above
        _log.warning("metadata.json declares an invalid artifact: %s", exc)
        raise OutputTrustError("metadata.json failed schema validation") from exc

    try:
        sealed = seal_envelope(
            engine=engine,
            outdir=output_dir,
            input_sha256=input_sha256,
            detected=parsed.detected,
            declared=declared,
            warnings=parsed.warnings,
            payload=parsed.payload,
            status=parsed.status,
            # Reject an oversized declared artifact at stat() time, before re-hashing reads it.
            max_artifact_bytes=limits.max_artifact_bytes,
            # Reject an over-COUNT artifact list BEFORE the hashing loop runs (the
            # count cap previously only ran in validate_envelope, AFTER every
            # declared artifact had already been opened + hashed).
            max_artifacts=limits.max_artifacts,
        )
    except ValueError as exc:
        # seal_envelope catches an OSError from open_confined_regular_fd and re-raises it as
        # ValueError, so a host EMFILE/ENFILE/ENOMEM/EIO never reached the OSError handler below
        # and the generic branch convicted the worker for a host-wide incident. Look through the
        # wrapper at the cause rather than trusting the outer type (PR #82).
        cause = exc.__cause__ or exc.__context__
        if isinstance(cause, OSError) and cause.errno in HOST_RESOURCE_ERRNOS:
            raise OutputTrustUnknown(
                sanitize_public_error(f"could not re-seal worker output: {exc}")
            ) from exc
        raise OutputTrustError(
            sanitize_public_error(f"re-seal failed: {exc}")
        ) from exc
    except OSError as exc:
        # HOST I/O while opening/stat-ing/hashing a declared artifact. seal_envelope surfaces
        # these as OSError (and open failures as ValueError, handled below), and wrapping both as
        # a plain OutputTrustError meant a host-wide EMFILE/EIO/ENOMEM incident convicted every
        # worker at once -- the same distinction already drawn when READING metadata.json, missing
        # from the re-seal that follows it (PR #82).
        raise OutputTrustUnknown(
            sanitize_public_error(f"could not re-seal worker output: {exc}")
        ) from exc
    except Exception as exc:
        raise OutputTrustError(
            sanitize_public_error(f"re-seal failed: {exc}")
        ) from exc

    # ------------------------------------------------------------------
    # Step 5: input-SHA round-trip
    # ------------------------------------------------------------------
    # The worker's claimed input hash must match what we dispatched.
    if parsed.input_sha256 != input_sha256:
        raise OutputTrustError(
            "input_sha256 mismatch: worker processed a different document"
        )

    # ------------------------------------------------------------------
    # Step 6: caps
    # ------------------------------------------------------------------
    try:
        validate_envelope(
            sealed,
            outdir=output_dir,
            max_artifact_bytes=limits.max_artifact_bytes,
            max_total_bytes=limits.max_total_artifact_bytes,
            max_artifacts=limits.max_artifacts,
        )
    except OSError as exc:
        # The caps pass re-stats every declared artifact, so it does HOST I/O -- and an
        # EIO/EMFILE/ENOMEM there is this dispatcher failing, not the worker declaring bad sizes.
        # Flattening it to OutputTrustError convicted a healthy worker during a host-wide storage
        # incident even though the re-seal one step earlier had already succeeded. This is the
        # same split the read and re-seal steps carry, missing from the last step that touches
        # the disk (upstream, PR #82).
        if exc.errno in HOST_RESOURCE_ERRNOS:
            raise OutputTrustUnknown(
                sanitize_public_error(f"could not complete the output caps check: {exc}")
            ) from exc
        raise OutputTrustError(
            sanitize_public_error(f"output caps violated: {exc}")
        ) from exc
    except Exception as exc:
        # A ValueError from validate_envelope IS a verdict: declared size mismatch, path outside
        # outdir, artifact missing. Still look through a wrapper at the cause, for the same
        # reason the re-seal step does -- a host OSError re-raised as something else must not
        # become a conviction on the way out.
        cause = exc.__cause__ or exc.__context__
        if isinstance(cause, OSError) and cause.errno in HOST_RESOURCE_ERRNOS:
            raise OutputTrustUnknown(
                sanitize_public_error(f"could not complete the output caps check: {exc}")
            ) from exc
        raise OutputTrustError(
            sanitize_public_error(f"output caps violated: {exc}")
        ) from exc

    # ------------------------------------------------------------------
    # Step 7: return the host-trusted sealed Envelope
    # ------------------------------------------------------------------
    return sealed
