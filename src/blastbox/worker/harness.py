"""Worker harness: run one detonation, seal the result, write metadata.json.

This module is the keystone of Layer 2.  It is the code that runs *inside*
the disposable worker container.  It:

1. Computes ``input_sha256`` from the actual input file (chunked read).
2. Calls ``engine.detonate(input_path, output_dir, limits)``.
3. Seals the result via ``contract.seal_envelope`` (same function the host
   uses when re-validating), writing hashes/sizes from disk.
4. Falls back to a clean ``engine_error`` envelope if the engine raises or
   if ``seal_envelope`` itself raises (e.g. missing / traversal artifact).
5. Writes ``output_dir/metadata.json`` and returns exit code 0.

A non-zero exit is reserved for harness-internal failures (e.g. unable to
write metadata.json at all) — the envelope ``status`` field carries the
semantic outcome.
"""
from __future__ import annotations

import argparse
import hashlib
import logging
import os
import socket
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any

from blastbox.contract import (
    Detection,
    Warning,
    seal_envelope,
)
from blastbox.contract.envelope import atomic_write_confined
from blastbox.contract.nodes import Record
from blastbox.errors import sanitize_public_error
from blastbox.limits import Limits
from blastbox.worker.engine import DetonationResult
from blastbox.worker.sandbox.base import not_counted, note_rejected_before_parse

if TYPE_CHECKING:
    from blastbox.worker.engine import Engine

logger = logging.getLogger(__name__)

_CHUNK_SIZE = 64 * 1024  # 64 KiB read chunks

# Egress-readiness barrier env knobs. On a netd-wired tier (inspect/vpn) the worker's only route
# out is installed by netd AFTER the container starts (it reacts to the docker start event), so a
# one-shot worker that reaches the network immediately races the wiring and fails closed
# ("Temporary failure in name resolution"). When BLASTBOX_NET_WAIT_GATEWAY is set the harness
# blocks until the default route points at that gateway (netd's wiring signal) before detonating.
_NET_WAIT_GATEWAY_ENV = "BLASTBOX_NET_WAIT_GATEWAY"  # inspect/vpn: default route via this gateway
_NET_WAIT_TUN_ENV = "BLASTBOX_NET_WAIT_TUN"          # socks: default route via this TUN device
_NET_WAIT_S_ENV = "BLASTBOX_NET_WAIT_S"
_DEFAULT_NET_WAIT_S = 20.0


def _gateway_route_hex(ip: str) -> str:
    """The /proc/net/route Gateway field for ``ip``: the 4 address bytes in LITTLE-endian hex
    (e.g. 172.32.0.10 → '0A0020AC'). Raises OSError on a malformed address."""
    return "".join(f"{b:02X}" for b in reversed(socket.inet_aton(ip)))


def _default_route_via(gateway_ip: str) -> bool:
    """True iff the kernel routing table has a default route (Destination 00000000) whose gateway
    is ``gateway_ip`` — i.e. netd has wired this worker's egress. Reads /proc/net/route (no `ip`
    binary needed)."""
    try:
        want = _gateway_route_hex(gateway_ip)
    except OSError:
        return False
    try:
        with open("/proc/net/route", encoding="ascii") as fh:
            next(fh, None)  # header row
            for line in fh:
                cols = line.split()
                if len(cols) >= 3 and cols[1] == "00000000" and cols[2].upper() == want:
                    return True
    except OSError:
        return False
    return False


def _default_route_via_dev(dev: str) -> bool:
    """True iff the default route's interface is ``dev`` — the readiness signal for the SOCKS tier,
    whose tun2socks installs ``default dev tun0`` (a point-to-point TUN, no gateway IP)."""
    try:
        with open("/proc/net/route", encoding="ascii") as fh:
            next(fh, None)  # header row
            for line in fh:
                cols = line.split()
                if len(cols) >= 2 and cols[0] == dev and cols[1] == "00000000":
                    return True
    except OSError:
        return False
    return False


def _wait_for_egress(
    probe, timeout_s: float, *, sleep_fn=time.sleep, clock=time.monotonic
) -> bool:
    """Block until ``probe()`` is True (netd wired us) or ``timeout_s`` elapses. Returns True if
    wired, False on timeout (caller proceeds anyway — fail-open to the engine, which fails closed on
    its own if egress never came up)."""
    deadline = clock() + timeout_s
    while True:
        if probe():
            return True
        if clock() >= deadline:
            return False
        sleep_fn(0.1)


def _wait_for_egress_gateway(
    gateway_ip: str, timeout_s: float, *, sleep_fn=time.sleep, clock=time.monotonic
) -> bool:
    """Block until the default route is via ``gateway_ip`` (the inspect/vpn route-wired tiers)."""
    return _wait_for_egress(
        lambda: _default_route_via(gateway_ip), timeout_s, sleep_fn=sleep_fn, clock=clock
    )


def _sha256_file(path: Path) -> str:
    """Compute the hex SHA-256 of a file via chunked streaming reads."""
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(_CHUNK_SIZE)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _synthetic_detection() -> Detection:
    """Fallback Detection used when the engine fails before detecting."""
    return Detection(
        label="unknown",
        mime="application/octet-stream",
        confidence=0.0,
        source="harness",
    )


def _engine_error_envelope(
    *,
    engine: Engine,
    output_dir: Path,
    input_sha256: str,
    error: str,
    detected: Detection | None = None,
):
    """Build and return a minimal, valid engine_error Envelope.

    ``error`` must already be scrubbed by the caller.
    """
    scrubbed = sanitize_public_error(error)
    det = detected if detected is not None else _synthetic_detection()
    return seal_envelope(
        engine=engine.name,
        outdir=output_dir,
        input_sha256=input_sha256,
        detected=det,
        declared=[],
        warnings=[Warning(code="engine_error", message=scrubbed[:2000])],   # its bound
        payload=Record(fields={"error": scrubbed[:100_000]}),       # within the host's size limit
        status="engine_error",
    )


def run_detonation(
    engine: "Engine",
    *,
    input_path: Path,
    output_dir: Path,
    limits: Limits,
    pre_detect: bool = True,
) -> int:
    """Run one detonation; write ``output_dir/metadata.json``; return exit code.

    ``pre_detect=False`` skips the engine's optional in-process ``detect()`` (the macOS agent,
    which has no outer boundary to contain a detector parsing hostile input).

    Always returns 0 — the ``status`` field in the envelope encodes the
    semantic outcome (``"ok"``, ``"rejected"``, ``"engine_error"``).
    A non-zero exit would mean the harness itself failed to write metadata.
    """
    output_dir.mkdir(parents=True, exist_ok=True)

    # Step 1: hash the input
    input_sha256 = _sha256_file(input_path)

    # Step 1b: the engine's input-free precheck. It never sees the input, so a refusal here is
    # provably reached before anything parsed it -- recorded on the confinement ledger, which
    # is how an agent with no outer boundary tells it apart from a result an unconfined parse
    # could have produced (see ConfinementLedger).
    precheck = getattr(engine, "precheck", None)
    if callable(precheck):
        try:
            reason = precheck(limits)
        except Exception as exc:  # noqa: BLE001
            raw_msg = f"engine.precheck() raised: {exc}"
            logger.error("%s", sanitize_public_error(raw_msg))
            note_rejected_before_parse()
            env = _engine_error_envelope(engine=engine, output_dir=output_dir,
                                         input_sha256=input_sha256, error=raw_msg)
            return _write_meta(output_dir, env)
        if reason is not None:
            note_rejected_before_parse()
            if isinstance(reason, DetonationResult):
                # The engine's own refusal envelope (its error codes). Only a refusal: no
                # artifacts (nothing was produced) and not `ok` (nothing was looked at).
                if reason.status not in ("rejected", "engine_error") or reason.artifacts:
                    env = _engine_error_envelope(
                        engine=engine, output_dir=output_dir, input_sha256=input_sha256,
                        error="engine.precheck() returned a result that is not a refusal")
                else:
                    env = seal_envelope(
                        engine=engine.name, outdir=output_dir, input_sha256=input_sha256,
                        detected=reason.detected, declared=[], warnings=reason.warnings,
                        payload=reason.payload, status=reason.status)
            else:
                scrubbed = sanitize_public_error(str(reason))
                env = seal_envelope(
                    engine=engine.name, outdir=output_dir, input_sha256=input_sha256,
                    detected=_synthetic_detection(), declared=[],
                    warnings=[Warning(code="precheck_rejected", message=scrubbed)],
                    payload=Record(fields={"error": scrubbed}), status="rejected")
            return _write_meta(output_dir, env)

    # Step 2: optional pre-detection
    detected: Detection | None = None
    if pre_detect and hasattr(engine, "detect"):
        try:
            # A detector's sandboxed runs are not the result's parse: on a host with no outer
            # boundary (macOS) the agent credits only confined runs made by ``detonate()``, so a
            # sandboxed detect() can't vouch for a detonate() that parsed in-process.
            with not_counted():
                detected = engine.detect(input_path)
        except Exception as exc:  # noqa: BLE001
            logger.warning("engine.detect() failed: %s", sanitize_public_error(str(exc)))
            detected = None

    # Step 3: run the engine
    env = None
    try:
        result = engine.detonate(input_path, output_dir, limits)
        # Use the engine's detected result (or fall back to pre-detection)
        final_detected = result.detected if detected is None else detected

        # Step 3a: seal (may raise if artifacts are missing or traversal)
        try:
            env = seal_envelope(
                engine=engine.name,
                outdir=output_dir,
                input_sha256=input_sha256,
                detected=final_detected,
                declared=result.artifacts,
                warnings=result.warnings,
                payload=result.payload,
                status=result.status,
            )
        except Exception as seal_exc:  # noqa: BLE001
            raw_msg = f"seal_envelope failed: {seal_exc}"
            logger.error("seal_envelope raised: %s", sanitize_public_error(raw_msg))
            env = _engine_error_envelope(
                engine=engine,
                output_dir=output_dir,
                input_sha256=input_sha256,
                error=raw_msg,
                detected=final_detected,
            )

    except Exception as engine_exc:  # noqa: BLE001
        raw_msg = str(engine_exc)
        logger.error("engine.detonate() raised: %s", sanitize_public_error(raw_msg))
        env = _engine_error_envelope(
            engine=engine,
            output_dir=output_dir,
            input_sha256=input_sha256,
            error=raw_msg,
            detected=detected,
        )

    # Step 4: write metadata.json
    return _write_meta(output_dir, env)


def _write_meta(output_dir: Path, env: Any) -> int:
    # The output dir is the engine's to write -- on a native macOS worker, a sandboxed parser's
    # writable mount -- so `metadata.json` may already be a symlink to any file this process can
    # write (credentials, a launchd plist). A path write would follow it; atomic_write_confined
    # creates a random O_EXCL|O_NOFOLLOW temp under the dir's descriptor and renames it over the
    # name, which replaces a planted link instead of writing through it. 0o644 as the host's
    # own metadata writes: the API may serve it from another uid.
    try:
        data = env.model_dump_json(by_alias=True).encode("utf-8")
    except Exception as exc:  # noqa: BLE001 -- a result that cannot be written is still a result
        # Never the payload's own text: the exception quotes it. The type names the cause.
        reason = f"result could not be serialized ({type(exc).__name__})"
        logger.error("%s", reason)
        data = seal_envelope(
            engine=env.engine, outdir=output_dir, input_sha256=env.input_sha256,
            detected=_synthetic_detection(), declared=[],
            warnings=[Warning(code="engine_error", message=reason)],
            payload=Record(fields={"error": reason}), status="engine_error",
        ).model_dump_json(by_alias=True).encode("utf-8")
    try:
        atomic_write_confined(output_dir, "metadata.json", data, mode=0o644)
    except OSError as write_exc:
        logger.critical("failed to write metadata.json: %s", write_exc)
        return 1
    return 0


def main(engine: "Engine", argv: list[str] | None = None) -> int:
    """Worker entrypoint: resolve input/output dirs + limits; call run_detonation.

    Usage inside an engine image::

        if __name__ == "__main__":
            import sys
            from blastbox.worker.harness import main
            from my_engine import MyEngine
            sys.exit(main(MyEngine()))

    Args:
        engine: The engine implementation.
        argv: Argument list for testing (``None`` uses ``sys.argv[1:]``).

    Returns:
        Exit code (0 = success or engine_error sealed; non-zero = harness failure).
    """
    parser = argparse.ArgumentParser(
        description="Blastbox worker: run one detonation job.",
        add_help=True,
    )
    parser.add_argument(
        "--input-dir",
        default=None,
        help=(
            "Directory containing the single input file "
            "(env: BLASTBOX_INPUT_DIR, default: /in)"
        ),
    )
    parser.add_argument(
        "--output-dir",
        default=None,
        help=(
            "Directory to write output artifacts + metadata.json "
            "(env: BLASTBOX_OUTPUT_DIR, default: /out)"
        ),
    )

    args = parser.parse_args(argv)

    # Resolve input-dir from arg → env → default
    input_dir_str = (
        args.input_dir
        or os.environ.get("BLASTBOX_INPUT_DIR")
        or "/in"
    )
    output_dir_str = (
        args.output_dir
        or os.environ.get("BLASTBOX_OUTPUT_DIR")
        or "/out"
    )

    input_dir = Path(input_dir_str)
    output_dir = Path(output_dir_str)

    # Find the single regular file in input_dir
    try:
        regular_files = [
            p for p in input_dir.iterdir()
            if p.is_file() and not p.is_symlink()
        ]
    except OSError as exc:
        logger.critical("cannot read input dir %s: %s", input_dir, exc)
        return 2

    if len(regular_files) == 0:
        logger.critical("no regular files found in input dir: %s", input_dir)
        return 2

    if len(regular_files) > 1:
        names = [p.name for p in regular_files]
        logger.critical("expected exactly 1 file in input dir, found %d: %s", len(names), names)
        return 2

    input_path = regular_files[0]
    limits = Limits.from_env()

    # Egress-readiness barrier (netd-wired tiers only): wait for our route out before detonating,
    # so a fast one-shot engine doesn't reach the network before netd finishes wiring it. Two
    # signals: a gateway IP (inspect/vpn route-wired) or a TUN device (socks tun2socks).
    wait_gateway = os.environ.get(_NET_WAIT_GATEWAY_ENV, "").strip()
    wait_tun = os.environ.get(_NET_WAIT_TUN_ENV, "").strip()
    if wait_gateway or wait_tun:
        timeout_s = float(os.environ.get(_NET_WAIT_S_ENV) or _DEFAULT_NET_WAIT_S)
        if wait_tun:
            target, probe = f"dev {wait_tun}", (lambda: _default_route_via_dev(wait_tun))
        else:
            target, probe = f"via {wait_gateway}", (lambda: _default_route_via(wait_gateway))
        if _wait_for_egress(probe, timeout_s):
            logger.info("egress ready: default route %s", target)
        else:
            logger.warning(
                "egress (%s) not wired after %.0fs; proceeding (engine may fail closed)",
                target, timeout_s,
            )

    return run_detonation(engine, input_path=input_path, output_dir=output_dir, limits=limits)
