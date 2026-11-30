"""Submit a real mail job through Dispatcher -> WarmPool -> a JAILED networked FC restore.

Design §8, the toolz2 live mail-engine step (run as the dispatcher uid, never as root). Ported
from 8089a918's ``scripts/fc_network_dispatch_smoke.py`` (fc-netd, ``fc_network_socket``) to the
jailed path of this series: the root jail helper must declare the uplink
(``--uplink mailtor=/run/netns/bbgw-mailtor,exit=tor``) and ``BLASTBOX_FC_JAILER`` must be on.

    BLASTBOX_FC_JAILER=on BLASTBOX_FC_JAIL_SOCKET=/run/blastbox-fc-jail/helper.sock \\
    BLASTBOX_NETPOLICY_MAILTOR='exit=tor,fc_uplink=mailtor,dns=1.1.1.1' \\
    python scripts/fc_network_dispatch_smoke.py --rootfs email-render.ext4 --kernel vmlinux \\
        --uplink mailtor --policy mailtor --image-url https://example.org/pixel.png --output out/

It refuses to run (exit 2, naming why) when the pool would not route the personality warm:
a NIC-less admission, an exit mismatch, BLASTBOX_NET_CAPTURE on, or a missing personality.
It waits for a network-capable slot (supports_net_policy), then checks what the original did:
the job ran WARM on firecracker, the engine loaded the remote image, and every artifact's
sha256 matches its envelope entry. It prints the warm route (uplink, root-declared exit).
"""
from __future__ import annotations

import argparse
import hashlib
import html
import json
import os
import sys
import tempfile
import time
from pathlib import Path


def build_config(args: argparse.Namespace, scratch: str):
    """The jailed networked FCConfig for this run (no fc-netd socket: the knob is
    ``fc_net_uplink``; the jail helper owns firecracker)."""
    from blastbox.host.runtime.firecracker import FCConfig

    return FCConfig(
        fc_rootfs=str(Path(args.rootfs).resolve()),
        fc_kernel=str(Path(args.kernel).resolve()),
        fc_mem_mib=args.mem_mib,
        fc_outdisk_mib=128,
        scratch_root=scratch,
        fc_net_uplink=args.uplink,
    )


def parse_args(argv: "list[str] | None" = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    for arg in ("rootfs", "kernel", "uplink", "policy", "output", "image-url"):
        parser.add_argument("--" + arg, required=True)
    parser.add_argument("--mem-mib", type=int, default=1536)
    parser.add_argument("--timeout-s", type=float, default=45.0)
    return parser.parse_args(argv)


def preconditions(env: "dict[str, str]") -> str:
    """Why this run cannot exercise the jailed networked path ('' = it can)."""
    from blastbox.host.netpolicy import capture_requested
    from blastbox.host.runtime.fc_jail import JailSettings

    if not JailSettings.from_env(env).enabled:
        return "BLASTBOX_FC_JAILER is off: unjailed Firecracker has no networked mode"
    if capture_requested(env):
        return "BLASTBOX_NET_CAPTURE is on: egress runs cold (capture runs only there)"
    return ""


def main(argv: "list[str] | None" = None) -> int:
    from blastbox.host.blobs.local import LocalBlobStore
    from blastbox.host.dispatch import Dispatcher, EngineSpec
    from blastbox.host.jobs.base import Job, JobStatus
    from blastbox.host.jobs.memory import InMemoryJobStore
    from blastbox.host.netpolicy import parse_personalities
    from blastbox.host.pool import WarmPool
    from blastbox.host.runtime.fc_snapshot_runtime import select_snapshot_runtime
    from blastbox.limits import Limits

    args = parse_args(argv)
    why = preconditions(dict(os.environ))
    personality = parse_personalities(dict(os.environ)).get(args.policy)
    if not why and personality is None:
        why = f"no BLASTBOX_NETPOLICY_{args.policy.upper()} personality is declared"
    if why:
        print(f"refusing: {why}", file=sys.stderr)
        return 2
    output = Path(args.output).resolve()
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="bfcd-") as scratch:
        runtime = select_snapshot_runtime(cfg=build_config(args, scratch), require_available=True)
        assert runtime is not None
        route = runtime.warm_route(personality)
        if route is None:
            print(f"refusing: personality {args.policy!r} would not run warm on uplink "
                  f"{args.uplink!r} (admission: {getattr(runtime._admission, 'state', None)})",
                  file=sys.stderr)
            return 2
        runtime._manager.build()
        pool = WarmPool(runtime=runtime, warm_size=1, concurrent_ceiling=1, burst_size=0)
        store = InMemoryJobStore()
        blobs = LocalBlobStore(output / "blobs")
        jobs = Path(scratch) / "jobs"
        try:
            pool.start()
            deadline = time.monotonic() + 60
            while not pool.supports_net_policy(personality):
                if time.monotonic() > deadline:
                    raise TimeoutError("no ready network-capable slot")
                time.sleep(0.2)
            dispatcher = Dispatcher(
                job_store=store, blob_store=blobs, job_root=jobs,
                engines={"email-render": EngineSpec(
                    name="email-render", image="email-render:warmfc", worker_argv=[],
                    net_policy=args.policy, allowed_runtimes=frozenset({"firecracker"}))},
                limits=Limits(timeout_s=int(args.timeout_s)), pool=pool, tier="firecracker",
                warm_only=True, worker_timeout_s=args.timeout_s)
            raw = ("From: proof@example.invalid\nSubject: Real dispatcher + jailed uplink\n"
                   "Content-Type: text/html\n\n<h1>Dispatcher to restored Thunderbird</h1>"
                   '<img src="' + html.escape(args.image_url, quote=True) + '">').encode()
            job = Job.new(engine="email-render", filename="message.eml")
            job.input_sha256 = hashlib.sha256(raw).hexdigest()
            store.create(job)
            incoming = jobs / job.job_id / "input"
            incoming.mkdir(parents=True)
            (incoming / "message.eml").write_bytes(raw)
            started = time.monotonic()
            assert dispatcher.dispatch_once()
            final = store.get(job.job_id)
            assert final.status == JobStatus.DONE, final
            assert final.worker_runtime == "warm" and final.worker_tier == "firecracker", final
            with blobs.open_output(job.job_id, "metadata.json") as f:
                envelope = json.load(f)
            fields = envelope["payload"]["metadata"]["fields"]
            assert fields["preloaded"] is True and fields["network_policy"] == args.policy, fields
            assert (fields["remote_images_loaded"] == 1
                    and fields["remote_images_pending"] == 0), fields
            for artifact in envelope["artifacts"]:
                with blobs.open_output(job.job_id, artifact["path"]) as f:
                    data = f.read()
                assert hashlib.sha256(data).hexdigest() == artifact["sha256"]
                (output / artifact["path"]).write_bytes(data)
            (output / "metadata.json").write_text(json.dumps(envelope, indent=2))
            public = final.to_public_dict()
            (output / "job.json").write_text(json.dumps(public, indent=2, default=str))
            print(json.dumps({
                "job_status": final.status.value, "runtime": final.worker_runtime,
                "tier": final.worker_tier, "elapsed_s": time.monotonic() - started,
                "warm_route": {"uplink": route.uplink, "exit": route.exit},
                "capture": fields,
            }), flush=True)
        finally:
            assert pool.stop(stop_timeout_s=30) == 0, "pool did not fully stop"
            runtime.invalidate_base()
    return 0


if __name__ == "__main__":
    sys.exit(main())
