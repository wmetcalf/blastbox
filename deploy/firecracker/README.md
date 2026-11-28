# Firecracker worker rootfs

A minimal ext4 rootfs that boots inside a blastbox Firecracker microVM and runs
the guest warm agent: it warms an engine, signals **READY** to the host over
AF_VSOCK (which `host.runtime.firecracker.VsockReadySignal` listens for), then
blocks until the host reaps the slot.

## Build

Needs Docker + e2fsprogs (`mke2fs -d`) + coreutils. No root, no mount.

```sh
# ENGINE: probe (hash→text, default) | pdf (poppler PDF→PNGs)
ENGINE=probe deploy/firecracker/build-rootfs.sh /path/to/rootfs.ext4
ENGINE=pdf   deploy/firecracker/build-rootfs.sh /path/to/rootfs-pdf.ext4   # ROOTFS_MIB=1024 default
```

The export is stamped (`/opt/blastbox/rootfs-stamp.json`) so the warm tiers can check
the guest against their host; that needs `BLASTBOX_PY` (default `python3`) to import a
blastbox with the `rootfs_stamp` CLI, or the script warns and ships it unstamped. See
`docs/WARM-ROOTFS.md`.

The engine is baked in at build time (`BLASTBOX_FC_ENGINE`), so a rootfs is
engine-specific — build one per engine. Example engines live in `engines.py`;
real adopters bake their own (ClippyShot's LibreOffice, etc.).

## Boot it

```sh
export BLASTBOX_FC_BIN=/opt/kata/bin/firecracker
export BLASTBOX_FC_KERNEL=/path/to/vmlinux          # needs virtio-blk + virtio-vsock
export BLASTBOX_FC_ROOTFS=/path/to/rootfs.ext4
# Keep BLASTBOX_FC_SCRATCH SHORT (default /tmp/blastbox-fc-slots): the vsock
# UDS lives under it and AF_UNIX paths cap at ~108 bytes — a long scratch root
# silently breaks vsock (FC's control plane AND the readiness signal).
pytest tests/host/runtime/test_firecracker.py::TestFirecrackerLiveBoot::test_live_is_ready_after_warmup
```

## Pieces

| file              | role |
|-------------------|------|
| `Dockerfile.worker` | python-slim + blastbox core (pydantic) + agent + init |
| `init`              | PID 1: mounts /proc,/sys,/dev,/dev/vdb → execs the agent |
| `run_guest.py`      | `ProbeEngine` warmup → `run_fc_guest` (vsock READY) → block |
| `build-rootfs.sh`   | docker export → `mke2fs -d` (no mount/root) |

The job round-trip (GO + input + DONE over vsock, output on `/dev/vdb`) is the
documented follow-on; it reuses this same vsock channel and the slot the agent
already holds.

### Restored guest wall clocks

The host includes its current UTC epoch in the vsock job header. Before reading
input bytes, the guest corrects its realtime clock; monotonic job deadlines are
unchanged. This prevents old snapshots from producing stale report timestamps,
false future-document-date indicators, or TLS clock errors.

The guest init starts `/opt/blastbox/sync_clock.py` as a one-shot service. Its Unix
socket is owned by the worker UID with mode 0600. It accepts one bounded binary
timestamp, sets only CLOCK_REALTIME, acknowledges, removes its socket, and exits.
The engine remains non-root; no setuid program or process capability is added.
`run_guest.py` runs over any installed blastbox: an image whose blastbox predates this
change (e.g. a pinned PyPI wheel) keeps the old idle self-retire and has no clock
correction. A missing/failed clock service refuses a skewed-clock job before engine
execution. Older hosts omit the timestamp, so mixed-version deployments cannot claim
clock correction until both host and guest have been upgraded.

The rootfs stamp records `clock-sync` only for an image whose `/init` is byte-identical to a
blastbox init (its sha256 is in `KNOWN_CLOCK_INITS`, `src/blastbox/host/rootfs_stamp.py`) and
that ships `/opt/blastbox/sync_clock.py`; preflight FAILs a warm image missing either file. A
custom or hand-edited init is not judged: preflight WARNs. **Editing this `init` means adding its
digest to `KNOWN_CLOCK_INITS`** (a test fails until you do); keep old digests while images built
from them may still be deployed.

**Engine prerequisite (D3, decided fail-closed).** An engine image that ships its own `/init`
must start `/opt/blastbox/sync_clock.py` from it as root before the privilege drop, and COPY the
file. Otherwise, once its blastbox wheel includes this release, every warm restore skewed by more
than 1 s is refused (fail-closed). Vendoring `deploy/firecracker/init` byte-identical (its digest
is in `KNOWN_CLOCK_INITS`) is what makes preflight PASS. Owner actions:
- **pdf-titan-arum** (a warm snapshot tier), before bumping `blastbox==0.1.17`
  (`Dockerfile.titanarum-cold-worker`, `-host`) past this release: re-vendor
  `deploy/firecracker/init` byte-identical and vendor `sync_clock.py`; add
  `COPY deploy/firecracker/sync_clock.py /opt/blastbox/sync_clock.py` to `Dockerfile.titanarum`;
  re-vendor `build-rootfs.sh` so the rootfs is stamped (preflight PASS, not WARN). No iproute2:
  the engine is `network = ["none"]`.
- **Loadout recovery FC images** (`deploy/recovery/cpu/Dockerfile.fc`), when Loadout's blastbox
  checkout moves past this release: add
  `COPY blastbox/deploy/firecracker/sync_clock.py /opt/blastbox/sync_clock.py` and list it in
  `requires` in `blastbox-images.toml`. Its `sed` on `/init` makes the digest unknown (preflight
  WARNs); a `/usr/local/bin/python3` wrapper, as in `Dockerfile.redtusk`, keeps `/init`
  byte-identical.
- ClippyShot, RedTusk and the mail engines already ship `sync_clock.py`.
