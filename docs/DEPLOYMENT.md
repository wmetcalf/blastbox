# Deployment guide

How to choose a deployment shape, which knobs each needs, and the per-tier capability
constraints. For the full knob list see **[CONFIGURATION.md](CONFIGURATION.md)**.
To prepare a host for the tier you pick (KVM, runsc, AppArmor/userns, clock, CPU flags, scratch)
see **[HOST-PREP.md](HOST-PREP.md)** and run `blastbox preflight`.

## The two axes

A blastbox deployment is **an outer runtime × an inner sandbox**, optionally **warm**:

```
OUTER runtime (host isolation)          INNER sandbox (in-worker, wraps the engine's subprocesses)
  runc        OCI container only          nsjail     namespaces + KAFEL seccomp + rlimits  (needs userns)
  runsc       gVisor userspace kernel      bwrap      user-namespace mounts, no seccomp     (needs userns)
  firecracker hardware KVM microVM         nono       Landlock fs+net, NO userns            (composes anywhere Landlock exists)
                                           container  trust the enclosing OCI boundary      (the default inside runsc/FC)
```

The outer runtime is the real isolation boundary; the inner sandbox is defense-in-depth.
**Inside `runsc`/`firecracker` the inner sandbox is `container`** — nesting namespaces is
redundant, and (for nono) Landlock isn't even available under runsc (below).

## Tier-capability matrix

| Tier | Host isolation | Inner sandbox | Landlock (nono) usable? | Warm path |
|---|---|---|---|---|
| **runc** (cold) | container only (weak) | nsjail / bwrap / nono / container | ✅ host kernel (ABI v4) | — |
| **runsc** (cold) | gVisor Sentry (strong) | container | ❌ **Sentry returns ENOSYS** | — |
| **gVisor C/R** (warm) | gVisor Sentry | container | ❌ ENOSYS | runsc checkpoint/restore |
| **firecracker** (warm/cold) | hardware KVM microVM (strongest) | container (+ nono in-guest) | ✅ guest kernel ships `landlock_*` | FC mem snapshot (warm-UNO) |
| **libvirt VM** (warm/cold) | full KVM guest OS per job | the guest OS itself (N/A) | N/A (full guest) | libvirt warm pool (golden overlay; snapshot-revert recycle) |

> The **libvirt VM tier** is for engines whose analysis *is* a full OS (e.g. validating Windows
> code signatures inside real Windows) — not an in-process sandbox model. It's a **library primitive**
> (`vm_compose` + `VmJobDispatcher`), wired by the consuming app, **not** selected by
> `BLASTBOX_POOL_RUNTIME`. See *Which tier* and CONFIGURATION's *Runtime: libvirt VM*.

> **The Landlock footgun.** nono needs the `landlock_*` syscalls. The **gVisor Sentry does
> not implement them** (verified: `landlock_create_ruleset` → ENOSYS) — so the inner-nono
> layer **cannot** run under runsc/gVisor and `select_sandbox` / `build_worker_docker_run_argv`
> **fail-fast or skip+warn** there. nono-nesting belongs on **runc** (its main value — the one
> tier with a weak outer boundary) and **the FC guest**. gVisor relies on its Sentry, which is
> itself a syscall sandbox, so nono adds nothing there — they're *substitutes, not layers*.

> **Network-endpoint tiers are a different axis.** `static` (other hardware), `aws-ec2` /
> `aws-lambda-microvm` (cloud), and `cascade` (local + overflow) decide **where the worker runs**, not
> how it's isolated — each remote worker runs the same hardened worker image and provides its own
> boundary (typically runsc). The host drives them over the generic HTTP+tar transport (`remote_http`,
> the same sealed-envelope contract as a local sandbox). See *Which tier* below + deployment shape 3.

## Which tier do I want?

- **Bare-metal host, no KVM, no gVisor** → `runc` + an inner namespace sandbox. Prefer
  **`nsjail`** (full seccomp); use **`nono`** where unprivileged user namespaces are
  disabled (`nsjail`/`bwrap` can't run) — Landlock needs no userns.
  - **Ubuntu 24.04+ userns gate:** `kernel.apparmor_restrict_unprivileged_userns=1` blocks the
    user namespaces `nsjail`/`bwrap` need. Load the **scoped per-binary** AppArmor profiles
    (`deploy/apparmor/blastbox-{bwrap,nsjail}` — they grant `userns` to *only* those two binaries,
    leaving the host-wide restriction in force; see `deploy/apparmor/README.md`). Do **not** use
    `sysctl …unprivileged_userns=0` — that lowers the control host-wide.
  - **The CHILD profile is a separate thing, and it now gates selection.** The two profiles
    above let the sandbox *binaries* create a userns; `blastbox-sandbox` is the profile applied
    to the detonated child. Without it loaded, `nsjail` and `bwrap` both report
    `apparmor_missing` and are **skipped** by `select_sandbox` — nsjail included, which used to
    be silently exempt because it gated the reason on a flag nsjail never had (#160). So load
    it with the others:

    ```sh
    sudo cp deploy/apparmor/blastbox-sandbox /etc/apparmor.d/
    sudo apparmor_parser -r -W /etc/apparmor.d/blastbox-sandbox
    grep '^blastbox-sandbox ' /sys/kernel/security/apparmor/profiles   # name AND mode
    ```

    It is shipped in this repo (it was not, before #160, which is what made the requirement
    unsatisfiable). Read `deploy/apparmor/README.md` before adapting it: attaching a profile is
    also what makes nsjail pass `--proc_rw`, and the profile's deny rules are the mitigation for
    the `/proc` surface that opens. The alternative is accepting the gap knowingly with
    `BLASTBOX_WARN_ON_INSECURE=1`; the "no sandbox backend available" message names both.

    Dispatcher-launched workers under `runsc` carry that variable already (both launchers —
    `host/runtime/docker.py` and the warm/snapshot tier), so this bites bare-metal and
    directly-invoked workers first.
- **Host with gVisor** → `runsc` (the secure default; `runc` is fail-closed-refused unless
  `BLASTBOX_ALLOW_RUNC=1`). Inner sandbox = `container`.
- **Host with KVM** → `firecracker` — the strongest boundary (hardware VM, no guest NIC).
  Add the **warm-UNO snapshot** tier for LibreOffice to hide the ~750 ms soffice boot.
- **Throughput-sensitive** → a **warm pool** (FC snapshot or gVisor C/R), sized so
  `BLASTBOX_DISPATCH_CONCURRENCY == BLASTBOX_POOL_WARM_SIZE`.
- **Other physical machines you already own** → `static` — point the pool at a fixed fleet of
  always-on boxes each running `python -m blastbox.worker.http_agent` (`BLASTBOX_STATIC_WORKERS`).
  Spawn claims a free box, reap returns it — nothing boots/terminates; each box provides its own
  isolation (run the worker image under runsc there).
- **Cloud burst** → `aws-ec2` (throwaway EC2 per job) or `aws-lambda-microvm` (Lambda MicroVM + JWE) —
  disposable, one job then terminate; fail-closed on creds/entitlement (`BLASTBOX_EC2_*` / `BLASTBOX_LAMBDA_*`).
  Add the **warm** cloud tiers — `aws-lambda-snapstart` (per-microvm suspend/resume) or
  `aws-ec2-hibernate` (`stop --hibernate`/`start`) — to keep pre-warmed slots parked between jobs.
- **X primary + burst to Y elsewhere** → `cascade` — an ordered `BLASTBOX_POOL_TIERS` list, e.g.
  `static:8,aws-ec2:16`: fills the primary first, overflows to the next tier. **All tiers must share a
  dispatch style** (all network-endpoint `static`/`aws-*`, or all file-handshake `gvisor`/`firecracker`
  — a mix fails fast at startup). Set `BLASTBOX_POOL_WARM_SIZE`=the primary's capacity, `_CEILING`=the sum.
- **The analysis *is* a full OS** (Windows code-sign validation, an engine that needs a real
  desktop) → the **libvirt/KVM VM tier**: a whole disposable guest per job. Library-wired via a
  `VmWorkerSpec` (`vm_compose`), not `BLASTBOX_POOL_RUNTIME`. **Pin worker IPs** with
  `worker_ip_pool` (assign-enforce) so a root-compromised guest can't re-IP around the egress
  rooter — see *Egress enforcement on the VM tier* below.

Defense-in-depth on the weak tier: enable **`BLASTBOX_WORKER_NONO_WRAP=1`** on the **runc**
cold path to Landlock-confine the whole worker (write-confinement + network block) on top of
the container. It is a no-op/skip under runsc.

## Security defaults (don't have to be configured)

- Disposable worker per job: `--network=none --cap-drop=ALL --no-new-privileges --read-only`;
  input deleted after conversion; output re-sealed from disk (worker hashes never trusted).
- **runsc is required by default, fail-closed.** No secure runtime + no `BLASTBOX_ALLOW_RUNC`
  ⇒ the dispatcher refuses the job early (`InsecureRuntimeRefused`).
- Per-engine param **allowlist** is default-deny — set `BLASTBOX_ENGINE_<NAME>_PARAM_KEYS` on
  every tier that runs the engine (cold dispatcher **and** every warm sidecar).

### Egress enforcement on the VM tier

A container/microVM worker has **no `CAP_NET_ADMIN`** and a host-managed netns/veth, so it
*cannot* re-IP itself — its egress rooter keys safely on the worker's address. A **full libvirt
VM worker is root in its own guest**, so it *can*. Two layers close that:

- **Assign+enforce IP** (`worker_ip_pool`): blastbox reserves a deterministic MAC+IP per worker and
  pins it with a libvirt `clean-traffic` nwfilter (`CTRL_IP_LEARNING=none` + `IP=`). The guest can
  set whatever address it likes internally; the host **drops spoofed source IPs at L2**, so the
  `LibvirtEgress` per-IP `iptables` chain (`BBVM_<ip>`) stays authoritative. This is the
  **recommended** mode for any VM worker with egress.
- **DHCP-learning** (`worker_ip_pool=""`, the zero-config default) learns the worker's IP from its
  DHCP lease and restricts `DHCPSERVER` to the trusted bridge. It's convenient but the learned pin
  **lapses with the lease** on a long-idle warm worker — so it's not snapshot-robust. Prefer
  assign-enforce when egress is enabled.

> **toolz3 gotcha:** with `net.bridge.bridge-nf-call-iptables=0`, bridged traffic bypasses the host
> `FORWARD` chain, so `physdev`-keyed rules silently don't match. The `LibvirtEgress` rooter keys on
> the **source IP** (which assign-enforce makes unspoofable) rather than the bridge port, sidestepping
> that sysctl entirely.

## Deployment shapes

### 1. Single host, one process pair (simplest)

```sh
export BLASTBOX_DATABASE_URL=sqlite:////var/lib/blastbox/jobs.db
export BLASTBOX_ENGINES=clippyshot=clippyshot-worker:latest
blastbox serve --host 127.0.0.1 --port 8000   # ingress
blastbox dispatch                              # launches a hardened runsc worker per job
```
Inner sandbox auto-selects `container` inside the worker image; runsc is required (fail-closed).

### 2. Warm-pool sidecar topology (the production shape)

A **socket-less cold dispatcher** (break-glass / overflow) plus one **warm sidecar per warm
backend**, each `BLASTBOX_DISPATCH_WARM_ONLY=1` so it claim-gates on free warm slots and never
cold-falls-back. The FC sidecar needs only the Firecracker jail helper's socket directory
(`/run/blastbox-fc-jail`, bind-mounted; HOST-PREP.md "Firecracker jail helper" -- jailing is on by
default and the tier refuses to start without the helper), or `/dev/kvm` when it runs unjailed
(`BLASTBOX_FC_JAILER=off`); the gVisor-C/R sidecar needs a scoped
cap set + `seccomp=unconfined` for `runsc` (confined to that single-purpose, socket-less box).
See `deploy/docker/docker-compose.{firecracker,gvisor}.yml` for the exact services. Every
sidecar **must** repeat `BLASTBOX_ENGINE_<NAME>_PARAM_KEYS` and its pool sizing
(`BLASTBOX_DISPATCH_CONCURRENCY == BLASTBOX_POOL_WARM_SIZE`).

To make the cold dispatcher genuinely overflow-only, set `BLASTBOX_CLAIM_UNTARGETED_AFTER_S`
(e.g. `3`) on it. Without it the cold dispatcher and the warm sidecars poll the same queue and
whichever polls first wins an untargeted job -- measured: cold took 2-8 of 16 untargeted jobs
while warm Firecracker slots sat free. See CONFIGURATION.md for its cost (work only cold can take
waits the full delay) and its limits.

**The rootfs a warm tier boots is a separate artifact from your image, and it is the
part that rots.** `docker export` drops image config, so nothing in the image's labels
survives into it. See **[WARM-ROOTFS.md](WARM-ROOTFS.md)** for declaring the image
chain, building it with `blastbox build-images`, and the stamp that makes a
guest/host mismatch fail at pool build instead of as a 300s timeout on every job.
If cold works and warm times out at exactly 300s, start there.

Tier-specific gotchas, captured here so they aren't re-discovered:
- gVisor C/R sidecar: `BLASTBOX_GVISOR_PLATFORM=systrap` (ptrace is too slow — blows the OCR
  deadline); needs `SYS_ADMIN`/`SYS_PTRACE`/`NET_ADMIN` (not `cap_drop=ALL`) + a clean state
  dir on startup; do **not** set `BLASTBOX_WORKER_NONO_WRAP` (Landlock ENOSYS).
- FC sidecar: `BLASTBOX_FC_VCPU=1` (pinned), guest output via virtio-blk ext4 (read by
  `debugfs`), no guest NIC. Landlock *is* available in the guest, so inner-nono works there.

### 3. Network-endpoint workers — other hardware, cloud, or a cascade

Run the worker **off-box** instead of launching a local container per job. Bake
`python -m blastbox.worker.http_agent` (`BLASTBOX_ENGINE=<module:Class>`) + the engine into an image;
the host POSTs each job's input and gets the sealed output tar back over the generic `remote_http`
transport (same sealed-envelope contract as a local sandbox; auth via a shared bearer token or the
Lambda JWE). All wiring is env — no code changes to add/resize/retarget a tier.

```sh
# (a) a fleet of boxes you own — claims a free box, returns it; nothing boots/terminates
BLASTBOX_POOL_RUNTIME=static
BLASTBOX_STATIC_WORKERS=box1:8765,box2:8765,box3:8765     # +BLASTBOX_STATIC_WORKER_TOKEN

# (b) disposable cloud workers (one job -> terminate; fail-closed on creds)
BLASTBOX_POOL_RUNTIME=aws-ec2                             # or aws-lambda-microvm
BLASTBOX_EC2_AMI=ami-...                                  # +BLASTBOX_EC2_* placement

# (c) fixed fleet + overflow to cloud — a single pool (all tiers network-endpoint; can't mix with gvisor/fc)
BLASTBOX_POOL_RUNTIME=cascade
BLASTBOX_POOL_TIERS=static:8,aws-ec2:16                   # your boxes -> AWS
BLASTBOX_POOL_WARM_SIZE=8                                 # keep the 8 static warm
BLASTBOX_POOL_CEILING=24                                  # 8 + 16
BLASTBOX_DISPATCH_CONCURRENCY=24
```

In the cascade the **primary (local) tier is fail-closed**; an overflow tier that isn't available at
startup is logged and **skipped**, so local capacity still comes up if the cloud/remote tier is
misconfigured. Full knob tables: the *Runtime: static / AWS / cascade* sections of CONFIGURATION.md.

**Per-engine profiles.** The tier config above is engine-agnostic; the engine-specific slice
(`BLASTBOX_ENGINE`, param allowlist/reserved keys, egress policy, resource caps, worker env) lives in
ready-to-source examples under `deploy/remote/` — `clippyshot.env.example` and `redtusk.env.example`.
Source one, add a tier slice, done. The only non-config difference between engines is the prebaked
worker image (ClippyShot bakes LibreOffice+PDFium; RedTusk bakes JDK+the Tika jar). Both are
live-proven on the `aws-ec2` disposable tier.

### 3a. macOS workers (Apple frameworks: Vision, the Neural Engine, PDFKit, …)

Some engines only make sense on a Mac: they exist *because* they use Apple's own parsers or ML (a
QR decoder that must behave exactly like an iPhone, for example). There's no Docker, gVisor or
Firecracker per job on macOS, and macOS VMs don't get the Neural Engine. So the Mac runs the generic
`http_agent`, and each job's engine subprocess runs in a **per-run Seatbelt sandbox**:

```
dispatcher ──remote_http──▶ Mac: http_agent ──▶ engine.detonate() ──▶ select_sandbox()
                                                                      ├─ seatbelt   (default)
                                                                      └─ appsandbox (opt-in)
```

Nothing new on the host side. A Mac is a `static` (or `cascade`) worker like any other box. A
Mac-only deployment points its own dispatcher at a local agent:

```sh
# on the Mac
BLASTBOX_ENGINE=william_tells.blastbox_engine:WilliamTellsEngine \
BLASTBOX_WORKER_AGENT_TOKEN=... python -m blastbox.worker.http_agent       # :8765

# Mac-only: dispatcher on the same Mac            # or a Linux dispatcher on the LAN
BLASTBOX_POOL_RUNTIME=static                       BLASTBOX_POOL_RUNTIME=static
BLASTBOX_STATIC_WORKERS=127.0.0.1:8765             BLASTBOX_STATIC_WORKERS=mac1:8765,mac2:8765
BLASTBOX_STATIC_WORKER_TOKEN=...                   BLASTBOX_STATIC_WORKER_TOKEN=...
```

`BLASTBOX_STATIC_WORKER_TOKEN` is the dispatcher's side of the agent's
`BLASTBOX_WORKER_AGENT_TOKEN`: the **same value**. With a token set, the agent answers even
`/healthz` only to an authenticated caller, so a dispatcher without it gets 401 from every
startup probe and refuses the fleet.

`deploy/macos/` has launchd agents for all three processes: `io.blastbox.worker-agent` on every
Mac, plus `io.blastbox.ingress` and `io.blastbox.dispatcher` for a Mac-only deployment. They are
per-user agents, not LaunchDaemons: App Sandbox (the `appsandbox` backend) only initializes in a
per-user launchd domain (`gui/<uid>` or, with no GUI login, `user/<uid>` with
`LimitLoadToSessionType` `Background`); from the system domain `secinitd` refuses to register the
sandboxed process. The worker-agent plist's header has the headless commands. The last
two source **one** env file, so `serve` and `dispatch` can't disagree on the queue, the job root or
an engine's `PARAM_KEYS`. A `static` dispatcher refuses to start until an agent answers `/healthz`,
and the agent's `/healthz` waits on its engine's self-test (`warmup()`), so the dispatcher plist
restarts on a throttle until the agent is ready. Measured on a Mac with the William Tells engine (`williamtells`): ingress,
SQLite queue, dispatcher and agent on one host, about 270 ms per image end to end, with signed
attestation. **Per-job isolation lives in the sandbox, not the
agent.** The agent is long-lived and only spools bytes and seals output; every engine subprocess
gets a fresh profile, a fresh scratch `HOME`/`TMPDIR`/cache dir, no network, and only the paths it
was granted.

**What the agent enforces on macOS** (there is no runsc/Firecracker boundary around it):

- `BLASTBOX_SANDBOX` only picks the backend an engine *may* use through `select_sandbox()`; it
  confines nothing on its own. So the agent refuses to start an engine that doesn't declare
  `sandboxed_parsing = True`, and refuses to serve an `ok` result produced without a single
  confined run (500, the job fails). A run counts only when it proves it ran confined: under
  `seatbelt` the target is started through a `/bin/sh` shim that sandbox-exec execs only after
  the profile attached, and the shim writes a per-run nonce into the scratch dir (a profile
  sandbox-exec rejects never gets there); under `appsandbox`, the signed launcher writes the
  nonce into the slot's `io/` once it has checked it is sandboxed, before it execs the target.
  (Slots prepared before this need `blastbox macos prepare` again: manifest version 2.)
  Read-only mounts are staged in the slot's `ro/` dir, which the launcher's entitlement grants
  read-only, so a child can't rewrite or chmod a mounted input or config; only `io/` is
  writable. Slots prepared before `ro/` existed fail signature verification (their
  entitlements no longer match): re-run `blastbox macos prepare`.
  With the warmup gate on, the warmup self-test must itself complete a confined run, or
  `/healthz` stays 503: a self-test that passed by parsing in-process proves nothing about the
  sandbox's grants.
  `select_sandbox()`'s own `/usr/bin/true` probe never counts, so an engine that selects its
  backend mid-job gets no credit before its parser has run. Credit is scoped to the job: a run
  counts only if it starts and finishes during that detonation, in its context. A run on a
  thread the engine starts without that context (a plain `Thread` or executor), a detector's
  run, or one left over from an earlier job counts for nothing, so an engine that sandboxes on
  its own threads must wrap the callable in `blastbox.worker.sandbox.base.in_this_context`. `BLASTBOX_WORKER_AGENT_ALLOW_UNSANDBOXED_ENGINE=1` is the explicit escape hatch.
- The engine's optional `detect()` isn't called in the agent (it would parse the input outside
  any sandbox) unless the engine declares `sandboxed_detect = True`.
- A failed `warmup()` (where an engine runs its known-positive self-test), or an engine with no
  `warmup()` at all, makes `/healthz` answer 503, so the static pool skips that Mac. A failed
  warmup is retried in the background (30 s, doubling to 5 min, never during a job) and `/healthz`
  turns 200 once it passes; launchd's `KeepAlive` wouldn't restart a process that is still up. A warmup
  (first or retry) that never returns retires the agent at the detonation hard deadline
  (`BLASTBOX_WORKER_AGENT_HARD_TIMEOUT_S`), so launchd restarts it. `BLASTBOX_WORKER_AGENT_REQUIRE_WARMUP=0/1` overrides
  the default (on for macOS, off elsewhere).
- Each run's limits: an rlimit launcher sets `FSIZE`/`NOFILE`/`CPU`/`CORE` and a per-run
  `NPROC` allowance (no `preexec_fn` in the threaded agent); a watchdog caps the summed RSS of
  the run's whole process family and the bytes/entries in its writable dirs (`tmpfs_bytes`) --
  a writable dir it can't read (a child `chmod 000`'d it) counts as over budget, not empty;
  captured output is capped per stream; and every process the run started is killed when it
  ends, including one that outlived a normal exit or left its process group.
- Processes are also found by their sandbox, not only their ancestry: a child can fork,
  `setsid()` and let the leader (or a short-lived intermediate) exit between two watchdog
  samples. Every sample, and a sweep after each run, also take in every process of the
  agent's uid that is sandboxed and either has the slot's container (`appsandbox`, exact:
  the kernel reports it per process) or started during the run and may write the run's private
  scratch dir (`seatbelt`, which only that run's profile grants). Sandboxes are inherited and
  can't be dropped, so an escapee stays matchable. Residual risk: the `seatbelt` match is a
  heuristic (start time + `sandbox_check`), so a same-uid sandboxed process that started during
  the run and whose own profile can write the worker's temp dir would be killed too; the
  `appsandbox` container match is exact. Such processes are metered and killed during the run;
  a sweep that can't empty the set fails the run.
- An env entry with a NUL, an `=` in its key, or an empty key is refused up front (`execve`
  would fail on it after the launcher started). `DYLD_*` / `LD_*` keys in a request env are dropped, and the request env is handed to the
  target only by the rlimit launcher's `execve`; the launcher interpreter itself (which runs
  before any sandbox) gets just `PATH`.
- App Sandbox containers are keyed by bundle id, so two `appsandbox` roots prepared with the same
  `--bundle-prefix` would share them; a per-user lock per bundle id
  (`~/Library/Caches/blastbox/appsandbox-locks/`) is held for each run and its wipes.
- `~/Library/Caches/blastbox/` is per-user state every native worker of the user shares (agents,
  `macos doctor`, CLI runs): the path-claim registry, the shared `RLIMIT_NPROC` ceiling
  (`nproc/`), the registry of prepared `appsandbox` roots (`roots/`, which every worker refuses
  to mount, seed from or capture over), and the copy-back journal (`copyback-journal/`). An
  `appsandbox` directory copy-back is journalled phase by phase, so a worker killed mid-swap
  leaves the host directory recoverable: the next agent start (or the next run that mounts it)
  puts it back fully old or fully new. A journal marked `broken` (a swap whose own undo also
  failed) is never resolved automatically: runs mounting that directory are refused until it is
  repaired by hand and the journal file removed.
- A `seatbelt` run's scratch dir gets the same unlock-and-verify wipe; if it can't be removed
  the run fails. An `appsandbox` slot whose `io/` or container can't be proven empty after a
  run (including a root the child locked or `chmod 000`'d), whose container was swapped for a
  symlink, or whose processes can't all be killed is retired until
  `blastbox macos prepare` is re-run. A seeded run on a never-launched slot primes the
  container with a no-op launch first, so the seed always applies (or the run fails).
- `blastbox macos prepare` can run beside a live agent: it takes every slot's lock first
  (waiting up to `BLASTBOX_APPSANDBOX_PREPARE_WAIT_S`, default 60 s, for a run in progress,
  else refusing) and writes a new manifest generation. The running agent then refuses every
  `appsandbox` run until it is restarted, so no job launches under re-signed slots (another
  bundle id, other grants) that it didn't load and verify. Restart the agent after a prepare.
  Before touching any slot, prepare replaces the manifest with a "preparing" marker: a
  prepare that fails part-way (say `codesign` on a later slot) leaves every agent -- live or
  newly started -- refusing App Sandbox until a prepare completes.
  Before anything changes, prepare also sweeps EVERY existing slot (not only retired ones)
  under each bundle id it may have carried -- the current manifest's, the signed bundle's, and
  its new one -- and empties it, refusing if any can't be proven empty. A process left by an
  agent that was SIGKILLed mid-run (no retirement marker) is so swept before a new prefix or a
  shrink would leave its container unmatched by any future sweep.
- A `seatbelt` run can't unlink or rename the roots of its writable mounts or its scratch
  dir (nor a directory between a mount root and an outer writable mount); everything beneath
  a directory root stays writable. A scratch dir that is nonetheless gone or replaced after
  the run is never captured into `capture_home`.
- When the agent's hard deadline retires it (`os._exit`), it first kills and sweeps the
  `seatbelt`/`appsandbox` runs in flight (bounded, 15 s): their processes run in their own
  sessions, which launchd's process-group cleanup of the agent job doesn't reach. A crash
  that skips this (SIGKILL of the agent) leaves `appsandbox` slots to the next start's
  pre-run sweep and wipe; a `seatbelt` escapee from such a crash has no slot to be swept
  from, so run the agent under a dedicated user and let launchd restart it in place.

**The agent can be native.** The dispatcher only sees the protocol: `GET /healthz`, and
`POST /detonate` answered with a tar holding a `metadata.json` that passes the host trust gate.
Any process that serves it is a `static` worker. William Tells ships `wtqrk-worker`, a Swift agent
that runs each image in a fresh process the kernel App-Sandboxes at exec (no `sandbox-exec`, no
Python), and its tests run the agent's output through `validate_worker_output`. That's the shape
for an engine that is itself native code; the backends below are for Python engines.

**Which macOS backend?**

| | `seatbelt` (default) | `appsandbox` |
|---|---|---|
| Profile | per-run, deny-default, built from the request | Apple's application profile (+ per-slot path exceptions) |
| Mach services / drivers | only what `accelerators` asks for | whatever App Sandbox allows apps (much broader) |
| Applied by | `sandbox-exec` (deprecated CLI, same kernel mechanism) | the kernel at launch, from the launcher's signature |
| Setup | none | `blastbox macos prepare --slots N --ro <engine dirs>` |
| Paths | real (identity mounts) | mounts staged into the slot (APFS clone) and copied back |
| Cost | free | free (ad-hoc signing, no Apple Developer account) |

Run `blastbox macos doctor -- <engine self-test>` after install and after every macOS update. If a
Neural Engine or GPU grant goes missing, an engine like Vision usually doesn't crash; it just
returns **no result**. Only a known-positive self-test catches that.

**macOS workers: no egress (by design, for now).** A Mac worker serves only sealed jobs. On
Linux, "egress granted" means the inner sandbox shares a netns that netd (the egress rooter)
already steers through fakenet / tor / a VPN; macOS has no such rooter, so letting `seatbelt` or
`appsandbox` open the network would be direct egress from the Mac's own LAN. Both keep the network
denied, and the agent now refuses an egress job outright instead of running it degraded: its
`/healthz` advertises `"egress": false`, `POST /detonate` with `BLASTBOX_NET_EGRESS=1` in effect
answers **422 `egress_unavailable`** before the engine sees a byte, and the dispatcher fails that
job with a reason that names the fix (and releases the worker clean). A `static` pool whose
engine's net policy grants egress only claims workers that advertise it, and refuses to start if
none of its workers can (`BLASTBOX_WORKER_AGENT_EGRESS=1` on a Mac stops the agent at startup).
macOS VMs were considered and rejected as the way round this: a guest gets no Neural Engine (the
reason these engines run on a Mac at all), the macOS licence caps a host at two VMs, and they are
slow. Supporting egress later would take: a sandbox profile that allows exactly one loopback port
(a local proxy) and nothing else, and an agent-side proxy on that port that forwards over the
worker-link (3b) to the egress forwarder on the host, so the Mac never egresses itself and the exit
stays the same audited one Linux workers use.

### 3b. Reaching workers behind NAT (worker-link)

A `static` worker is dialled by the dispatcher (`https://<host>:8765`). A worker on a home LAN,
behind carrier NAT or behind a one-way firewall cannot be dialled at all. `blastbox worker-link`
turns the direction round at the transport layer: the **worker** dials the dispatcher host over
WireGuard (`PersistentKeepalive = 25` holds its NAT mapping open), and the dispatcher then reaches
the worker's unchanged `http_agent` (mTLS as before) at its overlay address.

```
dispatcher host (wtwg0 10.78.0.1, udp/51822)  ◀── WireGuard, dialled BY the worker ──  worker (wtwg0 10.78.0.5)
dispatcher ── https://10.78.0.5:8765 (mTLS) ───────────────────────────────────────▶  http_agent
```

It is **separate from the egress overlay** (`bbwg0`, 10.77.0.0/24, udp/51821) by construction:
own interface (`wtwg0`), own overlay (10.78.0.0/24), own port (51822), own env file
(`/etc/blastbox/worker-link.env`), own nftables table (`inet blastbox_worker_link`). Egress carries
sample traffic toward an exit; worker-link carries only dispatcher → agent control traffic, and a
worker may only **answer** on it. `egress teardown` never touches worker-link and vice versa; both
can run on one host, and a Linux worker can be on both.

Bring-up (each private key is generated where it is used and never travels; everything carried
between machines is public):

```sh
# 1. dispatcher host, once. --endpoint is what workers dial (this host's PUBLIC address).
#    Needs wireguard-tools + nftables, and the dispatcher's CA (`blastbox pki init`).
sudo blastbox worker-link init --endpoint gw.example.org [--dispatcher-source 172.18.0.0/16]
sudo blastbox worker-link list                       # ... prints the next free address

# 2. worker (Linux or macOS): keys + a CSR for that address. Prints ONLY the public key + CSR.
sudo blastbox worker-link keygen --ip 10.78.0.5

# 3. dispatcher host: register the worker and sign its CSR (its SAN must be exactly that
#    address). Prints a join bundle (public material only) and the static-pool line.
sudo blastbox worker-link add mac1 --public-key <key from 2> --csr mac1.csr --out mac1.json

# 4. worker: install the bundle, bring the link up (firewall first), print the agent env.
sudo blastbox worker-link join --bundle mac1.json --agent-user <the agent's user>

# 5. dispatcher: add the worker; verify from both ends (exit 0 only when IN FORCE)
BLASTBOX_STATIC_WORKERS=https://10.78.0.5:8765   # + BLASTBOX_DISPATCH_TLS_CA/_CERT/_KEY
sudo blastbox worker-link status                 # per-worker handshake age, firewall read back
```

`join` prints the agent environment to use — `BLASTBOX_WORKER_AGENT_BIND=<overlay ip>`,
`BLASTBOX_WORKER_AGENT_ALLOW_CIDRS=<host overlay ip>/32`, and `_TLS_CERT`/`_TLS_KEY`/`_CLIENT_CA`
pointing at the files it installed under `/etc/blastbox/worker-link/`. The agent binds the overlay
address, so it needs the link up before it starts (launchd/systemd restart it until it is). The
certificate is SAN-pinned to the overlay address because the dispatcher verifies the hostname it
dialled; renewal is `add` again for the same name with a fresh CSR (`--days`, default 30), then
`join` the new bundle and **restart the agent** (it loads its certificate once at startup): the
address and tunnel are kept, the certificate and the recorded expiry (`list`, `status`) change.
Changing the host address, or an overlay that would no longer contain a registered worker, is
refused by `init`; a changed endpoint, port or agent port is allowed but every worker must be
re-added and re-joined (`init` says so).
`remove <name>` takes a worker off the live interface; `teardown` removes the host end (interface
down first, then its firewall), keeping registrations and keys so a later `init` restores them.

**Firewall.** Host (`inet blastbox_worker_link`): on `wtwg0` only the host may open
`tcp/<agent port>` to a worker; a worker can open nothing toward the host, toward another worker,
or through the host; the overlay address is reachable only over the link (Linux accepts a packet
for a local address on any interface, so a job container on the host, or a packet arriving over the
egress overlay, would otherwise reach it). Worker (Linux `inet blastbox_worker_link_peer`, macOS a
pf anchor under `com.apple/`): only the host's /32 may open the agent port; nothing is routed into
or out of the link. Every base chain is `policy accept` and matches only the link interface, so it
changes no verdict for docker or egress traffic — and nftables needs **every** base chain on a hook
to accept, so it can't override docker's own `FORWARD` drop either. Each side loads its ruleset,
reads it back from the kernel (every rendered drop present, no rule added), and only then brings
the interface up. A oneshot unit reloads it before `wg-quick@wtwg0` at boot and the link
**Requires** it (a ruleset that fails to load, or a missing file, keeps the link down); it is
`PartOf=nftables.service`, so a restart of nftables (whose stock config flushes every table)
puts it back; and a timer re-asserts it every minute (an atomic `nft -f`), stopping the link if
that fails — the answer to a firewalld/ufw reload or a hand-run flush. If those units cannot be
installed and enabled, `init`/`join` refuse to bring the link up. `status` reports the ruleset
the kernel holds, not the file.

**A dispatcher in docker** reaches workers by being forwarded out of its bridge into `wtwg0`.
Pass that network's CIDR as `--dispatcher-source` (repeatable): only those sources may open the
agent port through the host, and they are **MASQUERADEd to the host's overlay address** — the
worker routes and allows only that /32, so an un-NATed container source would handshake and never
get a reply. (Docker's own MASQUERADE for a non-`--internal` network usually does this already;
the rule makes it independent of docker's configuration. An `--internal` network has no route out
at all, so the dispatcher must not be on one.) A dispatcher running on the host needs no source.

**Linux workers that also run egress.** A job's netns is routed by the node: toward the host's
overlay address it is FORWARDED (dropped: nothing is forwarded into the link), and toward the
worker's own overlay address it arrives on a docker bridge, not the link (dropped). The overlay must
be RFC 1918, so the leak guard's `block_internal` (which drops 10/8, 172.16/12, 192.168/16) covers
it too. In egress **global** mode the only policy rules select the forwarder's own source address
and the egress peer runs `Table = off`, so the worker's own UDP to the host endpoint is never
captured into `bbwg0`; `join` still asks the kernel (`ip route get <endpoint>`) and refuses if the
endpoint would be reached through `bbwg0` or the link itself.

**macOS workers.** The link runs as a root LaunchDaemon (`io.blastbox.worker-link.wtwg0`) that
runs a root-owned watchdog script every 30 s; it only re-ups the tunnel when it is down and
re-asserts the pf anchor for the current utun and rules (enabling pf, which macOS boots with
off). It takes the link DOWN if pf cannot be enabled, refuses a ruleset, or the main ruleset no
longer evaluates `anchor "com.apple/*"` (a VPN or kill-switch app that loads its own) — rules pf
does not evaluate are text, not enforcement. A re-join with a changed config takes the live
tunnel down so the watchdog brings it back with the new one. The script, its plist and every
directory above them must be root-owned and not group/world-writable, or `join` refuses. Two details were each found the
hard way and have regression tests: the daemon must set **`AbandonProcessGroup`** (`wg-quick up`
leaves `wireguard-go` in the watchdog's process group, which launchd otherwise kills when the
watchdog exits), and "is it up?" must be asked of the **real `utunN`** recorded in
`/var/run/wireguard/wtwg0.name` — `wg show wtwg0` cannot work on macOS. The watchdog is a shell
script, not Python, because it runs as root and must not execute a user-writable virtualenv; it
does run Homebrew's `wg-quick`, which is user-writable — the standard trade-off for WireGuard on
macOS, and a reason the worker should be a dedicated machine.

**Windows workers** are out of scope for worker-link: they are libvirt VMs on a Linux host
(see *Runtime: libvirt VM*), so that Linux host is what joins the link.

### 4. Auto-sizing a multi-worker host (node pool autosizer)

Shapes 2 and 3 hand-tune `BLASTBOX_POOL_CEILING`/`WARM_SIZE` per dispatcher. On a host that runs
**several engines and/or several tiers**, the **node pool autosizer** instead sizes every warm pool
from live queue demand under the host's RAM/vCPU budget, so you no longer size each ceiling by hand.
Opt-in, OFF by default; full knob table in [CONFIGURATION.md](CONFIGURATION.md#node-pool-autosizer-opt-in).
Keep a sane `BLASTBOX_POOL_CEILING`/`WARM_SIZE` on each dispatcher as a **fallback**: if the sizer
can't start (shared dir unavailable, incomplete engine inventory, any setup error) the dispatcher
restores its configured static pool rather than running unsized. It is a whole-node protocol, so
**every dispatcher on the host must participate with a consistent config** and share one dir:

```sh
# on EVERY dispatcher on the host (each warm sidecar AND the cold dispatcher):
BLASTBOX_NODE_RESOURCE_MANAGEMENT=1              # enforce the host budget (static weight shares)
# BLASTBOX_NODE_BALANCING=1                      # optional: rebalance the budget live by queue backlog (implies RESOURCE_MANAGEMENT)
BLASTBOX_NODE_ENGINES=clippyshot,redtusk,titanarum
BLASTBOX_NODE_ENGINE_CLIPPYSHOT_RAM_MIB=2048     # per-slot footprint, per engine
BLASTBOX_NODE_SHARE_DIR=/var/lib/blastbox/node   # bind-mount this into every engine stack on the host
BLASTBOX_DISPATCH_CONCURRENCY=16                 # per dispatcher; the sizer caps the pool at this
```

The modes this unlocks on one host:

- **Same engine on two tiers** (a firecracker AND a gVisor sidecar for one engine): each is a
  distinct `(engine, tier)` pool that **shares** the host budget — they don't each size to the whole
  node. Untargeted jobs (no pinned `target_tier`) are claimable by either tier, so the sizer counts
  that shared queue **once** across the engine's tiers, not once per tier (no double-provisioning).
- **The cold dispatcher is budgeted too.** The pool-less cold-only dispatcher (the break-glass /
  overflow process from shape 2) publishes a cold-worker reservation and gets a budgeted admission
  gate, so the warm sidecars account for its docker workers instead of handing the whole budget to
  warm slots. The gate always keeps **one** cold permit available (a deliberate liveness floor so an
  egress/warm-miss job never fully starves — a bounded overshoot); beyond that, cold jobs with no
  budget headroom are **deferred** (re-queued with a `claimable_after` timestamp) rather than
  dropped, and become claimable again once capacity frees.
- **An all-local cascade is budgeted as one pool.** A cascade whose tiers are all local
  (`BLASTBOX_POOL_TIERS=firecracker:4,gvisor:8`) is now sized like any warm pool. Declare that
  engine's `BLASTBOX_NODE_ENGINE_<NAME>_RAM_MIB` at the **heavier** tier's footprint — the cascade
  fills tiers in order and one footprint prices the whole ceiling. A cascade with any **off-node**
  tier (`aws-ec2`/`aws-lambda-*`/`static`) is left unmanaged: its off-box slots don't belong in the
  local budget.

Validate the sizing on a real host without touching production containers with
`examples/node_sizer_exercise.py` (fake pools, real `/proc/meminfo` budget; prints a per-check
PASS/FAIL — it uses its own temp dirs, so it never touches your share dir) and
`examples/node_sizer_xnode_demo.py` (cross-host snapshot isolation). The xnode demo takes the share
dir as its **first argument** (default `/tmp/bb-xnode`) — give it a scratch path, never your live
`BLASTBOX_NODE_SHARE_DIR`: it publishes fake demand snapshots it doesn't clean up, which would
pollute a production node view.

## Egress netpolicy + `blastbox-netd` (optional)

Egress is **off by default** (workers run `--network=none`). To let a worker reach the network
under a controlled exit — capture a pcap, route through SOCKS/tor/VPN, or MITM-decrypt TLS — you
declare a **personality** (`BLASTBOX_NETPOLICY_<NAME>`, see CONFIGURATION.md → *Network policy /
egress overlay*) and run the privileged **`blastbox-netd`** helper alongside the dispatcher. netd
is out-of-band from the cap-dropped dispatcher: it watches labeled worker containers and wires
their real exit (netns TUN + tun2socks, a host REDIRECT → tor, a default route to a VPN/NAT or
sslproxy gateway) and seals a host-side pcap into the result envelope. For the **netd-route-wired**
personalities (`socks` / `tor` / `wireguard` / `openvpn` / `inspect`), **without netd running the
worker sits on an internal bridge with no route — fail-closed.** (This is *not* an egress
kill-switch for `direct` / `inetsim`, which attach to their own self-contained `bb-net0` /
`bb-fakenet` bridge, nor for `httpproxy`, whose only exit is the injected `HTTP(S)_PROXY` env
pointing at a proxy sidecar — those don't depend on netd's routing.)

**Prerequisites** (the overlay needs more than just the netd process):
- **Create the bridges with `sudo blastbox egress apply`** — it creates `bb-socks`
  (socks/tor), `bb-vpn` (openvpn/wireguard), `bb-net0` (`direct`) and `bb-fakenet`
  (`inetsim`), and relocates any whose default subnet collides with something already on
  the host (see *Two exit modes* below). Do **not** hand-create these: a hand-pinned
  bridge is adopted as-is, which silently discards that collision avoidance.
  `bb-inspect` is still manual: `docker network create --internal bb-inspect`.
- **Use the `runc` runtime for netd-wired tiers.** netd needs a **host-visible netns** to wire the
  worker, so the dispatcher refuses `tor`/`socks`/`openvpn`/`wireguard`/route-inspected jobs unless
  the runtime is `runc` (gVisor/FC hide the netns). Set `BLASTBOX_ALLOW_RUNC=1` accordingly.
- **Declare `gateway=` in the personality** for `tor`/`openvpn`/`wireguard`/`inspect` (e.g.
  `BLASTBOX_NETPOLICY_TORNET='exit=tor,gateway=<netd-transproxy-gw-ip>'`) so the worker waits for
  netd's route before detonating — the `BLASTBOX_NETD_*` gateway alone isn't enough.
- **Enable capture/decrypt on the dispatcher.** netd only captures a pcap when
  `BLASTBOX_NET_CAPTURE=1` is set on the dispatcher (and TLS decrypt needs `BLASTBOX_NET_DECRYPT=1`);
  both default off.

### Two exit modes: per-host exits and a global overlay

The prerequisites above assume every node runs its own exit sidecars — which means copying VPN
profiles and proxy credentials to every node. `blastbox egress --mode global` is the
alternative: **one** host runs the real exits, every other node reaches them over a WireGuard
overlay and holds no credentials at all.

**The gateway address is identical in both modes.** In `local` mode `172.31.0.10` *is* the
OpenVPN client sidecar; in `global` mode it is a credential-free forwarder
(`deploy/egress-forwarder`) that carries traffic to the central host. Personalities, netd
flags, worker labels and the in-netns routes are byte-identical either way — a node's mode is
only ever *which container sits at that address*. Nothing in Python changes:
`netwire.gateway_route_commands` takes a plain IP.

| | per-host (`--mode local`) | global (`--mode global`) |
|---|---|---|
| credentials | on every node | on the exit host only |
| `172.31.0.10` | the exit sidecar | credential-free forwarder |
| blast radius of a node compromise | a VPN profile / proxy key | a wg transport key |
| exit IP | this node's provider session | shared, central |

This overlay carries SAMPLE traffic to the exits. Reaching workers behind NAT for dispatch is a
different overlay with the opposite trust direction — `blastbox worker-link` (section 3b: `wtwg0`,
10.78.0.0/24, udp/51822, its own nftables table). The two never share an interface, prefix, port,
firewall or unit, and either can be torn down without touching the other.

Bring-up, exit host first (order matters — the forwarder refuses to start until the node-side
source route exists):

```sh
# 1. exit host — already runs the sidecars
sudo blastbox egress gateway                       # prints the EXIT HOST's public key
sudo blastbox egress gateway-exit                  # records the exit role; replayed at boot

# 2. worker node — generates its OWN key and prints it; the private half never travels
sudo blastbox egress peer --peer-ip 10.77.0.3 \
     --gateway-addr <exit host> --gateway-pubkey <exit host public key>

# 3. back on the exit host — enrol the peer with the key step 2 just printed
sudo blastbox pki issue-node --node-id toolz3 --wg-pubkey <the peer's public key> \
     --engine boxjs --tier openvpn --tier wireguard
sudo blastbox egress peer-add --peer-ip 10.77.0.3 --cert /var/lib/blastbox/pki/node-toolz3.crt

# 4. worker node again — bring up the tier
sudo blastbox egress apply --mode global --upstream-gw 10.77.0.1

# 5. prove it — including that killing the overlay removes egress
sudo blastbox egress check
# reads the gateway and interface from /etc/blastbox/egress.env, so it follows a
# subnet reallocation; pass --gateway-ip / --wg-if only to override
sudo scripts/test-egress-leak.sh --mode global
```

**libvirt VM workers get no internet unless they are given it.** The VM tier attaches
workers to `bb-isolated` — a libvirt network with **no `<forward>` element**, which is
libvirt's own idiom for "guests reach each other and the host, nothing forwards to the
physical NIC". Define it once per VM host:

```bash
sudo virsh net-define deploy/libvirt/bb-isolated.xml
sudo virsh net-start bb-isolated
sudo virsh net-autostart bb-isolated
sudo virsh net-dumpxml bb-isolated | grep -c '<forward'    # must print 0
```

Verify against **`net-dumpxml`**, not the file. The shipped XML's comments mention
`<forward>` several times (warning you not to add one), so `grep -c '<forward'` on
`deploy/libvirt/bb-isolated.xml` prints 3 and proves nothing; `net-dumpxml` returns what
libvirt actually parsed, comments stripped. Confirmed on a live host: the file greps 3,
the dump greps 0.

If `net-start` fails with `Unable to create: /var/lib/libvirt/dnsmasq/<bridge>.status`
(`errno=13`), the cause is host ownership, not this definition: `/var/lib/libvirt/dnsmasq`
must be `root:root`. dnsmasq drops to `nobody` and cannot create a new status file in a
directory owned by someone else — and networks defined *before* the ownership changed keep
working, because their status files already exist, so the breakage only ever shows up on
the next new network.

This replaces libvirt's shipped `default` network, which is `<forward mode='nat'/>` and
has working internet. That was the previous default, and combined with `egress_policy`
being optional it meant a VM worker configured with nothing at all detonated malware with
direct NAT egress and no host-side rules — two individually reasonable defaults
conspiring, which is why neither looked wrong.

The default is not the control. `spawn()` reads the network the guest will **actually**
attach to and refuses to boot a worker that has no `egress_policy` onto anything that
forwards — including `route`, which does not translate addresses but still puts the guest
on your LAN — and refuses just as firmly when it cannot read the network definition at
all. A worker that *needs* egress gets it the governed way: a per-worker `egress_policy`
applied to its IP by the rooter, not by being placed on a network that forwards.

**Arming the grants gate on a worker (optional).** `pki issue-node` writes the cert on
the host you ran it on — step 3 above runs on the EXIT HOST — so enabling enforcement on
a worker means copying two files to it and pointing one variable at them:

```bash
# on the exit host
scp /var/lib/blastbox/pki/node-toolz3.crt /var/lib/blastbox/pki/ca.crt toolz3:/var/lib/blastbox/pki/
# ...and the KEY, if this node will claim through the control plane (#178). The local
# grants gate only VERIFIES and needs the cert alone; signing a claim needs the key.
# It is 0600 and must stay that way on the far side.
scp -p /var/lib/blastbox/pki/node-toolz3.key toolz3:/var/lib/blastbox/pki/
# on the worker, in the dispatcher's environment
BLASTBOX_NODE_CERT=/var/lib/blastbox/pki/node-toolz3.crt
```

`ca.crt` is required and is easy to forget: verification needs the CA's **public** half
on the worker (never `ca.key`, which stays on the issuing host). Then
`blastbox pki node-status` on the worker says whether the gate is armed, whether the
certificate verifies, and what it would accept. A node whose certificate does not verify
**refuses all work** — that is revocation working, and it is also what an unnoticed
missing `ca.crt` looks like, so check `node-status` before concluding the fleet is idle.

Note that once the gate is armed, the paragraph below about the worker side looking fine
no longer holds: an expired certificate stops the worker taking any job at all, not just
its egress ones.

**Enforcing grants at the hand-over, not only on the node (#178).** Everything above is
the node checking *itself*: the gate runs on the machine it limits. It is the right control
for a lapsed certificate or an operator mistake, and it is not a control against the node,
because the node executes it.

If the ingress host has a CA (`blastbox pki init`), ingress also serves the routes that move
the decision to the *other* side of the hand-over. **All of these**, because a reverse proxy or
WAF allowlist written from a short list silently breaks some of them:

```
GET  /v1/nodes/challenge             → a short-lived challenge
POST /v1/nodes/session               → cert + signature → a session token (10 min)
POST /v1/nodes/claim                 → the job, or 403            }
GET  /v1/nodes/backlog               → how much granted work waits } all carry the token in
GET  /v1/nodes/jobs/{id}             → read a job this node holds  } X-Blastbox-Node-Session
POST /v1/nodes/jobs/{id}             → report on it                }
GET  /v1/nodes/jobs/{id}/disposition → whose job is this?          }
POST /v1/nodes/heartbeat             → liveness (a claim; never authorisation) }
POST /v1/nodes/renew                 → queue a fresh CSR           }
GET  /v1/nodes/cert                  → this node's current cert    }
GET  /v1/fleet/liveness              → operator fleet view (API key, not a node session)
```

Blocking `/v1/nodes/heartbeat` makes every node read `node_silent`. Claims never stand in for a
heartbeat, so a node with no heartbeat client (today's Python `HttpJobStore` node) also reads
`node_silent`. The alert thresholds are in CONFIGURATION.md under "Node liveness alerts".

`/backlog` and `/disposition` are not optional extras. Without `/backlog` a node's sizer has no
demand signal at all and sits at its floors however deep the queue is; without `/disposition` the
node's only local disk bound stops working and `job_root` grows without bound with untrusted
samples.

A node signs the challenge with the private key beside its `node-*.crt` **once per session**
— signing every request would cost a challenge round trip and a signature per call. The
token names the node and carries **no grants**: what it may do is re-resolved from this
host's certificate store on every request, so removing or narrowing a certificate takes
effect on the next call rather than at token expiry.

The token travels in `X-Blastbox-Node-Session`, **not** `Authorization` — that header is the
API key's, and one header cannot carry both credentials.

The engine check happens before any job moves. Tier and credentials requirements are derived
here from the job's own network personality, never asked of the node: a caller that could
omit `tier` would be choosing its own authorisation check. Because a job's requirements are
only knowable once one is picked, an unentitled job is claimed, refused and **released back
to `QUEUED`** with its claim cleared — the node never receives the record.

**More than one ingress host? Nothing to configure.** The key that signs challenges, sessions
and receipts is recorded on the **job queue** — the one thing every ingress process already
shares — the first time an ingress with a PKI starts; every later one adopts it. Nodes cannot
read it, because nodes have no database credentials. `blastbox claim-key show` prints a
fingerprint (never the key) so two hosts can confirm they agree. To rotate: stop every ingress,
`blastbox claim-key reset --yes`, restart them all — in-flight node sessions (10 min) are
invalidated and nodes re-handshake on their own. `BLASTBOX_CLAIM_SECRET_FILE` remains as an
explicit override for a store that cannot record it.

**The pepper: a file of its own (recommended), else `BLASTBOX_API_KEY`.** The effective signing
key is HMAC(pepper, the queue-held value), so a queue reader (replica, backup, reporting login)
cannot mint node sessions. Create a pepper with `blastbox claim-key pepper-init --out
/etc/blastbox/claim-pepper` (0600, never printed), copy it to the same path on every ingress
host, set `BLASTBOX_CLAIM_PEPPER_FILE` to it on all of them and restart them together. Then
rotating the API key no longer moves the node signing key, and holding the API key is no longer
half of it. A configured pepper file that is missing, a link, shorter than 32 bytes or readable
by group/other stops `serve` rather than falling back to the API key (that would split the
fleet). Without the file the API key is the pepper, as before.

**Whatever the pepper is, it must be the SAME on every ingress host.** Two hosts with different
peppers derive different signing keys and a node's handshake fails whenever its challenge and
session land on different hosts — with the deliberately opaque `not authorised to claim this
work`, which reads like a certificate problem. `blastbox claim-key show` fingerprints the
**effective** key and says which pepper it used, so differing fingerprints across hosts is
exactly this fault. Switching from the API key to a pepper file changes the effective key once:
in-flight node sessions (10 min) become invalid and nodes re-handshake on their own.

**TLS.** This protocol authenticates the node but assumes the channel is server-authenticated.
`blastbox serve` now issues its own certificate from the local CA when a PKI is present, so
the secure path needs no extra step; `--tls-cert/--tls-key` uses your own, and `--no-tls` is
available for a listener behind a TLS-terminating proxy.

The routes appear because a trust anchor exists; with no CA they are not registered at all and
nodes claim from the store exactly as before.

Three things an operator must know:

* **Whether this is prevention or merely defence in depth is a configuration choice.** A
  node pointed at a *database* claims from the store directly and walks around these routes
  entirely; for that node they are an audit trail. A node pointed at the *control plane* has
  no other path, and then a refusal here is prevention. Choose deliberately:

  ```sh
  # federated node — no database credential anywhere on the box
  BLASTBOX_DATABASE_URL=https://control-plane.example:8443
  BLASTBOX_NODE_CERT=/var/lib/blastbox/pki/node-toolz3.crt   # key is the sibling .key
  BLASTBOX_NODE_CA=/var/lib/blastbox/pki/ca.crt              # PUBLIC half only
  BLASTBOX_BLOB_URL=s3://blastbox-blobs                      # REQUIRED — see below
  ```

  **`BLASTBOX_BLOB_URL` is not optional here, and omitting it fails every job.** A federated
  node is cross-host by construction: the sample was spooled under the *ingress* host's
  `job_root`, so the node cannot find it locally and must fetch it from the shared blob store.
  With the variable unset the node falls back to a *local* blob store, every fetch raises, and
  each job cycles release/reclaim until it is FAILED with `sample could not be materialised`.
  The node boots clean and its handshake works, so the only signal is one startup WARNING —
  and the cross-host check that exists for exactly this (`check_blob_target_agreement`) cannot
  see it, because the control-plane store deliberately publishes no blob target. Set
  `BLASTBOX_REQUIRE_SHARED_BLOB_STORE=1` to turn that warning into a refusal to start.

  That is the same variable, not a new one, because a node talks to one or the other and
  never both. Such a node also loses capabilities it never needed: it cannot submit jobs,
  delete records, or enumerate the queue — those raise rather than silently doing nothing, so
  a process mis-deployed with this URL fails loudly instead of looking healthy.

  **What a restart costs, and the setting that is REQUIRED because of it.** The proof that a job
  was handed to *this* node is held in memory by the process that claimed it, so a node
  restarting mid-job cannot report on its in-flight work. That is deliberate — a restarted
  dispatcher lost the worker running the job too. But such a node also **cannot run the
  dispatcher's own orphan sweep** (its store refuses to enumerate the queue), so the control
  plane must run one instead, and it is off until you set it:

  ```sh
  # on every ingress host: fail RUNNING jobs idle longer than this (seconds, floored at 900)
  BLASTBOX_NODE_CLAIM_RECLAIM_AFTER_S=1800
  ```

  Set it to the longest run a node may legitimately take (floored at 900 s). Abandoned jobs are
  **failed, not requeued** — a requeue would let a second worker re-detonate the same untrusted
  input. Ingress warns at startup if this is unset. The sweep only touches jobs the control
  plane itself handed to a node (their claim ids carry a `node:` prefix), and both dispatcher
  recovery paths — the container dispatcher's requeue/warm-fail and the VM dispatcher's orphan
  sweep — skip those same claims, because neither can attest a worker running on another host.
  A mixed fleet is safe in both directions.

  **Work no node can run is set aside, not walked forever.** When a node is refused a job, the
  control plane checks it against *every* enrolled certificate. If none is granted what it needs
  — a tier, credentials, an engine — the job is excluded for the whole fleet and logged once:

  ```
  node_claim: job=<id> engine=clamav is excluded from every node: no enrolled node is granted
  what it needs (netpolicy tier 'socks' is not granted ...)
  ```

  Nothing is failed by this. The job stays QUEUED, and the exclusion lifts the moment a node
  holding that grant enrols (any change to the certificate set re-judges everything). To have
  such work failed after a deadline instead, set `BLASTBOX_MAX_QUEUED_AGE_S`; that sweep also
  deletes the job's staged sample. It is opt-in because the control plane can see enrolled nodes
  but not a DB-backed dispatcher, which on a mixed fleet might still run the job.

  **KNOWN RESIDUAL: a node cannot repair its own pending upload after a restart.** When a
  detonation finishes but the result upload exhausts its retries, the host seals the result,
  keeps the local tree as the only copy, and marks the row FAILED. The next maintenance tick
  normally uploads it and repairs the row FAILED->DONE — but that repair is a compare-and-set on
  the row, and a node may only write to a job it can prove it holds. After a restart the proof
  is gone with the process that held it, so on a federated node the repair cannot complete:

  ```
  pending-upload sweep: <job> has a durable result but this node cannot repair its FAILED row
  ```

  Nothing is lost *yet* — the bytes reach the blob store and the local tree is retained — but
  the row stays FAILED and the result is unfetchable until someone with queue access repairs it.
  The message repeats each tick because it stays true until acted on.

  **Repair it before its retention deadline, and check before you do.** With
  `BLASTBOX_JOB_RETENTION_SECONDS` set, the ingress retention sweep expires a FAILED row at its
  deadline like any other and **deletes its result from the blob store**. After that, setting the
  row to DONE creates a job that reports success and 404s on every fetch. So:

  1. Confirm the row is still `failed` and its `expires_at` is in the future.
  2. Confirm the result is actually in the blob store (`results/<job_id>/`).
  3. Only then set the row to `done`.

  If it has already expired, the node's retained local tree is the only copy left: re-upload the
  result from that tree first, then repair the row. A dispatcher that holds the database repairs
  its own rows automatically, exactly as before — this only applies to credential-less nodes.

  **Node certificates go to every ingress host too.** Grants are resolved from the certificates
  in the *ingress* host's PKI directory, so a node whose certificate lives only on the exit host
  opens a session (it chains to the CA) and then has every claim refused. Enrolment is therefore:

  ```sh
  scp /var/lib/blastbox/pki/node-toolz3.crt ingress-1:/var/lib/blastbox/pki/
  scp /var/lib/blastbox/pki/node-toolz3.crt ingress-2:/var/lib/blastbox/pki/   # every replica
  ```

  The public certificate only — never the key. A manual re-issue must be copied the same way;
  an online renewal is published to every ingress by `renew-pending --node-dir` (below).
* **`BLASTBOX_API_KEY` does not apply to these routes, by design.** They authenticate with a
  CA-issued certificate and a session bound to it — stronger than the key, and orthogonal to
  it. Requiring the key too would put the *submitter's* credential on every node, letting
  every node submit jobs; and the node client has no way to send it. The challenge route
  grants nothing, the session route verifies a certificate, and everything after needs the
  session.
* **A refusal never says why.** Wrong CA, unheld key, ungranted engine and expired challenge
  all return the same message, so a caller cannot map the fleet's grants by probing. The
  reason is in the ingress log (`node_claim: refused …`); look there, not at the response.
* **Pull-agent deployments MUST set `BLASTBOX_NODE_TERMINAL_WRITES=finalizer-only` on every
  ingress.** It decides who may make a node's job DONE. `direct` (the default, kept for
  existing deployments) lets a node write `status: done` itself through
  `POST /v1/nodes/jobs/{id}` — right only for Python credential-less dispatcher nodes that run
  the trust gate themselves; for an untrusted pull agent it means DONE with no result, no trust
  gate and no receipt. `finalizer-only` accepts exactly the agent's two writes, release
  `{status: queued, claim_id: null}` and fail `{status: failed, error, finished_at}`
  (`error` optional, `finished_at` required and non-null and never earlier than the run's
  start; the error is scrubbed like a dispatcher's). Retention is the operator's: the fail
  write's `expires_at` is set by the ingress from `BLASTBOX_JOB_RETENTION_SECONDS` (now +
  retention, or unset when 0, exactly as a dispatcher's own fail), so set it on the ingress
  too; a node that sends `expires_at` gets a 400. Once the node's result upload has been accepted
  (202), neither write is allowed: the result waits for the finalizer, and a release would
  hand an already-run sample to another node. Each shape is checked on its own and only while the job is
  RUNNING (the write's CAS is always on RUNNING); any other
  field (`input_sha256`, `result_summary`, `worker_tier`, …) or status is the usual 403
  refusal, logged at WARNING, and DONE comes only from `blastbox node-finalizer`. An unrecognised value is treated as `finalizer-only`. While
  a PKI is present and the setting is not `finalizer-only`, the ingress logs a WARNING and the
  node-finalizer an ERROR at startup.
* **Python `HttpJobStore` (pull) dispatcher nodes also require a `finalizer-only` ingress.**
  They never write DONE, run the trust gate or seal: cold and warm both upload the raw output
  for `blastbox node-finalizer`. Their warm pre-GO network budget (`net_setup_attempts` /
  `net_refused`) is node-local, since `finalizer-only` takes no counters from a node: each
  node fails a job on its own 4th pre-GO failure (and convicts a base once per job), and
  fleet-wide the job is bounded by the ingress's error-release cap
  (`BLASTBOX_NODE_MAX_RELEASES`, default 5).
* **Set the engine param gate on the ingress too.** The claim's `run.params` is what a node
  passes its engine, and the ingress computes it with the dispatcher's own gate from
  `BLASTBOX_ENGINE_<NAME>_PARAM_KEYS` and `BLASTBOX_ENGINE_<NAME>_RESERVED_KEYS`, read from the
  *ingress* environment. Without them it falls back to the shape + reserved-floor denylist, as
  a dispatcher would. `BLASTBOX_ENGINE_<NAME>_DEFAULT_PARAMS` are never sent to a node.

#### Python pull-mode dispatcher (`BLASTBOX_DATABASE_URL=https://<ingress>`)

A `blastbox dispatch` whose store is the ingress URL is a **pull node**: it claims through
`/v1/nodes/*`, uploads raw output for the node-finalizer, and never lists the queue. So:

* **`BLASTBOX_NODE_CLAIM_RECLAIM_AFTER_S` on the ingress is REQUIRED.** A pull node cannot run
  the dispatcher's list()-based orphan sweeps (`requeue_orphaned_jobs`, the stale-QUEUED and
  retention sweeps); the ingress's reclaim is the only bound on a claim whose node died or
  never comes back. It FAILS such jobs, never requeues them.
* **Leases.** The node heartbeats `POST /v1/nodes/heartbeat` every `heartbeat_s` (the ingress's
  answer, clamped to 10-300 s, default 30) with a lease for each claim it is still running
  (64 per beat, rotated when it holds more), so a long run is not reclaimed under it. A failed
  heartbeat is retried with back-off and never stops dispatch.
* **Restarts.** Every claim is persisted in `BLASTBOX_NODE_CLAIMS_DIR` (default
  `$BLASTBOX_JOB_ROOT/.node-claims/<node_id>`, 0700: one dir per node identity, so a cold and
  a warm dispatcher sharing a job root never settle each other's claims). Give every dispatcher
  stack its own node certificate. The dir is `flock`ed for the process lifetime; a second
  process on the same dir refuses to start. Claim files found directly in `.node-claims/` (no
  node id) are never settled: they are logged once at startup ("ignored legacy claim
  file(s)"); stop all dispatchers on that job root and remove them. The ingress's reclaim
  bounds the jobs they name. At startup the node FAILS each claim whose sample
  had reached a sandbox (`node restarted mid-run`) and releases the rest. A corrupt claim file
  is set aside as `.claim-corrupt-*`.
* **Identity.** The key/cert pair is repaired before the first request; a pair that cannot be
  repaired stops startup (re-enrol the node). Renewal runs hourly and verifies against
  `BLASTBOX_NODE_ORG_CA` (the node's org anchor; default `BLASTBOX_NODE_CA`, then the store's
  CA).
* **Not for network-endpoint tiers yet.** A pull node with an aws/static/cascade pool refuses
  to start.
* `BLASTBOX_ATTEST_KEY` is unused on a pull node (the finalizer signs receipts); `dispatch`
  warns if it is set. `blastbox doctor` adds a `pull_node` check: cert days left, the cert
  verifies against the org CA, `/v1/nodes/challenge` reachable, claims dir writable.

#### node-finalizer (seals what pull nodes upload)

A credential-less node uploads its result tar to the ingress, which only *quarantines* it: the
tar is safely extracted into a spool and a marker is written. It is never trust-gated, signed or
marked DONE there. A separate service does that, with the exact cold-path code (size cap, trust
gate, host re-seal, signed receipt, blob upload, claim-fenced CAS to DONE):

```sh
blastbox node-finalizer [--once] [--interval 1.0] [--no-receipts]
```

* **It holds the DB, the blob store and the attest key, and never claims work.** Run one or
  more replicas; a per-job `flock` (`$BLASTBOX_NODE_RESULTS_DIR/<job>/.finalize.lock`) stops two
  replicas finalising the same job, including two different claims of it.
* **It needs `BLASTBOX_DATABASE_URL`, pointing at the same job store as the ingress.** It is
  always a separate process, so the in-memory fallback would hold none of the ingress's claims
  and every node result would be finalised as `failed (claim lost)`; it refuses to start
  (exit 1) when the variable is unset or blank, or when it is a control-plane `http(s)://` URL
  (that store is for nodes and reads only jobs its own process claimed).
* **Shared results volume.** The ingress and the finalizer must see the same spool: mount one
  volume at the same path in both and set `BLASTBOX_NODE_RESULTS_DIR` to it in both (default
  `$BLASTBOX_JOB_ROOT/.node-results`). The ingress writes it; the finalizer reads, finalises,
  and writes `outcome.json`, which the node's replayed `PUT /jobs/{id}/result` reads back.
* **The attest key (`BLASTBOX_ATTEST_KEY`) is mounted ONLY into the finalizer. The ingress
  never gets it.** A bug in tar handling on the ingress must not be able to reach the signing
  key. The finalizer refuses to start without a key unless `--no-receipts` is given, which logs
  a loud warning and marks node results DONE with no signed receipt.
* **Env.** `BLASTBOX_DB` / job store and blob-store settings exactly as for `blastbox dispatch`
  (same `BLASTBOX_JOB_ROOT` and `BLASTBOX_JOB_RETENTION_SECONDS`, which stamps `expires_at` on
  node results as it does on dispatched ones), `BLASTBOX_ATTEST_KEY`, and `BLASTBOX_NODE_RESULTS_RETAIN_S`
  (default `3600`): a whole (job, claim) directory is removed once its outcome is older than
  that (a directory with no outcome at all is removed after 24 h, with a warning).
* **A failed upload is not lost.** Before sealing, the finalizer renames the quarantined tree
  into `$BLASTBOX_JOB_ROOT/<job>/output` (the cold dispatcher's own layout), so `job_root` and
  the results volume must be on the same filesystem. If the blob upload then fails, the job is
  failed with the retained marker exactly as on a dispatcher, the tree stays under `job_root`,
  and the finalizer runs the dispatcher's pending-upload retry sweep every loop (no dispatcher
  need run); a later successful upload repairs the row to DONE. `BLASTBOX_PENDING_UPLOAD_RETRY=0`
  is not honoured by the finalizer.
* **Poison trees.** A tree whose finalisation raises an unexpected error is retried with backoff
  (60 s doubling, capped at 15 min, so a store blip of seconds never counts five times); after 5
  spaced attempts the job is failed (`finalisation failed repeatedly`), its staged tree removed,
  and the outcome recorded.
* **Set `BLASTBOX_NODE_CLAIM_RECLAIM_AFTER_S`** on the ingress. Without it a claim whose node
  never uploads is never reclaimed; the finalizer logs an ERROR at startup when it is unset.
* Receipts it signs carry `worker_tier: node-agent`, plus `node_id` and `node_cert_sha256` of
  the uploading node, and no `net_*` fields. **Known limit during certificate rotation:** a
  node session names only the node id, not the certificate it was opened with, so
  `node_cert_sha256` is the node's verifying certificate with the latest `not_after` at upload
  time. While an old and a renewed certificate are both valid, a result uploaded on a session
  opened with the old one is attributed to the new one. `node_id` is always right.
* **Pull fields: `BLASTBOX_RECEIPT_EMIT_PULL_FIELDS` (default off).** Set to `1|true|yes|on`
  on the finalizer (and, for `signer_cert`, on any dispatcher) to sign:
  * `node_org` and `node_anchor_sha256` -- the org that owns the node and the sha256 of the
    trust anchor its cert chains to, as the ingress recorded them (both or neither);
  * `node_observed` -- the node's own signed observation (`x-blastbox-node-observation`),
    verified here against the node cert and bound to the job's input hash, the uploaded tar's
    hash, the claim and the node id. A forged, unbound or malformed one never fails the job:
    the receipt carries `{"dropped": "<reason>"}` instead. Absent when the node sent none;
    during a node-cert key rotation, observations signed with the old key in the overlap are
    dropped as `bad_signature` (they are checked against the cert the receipt names);
  * `signer_cert` -- the receipt-signer certificate at `BLASTBOX_ATTEST_CERT` (a PEM path,
    issued by `blastbox pki issue-receipt-signer` for the attest key's public key), so a
    verifier that pins only the CA (`verify_receipt(keys=[], anchors=...)`) can verify it. It is embedded only
    when its public key IS the attest key and it is valid at the receipt's issue time;
    otherwise an error is logged (path and reason, never the cert) and the receipt carries no
    `signer_cert` -- it still verifies under a pinned key. The file is re-read when its mtime
    changes, so a renewal needs no restart.

  The flag is read once at startup. Off, no new field is written anywhere: every receipt is
  byte-identical to the previous release's. **ACCEPT before EMIT:** turn it on only after every
  verifier that reads these receipts (Loadout and any other `verify_receipt` caller) runs a
  release that accepts the fields -- an older verifier refuses a receipt carrying a field it
  does not know.
* **A rejected result tar leaves the job RUNNING** (the 422 stores no outcome). The pull agent
  sends its fail write (`status: failed`) after a first-time 422, so the job is terminalised
  at once; a node that does not is reclaimed by `BLASTBOX_NODE_CLAIM_RECLAIM_AFTER_S`.

**Step 3 RECURS.** `pki issue-node` defaults to a 7-day lifetime — that short lifetime is
what makes "revocation is stop renewing" work without a CRL or any online check — and the
exit host's `prune_expired_peers` runs on every `apply`, which now includes the reconcile
timer. So a fleet enrolled in one afternoon loses every tunnel on the same afternoon a
week later unless step 3 is repeated for each node with the same node id and wg key,
followed by `egress peer-add --cert`. From the worker's own side nothing looks wrong when
this happens: its rules are intact and `enforcement_present` passes; only the forwarder's
gate starts failing. `blastbox egress check` on the exit host and its `health` line both
warn two days ahead, naming each peer and the hours it has left.

**Peers are registered from a CA-signed node cert, not a pasted key.** `pki issue-node`
binds three things into one signed object: the node's identity, its WireGuard public key,
and its **grants** — which engines and netpolicy tiers it may be assigned, and whether it
may hold provider credentials at all. `peer-add --cert` then verifies the CA signature and
takes the identity and key from the payload, so registering a peer is a signature check
rather than trust in a string an operator retyped. Grants default to **nothing**, so a cert
issued without them produces an idle node rather than an unrestricted one, and revocation is
"stop renewing" — which is why the default lifetime is a week.

**Enrolment with a join token (one command on each side).** Instead of the CSR round trip
(`enrol` → copy the CSR → `sign-node-csr` → copy the cert back), the CA host mints a single-use,
short-lived token that binds the node id and its exact grants, and the node does the rest:

```sh
# CA host (holds ca.key; grants are explicit: none given = authorised for nothing)
blastbox pki join-token create --node-id mac-1 --engine williamtells --runtime seatbelt \
  --url https://coordinator:8443 [--ttl 1h] [--days 7]
blastbox pki join-token list            # ledger: jti, kind, subject, state, key fingerprint
blastbox pki join-token revoke --jti <jti>
# node (token on stdin; the key is generated here and never leaves)
blastbox-agent init --token-file -      # or: blastbox-agent enrol --token-file -
```

The token is `bbjt1.<payload>.<signature>`, signed by the CA key under a private domain prefix,
so every ingress verifies it with the `ca.crt` (or `anchors/<org>.crt`) it already has. The
ingress (`POST /v1/nodes/enrol`, self-authenticating like the rest of `/v1/nodes/`) only checks
and queues it under `<pki>/enrol/` (`enrol/<org>/` for another org); the CA host's existing
`renew-pending` timer verifies it again against its own CA, checks its ledger
(`<pki>/join-tokens/<jti>.json`, 0600: single use, revocation, audit), marks it used before
signing, and publishes the certificate to every `--node-dir` that trusts it. A token is refused
after its expiry (keep `--ttl` above the timer period), once used, once revoked, if the CA host has
no record of minting it, or if the node already has a current certificate (`revoke-node` first).
The ingress also serves `GET /v1/nodes/ca?sha256=<pin>` so a node can fetch the CA it then pins.

**An engine host's ingress TLS certificate, the same way.** On the CA host,
`blastbox pki join-token create --server --name toolz2 --san 172.18.101.15 --san toolz2.lan
--url https://coordinator:8443`; on the engine host,
`blastbox pki enrol-server --token-file - --out-dir /etc/blastbox/tls` generates the key there,
and writes `server.key` (0600), `server.crt` (exactly the token's SANs, `serverAuth` only) and
`ca.crt`; serve with `--tls-cert`/`--tls-key`. The CA key never reaches the engine host. There
is no online renewal for server certificates yet: re-run with a fresh token before expiry and
restart `serve`.

**Node certificate renewal.** A node holding a valid session renews online: it POSTs a fresh
CSR to `/v1/nodes/renew` (202), then polls `GET /v1/nodes/cert` for the new certificate. The
session is a bearer token, so it is not what authorises a new key: the request also carries the
node's **current** certificate and a proof of possession of its key, `{csr_pem, cert_pem,
issued_at, signature}`, where `signature` is base64 DER ECDSA-P256-SHA256 by that certificate's
key over `blastbox/node-renew/v1 \0 <node_id> \0 sha256hex(csr_pem) \0 <issued_at>`
(`conformance/v1/renew_proof.json`). The ingress requires the certificate to verify, to name the
session's node, to carry the key of one of the node's CURRENT certificates (revocation is
deletion, so an older certificate stays CA-valid until it expires; after a revoke and re-enrol the
old key must not renew), the signature to verify, and `issued_at` within 300 s of its clock (403 for an
identity failure, 400 otherwise). The CA host checks all of it **again against its own CA**, with
`issued_at` within 24 h, before signing: the queue sits in the ingress's dir, and a copy of a
node's certificate is not its key. A queue entry from before this change (a bare CSR) is refused.

What a client must do (the Go agent follows this): `issued_at` is integer **unix seconds** from a
clock within 300 s of the ingress's (an NTP-synced node; a 400 naming `issued_at` means the clock
is off). Keep the **old key and the pending key** until `GET /v1/nodes/cert` serves a certificate
whose public key is the pending one, then swap atomically. A retry resends the **same** CSR (the
queue is newest-wins) and always polls `/cert` first: once the timer has published the renewal,
the old certificate's key is no longer current, so a renewal proven with it is a 403. A 403 after
a renewal was queued therefore means "fetch `/cert` and adopt it if it matches the pending key",
not "not granted". The
ingress has no CA key, so it only validates and queues the CSR under `<pki>/renew/` (one JSON file
per node: CSR up to 8 KiB, the whole entry up to 64 KiB). On the CA host, `blastbox-pki-renew.timer` (every 5 min) runs
`blastbox pki renew-pending`, which signs each queued CSR with the grants of the node's
**current** certificate and replaces that certificate file in place. A node whose certificate
was removed or has expired is never renewed: that is still the revocation path. Install with
`cp deploy/systemd/blastbox-pki-renew.* /etc/systemd/system/ && systemctl enable --now
blastbox-pki-renew.timer` on the CA host only. The unit passes `--dir /var/lib/blastbox/pki`;
edit it if your PKI dir differs.

When the ingress is **not** the CA host, the queue and the certificates the ingress authorises
with live in the ingress's PKI dir, so the CA host must reach it. Make each ingress host's PKI
dir reachable on the CA host (an sshfs or NFS mount, CA host as the client, so the ingress never
sees `ca.key`) and add one `--node-dir <mount>` per ingress to the unit's `ExecStart`.
`renew-pending` then drains every queue (`--dir`'s own included) and treats the node's
certificates in ALL of those dirs as its current state: the renewed certificate carries the
**intersection** of their grants and the WireGuard key (or none) of the most recently issued of
them, and replaces the node's certificates in every dir where it still verifies, so an
ingress that narrowed a node is never widened by a renewal queued through another. A dir where
it was revoked is left alone. The proof's key must be current in EVERY dir where the node
verifies, not just the one that queued it: one ingress's copy of a certificate (say, an old one
restored after a revoke and re-enrol) is not evidence for the others. A renewal whose key is
current where it was queued but not in another dir is deferred, naming that dir. While a renewal
is published to some dirs but not yet all, the CA host links its old and new key in its own
`--dir` (`.renew-publishing/<node>.json`, at most 24 h; removed once published everywhere and by
`revoke-node`) so the retry can finish. Every certificate is verified against the CA host's own CA, never
a node dir's `ca.crt`, and reads from a node dir are bounded and never block on a FIFO: the dir is
the ingress's to write.

**PKI and node dirs must contain regular files; links are refused.** Renewal never follows a
link. A dir with any `*.crt` entry that is not a regular file (a symlink, FIFO, directory...) is
reported by name, no cert entry in it is followed and no cert is written there: the renewal of
every node it holds in a regular file (or that it queued) is deferred, and the run exits 2, until
an operator replaces the links with regular files. (Its queue is still drained the usual way, so a
stale or invalid entry there is refused as anywhere else.) The ingress likewise answers `/v1/nodes/renew` and
`/v1/nodes/cert` with 503 while its PKI dir holds one, and `revoke-node` revokes the node's
regular certificates there without following the links and reports the dir (exit 1). A queue that cannot be read mid-run is reported and
skipped; the rest still run. A symlinked queued CSR is refused. A run that cannot lock every dir within two minutes, or finds a node dir without `ca.crt`
(an unmounted mountpoint), renews nothing and exits 1; a write that fails mid-way keeps the CSR, and the next run redoes it. Without
`--node-dir` a split deployment's renewals are never seen: the node gets 202 and its old
certificate until it expires.

**Revoke with `blastbox pki revoke-node --node-id <id> [--node-dir …]`.** It deletes the node's
certificates and any queued renewal from every dir under the same lock `renew-pending` holds, so a
renewal in flight cannot write a certificate back. A held lock does not block it: such a dir is
revoked at once anyway and then again once the lock comes (a renewal that held it may have just
written the certificate back). A dir it cannot reach, a lock that never comes, a file too large to
check are NOT revoked but reported. In a dir holding any non-regular `*.crt` entry (links are
refused, `ca.crt` included) the node's regular certificates and queued renewal ARE removed, the
links are not followed or touched, and the dir is reported: check the links by hand, since one may
still hold the node.
It exits 1 unless every dir was fully revoked.
`renew-pending` exits 2 when any renewal was deferred, so a fault that repeats every run (a
read-only mount) turns the timer unit red instead of letting the node's certificate run out. Deleting the file by hand still revokes, but
can race a renewal that is signing at that moment.

`--name`/`--public-key` still work for nodes not yet enrolled, and say plainly that the key
is unauthenticated. The certificate's node-info extension uses a **placeholder OID arc that
is not an IANA Private Enterprise Number**; it is fine while these certs never leave this
CA, and must be replaced before they do. Design context: `docs/superpowers/specs/2026-09-15-federated-node-identity-and-placement.md`.

`apply` is **idempotent** (every step is guarded or best-effort) and installs
`blastbox-egress.service`, which re-applies at boot. That unit is not optional bookkeeping:
ip rules, the routing table and the `BB-WG-*` chains are all runtime state and none of it
survives a reboot. Without it a node comes back with its bridges intact and its *enforcement*
gone — failing closed, correctly, and staying that way until a human notices.

`apply` also **allocates subnets**. The defaults (`172.28`–`172.31`) collide on a busy CAPE
host with `cape_default`, `fakenet-ng` and per-branch compose stacks; a colliding bridge is
moved to the first free pool and any address pinned inside it moves with it, keeping its host
offset. Two rules keep that safe: the candidate set excludes **everything the host already
routes**, not just docker's pools — the management LAN is a `/16` inside the first pool tried,
and picking it would cut ssh to the node — while a summary route (`/8` or broader, e.g. a
corporate `10.0.0.0/8`) is advisory rather than blocking, or it vetoes every candidate. A
bridge that already exists is adopted, never re-decided. Pass `--no-auto-subnets` to fail on a
conflict instead.

**The overlay carries the `bb-vpn` tiers only — `openvpn` and `wireguard`.** The forwarder
is started with `BLASTBOX_WORKER_SUBNET=<vpn_subnet>` and the node-side source route keys on
its single uplink `/32`, so `tor` (a host REDIRECT into a local tor daemon), `socks` (an
in-netns TUN to a SOCKS sidecar) and `httpproxy` egress through their own local sidecars in
**both** modes. Two consequences worth stating plainly: their liveness is independent of the
forwarder, so a dead overlay does not gate them; and **a global-mode node running those tiers
is not credential-free for them** — it still holds whatever its tor/SOCKS/proxy sidecars need,
and their traffic leaves by this node, not the central exit. If you want every tier
centralised, run only `openvpn`/`wireguard` personalities on global-mode nodes.

**The dispatcher defers egress jobs on a degraded node.** `blastbox egress health` is a
one-line JSON verdict, and the dispatcher consults a cached copy before launching any
netd-wired tier: if this node's exit is down, the job is requeued with `defer` so a healthy
peer takes it, rather than being failed one at a time for a reason that has nothing to do with
the sample. The gate is **opt-in** — armed when `/etc/blastbox/egress.env` exists (the marker
that this module manages the node), and forceable with `BLASTBOX_EGRESS_HEALTH_GATE=1/0`. A
broken probe never gates.

**Four things fail open if you build this by hand.** All four were found by measurement on a
live two-node setup, each presenting as "it works" or as a plain outage; all four are now
pinned by `tests/host/test_egress.py` and by `test-egress-leak.sh --mode global`:

- An `ip rule` that matches but finds an empty table **falls through to `main`** — so a dead
  tunnel silently becomes direct WAN egress. A blackhole rule sits behind every lookup.
- WireGuard `AllowedIPs` is cryptokey routing, not a route. Set to the overlay prefix alone it
  discards every internet-bound packet *inside* the tunnel, with no error anywhere. It is
  `0.0.0.0/0` with `Table = off`, so wg-quick installs no routes and only what we deliberately
  source-route enters the tunnel.
- Both hosts run `FORWARD` policy `DROP`. Chains that match on source cover only the outbound
  leg; the **return leg needs its own conntrack chain**, pointed at the bridge rather than the
  tunnel, or the path works and the client still times out.
- **"Running" is not health.** A container that failed its startup gate looks healthy in
  `docker ps` forever under a restart policy. Health is asserted from the gate's log line
  *scoped to the current incarnation* — restart count is informational, because it is
  monotonic and disqualifying on it ejects a recovered node permanently.

Every rule lives in a dedicated `BB-WG-*` chain reached by one jump and is torn down by match,
so a co-resident CAPE rooter is never touched — `check` counts foreign `FORWARD` rules to
assert it.

Run netd as a systemd unit (packaged in `deploy/systemd/`):

```sh
sudo cp deploy/systemd/blastbox-netd.service /etc/systemd/system/
sudo install -Dm600 deploy/systemd/blastbox-netd.env /etc/blastbox/netd.env   # then edit
sudo systemctl daemon-reload && sudo systemctl enable --now blastbox-netd
```

Run netd as **the same user (or group) that owns the job tree** (or share a group + `UMask=0007`)
so the dispatcher can later `rmtree` the root-created `<job>/capture/` — otherwise a non-root
dispatcher can't remove netd's root-owned capture dir on job retention.

The filter report (`<job>/netd/filters.json`, see CONFIGURATION.md "Minimum netd for attested
filters") does not need that, and needs no extra capability: the **dispatcher** creates
`<job>/netd/` itself (0755, owned by the dispatcher) before it starts a filtered worker, and netd
only writes a 0644 root-owned file into it (`CAP_DAC_OVERRIDE`, already in the unit's bounding
set). netd never creates or chowns a directory (the unit has no `CAP_CHOWN`): a missing,
group/other-writable or foreign-owned `netd/` means no report, and the receipt omits the filters.
The dispatcher reads the report (owned by root or by itself) and removes `netd/` with the job dir.

The unit runs the `blastbox-netd` console script and reads its config from `/etc/blastbox/netd.env`
(`BLASTBOX_JOB_ROOT` + the `BLASTBOX_NETD_*` knobs; each tier is inert until its gateway/proxy is
set). netd genuinely needs privilege (docker socket, `nsenter` into worker netns, route/iptables/tun
manipulation), so the unit runs it as **root** with a `CapabilityBoundingSet` limiting it to the
network/admin capabilities it uses (tighten to taste). It needs `tcpdump`/`iproute2`/`nsenter`/
`tun2socks` on the host. Note the `ExecStart` path (`/usr/local/bin/blastbox-netd`) — adjust it to
wherever the console script installed (`/usr/bin` for a distro package).

## Generating a sandbox policy (optional, advanced)

`blastbox.profile` traces an engine over a corpus and emits candidate seccomp/Landlock
policies, and a **drift-gate** (`tests/profile/test_drift_gate.py`) asserts the engine uses
no escape-only syscall and opens no network egress — run it in CI to catch a dependency bump
that widens the surface. Feed a generated nono profile to `BLASTBOX_WORKER_NONO_PROFILE`
(outer wrap) or the engine's inner-nono profile knob. Candidate seccomp allowlists are
**reviewed artifacts**, not auto-shipped — the denylist stays the default.

### Local pull dispatchers

For a Linux queue with a separate submission API and no node PKI, mount a
private directory per dispatcher at `/run/loadout-claims` (writable) and on
the API at `/run/loadout-claims/WORKER_ID` (read only). Both processes need
access under their service UID. Use a local filesystem with flock support.
Mount `/etc/blastbox/dispatchers.json` read only on the API, for example
`{"workers":{"worker-1":["clippyshot"]}}`. Require an API key. The existing
bearer middleware protects GET /v1/fleet/liveness. Configuration is validated at startup. The node PKI endpoint
takes precedence if enabled.

Only on single-engine SQL queues also polled by a separate node ingress
sharing the same database, set `"shared":"clippyshot"` alongside workers.
An empty poll counts as contact for 45 seconds. A lock covers long-running
dispatch until completion or process exit. Contact does not imply idle
capacity. No dispatcher port or additional credentials are required.
Set BLASTBOX_NODE_HEARTBEAT_S consistently on both ingress services.
Busy node evidence lasts 1.5 heartbeat intervals (at least 45 seconds).
Poll and completion freshness stay at 45 seconds.

The dispatcher view sets `config.shared_claim_loop` to true. This means
all capabilities **within each node** use that node's one claim loop, so
a dispatch lock or completion covers that entire node. Give independent
loops separate worker IDs. Shared SQL peers serve only one engine.
