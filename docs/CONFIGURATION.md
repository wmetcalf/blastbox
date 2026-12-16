# Configuration reference

Every `BLASTBOX_*` knob, grouped by subsystem, with its default. **You set almost none of
these** — the defaults run a secure single-host deployment. The large surface is for tuning
the optional warm-pool / runtime / sandbox tiers. Engine-specific knobs (e.g. ClippyShot's
`CLIPPYSHOT_*`) are documented by the engine; the host forwards a per-engine **allowlist** of
them (see *Per-engine params* below), never the whole environment.

> **How values are read.** Most knobs are read as `os.environ.get(...) or default` — a
> **set-but-empty** value (e.g. `FOO=` from a compose `${FOO:-}`) is treated as *unset*.
> Booleans are truthy unless one of `"" 0 false no`.
>
> **Numeric warm-pool knobs are validated at startup.** A value that parses as a float but
> cannot mean a duration — `nan`, `inf`, `-inf`, or any negative — is **ignored with a warning**
> and the default is used (the same convention as `BLASTBOX_CANARY_INTERVAL_S`), rather than
> being honoured. Both directions used to misbehave silently: a *negative*
> interval makes `now - last >= interval` always true, so the thing it rate-limits runs every
> tick; `nan` makes every comparison against it false, so whatever it gates never happens. Use
> **`0`** for "disabled" where the row says so. Note that a RATE LIMIT has no meaningful "off":
> `BLASTBOX_POOL_MAINTAIN_INTERVAL_S=0` would mean *no cooldown* — the maintenance seam on every
> tick (~10Hz) — so it is ignored with a warning and the default is used instead.

See **[DEPLOYMENT.md](DEPLOYMENT.md)** for which of these to set for each deployment shape
and the tier-capability matrix.

---

## Core / ingress / job store

| Var | Default | Notes |
|---|---|---|
| `BLASTBOX_DATABASE_URL` (on a **node**) | — | an `https://` control-plane URL here instead of a DSN gives the node a store that claims through the authenticated hand-over and holds **no database credentials** (#178). Needs `BLASTBOX_NODE_CERT` (the key is the sibling `.key`) and the CA's public half. Such a node cannot submit, delete or enumerate — those raise. Same variable on purpose: a node talks to the database or the control plane, never both |
| `BLASTBOX_DATABASE_URL` | in-memory | **Required for the 2-process (serve+dispatch) flow.** `sqlite:///…`, `postgresql://…`, or `redis://…`. Unset → each process gets its own in-memory store (jobs invisible across processes; a warning is logged). |
| `BLASTBOX_JOB_ROOT` | `/var/lib/blastbox/jobs` | Shared per-job directory root (staged input + sealed output). Must be the same path for serve, dispatch, and the worker mount. **A network-tier dispatcher (`VmJobDispatcher`: aws/static pools) must NOT share this path with a container dispatcher.** Its terminal purge is unconditional by design — its peers are on other hosts, so bytes left here are unreadable orphans — whereas the container dispatcher's purge is claim-gated precisely because two of THOSE do share one job_root (`docker-compose.yml` + `docker-compose.firecracker.yml`). Point both kinds at one path and the network dispatcher will delete a live container job's tree. The shipped compose keeps them apart (`docker-compose.aws-burst.yml` pins `/tmp/bbjobs`). |
| `BLASTBOX_ENGINES` | `""` | Engine registry: `name=worker_image[,name2=image2]`. The dispatcher launches the mapped image per job. |
| `BLASTBOX_ALLOWED_ENGINES` | `""` (all) | Restrict which engine names ingress will accept. Empty ⇒ accept any (a warning is logged); set `BLASTBOX_REQUIRE_ENGINE_ALLOWLIST=1` to make an empty allowlist a hard startup error instead. |
| `BLASTBOX_REQUIRE_ENGINE_ALLOWLIST` | `0` | When truthy, ingress refuses to start if `BLASTBOX_ALLOWED_ENGINES` is empty (fail-closed; rejects unknown engines before the disk spool instead of at dispatch). |
| `BLASTBOX_INPUT_DIR` / `BLASTBOX_OUTPUT_DIR` | `/input` / `/output` | **Worker-side** mount points — the dispatcher injects these into the worker container env. They do **not** relocate host staging, which is always `JOB_ROOT/<job_id>/{input,output}`. |
| `BLASTBOX_JOB_RETENTION_SECONDS` | store default | TTL after which finished jobs + artifacts are reaped. **This governs RESULT lifecycle, not local scratch**: the sweeper it drives also calls `BlobStore.delete_job()`, so a non-zero value deletes results from the blob store that many seconds after each job finishes — on a long run, while the run is still in flight. Leave it `0` unless you actually want results expired; use `BLASTBOX_SCRATCH_MAX_AGE_S` for disk hygiene. |
| `BLASTBOX_SCRATCH_MAX_AGE_S` | `21600` (6h) | Age after which a per-job scratch dir under `JOB_ROOT` is reclaimed. Runs in BOTH dispatchers' maintenance **and** in `blastbox serve` (a serve-only node spools every upload to `JOB_ROOT/<id>/input/` and would otherwise never reclaim it). **Local scratch only — never touches the blob store.** It bounds the trees the terminal purge deliberately keeps: one whose worker container was never confirmed dead, and one whose result upload exhausted its retries (then the only copy). A tree is reclaimed only when the newest mtime *anywhere* beneath it is older than this **and** its job is terminal or unknown to the store. Two holds delay that, and BOTH have a ceiling — neither is permanent, because an unbounded hold is the leak this setting exists to stop: (1) a tree whose worker container is not yet confirmed dead is held until it is, or until **2×** this value, whichever comes first; (2) a tree holding a sealed result with no durable copy is held while its job is still `FAILED` and awaiting retry. Once that row is `EXPIRED` or gone (deleted, or a Redis key past its TTL) nothing can ever upload it, so it IS reclaimed — and because that destroys the only copy of a host-sealed result, it is logged at **ERROR** as data loss, not as hygiene. A pre-blob-store legacy job (`DONE`, only copy on local disk) is held indefinitely, since it is servable. If you run with `BLASTBOX_WORKER_TIMEOUT_S` above this value, raise it to match. `0` disables the reclaim only — see `BLASTBOX_PENDING_UPLOAD_RETRY` for the write side. Sweeps are BOUNDED (200 candidates per tick) and **yield entirely while every dispatch slot is busy** — measured on a 190k-dir node, an unbounded sweep cost ~13s of disk and object-store I/O per tick and halved pipeline throughput (11 → 6 concurrent jobs, 70 → 48 completions/min). Housekeeping never competes with detonation. |
| `BLASTBOX_PENDING_UPLOAD_RETRY` | `1` | Whether maintenance re-uploads a retained result whose upload exhausted its retries, and repairs that job's row `FAILED` → `DONE` once the bytes are durable (re-stamping `finished_at`/`expires_at` from the recovery, not the original failure). This is the WRITE side of the same machinery `BLASTBOX_SCRATCH_MAX_AGE_S` governs the delete side of, and the two are separate on purpose: setting the age knob to `0` to stage an upgrade does **not** stop the dispatcher writing to the blob store and rewriting job rows that a client may already have been told failed. Set `0` to opt out of that. |
| *(command)* `blastbox migrate-results` | — | Uploads the results of **pre-blob-store DONE jobs** into the blob store. The reclaim deliberately refuses to delete those (their only copy is the local tree the API still serves), and nothing else ever uploads them — so on an upgraded node they accumulate as trees the sweep can only retain (~82k on the fleet this was written for). Run it to end that state: once a result is durable the reclaim collects its tree normally. `--dry-run` to see the count first, `--limit N` to work in batches on a busy node. Run it with the service's `BLASTBOX_MAX_METADATA` in the environment or pass `--max-metadata BYTES`, so the migration judges each envelope against the service's limit; without either, a result whose envelope exceeds 64 MiB is left in place (counted failed) rather than uploaded. A tree that the migration or the pending-upload sweep uploads as-is (its envelope declares, or under that process's limit cannot rule out, an artifact at `attestation.json`) carries an `attestation.withheld.json` marker, and the attestation route answers 404 whenever that marker is stored (with anything but the cleared body a later receipt-carrying upload writes over it), without re-reading the envelope. So a limit mismatch between the uploading process and the ingress can never get a worker-written `attestation.json` served as the receipt. At worst it withholds the receipt: the result is shipped without one, with the worker's file kept in place (withheld), instead of under a tombstone. Keeping `BLASTBOX_MAX_METADATA` identical on every dispatcher and ingress avoids that. **`--remark`** does something else: it stores the cleared marker beside each genuine receipt a 0.1.44/0.1.45 upload left unmarked (the receipt's `key_id` must name one of the verify keys, and it must verify under that key, for that job, over the stored `metadata.json`); anything else is left unmarked and counted `unverified`. A stored marker this host never writes (a worker could plant one under a 0.1.45 dispatcher) is overwritten with the cleared marker under the same checks, provided the envelope declares nothing at a reserved name, and counted `replaced`. It verifies against **public** keys: pass `--verify-key PATH` once per signing host — a PEM public key (the output of `blastbox attest-key` works as-is) or the JSON body `GET /v1/attestation/key` serves (its stated `key_id`/`alg` must match the PEM, or the run is refused). Without `--verify-key` it uses this host's own `BLASTBOX_ATTEST_KEY`. The ingress answers `404` for an unmarked result, so run it once after upgrading **where the job store can be enumerated** — the control plane, which also has the blob store — passing every signing host's public key. A federated node (`BLASTBOX_DATABASE_URL=https://…`) cannot list the queue: there it exits `2` with an error saying so. Prints `remarked= already-marked= unverified= failed= replaced=`; `--dry-run`, `--limit`, `--max-metadata` apply. |
| `BLASTBOX_REDIS_TTL_SECONDS` | `86400` (24h) | Per-key expiry for the Redis job store. Keep it `>= BLASTBOX_JOB_RETENTION_SECONDS`, or `0` to disable key expiry — otherwise a key can expire before retention sweeps it, orphaning the on-disk job dir under `JOB_ROOT` (no record left for retention/API-delete). Redis store only. |
| `BLASTBOX_API_KEY` | `""` (open) | Optional bearer token required on the API. Usually unset — auth is delegated to a reverse proxy.. **The node-claim routes (`/v1/nodes/…`) are exempt**: they authenticate with a CA-issued certificate and a session bound to it, and requiring the key too would put the submitter's credential on every node |
| `BLASTBOX_API_WORKERS` | `4` | uvicorn worker processes for `blastbox serve`. |
| `BLASTBOX_METRICS_PUBLIC` | `true` | Serve `/metrics` without auth. |
| `BLASTBOX_INGRESS_EXTENSION` | `""` | Optional ingress extension entry point. |
| `BLASTBOX_ZIP_PASSWORD` | `infected` | Password tried for password-protected sample archives (the malware-corpus convention). |
| `BLASTBOX_EXPOSE_DOCS` | `0` (off) | Truthy (`1/true/yes/on`) publishes `/docs`, `/redoc`, `/openapi.json`; otherwise all three are disabled. A malware-processing service withholds its API surface by default. |
| `BLASTBOX_CSP` | *(strict default, below)* | Overrides the `Content-Security-Policy` header. Set to an **empty string** to drop the CSP header entirely. Only the CSP is env-configurable — `x-frame-options: DENY`, `x-content-type-options: nosniff`, and `referrer-policy: no-referrer` are always sent unconditionally. |

The default CSP (`middleware.DEFAULT_CSP`) is `default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'`.

### Host resource metrics on `/metrics`

`GET /metrics` on the ingress also serves host utilization gauges, computed **at scrape time** from
`/proc`, cgroupfs and `os.statvfs` (no extra dependency). A series that cannot be read truthfully
-- non-Linux host, masked `/proc`, a root that does not exist yet -- is **omitted**, never reported
as zero; a scrape never fails because of it.

| Series | Labels | Source |
|---|---|---|
| `blastbox_host_info` (=1) | `version`, plus `hostname` **only when `BLASTBOX_HOST_ID` is set** | The machine hostname is never published (`/metrics` is unauthenticated by default); set `BLASTBOX_HOST_ID` to the public name a dashboard should show |
| `blastbox_host_cpu_seconds_total` (counter) | `mode` = `user,nice,system,idle,iowait,irq,softirq,steal` | `/proc/stat` aggregate `cpu` line, all CPUs summed; `rate()` it. Modes an old kernel lacks are absent |
| `blastbox_host_cpu_count` | -- | `os.cpu_count()` |
| `blastbox_host_load1` / `load5` / `load15` | -- | `os.getloadavg()` |
| `blastbox_host_memory_total_bytes` / `blastbox_host_memory_available_bytes` | -- | `/proc/meminfo` `MemTotal` / `MemAvailable` |
| `blastbox_cgroup_memory_max_bytes` / `blastbox_cgroup_memory_current_bytes` | -- | cgroup v2 `memory.max` / `memory.current` of the serve process's cgroup. `max` (unlimited) is omitted; cgroup v1 omits all cgroup series. Omitted too when the process's own cgroup can't be resolved under `/sys/fs/cgroup` (`/proc/self/cgroup` unreadable, no `0::` line, a `..` component, or a path that doesn't exist under the mount) -- the mount root is used only when the process is in it (`0::/`, e.g. under a cgroup namespace) |
| `blastbox_cgroup_cpu_quota_cores` | -- | cgroup v2 `cpu.max` quota / period; `max` (unlimited) is omitted |
| `blastbox_host_disk_total_bytes` / `blastbox_host_disk_free_bytes` | `role` = `jobs`, `blobs`, or `jobs+blobs` | `statvfs` of `BLASTBOX_JOB_ROOT` and of the local blob store's root (its `local_root`: `BLASTBOX_BLOB_LOCAL_ROOT`, default the `blobs` sibling of the job root; absent for an S3 store). Free = bytes available to non-root (`f_bavail`). Paths are never label values |
| `blastbox_node_budget_bytes` / `blastbox_node_budget_vcpus` | -- | Node autosizer consensus budget (min of the budgets the dispatchers publish) |
| `blastbox_node_allocated_bytes` / `blastbox_node_allocated_vcpus` | -- | Sum of the pools' published reservations (resident + in-flight slots x per-slot footprint) |

**Disk roles:** roles on the same `st_dev` are reported once under a joined role (`jobs+blobs`).
btrfs subvolumes or bind mounts of one pool can have distinct `st_dev`s and so appear as separate
roles with identical totals -- **don't sum across roles**.

**Hung storage never stalls the API:** each filesystem source -- every disk root (`jobs`, `blobs`)
and the node share dir -- has its own background refresher, run at most every 10s. A scrape waits
for them at most 1s in total, then serves each source's last good values until 60s after they were
**read** (the refresh start) and after that omits **that source's** series only; a hung blob mount
does not hide the job-root or node series. At most one thread per source (so at most 3) can be stuck
on a hung mount, and `/v1/healthz` keeps answering. A source whose refresh has been blocked longer
than 60s logs one WARNING ("metrics refresh of <role> has been blocked for Ns"), re-armed once it
recovers. If a refresher thread cannot be started (e.g. `pids.max` exhausted) a WARNING is logged
once and the next scrape retries.

**Containers:** `/proc/stat`, `/proc/meminfo` and the load average are not namespaced, so inside a
plain container they describe the **host kernel** (all of the host's CPUs and RAM, not the
container's limit -- see the `blastbox_cgroup_*` series for that). Under **LXCFS**, or when the serve
container itself runs under **gVisor**, `/proc` reflects the container's slice instead. The disk
series describe the filesystems **mounted into the container** at the job/blob roots.

**Node budget series** come from the autosizer, which runs in the `dispatch` processes, not in
`serve`. The ingress reads the dispatchers' shared node dir **read-only** -- it never creates,
chmods or garbage-collects it, and reads only regular files (not symlinks, FIFOs or devices) of at
most 64 KiB. The four series appear only when the `serve` process has the same `BLASTBOX_NODE_*`
config (the autosizer must be active), `BLASTBOX_NODE_SHARE_DIR` is mounted into it (read-only is
enough), and `BLASTBOX_NODE_ID` matches the host's if one is set. The dir is created `0770`, so the
**ingress uid needs read+execute on it** (e.g. membership of the dispatchers' group).

The node series are **omitted** (never reported as a partial number) when:

- the share dir is unreadable (permission error) -- WARNING logged once;
- it holds more than 256 candidate snapshot files, or a candidate (regular, <= 64 KiB) snapshot
  that cannot be parsed or validated -- WARNING logged once (a stale snapshot is skipped, as the
  dispatchers skip it);
- the matched snapshots mix node ids, where an empty id counts as distinct (the same condition on
  which the dispatchers themselves fail closed) -- WARNING logged once;
- no live snapshot has published a budget, or the autosizer is not configured for `serve`.

**Exposure:** with `BLASTBOX_METRICS_PUBLIC=true` (the default) anyone who can reach `/metrics`
sees these values. On a shared node, blob-disk free bytes moving between scrapes leak the size of
other tenants' uploads/results (a side channel). Set `BLASTBOX_METRICS_PUBLIC=false` (with
`BLASTBOX_API_KEY`) where that matters.

## Node liveness alerts

Served by ingress where a PKI is (`blastbox pki init`). Each alert is logged at ERROR once
when it starts, exported as `blastbox_node_alert{kind,subject}` on `/metrics`, and listed by
`GET /v1/fleet/liveness` (API key) together with these thresholds.

| Var | Default | Notes |
|---|---|---|
| `BLASTBOX_NODE_HEARTBEAT_S` | `30` | Interval returned to agents as `heartbeat_s`, clamped to 10..300. |
| `BLASTBOX_NODE_MIN_AGENT_VERSION` | `0.0.0` | Returned as `min_agent_version`; an older agent stops claiming. |
| `BLASTBOX_NODE_SILENT_AFTER_S` | 3 × heartbeat_s | `node_silent`: an enrolled, unexpired node with no heartbeat for longer than this. Claims do not count: a node with no heartbeat client (the Python `HttpJobStore` node) reads silent. |
| `BLASTBOX_ENGINE_ORPHANED_AFTER_S` | `300` | `engine_orphaned`: QUEUED work older than this, and no node with evidence of serving the engine. A node serves an engine if it has a fresh heartbeat, a passing selftest for it, and either a claim for it (or an unscoped claim) in the last 90 s or a busy slot on it. |
| `BLASTBOX_ENGINE_ORPHANED_ENGINES` | every engine granted to an enrolled node | Comma-separated engines to watch instead. |
| `BLASTBOX_NODE_CERT_EXPIRING_S` | `172800` (48 h) | `cert_expiring`. A cert that lapsed within 24 h raises `cert_expired` instead of `node_silent`. |

`blastbox worker-link status --check [--max-handshake-age S]` (default 180) exits 0 if every
WireGuard peer handshook within S seconds, 2 if one is stale or never handshook, and 1 if the
dump cannot be read or a peer line cannot be parsed. Use it to alarm from a timer.

## Dispatch

| Var | Default | Notes |
|---|---|---|
| `BLASTBOX_DISPATCH_CONCURRENCY` | `1` | Dispatch-loop worker threads. **On a warm tier this MUST equal the warm pool size** — the warm path blocks until the job finishes, so N threads are needed to keep N slots busy (default 1 starves the pool). |
| `BLASTBOX_DISPATCH_WARM_ONLY` | `""` (off) | Claim-gate primitive: only claim jobs when a warm slot is free, and **never cold-fall-back** — overflow stays queued for the cold dispatcher. This is what makes a process a *warm sidecar*. |
| `BLASTBOX_CLAIM_UNTARGETED_AFTER_S` | `0` (off) | Opt-in **overflow posture**: this dispatcher declines an *untargeted* job (`target_tier` unset, the default) until it is at least this many seconds old, so a co-resident warm dispatcher with a free slot claims it first. Set it on the **cold** dispatcher of a warm+cold pair (e.g. `3`) — without it both poll the same queue and whichever polls first wins (measured: cold took 2–8 of 16 untargeted jobs with free warm Firecracker slots). A job pinned to this dispatcher's own tier is claimed immediately; one pinned to another tier stays unclaimable as always; `claimable_after` deferral and `BLASTBOX_DISPATCHER_ENGINE_SCOPED` still apply. Age is the job's `created_at` against the claiming host's wall clock (the same comparison `claimable_after` uses), so submitter/dispatcher clock skew shifts the effective delay by the skew — keep hosts NTP-synced. **The cost:** work no warm peer will take -- an engine the warm dispatcher does not serve, or any job while the warm pool is down, unready or full -- waits the full N seconds before this dispatcher picks it up. Bounded (every untargeted job becomes claimable at age N, so nothing starves), but pick N as the latency you accept on that path. Must be below `BLASTBOX_MAX_QUEUED_AGE_S` (refused when both are set on this dispatcher: the reaper would expire the work first). The same expiry also runs in the ingress (`serve`) and in every other dispatcher, each reading ITS OWN `BLASTBOX_MAX_QUEUED_AGE_S` -- which this dispatcher cannot see -- so keep that TTL above the delay on every process sharing the store. **Node autosizer:** under `BLASTBOX_NODE_*` autosizing a single-engine dispatcher with a delay publishes itself as *overflow-only*. For an engine with such a pool, the untargeted backlog is divided before planning: each undelayed (prompt) pool's share is the larger of what it can take (its cap less the jobs actually running on it -- idle ready slots still count as room -- and the jobs targeted at its tier) and its old even share. A warm-only dispatcher (`BLASTBOX_DISPATCH_WARM_ONLY`) whose warm pool cannot serve -- at least 3 restore failures (from any base generation) since a slot of its current base last served a job, and no slot ready or busy; job/worker faults never count, a base repair is not proof, and a dispatcher that falls back to cold always serves -- takes none: its untargeted work goes to the delayed pool and it holds no old-plan floor, only a one-slot **recovery probe** (a warm-slot reservation in the shared plan, within the budget) that keeps restoring: on a still-broken base it keeps failing, and once the base heals it becomes ready and the pool serves again within one restore; the ready probe slot is kept (even with an empty queue) until a job on it proves the base, so an idle healed pool doesn't cycle restores. (Failures left over from an older base, e.g. its slots timing out after a newer one already served, can briefly mark a healthy pool not serving; the probe bounds that to one restore.); the delayed pool gets only what the prompt pools cannot take (all of it when they are at their cap), plus its own targeted work, in-flight reservation and floors. Every pool is then planned by the ordinary allocator at its own footprint, and **no undelayed pool on the node is ever planned below what it got before this setting existed** (its old plan is held as a floor); only the delayed pool, or such a warm-only pool that cannot serve, can get less. While a warm pool is capped the engine can weigh a little more than its queue against other engines, but never at the cost of another engine's pre-existing share. Engines without a delayed pool, and any engine with a dispatcher that serves several engines (its backlog is their combined count), are planned exactly as before. The rules are version-gated **node-wide**: while any dispatcher on the node, of any engine, predates this (its snapshot lacks the `overflow_only`, `lease`, `running`, `engines` or `serving` field), every dispatcher -- old and new -- plans every engine the old way, so a rolling upgrade never leaves them planning against different splits (which could sum past the node budget). A stopped dispatcher's orphan lease holds only its reservation and never takes untargeted work; once the node is upgraded it is also left out of every engine's even split, so it no longer dilutes the live pools' shares. Only a **single-engine** dispatcher is treated as overflow-only. Honored by every in-tree queue store (SQL / Redis / memory), each of which declares `supports_untargeted_delay = True`; a store that does not declare it (a custom store, or a wrapper that does not expose the attribute) is **refused at startup** rather than trusted to honour the delay. A delegating wrapper that forwards the flag but drops the `untargeted_min_age_s` argument cannot be detected -- honouring the declared contract is the wrapper author's responsibility. Also **refused at startup** on a credential-less node (`BLASTBOX_DATABASE_URL=https://…` control-plane store — `/v1/nodes/claim` does not carry it) and on network-endpoint tiers (aws / static / cascade). Unset / empty / `0` ⇒ no delay; `nan` / `inf` / negatives / garbage **refuse startup** (before any warm slot is spawned) instead of silently becoming `0`. |
| `BLASTBOX_MAX_QUEUED_AGE_S` | `0` (off) | Opt-in **stale-queued reaper**: TTL after which a job still QUEUED is FAILed and its (untrusted) input deleted — bounds the `target_tier` footgun (a job pinned to a tier no dispatcher serves) and a >1k batch backlog. Honored by **every** dispatcher variant: the cold container `Dispatcher` and the network-endpoint `VmJobDispatcher`, **and by `blastbox serve`** — on the ingress host it also FAILs jobs nobody claimed and deletes their untrusted input, which is how `target_tier`-pinned work is bounded on an all-federated fleet (libvirt-VM / static / AWS / cascade). `0` ⇒ never reap on age (correct for huge legitimate batches). **On a federated fleet it also disposes of work no enrolled node can run**: the control plane excludes such a job from every node the first time it is refused (logging, once, which grant is missing), so it stops being churned and sits QUEUED for this sweep to fail. Without it that work stays queued harmlessly until a node holding the grant enrols — the exclusion lifts the moment the certificate set changes. |
| `BLASTBOX_ALLOW_TIER_ROUTING` | `0` | Allow a job to **request a specific warm backend** via a `target_tier` field at submit (claim-predicate honored by every store: memory / sql / redis). **Off (default) ⇒ `target_tier` is silently ignored** (like a per-job override that isn't permitted). The `worker_tier` label (e.g. `firecracker` / `gvisor` / `libvirt-vm`) is what a warm sidecar advertises and what UIs show. Gate this *with* `BLASTBOX_MAX_QUEUED_AGE_S` — a job pinned to a tier whose dispatcher is down would otherwise queue forever. |
| `BLASTBOX_DISPATCH_SOLE_OWNER` | `0` | Network-endpoint dispatcher only. `1` ⇒ this is the **only** dispatcher on the store, so orphan recovery may also reclaim a claim that crashed before the `worker_runtime="warm"` stamp. Leave `0` on a **shared** store (a cold dispatcher for the same engine) — it would otherwise FAIL that peer's live jobs. |

## Execution receipts (opt-in)

A dispatcher holding a signing key signs an **execution receipt** for every job it completes, at
the moment it seals the `DONE` result, from what *it* observed of that run. Nothing on the job row
feeds it (nodes, peer dispatchers and anyone with the DSN can write the row). The receipt is
written as `attestation.json` into the sealed output and uploaded with it; the ingress only serves
those bytes — it signs nothing.

| Var / command | Default | Notes |
|---|---|---|
| `BLASTBOX_ATTEST_KEY` | unset (off) | Path to this dispatcher's EC P-256 signing key, generated `0600` on first use. **The only switch** — `BLASTBOX_PKI_DIR` does not enable it. An existing key that is a symlink, not owned by the dispatcher's euid, or has any group/other permission bit is refused (logged, receipts off); a refused or unloadable key never fails a job. |
| `BLASTBOX_HOST_ID` | hostname | The `host` the receipt names. |
| *(command)* `blastbox attest-key --key PATH` | — | Prints the public key + `key_id` for a verifier to pin (generating the key if missing). **Run it as the dispatcher's service user and pass the path explicitly** — `sudo` resets the environment, so `BLASTBOX_ATTEST_KEY` does not survive it: `sudo -u blastbox blastbox attest-key --key /var/lib/blastbox/attest.key`. The dispatcher refuses a key file it does not own; the command refuses to mint as root unless `--allow-root` (only when the dispatcher itself runs as root). |
| `GET /v1/jobs/{id}/attestation` | — | The stored receipt, verbatim. `404` unknown job / no receipt (keyless dispatcher, `FAILED` job, a result stored without a marker by 0.1.45 or earlier until `migrate-results --remark` re-marks it, or a *tombstone* — below); `409` queued/running; `410` expired; `503` blob-store read error. Same auth as `GET /v1/jobs/{id}`. |
| `GET /v1/attestation/key` | — | This process's public key, only if `BLASTBOX_ATTEST_KEY` is set **and** the key already exists and is usable by this process (the ingress never mints one, and a key it cannot read or does not own is a quiet `404`). A convenience for pinning — a verifier must never trust a key because a host served it. |

**Upgrading from 0.1.45:** upgrade every ingress before any dispatcher or `migrate-results`, and
never roll an ingress back past this release once results have been uploaded by it — see
[upgrading-attestation.md](upgrading-attestation.md).

**One key per dispatcher host.** Each signing host — including every federated node that signs —
has its own key, and the verifier pins each one it accepts, by `key_id`. When a finalize does not
sign (no key, signing failed, input could not be hashed), it writes a *tombstone*
(`{"attestation": null, "reason": "…"}`) instead, so a superseded attempt's receipt in the store is
always overwritten; the route answers `404` for it. Every upload that ships a receipt or a
tombstone (the dispatchers' seals, the pending-upload sweep, and the legacy migration, which ships
a tombstone over a worker-written `attestation.json` rather than stripping it) also stores an
`attestation.withheld.json` marker holding the *cleared* body bound to the envelope it shipped
with (`{"attestation":"not-withheld","metadata_sha256":"<sha256 of that metadata.json>","withheld":false}`,
canonical bytes). A cleared marker only ever ships beside an `attestation.json` the host wrote in
the same upload. A result the retention sweeps upload *as-is* (its envelope declares, or cannot
rule out, an artifact at `attestation.json`) stores the marker in the tombstone shape instead; an
as-is retry after a failed upload ships the marker its earlier attempt wrote, and when an earlier
attempt vouched instead (its cleared marker bound to the same `metadata.json`) and a lowered limit
now makes the retry as-is, that marker is replaced by the withheld body. The route: no marker at all
answers `404` (a result stored by 0.1.45 or earlier: a node before 0.1.44 shipped worker trees
verbatim, so the route cannot tell who wrote its `attestation.json`; genuine receipts are
re-marked with `blastbox migrate-results --remark --verify-key …`); any marker but a well-formed
cleared body (the withheld body, a near-miss, one over 4 KiB) answers `404`; no stored
`metadata.json` answers `404`; otherwise — a cleared marker — the stored envelope decides, read under
the **ingress's** envelope ceiling — `BLASTBOX_MAX_METADATA`, but never below a 64 MiB floor — and
never past it (on S3 too: the read streams and stops at the ceiling). An envelope that declares (or cannot
be parsed around) a reserved name answers `404`, which no genuine result does. **An envelope
larger than the ingress's ceiling answers `404` too, even for a genuine receipt**: the ingress
cannot rule out a declared artifact at `attestation.json`, and a cleared marker cannot vouch for
it (a pre-receipt dispatcher shipped a worker's tree verbatim, and the worker can predict its
sealed envelope's hash). The `404` says so. **Set `BLASTBOX_MAX_METADATA` on every ingress at
least as high as on every dispatcher that seals results**, or receipts over the ingress's ceiling
are withheld, not served (below 64 MiB the floor applies, so a mismatch only bites past it). The store never deletes a single object, so a
later receipt-carrying upload of the same job overwrites an earlier as-is marker with the cleared
body rather than leaving it to withhold the receipt forever. A legacy tree whose envelope declares
(or cannot rule out) an artifact at the marker's own name is never shipped as-is or with a receipt
— its bytes could be the cleared body — so it stays retained (sweep) or is counted failed
(migration), logged as an error with its job id. So a ceiling mismatch can withhold a receipt
(fail closed), but cannot serve a forged one. Both names are reserved: a worker cannot declare an artifact at either. Deleting a
result (`DELETE /v1/jobs/{id}`, retention) removes `attestation.json` first and the marker last,
so a delete that fails partway (a `503`, the job left `DONE` for a retry) never leaves a stored
`attestation.json` without the marker that withholds it. Uploads store `attestation.json` after
every other artifact, then the marker, then `metadata.json`, each only after the previous one
landed, so a re-upload never stores the cleared marker before the file it vouches for. The
receipt is read only up to 1 MiB (a larger one is no receipt: `404`), and a tombstone's reason is
named only when it is one this host writes.

**Rotating the key:** rotate (or unset) `BLASTBOX_ATTEST_KEY` only when this host has **no
retained pending uploads**. A retained result is re-uploaded later by the pending-upload sweep,
which keeps its receipt only if it verifies against the host's *current* key — so results
pending at a rotation are re-uploaded without a receipt (a tombstone).

**What a receipt proves:** that the holder of the pinned key hashed *this* input
(`input_sha256`, from the bytes it handed the sandbox), sealed *these* `metadata.json` bytes
(`metadata_sha256`), and launched it under `worker_runtime`/`worker_tier` (on a local cascade,
the member tier that owned the slot — `firecracker`/`gvisor` — not `cascade`).

**The network posture is signed only where it was enforced and verified.** `net_policy_effective`
(the personality name) and `net_exit` (the exit driver actually *applied*) are signed only by the
local cold and local warm paths (including a local, file-style cascade, which runs through the
warm path), and a claim more restrictive than `direct` only when the dispatcher verified that
containment for this run:

- `--network=none` (none/drop, and warm slots) is always verified;
- a bridged exit (`inetsim`, `socks`, `tor`, `httpproxy`, the `bb-inspect` gateway) needs
  `docker network inspect` to report the bridge `--internal` (checked at dispatch, cached 60s;
  any error counts as unverified);
- a VPN exit (`wireguard`/`openvpn`) additionally needs a positive gateway health verdict from
  this dispatch (the egress health gate must be armed);
- `direct` makes no containment claim and is signed as-is.

Unverified → every network field is omitted and a WARNING names the bridge. When the applied args
fail a run closed (e.g. `exit=httpproxy,inspect=1` → `--network=none`) the receipt signs
`net_exit: "none"` with `net_downgraded: true`; a run routed through the TLS-MITM inspect gateway
adds `net_inspect: true`. **Every VM / network-endpoint tier** (libvirt, AWS, static, and a
network-style cascade — all run by `VmJobDispatcher`) omits the posture: its egress is a
declaration, not something the dispatcher enforces. Timestamps are integer epoch milliseconds;
the signed JSON contains no floats.

A node-agent receipt (the node-finalizer's, `worker_tier: node-agent`) also signs `node_id` (a non-empty string)
and `node_cert_sha256` (64 lowercase hex: the sha256 of the uploading node's verifying certificate);
verifiers accept and expose them as `VerifiedReceipt.node_id` / `.node_cert_sha256`. Verifiers before this
release refused them as unknown fields, so they could not verify any node-agent receipt.

A DB-backed dispatcher (cold, warm or VM tier) that claims a job whose `placement.nodes` lists
it signs `node_id` too: the id it was admitted under at claim (`BLASTBOX_PLACEMENT_NODE_ID`, or
the CN of `BLASTBOX_NODE_CERT`), and never `node_cert_sha256`. An unfenced job's receipt, or any
receipt from a host with no placement identity, is unchanged. Not emit-gated: `node_id` is a v1
field every verifier since the node-agent release accepts.

Verifiers accept, and `VerifiedReceipt.confinement` exposes, an optional
`confinement: {mode, available, applied}` record (`BLASTBOX_CONFINEMENT`, the host LSM the
sandbox's host processes are confined with, the one applied). Dispatchers do not sign it yet;
the confinement tier's enforcement change will ([HOST-PREP.md](HOST-PREP.md#confinement-tier)).
Older verifiers refuse unknown fields, so verifiers must be upgraded before that ships.

Verifiers accept, and `VerifiedReceipt.network` exposes (`filters`, `net_up`), two optional
network records, and dispatchers sign them. **Release requirement (two-phase hold):** no
published release accepts these fields yet — blastbox v0.1.50–v0.1.52 and `main` all refuse them.
The signing dispatchers must NOT be released until a blastbox release containing the verifier
change is published **and deployed to every receipt consumer**: every `blastbox.client.verify`
user (`blastbox attest verify`, SDK callers) *and Loadout* (its own accept change). A verifier at
0.1.52 or earlier rejects the whole receipt —
`ReceiptMalformed: receipt v1 carries unknown field(s) net_filters[, net_up]` — so every signed
fact on it, not just the new record, becomes unverifiable. Like the flags, each
appears only beside `net_policy_effective`, and each is an object of exactly these keys:

- `net_filters: {egress_ports, block_internal}` — the destination filters the dispatcher
  enforced: the ports egress was limited to (a strictly ascending list of ints 1–65535; `[]` = no
  port filter) and whether netd's destination filter blocked internal destinations (a boolean;
  `false` = no internal filter applied by netd, not reachability: a networked warm FC jail still
  blackholes internal ranges, see `net_up`). The cold path signs what its labels handed netd
  (read back with netd's own parser; netd's leak guard is a precondition of any egress on those
  tiers) — a non-empty record **only when that run's netd reported** that it installs the
  filters in the leak guard before wiring egress (the per-job filter report, below); without
  the report (an older netd, which wires a VPN route without the filters) the record is
  omitted, i.e. not attested; a warm run signs `{"egress_ports": [], "block_internal": false}`, because a
  personality with a destination filter never runs warm. The empty record means no destination
  filter applied; a run with exit `none`/`drop` (a downgrade included) also signs it (nothing to
  filter). An absent record is *not attested*.
- `net_up: {uplink, gen, blackholes_sha256, allow}` — the jail helper's `net_up` evidence for a
  networked warm Firecracker restore: the uplink name (`[a-z][a-z0-9-]{0,15}`, the jail helper's
  grammar; anything else is refused), its gateway's generation (the kernel netns
  id, an unsigned 64-bit int), the sha256 (lowercase hex) of `canonical(sorted(set(prefixes)))` over
  every IPv4 prefix blackholed in the jail's netns (canonical CIDR strings, sorted as strings),
  and the prefixes actually routed to the gateway (canonical IPv4 CIDRs, strictly ascending as
  strings, after the host blackholes won). The helper accepts only RFC1918 sub-prefixes at
  config; verifiers check spelling and order, not range, so a receipt that signs any other
  prefix still verifies and it is the consumer's to flag. The jail helper reports the digest and
  allow list from what its `net_up` installed; a helper too old to report them gets a receipt
  without `net_up` (the rest is still signed).

Lists are strictly ascending (ports numerically, prefixes as strings) so each set has exactly
one signed spelling. Receipts without either record verify exactly as before (`as_dict` and
`--json` render them unchanged; the human `blastbox attest verify` output adds `NOT RECORDED`
lines for the two records, as it does for `confinement`); any other unknown field is still refused, and the
receipt version stays `1` (a bump would fail every deployed verifier too).

**What it does not prove:** that detections are true (the envelope is still the worker's account).
And, plainly: **any pinned key whose holder can write the shared results prefix can attach a
receipt to a job it never ran.** Pin only keys of hosts you trust as much as the control plane.

### Verifying results (clients)

A consumer that submits files (`POST /v1/jobs`) and acts on the results should not reimplement
the check above: `blastbox.client.verify` (and `blastbox attest verify`) does it, failing closed.
It needs only the core package plus `cryptography` — never the host stack:

```
pip install 'blastbox[verify]'
```

**1. Pin each signing dispatcher's key, out of band.** On every host that signs (each dispatcher,
each signing federated node), as the dispatcher's service user:

```
sudo -u blastbox blastbox attest-key --key /var/lib/blastbox/attest.key > dispatcher-a.pem
```

Ship that file to the consumer through a channel you trust (config management, a reviewed
commit). It works as-is: the `key_id:`/`alg:` lines above the PEM are checked against the key, and
a mismatch refuses the file. A plain PEM public key, or the JSON body of `GET /v1/attestation/key`,
also works — but that route is a convenience: a key is trusted because **you** pinned it, never
because a host served it, so compare its `key_id` with the `attest-key` output on the signing host
before pinning it. One key per signing host; the verifier always **recomputes** each `key_id` from
the key (sha256 of its SubjectPublicKeyInfo, first 16 hex digits) and refuses two different keys
under one `key_id`. A receipt naming a `key_id` that is not pinned fails; the verifier never
fetches a key.

**2. Verify.** From a shell (exit `0` verified, `1` not verified, `2` usage or key error, `3`
not verified *yet*: the job is still running, or a 429/5xx/network error/timeout — retry):

```
blastbox attest verify --url https://ingress.example:8443 --job "$JOB_ID" \
    --key dispatcher-a.pem --key dispatcher-b.pem \
    --input sample.pdf --metadata-out metadata.json [--engine williamtells] [--max-age 86400] \
    [--cacert blastbox-ca.pem] [--token-file token] [--json]
```

The bearer token comes from `--token-file`, else `BLASTBOX_API_KEY` (never from the command
line). `--metadata-out` writes the metadata.json bytes **only after** they verified; act on those
bytes, not on a second fetch. Or from Python (standard library HTTP only; no redirects; the
receipt is read up to 1 MiB, metadata up to `max_metadata_bytes`, default 64 MiB):

```python
import hashlib
from pathlib import Path
from blastbox.client.verify import ReceiptError, fetch_and_verify, load_pinned_keys

keys = load_pinned_keys(Path("dispatcher-a.pem"), Path("dispatcher-b.pem"))
try:
    result = fetch_and_verify(url, job_id, keys=keys, token=token,
                              expect_input_sha256=hashlib.sha256(submitted).hexdigest())
except ReceiptError as exc:         # NoReceipt, FetchError(.retryable), BadSignature, ...
    reject(job_id, exc.code)        # fail closed
else:
    act_on(result.metadata)         # the exact bytes metadata_sha256 signs
```

`verify_receipt(body_bytes, keys=..., expect_job_id=..., expect_input_sha256=...,
metadata_bytes=..., expect_engine=..., max_age=...)` does the same for bytes you fetched yourself;
pass the raw response bytes (a parsed object cannot be checked for duplicate keys) and always
`metadata_bytes` when you act on the metadata.

It checks, in order, and fails with a typed `ReceiptError` whose `code` names the failure:
strict JSON (no duplicate keys, floats, `NaN`; at most 1 MiB) of exactly
`{"attestation", "signature"}` (`malformed`); a tombstone or a `404`/`410` from the route
(`NoReceipt`: `tombstone`, `no_receipt`, `expired`, with the server's reason — unauthenticated,
display only); `v == 1` and `alg == "ES256"` (`unsupported`); a pinned `key_id` (`unknown_key`);
exactly the v1 fields with their types (`malformed` — an unknown field is refused, not ignored);
the ES256 signature over `canonical(attestation)` under that pinned key (`bad_signature`); then
`status == "done"`, `job_id`, and when given `engine`, `input_sha256` (= sha256 of the bytes you
**submitted** — the dispatcher hashes the file it hands the sandbox, which is your upload unless
something altered it on the way),
`metadata_sha256` (= sha256 of the metadata bytes you hold) and the age of `issued_at_ms`
(`status_not_done`, `job_id_mismatch`, `engine_mismatch`, `input_mismatch`, `metadata_mismatch`,
`stale`, `issued_in_future`). A verified receipt reports whether the input and the metadata were
bound (`input_bound`, `metadata_bound`).

**What a verified receipt proves:** that the holder of a key **you pinned** sealed exactly the
metadata.json bytes you hold, for this `job_id` and `engine`, having hashed an input equal to the
bytes you submitted (with `--input` / `expect_input_sha256`), and launched it under
`worker_runtime`/`worker_tier`. The artifacts are covered transitively: the verified envelope
lists each declared artifact's `sha256`, so check every artifact you fetch (or every member of
the `/result` ZIP) against it.

**What it does not prove:**

- That the detections are true: the envelope is still the worker's account of the run.
- That the key holder actually ran the job, if it can write the shared results prefix (above).
  Pin only hosts you trust as much as the control plane.
- **Anything about the network unless the receipt says so.** `network` (`net_policy_effective`,
  `net_exit`, `net_downgraded`, `net_inspect`) is present only where the dispatcher enforced —
  and, for containment, verified — the posture itself: local cold and local warm runs. Every
  VM / network-endpoint tier (libvirt, AWS, static, a network-style cascade) omits it, as does a
  containment the dispatcher could not verify. **Absent means "not attested", never "no
  network"**: `VerifiedReceipt.network` is `None`, the CLI prints `NOT ATTESTED`. If your policy
  requires contained detonation, require `network` and an `exit` your operator has defined as
  contained (the exit *name* is operator-defined).
- Freshness, unless you pass `max_age`: the timestamps are the signer's clock, and a receipt is
  bound to its `job_id`, so it can only ever be replayed for the same job.
- Anything for a result without a receipt: a keyless dispatcher, a withheld receipt, a `FAILED`
  job and results stored by 0.1.45 or earlier (until re-marked) all answer `404`. Whether to
  accept an unattested result is your policy; the library reports it as `NoReceipt`, never as
  verified.

## Startup store canary

Before a dispatcher claims its first job it proves it can actually **store and serve a result**:
it PUTs a sealed envelope through the same blob store it will use for real results, reads the
bytes back, compares them and deletes them. Not a mock — a store that cannot do that cannot serve
a job, whatever the config says. Runs on **every** dispatcher variant: the container `Dispatcher`
and the network-endpoint `VmJobDispatcher` (libvirt-VM / static / AWS / cascade).

**Startup fails closed; the periodic pass only logs.** A misconfigured store at boot is a config
error and the useful failure is a loud one — the alternative is a stack that looks healthy and
marks thousands of jobs DONE with results nobody can fetch. Once serving, a store that goes away
is a *brownout*, not a config error, and tearing down warm capacity over it is the behaviour
issue #79 exists to prevent.

| Var | Default | Notes |
|---|---|---|
| `BLASTBOX_CANARY` | `1` (on) | Startup self-test + periodic re-check. **Disabled only by an explicit false** — `0`/`false`/`no`/`off`. Anything else (including a typo, or the set-but-empty value compose produces for an unset variable) leaves it **ENABLED** and logs a warning: an affirmative allowlist would let a fat-fingered `treu` silently fail *open* on a check whose whole value is failing closed. |
| `BLASTBOX_CANARY_INTERVAL_S` | `900` | How often to re-run the round-trip while serving. Advisory: it logs, it never gates. `0` ⇒ startup only. Non-numeric, **non-finite** (`nan`, `inf`) and **negative** values fall back to 900 with a warning — `float()` accepts all three, and each would silently switch the periodic pass off while the documented disable value is `0`. Network dispatchers (aws/static/cascade) honour this cadence too; their loop wakes on the earlier of this and the maintenance interval. **Versioned buckets:** the probe reuses a stable key, so at most one LIVE object exists — but each re-run still writes a new version and the delete adds a marker, so the canary also best-effort deletes its own noncurrent versions. That needs `s3:ListBucketVersions` + `s3:DeleteObjectVersion`; where those are withheld `delete_job` now RAISES first, so `_cleanup` logs `canary.cleanup_failed` and the version purge never runs — the leftover is reported rather than silent, and the remedy is still a lifecycle rule expiring noncurrent versions under the results prefix. The purge lists a page at a time and re-lists after each delete, so it keeps working past the 1000-entry page boundary the canary's stable key reaches in about ten days at this cadence. |
| `BLASTBOX_REQUIRE_SHARED_BLOB_STORE` | `0` (advisory) | Declare that this deployment's results **must** be readable by other machines. With it set, a dispatcher claiming from a shared queue (postgres/redis) while writing to a `LocalBlobStore` **refuses to start**. Default is a loud warning instead, because the canary cannot infer the answer: both single-node-on-local-postgres and multi-node-with-`BLASTBOX_BLOB_LOCAL_ROOT`-on-NFS are documented, valid configurations that look identical from inside the process. Set this on a fleet where a local store is never correct. An unrecognised non-empty value is **warned about and treated as unset** rather than silently ignored. |

### Blob-target agreement (dispatcher ↔ ingress)

Every process on one job queue must write and read results at the **same** blob target. The
round-trip canary only ever touches its own store, so `dispatch` on `s3://results/stack-b` and
`serve` on `s3://results/stack-a` both pass their own checks while every finished job reaches DONE
and then 404s.

At startup each process registers its target through the **job queue** — the one thing the two are
guaranteed to share — and **refuses to start** if another process already registered a different
one, naming both targets and which side holds which. Registration is a compare-and-swap, so a
simultaneous boot has exactly one winner rather than each process recording its own answer.

Deliberately migrating targets:

```
blastbox blob-target show          # what the queue currently requires
blastbox blob-target reset --yes   # forget it; both sides re-register on next start
```

Set **`BLASTBOX_DISPATCHER_ID`** to a stable name per logical dispatcher when running under
Docker or Kubernetes. The canary key falls back to the container hostname, which is ephemeral —
so without it, every rollout writes a new probe key, and on a store that grants PUT/GET but denies
DELETE that means one more permanent object per restart.

`reset` **refuses without `--yes`**, because agreement is checked only at startup: processes that
are already running never revalidate, so clearing under a live fleet lets a restarted process adopt
the new target while the others keep the old one — results written to one store and served from
another. Stop every dispatcher and ingress on this queue first.

After a reset, start **one** side first and confirm its logged `canary.blob_store` line before
starting the other — otherwise you simply record the wrong target again. There is no environment
variable for this on purpose: one set to get past a migration tends to stay set, silently disarming
the check on a fleet that believes it is protected.

**Non-local stores only.** A `LocalBlobStore` fingerprint is a host-local *path*, and the
documented multi-node NFS deployment legitimately mounts one export at different mount points per
host — comparing those paths would refuse a working fleet. The real local hazard, a *private* local
store behind a shared queue, is what the shared-store coherence check above is for.

A third-party `JobStore` that does not implement the registry logs
`canary.blob_target_unverified` and starts — absence of the capability is not evidence of
disagreement.


**On a versioned S3 bucket**, `S3BlobStore.delete_job` is version-aware (issue #89): it probes
`GetBucketVersioning` once per store and, when versioning is `Enabled` *or* `Suspended`, removes
every version and delete marker under the job's results prefix rather than adding a marker over
them. Suspended counts because suspending stops new versions but keeps the ones already made.

Grant **`s3:GetBucketVersioning`** on every S3 deployment, versioned or not — it is read-only and
it is what lets the store take the cheap path knowingly. On a versioned bucket also grant
**`s3:ListBucketVersions` + `s3:DeleteObjectVersion`**; without them the delete raises and the job
stays retryable rather than being reported as reclaimed.

If `GetBucketVersioning` is withheld the store assumes versioned — the safe default for an
operation whose contract is that the bytes are gone. If version listing is *also* permanently
refused (no permission, or an S3-compatible endpoint without the versioning APIs) it falls back to
the keyless delete and logs a warning naming the permissions, so an unversioned bucket with a
narrow policy keeps working. That fallback is scoped deliberately: it does not apply to a bucket
**confirmed** versioned, and a *transient* failure (throttle, timeout, 5xx) propagates rather than
being mistaken for "unversioned".

A lifecycle rule expiring noncurrent versions is still worth having as a backstop for residue left
by earlier versions of blastbox (deletes before this fix left a marker plus every prior version),
and `BLASTBOX_CANARY_INTERVAL_S=0` bounds the canary's share to one object per boot.

The startup line names the backend, bucket, prefix and endpoint
(`canary.blob_store S3BlobStore(bucket/prefix via http://…)`), and `blastbox serve` logs the same
shape for the target it serves results **from** — so a dispatcher and an API pointed at different
targets are greppable side by side. The probe stages its synthetic output under the dispatcher's
own job root (not the system temp dir) and uses a key stable per host+tier, so a store that denies
DELETE leaves exactly one object rather than one per probe.

That mismatch now **fails** rather than merely being visible: each process registers its blob
target through the job queue at startup and refuses to start if another process on that queue
registered a different one, in either boot order, including local-versus-remote. See
*Blob-target agreement* below for the enforcement, its scope, and the migration command.

## Runtime selection (docker: runc / runsc)

| Var | Default | Notes |
|---|---|---|
| `BLASTBOX_WORKER_RUNTIME` | auto | Force `runsc` or `runc`. Forcing `runc` still requires `BLASTBOX_ALLOW_RUNC=1`. |
| `BLASTBOX_ALLOW_RUNC` | `0` | Explicit consent to run the worker under plain `runc` (no gVisor) in deliberate degraded mode. Without it, the dispatcher **fails closed** (`InsecureRuntimeRefused`) when no secure runtime exists. |
| `BLASTBOX_REQUIRE_SECURE_RUNTIME` | `0` | Hard lockdown — refuse `runc` **even if** `ALLOW_RUNC` is set. |
| `BLASTBOX_SECCOMP_JSON_HOST` | `""` | **Host** path to the worker seccomp profile (`--security-opt=seccomp=…`). Unset → docker-default seccomp applies (a warning is recorded). |
| `BLASTBOX_LIBVIRT_URI` | `""` | libvirt connection URI passed to every `virsh` call as `-c` (e.g. `qemu:///system`, `qemu:///session`, `qemu+ssh://root@host/system`). Unset = whatever `virsh` defaults to for the invoking user, which is a property of *who is running*, not of the host. Needed on any box running more than one libvirt: a per-worker `connect_uri` in `vmcompose.yml` overrides this. Deliberately not `LIBVIRT_DEFAULT_URI`, which everything else on the host would inherit. |
| `BLASTBOX_APPARMOR_PROFILE` | `blastbox-sandbox` | Name of the AppArmor profile attached to the **detonated child** (`aa-exec -p <name>`), for both the `nsjail` and `bwrap` backends. This repo **ships** a profile under the default name (`deploy/apparmor/blastbox-sandbox`); it still has to be loaded on the host (`apparmor_parser -r -W`), and until it is, both namespace backends report `apparmor_missing`. See `deploy/apparmor/README.md` before adapting it — attaching a profile is also what makes nsjail pass `--proc_rw`. |
| `BLASTBOX_APPARMOR_OBSERVED` | — | Set **by the dispatcher**, not by hand: `<profile>:<mode>` (comma-separated for several), the mode the kernel reported on the host when that container was launched. `absent` is a mode too — the dispatcher read securityfs and the profile was not in it, which is a stronger disproof than `complain`. Not set on the gVisor warm/snapshot tier, whose environment is frozen at checkpoint time and could only carry a stale claim. Outranks `BLASTBOX_APPARMOR_PROFILES`, because it carries the MODE — so a profile the host sees in `complain` becomes a positive disproof in the worker instead of an unverifiable claim. The worker's own securityfs read, where possible, still outranks both. |
| `BLASTBOX_APPARMOR_PROFILES` | `""` | Comma-separated profile names the operator **asserts are loaded and enforcing** on this host, for when `/sys/kernel/security/apparmor/profiles` is unreadable (it is root-only). It is additional evidence, never an override: naming a complain-mode profile here asserts something untrue, and a profile not named is simply not asserted. Affects `secure`: a child profile that cannot be confirmed means `apparmor_missing` on both `nsjail` and `bwrap`. |
| `BLASTBOX_ALLOW_CONFINEMENT_LOSS` | `0` | Lets a worker keep running after the AppArmor profile it was **admitted with** stops enforcing (unloaded, switched to complain, or no longer confirmable). Deliberately NOT covered by `BLASTBOX_WARN_ON_INSECURE`: the dispatcher sets that one automatically for every runsc worker, so honouring it here would switch this refusal off everywhere the fleet runs. A backend that never had a profile is unaffected either way. |
| `BLASTBOX_WARN_ON_INSECURE` | — | Set by the dispatcher into the worker (under runsc — `/proc` can't reflect host flags; or under opted-in runc) so the worker's sandbox self-check runs leniently instead of aborting. Not normally set by hand. |

## Worker resource caps

| Var | Default | Notes |
|---|---|---|
| `BLASTBOX_WORKER_MEMORY` | `4g` | `--memory` (and `--memory-swap`, swap disabled). |
| `BLASTBOX_WORKER_PIDS_LIMIT` | `256` | `--pids-limit` (fork-bomb cap). |
| `BLASTBOX_WORKER_CPUS` | `1.0` | `--cpus`. |
| `BLASTBOX_WORKER_NOFILE` | `4096` | `--ulimit nofile`. |
| `BLASTBOX_WORKER_TIMEOUT_S` | engine | Per-job wall-clock budget. |
| `BLASTBOX_WARM_CLAIM_TIMEOUT_S` | `60` | *(network-endpoint tiers)* Max seconds a job waits for a warm slot before requeuing (capacity pressure ≠ failure). Bounded **separately** from `WORKER_TIMEOUT_S` so a late claim can't eat the detonation budget; the heartbeat watchdog covers `claim + detonate`. |

**Output-trust / extraction-DoS caps** (`Limits.from_env`) — strict-by-default bounds on what an untrusted worker may read in and write back. Each must be a positive integer in `[1, ceiling]` (byte ceiling 256 GiB, count ceiling 65536); `0` / negative / unparseable raises a `ValueError` naming the offending var.

| Var | Default | Notes |
|---|---|---|
| `BLASTBOX_MAX_INPUT` | `104857600` (100 MiB) | Max accepted input-file size (also enforced pre-spool by the ingress 413 body guard). |
| `BLASTBOX_MAX_JOB_WAITERS` | `256` | How many `GET /v1/jobs/{id}?wait=<s>` long-polls may wait at once (`wait` is capped at 10 s; the answer comes when the job is terminal or `wait` runs out). Past this bound the answer is immediate. `wait` absent or `0` answers at once, as before; an older host ignores it, so clients must still poll. |
| `BLASTBOX_MAX_METADATA` | `4194304` (4 MiB) | Max size of the worker's `metadata.json`. Set it on every ingress at least as high as on every dispatcher: the attestation route withholds (`404`) the receipt of a result whose envelope exceeds the ingress's envelope ceiling, which is this value but never below 64 MiB. |
| `BLASTBOX_MAX_ARTIFACT` | `52428800` (50 MiB) | Max size of a **single** output artifact. |
| `BLASTBOX_MAX_TOTAL_ARTIFACTS` | `524288000` (500 MiB) | Max **total bytes** across all artifacts (a byte cap, despite the name — not a count). |
| `BLASTBOX_MAX_ARTIFACTS` | `1000` | Max **number** of artifacts. |

The dispatcher forwards its `BLASTBOX_MAX_METADATA`, `BLASTBOX_MAX_ARTIFACT`,
`BLASTBOX_MAX_TOTAL_ARTIFACTS` and `BLASTBOX_MAX_ARTIFACTS` to every cold worker and remote agent
(dispatcher-owned: a job param cannot set them), so an engine sizes its output to the cap the host
trust gate enforces. Set them on the dispatcher. The local **warm** tiers (gVisor / Firecracker
snapshot slots) build their limits once from the guest env frozen into the base: set the same values
there too (`BLASTBOX_GVISOR_EXTRA_ENV`, or the Firecracker guest `.env`), or warm and cold results
of one engine can differ.

## Worker in-process sandbox + nono

| Var | Default | Notes |
|---|---|---|
| `BLASTBOX_SANDBOX` | auto | Force the inner backend. Linux: `nsjail` → `bwrap` → `nono` → `container` (auto picks the best available; `container` is chosen inside an OCI host). **macOS:** `seatbelt` → `appsandbox` (see below); `container` is never auto-selected there. A backend forced on the wrong OS is refused, not substituted. |
| `BLASTBOX_NONO_BIN` | `nono` on PATH | nono binary for the standalone `NonoSandbox` backend. |
| `BLASTBOX_NONO_STATE_DIR` | `/var/lib/blastbox/nono-state` | nono's relocated `$HOME/.nono` state root (must be **off** the grants). |
| `BLASTBOX_WORKER_NONO_WRAP` | off | **Outer** nono-wrap of the *whole worker command* (cold path). Landlock-gated: applied under `runc`, **skipped+warned under `runsc`** (gVisor Sentry has no Landlock — see DEPLOYMENT). |
| `BLASTBOX_WORKER_NONO_BIN` | `/usr/local/bin/nono` | nono binary for the outer wrap (baked into the worker image). |
| `BLASTBOX_WORKER_NONO_PROFILE` | `""` | nono profile JSON (e.g. a `blastbox.profile`-generated policy) for the outer wrap; preferred over the coarse baseline grants. |
| `BLASTBOX_WORKER_NONO_STATE_DIR` | `/run/nono` | Dedicated writable tmpfs for the outer wrap's nono state (off the grants). |
| `BLASTBOX_ENGINE` | `""` | Worker-side engine selector breadcrumb (reserved; not client-settable). |

### macOS backends (`seatbelt`, `appsandbox`)

Both confine the child with the kernel's Sandbox.kext; design + measurements in
[specs/2026-10-10-macos-sandbox-design.md](superpowers/specs/2026-10-10-macos-sandbox-design.md).
`seatbelt` (default) needs no setup. `appsandbox` needs `blastbox macos prepare` once. Check both
with `blastbox macos doctor [-- <engine self-test>]`. Network is always denied on macOS, even
when a netpolicy grants egress: there is no netd/rooter there to steer it.

| Var | Default | Notes |
|---|---|---|
| `BLASTBOX_MACOS_SCRATCH_DIR` | `$TMPDIR` | Parent of each run's fresh 0700 scratch dir (the child's `HOME`, `TMPDIR`, `CFFIXED_USER_HOME` → framework caches). Deleted after every run. |
| `BLASTBOX_MACOS_NPROC_BUDGET` | `512` | Processes all of the worker's concurrent sandboxed runs (Seatbelt and App Sandbox) may create together. Darwin's `RLIMIT_NPROC` counts the whole user, so every run in flight gets the same absolute ceiling: the user's process count when the first of them started, plus this budget (each run is also capped at its own count + 64). Re-measured once no run is in flight. |
| `BLASTBOX_APPSANDBOX_ROOT` | `~/Library/Application Support/blastbox/appsandbox` | Slot root written by `blastbox macos prepare` (manifest, signed launcher bundles, per-slot `io/`, locks). Must not overlap any `--ro` path. |
| `BLASTBOX_APPSANDBOX_SLOT_WAIT_S` | `30` | How long a run waits for a free slot before failing. Concurrency == `prepare --slots`. |
| `BLASTBOX_WORKER_AGENT_ALLOW_UNSANDBOXED_ENGINE` | `0` | macOS only: let the agent serve an engine that doesn't declare `sandboxed_parsing = True` (it may then parse hostile input inside the agent). Accepts `0/1/true/false/yes/no` (any case); any other value stops the agent at startup. |
| `BLASTBOX_WORKER_AGENT_REQUIRE_WARMUP` | `1` on macOS, `0` elsewhere | A failed `engine.warmup()` (or an engine with none) makes `/healthz` 503 (retried with backoff until it passes) instead of continuing cold. Accepts `0/1/true/false/yes/no` (any case); any other value stops the agent at startup. |

`SandboxRequest.accelerators` (`{"gpu", "ane"}`) is default-deny: `seatbelt` opens exactly the
Metal / Neural Engine driver clients and services each needs; `appsandbox` (Apple's application
profile) already permits both. Memory: Darwin does not enforce `RLIMIT_AS`, so
`Limits.memory_bytes` is enforced by polling the summed RSS of the run's whole process family, and `tmpfs_bytes` by polling its writable dirs (SIGKILL when over).
`SandboxRequest.seed_home` / `capture_home` (macOS only) clone a warm cache into each fresh run and
capture one from a **trusted** run. Vision's Neural Engine plan drops from ~1.1 s to ~0.1–0.15 s per
image, with no state flowing back between jobs.

## Warm pool

| Var | Default | Notes |
|---|---|---|
| `BLASTBOX_POOL_RUNTIME` | runtime default | Warm backend: `firecracker`, `gvisor`, `aws-lambda-microvm`, `aws-lambda-snapstart` (warm AWS — suspend/resume), `aws-ec2`, `aws-ec2-hibernate` (warm AWS — hibernate C/R), `static`, or `cascade` (tiered local→overflow). |
| `BLASTBOX_POOL_WARM_SIZE` | — | Number of pre-warmed slots. |
| `BLASTBOX_POOL_CEILING` | — | Max concurrent slots (warm + burst). |
| `BLASTBOX_POOL_BURST_SIZE` | — | Extra cold-burst slots above the warm set under load. |
| `BLASTBOX_POOL_SPAWN_RATE` | — | Slot replenish rate. |
| `BLASTBOX_POOL_WARMING_TIMEOUT_S` | `120` | Max seconds a slot may sit WARMING before eviction. **Raise for cloud tiers** (`aws-ec2` first-boot can exceed 120s) or healthy-but-slow slots get churned. |
| `BLASTBOX_POOL_WARM_SNAPSHOT` | `0` | FC only: restore from a memory snapshot (warm-UNO) instead of cold-booting the guest. |

### Pool safety controls

These decide when the pool **evicts a slot** or **destroys and rebuilds a snapshot base**. All
default to values derived from `BLASTBOX_POOL_WARM_SIZE`, so leaving them unset is the supported
configuration — set them when an incident or a specific tier demands it.

| Variable | Default | Meaning |
|---|---|---|
| `BLASTBOX_POOL_SNAPSHOT_REBUILD_AFTER` | `2 × warm_size` (min 4) | Consecutive restore/warm failures before the snapshot base is invalidated and rebuilt. **`0` disables automatic base invalidation entirely** — the incident escape hatch. It applies to every rebuild path, including per-tier repair inside a `cascade`. |
| `BLASTBOX_POOL_PRE_GUEST_REBUILD_AFTER` | `3` | How many **distinct** slots must fail *before their guest ever executes* before the base is judged poisoned. Far lower than `SNAPSHOT_REBUILD_AFTER` on purpose: that threshold is sized for failures which might be the **documents**, so it must tolerate a run of bad samples. A slot that never reached its guest carries no such ambiguity — it did not fail *on* a sample, it failed to become able to run one. At `warm_size=24` the ordinary threshold is 48, so without this a wedged base costs 48 real jobs, each burning the full worker timeout, before the tier repairs itself — which is how a warm tier silently degrades to cold-only for hours. Distinct slots, because one wedged worker is not a wedged base. The guest itself reports the start: it sends a START frame the moment it has the job and before it begins work, so a document that **hangs a healthy slot** acks first and is never attributed to the base. A worker image too old to send one leaves the answer UNKNOWN, which also never convicts — so a mixed-version fleet degrades to today's behaviour rather than misfiring. `0` disables the fast path; values below 2 are floored to 2. |
| `BLASTBOX_POOL_MAX_EVICTIONS_PER_WINDOW` | `max(2, warm_size)` | Cap on slots evicted per window, so one bad signal cannot churn the whole warm set at once. **`0` blocks heuristic eviction entirely** — the incident escape hatch, and the direction a zero reads in; it is *not* an "unlimited" sentinel. This stops only the *wedge heuristic*: a slot the runtime CONFIRMS dead is still reaped. |
| `BLASTBOX_POOL_MAX_CONSECUTIVE_FAILURES` | pool default (`2`) | Worker-attributed failures in a row before a reusable slot is burned out. Only failures attributed to the *worker* count — a bad sample (`engine_error`) or a host-side failure does not. |
| `BLASTBOX_POOL_UNKNOWN_GRACE_S` | `300` | How long a slot may stay **continuously UNKNOWN** (control plane not answering) before it may be replaced. Must comfortably outlast a real control-plane brownout. `0` disables the escalation, which lets a slot stay unknown forever and wedges the tier. **Also bounds the WARMING exemption (issue #79): a slot whose readiness is UNKNOWN is not aged against `warming_timeout_s` while an episode is open, and the unobservable interval is credited back when it closes.** ⚠️ `0` therefore does the OPPOSITE on the two paths: it disables escalation for an IDLE slot (which can then stay unknown forever), but it also disables the WARMING exemption — so every WARMING slot is aged and evicted on the control plane's silence, which is the brownout failure this setting otherwise prevents. Do not set `0` as an incident escape hatch. |
| `BLASTBOX_POOL_CAPACITY_STARVED_AFTER_S` | `300` | How long the pool may be unable to spawn **for capacity reasons** before that stops being backpressure and is logged as `pool.spawn_capacity_starved` (ERROR, once per episode). `0` disables the alert. |
| `BLASTBOX_POOL_MAINTAIN_INTERVAL_S` | `5` | Per-slot cooldown for the idle-maintenance seam. The hook may make uncached control-plane calls and `tick()` runs at ~10Hz, so without an interval an `aws-ec2-hibernate` pool issues a describe every 0.1s per slot and **manufactures the very brownout** the rest of this page exists to survive. This is the pool's control-plane CALL RATE; turn it up during an incident. **`0` is NOT an off switch here** — it would mean *no cooldown*, i.e. the opposite — so it is ignored with a warning and this default is used. |
| `BLASTBOX_POOL_MAINTAIN_BUDGET_S` | `5` | How long ONE maintenance pass may occupy the pool's **single tick thread** — the thread that also drives promotion, health checks, reaping and replacement spawning. The runtime's own ceiling (`BLASTBOX_AWS_HEALTH_PROBE_TIMEOUT_S`, 30s) is sized for a *background* probe, and the rotation reaches a different slot each tick, so a control-plane brownout stalls that thread **continuously** rather than once. Expiry is **not a verdict**: the bounded call answers UNKNOWN and the slot is reconsidered on a later rotation, never retired for it. `0` ⇒ fall back to the runtime's own ceiling. |

> Capacity misses are deliberately *not* failures: a full cascade, a cooling static fleet or a
> saturated tier must never invalidate a base. `pool_spawn_capacity_miss_total` counts them
> separately from spawn failures so a dashboard cannot confuse "we are busy" with
> "spawning is broken".

## Node pool autosizer (opt-in)

Right-sizes every node-managed pool on one physical host from live demand under the host's
RAM/vCPU budget, instead of hand-tuning `BLASTBOX_POOL_CEILING` per engine. Runs inside
`blastbox dispatch`; **OFF by default** — a node behaves exactly as today unless a switch below is
on. Each dispatcher publishes a demand snapshot to a shared node dir and reads its peers', then
runs the same deterministic allocation over the whole-node view and resizes its own pool. See
`src/blastbox/host/node_sizer.py`.

It manages **firecracker/gvisor** warm pools, the **pool-less cold-only dispatcher** (which
publishes a cold-worker reservation + gets a budgeted admission gate), and an **all-local cascade**
(a `BLASTBOX_POOL_TIERS` cascade whose tiers are all fc/gvisor — a cascade with any off-node tier
stays unmanaged). The same engine on two tiers is two `(engine, tier)` pools that **share** the
budget, and their shared **untargeted** backlog (jobs with no pinned `target_tier`, claimable by
either tier) is counted **once** across the tiers rather than once per tier. Worked multi-worker /
multi-tier examples: [DEPLOYMENT.md → *Auto-sizing a multi-worker host*](DEPLOYMENT.md#4-auto-sizing-a-multi-worker-host-node-pool-autosizer).

**Node-wide participation is required.** The budget is only honored if **every** dispatcher on a
host participates with a **consistent** config. Coordination is a whole-node protocol: the plan
is a pure function of the shared view, so all dispatchers must agree on it. Concretely, on one
host:
- **Enable node management on ALL co-located dispatchers, or none.** A dispatcher left with
  `RESOURCE_MANAGEMENT`/`BALANCING` off publishes no reservation and keeps running its static pool,
  but its footprint is then invisible to the managed peers, which allocate the whole budget as if
  it weren't there — persistent oversubscription. This cannot be detected from the shared view (a
  non-participant is silent), so it is an operating requirement, not something the sizer can guard.
- **Use a consistent `BLASTBOX_NODE_ID`** (all unset for one host, or one shared tag) and a
  consistent `BLASTBOX_NODE_BALANCING` / budget config (`RAM_HEADROOM`, `VCPU_OVERSUBSCRIPTION`).
  Divergences the sizer *can* see it reconciles safely — a mixed balancing mode falls back to
  static for all, a divergent budget reconciles to the elementwise minimum, and a mixed
  tagged/untagged node view fails closed to the warm floor — each with a one-time warning. These
  are safety nets, not a substitute for consistent config: they degrade capacity to avoid
  oversubscribing, and clear once the config is aligned.

**Budget bounding.** When the autosizer manages a pool (`RESOURCE_MANAGEMENT`/`BALANCING` on,
firecracker/gvisor tier): the pool ceiling is capped at `BLASTBOX_DISPATCH_CONCURRENCY` (the
sizer never warms more slots than the dispatcher can run — each in-flight job, warm *or* cold,
is one slot of RAM), and the pool starts **unspawned** (`warm=0`) and is sized synchronously
from the node budget before it serves, so a full/rolling startup can't transiently over-spawn.
The autosizer does **not** force `warm_only` — that would break jobs needing a cold egress
personality (which bypass the warm pool) and doesn't bound cold RAM anyway. Instead the cold
path is bounded against the same budget: a cold worker spawns footprint **outside** the warm
pool, so the sizer drives a live gate to the budget's **cold headroom** (`ceiling − warm
reservation`) on every resize. Only the cold path takes a permit (warm dispatch reuses a
resident slot and is never gated); when there's no headroom a cold job is requeued rather than
oversubscribing. So **warm residency + cold workers stay within the ceiling** instead of each
independently reaching it. This is **best-effort**, not a hard guarantee — a warm burst within a
sizing interval can transiently overshoot before the gate catches up, a bounded overshoot that
self-corrects next tick (plus idle-slot reaping). Set `BLASTBOX_DISPATCH_CONCURRENCY` per engine
so that Σ(concurrency·slot-footprint) ≤ the node budget across the engines a node serves.
For a SQL job store an index on `jobs(status, engine, target_tier)` is created — `CONCURRENTLY`
on Postgres so upgrading a large table doesn't block writes — keeping the per-tick backlog
counts cheap.

| Var | Default | Notes |
|---|---|---|
| `BLASTBOX_NODE_RESOURCE_MANAGEMENT` | `0` | Enforce the node RAM/vCPU budget: cap total slots so engines can't oversubscribe the host. With balancing off, each engine gets a static, weight-proportional share. |
| `BLASTBOX_NODE_BALANCING` | `0` | Dynamically rebalance the budget across engines by live queue backlog (implies `RESOURCE_MANAGEMENT`). |
| `BLASTBOX_NODE_ADAPTIVE` | `0` | Nudge the RAM budget from observed free memory (bounded; never exceeds physical RAM). |
| `BLASTBOX_NODE_ENGINES` | — | Inventory of engines on this host: `name` or `name=url`, comma-separated (e.g. `clippyshot,redtusk,titanarum`). Engine names must be plain slugs (`[A-Za-z0-9._-]`, no path separators). |
| `BLASTBOX_NODE_ENGINE_<NAME>_RAM_MIB` | `2048` | Per-slot RAM footprint for that engine (a warm microVM). |
| `BLASTBOX_NODE_ENGINE_<NAME>_VCPUS` | `1` | Per-slot vCPU footprint. |
| `BLASTBOX_NODE_ENGINE_<NAME>_MIN_WARM` | `0` | Warm floor (slots kept hot even at zero backlog; soft — shed to the afforded ceiling under a tight budget). |
| `BLASTBOX_NODE_ENGINE_<NAME>_MAX_CEILING` | `64` | Per-engine hard cap. |
| `BLASTBOX_NODE_ENGINE_<NAME>_WEIGHT` | `1.0` | Static budget share when balancing is off. |
| `BLASTBOX_NODE_RAM_HEADROOM` | `0.8` | Fraction (0,1] of MemTotal the sizer may allocate to pools. |
| `BLASTBOX_NODE_VCPU_OVERSUBSCRIPTION` | `2.0` | vCPU multiplier over `cpu_count()`. |
| `BLASTBOX_NODE_MIN_FREE_MIB` | `2048` | Adaptive: keep at least this much host RAM free. |
| `BLASTBOX_NODE_INTERVAL_S` | `5` | Sizer tick interval. |
| `BLASTBOX_NODE_STALE_AFTER_S` | `20` | A peer snapshot older than this drops out of the node view (floored at 2× interval). |
| `BLASTBOX_NODE_SHARE_DIR` | `/var/lib/blastbox/node` | Shared dir every engine's dispatcher on this host publishes to + reads from. **Bind-mount it into each engine stack on the host.** It is a single-trust-domain surface (written only by dispatchers). |
| `BLASTBOX_NODE_ID` | unset | Physical-host id. Leave unset when the share dir is local to one host (the default). **Only** set it — to a distinct slug per host — if a share dir is (accidentally) shared across hosts (NFS): every participating host must then set a *distinct* id, and never mix tagged + untagged hosts on one shared dir. |

## Runtime: Firecracker

| Var | Default | Notes |
|---|---|---|
| `BLASTBOX_CONFINEMENT` | `auto` | Host-LSM confinement mode: `auto`, `require` (refuse to start when a local sandbox kind has no usable LSM), `off`. Detection only for now ([HOST-PREP.md](HOST-PREP.md#confinement-tier)). |
| `BLASTBOX_FC_JAILER` | `on` | Run every Firecracker microVM under the upstream `jailer` through the root jail helper (HOST-PREP.md, "Firecracker jail helper"). **On by default; when on and the helper is unreachable the FC tier fails closed at startup** (it never falls back to unjailed). `off` runs firecracker directly as the dispatcher uid, as releases before the jail helper did. Any other value is an error, so a typo cannot disable the jail. |
| `BLASTBOX_FC_JAIL_SOCKET` | `/run/blastbox-fc-jail/helper.sock` | The jail helper's socket (bind-mount its directory into the dispatcher container). |
| `BLASTBOX_FC_NET_UPLINK` | — (offline) | One uplink name the jail helper declares (`--uplink NAME=…,exit=tor|openvpn|wireguard`, the exit its gateway IS): this pool's bases boot with the NIC and warm egress jobs whose personality carries `fc_uplink=<name>` run on it (`deploy/firecracker/NETWORKING.md`). Needs the jail helper with net/1; unjailed FC runs offline. A list or a non-name is refused at startup. |
| `BLASTBOX_FC_BIN` / `BLASTBOX_FC_KERNEL` / `BLASTBOX_FC_ROOTFS` | — | Paths to the firecracker binary, guest `vmlinux`, and `rootfs.ext4`. Jailed, `BLASTBOX_FC_BIN` is unused (the helper runs its own `--firecracker`) and kernel/rootfs need only be READABLE by the dispatcher: they are passed to the helper as open descriptors. |
| `BLASTBOX_FC_VCPU` | `1` | **Pinned at 1** — the vsock stream-corruption mitigation. Do not raise without validating the guest vsock driver under concurrency. |
| `BLASTBOX_FC_MEM_MIB` | `512` | Guest RAM (compose sets 2048 for LibreOffice). |
| `BLASTBOX_FC_OUTDISK_MIB` | — | Size of the per-slot ext4 output disk the host reads via `debugfs`. |
| `BLASTBOX_FC_DISK_TIMEOUT_S` | `600` | Bound (seconds) on the host disk helpers this tier shells out to on the per-slot spawn path: `mkfs.ext4` for the output disk and the `cp --reflink=auto` of the base outdisk. Generous on purpose (a multi-GiB image and a non-reflink copy both take a while), but never unbounded: a stalled filesystem would otherwise block the spawning thread with nothing to time it out. Must be finite and > 0. |
| `BLASTBOX_SNAPSHOT_READY_S` | `120` | Seconds a warm BASE gets to signal READY while the snapshot is built. **Shared by the Firecracker and gVisor tiers** — one `SnapshotManager`, one budget. Distinct from the build-phase budget: raising that one cannot help a base that is simply slow to warm, which is the case a cold OCR/soffice start on a loaded node hits. Must be finite and > 0. |
| `BLASTBOX_SNAPSHOT_MAX_AGE_S` | `21600` (6h) | Maximum age of a warm snapshot BASE before it is refreshed. **Shared by the Firecracker and gVisor tiers.** A base restored long after its checkpoint was taken eventually hangs every job at the worker timeout (observed at roughly a day), so an aged base builds its replacement in the background while it KEEPS SERVING, and is swapped out only once the replacement is ready — a failed refresh backs off and leaves the current base in place. The swap takes effect at the pool's next tick, so each slot's generation stamp matches the base it restored from. A HARD CEILING of 2× this age bounds a refresh that keeps failing: past it, the base is dropped (the pool falls back to its other tiers) rather than serving restores expected to hang, and idle slots whose checkpoint is that old are retired. A refresh needs room for a second generation in the snapshot mem dir until the swap. `0` disables; must be finite and ≥ 0 (anything else falls back to the default). |
| `BLASTBOX_SNAPSHOT_MEM_DIR` / `BLASTBOX_SNAPSHOT_MEM_TMPFS` | — | Where the warm memory-snapshot base lives; `_TMPFS` pins the CoW base in RAM (per-host toggle). **Unjailed only:** with `BLASTBOX_FC_JAILER=on` the snapshot lives in the jail helper's `--chroot-base` and these are refused at startup (put the chroot base on tmpfs instead). |
| `BLASTBOX_SNAPSHOT_RECLAIM_LEGACY` | unset (off) | Delete pre-generation snapshot artifacts (`warm.snapshot` / `warm.mem`) left by a build older than generation stamping. **Set this only once no pre-upgrade dispatcher is still running**: those files carry no owner lease, so nothing can prove an overlapping old process is not still mapping them, and unlinking a live one corrupts its microVMs. Left off, the tier logs `fc_snapshot.legacy_artifacts_present` with the paths and size — the RAM-sized `warm.mem` often occupies the very tmpfs the replacement generation needs, so it is a common cause of an upgraded tier failing every build with ENOSPC. |
| `BLASTBOX_SNAPSHOT_SETTLE_S` | `""` | Settle delay before snapshotting a freshly-warmed guest. |

## Runtime: gVisor C/R (runsc checkpoint/restore)

| Var | Default | Notes |
|---|---|---|
| `BLASTBOX_GVISOR_RUNSC` / `BLASTBOX_GVISOR_ROOT` / `BLASTBOX_GVISOR_ROOTFS` | — | runsc binary, `--root` state dir, and the warm OCI rootfs. |
| `BLASTBOX_GVISOR_PLATFORM` | `systrap` | `systrap` (modern default) vs `ptrace`/`kvm`. systrap is required for the C/R warm OCR throughput. |
| `BLASTBOX_GVISOR_NETWORK` | `none` | runsc `-network`. |
| `BLASTBOX_GVISOR_ROOTLESS` | off | Drive `runsc` without host root (`-rootless`). **Refused by the warm-snapshot tier**: gVisor does not support `restore` rootless (`Rootless mode not supported with "restore"`), so that tier fails at construction rather than on its first job. **No current tier can run rootless**: the snapshot tier is the only one that reads this, and the docker `--runtime=runsc` worker path ignores it — so today setting it only produces that refusal. The measured groundwork for a future non-snapshot tier: it pins the worker to **guest uid 0** — gVisor's gofer runs as the calling user and cannot create bind-mount files as an unmapped uid (the failure is `EINVAL` on `/ctrl/.ready.tmp`). The trade: rootful keeps the in-sandbox uid drop but runs runsc as host root, so an escape lands as root; rootless gives up the drop, but guest uid 0 is the unprivileged launching user. On Ubuntu 24.04+ it also needs `deploy/apparmor/blastbox-runsc` loaded. |
| `BLASTBOX_GVISOR_USERNS_HOST_BASE` | unset | Warm-snapshot tier: run the runsc sandbox + gofer in a user namespace mapping guest 0..65535 to host `BASE..BASE+65535` (uids and gids; BASE >= 65536, range ending below 4294967295), while runsc stays rootful so `checkpoint`/`restore` still work. Sentry/gofer then run as host uid BASE with namespace-scoped caps instead of real root; the in-sandbox uid drop is kept. An unusable value makes the tier refuse to start (never a silent fallback to host root) and FAILs `blastbox preflight`. runsc must be release-20241108 or newer. The sandbox-starting runsc calls run with no supplementary groups. Every directory on the way to the rootfs (the configured path and every symlink target on the way) must be searchable by uid/gid BASE (a rootfs under a 0750 home fails `binding rootfs ... permission denied`): the tier refuses to start, naming the directory, when the mode bits deny it. Output files are owned BASE+guest uid. Reserve the range in `/etc/subuid` + `/etc/subgid`; see [HOST-PREP.md](HOST-PREP.md#warm-gvisor-in-a-user-namespace). Measured 2026-11-19: identical output, restore latency unchanged. |
| `BLASTBOX_GVISOR_NPROC` | `4096` | RLIMIT_NPROC (fork-bomb cap; cgroups are ignored under `-ignore-cgroups`). |
| `BLASTBOX_GVISOR_NOFILE` | `65536` | RLIMIT_NOFILE (fd-exhaustion cap). |
| `BLASTBOX_GVISOR_CLI_TIMEOUT_S` | `900` | Bound (seconds) on every `runsc` invocation: `run`, `restore`, `checkpoint`, `exec`, and the `kill`/`delete` teardown. Deliberately generous — a checkpoint writes the whole guest memory image — but never unbounded: the build runs on a thread `ensure_build_started()` will not replace while it is alive, so one wedged call stops warm rebuilds for the life of the process. Non-finite or non-positive values are refused and the default is used. |
| `BLASTBOX_SNAPSHOT_READY_S` | `120` | Seconds a warm BASE gets to signal READY while the snapshot is built. **Shared by the Firecracker and gVisor tiers** — one `SnapshotManager`, one budget. Distinct from the build-phase budget: raising that one cannot help a base that is simply slow to warm, which is the case a cold OCR/soffice start on a loaded node hits. Must be finite and > 0. |
| `BLASTBOX_SNAPSHOT_MAX_AGE_S` | `21600` (6h) | Maximum age of a warm snapshot BASE before it is refreshed. **Shared by the Firecracker and gVisor tiers.** A base restored long after its checkpoint was taken eventually hangs every job at the worker timeout (observed at roughly a day), so an aged base builds its replacement in the background while it KEEPS SERVING, and is swapped out only once the replacement is ready — a failed refresh backs off and leaves the current base in place. The swap takes effect at the pool's next tick, so each slot's generation stamp matches the base it restored from. A HARD CEILING of 2× this age bounds a refresh that keeps failing: past it, the base is dropped (the pool falls back to its other tiers) rather than serving restores expected to hang, and idle slots whose checkpoint is that old are retired. A refresh needs room for a second generation in the snapshot mem dir until the swap. `0` disables; must be finite and ≥ 0 (anything else falls back to the default). |
| `BLASTBOX_GVISOR_WARM_ARGV` | — | The in-guest warm entrypoint argv (JSON list). |
| `BLASTBOX_GVISOR_LD_PRELOAD` | — | `LD_PRELOAD` inside the guest (the accept-retry shim for soffice-on-restore). |
| `BLASTBOX_GVISOR_EXTRA_ENV` | — | Extra guest env (JSON list), e.g. `CLIPPYSHOT_SANDBOX=container`. |
| `BLASTBOX_GVISOR_CPUFEATURES` | — | CPU-feature mask for snapshot portability across hosts. |

## Runtime: CRaC (JVM engines, e.g. Tika)

| Var | Default | Notes |
|---|---|---|
| `BLASTBOX_CRAC_CRIU_BIN` | `criu` | CRIU binary for JVM checkpoint/restore. |
| `BLASTBOX_CRAC_JAVA_BIN` | `java` | JVM used for the CRaC warmup. |
| `BLASTBOX_CRAC_JCMD_BIN` | `jcmd` | `jcmd` for triggering the checkpoint. |
| `BLASTBOX_CRAC_ENGINE_ARGV` | `""` | The JVM engine's launch argv (JSON list). |

## Runtime: AWS disposable workers (Lambda MicroVM / disposable EC2)

A **family** of managed-cloud backends behind the same warm-pool seam (`SlotRuntime`), for running
workers on AWS with no host infra. Selected by `BLASTBOX_POOL_RUNTIME=aws-lambda-microvm` or
`aws-ec2`. Both are **network-endpoint, disposable** tiers (one job per worker, then terminate — no
reuse), driven by `VmJobDispatcher` with a transport (the generic `remote_http` HTTP+tar transport, or
an engine-supplied one). They shell the `aws` CLI (no boto3 dep) and are **fail-closed**: a tier is
refused at selection unless `sts get-caller-identity` and a read-only service probe both pass. Only
**sealed-Linux** engines fit (ARM64 worker image running `python -m blastbox.worker.http_agent`;
win-validator stays libvirt — no Windows/nested-virt on either).

| Var | Default | Notes |
|---|---|---|
| `BLASTBOX_AWS_REGION` | `AWS_REGION` or `us-east-1` | Region for all AWS calls. |
| `BLASTBOX_AWS_PROFILE` | — | Named CLI profile (else default cred chain). |
| `BLASTBOX_AWS_AGENT_PORT` | `8765` | Port the in-worker HTTP agent listens on. |
| `BLASTBOX_AWS_MAX_DURATION_S` | `3600` | Hard lifetime cap requested of the worker (belt-and-braces reap). |
| `BLASTBOX_AWS_HEALTH_PROBE_TIMEOUT_S` | `30` | Ceiling on ONE background/health `describe` for an AWS tier. Generous (it is not on dispatch latency) but finite, so a control-plane brownout cannot stall the pool's single tick thread for the full `cli_timeout_s` (120s) per IDLE slot. Non-finite or `<= 0` falls back to the default rather than disabling the bound — an unbounded probe is the stall this exists to prevent. See also `BLASTBOX_POOL_MAINTAIN_BUDGET_S`, which bounds the whole maintenance pass. |
| **Lambda MicroVM** (`aws-lambda-microvm`) | | transport = per-VM HTTPS URL + JWE token |
| `BLASTBOX_LAMBDA_IMAGE` | — | **Required.** An **in-account** MicroVM image ARN built via `create-microvm-image` (the managed base `…:aws:microvm-image:al2023-1` is **not** directly runnable — verified live). |
| `BLASTBOX_LAMBDA_EXEC_ROLE_ARN` | — | Execution role for `run-microvm`. |
| `BLASTBOX_LAMBDA_EGRESS_CONNECTORS` | `""` | Comma-list of egress-connector ids (list arg). **Empty ⇒ AWS default `INTERNET_EGRESS` (not sealed).** Pass a no-internet connector to seal outbound. **Without one the tier refuses to start** (fail-closed — see `ALLOW_DEFAULT_EGRESS`) because default internet egress silently contradicts a `net_policy='none'` engine. |
| `BLASTBOX_LAMBDA_ALLOW_DEFAULT_EGRESS` | `0` | `1` ⇒ explicitly accept AWS's default **public internet** egress when no egress connector is set (otherwise the tier fail-closes). Use only when internet egress is intended; set the engine's `net_policy` accordingly. |
| `BLASTBOX_LAMBDA_INGRESS_CONNECTORS` | `""` | Comma-list of ingress-connector ids (empty ⇒ none configured). |
| `BLASTBOX_LAMBDA_AUTH_TTL_MIN` | `15` | JWE lifetime for `create-microvm-auth-token` (`--expiration-in-minutes`); minted fresh at probe time, scoped to the agent port, and **reused across readiness ticks within half its TTL** (no per-tick control-plane call). |
| **Lambda MicroVM WARM / SnapStart** (`aws-lambda-snapstart`) | | the WARM AWS tier — per-microvm suspend/resume |
| _(reuses all `BLASTBOX_LAMBDA_*` + `BLASTBOX_AWS_*` above)_ | | Same image/egress/token config as `aws-lambda-microvm`. |
| `BLASTBOX_LAMBDA_SNAPSTART_IDLE_S` | `120` | `idlePolicy.maxIdleDurationSeconds` — idle time (running, billing) before AWS auto-suspends a warm slot. Lower = cheaper park, more resume churn. |
| `BLASTBOX_LAMBDA_SNAPSTART_SUSPENDED_TTL_S` | `3600` | `idlePolicy.suspendedDurationSeconds` — how long a PARKED slot persists before AWS auto-terminates it (then the pool replenishes). |
| `BLASTBOX_LAMBDA_SNAPSTART_AUTO_RESUME` | `1` | `idlePolicy.autoResumeEnabled` — wake on inbound traffic (belt-and-braces with the dispatcher's explicit `resume-microvm` on claim). |
| `BLASTBOX_LAMBDA_SNAPSTART_RESUME_TIMEOUT_S` | `60` | Budget for `resume-microvm` + `/healthz` to answer when a job claims a parked slot (the transport POSTs with no retry). |
| `BLASTBOX_LAMBDA_SNAPSTART_RESUME_POLL_S` | `1` | Health re-probe interval while a resumed slot settles. |
| **Disposable EC2** (`aws-ec2`) | | transport = instance IP:port (private by default) |
| `BLASTBOX_EC2_AMI` | — | **Required.** Worker AMI (agent brought up via user-data). |
| `BLASTBOX_EC2_INSTANCE_TYPE` | `m7g.large` | ARM64 default (matches the sealed-Linux ARM image); override for x86. |
| `BLASTBOX_EC2_SUBNET_ID` / `BLASTBOX_EC2_SECURITY_GROUPS` | — | VPC placement + SGs (comma-list). |
| `BLASTBOX_EC2_IAM_PROFILE` / `BLASTBOX_EC2_KEY_NAME` | — | Instance profile name / SSH key name. |
| `BLASTBOX_EC2_PUBLIC_IP` | `0` | `1` ⇒ talk to the public IP (default: private, host in-VPC). Requires dispatcher TLS (`BLASTBOX_DISPATCH_TLS_CA`) — the runtime **fails closed** on public-IP-without-TLS (the token + samples would cross the public internet in cleartext). |
| `BLASTBOX_EC2_ALLOW_PLAINTEXT_PUBLIC` | `0` | `1` ⇒ explicitly accept a public-IP worker with **no** TLS (opt out of the fail-closed guard above). Only for a trusted/private-fronted public endpoint. |
| `BLASTBOX_EC2_USER_DATA_B64` | — | base64 cloud-init that starts the worker agent on `AGENT_PORT` (any format — merged into MIME-multipart with the auto TTL). |
| `BLASTBOX_EC2_SELF_TERMINATE` | `1` | Inject a guest self-shutdown after `MAX_DURATION_S` (MIME-multipart, on top of your user-data) so a **crashed dispatcher can't leak a running instance** — `--instance-initiated-shutdown-behavior terminate` then reaps it. Set `0` if the AMI handles its own TTL. |
| `BLASTBOX_EC2_AGENT_TOKEN` | — | Bearer token the AMI's agent expects (`BLASTBOX_WORKER_AGENT_TOKEN`); forwarded on both the readiness probe and `/detonate`. |
| **EC2 WARM / Hibernate** (`aws-ec2-hibernate`) | | the WARM EC2 tier — `stop --hibernate` / `start` C/R |
| _(reuses all `BLASTBOX_EC2_*` + `BLASTBOX_AWS_*` above)_ | | Same AMI/subnet/SG/agent-token config as `aws-ec2`, PLUS: needs a **hibernation-capable** instance type (t4g/m6g/m7g/…, RAM ≤ 150 GB) and an AMI that supports hibernation (AL2023 does). Fail-closed preflight refuses an incapable type or an undersized root volume. |
| `BLASTBOX_EC2_ROOT_VOLUME_GB` | `30` | Encrypted root EBS size — must be **≥ the instance RAM** (hibernation saves RAM to it). Raise for large-memory types. |
| `BLASTBOX_EC2_ROOT_DEVICE` | `/dev/xvda` | Root device name (AL2023 ARM64). |
| `BLASTBOX_EC2_HIBERNATE_READY_TIMEOUT_S` | `600` | Warming budget — must cover boot + `engine.warmup()` + the `ec2-hibinit` reserve wait + `stop --hibernate` → stopped (all in `is_ready`). |
| `BLASTBOX_EC2_HIBERNATE_RESUME_TIMEOUT_S` | `180` | Budget for `start-instances` + `/healthz` on claim (kept below the job timeout). |
| `BLASTBOX_EC2_HIBERNATE_TIMEOUT_S` | `300` | Per-slot budget for `stop --hibernate` → `stopped`; if hibernation doesn't take (instance lands back `running`) the slot re-drives. ⚠️ This is now a WHOLE-EPISODE give-up budget, not a retry budget: it is not reset by a re-drive, it is frozen and credited across no-verdict episodes, and on expiry the slot is RETIRED (`maintain_idle` returns False and the pool reaps it) with **no worker-fault attribution** — a park give-up is control-plane evidence, so it deliberately does NOT charge the tier's failure streak and never triggers base repair rather than re-driven. Size it as the point at which you want the slot destroyed. |
| `BLASTBOX_EC2_HIBERNATE_RESUME_POLL_S` | `5` | Health re-probe interval while a resumed slot settles (`start-instances` → `/healthz`). |
| `BLASTBOX_EC2_SELF_TERMINATE` | `1` (on) | Crash backstop, **default-on** here too but **uptime-based** (`systemd-run --on-active`, a monotonic timer that doesn't advance while hibernated) — so unlike the disposable tier's wall-clock TTL it **can't fire on resume**. A leaked *running* instance self-terminates after `MAX_DURATION_S` of cumulative running time; a parked one never accrues it. Set `0` to disable. |
| `BLASTBOX_EC2_ORPHAN_MAX_AGE_S` | `0` (off) | **Host-side orphan sweep.** The uptime backstop above is frozen while an instance is *hibernated*, so a slot **parked when its dispatcher crashed** never self-terminates (encrypted-root-EBS cost only). When `>0`, the dispatcher runs `sweep_orphans()` — `describe-instances` filtered by the `blastbox-tier` tag + `stopped`/`stopping` state, terminating any **not** carrying *this* dispatcher process's `blastbox-run` id and older than this many seconds. `0` ⇒ never sweep. Recommend a value **≥ peak park duration** (e.g. `3600`). Runs once at dispatcher start (reclaims a *predecessor's* leaks — never this run's live parked slots), **and once more for a tier that was DEFERRED at startup, at the moment it is admitted** — admission is the first instant that tier exists, so it is that tier's equivalent of start-up, not an extra periodic sweep. The single-deployment assumption below applies to both. **Assumes ONE `aws-ec2-hibernate` deployment per account+region.** The sweep filters only by the `blastbox-tier` tag, so a *second* independent hibernate deployment in the same account would match here; the per-process run-id fence protects this run's live slots but **not** another deployment's — so enable this only where a single hibernate deployment owns the account/region, and size the age generously if you run several dispatchers of it. Needs `ec2:DescribeInstances` + `ec2:TerminateInstances`. |

The **generic worker agent** (`python -m blastbox.worker.http_agent`, `BLASTBOX_ENGINE=module:Class`)
serves any engine over `GET /healthz` + `POST /detonate`; bake it + the engine + its deps into the
worker image. `BLASTBOX_WORKER_AGENT_PORT` / `BLASTBOX_WORKER_AGENT_TOKEN` / `BLASTBOX_WORKER_AGENT_MAX_BYTES`
tune it. The agent runs `engine.warmup()` **before** it binds, so a MicroVM whose `/healthz` answers is
already warm (JVM booted / soffice UNO up) — which is what makes the SnapStart tier's parked slots warm.

**`aws-lambda-snapstart` — the WARM AWS tier.** AWS exposes `suspend-microvm`/`resume-microvm` (per-VM
live state; endpoint stable across the cycle) but **no snapshot-template/fan-out**, so each pool slot is
individually boot+warmed then parked. The tier: (1) `run-microvm`s each slot with an `--idle-policy` so
AWS auto-suspends it once warm+idle (full mem+disk preserved); (2) the dispatcher `resume-microvm`s the
claimed slot and health-gates it **before** the job POSTs (sub-second — JVM/soffice already warm);
(3) **terminates** it after one untrusted job (disposable-warm, never reused across inputs). The
boot + warmup cost is paid off the critical path during background replenishment. Same fail-closed
egress + JWE + public-AWS-TLS model as `aws-lambda-microvm`; size `BLASTBOX_POOL_WARM_SIZE` to the
warm depth you want parked.

**`aws-ec2-hibernate` — the WARM EC2 tier.** EC2's warm C/R primitive is **Hibernate**: `stop-instances
--hibernate` saves the instance RAM to the encrypted root EBS (→ `stopped`) and `start-instances`
restores it (→ `running`), so the warmed process (JVM/soffice) survives. Unlike Lambda's platform
idle-policy, EC2 has no auto-hibernate, so the runtime parks a warmed slot itself: `is_ready` drives a
per-slot state machine (wait `running` + agent `/healthz` → `stop --hibernate` → wait `stopped` →
parked), and the `resume` seam `start-instances` + health-gates it on claim (the **private IP is
retained** across stop/start, so the endpoint is stable). Terminated after one untrusted job
(disposable-warm). The `ec2-hibinit` agent needs ~1–2 min after boot before `stop --hibernate` is
accepted ("not ready to hibernate yet") — the state machine throttles + retries that automatically.
Both warm-survival cycles are **live-proven on real AWS** (the same warmed PID served the pre-hibernate
and post-resume jobs). Self-hosted agent → worker mTLS applies (unlike the AWS-fronted Lambda tiers).

## Runtime: static worker pool (`static`)

For a **fixed fleet of always-on workers** — bare-metal boxes or long-lived VMs that each already run
`python -m blastbox.worker.http_agent`. Unlike every other tier this backend **creates nothing**: a slot
"spawn" just **claims a free box** from the registered list, and "reap" **returns it** — no boot, no
terminate. Same network-endpoint slot as the AWS tiers, so the `remote_http` transport drives it unchanged.
Selected by `BLASTBOX_POOL_RUNTIME=static`. Fail-closed: refused unless at least one box answers `/healthz`.

| Var | Default | Notes |
|---|---|---|
| `BLASTBOX_STATIC_WORKERS` | — | **Required.** Comma-list of worker endpoints: `host:port`, bare `host`, or a full `http(s)://host:port` URL. |
| `BLASTBOX_STATIC_AGENT_PORT` | `8765` | Default port for `host` / `host:` entries that omit one. |
| `BLASTBOX_STATIC_WORKER_TOKEN` | — | Shared bearer token sent as `X-aws-proxy-auth` to every box (the agent's `BLASTBOX_WORKER_AGENT_TOKEN`). |
| `BLASTBOX_STATIC_HEALTH_PATH` | `/healthz` | Health-probe path. |
| `BLASTBOX_STATIC_PROBE_TIMEOUT_S` | `5` | Per-probe HTTP timeout. |
| `BLASTBOX_STATIC_DIRTY_COOLDOWN_S` | `60` | After a **dirty** release (timeout/trust-fail/agent error) a box is held out of the free set this long, so a stale request still running in the long-lived agent can drain before the box is re-offered. |

The fleet is finite, so **size the pool to it**: keep `BLASTBOX_POOL_CEILING <= len(BLASTBOX_STATIC_WORKERS)`
(a claim beyond the fleet raises `StaticPoolExhausted`). Set `BLASTBOX_DISPATCH_CONCURRENCY` to the fleet
size too. This is the "bare-metal worker pool" shape — the same warm-pool scaler + generic agent as the
cloud tiers, just pointed at machines you already own.

**Egress placement:** when the engine's provisioned net policy grants egress, the pool only claims
workers whose `/healthz` advertises `"egress": true` (see `BLASTBOX_WORKER_AGENT_EGRESS`); a worker
that says `false` — every macOS worker — or says nothing (an agent from before the field) is skipped,
and the dispatcher refuses to start if every worker answered and none can. Other network tiers do not
place by it; there the agent's own 422 refusal fails the job with a clear reason instead.

**Workers behind NAT:** use `blastbox worker-link` (below, and DEPLOYMENT.md 3b) and list the
workers by their overlay address, e.g. `BLASTBOX_STATIC_WORKERS=https://10.78.0.5:8765`.

**mTLS:** when `BLASTBOX_DISPATCH_TLS_CA` is set (see *Worker HTTP agent + mTLS*), the pool automatically
probes `/healthz` and drives the transport over **https + client-cert mTLS** — declare workers as
`https://host:port` (bare `host:port` entries are upgraded to `https` in TLS mode). The pool exposes the
client context on `runtime.ssl_context` for the dispatcher's `make_remote_validate`.

## Runtime: cascade (local + overflow tiers) (`cascade`)

**"Run X workers locally, then burst up to Y on other hardware / AWS"** as a single warm pool. A
priority-ordered list of tiers — each an existing backend + a capacity — where `spawn` fills tier 1,
then overflows to tier 2, and so on; `reap` frees the slot on whichever tier owns it. The WarmPool on
top is unchanged (it still sees one runtime); each tier reads its own backend config.

| Var | Default | Notes |
|---|---|---|
| `BLASTBOX_POOL_TIERS` | — | **Required.** Ordered `backend:capacity` list, e.g. `static:4,aws-ec2:16` — 4 warm local + up to 16 overflow on AWS. Backends: `gvisor`, `firecracker`, `static`, `aws-ec2`, `aws-lambda-microvm`. **All tiers must share a dispatch style** (see below) — don't mix file-handshake (`gvisor`/`firecracker`) with network-endpoint (`static`/`aws-*`). |

The **primary** (first) tier must be available at startup (fail-closed); an **overflow** tier that isn't
available is handled by VERDICT (issue #79): a tier CONFIRMED unusable (bad credentials, wrong
instance type) is logged and skipped as before, but one whose availability probe reached NO
VERDICT (throttle, timeout, unparseable answer) is DEFERRED and re-probed every ~60s until it
answers, rather than being lost until restart. An admitted deferred tier joins at the END of the
cascade — a LOWER priority than its position in `BLASTBOX_POOL_TIERS`. A deferred tier's declared
timeouts and transport still count toward the cascade's budgets and its dispatch-style/TLS
uniformity checks, so a mixed-transport cascade is still refused at startup. A PRIMARY tier that
cannot be decided raises a `CascadeMisconfigured` explicitly marked retryable — a supervisor
should retry it, unlike the permanent misconfiguration of the same type.
Set `BLASTBOX_POOL_WARM_SIZE` to the primary tier's capacity (keep those warm), `BLASTBOX_POOL_CEILING` to
the sum, `BLASTBOX_DISPATCH_CONCURRENCY` to the ceiling, and `BLASTBOX_POOL_BURST_SIZE` to the overflow
capacity — the pool only raises its target to `WARM_SIZE + BURST_SIZE` (default burst **4**), so without
this it never spawns into the overflow tier no matter how high the ceiling.

> **All tiers must share a dispatch style.** Every tier is either **network-endpoint** (`static`,
> `aws-ec2`, `aws-lambda-microvm` — driven over `remote_http`) or **file-handshake** (`gvisor`,
> `firecracker`). You can't mix them in one cascade (a job can't use both transports) — the dispatcher
> **fails fast** at startup if you do. So "local + remote overflow" means a network-endpoint local tier
> (`static` boxes you own), not `gvisor`/`firecracker`.

Example — 8 warm workers on a rack of boxes you own, overflow to AWS:
```
BLASTBOX_POOL_RUNTIME=cascade
BLASTBOX_POOL_TIERS=static:8,aws-ec2:16       # all network-endpoint
BLASTBOX_STATIC_WORKERS=box1:8765,box2:8765,box3:8765,box4:8765,box5:8765,box6:8765,box7:8765,box8:8765
BLASTBOX_EC2_AMI=ami-...            # (+ BLASTBOX_EC2_* placement)
BLASTBOX_POOL_WARM_SIZE=8
BLASTBOX_POOL_BURST_SIZE=16         # so the pool can burst 8 warm -> 24 (into the 16 AWS overflow slots)
BLASTBOX_POOL_CEILING=24
BLASTBOX_DISPATCH_CONCURRENCY=24
```

## Worker HTTP agent + mTLS (network-endpoint tiers)

The `static` / `aws-*` / `cascade` tiers run the worker as `python -m blastbox.worker.http_agent`. These
knobs configure it; **default it to loopback + mTLS** for anything off-box (the transport is otherwise
plain HTTP for a *trusted private VPC* — do not expose it to the public internet in the clear).

| Var | Default | Notes |
|---|---|---|
| `BLASTBOX_WORKER_AGENT_PORT` | `8765` | Listen port. |
| `BLASTBOX_WORKER_AGENT_BIND` | `0.0.0.0` | Bind address. A non-loopback bind with **no** mTLS/token/allowlist **fails closed** (the agent refuses to start) unless `BLASTBOX_WORKER_AGENT_ALLOW_INSECURE=1`. |
| `BLASTBOX_WORKER_AGENT_ALLOW_INSECURE` | `0` | Opt back into serving on a non-loopback address with **no** request gate — only when an **external** gate already fences the port (AWS microVM JWE proxy, a security group, a private worker network). Proxy-gated tiers (e.g. `aws-lambda-microvm`) that don't bake in a token must set this in the worker image env. |
| `BLASTBOX_WORKER_AGENT_TOKEN` | — | Bearer token required on `/detonate` (`X-aws-proxy-auth` / `Authorization: Bearer`). |
| `BLASTBOX_WORKER_AGENT_MAX_BYTES` | `512MiB` | Max request body. |
| `BLASTBOX_WORKER_AGENT_HARD_TIMEOUT_S` | `2×timeout+30` | Hard ceiling for one detonation, and for each warmup (startup and every retry); a hung engine that blows past it **retires the worker** (`os._exit`, the supervisor/pool replaces the box) so it can't hold the single-flight lock forever. Defaults to twice the per-job `timeout_s` + 30s (never trips a normal job); `0` disables. |
| `BLASTBOX_WORKER_AGENT_TLS_CERT` / `_TLS_KEY` | — | Serve **HTTPS** with this server cert/key (mint via `blastbox pki issue-server`). |
| `BLASTBOX_WORKER_AGENT_CLIENT_CA` | — | Require a **client** cert signed by this CA (**mTLS**) — the cryptographic allowed-caller gate. |
| `BLASTBOX_WORKER_AGENT_ALLOW_CIDRS` | — | Comma-list of CIDRs allowed to POST `/detonate` (peer-IP allowlist; 403 otherwise). Defense-in-depth with mTLS + the SG. |
| `BLASTBOX_WORKER_AGENT_EGRESS` | `1` (Linux) / `0` (macOS, fixed) | Whether a job whose net policy grants egress can get it on this worker. Advertised on `/healthz` as `"egress"`; a job that needs egress on a worker that says `0` is **refused with 422 `egress_unavailable`** before the engine runs (the dispatcher fails it with that reason and releases the worker clean). macOS has no egress rooter, so a Mac always says `0` and setting `1` there stops the agent at startup. Set `0` on a Linux worker with no exit wired. |

**Dispatcher (client) side** — build the mTLS context the transport presents:

| Var | Default | Notes |
|---|---|---|
| `BLASTBOX_DISPATCH_TLS_CA` | — | CA that signed the workers' server certs (verify them). Setting it turns on `https://`. |
| `BLASTBOX_DISPATCH_TLS_CERT` / `_TLS_KEY` | — | The dispatcher's client cert/key (mTLS; `blastbox pki init` mints `dispatcher.{crt,key}`). |

**PKI / cert generation** — `BLASTBOX_PKI_DIR` (default `/var/lib/blastbox/pki`) holds the CA. The
`blastbox pki` CLI generates + issues everything (pure `cryptography`, no openssl):
```
blastbox pki init                              # CA (ca.crt/ca.key) + dispatcher client cert
blastbox pki issue-server --san 10.0.0.5       # a worker's server cert, SAN-pinned (short-lived)
blastbox pki show-ca                           # the public CA cert -> bake into worker images
```
Bake `ca.crt` into worker images (public trust anchor); keep `ca.key` on the dispatcher only. For
disposable workers, mint the server cert per-spawn (SAN = the instance IP) rather than baking a key.

## Runtime: libvirt VM (full-OS engines)

Unlike the FC/gVisor warm tiers — selected by `BLASTBOX_POOL_RUNTIME` and configured by
`BLASTBOX_*` env — the **libvirt/KVM VM-worker tier is a library primitive, not an env-selected
runtime.** A consuming app (e.g. win-validator) builds a `VmWorkerSpec` (`host/runtime/vm_compose.py`)
and drives it through the generic `WarmPool` + `VmJobDispatcher`. So these knobs are **spec fields the
consumer sets** (often mapped from its *own* env, e.g. win-validator's `AUTHENTICODE_IP_POOL`), not
`BLASTBOX_*` vars. They are listed here because their **security semantics** are blastbox's.

| `VmWorkerSpec` field | Default | Notes |
|---|---|---|
| `image` (`VmImageSpec`) | — | The golden qcow2. A **string** ⇒ the path (e.g. `image: /dev/shm/golden-base.qcow2`); a **mapping** ⇒ a build recipe (`image.golden` = where to bake it, plus `base_qcow2`/provisioner). Each job gets a disposable overlay. *(The field is `image`, not `golden` — a top-level `golden:` key raises `ValueError` at `VmWorkerSpec.from_dict`.)* Golden **rotation is not automatic** — it's a separate helper the consuming app schedules (build a fresh golden, then flip the spec). |
| `warm_size` / `concurrent_ceiling` / `jobs_per_recycle` / `max_jobs_per_slot` | `2` / `16` / `1` / `0` | Warm slots / max concurrent / jobs a slot serves before `recycle()` **reverts it to the clean snapshot in place and reuses it** / total jobs before it's reaped+respawned (`0` = unlimited). Safety comes from the per-job snapshot revert, not a fresh VM; for **true destroy-and-respawn per document** (no slot reuse at all) set `max_jobs_per_slot=1`. |
| `worker_ip_pool` | `""` | **Assign+enforce.** `"START-END"` within a single /16 (size it for the **peak concurrent** worker count — the pool bursts from `warm_size` toward `concurrent_ceiling` under load, so `≥ concurrent_ceiling` avoids exhaustion) ⇒ blastbox reserves a DHCP host entry and **pins an explicit IP** per worker (`CTRL_IP_LEARNING=none` + nwfilter `IP=`), with a deterministic MAC derived from the IP. A root-compromised guest then **can't re-IP** around the egress rooter. **`""` ⇒ DHCP-learning** (`clean-traffic` `CTRL_IP_LEARNING=dhcp`) — convenient, but a long-idle warm worker's learned pin lapses with the lease, so assign-enforce is the **snapshot-robust / secure** mode. |
| `nwfilter` | `clean-traffic` | libvirt nwfilter bound to the worker NIC (`no-mac-spoofing` + `no-ip-spoofing` + `allow-dhcp-server`). `""` ⇒ no filterref (no L2 anti-spoof — only do this behind another boundary). |
| `nwfilter_ip_learning` | `dhcp` | `CTRL_IP_LEARNING` for the DHCP-learning path (`dhcp` or `any`; `none` is rejected here because it needs `worker_ip_pool`). Unused once `worker_ip_pool` is set. |
| `dhcp_server` | `""` | `clean-traffic` `DHCPSERVER` parameter — the **trusted** dnsmasq a worker may accept leases from, so it can't rogue-DHCP itself a different one. `""` ⇒ derived as `subnet_prefix` + `.1`. |
| `mac_prefix` | `52:54:00:bb` | OUI for assign-enforce MACs; the last 2 octets are the IP's 3rd+4th, giving a 1:1 MAC↔IP map within the /16. |
| `subnet_prefix` | `192.168.221.` | The libvirt network's subnet, used for the `DHCPSERVER` default and pool sanity. |
| `egress` (`VmEgressPolicy`) / `routing` (`ExitRouting`) | `None` | Optional per-worker egress through `LibvirtEgress` (a CAPE-style per-IP `iptables` `BBVM_<ip>` chain + `FORWARD` jump): exit driver, port allowlist, `block_internal`, VPN/SOCKS routing. `None` ⇒ no egress wired. |

## Per-engine params (engine ↔ host boundary)

| Var | Default | Notes |
|---|---|---|
| `BLASTBOX_ENGINE_<NAME>_MOUNTS` | unset | Cold workers only: operator-owned read-only binds, `/absolute/source:/absolute/destination` comma-list (maximum 32). Invalid entries refuse startup. Job params cannot configure mounts. A mounted engine on any reachable warm/remote tier refuses startup; bake feed assets into its warm image and omit this setting on that dispatcher. |
| `BLASTBOX_ENGINE_<NAME>_PARAM_KEYS` | unset | **Allowlist** of `job.params` keys forwardable to that engine's worker as env. **Unset** ⇒ legacy shape+denylist only (a hostile job's params could reach engine knobs — so set this on **every** tier that runs the engine). **Set** (even to an empty value) ⇒ strict allowlist: only the listed keys pass, and an empty value blocks **all** params. e.g. `BLASTBOX_ENGINE_CLIPPYSHOT_PARAM_KEYS=CLIPPYSHOT_OCR,CLIPPYSHOT_QR,…`. |
| `BLASTBOX_ENGINE_<NAME>_DEFAULT_PARAMS` | `""` | **Operator default params**: `KEY=VAL,KEY2=VAL2` applied for any key a job does **not** set (the per-job value always wins). Makes an enablement default — e.g. a scanner toggle — a **runtime** decision in the dispatcher env instead of a value hardcoded in the engine: flip it + restart the dispatcher, no image/snapshot rebuild, and it reaches **cold and warm** tiers alike. Each defaulted key must itself be forwardable (in `_PARAM_KEYS`) and non-reserved — it passes the same gate as a client param, so the default reaches the worker only where a client param with that key would have. Set on **every** tier that runs the engine (it's read where params are forwarded). e.g. `BLASTBOX_ENGINE_REDTUSK_DEFAULT_PARAMS=REDTUSK_ENABLE_QR=1,REDTUSK_ENABLE_OCR=0`. |
| `BLASTBOX_ENGINE_<NAME>_RESERVED_KEYS` | unset | Extra param keys **dropped unconditionally** (cold **and** warm), unioned into the engine's built-in `reserved_param_keys` floor. For knobs that must *never* be client/job-settable because they're RCE-adjacent — a JVM engine's `JAVA_BIN`/`JAVA_OPTS`/`WORKER_JAR`, a sandbox-downgrade switch. Keys are upper-cased and stripped **before** the `_PARAM_KEYS` allowlist is applied, so a reserved key can't be re-admitted by also listing it. The framework core carries **no** hardcoded `CLIPPYSHOT_*`/engine-specific reserved keys — each engine declares its own floor (via `EngineSpec.reserved_param_keys`) and the operator extends it here. e.g. `BLASTBOX_ENGINE_REDTUSK_RESERVED_KEYS=JAVA_BIN,JAVA_OPTS,WORKER_JAR`. |
| `BLASTBOX_ENGINE_<NAME>_ALLOWED_RUNTIMES` | unset (any tier) | Comma-list of dispatcher **tiers** this engine may run on, from the canonical vocabulary `cold` / `firecracker` / `gvisor` / `libvirt-vm` / `aws-ec2` / `aws-ec2-hibernate` / `aws-lambda-microvm` / `aws-lambda-snapstart` / `static` / `cascade`. **Unset or empty ⇒ any tier.** Set ⇒ the dispatcher **refuses to start** (before the pool spawns any slot) if its own tier — `cold`, or `BLASTBOX_POOL_RUNTIME` — isn't listed, so a runtime misconfig can't silently route a locally-vetted engine onto a public-AWS/remote worker with a different egress posture. Must list **every** tier the engine is meant to run on (fail-closed). An unknown tier name is a hard error. e.g. `BLASTBOX_ENGINE_CLIPPYSHOT_ALLOWED_RUNTIMES=cold,firecracker,gvisor`. |


### Node egress tier (`blastbox egress`)

Written to `/etc/blastbox/egress.env` by `blastbox egress apply` and read back by the
boot unit **and by the dispatcher's health gate**. Contains no credentials by design.

| Variable | Default | Meaning |
|---|---|---|
| `BLASTBOX_EGRESS_MODE` | `local` | `local` = this node runs its own credentialed exit sidecars; `global` = credential-free forwarder over the wg overlay to a central exit host |
| `BLASTBOX_EGRESS_VPN_GATEWAY_IP` | `172.31.0.10` | the gateway address workers route to — **identical in both modes**; must match each personality's `gateway=` |
| `BLASTBOX_EGRESS_VPN_SUBNET` | `172.31.0.0/16` | bb-vpn (openvpn/wireguard workers) |
| `BLASTBOX_EGRESS_SOCKS_SUBNET` | `172.30.0.0/16` | bb-socks (socks/tor/httpproxy workers) |
| `BLASTBOX_EGRESS_NET0_SUBNET` | `172.29.0.0/16` | bb-net0 (`direct`; also the forwarder's uplink) |
| `BLASTBOX_EGRESS_FAKENET_SUBNET` | `172.28.100.0/24` | bb-fakenet (`inetsim`) |
| `BLASTBOX_EGRESS_FORWARDER_UPLINK_IP` | `172.29.0.10` | global mode: the forwarder's **static** uplink address; the node-side source route keys on it |
| `BLASTBOX_EGRESS_UPSTREAM_GW` | — | global mode: overlay IP of the central exit host (required) |
| `BLASTBOX_EGRESS_OVERLAY_NET` / `_OVERLAY_GW` | `10.77.0.0/24` / `10.77.0.1` | the WireGuard overlay |
| `BLASTBOX_EGRESS_WG_IF` / `_WG_PORT` | `bbwg0` / `51821` | overlay interface and listen port |
| `BLASTBOX_EGRESS_RT_TABLE` / `_RT_TABLE_ID` | `bbwg` / `220` | the dedicated routing table's name and numeric id. Change the id when something else on the host already claims it — a co-resident CAPE rooter writes per-VPN tables with operator-chosen numbers, and `apply` refuses rather than stomp one |
| `BLASTBOX_EGRESS_EXIT_HOST` | `0` | `1` marks this host as the CENTRAL EXIT, set by `egress gateway-exit` rather than by hand. It is load-bearing: `apply` replays the exit-host rules and prunes lapsed peers only when it is set, `enforcement_present` checks the overlay prefix and `BB-WG-EXIT` instead of the forwarder address and `BB-WG-FWD`, and `node_health` takes an entirely different path. Dropping this line while hand-editing the file makes the exit host re-apply as a worker node |
| `BLASTBOX_EGRESS_FORWARDER_IMAGE` | `blastbox-egress-forwarder:dev` | must exist; `apply` refuses rather than build it |

Any bridge `apply` relocates carries its pinned addresses with it, so after a
reallocation **update every personality's `gateway=`** to the new
`BLASTBOX_EGRESS_VPN_GATEWAY_IP` — they are separate sources of truth and nothing
reconciles them.

### Worker link (`blastbox worker-link`)

A WireGuard control link so a dispatcher can reach `http_agent` workers behind NAT / one-way
firewalls: the worker dials the host, the dispatcher reaches `https://<worker overlay ip>:8765`.
SEPARATE from the egress overlay above (own interface, prefix, port, env file and nftables table);
see DEPLOYMENT.md 3b. Written to `/etc/blastbox/worker-link.env` by `worker-link init` (flags
`--iface`, `--overlay-net`, `--host-ip`, `--port`, `--agent-port`, `--endpoint`,
`--dispatcher-source`) and read by every other host subcommand; an explicit environment value
overrides the file. Contains no key material.

| Variable | Default | Meaning |
|---|---|---|
| `BLASTBOX_WORKER_LINK_IF` | `wtwg0` | link interface (≤15 chars); must differ from the egress interface |
| `BLASTBOX_WORKER_LINK_OVERLAY_NET` | `10.78.0.0/24` | link overlay, IPv4 RFC 1918 only, /16–/29; must not overlap the egress overlay or any route the host has |
| `BLASTBOX_WORKER_LINK_HOST_IP` | first address of the overlay | the host's overlay address; workers' agents allow only this /32 |
| `BLASTBOX_WORKER_LINK_WG_PORT` | `51822` | host UDP listen port; must differ from the egress port, and be reachable from the workers |
| `BLASTBOX_WORKER_LINK_AGENT_PORT` | `8765` | the agents' TCP port — the ONLY port the firewall lets the host open to a worker |
| `BLASTBOX_WORKER_LINK_ENDPOINT` | — | `host[:port]` workers dial (this host's public address); required before `add` |
| `BLASTBOX_WORKER_LINK_DISPATCHER_SOURCES` | — | comma-list of CIDRs a **containerised** dispatcher connects from (its docker network); admitted into the link and MASQUERADEd to the host's overlay address. Empty = only a dispatcher on the host itself. `0.0.0.0/0` is refused. A later `init --dispatcher-source` replaces the list; `--no-dispatcher-source` clears it |

Worker side: `sudo blastbox worker-link keygen --ip <addr>` (WireGuard + TLS keys, root-only,
and a CSR whose only SAN is that address), then `join --bundle <file> [--agent-user U]`, `status`,
`leave [--purge]`. Linux uses `wg-quick@<iface>` plus the nftables table
`inet blastbox_worker_link_peer`; macOS a root LaunchDaemon (`io.blastbox.worker-link.<iface>`) with
a pf anchor under `com.apple/`. Host: `init`, `add <name> --public-key K --csr F [--ip A] [--days N]
[--pki-dir D] [--out F]`, `remove`, `list`, `status`, `teardown`. `status` exits 0 only when the
interface is up, the firewall was read back from the kernel complete, and (on a worker) the
handshake is fresh; without root it reports UNVERIFIED and exits 1.

### Node grants (who this node may run work for)

A dispatcher checks its OWN node certificate before running a claimed job: grants decide
what it may run, and a job it is not granted is **released back to the fleet**, not
failed — this node cannot see the fleet and has no standing to assert that no peer can
run it.

| Variable | Default | Meaning |
|---|---|---|
| `BLASTBOX_NODE_CERT` | — | path to this node's cert from `pki issue-node`. **Setting it at all is what arms the gate** — even to an empty value, which counts as a configured-but-unproducible identity and refuses |
| `BLASTBOX_PKI_DIR` | `/var/lib/blastbox/pki` | where `ca.crt` lives. Only the CA's **public** half is needed on a worker |
| `BLASTBOX_PKI_DIR` (on the **ingress** host) | `/var/lib/blastbox/pki` | if a `ca.crt` is here, ingress also serves the seven `/v1/nodes/…` routes (challenge, session, claim, backlog, job read, job report, disposition — see DEPLOYMENT.md, and allowlist all of them), which check a node's certificate and grants **before** handing over a job (#178). Nothing to switch on; no CA means the routes do not exist. A node holding `BLASTBOX_DATABASE_URL` can still claim from the store directly, so for such a node this is defence in depth, not a gate — see DEPLOYMENT.md |
| `BLASTBOX_NODE_CA` | `<BLASTBOX_PKI_DIR>/ca.crt` | CA the node verifies the **control plane's** TLS certificate against. Note it does not move the *local* grants gate, which reads `BLASTBOX_PKI_DIR/ca.crt` — put the CA in the PKI directory unless you mean the two to differ |
| `BLASTBOX_NODE_ORG_CA` (on a **pull node**) | `BLASTBOX_NODE_CA`, then the store's CA | the node's **org** anchor: its own certificate must verify against it for online renewal (and `blastbox doctor`'s `pull_node` check). Set it when the org CA is not the control plane's TLS CA |
| `BLASTBOX_NODE_CLAIM_STRICT_TIERS` (on the **ingress** host) | — (off) | refuse a claim whose network personality this host cannot resolve, instead of handing it over unchecked. Off by default because an ingress with no `BLASTBOX_NETPOLICY_*` registry would otherwise refuse every ordinary job; ON is what makes the tier and credentials grants enforced in a deployment whose engine defaults live only on the dispatchers |
| `BLASTBOX_NODE_KEY` (on a **node**) | the `.key` beside `BLASTBOX_NODE_CERT` | override for a split-mount layout where the node's private key is not next to its certificate |
| `BLASTBOX_TLS_CERT` / `BLASTBOX_TLS_KEY` (on the **ingress** host) | — | env equivalents of `serve --tls-cert/--tls-key`; an explicit pair always wins over auto-issuance |
| `BLASTBOX_MAINTENANCE_INTERVAL_S` | `60` | how often the dispatcher **and** `blastbox serve` run their maintenance sweeps. `0` disables the loop entirely — on a credential-less fleet that removes the ONLY reclaim path for lost claims |
| `BLASTBOX_TLS_SANS` (on the **ingress** host) | — | comma-separated extra names for the auto-issued TLS certificate. With `--host 0.0.0.0` the machine's own hostname and addresses are included automatically; add the name nodes are actually configured with (a load balancer's DNS name) here, or nodes will refuse the certificate |
| `BLASTBOX_JOB_RETENTION_SECONDS` (on the **ingress** host) | `0` | also runs the job retention sweep on the control plane, with the ingress blob store, for fleets whose nodes claim through it (they cannot enumerate the queue to expire). Same variable as the dispatcher's |
| `BLASTBOX_NODE_CLAIM_RECLAIM_AFTER_S` (on the **ingress** host) | — (sweep off) | **Required for a credential-less fleet.** Fail RUNNING jobs idle longer than this many seconds (floored at 900). Nodes claiming through the control plane cannot run the dispatcher's orphan sweep, so without this every lost claim stays RUNNING forever. Abandoned jobs are failed, not requeued. Ingress warns at startup if unset |
| `BLASTBOX_CLAIM_SECRET_FILE` | — | **Override only.** The key that signs node challenges, sessions and receipts is recorded on the **job queue** (every shipped store supports this), so ingress hosts agree with nothing configured. Set this to hold the key in a file instead — for a third-party store without the registry, or a deliberate reason. When set, it wins. A PATH, never the secret itself. Inspect/rotate with `blastbox claim-key show|reset` |
| `BLASTBOX_CLAIM_PEPPER_FILE` | — (the API key) | PATH of a file (0600, ≥ 32 bytes; create with `blastbox claim-key pepper-init --out PATH`) whose contents pepper the queue-held node signing key. Unset = `BLASTBOX_API_KEY` is the pepper, as before. Must be the same on every ingress host; an unusable configured file stops `serve`. A PATH, never the secret itself |
| `BLASTBOX_NODE_GRANTS_GATE` | — | `0`/`false`/`no`/`off` force the gate off. **Any other non-empty value forces it on**, so a typo'd `enforce` hardens rather than silently disarms |

**There is no cache and no TTL.** Every claimed job re-reads the certificate file and
re-verifies it against the CA. An earlier version cached the verdict behind a TTL, and
across five attempts that cache produced substantially every defect this feature has had
— a timestamp published before the value, freshness measured on a settable clock, expiry
enforced only at parse time, a deadline a rolled-back clock could push out forever, and
then a ratchet fixing *that* which made one transient forward clock step refuse every job
for the rest of the certificate's life. The cost of removing it is one file read and one
ECDSA verify per job, against a job that is about to detonate malware in a VM. Two useful
consequences: **renewal takes effect on the very next job** (it used to wait out the TTL
with no way to force a re-read short of a restart), and so does revocation.

`BLASTBOX_NODE_ID` is **not** part of this. It has meant "physical-host slug for share-dir
scoping" since long before the gate existed (see the sizer section above), and an early
version of this feature resolved a certificate path from it — so an operator setting it
for the documented NFS reason armed a security control they had never heard of. A later
version honoured it only when `<pki>/node-<id>.crt` existed, which was worse: `pki
issue-node` writes exactly that filename by default and the issuing host holds one for
every node it ever enrolled, so a host could arm itself with a **peer's identity**.

It now **warns and does not arm**. If `BLASTBOX_NODE_ID` is set and a matching
certificate exists, the log says so once and the node stays ungated. Arming the gate is
explicit, or it is not arming.

Both the container dispatcher and `VmJobDispatcher` (the AWS / static-pool / cascade
path) consult the same gate object. There is no third door.

Ask a node what it resolves to:

```bash
blastbox pki node-status            # is the gate armed? does the cert verify? what would it accept?
blastbox pki node-status --engine clamav
```

It prints the resolved certificate path, the grants, and a per-tier verdict — including
that a **sealed (`none`) job needs no tier grant at all**, which the grant list alone
does not make obvious. Exit 1 when the gate is armed and the certificate does not verify.

**Opt-in by design.** A node with no certificate configured runs unrestricted, exactly
as before — making the gate mandatory would stop every existing first-party deployment
dead on upgrade, and until third-party registration exists there is nothing for it to
constrain.

**An unverifiable certificate refuses; it does not abstain.** Expired, foreign or
unreadable all mean "run nothing", because "revocation is stop renewing" bounds exposure
only if something acts on the lapse. That is a different state from "no certificate
configured", and the two must never collapse into one.

Dispatcher-side knobs (not written to the file):

| Variable | Default | Meaning |
|---|---|---|
| `BLASTBOX_EGRESS_HEALTH_GATE` | auto | `1`/`0` forces the defer-on-degraded gate on or off. Auto = armed only when `/etc/blastbox/egress.env` exists |
| `BLASTBOX_EGRESS_HEALTH_TTL_S` | `15` | how long a health verdict is cached |
| `BLASTBOX_EGRESS_DEFER_CAP_S` | `300` | ceiling on the escalating re-claim delay for a deferred job. Deferring never FAILS a job — a healthy peer may still take it; `BLASTBOX_MAX_QUEUED_AGE_S` (off by default) is what expires one |

## Network policy / egress overlay (netpolicy)

Egress control has two layers: the **dispatcher** resolves a per-job *personality* (a named egress policy) and picks the worker's Docker `--network`; the privileged **`blastbox-netd`** helper (a host systemd unit, out-of-band from the cap-dropped dispatcher) wires the actual exit — netns TUN + tun2socks, host REDIRECT → tor, a VPN gateway route, or an MITM inspect gateway. Everything is **fail-closed**: unset/malformed knobs leave the worker with **no route out**, and the whole feature is inert until an operator declares a personality.

**Minimum netd for attested filters.** netd is a separate host unit, so a newer dispatcher can
run beside an older netd. A filtered worker (`egress_ports` / `block_internal`) carries a
per-attempt nonce label (`blastbox.net.filter-report`); a netd from the **same release as the
dispatcher** (the first after 0.1.52) — once the leak guard with the filters is installed and
before it wires the route — writes `<job_root>/<job_id>/netd/filters.json` =
`{"v": 1, "nonce": …, "capabilities": ["egress-filters-before-wire/1"]}`. The dispatcher signs
the run's non-empty `net_filters` only on a report for that nonce (read without following
symlinks, owner root or the dispatcher, not group/other-writable, ≤ 4 KiB). Every older netd
(0.1.52 and before; v0.1.16 even ignores the filter labels) writes none, so its runs' receipts
omit `net_filters` and log `no filter report from netd`. netd reports only for a worker
whose netns, when it installed the guard, had **only `lo` and `eth0`** (`ip -j link show`; any
other device means something already wired it; the kernel's fallback tunnel devices -- tunl0,
sit0, ip6tnl0, gre0, ... present in every netns when ipip/sit/gre are loaded and
`net.core.fb_tunnels_only_for_init_net=0` -- are tolerated only while down and unaddressed but
for an IPv6 link-local), **no route out** (every route in every table,
`ip -j -4|-6 route show table all`, is local/broadcast/anycast/multicast or link/host scope
without a gateway, and on `lo` or `eth0`; a gateway-less, non-default v6 unicast route on `eth0` -- e.g. an `--internal --ipv6` bridge's
prefix, which iproute2 prints without a scope -- counts as on-link), **only the stock policy
rules** (`ip -j rule show`: 0 local, 32766 main, 32767 default), and **pristine OUTPUT chains**
(`iptables -S OUTPUT` and `ip6tables -S OUTPUT` show only the policy line). On a host without
IPv6 (the v6 route listing answers "Operation not supported" / "Address family not supported by
protocol") the v6 checks are moot and an ip6tables with no filter table counts as pristine, so
v4-only hosts still report. Any other
answer withholds the report, and netd logs why: a worker an older netd (or a
previous netd process) already wired, picked up again by a reconcile replay after an
upgrade or restart, had egress before these filters existed, so it gets no report. The report
is written through directory fds opened without following symlinks, into a `<job>/netd/` the
dispatcher created (0755, its own) before the worker started: netd never creates or chowns a
directory, so it needs no `CAP_CHOWN` (see DEPLOYMENT.md). netd and the dispatcher must share
`--job-root` / `BLASTBOX_JOB_ROOT`. Upgrade netd with (or before) the dispatcher.

| Var | Default | Notes |
|---|---|---|
| `BLASTBOX_NETPOLICY_<NAME>` | (only `none`) | Operator personality registry — one env var per named policy; value is `exit=<driver>,k=v,…`. `exit=` drivers: `none`, `drop`, `direct`, `inetsim`, `tor`, `socks`, `httpproxy`, `wireguard`, `openvpn` (unknown/missing `exit` ⇒ warned + not selectable). `inspect=1` routes through the MITM gateway. `fc_uplink=<uplink>` lets the personality run on a networked FC warm pool whose `BLASTBOX_FC_NET_UPLINK` is that uplink, when its `exit=` is the one the jail helper declares for the uplink (a mismatch runs cold); a warm openvpn/wireguard uplink needs the node's `credentials` grant; `egress_ports`/`block_internal` run cold on FC (a warm restore cannot enforce them). `BLASTBOX_NETPOLICY_NONE` is reserved (the fail-closed default) and ignored with a warning. |
| `BLASTBOX_ALLOW_NETPOLICY_OVERRIDE` | `0` (off) | Truthy ⇒ a job may pick a *declared* personality by name; otherwise the per-engine default (else `none`) is forced. An undeclared name always collapses to `none`. |
| `BLASTBOX_NET_CAPTURE` | `0` (off) | Truthy ⇒ egress workers are labelled for `blastbox-netd` to capture a host-side pcap, sealed into the result envelope as a trusted artifact. Needs netd running; the dispatcher stays cap-drop=ALL. Capture runs only on the cold path: while it is on, egress jobs never route to a networked warm Firecracker pool. |
| `BLASTBOX_NET_CAPTURE_WAIT_S` | `5` | Seconds the dispatcher waits for netd's `<pcap>.done` sentinel before sealing (so the capture isn't copied mid-write). Clamped `[0, 60]`. |
| `BLASTBOX_NET_DECRYPT` | `0` (off) | Truthy **and** a TLS keylog present in the job's capture dir ⇒ run GoGoRoboCap to seal `decrypted.pcap` + `mixed.pcap`. Best-effort: a missing/hostile keylog is a silent no-op, never fails the job. |
| `BLASTBOX_NET_DECRYPT_KEYLOG_WAIT_S` | `8` | Seconds the dispatcher polls for the per-job keylog (`sslkeys.log`) before decrypt (netd drops it on the worker DIE event, which races the seal). Clamped `[0, 60]`. |
| `BLASTBOX_GOGOROBOCAP_BIN` | `gogorobocap` | Path/name of the GoGoRoboCap TLS-replay binary used by `BLASTBOX_NET_DECRYPT`. |
| `BLASTBOX_NETD_SOCKS_PROXY` | `""` (disabled) | **netd:** SOCKS5 URL (`socks5://[user:pass@]host:port`) for the `socks` tier — enables netns TUN + tun2socks for workers labelled `blastbox.net.wire=socks`. |
| `BLASTBOX_NETD_VPN_GATEWAY` | `""` (disabled) | **netd:** VPN+NAT gateway sidecar IP for the `vpn`/`openvpn`/`wireguard` tier; default-routes labelled workers through it. |
| `BLASTBOX_NETD_INSPECT_GATEWAY` | `""` (disabled) | **netd:** sslproxy/MITM gateway IP for the `inspect` tier; default-routes inspected workers through it. |
| `BLASTBOX_NETD_INSPECT_KEYLOG` | `""` (disabled) | **netd:** host path to the sslproxy gateway's `SSLKEYLOGFILE`, snapshotted into each inspect job's capture dir as `sslkeys.log` so the dispatcher can decrypt. |
| `BLASTBOX_NETD_TRANSPROXY_GATEWAY` | `""` (disabled) | **netd:** host bridge gateway IP that `tor` (CAPE-transparent) workers default-route through before the host REDIRECTs their TCP/DNS to tor. |
| `BLASTBOX_NETD_TRANSPROXY_TRANS_PORT` | `9040` | **netd:** tor `TransPort` the host REDIRECTs worker TCP to. |
| `BLASTBOX_NETD_TRANSPROXY_DNS_PORT` | `5353` | **netd:** tor `DNSPort` the host REDIRECTs worker `:53` to. |

**`bridge=` (httpproxy only).** An `exit=httpproxy` personality may add `bridge=<name>` to put the worker on its own dedicated bridge (e.g. `exit=httpproxy,proxy=http://p:8888,bridge=bb-rea-model`) instead of the shared `bb-socks`. The name must match `bb-[a-z0-9][a-z0-9-]{0,30}`; an invalid name, a blastbox-managed bridge (`bb-net0`, `bb-fakenet`, `bb-socks`, `bb-vpn`, `bb-inspect`, `bb-isolated`, `bb-launcher`), a network docker does not report as a local-scope `bridge` driver with `--internal` and an `isolated` gateway (or that does not exist), or `bridge=` on any other driver fails the job (and `docker_network_args` falls back to `--network=none`). The bridge is inspected fresh on every dispatch and the worker is attached by the verified network **ID**, so a bridge recreated without `--internal` after the check is never picked up by name; a network created with an explicit Linux bridge name (`-o com.docker.network.bridge.name=…`, which can reuse a shared host bridge such as `br0`; docker can't tell reuse from creation, so any explicit name is refused), a name that is ambiguous, or `inspect=` together with `bridge=` is rejected. If docker itself can't answer the inspect (timeout, daemon error) the job is never failed for it: it is released back to the fleet with a short defer (a peer whose docker answers can take it), this node backs off from it with an escalating local cooldown (the cooling jobs are excluded from this node's claims, oldest first — on every in-tree store, including a credential-less node's `/v1/nodes/claim`, which carries up to 256 such ids and only ever narrows what that node is offered), and a WARNING is logged on every power-of-two attempt; expiry stays with `BLASTBOX_MAX_QUEUED_AGE_S`, as for the egress-health gate. The operator MUST create the bridge `--internal` with an isolated gateway (`docker network create --internal -o com.docker.network.bridge.gateway_mode_ipv4=isolated bb-rea-model`, plus `-o com.docker.network.bridge.gateway_mode_ipv6=isolated` if it has IPv6; Docker 28+). `--internal` alone still gives the host an address on the bridge, so the worker could reach any host service listening on all interfaces (sshd, published ports); in `isolated` mode the bridge has no host address and the only peer the worker can reach is the proxy sidecar, without any host firewall rule. Attach the allowlisting proxy sidecar to it (plus an egress network), so the proxy is the worker's only route out.

**Wired vs. fail-closed on the Docker path.** Only `direct` (bridge `bb-net0`) and `inetsim` (`bb-fakenet`) are self-contained docker-native exits (operator pre-creates the bridge). `socks`/`tor`/`httpproxy` attach to an internal `bb-socks` bridge and `openvpn`/`wireguard` to `bb-vpn` — neither has direct egress on its own; the real exit is wired by `blastbox-netd`. So **without netd running and the matching `BLASTBOX_NETD_*` knob set, those workers sit on an internal bridge with no route** — fail-closed, but by "internal bridge, no egress" rather than literally `--network=none` (used only for `none`/`drop`/unknown drivers). `BLASTBOX_NET_EGRESS` (a `Limits` field) is set **per-job by the dispatcher** (`1` for a personality with a real exit, else `0`, merged last so a hostile `job.param` can't flip it) and only decides whether an inner namespace sandbox net-*shares* the worker netns — operators don't normally hand-set it.
