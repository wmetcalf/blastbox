# Host preparation

What a Linux host needs **before** a blastbox dispatcher or worker agent runs on it, per runtime
tier, and the incidents behind each requirement. [DEPLOYMENT.md](DEPLOYMENT.md) picks the tier;
this page makes the host ready for it; [CONFIGURATION.md](CONFIGURATION.md) is the knob reference.

Check a host with the read-only preflight. It never changes anything; every finding prints the
fix and a pointer back to a section of this page:

```sh
blastbox preflight                      # BLASTBOX_POOL_RUNTIME's tier(s) (+ cold docker if local)
blastbox preflight --tier all           # docker, gvisor, firecracker, remote
blastbox preflight --tier firecracker --json
blastbox preflight --strict             # exit 1 on WARN too (CI / provisioning gates)
blastbox preflight --strict --ack cpu-flags   # ...except a WARN you have reviewed and accepted
```

Exit code: `0` = no FAIL, `1` = at least one FAIL (or an un-`--ack`ed WARN under `--strict`),
`2` = bad usage. `--ack CHECK` never acknowledges a FAIL.
Tiers:

```
docker       the cold dispatcher: one disposable docker container per job (runsc by default)
gvisor       the gVisor C/R warm tier (runsc driven directly)
firecracker  the Firecracker warm/cold microVM tier
remote       static / aws-*: the worker runs elsewhere; this host only dispatches
```

With nothing configured (`BLASTBOX_POOL_RUNTIME` unset) and no `--tier`, preflight previews every
local tier, but a warm tier's FAIL is reported as a WARN ("not selected"): that dispatcher runs cold
docker only. Pass `--tier` to gate on a tier. Otherwise, without `--tier`, preflight checks whatever
`BLASTBOX_POOL_RUNTIME` selects; for `cascade` that is
each member named in `BLASTBOX_POOL_TIERS` (local `firecracker` / `gvisor` members get their local
checks, `static` / `aws-*` members map to `remote`). The cold docker tier is added only for a local
(file-handshake) dispatcher that is not `BLASTBOX_DISPATCH_WARM_ONLY`: network-endpoint pools have
no cold path. A cascade takes its primary member's style, so a remote overflow member (which the
dispatcher must skip at startup to boot a local primary; a selectable one is a refused mix) does
not drop the cold docker checks. The `pool-runtime` check FAILs a pool name or cascade spec the dispatcher refuses
(unknown or set-but-empty name, unknown cascade primary, a `static` pool or cascade primary
the static selector refuses before probing, missing/zero capacity, a mix of local and remote tiers,
worker-mTLS and public-TLS tiers mixed under `BLASTBOX_DISPATCH_TLS_CA`,
`BLASTBOX_DISPATCH_WARM_ONLY` without a pool) and WARNs on an overflow member the dispatcher
skips at startup: an unknown name, a local tier whose startup checks FAIL, or a `static` member
the selector refuses before probing (no `BLASTBOX_STATIC_WORKERS`, or a partial dispatcher TLS
config or missing TLS file; file contents are not validated). Mixes are judged on the tiers left after those skips; a `static` or
`aws-*` overflow member that is configured is assumed admitted, because only a live probe at boot
can show it is down.

`blastbox preflight` checks the **host**; `blastbox doctor` checks what is **running** on it
(container and rootfs versions). Run both after an upgrade.

## What each tier needs

| Tier | Needs on the host | Preflight checks |
|---|---|---|
| **docker** (cold) | docker daemon, `runsc` registered as a docker runtime (fail-closed without it) | `docker`, `docker-runsc-runtime`, `runsc-host-root`, `sandbox-confinement` |
| **gvisor** (warm C/R) | the `runsc` binary with checkpoint/restore (driven directly, no docker; root) | `runsc`, `gvisor-rootfs`, `gvisor-rootless`, `gvisor-userns` (when opted in), `snapshot-age`, `runsc-host-root`, `sandbox-confinement` |
| **firecracker** (warm/cold) | the Firecracker jail helper (default; it needs `/dev/kvm` and `firecracker` ≥ 1.15.1), guest kernel + rootfs readable by the dispatcher. Unjailed (`BLASTBOX_FC_JAILER=off`): `/dev/kvm` read/write and `firecracker` ≥ 1.15.1 in the dispatcher | `fc-jailer`, `fc-guest`, `snapshot-age` (with `BLASTBOX_POOL_WARM_SNAPSHOT`), `sandbox-confinement`, `fc-scratch`, `fc-net` (when a personality names an `fc_uplink`); unjailed also `kvm`, `firecracker` |
| **remote** (static / AWS) | nothing runtime-specific locally; the remote box runs the worker image under its own runsc | common checks only (no docker: no cold path) |
| every tier | a pool the dispatcher accepts, synced clock, scratch off `/tmp`, a valid `BLASTBOX_CONFINEMENT` | `pool-runtime`, `confinement`, `clock`, `scratch` |
| every local tier | AppArmor state known, CPU flags reviewed | `apparmor`, `bwrap-userns-restrict`, `userns`, `cpu-flags` |

Prefer the **warm Firecracker** tier where KVM exists: it is the stronger boundary and, with
memory snapshots, the faster warm path. gVisor is the fallback for hosts without KVM.

## Plain docker (cold tier)

- Docker Engine reachable by the dispatcher user (or the dispatcher container mounts the socket).
- `runsc` registered as a docker runtime — see [gVisor (runsc)](#gvisor-runsc). Without it the
  dispatcher refuses jobs (`InsecureRuntimeRefused`) unless you set `BLASTBOX_ALLOW_RUNC=1`,
  which is a deliberate degraded mode (preflight then reports `WARN` instead of `FAIL`).
- Under plain `runc` the inner sandbox (nsjail/bwrap) needs user namespaces; see
  [AppArmor and user namespaces](#apparmor-and-user-namespaces).

### Rolling services: `--no-deps`

When rolling an engine or dispatcher service in a compose stack, **always** pass `--no-deps`:

```sh
docker compose up -d --no-deps --force-recreate <engine-or-dispatcher-service>
```

Without it compose may also recreate the service's dependencies. On 2026-11-18 a dispatcher roll
recreated `postgres` and the new container came up on a **stale anonymous volume**: the job store
silently reverted. Two rules follow:

- Roll the service you mean, `--no-deps`, and never `docker compose up -d` the whole stack to
  "pick up" one image.
- Give stateful services (postgres, redis) a **named** volume, never an anonymous one, so a
  recreate re-attaches the same data. `docker compose down -v` deletes named volumes too.

### Networking: docker isolated gateway, not host firewall rules

blastbox must **not** add, edit or hook host `nftables`/`iptables` rules (tables, chains,
`nftables.service` drop-ins). The host firewall is usually shared with other stacks. Workers run
`--network=none`; the only egress is the opt-in overlay (see DEPLOYMENT *Egress netpolicy*).

When services need a bridge network that must not reach the host, use docker's own isolation
(Docker Engine 28+):

```sh
docker network create --internal \
  -o com.docker.network.bridge.gateway_mode_ipv4=isolated \
  -o com.docker.network.bridge.gateway_mode_ipv6=isolated \
  bb-engines
```

```yaml
networks:
  bb-engines:
    internal: true
    driver_opts:
      com.docker.network.bridge.gateway_mode_ipv4: isolated
      com.docker.network.bridge.gateway_mode_ipv6: isolated
```

`--internal` removes the route out; `gateway_mode_*=isolated` gives the **host** no address on the
bridge, so containers cannot reach host services either. Peer containers on the same network still
reach each other. Verified on docker 29.1.3: v4 and v6 to the host blocked, peers reachable.

## gVisor (runsc)

Install `runsc` (and its containerd shim) per the gVisor docs, then register it with docker:

```sh
sudo runsc install              # adds ONLY the runsc runtime to /etc/docker/daemon.json
sudo systemctl reload docker    # SIGHUP: re-reads daemon.json, running containers stay UP
docker info --format '{{json .Runtimes}}'   # must list "runsc"
```

**Reload, never restart.** `systemctl restart docker` stops every running container on the host
(databases, other stacks, sensors). Runtimes are among the settings dockerd reloads on SIGHUP, so
`reload` is enough; it was used to add runsc on a host running unrelated critical containers, all of
which stayed up. Do not add the dispatcher user to the `docker` group just for this: that is a
root-equivalent, persistent grant.

What the sandbox sees:

- **AppArmor is not enforced inside the sandbox.** gVisor's Sentry implements the guest kernel;
  host LSMs never see guest syscalls. Docker asks for its `docker-default` profile on the **runsc
  processes on the host** (Sentry/gofer), which is where confinement belongs. But a path-attached
  profile wins: once `deploy/apparmor/blastbox-runsc` (for rootless runsc, `flags=(unconfined)`)
  is loaded it attaches to `/usr/bin/runsc` and rootful docker's runsc processes run under
  `blastbox-runsc (unconfined)` instead. Don't load it on a rootful host; preflight's
  `sandbox-confinement` check reports it.
- **Nested sandboxes don't work under gVisor.** Engines that wrap their own work in bwrap or
  nsjail must use their container / no-nested-sandbox mode inside runsc (and inside Firecracker):
  e.g. ClippyShot sets `CLIPPYSHOT_SANDBOX=container` (passed via `BLASTBOX_GVISOR_EXTRA_ENV` on
  the warm tier). Landlock (nono) is also unavailable: the Sentry returns `ENOSYS`.
- **The warm tier needs C/R.** `runsc help` must list `checkpoint` and `restore` (the tier's own
  capability probe); preflight's `runsc` check FAILs a build without them.
- **Rootful only for the warm tier.** gVisor cannot `restore` rootless, so the tier refuses
  `BLASTBOX_GVISOR_ROOTLESS` (preflight's `gvisor-rootless` FAIL). Rootless runsc (no current
  tier uses it) needs `deploy/apparmor/blastbox-runsc` on Ubuntu 24.04+.

### runsc processes and host root

With docker's stock (non-remapped) setup, the host-side `runsc-sandbox` (Sentry) and
`runsc-gofer` processes are **real host root**: their `/proc/<pid>/uid_map` is the identity map
`0 0 4294967295` and `Uid` is 0, with capabilities such as `CAP_DAC_OVERRIDE`/`CAP_DAC_READ_SEARCH`
(sandbox) and `CAP_SYS_CHROOT` (gofer). gVisor is the boundary, but a Sentry or gofer escape then
lands as host root. Preflight's `runsc-host-root` check warns when it sees this. The fix is to
run them in a **user namespace**:

- **Warm gVisor tier:** set `BLASTBOX_GVISOR_USERNS_HOST_BASE` (opt-in; see
  [Warm gVisor in a user namespace](#warm-gvisor-in-a-user-namespace)).
- **Cold docker tier:** not automated. It needs a *separate* docker daemon with `userns-remap`
  (see [Cold docker tier: a remapped dockerd](#cold-docker-tier-a-remapped-dockerd)); do not flip
  `userns-remap` on a shared daemon, which remaps every existing container and its volumes.

Reading another user's `/proc/<pid>/uid_map`/`status` can need privileges; preflight then says
`unknown (run as root)` and does not fail.

### Warm gVisor in a user namespace

`BLASTBOX_GVISOR_USERNS_HOST_BASE=<BASE>` makes the warm tier put a user namespace in the OCI spec
it hands runsc: guest ids `0..65535` map to host `BASE..BASE+65535` for both uids and gids.
runsc itself stays **rootful** (so `checkpoint`/`restore` keep working, unlike
`BLASTBOX_GVISOR_ROOTLESS`), but the `runsc-sandbox` (Sentry) and `runsc-gofer` it starts run as
host uid `BASE` with capabilities scoped to their namespace instead of real host root. The
in-sandbox uid drop is kept: the worker is guest `65532`, i.e. host `BASE+65532`. Off (unset) by
default. Measured on toolz2 (runsc release-20261012.0, the ClippyShot warm worker): boot,
checkpoint and four restores green, byte-identical output, restore ~117 ms either way.

Prepare the host:

```sh
# 1. Reserve the id range so nothing else hands it out (useradd, podman, a remapped dockerd).
#    Rootful runsc writes the map itself and needs no entry. But an entry IS a permission for
#    the named account (newuidmap/newgidmap let it map those ids into its own namespace, i.e.
#    become the sandbox's host uid), so use a name NO account has -- not the dispatcher's user.
echo 'blastbox-userns:2000000:65536' | sudo tee -a /etc/subuid /etc/subgid

# 2. The rootfs and EVERY directory on the way to it must be searchable by host uid 2000000. A
#    rootfs under a 0750 home fails at the first boot with `binding rootfs ... permission denied`.
sudo mkdir -p /var/lib/blastbox && sudo chmod 0755 /var/lib/blastbox
namei -l /var/lib/blastbox/gvisor-rootfs     # every component needs o+x (search; read not needed)

# 3. Opt in (in the gVisor dispatcher's environment), then check.
export BLASTBOX_GVISOR_USERNS_HOST_BASE=2000000
blastbox preflight --tier gvisor
```

- `BASE` must be `>= 65536` (the range never holds host root or ordinary users) and the range must
  end below `4294967295`. A value the runtime cannot use makes the tier **refuse to start** (it never
  falls back to a sandbox running as real host root); preflight's `gvisor-userns` FAILs it too.
- `user.max_user_namespaces` must not be `0`: that limit binds root too, so runsc could not create
  the namespace. The tier refuses to start, and preflight's `gvisor-userns` FAILs.
- runsc must be **release-20241108 or newer** (gofer opens volumes from the initial user namespace):
  older builds fail every boot binding the 0700 per-slot dirs. Preflight WARNs on an older version.
- The rootfs reachability is checked read-only by preflight (`gvisor-userns` FAIL; WARN when it
  cannot decide), by the runtime at startup, which refuses the tier with the offending directory
  named instead of failing the first boot after the readiness wait, and again at every base boot
  and every restore, where the rootfs is bound: a re-pointed link or tightened parent after startup
  fails that build or restore by name (counted like any build/restore failure). runsc binds the
  path **as configured**, so a symlink left at an old path (e.g. under a 0750 home) still needs
  its own directories searchable; the check walks the path as the kernel does, through every symlink hop
  (a symlink loop is refused: the kernel cannot resolve it either). The path must be absolute: runsc resolves a relative one against its
  per-build bundle directory, so the tier refuses it.
- **No supplementary groups.** runsc denies `setgroups` in the namespace, so its Sentry and gofer
  would keep runsc's own supplementary groups (the dispatcher's: gid 0 via sudo, `docker`,
  `disk`, ...) and an escape would land with them. blastbox starts the sandbox-starting runsc calls
  (`run`, `restore`) with none, so group bits only count for gid `BASE`: a `root:root 0750`
  directory on the way to the rootfs blocks it. A POSIX ACL on any component makes the check a
  WARN (an ACL can grant or deny past the mode bits).
- Preflight also WARNs on local accounts (`/etc/passwd`, `/etc/group`) whose ids fall inside the
  range: the Sentry/gofer's namespace capabilities reach files owned by such an id. Directory-
  service ids (sssd/FreeIPA) are not checked; pick a `BASE` outside their ranges.
- Output files land owned by `BASE+65532`. The dispatcher runs as root, so host-side cleanup is
  unaffected; anything else reading job output directly needs read access by other/group.
- Preflight `gvisor-userns` WARNs when `/etc/subuid` or `/etc/subgid` reserves no entry holding the
  whole range (one owner's split lines count together), when a second owner also allocates ids in
  it, or when the only owner holding it is a container runtime's pool (`root`, `containers`,
  `dockremap`, `lxd`, `incus`; e.g. Incus's `root:1000000:1000000000`), or when `/etc/subuid` and
  `/etc/subgid` reserve it for different accounts. A PASS names the owner it counted; an owner that is a real account in `/etc/passwd` is a WARN (newuidmap would let it map the ids).
- After the next base boot, `runsc-host-root` should PASS for the warm tier's processes (their
  `uid_map` is `0 BASE 65536`, not the identity map).

What it does **not** change:

- **AppArmor:** runsc's host processes are still not confined by a blastbox profile
  (`sandbox-confinement` keeps warning: `unconfined`). The user namespace limits what an escape
  lands as; it is not a MAC policy.
- **The cold docker tier:** docker's `--runtime=runsc` workers are started by dockerd, not by this
  knob, and stay real host root. See below.

### Cold docker tier: a remapped dockerd

Documented, not implemented or automated. The cold tier can get the same property from a
**second** docker daemon that runs with `userns-remap` and serves only blastbox workers:

- its own `--data-root`, `--exec-root`, `--pidfile` and socket (e.g. `/run/docker-blastbox.sock`),
  with `"userns-remap": "blastbox-cold"` and `runsc` registered, pointed at by the cold
  dispatcher's `DOCKER_HOST`;
- a **separate** subordinate range for it in `/etc/subuid` and `/etc/subgid` (e.g.
  `blastbox-cold:2100000:65536`), split from the warm tier's `BASE` range so a cold escape and a
  warm escape do not land as the same host ids;
- images re-pulled/loaded into that daemon (a remapped daemon has its own image store).

Never enable `userns-remap` on the host's shared daemon: it remaps every existing container and
its volumes. Until this is set up, `runsc-host-root` keeps warning for cold workers; treat that as
known residual risk.

## Firecracker

```sh
ls -l /dev/kvm                      # crw-rw---- root kvm: the dispatcher user must be in "kvm"
sudo usermod -aG kvm <dispatcher-user>     # then re-login; or --device /dev/kvm for a container
firecracker --version               # >= v1.15.1 (older: virtio-rng entropy DoS)
```

- `/dev/kvm` missing = no hardware virtualisation: enable VT-x/AMD-V, load `kvm_intel`/`kvm_amd`,
  or enable nested virt if the host is itself a VM. No KVM → use the gVisor tier.
- The warm snapshot tier (`BLASTBOX_POOL_WARM_SNAPSHOT=1`) needs a guest kernel >= 5.18 (VMGenID
  reseeds the CRNG on restore); `fc-guest` FAILs a detectably older vmlinux. Cold FC does not care.
- Set `BLASTBOX_FC_BIN`, `BLASTBOX_FC_KERNEL`, `BLASTBOX_FC_ROOTFS`. Run preflight in the FC
  dispatcher's environment so `fc-guest` can confirm the artifacts exist; build the rootfs per
  [WARM-ROOTFS.md](WARM-ROOTFS.md) and confirm it with `blastbox doctor --rootfs`.
- **Host AppArmor profiles don't apply to the job.** The engine runs on the guest kernel. Host
  userns restrictions are irrelevant to Firecracker itself (a KVM hypervisor, not a userns
  sandbox); confinement inside the guest is the guest's business (nono works there).

### Firecracker jail helper

**Firecracker runs under the upstream `jailer` by default** (`BLASTBOX_FC_JAILER=on`). The dispatcher
has no privileges, so a small root daemon, `blastbox-fc-jail-helper`, starts every microVM -- the warm
snapshot base, every restored slot, every cold slot -- and the dispatcher talks to it over a unix
socket. **When jailing is on and the helper is not reachable, the Firecracker tier fails closed at
startup** with an error naming the opt-out; it never falls back to running firecracker unjailed.

Each microVM gets: a private chroot (pivot_root) holding only its own drives and sockets; a uid/gid
unique among live jails (so another slot's disk, sockets, `/proc/<pid>` and signals are out of reach);
an empty network namespace; its own cgroup v2 leaf under a delegated subtree with a host-level
`memory.max` (it has left the dispatcher container's memcg); a bounding set reduced to the jailer's
own needs plus `no_new_privs`; Firecracker's seccomp filters; and a per-jail AppArmor profile naming
that jail's exact paths. A slot is handed to the pool only after the helper has verified, on every
thread of the VMM, a seccomp filter, `NoNewPrivs: 1`, empty effective/permitted/inheritable/ambient
capabilities, a non-root uid and the jail's own AppArmor label (`seal`).

**One command** (per stack; run it again to update -- it changes nothing when nothing differs):

```sh
sudo blastbox install-jail-helper --stack engines --data-dir /srv/engines \
    --firecracker firecracker-v1.17.0-x86_64 --jailer jailer-v1.17.0-x86_64 \
    [--chroot-tmpfs 40g] [--memory-max 48G] [--dry-run]
```

It prints every file it writes and every command it runs (`--dry-run` prints them and changes
nothing, without root), then checks the helper answers as the dispatcher's user. What it does:

- creates a `blastbox` system user + group (`/etc/sysusers.d/blastbox.conf`) -- the uid/gid the
  dispatcher containers run as, whatever numbers this host assigns. The installer looks them up
  and writes them into the unit, so no uid is copied between hosts;
- reserves the jail uids for `blastbox` in `/etc/subuid` + `/etc/subgid` (`usermod
  --add-subuids`): the first free 1000-aligned block from 200000, clear of every other
  subordinate range (CAPE, rootless docker, ...) and of every other jail helper unit's range;
- installs the helper (from this wheel), firecracker and jailer in
  `/usr/local/libexec/blastbox-jail/<stack>/` and `blastbox-fc-jail-helper-<stack>.service`, whose
  `ExecStartPre` makes `/run/blastbox-fc-jail-<stack>` `root:blastbox 0750` (the CLIENT's group:
  with root's group the dispatcher cannot connect), with `--apparmor require` (per-jail profiles;
  `--apparmor auto` where the kernel has none);
- makes the chroot base `/srv/blastbox-fc-jail-<stack>` (root 0700; `--chroot-tmpfs SIZE` adds a
  tmpfs mount unit for it), chowns `--data-dir` to `blastbox` and writes the root-owned
  `/etc/blastbox/jail-helpers/<stack>.env` (`BLASTBOX_UID`, `BLASTBOX_GID`, `BLASTBOX_FC_JAIL_SOCKET`) for
  compose: `user: "${BLASTBOX_UID}:${BLASTBOX_GID}"` and a bind of `/run/blastbox-fc-jail-<stack>`;
- records all of it in `/etc/blastbox/jail-helpers/<stack>.json`, starts the unit and validates
  it: active, socket listening, `hello` answered as `blastbox` (firecracker version, AppArmor).

A re-run that would change the helper, a binary or the unit under a RUNNING unit only shows the
change ("held") and applies nothing -- the running helper execs its binaries on every spawn, and
restarting it kills every microVM of the stack -- unless you pass `--restart`. A re-run keeps the
recorded `--python`, `--apparmor`, `--memory-max`, `--max-jails` and `--uplink` set unless you
pass a new value (`--no-uplinks` drops the uplinks); settings the helper itself would refuse are
caught before anything is stopped. The chroot base,
data directory, tmpfs size and jail range size are fixed once installed (uninstall, then install).
The jail range also skips any uid/gid an account source (files, LDAP, SSSD) knows, and every
other helper unit's range -- including the helper's default 200000-200999 for units that omit it.
`sudo blastbox uninstall-jail-helper --stack <stack> [--dry-run]` removes what it installed
(it keeps the `blastbox` user and the data directory).

By hand, the same steps for a single helper are:

```sh
# 1. The binaries (root-owned, not group/other-writable, nor any directory above them)
sudo install -d -o root -g root -m 0755 /usr/local/libexec/blastbox
sudo install -o root -g root -m 0755 firecracker-v1.16.0-x86_64 /usr/local/libexec/blastbox/firecracker
sudo install -o root -g root -m 0755 jailer-v1.16.0-x86_64      /usr/local/libexec/blastbox/jailer
# 2. The helper: one stdlib-only file, from the installed blastbox wheel
sudo install -o root -g root -m 0644 \
    "$(python3 -c 'import blastbox.host.runtime.fc_jail_helper as m; print(m.__file__)')" \
    /usr/local/libexec/blastbox/fc_jail_helper.py
# 3. The unit (edit --allow-uid/--socket-group to the dispatcher uid/gid, and MemoryMax=)
sudo install -o root -g root -m 0644 deploy/systemd/blastbox-fc-jail-helper.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now blastbox-fc-jail-helper
```

Then, in every Firecracker dispatcher container: bind-mount `/run/blastbox-fc-jail` (the helper's
socket directory, `root:<dispatcher gid> 0750`; the helper creates it that way, and refuses to start
on an existing one that is not root-owned or is group/other-writable -- whoever could write it
could replace the socket and answer every dispatcher. The unit creates it in `ExecStartPre`
and orders itself before `docker.service`, so dockerd never creates it first as a bind-mount
source. (`install -d` takes over an existing directory at that path -- root:<gid> 0750 --
so the helper's own refusal applies to directories the unit did not make, e.g. a custom
`--socket`.) A dispatcher container
started BEFORE the directory was replaced still sees the old one: restart it). A jailed dispatcher no longer needs `/dev/kvm` or a
firecracker binary of its own -- the helper has both -- but it must still be able to READ
`BLASTBOX_FC_KERNEL` and `BLASTBOX_FC_ROOTFS`: they are handed to the helper as open file
descriptors, never as paths.

- **Host requirements:** cgroup v2 (unified), `setpriv` and `ip` (util-linux / iproute2),
  `mkfs.ext4`, and AppArmor (`--apparmor auto`, the default, uses it when the kernel has it;
  `require` refuses to start without it). The helper refuses to start unless its binaries and every
  directory above them are root-owned and not group/other-writable.
- **Disk:** `--chroot-base` (default `/srv/blastbox-fc-jail`) holds one copy of each booted kernel and
  rootfs, every warm generation (its memory file is guest-RAM-sized) and each live slot's output disk.
  Jail trees, generations and copies are hard links within it, so it must be ONE filesystem. To keep
  snapshots in RAM, put it on tmpfs (`BLASTBOX_SNAPSHOT_MEM_DIR` / `_TMPFS` are refused under the
  jailer: the snapshot files are no longer the dispatcher's).
- **Memory cap:** the unit's `MemoryMax=` (and `--jails-memory-max`, default 75% of RAM) bound all
  jails together. Each jail is capped at guest RAM + its output disk + 256 MiB
  (`--jail-mem-overhead-mib`), plus guest RAM again for a boot jail (a warm base dumps a
  guest-RAM-sized memory file): on a tmpfs chroot base the files a jail writes are charged to
  it, and the helper's own copies (assets, restore disks, a generation's output disk) to the
  unit -- size `MemoryMax=` for those too. A warm generation's memory file is the boot jail's
  own write, kept by hard link: it stays charged to the jails subtree after that jail is gone,
  so size `--jails-memory-max` for live guests PLUS every kept generation's guest RAM.
- **Uids:** `--uid-min`/`--uid-max` (default 200000-200999) must not overlap real users or any
  container's user-namespace mapping; one is used per live microVM.
- **Lifetime:** jails and generations belong to the dispatcher process that created them; when it
  exits the helper kills and removes them. Stopping or restarting the helper kills every microVM
  (they are in its cgroup); dispatchers rebuild their warm base on the next spawn.
- **Shared capacity (residual):** dispatchers cannot touch each other's microVMs, but they share
  the helper's capacity -- `--max-jails`, the uid range, the memory cap and the chroot base. Limits
  per client process (`max_jails_per_owner` 256, 4 live generations, 32 concurrent requests, 64
  client processes; `--max-jails-per-owner`, `--max-gens-per-owner`, `--max-conns-per-peer`,
  `--max-conns` (128 helper-wide), `--max-owners`) bound a misbehaving or compromised dispatcher, but it can still exhaust what
  is shared and deny service to the others -- including CPU: the helper and its descriptor
  sinks are capped at 2 CPUs (its `supervisor` cgroup), which a client forcing sink restarts
  can saturate. Size the caps for the stacks you run.
- **Without AppArmor** (`--apparmor off`, or `auto` on a kernel without it) a VMM a guest escaped
  into is still chrooted, uid-isolated and capped per file (`fsize`), but it can create files in its
  own jail root on the shared `--chroot-base`. Use `--apparmor require` where AppArmor exists: the
  per-jail profile grants write only to fixed names (no globs). Even then a VMM can unlink and
  recreate such a name while holding the old file open (up to `no-file` x `fsize`), so keep the
  chroot base on its own filesystem (or a size-limited tmpfs) so it cannot fill the host's.
- **Opting out:** `BLASTBOX_FC_JAILER=off` on the dispatcher restores the previous behaviour
  (firecracker as the dispatcher uid in its container, sharing one scratch tree). Not recommended.
- **Not jailed:** `blastbox`'s build-time CPU-feature probe (`cpu_probe`) still runs firecracker
  directly; it boots the operator's own image, never a sample.

#### Networked jails (net/1 uplinks)

A jail is offline (an empty netns) unless the dispatcher asks for one of the **uplinks the operator
declared** on the helper's command line. Design: `docs/design/fc-network-through-jail.md`.

```sh
--uplink mailtor=/run/netns/bbgw-mailtor,exit=tor[,kind=routed|proxy-only][,max=16][,total=64][,allow=P+P]
--net-pool 10.252.0.0/16    # guest /30 leases (inside RFC1918, /16../28, no overlap with a host route)
--link-pool 10.251.0.0/16   # jail<->gateway veth /31s (same rules, disjoint from --net-pool)
--sysctl /usr/sbin/sysctl
```

`exit=` (required: `tor`, `openvpn` or `wireguard`) is what the gateway behind the uplink IS --
declared here, by root, never by the dispatcher. With the networked dispatcher (PR 5), a warm job
runs on the uplink only when its personality's exit matches; a mismatch runs cold. On a node with a
certificate, an `openvpn` / `wireguard` uplink needs the `credentials` grant for its warm jobs.

**Upgrading the jail helper:** every `--uplink` now declares what its gateway IS with
`exit=tor|openvpn|wireguard`. An `--uplink` without it is disabled (logged at ERROR, reported by
hello, `uplinks.json` and the PR 4 preflight's fc-net check); offline jails keep running and
dispatchers on that uplink run egress cold. Add `exit=` and restart the helper (this kills every
live microVM); with the networked dispatcher (PR 5), each dispatcher re-admits the uplink at the base
rebuild that restart forces, so no dispatcher restart is needed. Choose `exit=` from the gateway
container, never from the personalities' labels: a label that differs from it routes cold.

**Migrating from fc-netd:** fc-netd (0.1.46+g8089a91) uses `10.250.0.0/16` on host taps. Keep the
helper's `--net-pool` distinct while any fc-netd stack still runs (the default, `10.252.0.0/16`, is).
A pool that overlaps a host route refuses networked jails only while the overlap exists: the host
routes are re-checked at every networked spawn, so no helper restart is needed once those leases
are gone.

An uplink is a **gateway container's network namespace**, bound under `/run/netns` by the operator
(for example `ip netns attach bbgw-mailtor <gateway pid>`). The gateway image owns ALL policy (tor
TransPort, wg, an allowlist proxy) and must drop sibling-to-sibling forwarding
(`iifname "bbu*" oifname "bbu*" drop`) or, for `kind=proxy-only`, run with forwarding off. The
helper never writes the host's firewall, and writes no netfilter anywhere: for a networked restore
it creates, INSIDE the jail's own netns, a persistent `tap0` owned by the jail uid and a veth `up0`
whose peer `bbu<11 hex>` it moves into the gateway netns, with strict `rp_filter`, IPv6 disabled and
forwarding off until the dispatcher's `net_up` (accepted only after `seal`). In the gateway netns it
adds only the peer's /31 address, brings it up, and adds the route to that jail's /30.

- Before forwarding is turned on, every networked jail netns gets **blackhole routes** for both
  lease pools (the other jails), every `local` and `broadcast` route in any of the host's routing
  tables (`ip -4 route show table all type local|broadcast`: interface addresses, subnet broadcasts,
  lo prefixes, AnyIP routes, in table local, main or a numbered table; 127/8 is blackholed whole;
  a /0 such route in a numbered table -- TPROXY's, consulted only under an fwmark rule -- is skipped
  with a warning, while one in local, main or default refuses networked jails ("host treats every
  destination as local"), even behind a default route in main), read with the address list at helper start and RE-READ at
  every spawn and net_up, so a DHCP or late docker-bridge address is
  covered for jails that reach net_up after it appears; an unreadable list refuses only that
  spawn/net_up and clears on the next good read; the unit orders the helper after
  `network-online.target`), 169.254/16, Azure's WireServer 168.63.129.16, 127/8, 0/8, 100.64/10, 224/4,
  198.18/15, 240/4 and RFC1918: sibling,
  host and metadata isolation is the helper's guarantee, not the gateway image's. An uplink whose
  upstream is legitimately RFC1918 names EXACT prefixes with `allow=10.20.0.0/16+192.168.5.0/24`
  (an allow overlapping a host address, a `local` route or a broadcast route shorter than /32 is
  skipped, with an error
  naming it -- the host blackhole always wins; an allow that merely contains a host subnet
  broadcast stays routed, with that /32 blackholed; root config only; canonicalised; refused if it overlaps a lease pool in any way, or is not inside
  RFC1918); those are routed to its gateway. The pool and non-RFC1918 blackholes are never lifted.
- `max` is per dispatcher (one stack cannot starve another), `total` (default 4 x `max`) across all
  of them; hitting either fails the spawn with `exhausted` and logs an error naming the knob.
- The helper writes `<socket>.uplinks.json` (e.g. `helper.sock.uplinks.json`, root:<socket
  group> 0640) next to its socket -- named per socket, so helpers sharing a directory never touch
  each other's: the uplink names,
  netns names, kinds and caps, for a root `blastbox preflight` (PR 4; the helper never answers root).
- The uplink netns name must start with a letter (iproute2 reads an all-digit `netns` as a PID).
- The uplink netns is re-verified at every networked spawn (a network namespace owned by the initial
  user namespace; not the host's, the helper's, the calling dispatcher's or a jail's). The first
  time a gateway netns instance is used (by namespace ID: NS_GET_ID, else SO_NETNS_COOKIE; a
  kernel with neither, 5.10 LTS, offers no uplink and (PR 4) preflight fc-net WARNs; a probe with no
  definite answer at startup is `pending`: re-probed lazily by the helper, no uplink offered
  meanwhile; a running networked dispatcher (PR 5) re-decides at its next base rebuild -- restart it
  to re-decide now), its orphan peers are swept and its routes are
  checked against the pools: a route INSIDE a pool, or a kernel (connected, `proto kernel`) subnet
  overlapping one, is a conflict; supernets (OpenVPN `def1` 0.0.0.0/1 + 128.0.0.0/1, a pushed
  10.0.0.0/8, wg-quick's `10.0.0.0/8 dev wg0`, tun2socks' `0.0.0.0/1 dev tun0`) are not. An uplink
  marked unavailable is re-checked on the next networked spawn and recovers once its routes are
  fixed.
- Nothing about one uplink is fatal to the helper: a gateway that is not up, a conflicting route
  or a peer that will not go marks THAT uplink unavailable (hello reports `netns_id: null` and
  `error`; spawns and `net_up` on it are refused, naming it) and offline jails keep running. A
  host route conflicting with a pool disables networked jails the same way.
- Addresses are freed only after the jail's netns is gone AND its gateway-side peer is confirmed
  absent. At startup (and on first use of a gateway netns) the helper deletes `bbu*` peers a
  previous instance left there. One uplink netns belongs to one helper instance.
- Unjailed Firecracker (`BLASTBOX_FC_JAILER=off`) has no networked mode: networked FC requires this
  helper.
- `blastbox preflight` (`fc-net`) checks each uplink a personality names
  (`BLASTBOX_NETPOLICY_<NAME>='exit=...,fc_uplink=<uplink>'`, or `BLASTBOX_FC_NET_UPLINK`, ONE
  name). Run it TWICE: as the dispatcher uid it checks the helper's hello offers the uplinks; as
  root on the host (the helper never answers root) it reads the helper's `uplinks.json` and
  checks that the uplink's `/run/netns` entry is bound, a live process holds it, a `proxy-only`
  gateway does not forward, and no `bbu*` peer is orphaned. It also READS `iptables-save`,
  `ip6tables-save` and `nft list ruleset` and fails if the host firewall holds any blastbox FC object
  (`bbu<11 hex>`, fc-netd's `bfc<11 hex>` taps and `BFCN_`/`BFCI_`/`BFCF_`/`BBVM_` chains). Only the pool's `BLASTBOX_FC_NET_UPLINK` gates; personalities naming another uplink are reported as running cold. The `sandbox-confinement` profile check is a self-test of the per-jail profile TEMPLATE in the dispatcher's blastbox package; it does not read the installed helper's loaded profiles (AppArmor exposes them only compiled). `fc-jailer` WARNs on a networked pool whose helper lacks
  net/1 or does not offer its uplink ("the FC tier starts offline; egress runs cold"), as the
  dispatcher starts the tier offline; it FAILs an invalid `BLASTBOX_FC_NET_UPLINK` and a listed
  uplink the helper reports a definite error for (e.g. "host treats every destination as local").

Removal: `sudo systemctl disable --now blastbox-fc-jail-helper && sudo rm
/etc/systemd/system/blastbox-fc-jail-helper.service && sudo rm -r /usr/local/libexec/blastbox
/srv/blastbox-fc-jail` (the helper removes its network namespaces, `bbfcj-*`, and AppArmor profiles,
`blastbox-fc-jail-*`, as each jail goes; a crashed helper's leftovers are removed when it next starts).

### Confining firecracker and runsc processes

With jailing off, warm Firecracker slots share one scratch tree (`/tmp/blastbox-fc-slots`): the
base's `warm-*.mem` snapshot and, per slot, `outdisk.ext4`, `in/`, and the slot's `fc-api.sock` /
`vsock.sock`. A firecracker process that is not jailed and not confined by AppArmor, sharing a uid
with the others, can read another slot's input and output disks or drive another slot's VMM
through its API socket if it is compromised. That is what the jail helper (above, the default)
removes.

Preflight's `sandbox-confinement` check warns when a firecracker or runsc process is not confined
by AppArmor (its AppArmor label, `/proc/<pid>/attr/apparmor/current` or else an AppArmor-shaped
`attr/current`, is `unconfined`, or a profile in `(unconfined)` or `(complain)` mode; another LSM's
label means AppArmor confinement cannot be verified) or a firecracker was not started by the jailer (the jailer always passes
`--start-time-us`; a non-`/` root proves nothing, a container has one too). When it cannot read
those it reports `unknown (run as root)` and does not fail. A firecracker inside a docker
container shows the container's profile (e.g. `docker-default (enforce)`), which counts as
confined, but it is not jailed.

### Confinement tier

*Detection only in this release: nothing is enforced yet.* The confinement tier will put the
HOST-side sandbox processes (runsc's CLI, gofer and sentry; firecracker) into blastbox's own LSM
policy -- runsc ignores the OCI `apparmorProfile`/`selinuxLabel` and firecracker has no LSM hook.
Today blastbox reports what the host offers and which LSM each sandbox kind WOULD use:

```text
SELinux enforcing  >  AppArmor enabled  >  Landlock (firecracker only)  >  none
```

Three kinds: `cold` (runsc started by dockerd for the cold tier), `gvisor` (the warm tier's runsc)
and `firecracker`, the last two started by the dispatcher itself.

| Host | cold | gvisor (warm) | firecracker |
|---|---|---|---|
| Ubuntu / Debian (AppArmor) | apparmor | apparmor | apparmor |
| Rocky / RHEL 9 (SELinux enforcing) | selinux | selinux | selinux |
| Amazon Linux 2023 (SELinux **permissive** by default) | none | none | landlock |
| Alpine (Landlock only) | none | none | landlock |
| dispatcher in a container on an AppArmor host (no `/sys/kernel/security`, or under `docker-default`) | apparmor | none | landlock, if the kernel offers it |
| dispatcher in a container on an SELinux host (read-only or no selinuxfs) | selinux if visible, else none | none | landlock, if the kernel offers it |

Permissive SELinux only logs, so it never counts (`setenforce 1` and `SELINUX=enforcing` in
`/etc/selinux/config` to change that). Landlock cannot hold runsc, which mounts; for Firecracker
it is applied by a launch shim just before firecracker runs. For the kinds the dispatcher starts
itself, an LSM that is on but cannot be used from the dispatcher's context is reported with the
reason and does not count: no securityfs to load AppArmor policy through, a caller already
confined by another AppArmor profile (e.g. `docker-default`, which has no `change_profile`
rule), or a read-only selinuxfs. `cold` is judged on the host's state alone, because dockerd
(through a docker runtime wrapper) starts that runsc, not the dispatcher -- but only with the
default docker endpoint. Any other endpoint configuration counts as another daemon, and `cold`
as none, without resolving where it points: `DOCKER_HOST`, `DOCKER_TLS_VERIFY`/`DOCKER_TLS`, a
`DOCKER_CONTEXT` other than `default`, a `docker context use` choice in `config.json`, or a
`config.json` that cannot be read.

**With the Firecracker jail helper (the default)** firecracker is not started by the dispatcher:
the root helper confines each jailed VMM with its own per-jail AppArmor profile on the host
(see "Firecracker jail helper"), so the `firecracker` column above describes only the unjailed
path (`BLASTBOX_FC_JAILER=off`; jailed, no Landlock shim runs either). Jailed, the helper's
`hello` decides, whatever the dispatcher's own context. It is reported even with
`BLASTBOX_CONFINEMENT=off`: the helper loads its profiles regardless, it is the truth about the
host, and `off` only means "do not gate on it":

| Jail helper | firecracker |
|---|---|
| answers, per-jail AppArmor on | apparmor (also from a containerised dispatcher under `docker-default`) |
| answers, AppArmor off where it runs or `--apparmor off` | none (Landlock is never offered: the dispatcher does not launch the VMM) |
| unreachable (down, restarting, busy, timing out, a garbled reply) | none -- unknown until it answers; `require` fails closed (the runtime would defer the tier, then admit it unchecked) |
| refuses for good (this uid not allowed, protocol skew), or a `BLASTBOX_FC_JAILER` typo | none -- the runtime drops the tier |
| asked as root by preflight (it never answers uid 0) | none, unverified: `confinement` WARNs to re-run as the dispatcher uid instead of failing `require` |

The dispatcher asks the helper once at startup, and only when a firecracker tier is reachable
(also for a Detection an embedder passed in without asking it).
Preflight's `sandbox-confinement` check also flags a jailed VMM outside its
`blastbox-fc-jail-<id>` profile when the helper says it loads one; jailed VMMs live in the
host's pid namespace, so from a dispatcher container none are visible -- run it on the host.

`BLASTBOX_CONFINEMENT=auto|require|off` (default `auto`). `require` makes `blastbox dispatch`
refuse to start, and preflight FAIL, when a sandbox kind the dispatcher can run (including
`cold`, the fallback of a non-warm-only warm tier) has no usable LSM. Any other value is refused rather than read as `off`.

Preflight's `confinement` check prints the LSM stack, SELinux mode, AppArmor state and
`apparmor_parser` version, the Landlock ABI, the runsc release, and the jail helper's answer
(firecracker/jailer presence when unjailed);
`--json` carries the same as `facts`. (The runsc release shown is the warm tier's binary; the
cold tier's runsc is whatever dockerd has registered, see `docker-runsc-runtime`.) Usability is judged from the process that runs the check
(its AppArmor label, what it can see of `/sys`), so run preflight where the dispatcher runs:
inside its container, or under its unit's profile. A `require` miss is a WARN, not a FAIL, when
it comes only from tiers this dispatcher will not run: the no-pool preview (the dispatcher runs
cold only), or a cascade overflow tier that is itself unavailable (the dispatcher drops it at
startup). An available overflow tier is admitted, and then the dispatcher refuses to start. Two conditions it calls out:

- **apparmor_parser 4.0.1** (WARN): pairing `audit deny umount,` with another `audit deny`
  mount-class rule compiles to ALLOW mount (measured with kernel 6.8). This matters today, not
  only for the future tier: the shipped `deploy/apparmor/blastbox-sandbox` child profile has
  that pair (`audit deny mount,` + `audit deny umount,`).
- **runsc older than `release-20261012`** ships the Sentry inside the runsc binary, so AppArmor
  cannot give it a domain separate from the CLI and gofer ("single binary" in the report).

The dispatcher logs its detection at startup (`confinement (detection only, nothing
enforced): mode=..., cold=..., gvisor=..., firecracker=...`). Signed receipts do not carry it
yet. `blastbox.client.verify` accepts an optional receipt `confinement: {mode, available,
applied}` from this release on, so that the enforcement change can sign it. Verifiers older than
that refuse unknown receipt fields: upgrade every verifier before any dispatcher signs it.

## AppArmor and user namespaces

Ubuntu 24.04+ sets `kernel.apparmor_restrict_unprivileged_userns=1`. What that means per tier:

| Tier | Effect of the restriction |
|---|---|
| docker + runsc (rootful) | none: runsc runs as root and is exempt |
| gVisor warm (rootful) | none |
| Firecracker | none: no host user namespaces involved |
| runc + nsjail/bwrap inner sandbox | **blocks** them: load the scoped `deploy/apparmor/blastbox-{bwrap,nsjail}` profiles |
| rootless runsc | **blocks** it: load `deploy/apparmor/blastbox-runsc` |

Use the **scoped per-binary profiles** in [`deploy/apparmor/`](../deploy/apparmor/README.md). Do
**not** set `kernel.apparmor_restrict_unprivileged_userns=0`: that lowers a host-wide
attack-surface control for every process. Preflight's `userns` check warns only when the
environment actually configures something that needs a user namespace on a tier being checked
(cold docker workers running plain runc, forced by `BLASTBOX_WORKER_RUNTIME=runc` or the
`BLASTBOX_ALLOW_RUNC` fallback when runsc is not registered, with `BLASTBOX_SANDBOX` pinned to
`bwrap`/`nsjail`: the only case where an inner sandbox creates a user namespace on the host kernel
(inside a container the worker otherwise auto-selects the `container` backend, which does not); under runsc, gVisor's Sentry implements namespaces itself;
`BLASTBOX_GVISOR_ROOTLESS` is the `gvisor-rootless` check's concern), and passes when the scoped profiles
are visibly loaded (securityfs is root-only; run preflight as root to confirm). `max_user_namespaces=0`
or `unprivileged_userns_clone=0` switches user namespaces off outright: a FAIL only when something
configured needs one, otherwise a fine hardening choice (PASS). `BLASTBOX_GVISOR_USERNS_HOST_BASE`
needs one even though runsc runs as root: `max_user_namespaces` binds root too. That case is gated by
`gvisor-userns`, and the `userns` check's detail points there.

AppArmor itself should be **enabled** (`/sys/module/apparmor/parameters/enabled` = `Y`): without it
docker-default is not applied to runsc/worker processes and the `blastbox-sandbox` child profile
cannot be attached (nsjail/bwrap then report `apparmor_missing`).

### The stock `bwrap-userns-restrict` profile

Newer Ubuntu AppArmor packages (24.04+, depending on the package version) ship
`/etc/apparmor.d/bwrap-userns-restrict`. It grants `/usr/bin/bwrap` a user namespace but runs
everything bwrap launches under a restricted child profile (`unpriv_bwrap`) that denies
capabilities inside the namespace. Consequences:

- Engines that run bwrap **on the host or under runc** (an engine's own bwrap sandbox, or
  blastbox's `bwrap` inner backend) can fail with permission errors inside the namespace, and its
  attachment to `/usr/bin/bwrap` overlaps with `blastbox-bwrap` / an engine's own bwrap profile.
  Two profiles attaching the same binary is ambiguous; keep one.
- Under **runsc** and **Firecracker** it is irrelevant: host profiles don't reach the guest, and
  engines there use their container mode anyway.

Disable it **only** on a dedicated blastbox host where bwrap-based engines run on the host/runc
tier and the scoped `blastbox-bwrap` (or the engine's own) profile replaces it. On a shared
desktop/server whose other bwrap users (Flatpak, etc.) rely on it, leave it and move those engines
under runsc/Firecracker instead. To disable persistently:

```sh
sudo ln -s /etc/apparmor.d/bwrap-userns-restrict /etc/apparmor.d/disable/
sudo apparmor_parser -R /etc/apparmor.d/bwrap-userns-restrict   # unload now
sudo grep -E '^(bwrap|unpriv_bwrap) ' /sys/kernel/security/apparmor/profiles   # expect nothing
```

The symlink keeps it from loading at boot or on a policy reload; `-R` removes the loaded copy.
Preflight reports `PASS` when it is absent or disabled-and-unloaded, or active on a host where
nothing runs host bwrap; it reports `WARN` when it is active and cold docker workers run plain runc
with `BLASTBOX_SANDBOX=bwrap`, or disabled but still
loaded. The profile attaches to bwrap only, so nsjail and rootless runsc don't trigger it. Reverse with `sudo rm /etc/apparmor.d/disable/bwrap-userns-restrict &&
sudo apparmor_parser -r /etc/apparmor.d/bwrap-userns-restrict`.

## Clock and aged warm checkpoints

Keep the host clock NTP-synchronised (`timedatectl` reports `NTPSynchronized=yes`, or chrony's
`Leap status : Normal`). Warm restores replay a guest whose clocks were frozen at checkpoint time,
so wall-clock steps and checkpoint age both matter.

The incident: warm RedTusk on toolz2 worked the day its checkpoint was built and failed every job
~24h later with nothing changed. gVisor/FC restore advances `CLOCK_MONOTONIC` by the time spent
checkpointed; the worker's idle deadline was computed before the checkpoint, so a checkpoint older
than the 24h idle timeout timed out on its first poll and exited without processing the job
(empty output, `metadata.json not found`). The worker now detects the jump and restarts its idle
countdown, and `BLASTBOX_SNAPSHOT_MAX_AGE_S` (default 6h) refreshes warm bases before they age.

- Do **not** set `BLASTBOX_SNAPSHOT_MAX_AGE_S=0` (preflight warns): it disables refresh. Keep it
  under 12h: a base keeps serving while its refresh fails until 2x max-age, so 12h or more lets it
  reach the ~24h restore clock-jump edge (preflight warns).
- After upgrading blastbox, a host clock fix, or any long outage, **rebuild warm snapshots**
  (restart the warm sidecar so it re-checkpoints) rather than serving the old base.

## CPU features

Preflight reads `/proc/cpuinfo` and warns on flags with operational consequences:

- **`avx512vbmi`** (Ice Lake and later, Zen 4 and later): JVM engines (RedTusk/Tika and any other
  Java engine) must run with `-XX:-UseBASE64Intrinsics` (the Java4Shell mitigation,
  CVE-2026-114938). Set it in the engine image or its `JAVA_TOOL_OPTIONS`, on every tier the engine
  runs on: Firecracker guests and gVisor sandboxes see the host CPU's features unless masked.
- CPU features also bind warm snapshots to hardware: a CRaC checkpoint must be pinned to what the
  restore environment exposes (`blastbox.host.runtime.cpu_probe` asks the FC guest;
  `BLASTBOX_GVISOR_CPUFEATURES` for gVisor). Moving a snapshot to a different CPU generation means
  rebuilding it.

## Disk and scratch

- Keep blastbox state **off `/tmp`** (and `/var/tmp`): `systemd-tmpfiles` ages it out, tmpfs caps
  it at a fraction of RAM, and a reboot loses sealed results that may be the only copy. Preflight
  warns when `BLASTBOX_JOB_ROOT` (default `/var/lib/blastbox/jobs`), `BLASTBOX_SNAPSHOT_MEM_DIR` or
  `BLASTBOX_GVISOR_ROOT` sits under them, and when the job root is missing or not writable by the
  user preflight runs as (run it as the dispatcher user).
- The Firecracker slot scratch is hard-wired to `/tmp/blastbox-fc-slots` (no knob today): slot
  disks, sockets, and the warm base unless `BLASTBOX_SNAPSHOT_MEM_DIR` moves it. Preflight's
  `fc-scratch` check warns when the mount holding `/tmp/blastbox-fc-slots` is a tmpfs; since there is no knob,
  `--ack fc-scratch` once the RAM budget is understood.
- `BLASTBOX_JOB_ROOT` (dispatcher) and `BLASTBOX_GVISOR_ROOT` (warm gVisor tier) are read
  unstripped: set-but-empty means the process's working directory. Preflight warns on an empty or
  padded value.
- Without `--tier`, a local tier that a cascade lists only as an **overflow** member is skipped by the dispatcher
  when its startup gate fails, so those FAILs (`kvm` when `/dev/kvm` is missing, `firecracker`,
  `fc-guest`, `runsc`, `gvisor-rootless`, `gvisor-userns`) are reported as WARNs saying so. A non-rw `/dev/kvm` or a
  missing gVisor rootfs is not a startup gate: a warm overflow tier is admitted but its base never
  builds, so the cascade runs without it (WARN); a cold Firecracker overflow tier really spawns
  there and every spawn fails (FAIL). A Firecracker overflow tier whose jail helper cannot be
  *asked* (`fc-jailer`: unreachable, timing out, busy, reset, an internal error, a garbled reply
  or at its client cap) is not skipped either:
  the dispatcher defers it and retries it while running, admitting it once the helper answers, so
  the WARN says that, `require` still counts the tier, and a static/aws primary still refuses the
  style mix. A guest config `FCConfig` refuses (a blank or unparsable `BLASTBOX_FC_*` knob) still
  drops it at startup: that is read before the helper is asked, and `fc-guest` names the knob. Its other problems (`fc-guest`)
  are met on the retry that reaches the helper, so they WARN that the tier is dropped then; so is
  a warm tier's `BLASTBOX_SNAPSHOT_MEM_*` under the jailer. A helper that answers no (this uid not allowed, protocol
  skew) drops it at startup. With `--tier <that tier>` its prerequisites gate as usual.
- `gvisor-rootfs` and `fc-guest` also apply the runtime's rootfs stamp check: a tree stamped for another release,
  architecture or runtime FAILs; an unstamped legacy tree is allowed.
- `BLASTBOX_JOB_ROOT` must be the same path for serve, dispatch and the worker mount, and must
  **not** be shared between a container dispatcher and a network-tier (aws/static) dispatcher
  (CONFIGURATION *Core*).
- A warm snapshot base is RAM-sized, and a refresh needs room for a second generation until the
  swap. Size `BLASTBOX_SNAPSHOT_MEM_DIR` (a dedicated tmpfs such as `/dev/shm/...` with
  `BLASTBOX_SNAPSHOT_MEM_TMPFS`, or fast local disk) for two bases per warm tier.
- Disk-free is exported on `/metrics` (`blastbox_host_disk_free_bytes`).

## AWS and static workers

A `remote` dispatcher host needs only the common checks (pool-runtime, confinement, clock, scratch; preflight
skips the AppArmor, userns and CPU-flag checks there) plus network reach to its
workers. Each static box or cloud worker is its own host: prepare it as a **docker + gVisor** host
(the worker image runs under runsc there) and run `blastbox preflight --tier docker` on it. AWS
tiers are fail-closed on credentials and entitlement; see CONFIGURATION *Runtime: AWS*.
