# Firecracker tap/overlay networking through the jail helper

Status: APPROVED (2026-11-23). Supersedes the data plane of the unmerged
`feat/warm-fc-overlay` lineage; keeps its lease, ordering and guest-helper semantics.

Decisions recorded on approval (answers to the open questions at the end):

```text
1. exits      mail Tor/VPN exits are re-homed into gateway containers; no host nft/iptables, no U1
2. unjailed   U3: networked FC requires the jail helper; unjailed hosts refuse networked FC clearly
3. addressing (b): per-lease guest addresses pushed by the guest helper; no netfilter anywhere
4. seal       net_up requires seal
5. forge      blastbox ships the registry allowlist-proxy gateway image
```

## Context

`feat/warm-fc-overlay` gives warm Firecracker restores a per-clone network:

- `53cfaef7`: `fc_netd` / `FcNetworkController` hands out isolated TAP leases (one /30 per
  clone, durable JSON ledger, peer-UID socket, policy chosen by name).
- `e28fd535`: snapshot NIC `mail0`, `network_overrides` on load, guest helper on vsock 10002
  (`fc-network/1`) that sets up eth0, DNS and the clock, and a dispatcher that sends GO only
  after the host has enforced the policy and the guest has acknowledged.
- `8089a918`: restart recovery. A lease is reaped when its bound process is confirmed dead,
  or when it was prepared, never bound and never activated, and is older than 30 s. When
  ownership is unclear, the address is kept.
- Five guest-clock/idle commits (`6a9348c0`, `cc39df64`, `16ecd5f4`, `a460d12d`, `6eeb4456`).

This lineage is deployed as `0.1.46+g8089a91` for the mail engines (email-convert, email-render,
ics-ics-baby, mail-fc-netd-controller) on toolz2 and toolz3.

Since then main has merged the FC jail helper (#212, on by default), confinement detection
(#213/#220) and the seccomp mount-API/chroot/fchroot denials (#216). Rebasing the lineage onto
that main hits two problems:

1. **It conflicts with the jail.** There are 6 conflicting hunks in `fc_snapshot_{backend,launcher,runtime}.py`.
   The conflict is about meaning as well as text. `_boot_base_jailed` and `_restore_in_jailed`
   have no tap or lease plumbing. The jail runs Firecracker in an EMPTY netns under a per-VM
   uid, and its AppArmor profile denies `/dev/net/tun`. A tap that fc-netd creates in the host
   netns, owned by one fixed dispatcher uid, cannot be opened from inside a jail. The tap is in
   the wrong netns, and its owner uid is not the jail's.
2. **It breaks the standing host-firewall rule.** `FcNetworkController` writes host-netns
   `iptables` (mangle/nat `PREROUTING`, `INPUT`/`FORWARD` jumps, per-lease chains), source
   policy routes and conntrack entries. Will's rule is that blastbox never touches the host
   firewall. Egress filtering belongs in netd, the personalities and docker isolated
   gateways (#225). Landing `53cfaef7` as written would put host-firewall code on main.

Binding constraints for this design:

- The helper API stays path-free, argv-free and env-free.
- A change to the helper's hello or AppArmor profile must also change `confinement.py` and
  the preflight checks `fc-jailer` and `sandbox-confinement`.
- toolz5, toolz3 and 3d0 run FC unjailed, and both modes must work.
- No host nft/iptables.
- The guest-clock code must not depend on anything #216 denies.

## Decision

### 1. Hand-off mechanism: the helper builds the network inside the jail netns it already owns

The three options compared:

| Option | Mechanism | Verdict |
|---|---|---|
| A | The client names an operator-declared **uplink**. The helper creates `tap0` inside the jail's own netns (owner = the jail uid it picked), plus a veth whose peer it moves into that uplink's gateway netns | **Recommended** |
| B | The dispatcher opens a tap and passes its fd over SCM_RIGHTS | Rejected. Firecracker has no API that takes a tap fd: `network-interfaces` and `network_overrides` take only `host_dev_name`. A tap the dispatcher opens lives in the dispatcher container's netns, and only a tap in the jail netns is reachable from inside the jail. The helper would have to trust an fd's netns provenance. |
| C | fc-netd runs in or enters the jail netns and builds the tap there | Rejected. fc-netd would need `CAP_SYS_ADMIN` for setns over every `/run/netns/*`, other jails included. That makes two root-equivalent daemons that must agree on which jail goes with which lease, with the dispatcher, the least trusted party, carrying the pairing between them. It also races the jailer exec, because the tap must exist before snapshot load. Its filtering would still be fc-netd's host iptables. |

Option A wins for these reasons:

- The jail netns is per-VM and private, so routing, isolation and NAT need **no netfilter at all**.
  They are done with addresses, routes and sysctls in namespaces blastbox owns, and nothing
  touches the host netns.
- Policy (Tor, VPN, allowlist proxy) lives in the **gateway netns**. This is the operator's
  gateway container, the same "isolated gateway, the proxy is the only reachable peer" pattern
  #225 set up for container workers.
- The root helper stays **policy-free**. It never sees a personality, a port, a DNS server or a
  route. It sees one uplink name drawn from its own root-owned config.
- Lease lifecycle collapses into jail lifecycle. Deleting the netns destroys `tap0` and the veth
  pair atomically, and the helper already tracks owners by pidfd and sweeps leftovers on
  restart.

Data plane for one networked jail. Every name is helper-chosen, and the client supplies no
address:

```text
guest eth0 <lease /30 .2>   (pushed post-restore by the guest helper, fc-network/1)
  -> tap0 <lease /30 .1>              [jail netns bbfcj-<id>]
  -> up0  <link /31 b>  == veth ==  bbu<h11> <link /31 a>   [gateway netns of the uplink]
     gateway netns: route <lease /30> via <link /31 b> dev bbu<h11>
  -> gateway's own policy (tor TransPort / wg / allowlist proxy), owned by the gateway image
```

Inside the jail netns everything is set before any interface exists, so every interface inherits it:

```text
net.ipv6.conf.{all,default}.disable_ipv6=1
net.ipv4.ip_forward=0 until net_up, then 1
net.ipv4.conf.{all,default,tap0,up0}.rp_filter=1   (strict: spoofed guest sources die on tap0)
net.ipv4.conf.all.send_redirects=0, accept_redirects=0, accept_local=0
route: <lease /30> dev tap0 (connected); default via <link /31 a> dev up0
```

The gateway has to tell clones apart. Restored clones share one snapshot, so a guest address
baked into it would be the same behind every veth. There are two ways out:

- (a) The jail netns does a 1:1 source NAT (guest to `up0`). That needs netfilter inside the
  jail netns, which is not the host firewall. Container workers already get leak-guard rules
  inside their own netns, so there is precedent. It would be a fixed ruleset that the helper renders.
- (b) The guest gets the per-lease pool address, as fc-netd does today. Then no netfilter is
  needed anywhere, but the guest helper must be told the address.

**Recommend (b)**: zero netfilter in the helper. The helper already returns the lease addressing
in the spawn reply, and the guest helper protocol (`fc-network/1`) already carries `guest_cidr`
and `gateway_ipv4`. This is the addressing shown in the diagram above. Sibling isolation
holds because each jail's only path is its own veth, and is enforced by the helper itself, not
left to the gateway image: before forwarding is turned on, every networked jail netns gets
blackhole routes for both lease pools (the other jails), link-local/metadata, loopback,
"this network", CGNAT, multicast and RFC1918 (no netfilter; an uplink may route exact RFC1918
prefixes to its gateway with the root-config `allow=`). The gateway image's static rule
(`iifname "bbu*" oifname "bbu*" drop`), or forwarding off for proxy-only gateways, is defence
in depth on top. (Added after the adversarial review; the first-use gateway sweep and route
check run outside the helper's global lock, serialised per uplink.)

Firecracker itself opens `/dev/net/tun` with `TUNSETIFF` as the jail uid. The tap is
persistent and owned by that uid and gid, so this needs no capability. Firecracker opens no
socket for it, so the profile keeps `deny network inet/inet6/netlink/packet`. The host
`host_dev_name` is always `tap0`, so `network_overrides` is unnecessary when jailed: a base
booted with `tap0` restores onto `tap0`. The override is kept for the unjailed path.

### 2. Helper API delta (additive; protocol stays 1)

The dispatcher's `JailClient.hello` requires `protocol == PROTOCOL_VERSION`, and the five stacks
on a host share one helper. Bumping the protocol would make every not-yet-upgraded dispatcher
(ClippyShot on toolz2) drop its FC tier with `decided=True`. The delta is therefore
feature-flagged:

- **hello** gains `"features": ["net/1"]`, `"identity": "nsid"|"cookie"|"inode"|"pending"` and
  `"uplinks": {"<name>": {"exit": "tor"|"openvpn"|"wireguard"|"", "kind": "routed"|"proxy-only",
  "netns_ino": <int>, "netns_id": <int>[, "error": <str>]}}` (`exit` is what the root declared
  the gateway IS, "" when undeclared; `netns_ino` is the nsfs inode, `netns_id` the gateway's
  generation: its NS_GET_ID or netns cookie; both null, with an `error`, for an unavailable
  uplink). Old clients ignore both keys. A new client that sees no `net/1` treats networked FC as unavailable on that host
  and keeps offline FC as it is.
- **spawn** gains an OPTIONAL key `net`. When the key is absent the request is byte-identical to
  today's (empty netns, tun denied). The validator learns "optional key, absent means null",
  because every other key keeps the exact-keys rule. A new client sends `net` only when hello
  advertised `net/1`, because an old helper would refuse the unknown key with `ProtocolError`.
  The reply gains
  `"net": {"guest_cidr", "gateway_ipv4", "mac", "uplink", "uplink_addr", "uplink_gen",
  "uplink_exit"}` (`uplink_gen`/`uplink_exit`: the gateway generation and its declared exit this
  jail was spawned against). Everything in it is output.
- **net_up** `{jail}` is a new op with no other fields. It sets `ip_forward=1` and brings `tap0`
  and `up0` up, and returns
  `{"uplink", "exit", "netns_id", "uplink_addr", "state_digest"}` as evidence for the Safety
  Label (`netns_id` is the same generation hello reports; `exit` the root-declared exit). A
  refusal carries `error` and, for `uplink_replaced`, the current generation. The reply also carries the receipt's `net_up` evidence (M9):
  `blackholes_sha256` (sha256 of `canonical(sorted(set(prefixes)))` over every prefix
  blackholed in the jail's netns, spawn's and net_up's) and `allow` (the allow routes this
  net_up actually added, ascending). The dispatcher signs `net_up: {uplink, gen = netns_id,
  blackholes_sha256, allow}` beside the posture; an older helper's reply lacks the two new keys
  and its receipts omit `net_up` (see CONFIGURATION.md, execution receipts).
- **status** gains `"net": null | {"uplink", "up": bool}`.

Validation rules, all checked before any privileged step:

```text
net: absent | null | str matching ^[a-z][a-z0-9-]{0,15}$ AND a key of the helper's --uplink config
net with mode=boot     allowed (base snapshot must contain the NIC); net_up on a boot jail REFUSED
net with mode=restore  must equal the gen's recorded net-capability (gen.net set at publish);
                       a NIC gen restored offline or an offline gen restored with net -> bad_request
net_up                 jail owned by caller, alive, SEALED (seal passed), has net, not already up
per-uplink cap         --uplink NAME=...,max=N,total=N (max default 16); pool exhaustion -> "exhausted"
uplink netns           re-verified at every spawn: nsfs inode, type CLONE_NEWNET, != host netns,
                       != helper's own, != any jail netns, owning userns == init userns; its
                       generation is the namespace ID by the method chosen at startup (NS_GET_ID,
                       else SO_NETNS_COOKIE); a failed ID read is uplink_unavailable, and a host
                       with neither (5.10 LTS) offers no uplink: networked warm off, egress cold
```

Helper configuration is root-owned CLI, so the operator supplies it and no client does:

```text
--uplink NAME=/run/netns/<name>,exit=tor|openvpn|wireguard[,kind=proxy-only|routed][,max=N]
                             (repeatable; exit = what the gateway IS, root-declared)
--net-pool 10.252.0.0/16    (guest /30 leases; private /16-/28; must not overlap any host route;
                             fc-netd's 10.250.0.0/16 is avoided while fc-netd stacks run)
--link-pool 10.251.0.0/16   (veth /31s; same rules; disjoint from --net-pool)
```

**Attack surface: what a compromised dispatcher can make the root helper do.**

| Lever | Outcome | Bound |
|---|---|---|
| Choose any configured uplink for its own jails | Routes its own VMs through an operator-approved gateway | Equivalent to today: the dispatcher already chooses the netpolicy per job. It cannot name an unconfigured netns, a host interface, an address, a route or a command. |
| Spawn many networked jails | Exhausts the pool or veths | `max_jails`, `max_jails_per_owner`, `--uplink NAME=...,max=N,total=N`. Failure is `exhausted`, and nothing is left half-built. |
| net_up early | Network before the guest is configured | Refused until `seal` passes. The gateway's standing policy is the enforcement, so the earliest possible egress is still policed. |
| Pair jail A's network with jail B | n/a | There is no lease id to cross-wire. The network is a property of the jail and is created in the same op. |
| Point the helper at the dispatcher's container netns | Guest reaches ingress/PG/redis | The helper accepts no netns from the client, only a name from config whose inode is re-checked. |
| Hostile guest (not the dispatcher) | Spoofs, IPv6, ARP games, host services | Strict rp_filter, disable_ipv6, no listeners in the jail netns. AppArmor still denies inet for the VMM. Proxy-only gateways run with forwarding off. |

What the helper gains, which is new root surface: `ip -n <ns>` for `tuntap`/`link`/`addr`/`route`,
and `sysctl -w` inside the jail netns through `ip netns exec`. Both binaries are checked with the
existing `_check_root_owned_exec`. Every argv is built from helper constants, the validated
jail id, the helper-allocated addresses and the configured uplink path. The helper takes on no
nft and no iptables. It stays stdlib-only and a single file.

AppArmor: `render_profile(..., net=True)` swaps `deny /dev/net/tun rw` for `/dev/net/tun rw`, and
nothing else changes. The profile name stays `blastbox-fc-jail-<id>`. The jailer bounding set does
not change, because the helper does the plumbing as root before exec and the jailer never touches
the network.

### 3. Lease lifecycle and crash recovery (8089a918 semantics, re-homed)

| fc-netd lineage | Jailed design |
|---|---|
| `prepare` reserves the ledger row before kernel objects exist | The `spawn` jail record is registered under `_lock` before `_start`, and the /30 and /31 are taken in the same critical section as the uid |
| `bind_process` (pid + starttime) | Implicit. The helper holds the VMM's pidfd. |
| `activate` (policy rules, then tap up, single attempt) | `net_up` (forwarding on, links up, single attempt, refused once tried) |
| `release`: isolate first, keep the reservation if the process is alive | `destroy` and the owner-death reaper set `ip_forward=0` and take the links down first, then kill. The addresses are freed **only after** the pidfd reports exit, the netns is gone, AND the gateway-side `bbu<h11>` is confirmed absent (veth teardown finishes asynchronously in the kernel's cleanup_net) |
| Never-bound preparation older than 30 s is reaped | There is no equivalent state. Spawn is atomic: on failure, the `spawn_failed` path destroys the netns. A spawned jail that is never `net_up` is already isolated and dies with its owner. |
| Ambiguous ownership or failed cleanup keeps the address | Failed cleanup marks the jail `doomed` (the existing retry loop, `_DOOMED_LOG_EVERY`), and the jail keeps its /30 until cleanup is confirmed |
| Controller restart re-isolates surviving leases | `cleanup_leftovers` already deletes `bbfcj-*` and the jail trees. It gains a sweep that deletes `bbu*` orphans in every configured uplink netns **before** the listener opens. A failed sweep marks THAT uplink unavailable (offline jails unaffected) and it is re-prepared at its next networked spawn. |

On the dispatcher side, `_Handle.kill()` and the stranded-process ledger stay as they are. The
`network_client`/`network_lease` fields become a `JailNet` value from the spawn reply on the
jailed path, and stay `FcNetworkLease` on the unjailed path.

The ordering is unchanged from e28fd535:

```text
spawn(restore, net)
  -> load snapshot (tap0 down)
  -> resume
  -> seal
  -> net_up
  -> configure_guest_network (vsock 10002 ack)
  -> GO
```

### 4. Unjailed path (`BLASTBOX_FC_JAILER=off`: toolz3, toolz5, 3d0)

An unjailed Firecracker runs in the dispatcher's netns and opens the tap by name there, so the
tap must live in that netns. There are three choices:

- **U1. Keep fc-netd as deployed.** This puts host iptables on main and breaks the rule, so it
  needs Will's explicit exemption.
- **U2. Port fc-netd to the same model without netfilter.** The tap stays in the host netns and is
  enslaved to a per-lease **VRF** together with a veth whose peer goes into the uplink's gateway
  netns. VRF routing replaces source policy routes. `tcp_l3mdev_accept=0` and
  `udp_l3mdev_accept=0` keep unbound host sockets from accepting traffic that arrives on the VRF.
  rp_filter and disable_ipv6 are set on the tap. fc-netd needs `CAP_SYS_ADMIN` (`ip -n` into the
  gateway netns) plus a writable `/proc/sys/net`. Open problems: `raw_l3mdev_accept` defaults to 1,
  so host raw sockets would see VRF traffic, and none of this has been measured. It needs a spike.
- **U3. Networked FC requires the helper.** Unjailed hosts stay offline-FC only.

**Recommendation: U3 on main, with U2 as a spike PR if Will wants unjailed networked FC.**
toolz3 mail then has two possible paths:

- It stays on `0.1.46+g8089a91` until the helper is installed there. toolz3 has sudo; 3d0 does not.
- It moves to a #212 release with `BLASTBOX_FC_JAILER=off` and offline-only mail engines, if a
  network-free mail engine is acceptable in the meantime.

Under U3, "both modes must work" means:

- Unjailed offline FC is unchanged.
- Unjailed networked FC **refuses clearly**: `supports_net_policy()` returns False, the job falls
  back to cold or the requeue path, and preflight reports `fc-net` as WARN with the reason.
- It never falls back silently to direct egress.

The fc-netd ledger code stays on its branch and is not landed.

### 5. Confinement and preflight

- **`confinement.py`**:
  - `_fc_jail` reads `features` and `uplinks` from hello.
  - `HostLsm.fc_jail` gains `net: bool`.
  - As shipped: the tun-allowing profile is judged by the template self-test (below), not by a
    per-jail `status.net` matcher (none was built); the net/1 advice for unjailed hosts lives in
    preflight `fc-net` ("needs the jail helper with net/1"), not in `would_use`/`blockers_for`.
- **Preflight `fc-jailer`**: PASS output lists the features and uplinks. A pool configured for
  networked FC (`BLASTBOX_FC_NET_UPLINK` set) WARNs if hello lacks `net/1` or does not list that
  uplink -- the dispatcher then starts the FC tier offline and egress runs cold (AG3) -- and FAILs
  an invalid uplink list or a listed uplink with a definite helper error.
- **Preflight `sandbox-confinement`**: judges both profile variants. The tun-allowing variant
  must still contain every `deny network *`, `deny capability` and `deny mount` line, and a test
  diffs the two rendered profiles, asserting that the only difference is the tun line.
- **New preflight `fc-net`**, per configured uplink:
  - The netns exists, its inode matches hello, and it has a live process.
  - The `ip_forward` value matches the declared kind (proxy-only means 0).
  - There are no `bbu*` orphans.
  - A regression guard for Will's rule: `iptables-save` and `nft list ruleset` in the **host**
    netns contain no `BFC`/`bfc`/`bbu` objects. The check reads these and never writes them.
- **Guest-clock against #216.** The clock code calls `clock_settime(CLOCK_REALTIME)` in two places:
  `sync_clock.py` (a one-shot service that runs as root and is started by guest PID 1) and
  `fc_warm._set_host_clock` (the guest agent). The guest helper `fc_network.py` also calls it.
  It uses AF_UNIX SEQPACKET with bind/chown/chmod. It uses nothing #216 added: no new mount API,
  no chroot, no fchroot. Note that `clock_settime`/`settimeofday` **are** on the pre-existing
  `DENY_ERRNO1` list. This is safe only because all three callers run outside `select_sandbox()`,
  which wraps the parser child alone. PR 2 adds a test that pins this: the clock sync and
  `fc_network.configure` must never run inside the bwrap/nsjail child, and an in-sandbox
  `clock_settime` returns EPERM. The `/tmp/blastbox-clock.sock` path sits on init's fresh tmpfs
  and is unlinked after first use, which is acceptable. A follow-up nit is to move it to
  `/run/blastbox` to match the "no /tmp" engine invariant.

### 6. What the Loadout forge needs from this (no forge design here)

- **BUILD VM**: `net="registry"` uplink, `kind=proxy-only`. The gateway is a logged allowlist
  proxy (package registries only) with forwarding off. The guest gets `HTTP(S)_PROXY=<uplink .1>:3128`
  through the guest helper. A new `BLASTBOX_NETPOLICY_REGISTRY='exit=httpproxy,fc_uplink=registry,...'`
  personality maps the dispatcher's policy name to the helper uplink. In Loadout's vocabulary
  this is network profile `monitored-proxy`.
  **Not served warm in this series:** `personality_ok` refuses `exit=httpproxy` (the guest helper
  speaks `none, drop, tor, openvpn, wireguard`), so such a BUILD personality runs cold until a
  follow-up teaches the guest helper the proxy exit.
- **RUN VM**: `net` absent. This is exactly today's offline jail.
- **Per-draft rootfs**: already possible through `asset(kind=rootfs, fd)`, then boot, publish and
  gen. Forge-scale needs:
  - per-owner gen/asset limits that are configurable, not hard-coded;
  - a gen's `net` capability recorded and exposed, so a BUILD gen can never be restored as a RUN
    VM with the sample (the spawn rule in section 2 enforces this);
  - a `uplink_addr` that joins proxy log lines to job ids.
- The **Safety Label** inputs are `net_up` evidence: uplink, gateway netns ID, a digest of the
  gateway config the operator declared, and the proxy log reference.

### 7. PR breakdown (stacked, each green on its own: ruff, mypy, pytest)

1. **`fix(fc): guest clock sync before input + idle listening`**: the 5 clock/idle commits
   rebased onto main without the tap bits in `firecracker.py`. This is the content of
   `fix/snapshot-idle-retirement`. It has no network dependency and lands first.
2. **`test(sandbox): pin clock/network guest calls outside the seccomp child`**: the #216
   guard described in section 5.
3. **`feat(fc-jail): net/1 uplinks in the helper`**:
   - hello features and uplinks, the optional `spawn.net`, `net_up`, `status.net`;
   - the `--uplink`/`--net-pool` config, the allocator, the netns sweep and the profile variant;
   - unit tests with injected `_run` (exact argv, refusal matrix for every validation rule,
     old-client spawn without `net` still accepted, new client against an old helper not sending
     `net`), plus a root-gated integration test that creates a real netns pair and checks
     rp_filter, disable_ipv6 and teardown.
4. **`feat(confinement,preflight): judge networked jails`**: the section 5 changes, plus the
   host-ruleset guard.
5. **`feat(fc): networked warm restores through the jail`**:
   - port of e28fd535's runtime, pool and dispatch parts, with `api_boot_sequence(network_tap="tap0")`
     on the jailed path;
   - `_boot_base_jailed`/`_restore_in_jailed` pass `net`, `net_up` before the guest config, and
     gen `net` pinning;
   - guest helper `worker/fc_network.py` and `deploy/firecracker/Dockerfile.netd` dropped;
   - `NETWORKING.md` rewritten for uplinks;
   - `supports_net_policy()` is False when unjailed (U3).
6. **(optional) `spike(fc-netd): VRF data plane for unjailed hosts`**: only if Will picks U2.

### 8. Test plan

- **Unit, per PR**:
  - the PR 3 refusal matrix;
  - a property-style check that no helper argv element derives from request data other than
    the jail id and the uplink name;
  - lifecycle fault injection at every `ip`/`sysctl` step, asserting that no address is freed
    before the pidfd exits, the netns is gone and the peer is absent;
  - mixed-version matrix: old/new client × old/new helper;
  - the dispatcher-side tests ported from `test_dispatch_warm.py` and `test_fc_snapshot_runtime.py`
    in e28fd535.
- **Real kernel, unprivileged (shipped):** `test_a_real_netns_pair_isolates_the_guest_after_net_up`
  runs the helper's own plumb + net_up argvs in a bwrap user+net namespace (or as root) and
  checks every must-drop destination, the positive control and `ip_forward`. The e28fd535 probe
  scripts below were NOT ported; that test covers their routing checks, and the packet-level
  ones stay with the toolz2 root run.
- **toolz2 helper integration (root, dev box)**:
  - Run `fc_network_smoke.py` and `fc_network_packet_probe.py`, ported to the jail.
  - Two coexisting restored clones, then spoofed source, IPv6, non-TCP and sibling-to-sibling
    probes. All must drop.
  - Kill the helper mid-run and restart it. Check for no leftover `bbfcj-*`, no `bbu*`, no
    reused /30 while the old VMM is alive, and an unchanged host `iptables-save` and
    `nft list ruleset` (diff taken before and after).
- **toolz2 live mail-engine test before any release (deploy allowed)**:
  - Build blastbox from the PR 5 head and deploy the mail stack (email-render, email-convert,
    ics-ics-baby) with `BLASTBOX_FC_JAILER=on`.
  - Add a `mailtor` uplink: tor gateway container netns at `/run/netns/bbgw-mailtor`.
  - Run `scripts/fc_network_dispatch_smoke.py` (8089a918's, ported to the jailed path:
    `fc_net_uplink`, `BLASTBOX_FC_JAILER=on`) through the real dispatcher, and confirm `eth0`
    exists at `/init` time on the networked base (AM3).
  - Render a controlled external-image email. Verify the exit IP via Tor, the PNG hash, and
    the Safety Label evidence.
  - Stop the tor gateway and confirm the job fails closed, with no direct, DNS or IPv6 egress.
  - Repeat with an aged (>24 h) snapshot to check the clock and TLS.
  - ClippyShot on the same helper must stay green throughout, with protocol 1 and no `net`.
  - Record the image and rootfs ids, plus rollback (unset the uplink and restore the
    `0.1.46+g8089a91` stack).
- **toolz3 (ask first)**: an unjailed offline-FC regression on the new release with
  `BLASTBOX_FC_JAILER=off`, and confirmation that networked jobs refuse cleanly (U3).

## Consequences

- No host-netns firewall objects are created on either path. Policy moves into gateway
  containers, so the mail Tor/VPN exits must be re-homed into gateway netns. Today they are the
  host Tor `TransPort` and a host `wg0` with policy table 200. That re-homing is new operator work.
- The root helper grows by roughly 300 lines (`ip`/`sysctl` in namespaces it creates). That is
  more surface than today, but it takes no policy, path, argv or env input.
- The fc-netd daemon, its JSON ledger and its host iptables are retired from the jailed path.
  Its recovery semantics survive as jail lifecycle rules.
- Offline FC and every non-upgraded dispatcher behave exactly as they do now.

## Decisions after the multi-model review (marla round 1)

```text
D1 host addresses   blackholed too: every `local` and `broadcast` route in ANY of the host's
                    routing tables (interface addresses, subnet broadcasts, lo prefixes, AnyIP;
                    an allow overlapping one is skipped, only a /32 broadcast inside an allow
                    leaves it routed), plus 168.63.129.16, re-read at every networked spawn and
                    net_up -- DQ2; a failed read refuses only that op. A /0 such route in table
                    local, main or default refuses EVERY networked jail ("host treats every
                    destination as local"; a /0 in a numbered table, TPROXY, is skipped with a
                    warning). Plus 198.18.0.0/15 and 240.0.0.0/4, next to the pools,
                    link-local, loopback, 0/8, CGNAT, multicast and RFC1918; the host routes
                    are re-checked against the pools at every networked spawn the same way
D2 NIC rate limit   NOT in this series -- follow-up: a per-guest Firecracker rx/tx token bucket
                    (FC API, no host netfilter), default per uplink, so one hostile clone cannot
                    starve its siblings on a shared gateway
D3 clock skew       warm jobs stay FAIL-CLOSED when the restore's clock is skewed and the image
                    has no root clock service (silent skew is the RedTusk outage class); the
                    rootfs stamp records "clock-sync" and preflight fc-guest FAILs a warm image
                    whose service file or /init is absent, PASSes one whose /init is a known
                    blastbox init (sha256 in KNOWN_CLOCK_INITS), and WARNs otherwise. Decided
                    (marla full3, delegated): fail-closed; the clock service (sync_clock.py,
                    started by the shipped init) is an engine prerequisite for warm jobs
                    (deploy/firecracker/README.md)
D4 pre-GO failures  an egress slot whose network cannot be brought up before any input is sent
                    (incapable slot, net_up refused, bad resolver config) is released unhealthy
                    and the job requeued, deferred 5 s, 15 s, 45 s; the 4th such failure in the
                    job's LIFETIME FAILs it ("network setup failed before GO"), a good
                    configuration in between not resetting it. The count lives on the Job
                    (shared by every dispatcher); a node write can never lower it (the claim
                    route clamps it). A guest refusing a VALID configuration convicts the
                    base at most once per job; a replaced gateway (uplink_replaced) is stale
                    and spends no budget; nothing else is a worker fault (DQ1). claim() hands
                    egress jobs a network-capable slot
```

The design questions of marla round 2 were settled by its rulings (see the review ledger): DQ1
(the D4 bound above), DQ2 (host addresses re-read per spawn and net_up; an allow equal to a host
address never lifts it) and DQ3 (stamp detection: an image that cannot be judged is unknown and
WARNs; superseded in round 6 by judging /init only by its sha256 against KNOWN_CLOCK_INITS). The
later rounds' final rulings (gateway identity by namespace ID decided at startup, pending
re-probe) live in `docs/HOST-PREP.md`; base-mark pruning, destination-filtered
personalities running cold, admission re-decided at each base rebuild and capture-on egress
running cold are in `deploy/firecracker/NETWORKING.md`.

## Known pre-existing violation (outside this series)

Will's rule (blastbox never writes the host firewall) is not yet true repo-wide. `main` still
carries host iptables writers outside the Firecracker path: `host/egress.py` (BB-WG-* chains),
`host/netwire.py` and `host/netd.py` (cold-tier egress wiring). This series adds none and its
preflight guard (`fc-net`) looks only for Firecracker objects (`bbu*`, `BFC*`/`bfc*`, `BBVM_*`);
it does not see `ip rule` / table-200 policy routes either. Re-homing the cold-tier writers is a
separate decision for Will.

## Open questions for Will

1. Exits: may the mail Tor/VPN exits move into gateway containers (needed for the jailed path)?
   Or is U1, fc-netd host iptables, exempt from the no-host-firewall rule as a grandfathered
   deployment?
2. Unjailed networked FC: is U3 (networked FC needs the helper, so toolz3 installs it for mail)
   acceptable? Or does toolz3 need networked FC unjailed, which means U2 (VRF spike) or U1?
3. Addressing: is (b) acceptable, with no netfilter anywhere and per-lease guest addresses
   pushed by the guest helper? Or is (a), a fixed 1:1 SNAT inside the jail netns, preferred so
   the guest address is constant?
4. Should `net_up` require `seal`? It costs one round trip per restore.
5. Forge: is the registry allowlist proxy a blastbox-shipped gateway image, or does the operator
   supply it, as for tor and wg?
