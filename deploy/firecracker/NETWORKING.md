# Networked warm Firecracker restores (net/1 uplinks)

Design: `docs/design/fc-network-through-jail.md`. Offline pools are unchanged: a pool is
networked only when `BLASTBOX_FC_NET_UPLINK` names an uplink, and only under the jail helper.

## The model

The root jail helper builds each networked restore's network **inside the jail's own network
namespace**: a persistent `tap0` owned by the jail uid (Firecracker attaches to it) and a veth
`up0` whose peer `bbu<11 hex>` sits in an **operator-declared uplink**, a gateway container's
netns bound under `/run/netns`. Each clone gets its own guest /30 lease and /31 link.

```text
guest eth0 <lease .2/30>  -> tap0 <lease .1/30>              [jail netns bbfcj-<id>]
  -> up0 <link b/31> == veth == bbu<h11> <link a/31>        [gateway netns of the uplink]
  -> the gateway's own policy (tor TransPort, wg, an allowlist proxy)
```

- **No netfilter anywhere, and never the host firewall.** Isolation is the private jail netns,
  strict `rp_filter` (a spoofed guest source dies on `tap0`), IPv6 disabled, and forwarding off
  until `net_up`. Policy lives in the gateway image, not in blastbox.
- **The helper blackholes, in every networked jail,** both lease pools (the other jails), the
  reserved ranges (link-local/metadata, Azure's WireServer 168.63.129.16, loopback, CGNAT,
  multicast, RFC1918 unless an uplink `allow=`s an exact prefix) and every `local` and
  `broadcast` route in any of the host's routing tables (interface addresses, subnet broadcasts,
  lo prefixes, AnyIP routes), re-read at every spawn and `net_up`. An `allow=` overlapping one of
  those host destinations is skipped; only a /32 broadcast inside an allow leaves it routed
  (docs/HOST-PREP.md).
- **Order per job:** `spawn(restore, net)` -> snapshot load (tap0 down) -> resume -> `seal` ->
  `net_up` -> the guest helper's acknowledged configuration (vsock 10002) -> GO. `net_up` is
  accepted only after `seal`, once per jail. Offline jobs on a networked pool never open it.
- **Generations are pinned** to the uplink their base booted with: a networked generation is
  never restored offline, an offline one never with a network, and changing
  `BLASTBOX_FC_NET_UPLINK` (or the admission, at a rebuild) rebuilds the base.
- **Unjailed Firecracker (`BLASTBOX_FC_JAILER=off`) has no networked mode.** With an uplink set it
  logs a warning, runs offline, and egress jobs take the existing cold/requeue path -- never a
  network nobody isolated.

## Gateway (operator)

Run the gateway as its own container and bind its netns, e.g.
`ip netns attach bbgw-mailtor <gateway pid>`. It must:

- route the jails' /30s back through the `bbu*` peers (the helper adds those routes) and apply
  its exit policy to everything that arrives on `bbu*`;
- drop sibling-to-sibling forwarding (`iifname "bbu*" oifname "bbu*" drop`), or -- for
  `kind=proxy-only` -- run with forwarding off and serve only its proxy;
- answer DNS itself (or redirect it) if the personality names resolvers.

The mail Tor/VPN exits that were host `TransPort` / host `wg0` (policy table 200) move into such
gateway containers. The jail helper only declares them:

```sh
--uplink mailtor=/run/netns/bbgw-mailtor,exit=tor,kind=routed,max=16
--net-pool 10.252.0.0/16 --link-pool 10.251.0.0/16
```

fc-netd (0.1.46+g8089a91) uses `10.250.0.0/16` on host taps: keep the helper's `--net-pool`
distinct while any fc-netd stack runs (the default `10.252.0.0/16` is). An overlap refuses
networked jails only while it exists -- the host routes are re-checked at every networked spawn,
so no helper restart is needed once those leases are gone.

## Dispatcher

```sh
BLASTBOX_FC_NET_UPLINK=mailtor                     # this pool's bases boot with the NIC
BLASTBOX_NETPOLICY_MAILTOR='exit=tor,fc_uplink=mailtor,dns=1.1.1.1'
BLASTBOX_POOL_WARM_SNAPSHOT=1
BLASTBOX_DISPATCH_WARM_ONLY=1
BLASTBOX_ENGINE_EMAIL_RENDER_NETPOLICY=mailtor
BLASTBOX_ENGINE_EMAIL_RENDER_ALLOWED_RUNTIMES=firecracker
```

A personality reaches a warm slot only when its `fc_uplink` is the pool's uplink, its exit is one
the guest helper speaks (`none, drop, tor, openvpn, wireguard`), it does not ask for inspection,
its exit is the one the root DECLARED for the uplink (`--uplink ...,exit=`: the gateway IS the
exit -- a label that differs routes cold, where netd honours it, and preflight `fc-net` names it
"routes cold: exit mismatch"; the declared exit travels with every networked spawn, so a helper
restarted with a re-declared exit is seen at the next spawn, old-exit slots are recycled
blame-free, and a slot whose gateway is not the exit a job was judged for is refused before
`net_up`), and it declares no destination filter: `egress_ports` / `block_internal` cannot be enforced on a
warm restore (the helper is policy-free), so such a personality runs **cold**, where netd enforces
them (and where the receipt attests them only with a netd new enough to report it installed
them before wiring -- see CONFIGURATION.md, "Minimum netd for attested filters"). A pool therefore needs a personality carrying `fc_uplink=<its uplink>`; preflight `fc-net`
WARNs when none routes warm, naming each that would not and why. When the helper lacks net/1 or
the uplink, the tier starts OFFLINE (an ERROR; preflight `fc-jailer` WARNs) and egress runs cold.
Admission is decided from the startup hello and RE-DECIDED at every base rebuild from a fresh
hello -- but only on a definite answer: a failed hello, or one whose identity is still pending,
keeps the current admission. So a helper restart -- which forces the rebuild -- that adds an
`exit=`, drops the uplink or (at a later rebuild) settles a pending identity takes effect without a
dispatcher restart. A slot with no NIC, or a NIC on another uplink, is never claimed for egress.
While `BLASTBOX_NET_CAPTURE` is on, every egress job runs **cold** (capture runs only on the
cold path; `pki node-status` says so and preflight `fc-net` WARNs).

A network setup failure before GO (no capable slot, the gateway netns replaced, `net_up`
refused) sends no input: the job is REQUEUED (deferred 5 s, 15 s, 45 s) and the slot recycled; a
4th such failure in the job's LIFETIME FAILs it ("network setup failed before GO") -- a good
configuration in between does not reset the count, on any store. A guest refusing a valid
configuration convicts the base at most once per job; nothing else (a timeout, the helper, the
gateway, operator config) does. Personalities the guest would refuse (policy name, exit,
resolvers -- one shared validator, whitespace-separated `dns=` as on the cold path) never route
warm. Egress jobs claim only IDLE slots whose guest helper answered, and never wait on a busy one;
a slot whose probe was unknown or failed is re-probed on later maintenance passes and recycled
after 3 definite failures (a timeout is unknown, never a failure). After 3 such recycles of one
base generation with no successful probe, that base is marked net-incapable: its slots stay and
serve offline jobs, egress goes cold, and one ERROR says so. The mark lifts on any successful
probe of its base, or when the base is pruned (no live slot of it and it is no longer the
current base); `blastbox_fc_net_base_marked_total` / `blastbox_fc_net_base_unmarked_total` count
both, so marked minus unmarked is the number of marks held. The pre-GO
count is stored on the job, so every dispatcher (and a restarted one) shares it. A `net_up`
refused because the gateway was replaced (`uplink_replaced`, which names the current generation:
the kernel namespace ID, never a recycled inode; a vanished veth counts too) recycles every slot
of another generation and does not spend the job's budget. Staleness is "differs from the current
gateway", so a gateway that comes back (A->B->A) is usable again. An egress claim is one atomic scan, never a wait. A per-uplink cap or an unavailable gateway at restore is
capacity, never counted against the base. A cascade forwards all of this to its FC tier. A warm
receipt signs a VPN exit (openvpn/wireguard) only when verified -- today it is omitted.

**Node grants:** a warm job's exit is the gateway behind the uplink -- a local container holding
the provider profile -- so on a node with a certificate (`BLASTBOX_NODE_CERT`) a job that WOULD
run warm on an uplink the root declared `exit=openvpn`/`wireguard` needs the `credentials` grant
in every egress mode. "Would run warm" is one static predicate (the pool's uplink survived
startup selection, its declared exit, `warm_refusal` empty), never a live slot, so the grants
gate and the warm branch cannot disagree. Everything else runs cold under the egress-mode rule
(a cold VPN job in global mode forwards over the overlay and needs no grant).

## Guest

The shipped `deploy/firecracker/init` starts `python3 -m blastbox.worker.fc_network` as root
from PID 1, before the engine's uid is dropped, on a private root-owned `/run` tmpfs with
`/etc/resolv.conf` bind-mounted from it (only when the installed blastbox has the module). It
accepts one configuration from the host (vsock CID 2 only) and never runs inside the seccomp'd
parser child. It is not started on a guest without a NIC (offline pools): no import and no
resident process. It needs `ip` (iproute2,
installed in every shipped guest image) and answers the host's readiness probe only when `ip`
is present, so a guest that could not apply a configuration is never opened. Rebuild the rootfs
to pick it up. Slot readiness does not depend on it: a slot whose guest helper does not answer still serves
offline jobs, and egress jobs never claim such a pool.

On a warm restore `Limits.net_egress` stays False (limits are built at guest start). An engine
learns that the host opened egress, and through which exit, from
`blastbox.worker.fc_network.trusted_network_state()` -- the root-owned marker the helper publishes
in `/run` once the configuration applied (`None` when absent; a marker that is not a root-owned
regular file in a root-owned, non-group/world-writable directory, or does not assert
`enforced`, raises) -- and must not fetch inside `select_sandbox()`. It is guest API: engines
(email-render's `network_state()`) import it on every capture.

## Verification

`blastbox preflight` (`fc-jailer`, `fc-net`, run as root on the host) checks the helper's offer,
each uplink's netns and gateway process, proxy-only forwarding, orphaned peers, and READS
`iptables-save` / `nft list ruleset` to prove no blastbox FC object is in the host firewall.

## Rollback

Unset `BLASTBOX_FC_NET_UPLINK` on every dispatcher on the uplink and restart them, then drop the
uplink from the helper (restarting the helper kills every live microVM). Dropping it first is
safe too: each dispatcher rebuilds an OFFLINE base after the helper restart, and a restarted one
starts offline (ERROR) until its env is unset. The helper deletes its `bbu*` peers as each jail
goes and sweeps leftovers when it starts. Nothing on the host firewall or routing tables is
touched in either direction.
