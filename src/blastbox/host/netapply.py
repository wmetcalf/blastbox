"""Translate a resolved Personality into Docker ``--network`` argv fragments.

This module is the *application* side of the netpolicy layer: given a fully-resolved
:class:`~blastbox.host.netpolicy.Personality` (returned by ``resolve_net_policy``), return
the list of ``--network``-related flags to splice into the worker ``docker run`` argv.

Two kinds of exit reach the ``docker run`` argv:

* **Docker-native, self-contained** — no sidecar needed:
  * ``none`` / ``drop``  → ``["--network=none"]``   (no egress, default/safe)
  * ``direct``           → ``["--network", "bb-net0"]``
  * ``inetsim``          → ``["--network", "bb-fakenet"]``
* **Sidecar-wired** — ``socks`` / ``tor`` / ``httpproxy`` → the INTERNAL ``bb-socks`` bridge,
  ``openvpn`` / ``wireguard`` → the INTERNAL ``bb-vpn`` bridge (see ``_BRIDGE_NETWORKS``). An
  internal bridge has **no direct egress** on its own; ``blastbox-netd`` wires the real exit
  (a netns TUN + tun2socks, a host REDIRECT → tor, or a default route to the VPN/NAT gateway).
  This IS the fail-closed property: if netd never wires it, the worker sits on the internal
  bridge with **no route out** — the operator is never silently granted unexpected egress.

So ``--network=none`` is emitted only for ``none`` / ``drop`` (and an unrecognized driver, or
``inspect`` on a non-routable one); the sidecar drivers fail closed via "internal bridge, no
route", not by literally being downgraded to ``none``.

This module only names the networks in the argv; it never creates or inspects them.
``blastbox egress apply`` (:mod:`blastbox.host.egress`) creates ``bb-net0`` /
``bb-fakenet`` / ``bb-socks`` / ``bb-vpn`` and MAY RENUMBER them when their default
subnets collide with something already on the host — so do not hardcode their ranges
anywhere. ``bb-inspect`` is the exception: it is still operator-created.
"""
from __future__ import annotations

import ipaddress
import logging
import re

from blastbox.host.netpolicy import Personality


_log = logging.getLogger("blastbox.host.netapply")

# Maps exit_driver → docker network name for bridge-attached exits.
# ``none`` and ``drop`` are handled directly (no bridge needed).
#   direct  → bb-net0    (egress bridge)
#   inetsim → bb-fakenet (internal; FakeNet-NG sidecar answers everything)
#   socks   → bb-socks   (INTERNAL: no direct egress. netd wires a TUN + tun2socks → the SOCKS
#             proxy sidecar [dual-homed on bb-socks + an egress net], so the worker can ONLY
#             egress through the proxy — fail-closed. The internal bridge IS the fail-closed
#             property; if netd never wires it, the worker simply has no egress.)
_BRIDGE_NETWORKS: dict[str, str] = {
    "direct": "bb-net0",
    "inetsim": "bb-fakenet",
    # tor (CAPE transparent recipe): INTERNAL bridge; netd default-routes the worker at the host
    # gateway and the HOST REDIRECTs its TCP→tor TransPort / DNS→tor DNSPort (keyed on worker IP),
    # dropping everything else. Same fail-closed property as bb-socks — no host rules ⇒ no egress.
    "tor": "bb-socks",
    "socks": "bb-socks",
    # httpproxy: INTERNAL bridge; the worker's ONLY egress is the HTTP(S)_PROXY env the dispatcher
    # injects, pointing at a chaining proxy sidecar on this bridge (e.g. gost → BrightData). No netd
    # wiring + no resolv.conf needed — the proxy does CONNECT-by-hostname, so DNS happens at the
    # exit. Fail-closed: without the env (or for a non-proxy-aware engine) the worker has no egress.
    "httpproxy": "bb-socks",
    # IP-tunnel VPN exits (all-IP). INTERNAL bridge: no direct egress; netd points the worker's
    # default route at the VPN+NAT gateway sidecar on bb-vpn (an OpenVPN/WireGuard client). Same
    # fail-closed property as bb-socks — no gateway wiring ⇒ no egress.
    "openvpn": "bb-vpn",
    "wireguard": "bb-vpn",
}

# Valid operator-named bridge for an httpproxy personality (``bridge=``): strictly ``bb-`` prefixed.
BRIDGE_NAME_RE = re.compile(r"bb-[a-z0-9][a-z0-9-]{0,30}")

# Exit drivers that put the worker on a network where name resolution matters. ``none`` /
# ``drop`` never reach a resolver, so they are excluded. This is ALSO the set of drivers that can be
# transparently route-INSPECTED (the MITM gateway intercepts a routed L3 path): ``httpproxy`` is the
# one egress driver excluded — it is an app-level CONNECT proxy (env-injected), not a routed path, so
# it cannot be MITM'd by rerouting and inspect+httpproxy is unsupported (fails closed, see below).
_EGRESS_DRIVERS = frozenset({"direct", "inetsim", "tor", "socks", "wireguard", "openvpn"})

# Drivers whose egress is a SOCKS proxy that can't carry UDP DNS — DNS must go over TCP. NOT ``tor``:
# its DNS is REDIRECTed straight to tor's DNSPort (UDP), which refuses TCP, so use-vc would break it.
_SOCKS_DRIVERS = frozenset({"socks"})

# Drivers eligible for ``dns=`` resolv.conf injection. ``httpproxy`` is NOT a routed egress (so it's
# excluded from _EGRESS_DRIVERS for the bridge/inspect decisions), but the worker STILL has to
# resolve the proxy sidecar's hostname before it can CONNECT — and a runsc worker can't reach
# docker's 127.0.0.11 — so honor ``dns=`` for it too when the operator names the sidecar by host.
_RESOLV_DRIVERS = _EGRESS_DRIVERS | frozenset({"httpproxy"})

# The internal bridge an INSPECTED worker rides. When ``personality.inspect`` is set, the worker
# faces an sslproxy/MITM gateway sidecar here (which forges TLS certs, exports master keys for
# decrypt, then forwards to the real exit network). The worker never attaches the exit's own
# bridge — netd points its default route at the gateway. Operators pre-create ``bb-inspect``.
INSPECT_BRIDGE = "bb-inspect"


# Blastbox-managed bridge names an operator-named ``bridge=`` may never take: they carry direct
# egress / other tiers' wiring, so naming one would bypass the httpproxy-only-route property.
RESERVED_BRIDGES = frozenset(_BRIDGE_NETWORKS.values()) | frozenset(
    {INSPECT_BRIDGE, "bb-isolated", "bb-launcher"})


def inspect_routes_via_gateway(personality: Personality) -> bool:
    """True iff an inspected worker is route-wired to the MITM gateway (rides ``bb-inspect``).

    Only the route-wireable egress drivers (:data:`_EGRESS_DRIVERS`) can be transparently inspected.
    ``httpproxy`` (an app-level CONNECT proxy reached via injected ``HTTP(S)_PROXY`` env) is NOT a
    routed path, so it cannot be MITM'd by rerouting — ``inspect`` + ``httpproxy`` is unsupported and
    fails closed (no egress). The single source of truth for both the bridge decision
    (:func:`docker_network_args`) and the dispatcher's ``blastbox.net.wire=inspect`` label."""
    return personality.inspect and personality.exit_driver in _EGRESS_DRIVERS


def docker_network_args(personality: Personality) -> list[str]:
    """Return the ``--network`` fragment for a worker ``docker run`` argv.

    Always returns a non-empty list (fail-closed to ``["--network=none"]``).

    Parameters
    ----------
    personality:
        The fully-resolved :class:`~blastbox.host.netpolicy.Personality` for this job.
    """
    driver = personality.exit_driver

    # Fast path: no-network exits.
    if driver in ("none", "drop"):
        return ["--network=none"]

    # Inspect layer: an inspected egress worker rides the internal bb-inspect bridge facing the
    # MITM gateway, NOT the exit's own bridge (the gateway forwards to the real exit).
    if inspect_routes_via_gateway(personality):
        return ["--network", INSPECT_BRIDGE]

    # Inspect requested for an egress driver that CANNOT be route-inspected (httpproxy). Do NOT
    # silently degrade to a plain proxy (that would drop the inspection guarantee the operator
    # asked for) — fail closed + warn so the misconfiguration is visible.
    if personality.inspect and driver not in ("none", "drop"):
        _log.warning(
            "netpolicy: inspect is not supported for exit_driver %r (not a routed path); "
            "failing closed to --network=none",
            driver,
        )
        return ["--network=none"]

    # Optional dedicated bridge: ``bridge=`` is honored ONLY for httpproxy (the operator-created
    # INTERNAL bridge the proxy sidecar shares). Any other driver, or a name that isn't a strictly
    # ``bb-`` prefixed docker-safe name, fails closed (never ``host``/``bridge``/a path).
    if "bridge" in personality.config:
        named = personality.config["bridge"]
        if (driver != "httpproxy" or not BRIDGE_NAME_RE.fullmatch(named)
                or named in RESERVED_BRIDGES):
            _log.warning(
                "netpolicy: bridge=%r invalid or not allowed for exit_driver %r (httpproxy only, "
                "name must match %s); failing closed to --network=none",
                named[:80], driver, BRIDGE_NAME_RE.pattern,
            )
            return ["--network=none"]
        return ["--network", named]

    # Known bridge exits: directly supported.
    bridge = _BRIDGE_NETWORKS.get(driver)
    if bridge is not None:
        return ["--network", bridge]

    # Unsupported driver — fail-closed + warn so operators notice misconfiguration.
    _log.warning(
        "netpolicy: exit_driver %r not yet supported on the docker path; "
        "falling back to --network=none",
        driver,
    )
    return ["--network=none"]


def worker_resolv_conf(personality: Personality) -> str | None:
    """Return ``/etc/resolv.conf`` content to inject into an egress worker, or ``None`` to
    leave docker's generated resolv.conf untouched.

    Why this exists: on a docker *user-defined* bridge (``bb-net0`` / ``bb-fakenet``) docker
    pins the container's only nameserver to its embedded resolver ``127.0.0.11`` and forwards
    to the real upstream(s) internally. A gVisor (``runsc``) worker — the default cold runtime
    — cannot reach ``127.0.0.11`` through gVisor's netstack, so an egress worker gets L3/TCP
    connectivity but no DNS. Bind-mounting a resolv.conf that names a *real* resolver (docker
    honors an explicit ``/etc/resolv.conf`` bind-mount and does not overwrite it) restores name
    resolution under ``runsc`` and is a harmless no-op under ``runc``.

    The resolver is per-personality: a public resolver for ``direct``, the fakenet DNS sidecar
    for ``inetsim``, etc. Declared with ``dns=`` in the ``BLASTBOX_NETPOLICY_<NAME>`` entry
    (whitespace-separated for multiple — ``,`` is the decl's KV separator). With no ``dns=``
    set, return ``None`` so the operator keeps docker's default (opt-in, prior behavior).
    """
    if personality.exit_driver not in _RESOLV_DRIVERS:
        return None
    # Validate each dns= server is an IP literal (operator config, but a typo would otherwise write a
    # broken resolv.conf). Skip non-IP tokens; if none survive, leave docker's default untouched.
    servers = []
    from blastbox.host.netpolicy import dns_servers

    for tok in dns_servers(personality):
        try:
            servers.append(str(ipaddress.ip_address(tok)))
        except ValueError:
            _log.warning("netpolicy %r: ignoring non-IP dns= server %r", personality.name, tok)
    if not servers:
        return None
    body = "".join(f"nameserver {s}\n" for s in servers)
    # A SOCKS exit (tor included) usually can't carry UDP DNS (no UDP ASSOCIATE), so DNS tunneled
    # THROUGH the proxy must go over TCP (options use-vc). But when ``dns=`` points at a dedicated
    # UDP resolver reached DIRECTLY (not via the proxy) — e.g. tor's own DNSPort, which answers UDP
    # and REFUSES TCP — forcing use-vc breaks resolution. Operators opt out with ``dns_tcp=0``.
    if personality.exit_driver in _SOCKS_DRIVERS and \
            personality.config.get("dns_tcp", "1").strip().lower() not in ("0", "false", "no"):
        body += "options use-vc\n"
    return body
