"""Network-personality policy core — declare, default, gate, resolve.

A *personality* is a named egress chain. This module is PURE policy/config: it parses
operator-declared personalities, holds the per-engine default + per-job request, and resolves
the effective personality FAIL-CLOSED. It applies no networking — a later plan reads the
resolved Personality and wires the worker's network.
"""
from __future__ import annotations

import sys
from collections.abc import Mapping
from dataclasses import dataclass, field

# Exit drivers the design names. `none` (default) and `drop` need no sidecar; `direct`/`inetsim`
# are ship-cheap; `tor` is CAPE's transparent recipe (TransPort + DNSPort, host rooter); `socks` is
# the transparent SOCKS5-client tier (tun2socks); `httpproxy` injects an HTTP(S)_PROXY env pointing
# at a creds-holding chaining sidecar (e.g. gost→BrightData); `wireguard`/`openvpn` are BYO creds.
VALID_EXIT_DRIVERS = (
    "none", "drop", "direct", "inetsim", "tor", "socks", "httpproxy", "wireguard", "openvpn",
)


@dataclass(frozen=True)
class Personality:
    """A named egress personality. ``config`` is opaque exit-specific data (socks endpoint,
    wireguard conf ref, dns, …) consumed by a later plan — kept verbatim here.

    Frozen: ``NONE`` is a module-level singleton returned directly from
    ``resolve_net_policy``, so scalar fields must not be mutable per-process global state.
    (``config`` stays a plain dict — frozen blocks the more likely scalar-field accidents.)"""

    name: str
    exit_driver: str
    inspect: bool = False
    config: dict[str, str] = field(default_factory=dict)


# The always-present safe default: no egress. Resolution falls back here fail-closed.
NONE = Personality(name="none", exit_driver="none")


_NETPOLICY_PREFIX = "BLASTBOX_NETPOLICY_"


def _parse_decl(name: str, raw: str) -> Personality | None:
    """Parse one ``exit=...,k=v,...`` declaration into a Personality, or None (warn) if
    malformed. Comma-separated KEY=VALUE (values can't contain a comma — fine here)."""
    kv: dict[str, str] = {}
    for item in raw.split(","):
        item = item.strip()
        if not item:
            continue
        if "=" not in item:
            print(f"warning: ignoring malformed netpolicy {name!r} entry {item!r} "
                  "(expected KEY=VALUE)", file=sys.stderr)
            return None
        k, _, v = item.partition("=")
        kv[k.strip().lower()] = v.strip()

    exit_driver = kv.pop("exit", "")
    if exit_driver not in VALID_EXIT_DRIVERS:
        print(f"warning: ignoring netpolicy {name!r}: exit={exit_driver!r} not one of "
              f"{', '.join(VALID_EXIT_DRIVERS)}", file=sys.stderr)
        return None
    inspect = kv.pop("inspect", "").lower() in ("1", "true", "yes", "on")
    return Personality(name=name, exit_driver=exit_driver, inspect=inspect, config=kv)


def parse_personalities(env: Mapping[str, str]) -> dict[str, Personality]:
    """Build the personality registry from ``BLASTBOX_NETPOLICY_<NAME>`` env vars. ``none`` is
    always present (the fail-closed default). A declaration with an unknown exit-driver or
    missing ``exit`` is warned-and-skipped, so it never becomes selectable."""
    registry: dict[str, Personality] = {"none": NONE}
    for env_key, raw in env.items():
        if not env_key.startswith(_NETPOLICY_PREFIX):
            continue
        name = env_key[len(_NETPOLICY_PREFIX):].lower()
        if not name:
            continue
        if name == "none":
            # "none" is the reserved fail-closed default; an operator must not be able to
            # redefine it (e.g. BLASTBOX_NETPOLICY_NONE=exit=direct), or resolve_net_policy's
            # `registry["none"]` fallback would silently grant egress. Surface + ignore.
            print("warning: BLASTBOX_NETPOLICY_NONE is reserved (the fail-closed default) and "
                  "is ignored", file=sys.stderr)
            continue
        p = _parse_decl(name, raw or "")
        if p is not None:
            registry[name] = p
    return registry


def resolve_net_policy(
    *,
    job_net_policy: str | None,
    engine_default: str,
    registry: Mapping[str, Personality],
    allow_override: bool,
) -> Personality:
    """Resolve the effective personality, FAIL-CLOSED to ``none``. Order: per-job override
    (only when ``allow_override`` AND the name is declared) → per-engine default (when declared)
    → ``none``. An unknown name at any step collapses to ``none`` rather than erroring."""
    if allow_override and job_net_policy and job_net_policy in registry:
        return registry[job_net_policy]
    if engine_default in registry:
        return registry[engine_default]
    return registry.get("none", NONE)


#: A personality's Firecracker uplink: ``BLASTBOX_NETPOLICY_<NAME>='exit=...,fc_uplink=<name>'``
#: names one of the jail helper's operator-declared uplinks (net/1,
#: docs/design/fc-network-through-jail.md). The uplink is where the policy is enforced -- a
#: gateway container's netns -- so the personality only says WHICH gateway a job's microVM uses.
FC_UPLINK_KEY = "fc_uplink"


def dns_servers(personality: Personality) -> list[str]:
    """The ``dns=`` tokens, as BOTH the cold and the warm path read them: whitespace-separated
    (``,`` is the declaration's own separator)."""
    return (personality.config.get("dns") or "").split()
ENV_FC_NET_UPLINK = "BLASTBOX_FC_NET_UPLINK"


#: AG4 (marla full2): why a capture-on dispatcher runs every egress job cold.
CAPTURE_COLD_WHY = "BLASTBOX_NET_CAPTURE is on (capture runs only on the cold path)"


def capture_requested(env: Mapping[str, str]) -> bool:
    """``BLASTBOX_NET_CAPTURE`` is on. Capture runs only on the COLD path (netd labels docker
    egress workers; a Firecracker jail netns is not one), so while it is on no egress job routes
    warm: the dispatcher's warm route (and so its grants gate and warm branch) and
    ``pki node-status``'s would_run_warm both read THIS predicate."""
    return env.get("BLASTBOX_NET_CAPTURE", "").strip().lower() in ("1", "true", "yes", "on")


def fc_uplink(personality: Personality) -> str | None:
    """The jail-helper uplink a personality routes Firecracker through (None = no FC network)."""
    name = personality.config.get(FC_UPLINK_KEY, "").strip()
    return name or None


def fc_net_uplinks(env: Mapping[str, str]) -> list[str]:
    """Every uplink this dispatcher may ask the jail helper for: each personality's
    ``fc_uplink`` plus ``BLASTBOX_FC_NET_UPLINK`` (ONE name; a list raises ValueError).
    Sorted, unique."""
    names = {u for p in parse_personalities(env).values() if (u := fc_uplink(p))}
    explicit = env.get(ENV_FC_NET_UPLINK, "").strip()
    if explicit:
        from blastbox.host.runtime.fc_jail_helper import UPLINK_NAME_RE

        # ONE name, exactly as FCConfig reads it: the pool's bases boot with one uplink.
        if not UPLINK_NAME_RE.fullmatch(explicit):
            raise ValueError(f"{ENV_FC_NET_UPLINK}={explicit!r}: one uplink name "
                             f"({UPLINK_NAME_RE.pattern}), not a list")
        names.add(explicit)
    return sorted(names)
