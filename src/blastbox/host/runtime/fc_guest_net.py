"""Host side of a networked warm restore's guest configuration (fc-network/1, vsock 10002).

Design: docs/design/fc-network-through-jail.md. The root jail helper builds the jail's network
(tap0 + a veth to the operator's gateway netns) and ``net_up`` opens it -- after ``seal``. This
module then tells the restored guest's root network helper (``blastbox.worker.fc_network``) its
per-lease address, its gateway (the jail's tap0) and its resolvers, and requires the guest's
acknowledgement before any job input is sent.

Nothing here touches the host network: policy is the gateway's, addressing is the helper's.
"""
from __future__ import annotations

import ipaddress
import json
import socket
import threading
import time
from collections.abc import Callable
from typing import Any, NamedTuple

from blastbox.host.netpolicy import Personality, dns_servers, fc_uplink

#: The guest NIC's Firecracker id. Its host device is the jail's own ``tap0``.
IFACE_ID = "net0"
#: The jail's tap, by the helper's fixed name (fc_jail_helper.TAP_NAME).
JAIL_TAP = "tap0"
#: Exits the guest helper accepts. Every one is enforced by the uplink's gateway, never the host.
from blastbox.worker.fc_network import EXIT_DRIVERS  # noqa: E402

SUPPORTED = frozenset(EXIT_DRIVERS)
MAX_FRAME = 4096
_MAX_RESOLVERS = 3

Connect = Callable[[float], socket.socket]


class GuestNetworkRefused(RuntimeError):
    """The guest's own helper would not take a VALID configuration: evidence against the slot
    (the only network-setup failure that is a worker fault)."""


class NetAdmission:
    """AG3 (marla full2): the ONE networked-admission decision a pool's launcher and runtime
    share -- ``(uplink, exit, why)``: the admitted uplink and its root-declared exit, or
    ``("", "", why)`` when the pool serves offline. Decided at startup selection and RE-DECIDED
    at every jailed base rebuild (a fresh hello); swapped as one immutable tuple, so a reader
    never sees one decision's uplink with another's exit."""

    __slots__ = ("_lock", "_state")

    def __init__(self, uplink: str = "", exit: str = "", why: str = "") -> None:
        self._lock = threading.Lock()
        self._state: "tuple[str, str, str]" = (uplink, exit, why)

    @property
    def state(self) -> "tuple[str, str, str]":
        return self._state

    @property
    def uplink(self) -> str:
        return self._state[0]

    @property
    def exit(self) -> str:
        return self._state[1]

    @property
    def why(self) -> str:
        return self._state[2]

    def set(self, uplink: str, exit: str, why: str) -> "tuple[str, str, str]":
        """Install a new decision; returns the previous one."""
        with self._lock:
            old, self._state = self._state, (uplink, exit, why)
        return old


class WarmRoute(NamedTuple):
    """AC-S (marla round 12): how a job WOULD run warm on this dispatcher -- the pool's admitted
    uplink (NetAdmission: decided at startup, re-decided at each base rebuild) and the exit the
    ROOT declared for it, i.e. what the gateway behind it IS. Never slot liveness, so the grants
    gate and the warm branch -- fed the SAME object -- cannot disagree."""

    uplink: str
    exit: str


def warm_refusal(personality: Personality, uplink: str, exit: str) -> str:
    """Why ``personality`` may NOT run warm on a pool whose jails use ``uplink`` ('' = it
    may). The warm path runs a personality only if every restriction it declares is enforced
    by construction: the helper is policy-free and the guest frame carries no filter, so a
    destination filter (egress_ports, block_internal) runs cold, where netd enforces it (Z1).
    A resolver config the guest would refuse is refused here too, so a typo never routes a job
    warm (C11). One source for the runtime's gate and preflight's explanation (Z11)."""
    if not uplink:
        return "the pool is not networked (BLASTBOX_FC_NET_UPLINK unset)"
    if fc_uplink(personality) != uplink:
        return (f"it routes to uplink {fc_uplink(personality) or 'none'!r}, not {uplink!r} "
                f"(add fc_uplink={uplink})")
    if personality.exit_driver not in SUPPORTED:
        return f"exit={personality.exit_driver} is not served warm"
    # The uplink's gateway IS the exit: a label that differs would run warm through a gateway
    # it does not name -- and be governed, and signed, by the label. Cold honours the label.
    if not exit:
        return (f"uplink {uplink!r} declares no exit (--uplink ...,exit=): egress runs cold")
    if personality.exit_driver != exit:
        return (f"exit={personality.exit_driver} does not match uplink {uplink}'s gateway "
                f"(exit={exit}): egress runs cold")
    if personality.inspect:
        return "inspect is not served warm"
    filters = egress_filters(personality)
    if filters:
        return (f"{' and '.join(filters)} cannot be enforced on a warm restore (the helper is "
                "policy-free): egress runs cold, where netd enforces it")
    from blastbox.worker.fc_network import check_configuration

    # EXACTLY the guest's own check (one validator): whatever routes warm, the guest accepts --
    # policy name, exit, resolvers -- so no operator config is ever charged to a slot (R7).
    try:
        check_configuration(guest_config(_PROBE_NET, personality, realtime=time.time()))
    except ValueError as exc:
        return f"the guest would refuse its configuration: {exc}"
    return ""


def route_for(personality: Personality, uplink: str, exit: str) -> "WarmRoute | None":
    """AD2-S: the warm route ``personality`` gets on a pool admitted on ``uplink`` whose
    gateway is ``exit`` -- the ONE body the runtime and ``pki node-status`` share."""
    if not uplink or warm_refusal(personality, uplink, exit):
        return None
    return WarmRoute(uplink=uplink, exit=exit)


def egress_filters(personality: Personality) -> "list[str]":
    """The destination filters ``personality`` declares, parsed exactly as the cold path does
    (dispatch: a non-blank egress_ports; a truthy block_internal)."""
    out = []
    raw = personality.config.get("egress_ports")
    if raw and raw.strip():
        out.append(f"egress_ports={raw.strip()}")
    if personality.config.get("block_internal", "").strip().lower() in ("1", "true", "yes", "on"):
        out.append("block_internal")
    return out


def personality_ok(personality: Personality, uplink: str, exit: str) -> bool:
    """Whether ``personality`` may run on a pool whose jails use ``uplink``, whose gateway the
    root declared as ``exit`` (warm_refusal)."""
    return not warm_refusal(personality, uplink, exit)


#: A syntactically valid lease, for checking a personality before any jail exists.
_PROBE_NET = type("_ProbeNet", (), {"guest_cidr": "10.250.0.2/30", "gateway_ipv4": "10.250.0.1"})()


def _resolvers(personality: Personality) -> list[str]:
    # The cold path's grammar (netpolicy.dns_servers): one list syntax on both paths (R8).
    names = dns_servers(personality)
    if len(names) > _MAX_RESOLVERS:
        raise ValueError(f"personality {personality.name}: at most {_MAX_RESOLVERS} resolvers")
    return [str(ipaddress.IPv4Address(n)) for n in names]


def guest_config(net: Any, personality: Personality, *, realtime: float) -> "dict[str, Any]":
    """The ONE frame the guest helper accepts (exact field set, fc-network/1)."""
    if net.guest_cidr is None or net.gateway_ipv4 is None:
        raise ValueError("this jail has no lease (a boot jail is never configured)")
    return {
        "version": "fc-network/1",
        "guest_cidr": net.guest_cidr,
        "gateway_ipv4": net.gateway_ipv4,
        "dns": _resolvers(personality),
        "policy": personality.name,
        "exit_driver": personality.exit_driver,
        # The jail helper's net_up succeeded: the only path out is the uplink's gateway, whose
        # standing policy is the enforcement. Never sent before net_up.
        "enforced": True,
        "realtime": realtime,
    }


class _NoListener(ConnectionError):
    """The VM is up and Firecracker answered, but the guest has no fc-network listener."""


def _exchange(connect: Connect, payload: bytes, timeout_s: float) -> "bytes | None":
    """CONNECT to the guest's port 10002 through ``connect`` (the jail helper's vsock UDS) and
    send one line; return the guest's one-line reply (None when it closed without one)."""
    from blastbox.worker.fc_network import NETWORK_PORT

    sock = connect(timeout_s)
    with sock:
        sock.settimeout(timeout_s)
        sock.sendall(f"CONNECT {NETWORK_PORT}\n".encode())
        with sock.makefile("rb") as f:
            if not f.readline(64).startswith(b"OK "):
                # Firecracker answered for a LIVE VM but nobody listens on 10002: a definite no.
                raise _NoListener("guest network helper unavailable")
            sock.sendall(payload + b"\n")
            line = f.readline(MAX_FRAME + 1)
    return line or None


def probe_guest_network(connect: Connect, timeout_s: float = 0.5) -> "bool | None":
    """Whether the restored guest runs the fc-network/1 helper: True / False, or None when the
    jail helper could not even be asked (busy, timing out) -- unknown, asked again later."""
    from blastbox.host.runtime.fc_jail import JailError

    try:
        line = _exchange(connect, b'{"op":"capabilities"}', timeout_s)
        return line is not None and json.loads(line) == {"version": "fc-network/1"}
    except JailError:
        return None
    except (_NoListener, ConnectionRefusedError, ValueError):
        return False               # a DEFINITE answer: no helper, or a reply that is not one
    except OSError:
        return None                # a timeout, a reset: slow or busy, not evidence (S3)


def configure_guest_network(connect: Connect, net: Any, personality: Personality, *,
                            timeout_s: float = 10.0) -> "dict[str, Any]":
    """Push the configuration and require the guest's digest acknowledgement. Returns the
    configuration it acknowledged. Retries only the connection, within ``timeout_s``."""
    from blastbox.worker.fc_network import config_digest

    config = guest_config(net, personality, realtime=time.time())
    payload = json.dumps(config).encode()
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            line = _exchange(connect, payload, max(0.1, deadline - time.monotonic()))
            break
        except (OSError, ConnectionError):
            if time.monotonic() >= deadline:
                raise TimeoutError("guest network configuration timed out") from None
            time.sleep(0.05)
    try:
        reply = json.loads(line or b"null")
    except ValueError:
        reply = None
    if reply != {"version": "fc-network/1", "digest": config_digest(config)}:
        raise GuestNetworkRefused("guest did not acknowledge network configuration")
    return config
