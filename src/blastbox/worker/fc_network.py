"""One-shot root guest network setup, separate from the unprivileged engine (fc-network/1).

Runs in the GUEST as root, started by PID 1 before the engine's uid is dropped, and never
inside the seccomp'd parser sandbox (tests/worker/sandbox/test_seccomp_guest_clock.py pins
that). After a networked restore the host -- once the jail helper's ``net_up`` has opened the
jail's path to its uplink -- sends ONE configuration over vsock port 10002: the per-lease guest
address, the gateway (the jail's tap0) and resolvers. The guest never chooses its address; the
helper allocated it, and the jail's strict rp_filter drops any other source. Design:
docs/design/fc-network-through-jail.md."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import shutil
import socket
import stat
import subprocess
import time
from pathlib import Path
from typing import Any, Callable

NETWORK_PORT = 10002
MAX_CONFIG_BYTES = 4096
STATE_PATH = Path("/run/blastbox-network.json")
FIELDS = {
    "version",
    "guest_cidr",
    "gateway_ipv4",
    "dns",
    "policy",
    "exit_driver",
    "enforced",
    "realtime",
}


def config_digest(config: dict) -> str:
    return hashlib.sha256(
        json.dumps(config, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def apply_configuration(
    config: dict,
    *,
    state_path: Path = STATE_PATH,
    resolver: Path = Path("/etc/resolv.conf"),
    run: Callable = lambda c: subprocess.run(
        c, capture_output=True, text=True, timeout=3, check=False
    ),
    set_clock: Callable = lambda t: time.clock_settime(time.CLOCK_REALTIME, t),
) -> dict:
    if state_path.exists():
        raise ValueError("network already configured")
    interface, gateway, dns = check_configuration(config)
    commands = _commands(interface, gateway)
    return _apply(config, commands, dns, state_path=state_path, resolver=resolver, run=run,
                  set_clock=set_clock)


#: The exits this helper configures and the policy-name shape it accepts. The HOST routes a job
#: warm only when its configuration passes check_configuration (fc_guest_net.personality_ok), so
#: these are the single source of truth for both sides.
EXIT_DRIVERS = ("none", "drop", "tor", "openvpn", "wireguard")
POLICY_RE = re.compile(r"[a-zA-Z0-9_-]{1,64}")


def check_configuration(config: object) -> "tuple[Any, Any, list[str]]":
    """Validate one fc-network/1 configuration WITHOUT touching anything; returns
    (interface, gateway, resolvers). Raises ValueError."""
    if not isinstance(config, dict) or set(config) != FIELDS:
        raise ValueError("invalid network configuration fields")
    if (
        config["version"] != "fc-network/1"
        or config["enforced"] is not True
        or config["exit_driver"] not in EXIT_DRIVERS
        or not isinstance(config["policy"], str)
        or not POLICY_RE.fullmatch(config["policy"])
    ):
        raise ValueError("invalid network policy")
    interface = ipaddress.IPv4Interface(config["guest_cidr"])
    gateway = ipaddress.IPv4Address(config["gateway_ipv4"])
    if (
        interface.network.prefixlen != 30
        or gateway not in interface.network
        or interface.ip == gateway
        or not interface.ip.is_private
        or interface.ip not in list(interface.network.hosts())
        or gateway not in list(interface.network.hosts())
    ):
        raise ValueError("invalid point-to-point network")
    dns = config["dns"]
    if not isinstance(dns, list) or len(dns) > 3:
        raise ValueError("invalid resolver list")
    dns = [str(ipaddress.IPv4Address(ip)) for ip in dns]
    realtime = config["realtime"]
    if type(realtime) not in (int, float) or not 1735689600 <= realtime <= 4102444800:
        raise ValueError("invalid guest realtime")
    return interface, gateway, dns


def _commands(interface: Any, gateway: Any) -> "list[list[str]]":
    return [
        ["ip", "link", "set", "eth0", "down"],
        ["ip", "addr", "flush", "dev", "eth0"],
        ["ip", "addr", "add", str(interface), "dev", "eth0"],
        ["ip", "link", "set", "eth0", "up"],
        ["ip", "route", "replace", "default", "via", str(gateway), "dev", "eth0"],
    ]


def _apply(config: dict, commands: "list[list[str]]", dns: "list[str]", *, state_path: Path,
           resolver: Path, run: Callable, set_clock: Callable) -> dict:
    try:
        for cmd in commands:
            result = run(cmd)
            if result.returncode:
                raise RuntimeError(f"guest network setup failed: {result.stderr[:200]}")
        resolver.write_text("".join(f"nameserver {ip}\n" for ip in dns))
        set_clock(config["realtime"])
        # /run is root-owned tmpfs, not writable by the engine. Publish only after all setup.
        fd = os.open(
            state_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o644
        )
        with os.fdopen(fd, "w") as f:
            json.dump(config, f)
    except BaseException:
        run(["ip", "link", "set", "eth0", "down"])
        raise
    return {"version": "fc-network/1", "digest": config_digest(config)}


def capabilities_reply(which: Callable[[str], "str | None"] = shutil.which) -> bytes:
    """The readiness probe's answer. ``fc-network/1`` ONLY when this guest can actually apply a
    configuration (``ip`` is installed): otherwise the host would mark the slot capable, open
    the jail's network, and only then find the guest cannot configure it."""
    if which("ip") is None:
        return b'{"error":"guest cannot configure networking: no ip (install iproute2)"}\n'
    return b'{"version":"fc-network/1"}\n'


def _send(conn: Any, data: bytes) -> bool:
    """Best effort: a host that already gave up (a probe past its 0.5 s budget) is EPIPE."""
    try:
        conn.sendall(data)
        return True
    except OSError:
        return False


def serve() -> None:
    """Answer probes until ONE configuration attempt: only that may end the loop. An aborted
    or malformed connection (EOF, a partial or oversized frame, a host gone before the reply)
    is skipped -- the next probe or the real configuration must still find this listener."""
    with socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM) as server:
        server.bind((socket.VMADDR_CID_ANY, NETWORK_PORT))
        server.listen(4)
        while True:
            conn, peer = server.accept()
            with conn:
                # A process in this guest can connect too; only CID 2 is the host.
                if peer[0] != socket.VMADDR_CID_HOST:
                    continue
                try:
                    conn.settimeout(10)
                    with conn.makefile("rb") as f:
                        frame = f.readline(MAX_CONFIG_BYTES + 1)
                    if len(frame) > MAX_CONFIG_BYTES or not frame.endswith(b"\n"):
                        raise ValueError("invalid network frame")
                    request = json.loads(frame)
                except (OSError, ValueError) as exc:
                    _send(conn, json.dumps({"error": str(exc)[:300]}).encode() + b"\n")
                    continue
                if request == {"op": "capabilities"}:
                    _send(conn, capabilities_reply())
                    continue
                try:
                    reply = apply_configuration(request)
                except Exception as exc:  # noqa: BLE001 - reported to the host
                    reply = {"error": str(exc)[:300]}
                _send(conn, json.dumps(reply).encode() + b"\n")
                return  # one configuration attempt per slot: no retry, no mode switch


def trusted_network_state() -> dict[str, Any] | None:
    """Only the root helper can create this marker in the immutable root-owned directory."""
    try:
        st = STATE_PATH.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022:
            raise ValueError("untrusted network marker")
        parent = STATE_PATH.parent.stat()
        if parent.st_uid != 0 or parent.st_mode & 0o022:
            raise ValueError("untrusted network marker directory")
        data = json.loads(STATE_PATH.read_text())
        if data.get("enforced") is not True:
            raise ValueError("network marker does not assert enforcement")
        return data
    except FileNotFoundError:
        return None


if __name__ == "__main__":
    serve()
