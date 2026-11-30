import subprocess

import pytest

from blastbox.worker.fc_network import apply_configuration, config_digest


def config():
    return {
        "version": "fc-network/1",
        "guest_cidr": "10.250.0.2/30",
        "gateway_ipv4": "10.250.0.1",
        "dns": ["1.1.1.1"],
        "policy": "tor",
        "exit_driver": "tor",
        "enforced": True,
        "realtime": 1792000000,
    }


def test_configures_fixed_interface_and_writes_provenance(tmp_path):
    commands = []
    clocks = []

    def run(cmd):
        commands.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, "", "")

    path = tmp_path / "network.json"
    result = apply_configuration(
        config(),
        state_path=path,
        run=run,
        set_clock=clocks.append,
        resolver=tmp_path / "resolv.conf",
    )
    assert result["digest"] == config_digest(config())
    assert ["ip", "addr", "add", "10.250.0.2/30", "dev", "eth0"] in commands
    assert clocks == [1792000000]
    assert "nameserver 1.1.1.1" in (tmp_path / "resolv.conf").read_text()
    assert path.exists()
    with pytest.raises(ValueError, match="already"):
        apply_configuration(config(), state_path=path, run=run)


@pytest.mark.parametrize(
    "field,value",
    [
        ("guest_cidr", "; id"),
        ("dns", ["example.org"]),
        ("gateway_ipv4", "192.168.1.1"),
        ("enforced", False),
        ("version", "bad"),
        ("realtime", 0),
        ("exit_driver", "direct"),
    ],
)
def test_bad_config_never_runs_a_command(tmp_path, field, value):
    data = config()
    data[field] = value
    with pytest.raises(ValueError):
        apply_configuration(
            data, state_path=tmp_path / "state", run=lambda c: pytest.fail(str(c))
        )


def test_command_failure_no_success_marker(tmp_path):
    path = tmp_path / "state"
    with pytest.raises(RuntimeError):
        apply_configuration(
            config(),
            state_path=path,
            run=lambda c: subprocess.CompletedProcess(c, 1, "", "failed"),
            set_clock=lambda t: None,
            resolver=tmp_path / "resolv.conf",
        )
    assert not path.exists()


# --- readiness probe: answer only when the guest can actually configure ----------------------
def test_the_probe_is_answered_only_when_ip_is_installed():
    """I2 gap: a guest without iproute2 answered the probe, was marked capable, and then failed
    every egress job AFTER the host's net_up. It must refuse the probe instead."""
    from blastbox.worker.fc_network import capabilities_reply

    assert capabilities_reply(which=lambda name: "/usr/sbin/ip") == b'{"version":"fc-network/1"}\n'
    refused = capabilities_reply(which=lambda name: None)
    assert b"fc-network/1" not in refused and b"ip" in refused


def _guest_helper(which):
    """A guest fc-network/1 helper behind a host-side vsock connect: CONNECT handshake, then
    the real capabilities_reply for this ``which``."""
    import socket
    import threading

    from blastbox.worker.fc_network import capabilities_reply

    def connect(timeout_s=None):
        a, b = socket.socketpair()

        def serve():
            with b, b.makefile("rb") as f:
                f.readline(64)
                b.sendall(b"OK 1073741824\n")
                f.readline(4096)
                b.sendall(capabilities_reply(which=which))
        threading.Thread(target=serve, daemon=True).start()
        return a
    return connect


@pytest.mark.parametrize("ip,capable", [("/usr/sbin/ip", True), (None, False)])
def test_the_host_probe_reads_the_guest_answer(ip, capable):
    from blastbox.host.runtime.fc_guest_net import probe_guest_network

    assert probe_guest_network(_guest_helper(lambda name: ip), timeout_s=2.0) is capable


def _installed_packages(dockerfile: str) -> set[str]:
    """Packages named by every apt-get install / apk add in a Dockerfile (continuations joined,
    comments dropped) -- so a mention in a comment does not count."""
    import re
    import shlex

    text = re.sub(r"\\\n", " ", "\n".join(ln for ln in dockerfile.splitlines()
                                       if not ln.lstrip().startswith("#")))
    pkgs: set[str] = set()
    for line in text.splitlines():
        for cmd in re.split(r"&&|;", line):
            words = shlex.split(cmd, comments=True)
            for verb in (["apt-get", "install"], ["apt", "install"], ["apk", "add"]):
                for i in range(len(words) - 1):
                    if words[i:i + 2] == verb:
                        pkgs |= {w for w in words[i + 2:] if not w.startswith("-")}
    return pkgs


def test_the_package_parser_ignores_comments():
    assert _installed_packages("# iproute2\nRUN apt-get install -y curl\n") == {"curl"}
    assert "iproute2" in _installed_packages(
        "RUN apt-get update \\\n    && apt-get install -y --no-install-recommends a iproute2 \\\n"
        "    && rm -rf /x\n")


def test_every_shipped_guest_image_installs_iproute2():
    from pathlib import Path

    root = Path(__file__).resolve().parents[2] / "deploy" / "firecracker"
    images = sorted(root.glob("Dockerfile.*"))
    assert images
    for image in images:
        assert "iproute2" in _installed_packages(image.read_text()), image.name
