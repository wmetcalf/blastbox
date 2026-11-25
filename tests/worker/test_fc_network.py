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


def test_a_refused_probe_reads_as_not_capable_on_the_host():
    import json as _json

    from blastbox.worker.fc_network import capabilities_reply

    line = capabilities_reply(which=lambda name: None)
    assert _json.loads(line) != {"version": "fc-network/1"}


def test_every_shipped_guest_image_installs_iproute2():
    from pathlib import Path

    root = Path(__file__).resolve().parents[2] / "deploy" / "firecracker"
    images = sorted(root.glob("Dockerfile.*"))
    assert images
    for image in images:
        assert "iproute2" in image.read_text(), image.name
