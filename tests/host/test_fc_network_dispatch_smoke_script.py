"""AM5 (marla final gate 3): the §8 dispatch smoke ships in the stack and builds against PR5.

8089a918's copy built ``FCConfig(fc_network_socket=...)``, a TypeError here. These pins run
without firecracker: the script imports, builds its jailed networked config, and refuses
clearly when the run could not exercise the jailed networked path."""
from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "fc_network_dispatch_smoke.py"


@pytest.fixture
def smoke():
    spec = importlib.util.spec_from_file_location("fc_network_dispatch_smoke", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


def _args(smoke, tmp_path):
    for name in ("vmlinux", "rootfs.ext4"):
        (tmp_path / name).write_bytes(b"x")
    return smoke.parse_args(["--rootfs", str(tmp_path / "rootfs.ext4"),
                             "--kernel", str(tmp_path / "vmlinux"), "--uplink", "mailtor",
                             "--policy", "mailtor", "--output", str(tmp_path / "out"),
                             "--image-url", "https://example.org/p.png"])


def test_the_config_is_the_jailed_networked_one(smoke, tmp_path):
    cfg = smoke.build_config(_args(smoke, tmp_path), str(tmp_path / "s"))
    assert cfg.fc_net_uplink == "mailtor"
    assert not hasattr(cfg, "fc_network_socket")


@pytest.mark.parametrize("env,why", [({"BLASTBOX_FC_JAILER": "off"}, "JAILER is off"),
                                     ({"BLASTBOX_NET_CAPTURE": "1"}, "CAPTURE is on")])
def test_it_refuses_a_run_that_cannot_be_jailed_and_networked(smoke, env, why):
    assert why in smoke.preconditions(env)
    assert smoke.preconditions({}) == ""


def test_a_missing_personality_refuses_before_any_firecracker(smoke, tmp_path, monkeypatch,
                                                              capsys):
    monkeypatch.delenv("BLASTBOX_NETPOLICY_MAILTOR", raising=False)
    monkeypatch.delenv("BLASTBOX_FC_JAILER", raising=False)
    monkeypatch.delenv("BLASTBOX_NET_CAPTURE", raising=False)
    a = _args(smoke, tmp_path)
    rc = smoke.main(["--rootfs", a.rootfs, "--kernel", a.kernel, "--uplink", "mailtor",
                     "--policy", "mailtor", "--output", a.output, "--image-url", a.image_url])
    assert rc == 2 and "no BLASTBOX_NETPOLICY_MAILTOR" in capsys.readouterr().err
