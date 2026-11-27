"""Warm VPN credentials grant: a warm networked restore's VPN exit runs in a LOCAL gateway
container holding the provider profile, in EVERY egress mode -- so a warm openvpn/wireguard job
needs the same credentials grant a cold local-mode VPN job does. (Cold in global mode forwards
over the overlay to a host that holds the profile, and needs none.)"""
from __future__ import annotations

import pytest

from blastbox.host.netpolicy import parse_personalities

from .test_dispatch import _gate, _issue_node_cert


def _mode(monkeypatch, tmp_path, mode):
    from blastbox.host import egress_apply as ea

    env = tmp_path / "egress.env"
    if mode is None:
        monkeypatch.setattr(ea, "ENV_FILE", tmp_path / "absent.env")     # unmanaged
    else:
        env.write_text(f"BLASTBOX_EGRESS_MODE={mode}\n")
        monkeypatch.setattr(ea, "ENV_FILE", env)


def _p(decl):
    return parse_personalities({"BLASTBOX_NETPOLICY_MAILVPN": decl})["mailvpn"]


@pytest.mark.parametrize("mode", ["global", "local", None])
@pytest.mark.parametrize("driver", ["openvpn", "wireguard"])
def test_a_warm_vpn_job_needs_the_credentials_grant_in_every_mode(monkeypatch, tmp_path,
                                                                   mode, driver):
    _mode(monkeypatch, tmp_path, mode)
    monkeypatch.setenv("BLASTBOX_FC_NET_UPLINK", "mailtor")       # this node serves it warm
    assert _gate().holds_credentials(_p(f"exit={driver},fc_uplink=mailtor")) is True


@pytest.mark.parametrize("uplink", ["", "other"])
def test_a_vpn_job_this_node_runs_cold_keeps_the_mode_rule(monkeypatch, tmp_path, uplink):
    """Control: no warm pool on its uplink here -> cold; global mode needs no grant."""
    _mode(monkeypatch, tmp_path, "global")
    monkeypatch.setenv("BLASTBOX_FC_NET_UPLINK", uplink)
    assert _gate().holds_credentials(_p("exit=openvpn,fc_uplink=mailtor")) is False


def test_a_node_without_the_grant_refuses_the_warm_vpn_job(monkeypatch, tmp_path):
    """End to end through refuse(): credentials=False refuses it (released to the fleet)."""
    _mode(monkeypatch, tmp_path, "global")
    monkeypatch.setenv("BLASTBOX_FC_NET_UPLINK", "mailtor")
    _issue_node_cert(tmp_path, monkeypatch, engines=("email_render",), tiers=("openvpn",),
                     credentials=False)
    p = _p("exit=openvpn,fc_uplink=mailtor")
    why = _gate().refuse(engine="email_render", personality=p)
    assert why is not None and "credentials" in why
    monkeypatch.setenv("BLASTBOX_FC_NET_UPLINK", "")              # the same job, run cold here
    assert _gate().refuse(engine="email_render", personality=p) is None
