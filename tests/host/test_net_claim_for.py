"""Dispatcher._net_claim_for: the one place a run's signed network claim is built (warm + cold)."""
from __future__ import annotations

from types import SimpleNamespace


from blastbox.host.dispatch import Dispatcher
from blastbox.host.netpolicy import NONE, Personality
from blastbox.host.netwire import EGRESS_PORTS_LABEL

_EMPTY = {"egress_ports": [], "block_internal": False}
_DIRECT = Personality(name="direct", exit_driver="direct")
_SOCKS = Personality(name="s", exit_driver="socks5")
_WG = Personality(name="wg", exit_driver="wireguard")


def _stub(bridge_internal: bool = True):
    d = SimpleNamespace(_bridge_is_internal=lambda bridge: bridge_internal, _job_root="/nonexistent")
    d._verified_net_claim = lambda *a, **k: Dispatcher._verified_net_claim(d, *a, **k)
    return d


def _claim(path, personality, bridge_internal=True, **kw):
    job = SimpleNamespace(job_id="job-1")
    return Dispatcher._net_claim_for(_stub(bridge_internal), job, path=path,
                                     personality=personality, **kw)


def test_warm_offline_none():
    assert _claim("warm", NONE) == {"net_policy_effective": "none", "net_exit": "none",
                                    "net_filters": _EMPTY}


def test_warm_networked_direct_with_evidence():
    ev = {"exit": "direct", "uplink": "eth0", "netns_id": 7,
          "blackholes_sha256": "a" * 64, "allow": []}
    out = _claim("warm", _DIRECT, net_evidence=ev)
    assert out["net_exit"] == "direct" and out["net_policy_effective"] == "direct"
    assert out["net_filters"] == _EMPTY
    from blastbox.host import attest
    assert out["net_up"] == attest.net_up_record(ev)


def test_warm_networked_no_exit_reported():
    assert _claim("warm", _DIRECT, net_evidence={}) == {}
    assert _claim("warm", _DIRECT) == {}


def test_warm_wireguard():
    assert _claim("warm", _WG, net_evidence={"exit": "wireguard"}) == {}


def test_cold_network_none_drop():
    p = Personality(name="d", exit_driver="drop")
    assert _claim("cold", p, network_args=["--network=none"], worker_labels={}) == {
        "net_policy_effective": "d", "net_exit": "drop", "net_filters": _EMPTY}


def test_cold_downgraded():
    out = _claim("cold", _DIRECT, network_args=["--network=none"], worker_labels={})
    assert out["net_exit"] == "none" and out["net_downgraded"] is True
    assert out["net_filters"] == _EMPTY


def test_cold_filtered_without_report():
    out = _claim("cold", _SOCKS, network_args=["--network", "br-x"],
                 worker_labels={EGRESS_PORTS_LABEL: "443"}, filter_report_nonce=None)
    assert out["net_exit"] == "socks5" and "net_filters" not in out


def test_cold_bridge_not_internal():
    assert _claim("cold", _SOCKS, bridge_internal=False, network_args=["--network", "br-x"],
                  worker_labels={}) == {}
