"""node-info v3: a ``runtimes`` grant (which target_tier-pinned jobs a node may claim).

``NodeGrants.tiers`` is NETWORK EXIT DRIVERS; runtimes is a separate, new field.
v1/v2 encodings must stay byte-identical when no runtimes are granted.
"""
from __future__ import annotations

import json

import pytest

from blastbox.host import node_renew, pki
from blastbox.host.ingress import node_claim
from blastbox.host.pki import NodeGrants
from blastbox.host.placement import fleet_grants, refusal

from .test_node_renew import make_csr, queue_csr
from .test_pki_node_info_v2 import WG, _ext, _forged, _info

BASE = dict(engines=("clamav",), tiers=("socks",))


@pytest.fixture()
def ca(tmp_path):
    return pki.ensure_ca(tmp_path / "pki")


def _ident(ca, pem):
    return pki.node_identity(ca, pem)


def test_v3_runtimes_round_trip(ca):
    g = NodeGrants(**BASE, runtimes=("firecracker", "nsjail"))
    for wg in (None, WG):
        pem = ca.sign_node_csr(make_csr("n1")[0], node_id="n1", grants=g, days=1,
                               wg_pubkey=wg)
        ident = _ident(ca, pem)
        assert ident.info_version == 3
        assert ident.wg_pubkey == wg
        assert ident.grants.runtimes == ("firecracker", "nsjail")
        assert ident.grants.allows_runtime("nsjail")
        assert not ident.grants.allows_runtime("gvisor")
        assert ident.grants.tiers == ("socks",)
        assert json.loads(_ext(pem))["v"] == 3


def test_no_runtimes_keeps_v1_v2_bytes(ca):
    g = NodeGrants(**BASE)
    v1 = pki._node_info_bytes("n1", WG, g)
    v2 = pki._node_info_bytes("n1", None, g)
    assert v1 == (b'{"credentials":false,"engines":["clamav"],"node_id":"n1",'
                  b'"tiers":["socks"],"v":1,"wg":"' + WG.encode() + b'"}')
    assert v2 == (b'{"credentials":false,"engines":["clamav"],"node_id":"n1",'
                  b'"tiers":["socks"],"v":2}')
    assert b"runtimes" not in v1 + v2


def test_unknown_runtime_refused_at_issue(ca):
    with pytest.raises(ValueError, match="runtime"):
        ca.sign_node_csr(make_csr("n1")[0], node_id="n1", days=1,
                         grants=NodeGrants(runtimes=("kvm",)))
    assert set(pki.RUNTIME_GRANT_NAMES) >= {"cold", "nsjail", "seatbelt", "firecracker"}


def test_v3_unknown_version_4_refused(ca):
    with pytest.raises(ValueError, match="unsupported node-info version"):
        _ident(ca, _forged(ca, _info(v=4, wg=WG, runtimes=["cold"])))
    assert _ident(ca, _forged(ca, _info(v=3, runtimes=["cold"]))).grants.runtimes == ("cold",)


def test_refusal_target_tier_not_granted():
    g = NodeGrants(engines=("clamav",), runtimes=("cold",))
    why = refusal(g, engine="clamav", target_tier="firecracker")
    assert why and "firecracker" in why and "cold" in why
    assert refusal(NodeGrants(engines=("clamav",)), engine="clamav", target_tier="cold")


def test_refusal_target_tier_granted():
    g = NodeGrants(engines=("clamav",), runtimes=("cold",))
    assert refusal(g, engine="clamav", target_tier="cold") is None
    assert refusal(g, engine="clamav") is None


def test_fleet_grants_intersects_runtimes(tmp_path):
    d = tmp_path / "pki"
    ca = pki.ensure_ca(d)
    for name, rts in (("a.crt", ("cold", "gvisor")), ("b.crt", ("gvisor", "nsjail"))):
        (d / name).write_bytes(ca.sign_node_csr(
            make_csr("n1")[0], node_id="n1", days=1,
            grants=NodeGrants(engines=("clamav",), runtimes=rts)))
    assert fleet_grants(d)["n1"].runtimes == ("gvisor",)


def test_renew_intersects_runtimes(tmp_path):
    d = tmp_path / "pki"
    ca = pki.ensure_ca(d)
    (d / "node-n1.crt").write_bytes(ca.sign_node_csr(
        make_csr("n1")[0], node_id="n1", days=1,
        grants=NodeGrants(engines=("clamav",), runtimes=("cold", "gvisor"))))
    a = NodeGrants(engines=("clamav",), runtimes=("cold", "gvisor"))
    b = NodeGrants(engines=("clamav",), runtimes=("gvisor", "nsjail"))
    assert node_renew._intersect(a, b).runtimes == ("gvisor",)
    assert node_renew._intersect(a, NodeGrants(engines=("clamav",))).runtimes == ()
    csr, _ = make_csr("n1")
    queue_csr(d, "n1", csr)
    assert node_renew.sign_pending(ca, d) == [("n1", "renewed")]
    new = node_renew.current_cert(d, "n1")
    assert _ident(pki.load_trust_anchor(d), new).grants.runtimes == ("cold", "gvisor")


def test_grants_fingerprint_changes_with_runtimes():
    a = node_claim._grants_fingerprint(NodeGrants(engines=("clamav",)))
    b = node_claim._grants_fingerprint(NodeGrants(engines=("clamav",), runtimes=("cold",)))
    c = node_claim._grants_fingerprint(NodeGrants(engines=("clamav",), runtimes=("gvisor",)))
    assert len({a, b, c}) == 3
