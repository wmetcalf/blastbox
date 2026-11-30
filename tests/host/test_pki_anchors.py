"""Multiple CA anchors, each tagged with an org (pull-everywhere Task 6).

``ca.crt`` is org ``loadout``; every regular ``anchors/<org>.crt`` adds one more org. A
cert that verifies under two anchors is refused, never resolved by file order; a node id
seen under two orgs is dropped from the fleet, never merged; renewals are queued and
drained per org, so one org's CA host never consumes another's CSRs.
"""
from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization

from blastbox.host import node_renew, pki
from blastbox.host.node_results import node_cert_info, node_cert_sha256
from blastbox.host.placement import fleet_grants, fleet_identities
from tests.host.test_node_renew import make_csr

G = pki.NodeGrants(engines=("clamav",))


def _sha(cert_pem: bytes) -> str:
    der = x509.load_pem_x509_certificate(cert_pem).public_bytes(serialization.Encoding.DER)
    return hashlib.sha256(der).hexdigest()


def _rig(tmp_path: Path):
    """An ingress PKI dir trusting loadout (ca.crt) and acme (anchors/acme.crt)."""
    d = tmp_path / "pki"
    loadout = pki.ensure_ca(d)
    acme = pki.ensure_ca(tmp_path / "acme")
    pki.add_anchor(d, "acme", acme.cert_pem)
    return d, loadout, acme


def test_load_anchors_default_is_loadout(tmp_path):
    d = tmp_path / "pki"
    ca = pki.ensure_ca(d)
    issued = ca.issue_node("n1", grants=G)
    s = pki.load_anchors(d)
    assert pki.DEFAULT_ORG == "loadout" and pki.ANCHORS_DIR == "anchors"
    assert s.orgs() == ("loadout",)
    a = s.identify(issued.cert_pem)
    assert (a.org, a.ident.node_id, a.anchor_sha256) == ("loadout", "n1", _sha(ca.cert_pem))
    with pytest.raises(ValueError):
        s.identify(pki.ensure_ca(tmp_path / "other").issue_node("n1", grants=G).cert_pem)


def test_anchor_org_from_filename(tmp_path):
    d, loadout, acme = _rig(tmp_path)
    p = d / "anchors" / "acme.crt"
    assert p.is_file() and (p.stat().st_mode & 0o777) == 0o644
    s = pki.load_anchors(d)
    assert set(s.orgs()) == {"loadout", "acme"}
    a = s.identify(acme.issue_node("a1", grants=G).cert_pem)
    assert (a.org, a.anchor_sha256) == ("acme", _sha(acme.cert_pem))
    assert s.identify(loadout.issue_node("n1", grants=G).cert_pem).org == "loadout"
    # an org name outside the node-id shape is refused
    with pytest.raises(ValueError):
        pki.add_anchor(d, "Bad Org", acme.cert_pem)


def test_anchors_loadout_file_refused(tmp_path):
    d, loadout, acme = _rig(tmp_path)
    with pytest.raises(ValueError):
        pki.add_anchor(d, "loadout", acme.cert_pem)
    (d / "anchors" / "loadout.crt").write_bytes(acme.cert_pem)
    with pytest.raises(ValueError):
        pki.load_anchors(d)


def test_symlinked_anchor_refused(tmp_path):
    d, loadout, acme = _rig(tmp_path)
    (d / "anchors" / "acme.crt").unlink()
    (d / "anchors" / "acme.crt").symlink_to(tmp_path / "acme" / "ca.crt")
    with pytest.raises(ValueError):
        pki.load_anchors(d)
    # nor is a directory posing as an anchor
    (d / "anchors" / "acme.crt").unlink()
    (d / "anchors" / "acme.crt").mkdir()
    with pytest.raises(ValueError):
        pki.load_anchors(d)
    # an unparsable anchor fails closed for that org only (see the per-org tests)
    (d / "anchors" / "acme.crt").rmdir()
    (d / "anchors" / "acme.crt").write_bytes(b"not a cert")
    assert "acme" in pki.load_anchors(d).unusable()


def test_node_verifying_under_two_anchors_refused(tmp_path):
    d, loadout, acme = _rig(tmp_path)
    issued = loadout.issue_node("n1", grants=G)
    issued.write(d, "node-n1")
    # add_anchor will not register the same CA key twice
    with pytest.raises(ValueError):
        pki.add_anchor(d, "dup", loadout.cert_pem)
    # identify itself never resolves a two-anchor cert by order
    cert = x509.load_pem_x509_certificate(loadout.cert_pem)
    with pytest.raises(ValueError, match="more than one"):
        pki.AnchorSet({"loadout": cert, "dup": cert}).identify(issued.cert_pem)


def test_anchor_sharing_a_key_is_unusable_not_global(tmp_path):
    """A hand-written anchor duplicating ca.crt's key is skipped (that org only)."""
    d, loadout, acme = _rig(tmp_path)
    issued = loadout.issue_node("n1", grants=G)
    issued.write(d, "node-n1")
    (d / "anchors" / "dup.crt").write_bytes(loadout.cert_pem)
    s = pki.load_anchors(d)
    assert "dup" not in s.orgs() and "dup" in s.unusable()
    assert s.identify(issued.cert_pem).org == "loadout"
    assert fleet_identities(d)["n1"].org == "loadout"
    # two extra anchors sharing one key: both unusable
    beta = pki.ensure_ca(tmp_path / "beta")
    (d / "anchors" / "b1.crt").write_bytes(beta.cert_pem)
    (d / "anchors" / "b2.crt").write_bytes(beta.cert_pem)
    s = pki.load_anchors(d)
    assert {"b1", "b2"} <= set(s.unusable()) and "acme" in s.orgs()


@pytest.mark.parametrize("bad", ["garbage", "not_ca", "oversize"])
def test_bad_anchor_fails_closed_for_that_org_only(tmp_path, bad, capsys):
    from blastbox.host.cli import main
    d, loadout, acme = _rig(tmp_path)
    zeta = pki.ensure_ca(tmp_path / "zeta")
    loadout.issue_node("n1", grants=G).write(d, "node-n1")
    acme.issue_node("a1", grants=G).write(d, "node-a1")
    zeta.issue_node("z1", grants=G).write(d, "node-z1")
    body = {"garbage": b"garbage",
            "not_ca": loadout.issue_node("leaf", grants=G).cert_pem,
            "oversize": zeta.cert_pem + b"\n" * (70 * 1024)}[bad]
    (d / "anchors" / "zeta.crt").write_bytes(body)
    s = pki.load_anchors(d)
    assert set(s.orgs()) == {"loadout", "acme"}
    assert "zeta" in s.unusable()
    fleet = fleet_identities(d)
    assert set(fleet) == {"n1", "a1"}           # zeta's node refused, the rest work
    with pytest.raises(ValueError):
        s.identify((d / "node-z1.crt").read_bytes())
    assert main(["pki", "--dir", str(d), "list-anchors"]) == 0
    out = capsys.readouterr().out
    assert "zeta" in out and "unusable" in out


def test_structural_anchor_problems_stay_global(tmp_path):
    d, loadout, acme = _rig(tmp_path)
    real = d / "anchors"
    real.rename(tmp_path / "elsewhere")
    real.symlink_to(tmp_path / "elsewhere")              # symlinked anchors dir
    with pytest.raises(ValueError):
        pki.load_anchors(d)
    real.unlink()
    real.write_bytes(b"")                                # not a dir
    with pytest.raises(ValueError):
        pki.load_anchors(d)
    real.unlink()
    (d / "ca.crt").write_bytes(b"garbage")               # ca.crt broken
    with pytest.raises(ValueError):
        pki.load_anchors(d)


@pytest.mark.parametrize("org", ["x.csr", "x.signing", "x.tmp"])
def test_reserved_suffix_org_names_refused(tmp_path, org):
    d, loadout, acme = _rig(tmp_path)
    with pytest.raises(ValueError):
        pki.add_anchor(d, org, pki.ensure_ca(tmp_path / "o").cert_pem)
    with pytest.raises(ValueError):
        node_renew.sign_pending(loadout, d, org=org)


def test_same_node_id_two_orgs_dropped_from_fleet(tmp_path):
    d, loadout, acme = _rig(tmp_path)
    loadout.issue_node("n1", grants=G).write(d, "node-n1")
    acme.issue_node("n1", grants=G).write(d, "acme-n1")
    loadout.issue_node("n2", grants=G).write(d, "node-n2")
    acme.issue_node("a1", grants=G).write(d, "node-a1")
    logged: list[tuple] = []
    fleet = fleet_identities(d, log=lambda *a: logged.append(a))
    assert "n1" not in fleet
    assert fleet["n2"].org == "loadout" and fleet["a1"].org == "acme"
    assert fleet["a1"].anchor_sha256 == _sha(acme.cert_pem)
    assert fleet["a1"].grants == G
    assert "n1" not in fleet_grants(d)
    assert set(fleet_grants(d)) == {"n2", "a1"}
    assert sum("n1" in a for a in logged) == 1, logged     # logged once, not per cert
    assert node_cert_info(d, "n1") is None


def test_same_org_two_certs_still_intersect(tmp_path):
    """Single-CA behaviour unchanged: two certs, one org -> the intersection."""
    d = tmp_path / "pki"
    ca = pki.ensure_ca(d)
    ca.issue_node("n1", grants=pki.NodeGrants(engines=("a", "b"))).write(d, "x")
    ca.issue_node("n1", grants=pki.NodeGrants(engines=("b", "c"))).write(d, "y")
    assert fleet_identities(d)["n1"].grants.engines == ("b",)
    assert fleet_grants(d)["n1"].engines == ("b",)


def test_node_cert_info_reports_org_and_anchor_sha(tmp_path):
    d, loadout, acme = _rig(tmp_path)
    issued = acme.issue_node("a1", grants=G)
    issued.write(d, "node-a1")
    info = node_cert_info(d, "a1")
    assert info is not None
    assert info.org == "acme"
    assert info.anchor_sha256 == _sha(acme.cert_pem)
    assert info.sha256 == _sha(issued.cert_pem) == node_cert_sha256(d, "a1")
    assert info.pem == issued.cert_pem
    assert node_cert_info(d, "nobody") is None


def _acme_node(d: Path, acme: pki.CertAuthority, node: str = "a1"):
    csr, key = make_csr(node)
    cert = acme.sign_node_csr(csr, node_id=node, grants=G)
    (d / f"node-{node}.crt").write_bytes(cert)
    return cert, key


def _queue(d: Path, node: str, cert: bytes, key) -> bytes:
    csr, _ = make_csr(node)
    at = int(time.time())
    node_renew.queue_csr(d, node, csr, cert_pem=cert, issued_at=at,
                         signature=node_renew.sign_renew_proof(key, node, csr.decode(), at))
    return csr


def test_acme_renew_queues_under_renew_acme(tmp_path):
    d, loadout, acme = _rig(tmp_path)
    cert, key = _acme_node(d, acme)
    csr = _queue(d, "a1", cert, key)
    assert (d / "renew" / "acme" / "a1.csr").is_file()
    assert not (d / "renew" / "a1.csr").exists()
    assert json.loads((d / "renew" / "acme" / "a1.csr").read_text())["csr_pem"] == csr.decode()
    # a loadout node still queues at the top level, exactly as before
    lcsr, lkey = make_csr("n1")
    lcert = loadout.sign_node_csr(lcsr, node_id="n1", grants=G)
    (d / "node-n1.crt").write_bytes(lcert)
    _queue(d, "n1", lcert, lkey)
    assert (d / "renew" / "n1.csr").is_file()
    assert not (d / "renew" / "acme" / "n1.csr").exists()


def test_sign_pending_loadout_leaves_acme_queue_untouched(tmp_path):
    d, loadout, acme = _rig(tmp_path)
    cert, key = _acme_node(d, acme)
    _queue(d, "a1", cert, key)
    queued = d / "renew" / "acme" / "a1.csr"
    before = queued.read_bytes()
    # the loadout CA host drains ITS queue only: the acme CSR is neither signed nor discarded
    out = node_renew.sign_pending(loadout, d, days=7)
    assert all(n != "a1" for n, _ in out), out
    assert queued.read_bytes() == before
    assert (d / "node-a1.crt").read_bytes() == cert
    # the acme CA host signs it, from its own dir, with the ingress dir as a node dir
    out = node_renew.sign_pending(acme, tmp_path / "acme", days=7, node_dirs=[d], org="acme")
    assert out == [("a1", "renewed")]
    assert not queued.exists()
    assert pki.load_anchors(d).identify((d / "node-a1.crt").read_bytes()).org == "acme"
    assert (d / "node-a1.crt").read_bytes() != cert


def test_revoke_for_one_org_leaves_other_orgs_queue(tmp_path):
    d, loadout, acme = _rig(tmp_path)
    cert, key = _acme_node(d, acme, "n1")
    _queue(d, "n1", cert, key)
    # a loadout revoke of a same-named node must not delete acme's queued CSR
    assert node_renew.revoke(d, "n1") == []
    assert (d / "renew" / "acme" / "n1.csr").exists()
    assert (d / "node-n1.crt").exists()
    # acme's own revoke reaches acme's queue
    removed = node_renew.revoke(tmp_path / "acme", "n1", node_dirs=[d], org="acme")
    assert removed == [d / "node-n1.crt"]
    assert not (d / "renew" / "acme" / "n1.csr").exists()


def test_cli_add_anchor_and_list(tmp_path, capsys):
    from blastbox.host.cli import main
    d = tmp_path / "pki"
    pki.ensure_ca(d)
    acme = pki.ensure_ca(tmp_path / "acme")
    src = tmp_path / "acme" / "ca.crt"
    assert main(["pki", "--dir", str(d), "add-anchor", "--org", "acme",
                 "--cert", str(src)]) == 0
    assert (d / "anchors" / "acme.crt").read_bytes() == acme.cert_pem
    capsys.readouterr()
    assert main(["pki", "--dir", str(d), "list-anchors"]) == 0
    out = capsys.readouterr().out
    assert "loadout" in out and "acme" in out and _sha(acme.cert_pem) in out
    assert main(["pki", "--dir", str(d), "add-anchor", "--org", "loadout",
                 "--cert", str(src)]) == 1
    # renew-pending --org drains that org's queue only
    cert, key = _acme_node(d, acme)
    _queue(d, "a1", cert, key)
    assert main(["pki", "--dir", str(d), "renew-pending"]) == 0
    assert (d / "renew" / "acme" / "a1.csr").exists()
    capsys.readouterr()
    assert main(["pki", "--dir", str(tmp_path / "acme"), "renew-pending", "--org", "acme",
                 "--node-dir", str(d)]) == 0
    assert capsys.readouterr().out.strip() == "a1: renewed"


def test_liveness_enrolled_nodes_include_other_orgs(tmp_path):
    from blastbox.host.node_liveness import enrolled_nodes
    d, loadout, acme = _rig(tmp_path)
    loadout.issue_node("n1", grants=G).write(d, "node-n1")
    acme.issue_node("a1", grants=G).write(d, "node-a1")
    acme.issue_node("n2", grants=G).write(d, "node-n2")
    loadout.issue_node("n2", grants=G).write(d, "node-n2-l")
    got = enrolled_nodes(d)
    assert set(got) == {"n1", "a1"}          # n2 is under two orgs: not a fleet member
    assert got["a1"].grants == G


def test_liveness_monitor_sees_anchor_changes(tmp_path):
    from blastbox.host.jobs.memory import InMemoryJobStore
    from blastbox.host.node_liveness import InMemoryLivenessStore, LivenessMonitor
    d, loadout, acme = _rig(tmp_path)
    acme.issue_node("a1", grants=G).write(d, "node-a1")
    m = LivenessMonitor(liveness=InMemoryLivenessStore(), job_store=InMemoryJobStore(),
                        pki_dir=d, clock=lambda: 1000.0)
    sig = m._pki_signature()
    (d / "anchors" / "acme.crt").unlink()
    assert m._pki_signature() != sig


def test_conflicts_logged_once_per_distinct_conflict(tmp_path):
    d, loadout, acme = _rig(tmp_path)
    loadout.issue_node("n1", grants=G).write(d, "node-n1")
    acme.issue_node("n1", grants=G).write(d, "acme-n1")
    loadout.issue_node("n3", grants=pki.NodeGrants(engines=("a",))).write(d, "n3-x")
    loadout.issue_node("n3", grants=pki.NodeGrants(engines=("b",))).write(d, "n3-y")
    logged: list[tuple] = []
    for _ in range(3):
        fleet_identities(d, log=lambda *a: logged.append(a))
    assert sum("n1" in a for a in logged) == 1, logged
    assert sum("n3" in a for a in logged) == 1, logged
    # a NEW conflict is still logged
    acme.issue_node("n2", grants=G).write(d, "acme-n2")
    loadout.issue_node("n2", grants=G).write(d, "node-n2")
    fleet_identities(d, log=lambda *a: logged.append(a))
    assert sum("n2" in a for a in logged) == 1, logged


def test_renew_pending_org_acme_on_loadout_ca_leaves_queue(tmp_path, capsys):
    from blastbox.host.cli import main
    d, loadout, acme = _rig(tmp_path)
    cert, key = _acme_node(d, acme)
    _queue(d, "a1", cert, key)
    q = d / "renew" / "acme" / "a1.csr"
    before = q.read_bytes()
    out = node_renew.sign_pending(loadout, d, org="acme")
    assert any(o.startswith("error") for _, o in out), out
    assert q.read_bytes() == before
    assert main(["pki", "--dir", str(d), "renew-pending", "--org", "acme"]) != 0
    assert q.read_bytes() == before and (d / "node-a1.crt").read_bytes() == cert


def test_revoke_org_acme_on_loadout_ca_leaves_queue(tmp_path, capsys):
    from blastbox.host.cli import main
    d, loadout, acme = _rig(tmp_path)
    cert, key = _acme_node(d, acme)
    _queue(d, "a1", cert, key)
    q = d / "renew" / "acme" / "a1.csr"
    with pytest.raises(node_renew.PartialRevoke):
        node_renew.revoke(d, "a1", org="acme")
    assert q.exists()
    assert main(["pki", "--dir", str(d), "revoke-node", "--node-id", "a1",
                 "--org", "acme"]) != 0
    assert q.exists() and (d / "node-a1.crt").exists()
    # the acme CA host, via the CLI, does revoke it
    assert main(["pki", "--dir", str(tmp_path / "acme"), "revoke-node", "--node-id", "a1",
                 "--org", "acme", "--node-dir", str(d)]) == 0
    assert not q.exists() and not (d / "node-a1.crt").exists()


def test_liveness_org_conflict_ignores_expired_certs(tmp_path):
    from blastbox.host.node_liveness import enrolled_nodes
    d, loadout, acme = _rig(tmp_path)
    loadout.issue_node("n1", grants=G, days=1).write(d, "node-n1-old")
    acme.issue_node("n1", grants=G, days=7).write(d, "node-n1")
    # 1 day + 1 h on: the loadout cert is expired (inside the grace window), acme valid
    later = time.time() + 86400 + 3600
    got = enrolled_nodes(d, now=later)
    assert "n1" in got
