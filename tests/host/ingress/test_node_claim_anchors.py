"""The node-claim routes over a multi-anchor PKI dir (pull-everywhere Task 6)."""
from __future__ import annotations

import base64
import time

import pytest

from blastbox.host import node_auth, pki
from blastbox.host.ingress import node_claim as nc
from tests.host.ingress.test_node_claim import (
    _claim, auth, client, open_session, queued, token_for)

G = pki.NodeGrants(engines=("clamav",))


@pytest.fixture
def store():
    from blastbox.host.jobs.memory import InMemoryJobStore
    return InMemoryJobStore()


def _rig(tmp_path):
    d = tmp_path / "pki"
    loadout = pki.ensure_ca(d)
    acme = pki.ensure_ca(tmp_path / "acme")
    pki.add_anchor(d, "acme", acme.cert_pem)
    loadout.issue_node("alpha", grants=G).write(d, "node-alpha")
    acme.issue_node("a1", grants=G).write(d, "node-a1")
    return d, loadout, acme


def test_session_and_claim_for_acme_node(tmp_path, store):
    d, _, _ = _rig(tmp_path)
    c = client(store, d)
    queued(store, "job-1")
    # placed on acme: an unplaced job is {"orgs": ["loadout"]} and acme may not take it (Task 7)
    store.update("job-1", placement={"orgs": ["acme"]})
    r = _claim(c, d, "a1", engine="clamav")
    assert r.status_code == 200, r.text
    assert r.json()["node_id"] == "a1" and r.json()["node_org"] == "acme"
    queued(store, "job-2")
    r = _claim(c, d, "alpha", engine="clamav")
    assert r.status_code == 200, r.text
    assert "node_org" not in r.json()               # default org: the v1 shape, unchanged


def test_single_ca_claim_reports_loadout(tmp_path, store):
    d = tmp_path / "pki"
    pki.ensure_ca(d).issue_node("alpha", grants=G).write(d, "node-alpha")
    c = client(store, d)
    queued(store)
    r = _claim(c, d, "alpha", engine="clamav")
    assert r.status_code == 200 and "node_org" not in r.json()


def test_removed_anchor_revokes_within_ttl(tmp_path, store, monkeypatch):
    d, _, _ = _rig(tmp_path)
    c = client(store, d)
    tok = token_for(c, d, "a1")
    assert c.post("/v1/nodes/claim", json={}, headers=auth(tok)).status_code == 204
    (d / "anchors" / "acme.crt").unlink()
    real = time.time
    monkeypatch.setattr(time, "time", lambda: real() + nc._GRANTS_CACHE_TTL_S + 1)
    queued(store)
    r = c.post("/v1/nodes/claim", json={"engine": "clamav"}, headers=auth(tok))
    assert r.status_code == 403, r.text
    assert store.get("job-1").claim_id is None
    # loadout nodes are unaffected
    assert _claim(c, d, "alpha", engine="clamav").status_code == 200


def test_foreign_org_cert_cannot_open_a_session_as_another_orgs_node(tmp_path, store):
    """acme's CA minting a cert named like a LOADOUT node must not borrow its grants."""
    d, _, acme = _rig(tmp_path)
    acme.issue_node("alpha", grants=G).write(tmp_path, "forged-alpha")
    c = client(store, d)
    ch = c.get("/v1/nodes/challenge").json()["challenge"]
    sig = base64.b64encode(node_auth.sign_claim(
        (tmp_path / "forged-alpha.key").read_bytes(), ch, node_auth.SCOPE_CLAIM_NEXT,
        "alpha")).decode()
    r = c.post("/v1/nodes/session", json={
        "cert_pem": (tmp_path / "forged-alpha.crt").read_text(), "challenge": ch,
        "signature": sig})
    assert r.status_code == 403, r.text
    # the real alpha still gets in
    assert open_session(c, d, "alpha").status_code == 200


def test_dual_org_node_id_is_refused(tmp_path, store):
    d, _, acme = _rig(tmp_path)
    acme.issue_node("alpha", grants=G).write(d, "acme-alpha")
    c = client(store, d)
    queued(store)
    # Not in the fleet: a default-org session may open (it grants nothing) ...
    r = open_session(c, d, "alpha")
    assert r.status_code == 200, r.text
    # ... and every authenticated request is then refused.
    r = c.post("/v1/nodes/claim", json={"engine": "clamav"},
               headers=auth(r.json()["token"]))
    assert r.status_code == 403, r.text
    assert store.get("job-1").claim_id is None


def test_removed_anchor_revokes_immediately(tmp_path, store):
    """No clock jump: removing the anchor changes the cache signature."""
    d, _, _ = _rig(tmp_path)
    c = client(store, d)
    tok = token_for(c, d, "a1")
    assert c.post("/v1/nodes/claim", json={}, headers=auth(tok)).status_code == 204
    (d / "anchors" / "acme.crt").unlink()
    assert c.post("/v1/nodes/claim", json={}, headers=auth(tok)).status_code == 403


def test_garbage_anchor_leaves_other_orgs_working(tmp_path, store):
    d, _, _ = _rig(tmp_path)
    zeta = pki.ensure_ca(tmp_path / "zeta")
    zeta.issue_node("z1", grants=G).write(d, "node-z1")
    (d / "anchors" / "zeta.crt").write_bytes(b"garbage")
    c = client(store, d)                      # startup is NOT refused
    queued(store)
    assert _claim(c, d, "alpha", engine="clamav").status_code == 200
    assert open_session(c, d, "z1").status_code == 403


def test_globally_unusable_anchors_answer_503(tmp_path, store):
    d, _, _ = _rig(tmp_path)
    c = client(store, d)
    tok = token_for(c, d, "alpha")
    (d / "anchors").rename(tmp_path / "moved")
    (d / "anchors").symlink_to(tmp_path / "moved")
    assert c.post("/v1/nodes/claim", json={}, headers=auth(tok)).status_code == 503
    assert c.post("/v1/nodes/heartbeat", json={}, headers=auth(tok)).status_code == 503


def test_claim_receipt_is_bound_to_org():
    s = b"k" * 32
    r = node_auth.claim_receipt("j", "c", "n1", org="acme", secret=s)
    node_auth.check_claim_receipt(r, "j", "c", "n1", org="acme", secret=s)
    with pytest.raises(node_auth.ClaimRefused):
        node_auth.check_claim_receipt(r, "j", "c", "n1", org="loadout", secret=s)


def test_issue_session_requires_org():
    with pytest.raises(TypeError):
        node_auth.issue_session("n1", secret=b"k" * 32)  # type: ignore[call-arg]


def test_session_token_is_bound_to_org_and_refused_after_reenrolment(tmp_path, store):
    """A session minted for acme/n1 must not survive n1 being re-enrolled under loadout."""
    d, loadout, acme = _rig(tmp_path)
    acme.issue_node("n1", grants=G).write(d, "node-n1")
    c = client(store, d)
    tok = token_for(c, d, "n1")
    assert c.post("/v1/nodes/claim", json={}, headers=auth(tok)).status_code == 204
    # re-enrol n1 under loadout (replace the acme cert)
    (d / "node-n1.crt").unlink()
    loadout.issue_node("n1", grants=G).write(d, "node-n1-loadout")
    queued(store)
    r = c.post("/v1/nodes/claim", json={"engine": "clamav"}, headers=auth(tok))
    assert r.status_code == 401, r.text          # stale session: re-handshake
    assert store.get("job-1").claim_id is None
    assert c.post("/v1/nodes/heartbeat", json={}, headers=auth(tok)).status_code == 401


def test_token_for_a_node_no_longer_in_the_fleet_is_refused(tmp_path, store):
    d, _, _ = _rig(tmp_path)
    c = client(store, d)
    tok = token_for(c, d, "a1")
    (d / "node-a1.crt").unlink()
    r = c.get("/v1/nodes/cert", headers=auth(tok))
    assert r.status_code == 403, r.text


def test_v1_token_bytes_unchanged_for_loadout_and_bound_for_other_orgs(tmp_path, store):
    """A loadout token is exactly the published v1 format (conformance/v1); the same
    layout minted as loadout is NOT accepted for a node enrolled under acme."""
    import hashlib
    import hmac

    d, _, _ = _rig(tmp_path)
    c = client(store, d)
    secret = node_auth.resolve_claim_secret(store, d)
    exp = repr(time.time() + 300)
    payload = b"\x00".join((b"blastbox/node-session/v1", b"alpha", exp.encode()))
    v1 = f"alpha:{exp}:{hmac.new(secret, payload, hashlib.sha256).hexdigest()}"
    assert v1 == node_auth.issue_session("alpha", org="loadout", secret=secret,
                                         now=float(exp) - node_auth.SESSION_TTL_S)
    assert c.post("/v1/nodes/claim", json={}, headers=auth(v1)).status_code == 204
    as_loadout = node_auth.issue_session("a1", org="loadout", secret=secret)
    assert c.post("/v1/nodes/claim", json={}, headers=auth(as_loadout)).status_code == 401
    real = token_for(c, d, "a1")                     # a1's real (acme) session works
    assert c.post("/v1/nodes/claim", json={}, headers=auth(real)).status_code == 204


def test_session_token_org_is_in_the_mac():
    s = b"k" * 32
    tok = node_auth.issue_session("n1", org="acme", secret=s)
    assert node_auth.verify_session(tok, secret=s, org="acme") == "n1"
    assert node_auth.session_node_id(tok) == "n1"
    assert tok.count(":") == 2                      # the v1 layout: no org field
    for wrong in ("loadout", "beta"):
        with pytest.raises(node_auth.ClaimRefused):
            node_auth.verify_session(tok, secret=s, org=wrong)
    lt = node_auth.issue_session("n1", org="loadout", secret=s)
    with pytest.raises(node_auth.ClaimRefused):
        node_auth.verify_session(lt, secret=s, org="acme")


def test_loadout_claim_receipt_is_v1_bytes():
    import hashlib
    import hmac
    s = b"k" * 32
    v1 = hmac.new(s, b"\x00".join((b"blastbox/claim-receipt/v1", b"j", b"c", b"n1")),
                  hashlib.sha256).hexdigest()
    assert node_auth.claim_receipt("j", "c", "n1", org="loadout", secret=s) == v1
    assert node_auth.claim_receipt("j", "c", "n1", org="acme", secret=s) != v1
