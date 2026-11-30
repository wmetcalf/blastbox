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
    r = _claim(c, d, "a1", engine="clamav")
    assert r.status_code == 200, r.text
    assert r.json()["node_id"] == "a1" and r.json()["node_org"] == "acme"
    queued(store, "job-2")
    r = _claim(c, d, "alpha", engine="clamav")
    assert r.status_code == 200, r.text
    assert r.json()["node_org"] == "loadout"


def test_single_ca_claim_reports_loadout(tmp_path, store):
    d = tmp_path / "pki"
    pki.ensure_ca(d).issue_node("alpha", grants=G).write(d, "node-alpha")
    c = client(store, d)
    queued(store)
    r = _claim(c, d, "alpha", engine="clamav")
    assert r.status_code == 200 and r.json()["node_org"] == "loadout"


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
    r = open_session(c, d, "alpha")
    if r.status_code == 200:
        r = c.post("/v1/nodes/claim", json={"engine": "clamav"},
                   headers=auth(r.json()["token"]))
    assert r.status_code == 403, r.text
    assert store.get("job-1").claim_id is None
