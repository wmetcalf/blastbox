"""M9: net_up returns the evidence a signed receipt carries -- the uplink generation, a digest of
the blackhole set ACTUALLY installed in the jail's netns, and the allow list ACTUALLY routed.

Each value is checked against the simulated kernel's own route table (the FakeNet routes the
helper's argv produced), never against the helper's bookkeeping, so a digest of what the helper
MEANT to install cannot pass for what it did."""
from __future__ import annotations

import hashlib
import json

import pytest

from blastbox.host import attest
from blastbox.host.runtime import fc_jail_helper as h
from blastbox.host.runtime.fc_jail import JailClient

from .test_fc_jail_net import JID, NSID_OFFSET, UPLINK, UPNS, NetEnv
from .test_fc_jail_net_hardening import _addr

_NS = f"bbfcj-{JID}"


def _installed_blackholes(fake, ns: str) -> "list[str]":
    return [dst for rns, kind, dst, _ in fake.routes if rns == ns and kind == "blackhole"]


def _installed_allow(fake, ns: str) -> "list[str]":
    # via-routes to the gateway, other than the default route
    return [kind for rns, kind, _, dev in fake.routes
            if rns == ns and kind not in ("blackhole", "default") and dev == h.UP_NAME]


def _env(tmp_path, allow=()):
    e = NetEnv(tmp_path)
    if allow:
        up = h.Uplink(name=UPLINK, netns=UPNS, allow=tuple(allow), exit="tor")
        e.helper.cfg = h.HelperConfig(**{**e.cfg.__dict__, "uplinks": (up,)})
        e.helper._uplinks = {UPLINK: up}
    return e


@pytest.fixture
def cleanup():
    envs: list[NetEnv] = []
    yield envs
    for e in envs:
        for j in list(e.helper._jails.values()):
            if j.proc is not None and j.proc.poll() is None:
                j.proc.kill()
                j.proc.wait(5)


def _net_up(e: NetEnv) -> dict:
    e.gen()
    jail, _ = e.spawn_restore()
    jail.sealed = True
    reply, _ = e.helper.op_net_up(e.owner, {"op": "net_up", "jail": JID}, [])
    return reply


def test_net_up_reports_the_digest_of_the_installed_blackholes(tmp_path, cleanup):
    e = _env(tmp_path)
    cleanup.append(e)
    reply = _net_up(e)
    holes = _installed_blackholes(e.fake, _NS)
    assert holes, "a networked jail always blackholes the pools"
    want = hashlib.sha256(json.dumps(sorted(set(holes)), separators=(",", ":")).encode())
    assert reply["blackholes_sha256"] == want.hexdigest()
    # ...which is exactly the signer's own definition (one digest, one spelling).
    assert reply["blackholes_sha256"] == attest.blackholes_sha256(holes)
    assert reply["netns_id"] == 555 + NSID_OFFSET
    assert reply["allow"] == []


def test_net_up_reports_the_allow_list_actually_routed(tmp_path, cleanup):
    e = _env(tmp_path, allow=("192.168.0.0/16", "10.20.0.0/16"))
    cleanup.append(e)
    reply = _net_up(e)
    assert reply["allow"] == sorted(_installed_allow(e.fake, _NS)) == ["10.20.0.0/16",
                                                                        "192.168.0.0/16"]
    assert reply["blackholes_sha256"] == attest.blackholes_sha256(
        _installed_blackholes(e.fake, _NS))


def test_a_late_host_address_closes_its_allow_and_the_evidence_says_so(tmp_path, cleanup):
    """A host address appearing inside an allowed block before net_up re-blackholes the block
    (the host blackhole wins): the evidence must show the block NOT routed, and the digest must
    cover the blackholes net_up added, not just the spawn-time set."""
    e = _env(tmp_path, allow=("192.168.0.0/16", "10.20.0.0/16"))
    cleanup.append(e)
    e.gen()
    jail, _ = e.spawn_restore()
    jail.sealed = True
    spawn_holes = sorted(set(_installed_blackholes(e.fake, _NS)))
    e.fake.host_addrs = [_addr("192.168.5.10")]
    reply, _ = e.helper.op_net_up(e.owner, {"op": "net_up", "jail": JID}, [])
    holes = _installed_blackholes(e.fake, _NS)
    assert "192.168.5.10/32" in holes and "192.168.0.0/16" in holes
    assert reply["allow"] == ["10.20.0.0/16"] == sorted(_installed_allow(e.fake, _NS))
    assert reply["blackholes_sha256"] == attest.blackholes_sha256(holes)
    assert reply["blackholes_sha256"] != attest.blackholes_sha256(spawn_holes)


def test_the_client_passes_the_new_evidence_through(monkeypatch):
    reply = {"uplink": UPLINK, "netns_id": 7, "uplink_addr": "10.251.0.1",
             "state_digest": "a" * 64, "blackholes_sha256": "b" * 64,
             "allow": ["10.0.0.0/8"], "unrelated": "dropped"}
    client = JailClient.__new__(JailClient)
    monkeypatch.setattr(client, "call", lambda op, **kw: (reply, []), raising=False)
    got = client.net_up(JID)
    assert got["blackholes_sha256"] == "b" * 64 and got["allow"] == ["10.0.0.0/8"]
    assert "unrelated" not in got


def test_an_older_helpers_reply_gives_exactly_the_old_evidence(monkeypatch):
    reply = {"uplink": UPLINK, "netns_id": 7, "uplink_addr": "10.251.0.1",
             "state_digest": "a" * 64}
    client = JailClient.__new__(JailClient)
    monkeypatch.setattr(client, "call", lambda op, **kw: (reply, []), raising=False)
    assert client.net_up(JID) == {**reply, "exit": None}   # PR5's exit key, nothing new
    assert attest.net_up_record(client.net_up(JID)) is None



def test_configure_network_carries_the_helpers_m9_evidence_to_the_receipt(tmp_path):
    """RC10: the runtime's configure_network must pass the helper's whole net_up reply through
    (``**up``): projecting it onto the pre-M9 keys would make every networked warm receipt omit
    net_up silently. Driven through the REAL FcSnapshotRuntime.configure_network."""
    from .test_fc_net_restore import TOR, _GuestHelper, _handle, _NetJail, _runtime

    digest = attest.blackholes_sha256(["10.250.0.0/28", "169.254.0.0/16"])

    class _M9Jail(_NetJail):
        def net_up(self, jail_id):
            return {**super().net_up(jail_id), "blackholes_sha256": digest,
                    "allow": ["10.20.0.0/16"]}

    jail = _M9Jail(tmp_path)
    rt = _runtime(tmp_path, [_handle(jail, _GuestHelper(), "j1")])
    slot = rt.spawn()
    assert rt.is_ready(slot)
    jail.order.append("seal")
    evidence = rt.configure_network(slot, TOR)
    handle = rt._get(slot.slot_id)
    for got in (evidence, handle.net_evidence):
        assert got["blackholes_sha256"] == digest and got["allow"] == ["10.20.0.0/16"]
    assert attest.net_up_record(evidence) == {"uplink": UPLINK, "gen": 555,
                                              "blackholes_sha256": digest,
                                              "allow": ["10.20.0.0/16"]}


def test_the_verifiers_uplink_grammar_is_the_helpers():
    """client.verify keeps the helper's UPLINK_NAME_RE literal (it never imports the host stack).
    If the helper's grammar ever changes, the verifier must change with it, or genuine receipts
    get refused."""
    from blastbox.client import verify as v

    assert v._UPLINK_NAME.pattern == h.UPLINK_NAME_RE.pattern
    up = h.Uplink(name="mail-tor-2", netns=UPNS, exit="tor")   # the helper accepts it ...
    assert v._UPLINK_NAME.fullmatch(up.name)                    # ... and so does the verifier
