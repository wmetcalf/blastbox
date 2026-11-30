"""A job's ``placement: {orgs, nodes?}`` -- whose hardware may run the submitter's sample.

The model, the store round-trip, the submit form field, the node-write allowlist and the
DB-backed dispatcher's own guard. The hand-over check over HTTP is in
tests/host/ingress/test_node_claim_placement.py.
"""
from __future__ import annotations

import json
import subprocess
import time

import fakeredis
import pytest

from blastbox.host.blobs.base import BlobFetchError
from blastbox.host.dispatch import Dispatcher
from blastbox.host.ingress.node_claim import NODE_WRITABLE_FIELDS
from blastbox.host.jobs.base import (
    Job,
    JobStatus,
    parse_placement,
    placement_nodes,
    placement_orgs,
)
from blastbox.host.jobs.memory import InMemoryJobStore
from blastbox.host.jobs.redis_store import RedisJobStore
from blastbox.host.jobs.sql_store import SqlJobStore
from blastbox.host.pki import DEFAULT_ORG
from tests.host.ingress.test_app import _make_client
from tests.host.test_dispatch import _ENGINE_NAME, _engine_spec, _fake_runtime, _limits, _make_job

# --- parse_placement ------------------------------------------------------------------------


def test_parse_placement_valid():
    assert parse_placement(None) is None
    assert parse_placement({"orgs": ["loadout"]}) == {"orgs": ["loadout"]}
    # sorted and unique
    assert parse_placement({"orgs": ["loadout", "acme", "acme"]}) == {"orgs": ["acme", "loadout"]}
    # the form field is a JSON string
    assert parse_placement('{"orgs": ["acme"]}') == {"orgs": ["acme"]}
    assert parse_placement({"orgs": ["o"] * 1}) == {"orgs": ["o"]}
    assert len(parse_placement({"orgs": [f"o{i}" for i in range(32)]})["orgs"]) == 32


def test_parse_placement_dedupes_before_the_bounds():
    # 33 entries but 32 distinct orgs: within bounds once deduplicated
    assert len(parse_placement({"orgs": [f"o{i}" for i in range(32)] + ["o0"]})["orgs"]) == 32
    assert len(parse_placement({"orgs": ["a"], "nodes": [f"n{i}" for i in range(256)]
                                + ["n0"] * 10})["nodes"]) == 256


def test_parse_placement_refuses_unknown_key():
    with pytest.raises(ValueError):
        parse_placement({"orgs": ["a"], "allow": []})


@pytest.mark.parametrize("raw", [
    {},                                         # orgs is required
    {"orgs": []},                               # 1-32 orgs
    {"orgs": [f"o{i}" for i in range(33)]},
    {"orgs": "loadout"},                        # a list, not a string
    {"orgs": ["Loadout"]},                      # node-id shape: lowercase
    {"orgs": ["-bad"]},
    {"orgs": ["a/b"]},
    {"orgs": [""]},
    {"orgs": [1]},
    {"orgs": ["x" * 64]},
    {"orgs": ["acme\n"]},                       # `$` matches before a trailing newline
    "not json",
    "[]",
    '"loadout"',
    ["loadout"],
    42,
])
def test_parse_placement_refuses_empty_and_bad_org(raw):
    with pytest.raises(ValueError):
        parse_placement(raw)


def test_parse_placement_nodes_valid_and_empty_normalised():
    assert parse_placement({"orgs": ["loadout"], "nodes": ["toolz3-fc", "toolz2-fc",
                                                          "toolz2-fc"]}) == {
        "orgs": ["loadout"], "nodes": ["toolz2-fc", "toolz3-fc"]}
    # an empty nodes list means org-only, and is normalised away
    assert parse_placement({"orgs": ["loadout"], "nodes": []}) == {"orgs": ["loadout"]}
    assert len(parse_placement({"orgs": ["a"],
                                "nodes": [f"n{i}" for i in range(256)]})["nodes"]) == 256


@pytest.mark.parametrize("nodes", [
    ["Toolz2"], ["a b"], [""], ["../x"], [7], "toolz2-fc", [f"n{i}" for i in range(257)],
    ["y" * 64], ["toolz2-fc\n"],
])
def test_parse_placement_refuses_bad_node_id(nodes):
    with pytest.raises(ValueError):
        parse_placement({"orgs": ["loadout"], "nodes": nodes})


def test_placement_id_shape_is_the_node_id_shape():
    from blastbox.host import pki
    from blastbox.host.jobs import base

    assert "^" + base._PLACEMENT_ID_RE.pattern + "$" == pki._NODE_ID_RE.pattern


def test_malformed_stored_placement_admits_nobody():
    job = Job.new(engine="clamav", filename="f")
    job.placement = {"nodes": ["n1"]}                  # no orgs
    assert placement_orgs(job) == frozenset()
    job.placement = {"orgs": ["loadout"], "nodes": "n1"}   # nodes not a list
    assert placement_nodes(job) and "n1" not in placement_nodes(job)


def test_placement_kept_public_but_not_sent_to_a_node():
    job = Job.new(engine="clamav", filename="f")
    job.placement = {"orgs": ["acme"], "nodes": ["n1"]}
    assert "placement" not in job.to_node_dict()
    assert job.to_public_dict()["placement"] == {"orgs": ["acme"], "nodes": ["n1"]}


def test_placement_helpers_default_is_loadout_only():
    job = Job.new(engine="clamav", filename="f")
    assert placement_orgs(job) == frozenset({DEFAULT_ORG}) == frozenset({"loadout"})
    assert placement_nodes(job) == frozenset()
    job.placement = {"orgs": ["acme", "loadout"], "nodes": ["n1"]}
    assert placement_orgs(job) == frozenset({"acme", "loadout"})
    assert placement_nodes(job) == frozenset({"n1"})


# --- stores ---------------------------------------------------------------------------------


def _stores(tmp_path):
    return [InMemoryJobStore(),
            SqlJobStore(f"sqlite:///{tmp_path / 'jobs.db'}"),
            RedisJobStore(fakeredis.FakeRedis(), ttl_seconds=3600)]


def test_placement_round_trips_all_stores(tmp_path):
    for store in _stores(tmp_path):
        a = Job.new(engine="clamav", filename="f")
        a.placement = {"orgs": ["acme", "loadout"], "nodes": ["toolz2-fc"]}
        b = Job.new(engine="clamav", filename="g")
        store.create(a)
        store.create(b)
        assert store.get(a.job_id).placement == a.placement, type(store).__name__
        assert store.get(b.job_id).placement is None, type(store).__name__
        # survives a claim + update (the redis/sql rewrite paths)
        claimed = store.claim_next()
        assert claimed is not None
        want = {a.job_id: a.placement, b.job_id: None}[claimed.job_id]
        assert claimed.placement == want, type(store).__name__
        store.update(a.job_id, error="x")
        assert store.get(a.job_id).placement == a.placement, type(store).__name__


def test_sql_store_migrates_a_placement_column_into_an_old_table(tmp_path):
    import sqlite3

    db = tmp_path / "old.db"
    SqlJobStore(f"sqlite:///{db}")                  # today's table, then take the column away
    conn = sqlite3.connect(db)
    conn.execute("ALTER TABLE jobs DROP COLUMN placement")
    conn.commit()
    conn.close()
    store = SqlJobStore(f"sqlite:///{db}")
    job = Job.new(engine="clamav", filename="f")
    job.placement = {"orgs": ["acme"]}
    store.create(job)
    assert store.get(job.job_id).placement == {"orgs": ["acme"]}


# --- submit -----------------------------------------------------------------------------------


def _submit(client, **data):
    return client.post("/v1/jobs", data={"engine": "clippyshot", **data},
                       files={"file": ("x.docx", b"data", "application/octet-stream")})


def test_submit_with_placement_form_field(tmp_path):
    client, store = _make_client(tmp_path)
    r = _submit(client, placement=json.dumps({"orgs": ["loadout", "acme"],
                                              "nodes": ["toolz2-fc"]}))
    assert r.status_code == 202, r.text
    assert store.get(r.json()["job_id"]).placement == {"orgs": ["acme", "loadout"],
                                                      "nodes": ["toolz2-fc"]}
    r = _submit(client)
    assert r.status_code == 202, r.text
    assert store.get(r.json()["job_id"]).placement is None


@pytest.mark.parametrize("bad", [
    "{", json.dumps({"orgs": []}), json.dumps({"orgs": ["a"], "allow": []}),
    json.dumps({"orgs": ["BAD"]}), json.dumps({"orgs": ["a"], "nodes": ["BAD"]}),
    "x" * 70_000,
])
def test_submit_bad_placement_400(tmp_path, bad):
    client, store = _make_client(tmp_path)
    r = _submit(client, placement=bad)
    assert r.status_code == 400, r.text
    assert store.list() == []


# --- node writes ----------------------------------------------------------------------------


def test_placement_not_node_writable():
    assert "placement" not in NODE_WRITABLE_FIELDS


# --- DB-backed dispatcher guard ---------------------------------------------------------------


class _RecordingBlobs:
    def __init__(self):
        self.fetched: list[str] = []

    def put_sample(self, sha256, src): ...

    def get_sample(self, sha256, dest):
        self.fetched.append(sha256)
        raise BlobFetchError("recorded, not served")

    def put_output(self, job_id, out_dir): ...
    def open_output(self, job_id, name): ...
    def delete_job(self, job_id): ...


def _clean_env(monkeypatch):
    for k in ("BLASTBOX_NODE_ORG", "BLASTBOX_NODE_ID", "BLASTBOX_PLACEMENT_NODE_ID",
              "BLASTBOX_NODE_CERT"):
        monkeypatch.delenv(k, raising=False)


def _dispatcher(store, tmp_path, blobs, ran):
    def runner(*a, **kw):
        ran.append(a)
        return subprocess.CompletedProcess(a[0], 0, "", "")

    return Dispatcher(job_store=store, engines={_ENGINE_NAME: _engine_spec()}, limits=_limits(),
                      job_root=tmp_path, runtime_selector=_fake_runtime,
                      subprocess_runner=runner, blob_store=blobs,
                      warm_requeue_backoff_s=0.0)


@pytest.mark.parametrize("env,placement", [
    ({}, {"orgs": ["acme"]}),                                         # default org loadout
    ({"BLASTBOX_NODE_ORG": "acme"}, None),                            # absent == loadout
    ({"BLASTBOX_NODE_ORG": "acme"}, {"orgs": ["loadout"]}),
    ({"BLASTBOX_PLACEMENT_NODE_ID": "toolz3-fc"}, {"orgs": ["loadout"], "nodes": ["toolz2-fc"]}),
    # the sizer's host slug is NOT a placement identity
    ({"BLASTBOX_NODE_ID": "toolz2-fc"}, {"orgs": ["loadout"], "nodes": ["toolz2-fc"]}),
    ({}, {"orgs": ["loadout"], "nodes": ["toolz2-fc"]}),              # unset id = not listed
])
def test_db_dispatcher_requeues_foreign_placement(tmp_path, monkeypatch, env, placement):
    _clean_env(monkeypatch)
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    store = InMemoryJobStore()
    job = _make_job()
    job.input_sha256 = "a" * 64
    job.placement = placement
    store.create(job)
    blobs, ran = _RecordingBlobs(), []
    before = time.time()
    assert _dispatcher(store, tmp_path, blobs, ran).dispatch_once() is True
    after = store.get(job.job_id)
    assert after.status == JobStatus.QUEUED
    assert after.claim_id is None
    assert after.claimable_after is not None and after.claimable_after > before
    assert after.placement == placement
    assert blobs.fetched == [] and ran == []
    assert not (tmp_path / job.job_id / "input").exists()


@pytest.mark.parametrize("env,placement", [
    ({}, None),
    ({"BLASTBOX_NODE_ORG": "acme"}, {"orgs": ["acme", "loadout"]}),
    ({"BLASTBOX_PLACEMENT_NODE_ID": "toolz2-fc"}, {"orgs": ["loadout"], "nodes": ["toolz2-fc"]}),
])
def test_db_dispatcher_runs_allowed_placement(tmp_path, monkeypatch, env, placement):
    """The guard must not fire for work this node may run: it gets as far as materialising."""
    _clean_env(monkeypatch)
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    store = InMemoryJobStore()
    job = _make_job()
    job.input_sha256 = "a" * 64
    job.placement = placement
    store.create(job)
    blobs, ran = _RecordingBlobs(), []
    _dispatcher(store, tmp_path, blobs, ran).dispatch_once()
    assert blobs.fetched == ["a" * 64]


def test_db_dispatcher_does_not_rejudge_a_node_claim(tmp_path, monkeypatch):
    """A `node:` claim was judged by the ingress against the node's VERIFIED org. An acme node
    that never set BLASTBOX_NODE_ORG must not bounce the acme job the ingress gave it."""
    _clean_env(monkeypatch)
    store = InMemoryJobStore()
    job = _make_job()
    job.input_sha256 = "a" * 64
    job.placement = {"orgs": ["acme"]}
    store.create(job)
    real = store.claim_next

    def as_node(**kw):
        got = real(**kw)
        if got is not None:
            store.update(got.job_id, claim_id="node:" + (got.claim_id or ""))
            got = store.get(got.job_id)
        return got

    monkeypatch.setattr(store, "claim_next", as_node)
    blobs, ran = _RecordingBlobs(), []
    _dispatcher(store, tmp_path, blobs, ran).dispatch_once()
    assert blobs.fetched == ["a" * 64], "the guard re-judged a claim the ingress had made"


def test_vm_dispatcher_requeues_foreign_placement(tmp_path, monkeypatch):
    from blastbox.host.runtime.vm_dispatch import VmJobDispatcher

    _clean_env(monkeypatch)
    store = InMemoryJobStore()
    job = Job.new(engine="authenticode", filename="f.dll")
    job.placement = {"orgs": ["acme"]}
    store.create(job)
    ran: list = []
    d = VmJobDispatcher(store, str(tmp_path), lambda p: (ran.append(p), ({}, True))[1],
                        engine="authenticode")
    before = time.time()
    assert d._claim_is_ours(store.claim_next()) is False
    got = store.get(job.job_id)
    assert got.status is JobStatus.QUEUED and got.claim_id is None
    assert got.claimable_after is not None and got.claimable_after > before
    assert ran == []
    # and the default org's work still runs there
    other = Job.new(engine="authenticode", filename="g.dll")
    store.create(other)
    assert d._claim_is_ours(store.claim_next()) is True


def test_node_cert_cn_is_the_placement_identity(tmp_path, monkeypatch):
    """With BLASTBOX_NODE_CERT set, the certificate's CN names this host -- not any env id."""
    from blastbox.host import pki
    from blastbox.host.jobs.base import placement_node_id

    _clean_env(monkeypatch)
    d = tmp_path / "pki"
    pki.ensure_ca(d).issue_node("toolz2-fc", grants=pki.NodeGrants(engines=("clamav",))).write(
        d, "node-toolz2-fc")
    monkeypatch.setenv("BLASTBOX_PLACEMENT_NODE_ID", "toolz9-fc")
    monkeypatch.setenv("BLASTBOX_NODE_CERT", str(d / "node-toolz2-fc.crt"))
    assert placement_node_id() == "toolz2-fc"
    # set but unreadable: listed nowhere, never a fall-back to the env id
    monkeypatch.setenv("BLASTBOX_NODE_CERT", str(d / "missing.crt"))
    assert placement_node_id() == ""
    monkeypatch.delenv("BLASTBOX_NODE_CERT")
    assert placement_node_id() == "toolz9-fc"
    monkeypatch.setenv("BLASTBOX_PLACEMENT_NODE_ID", "Not An Id")
    assert placement_node_id() == ""


def test_postgres_adds_the_placement_column_idempotently():
    store = SqlJobStore.__new__(SqlJobStore)
    store._driver = "postgres"
    from blastbox.host.jobs import sql_store

    store._existing_columns = lambda conn: set(sql_store._COLUMNS) - {"placement"}  # type: ignore[method-assign]
    ran: list[str] = []

    class _Conn:
        def execute(self, sql, *a):
            ran.append(sql)

    store._ensure_columns(_Conn())
    assert ran == ["ALTER TABLE jobs ADD COLUMN IF NOT EXISTS placement TEXT"]


# --- a placement refusal must not starve local work ------------------------------------------

_N_FOREIGN = 6


def _wall_then_local(store):
    t0 = time.time()
    foreign = []
    for i in range(_N_FOREIGN):
        j = _make_job()
        j.input_sha256 = "a" * 64
        j.placement = {"orgs": ["globex"]}
        j.created_at = t0 - 100 + i
        store.create(j)
        foreign.append(j.job_id)
    local = _make_job()
    local.input_sha256 = "b" * 64
    local.created_at = t0
    store.create(local)
    return foreign, local


def test_db_dispatcher_placement_refusals_do_not_starve_local_work(tmp_path, monkeypatch):
    _clean_env(monkeypatch)
    store = InMemoryJobStore()
    foreign, local = _wall_then_local(store)
    blobs = _RecordingBlobs()
    # the DEFAULT warm_requeue_backoff_s (1 s): a sleep per refusal is half of the starvation
    d = Dispatcher(job_store=store, engines={_ENGINE_NAME: _engine_spec()}, limits=_limits(),
                   job_root=tmp_path, runtime_selector=_fake_runtime,
                   subprocess_runner=lambda *a, **k: subprocess.CompletedProcess(a[0], 0, "", ""),
                   blob_store=blobs)
    t0 = time.monotonic()
    for _ in range(_N_FOREIGN + 1):
        d.dispatch_once()
        if blobs.fetched:
            break
    assert blobs.fetched == ["b" * 64], "the local job was never reached"
    assert time.monotonic() - t0 < 1.0, "a placement requeue slept"
    # the refusal is permanent on this host: once eligible again, they are not re-claimed
    claimed: list[str] = []
    real = store.claim_next

    def watching(**kw):
        got = real(**kw)
        if got is not None:
            claimed.append(got.job_id)
        return got

    monkeypatch.setattr(store, "claim_next", watching)
    for jid in foreign:
        store.update(jid, claimable_after=None)
    for _ in range(_N_FOREIGN):
        d.dispatch_once()
    assert not set(claimed) & set(foreign), "a placement-refused job was claimed again"


def test_vm_dispatcher_placement_refusals_do_not_starve_local_work(tmp_path, monkeypatch):
    from blastbox.host.runtime.vm_dispatch import VmJobDispatcher

    _clean_env(monkeypatch)
    store = InMemoryJobStore()
    foreign, local = _wall_then_local(store)
    d = VmJobDispatcher(store, str(tmp_path), lambda p: ({}, True), engine=_ENGINE_NAME)
    got = None
    for _ in range(_N_FOREIGN + 1):
        job = d._claim_next_job()
        if job is not None and d._claim_is_ours(job):
            got = job
            break
    assert got is not None and got.job_id == local.job_id
    for jid in foreign:
        store.update(jid, claimable_after=None)
    store.update(local.job_id, status=JobStatus.DONE)
    for _ in range(_N_FOREIGN):
        assert d._claim_next_job() is None, "a placement-refused job was claimed again"


def test_refused_set_is_bounded_and_pruned_once_not_queued():
    from blastbox.host.jobs.base import PlacementRefusedSet

    s = PlacementRefusedSet(limit=3)
    for i in range(5):
        s.add(f"j{i}")
    assert s.ids() == ("j0", "j1", "j2")           # full: the OLDEST (the wall's head) kept
    store = InMemoryJobStore()
    for jid, st in (("j0", JobStatus.QUEUED), ("j1", JobStatus.DONE)):
        store.create(Job(job_id=jid, engine="e", filename="f", status=st, created_at=0.0))
    s.prune(store, force=True)                     # j2 no longer exists, j1 is terminal
    assert s.ids() == ("j0",)
    s.add("j9")                                    # pruning made room again
    assert s.ids() == ("j0", "j9")


def test_cert_pem_not_read_for_a_job_without_nodes(tmp_path, monkeypatch):
    """Identity only matters for `nodes`; an org-only job must not cost a PEM read + parse."""
    from blastbox.host import pki
    from blastbox.host.jobs import base

    _clean_env(monkeypatch)
    d = tmp_path / "pki"
    pki.ensure_ca(d).issue_node("toolz2-fc", grants=pki.NodeGrants(engines=("clamav",))).write(
        d, "node-toolz2-fc")
    monkeypatch.setenv("BLASTBOX_NODE_CERT", str(d / "node-toolz2-fc.crt"))
    reads: list[str] = []
    real = base._read_cert_cn
    monkeypatch.setattr(base, "_read_cert_cn", lambda p: (reads.append(p), real(p))[1])
    base._CN_CACHE.clear()
    job = Job.new(engine="clamav", filename="f")
    job.placement = {"orgs": ["loadout"]}
    assert base.local_placement_refusal(job) is None
    assert reads == []
    # with nodes: read once, then served from the (path, mtime_ns, size) cache
    job.placement = {"orgs": ["loadout"], "nodes": ["toolz2-fc"]}
    assert base.local_placement_refusal(job) is None
    assert base.local_placement_refusal(job) is None
    assert len(reads) == 1


@pytest.mark.parametrize("kind", ["db", "vm"])
def test_a_full_refused_set_keeps_the_head_of_the_wall(tmp_path, monkeypatch, kind):
    """The OLDEST refused ids are what oldest-first `claim_next` offers next. Evicting them when
    the set is full put the head of the wall back in front of local work on every pass."""
    from blastbox.host.jobs.base import PlacementRefusedSet
    from blastbox.host.runtime.vm_dispatch import VmJobDispatcher

    _clean_env(monkeypatch)
    limit = 2
    store = InMemoryJobStore()
    t0 = time.time()
    foreign = []
    for i in range(limit + 3):
        j = _make_job()
        j.input_sha256 = "a" * 64
        j.placement = {"orgs": ["globex"]}
        j.created_at = t0 - 100 + i
        store.create(j)
        foreign.append(j.job_id)
    local = _make_job()
    local.input_sha256 = "b" * 64
    local.created_at = t0
    store.create(local)

    if kind == "db":
        blobs = _RecordingBlobs()
        d = _dispatcher(store, tmp_path, blobs, [])

        def poll():
            d.dispatch_once()
            return bool(blobs.fetched)
    else:
        d = VmJobDispatcher(store, str(tmp_path), lambda p: ({}, True), engine=_ENGINE_NAME)

        def poll():
            job = d._claim_next_job()
            return job is not None and d._claim_is_ours(job) and job.job_id == local.job_id
    d._placement_refused = PlacementRefusedSet(limit=limit)

    def polls_to_local(cap):
        for n in range(1, cap + 1):
            if poll():
                return n
        return None

    assert polls_to_local(len(foreign) + 1) is not None          # first pass: judge them all
    assert d._placement_refused.ids() == tuple(foreign[:limit]), "the head was evicted"
    # time passes: every deferral expires and the local job is queued again
    if kind == "db":
        blobs.fetched.clear()
    for jid in [*foreign, local.job_id]:
        store.update(jid, status=JobStatus.QUEUED, claim_id=None, claimable_after=None)
    # the excluded head is skipped by the store; only the overflow is walked again
    assert polls_to_local(len(foreign) - limit + 1) is not None, "local work starved"
