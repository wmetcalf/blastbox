from __future__ import annotations

import pytest

from blastbox.host.jobs.memory import InMemoryJobStore
from blastbox.host.node_liveness import (
    InMemoryLivenessStore, RedisLivenessStore, SqlLivenessStore, build_liveness_store,
    safe_record_claim, safe_record_heartbeat)


@pytest.fixture(params=["mem", "sql"])
def store(request, tmp_path):
    if request.param == "mem":
        return InMemoryLivenessStore()
    from blastbox.host.jobs.sql_store import SqlJobStore
    return SqlLivenessStore(SqlJobStore(f"sqlite:///{tmp_path}/t.db"))


def test_round_trip_and_columns_are_independent(store):
    store.record_claim("a", "clamav", 10.0)
    snap = store.snapshot()["a"]
    assert snap.last_claim_at == 10.0 and snap.last_heartbeat_at is None and snap.body is None
    store.record_heartbeat("a", {"agent_version": "1"}, 20.0)
    snap = store.snapshot()["a"]
    assert (snap.last_heartbeat_at, snap.last_claim_at) == (20.0, 10.0)
    assert snap.body == {"agent_version": "1"}
    store.record_claim("a", None, 30.0)
    snap = store.snapshot()["a"]
    assert (snap.last_heartbeat_at, snap.last_claim_at) == (20.0, 30.0)
    assert snap.body == {"agent_version": "1"}


def test_sql_upserts_one_row(tmp_path):
    from blastbox.host.jobs.sql_store import SqlJobStore
    js = SqlJobStore(f"sqlite:///{tmp_path}/t.db")
    s = build_liveness_store(js)
    assert isinstance(s, SqlLivenessStore)
    for i in range(3):
        s.record_heartbeat("a", {"i": i}, float(i))
    with js.connection() as c:
        assert c.execute("SELECT COUNT(*) FROM node_liveness").fetchone()[0] == 1
    assert s.snapshot()["a"].body == {"i": 2}


def test_build_falls_back_to_memory():
    assert isinstance(build_liveness_store(InMemoryJobStore()), InMemoryLivenessStore)


class FakeRedis:
    def __init__(self):
        self.h = {}

    def hset(self, k, mapping):
        self.h.setdefault(k, {}).update({a.encode(): b.encode() for a, b in mapping.items()})

    def scan_iter(self, match, count):
        return [k for k in self.h if k.startswith(match[:-1])]

    def hgetall(self, k):
        return self.h[k]


def test_redis_round_trip():
    s = RedisLivenessStore(FakeRedis())
    s.record_heartbeat("n1", {"x": 1}, 5.0)
    s.record_claim("n1", "boxjs", 6.0)
    r = s.snapshot()["n1"]
    assert (r.last_heartbeat_at, r.last_claim_at, r.last_claim_engine, r.body) == (
        5.0, 6.0, "boxjs", {"x": 1})


def test_writes_are_best_effort():
    class Boom:
        def record_heartbeat(self, *a): raise RuntimeError("down")
        def record_claim(self, *a): raise RuntimeError("down")
        def snapshot(self): return {}

    assert safe_record_heartbeat(Boom(), "a", {}, 1.0) is False
    assert safe_record_claim(Boom(), "a", None, 1.0) is False


def test_redis_claim_with_no_engine_clears_the_engine():
    s = RedisLivenessStore(FakeRedis())
    s.record_claim("n1", "boxjs", 6.0)
    s.record_claim("n1", None, 7.0)
    r = s.snapshot()["n1"]
    assert (r.last_claim_at, r.last_claim_engine) == (7.0, None)


def test_memory_fallback_warns(caplog):
    import logging
    with caplog.at_level(logging.WARNING, logger="blastbox.node_liveness"):
        build_liveness_store(InMemoryJobStore())
    assert any("in memory only" in r.getMessage() for r in caplog.records)


@pytest.mark.parametrize("kind", ["mem", "sql", "redis"])
def test_claims_are_kept_per_engine_on_every_backend(kind, tmp_path):
    if kind == "mem":
        s = InMemoryLivenessStore()
    elif kind == "sql":
        from blastbox.host.jobs.sql_store import SqlJobStore
        s = SqlLivenessStore(SqlJobStore(f"sqlite:///{tmp_path}/t.db"))
    else:
        s = RedisLivenessStore(FakeRedis())
    s.record_claim("a", "clamav", 10.0)
    s.record_claim("a", "boxjs", 12.0)
    s.record_claim("a", None, 14.0)
    s.record_claim("a", "clamav", 16.0)
    r = s.snapshot()["a"]
    assert dict(r.claims) == {"clamav": 16.0, "boxjs": 12.0, "": 14.0}
    assert r.last_claim_at == 16.0


def test_sql_store_survives_a_failed_table_create_and_retries(tmp_path):
    """A transient DDL failure at startup (two ingresses racing CREATE on postgres) must not
    leave this process on a private in-memory store for good."""
    from blastbox.host.jobs.sql_store import SqlJobStore
    js = SqlJobStore(f"sqlite:///{tmp_path}/t.db")
    real = js.connection
    fail = [True]

    def flaky():
        if fail[0]:
            fail[0] = False
            raise RuntimeError("transient")
        return real()
    js.connection = flaky
    s = build_liveness_store(js)
    assert isinstance(s, SqlLivenessStore)
    s.record_heartbeat("a", {"x": 1}, 5.0)
    assert s.snapshot()["a"].last_heartbeat_at == 5.0


def test_resource_samples_are_optional_bounded_and_expire(tmp_path):
    from pydantic import ValidationError

    from blastbox.host.ingress.node_claim import HeartbeatBody
    from blastbox.host.node_liveness import LivenessConfig, LivenessMonitor

    assert HeartbeatBody().resources is None
    metrics = dict(cpu_percent=12.3, cpu_count=12, memory_percent=60, memory_total_bytes=2**34,
                   disk_percent=50, disk_total_bytes=2**40)
    for invalid in (dict(cpu_percent=float("nan")), dict(disk_percent=105), dict(cpu_count=True),
                    dict(memory_total_bytes=-1)):
        with pytest.raises(ValidationError):
            HeartbeatBody(resources={**metrics, **invalid})
    store = InMemoryLivenessStore()
    store.record_heartbeat("mac", HeartbeatBody(resources=metrics).model_dump(), 100.0)
    now = 101.0
    monitor = LivenessMonitor(liveness=store, job_store=InMemoryJobStore(), pki_dir=tmp_path,
                              cfg=LivenessConfig(silent_after_s=90),
                              clock=lambda: now)
    assert monitor.as_json()["nodes"][0]["resources"] == metrics
    now += 100
    assert "resources" not in monitor.as_json()["nodes"][0]


def test_engine_claim_and_guest_are_scoped(tmp_path):
    from blastbox.host.node_liveness import LivenessConfig, LivenessMonitor
    store = InMemoryLivenessStore()
    store.record_heartbeat("linux", {"goos": "linux", "engines": [
        {"name": "validator", "execution_os": "windows"}, {"name": "other"}]}, 100.0)
    store.record_claim("linux", "validator", 101.0)
    monitor = LivenessMonitor(liveness=store, job_store=InMemoryJobStore(), pki_dir=tmp_path,
                              cfg=LivenessConfig(silent_after_s=90), clock=lambda: 102.0)
    node = monitor.as_json()["nodes"][0]
    assert node["host_os"] == "linux"
    engines = {e["name"]: e for e in node["engines"]}
    assert engines["validator"]["last_claim_at"] == 101.0
    assert engines["validator"]["execution_os"] == "windows"
    assert engines["other"]["last_claim_at"] is None
