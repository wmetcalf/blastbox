import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from blastbox.host import dispatcher_liveness as live


def register_dispatchers(app, store, *, authenticated):
    install = live.dispatcher_route(store, authenticated=authenticated)
    if install:
        install(app)


class ClaimTests(unittest.TestCase):
    def test_contact_requires_a_successful_read_and_expires(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            node = root / "winval"
            node.mkdir()
            workers = {"winval": ["authenticode"]}
            with patch.object(live, "ROOT", root):
                self.assertFalse(live.snapshot(workers)["config"]["worker_online"])
                with patch.object(live, "ROOT", node), patch.object(live, "_last", -100):
                    live.contact()
                view = live.snapshot(workers)
                self.assertTrue(view["config"]["worker_online"])
                with patch.object(live.time, "time", return_value=view["generated_at"] + 46):
                    self.assertFalse(live.snapshot(workers)["config"]["worker_online"])

    def test_shared_polls_keep_distinct_ages(self):
        from unittest.mock import MagicMock
        store = MagicMock()
        db = store.connection.return_value.__enter__.return_value
        db.execute.return_value = [("one", 100, None, None), ("two", 150, None, None)]
        with patch.object(live.time, "time", return_value=151):
            view = live.snapshot({}, ("redtusk", store))
        self.assertEqual([150, 100], [n["last_claim_at"] for n in view["nodes"]])
        self.assertTrue(view["config"]["worker_online"])

    def test_active_node_survives_shared_history_limit(self):
        import sqlite3
        from types import SimpleNamespace
        with sqlite3.connect(":memory:") as db:
            db.execute("CREATE TABLE node_liveness_claims(node_id TEXT, engine TEXT, at REAL)")
            db.execute("CREATE TABLE node_liveness(node_id TEXT, last_heartbeat_at REAL, body TEXT)")
            db.executemany("INSERT INTO node_liveness_claims VALUES (?, '', 1)",
                           [(f"a{i}",) for i in range(256)])
            db.execute("INSERT INTO node_liveness_claims VALUES ('z', 'redtusk', 100)")
            db.execute("INSERT INTO node_liveness_claims VALUES ('z', '', 1000)")
            store = SimpleNamespace(connection=lambda: db, param_style="?")
            with patch.object(live.time, "time", return_value=101):
                view = live.snapshot({}, ("redtusk", store))
            self.assertTrue(view["config"]["worker_online"])
            self.assertEqual(view["nodes"][0]["node_id"], "z")
            with patch.object(live.time, "time", return_value=98):
                self.assertIsNone(live.snapshot({}, ("redtusk", store))["config"]["worker_online"])
            db.execute("UPDATE node_liveness_claims SET at=2 WHERE node_id != 'z'")
            db.execute("UPDATE node_liveness_claims SET at=1 WHERE node_id='z'")
            db.execute("INSERT INTO node_liveness VALUES ('z', 100, ?)",
                       ('{"engines":[{"name":"redtusk","selftest_ok":true,"busy":1}]}',))
            with patch.object(live.time, "time", return_value=101):
                self.assertTrue(live.snapshot({}, ("redtusk", store))["config"]["worker_online"])

    def test_inflight_dispatch_does_not_age_out_or_fake_claims(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            node = root / "worker"
            node.mkdir()
            workers = {"worker": ["boxjs"]}
            with patch.object(live, "ROOT", node), live.dispatching():
                with patch.object(live, "ROOT", root):
                    view = live.snapshot(workers)
                    self.assertTrue(view["config"]["worker_online"])
                    self.assertEqual(view["nodes"][0]["last_claim_at"], 0)
            with patch.object(live, "ROOT", root):
                self.assertFalse(live.snapshot(workers)["nodes"][0]["dispatch_active"])

    def test_other_readers_do_not_look_busy(self):
        import fcntl
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            with (root / "busy-orphan").open("wb") as reader:
                fcntl.flock(reader, fcntl.LOCK_SH)
                self.assertFalse(live._active(root))

    def test_remote_busy_requires_recent_matching_heartbeat(self):
        from unittest.mock import MagicMock
        store = MagicMock()
        db = store.connection.return_value.__enter__.return_value
        body = '{"engines":[{"name":"redtusk","selftest_ok":true,"busy":1}]}'
        db.execute.return_value = [("remote", 1, 100, body)]
        with patch.object(live.time, "time", return_value=101):
            self.assertTrue(live.snapshot({}, ("redtusk", store))["config"]["worker_online"])
            self.assertFalse(live.snapshot({}, ("clippyshot", store))["config"]["worker_online"])
        with patch.object(live.time, "time", return_value=146):
            self.assertFalse(live.snapshot({}, ("redtusk", store))["config"]["worker_online"])

    def test_marker_is_locked_before_publication(self):
        import fcntl
        real_lock = fcntl.flock
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)

            def on_lock(stream, operation):
                if operation & fcntl.LOCK_EX:
                    self.assertTrue(Path(stream.name).name.startswith(".starting-"))
                real_lock(stream, operation)

            with patch.object(live, "ROOT", root), patch.object(fcntl, "flock", on_lock):
                with live.dispatching(), live.dispatching():
                    self.assertTrue(live._active(root))
                    markers = list(root.glob("busy-*"))
                    self.assertEqual(len(markers), 2)
                    self.assertTrue(all(path.stat().st_mode & 0o004 for path in markers))
                self.assertFalse(live._active(root))

    def test_successful_dispatch_bridges_the_next_poll_without_faking_a_claim(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            node = root / "worker"
            node.mkdir()
            workers = {"worker": ["boxjs"]}
            with patch.object(live, "ROOT", node), live.dispatching():
                pass
            with patch.object(live, "ROOT", root):
                view = live.snapshot(workers)
                self.assertEqual(view["nodes"][0]["last_claim_at"], 0)
                self.assertTrue(view["config"]["worker_online"])
                with patch.object(live.time, "time", return_value=view["generated_at"] + 46):
                    self.assertFalse(live.snapshot(workers)["config"]["worker_online"])

    def test_busy_heartbeat_during_query_and_duplicate_local_identity(self):
        from unittest.mock import MagicMock
        store = MagicMock()
        db = store.connection.return_value.__enter__.return_value
        body = '{"engines":[{"name":"redtusk","selftest_ok":true,"busy":1}]}'
        db.execute.return_value = [("local", 1, 102, body)]
        with patch.object(live.time, "time", side_effect=[100, 103]):
            view = live.snapshot({"local": ["redtusk"]}, ("redtusk", store))
        self.assertEqual(len(view["nodes"]), 1)
        self.assertTrue(view["config"]["worker_online"])

    def test_backwards_clock_step_is_unknown_not_offline(self):
        from unittest.mock import MagicMock
        store = MagicMock()
        db = store.connection.return_value.__enter__.return_value
        db.execute.return_value = [("worker", 1000, None, None)]
        with patch.object(live.time, "time", return_value=980):
            view = live.snapshot({}, ("redtusk", store))
        self.assertIsNone(view["config"]["worker_online"])
        self.assertGreater(view["nodes"][0]["last_claim_at"], view["generated_at"])

    def test_future_busy_heartbeat_or_completion_is_unknown(self):
        from unittest.mock import MagicMock
        store = MagicMock()
        db = store.connection.return_value.__enter__.return_value
        body = '{"engines":[{"name":"redtusk","selftest_ok":true,"busy":1}]}'
        db.execute.return_value = [("remote", 1, 120, body)]
        with patch.object(live.time, "time", return_value=100), tempfile.TemporaryDirectory() as d:
            self.assertIsNone(live.snapshot({}, ("redtusk", store))["config"]["worker_online"])
            root = Path(d)
            (root / "local").mkdir()
            (root / "local" / "completed").touch()
            with patch.object(live, "ROOT", root):
                self.assertIsNone(live.snapshot({"local": ["boxjs"]})["config"]["worker_online"])


def test_dispatcher_route(tmp_path, monkeypatch):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    import pytest

    config = tmp_path / "dispatchers.json"
    monkeypatch.setattr(live, "CONFIG", config)
    monkeypatch.setattr(live, "ROOT", tmp_path)
    app = FastAPI()
    register_dispatchers(app, None, authenticated=False)
    client = TestClient(app)
    assert client.get("/v1/fleet/liveness").status_code == 404
    config.write_text('{"workers":{"../bad":["test"]}}')
    with pytest.raises(ValueError):
        register_dispatchers(app, None, authenticated=True)
    config.write_text('{"workers":{"worker":["test"]}}')
    with pytest.raises(ValueError):
        register_dispatchers(app, None, authenticated=False)
    register_dispatchers(app, None, authenticated=True)
    assert client.get("/v1/fleet/liveness").json()["config"]["worker_online"] is False
    (tmp_path / "worker").mkdir()
    (tmp_path / "worker/poll").touch()
    assert client.get("/v1/fleet/liveness").json()["config"]["worker_online"] is True


def test_submission_auth_covers_contact(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient
    from blastbox.host.ingress.app import build_app
    from blastbox.host.jobs.memory import InMemoryJobStore

    config = tmp_path / "dispatchers.json"
    config.write_text('{"workers":{"worker":["test"]}}')
    monkeypatch.setattr(live, "CONFIG", config)
    monkeypatch.setattr(live, "ROOT", tmp_path)
    app = build_app(job_store=InMemoryJobStore(), job_root=tmp_path / "jobs",
                    api_key="secret", zip_password="")
    client = TestClient(app)
    path = "/v1/fleet/liveness"
    assert client.get(path).status_code == 401
    assert client.get(path, headers={"Authorization": "Bearer secret"}).json()["nodes"][0]["node_id"] == "worker"


def test_shared_queue_first_boot(tmp_path, monkeypatch):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from blastbox.host.jobs.sql_store import SqlJobStore
    import pytest

    config = tmp_path / "dispatchers.json"
    monkeypatch.setattr(live, "CONFIG", config)
    monkeypatch.setattr(live, "ROOT", tmp_path)
    store = SqlJobStore(f"sqlite:///{tmp_path}/db")
    for bad in ('{"Worker":["test"]}', '{"worker":["test","test"]}'):
        config.write_text('{"workers":' + bad + '}')
        with pytest.raises(ValueError):
            register_dispatchers(FastAPI(), store, authenticated=True)
    config.write_text('{"workers":{"worker":["test"]},"shared":"test"}')
    app = FastAPI()
    register_dispatchers(app, store, authenticated=True)
    client = TestClient(app)
    assert client.get("/v1/fleet/liveness").json()["config"]["worker_online"] is False


def test_future_shared_poll_does_not_hide_fresh_local_poll(tmp_path, monkeypatch):
    from unittest.mock import MagicMock
    monkeypatch.setattr(live, "ROOT", tmp_path)
    (tmp_path / "worker").mkdir()
    poll = tmp_path / "worker/poll"
    poll.touch()
    store = MagicMock()
    db = store.connection.return_value.__enter__.return_value
    db.execute.return_value = [("worker", poll.stat().st_mtime + 500, None, None)]
    view = live.snapshot({"worker": ["test"]}, ("test", store))
    assert view["config"]["worker_online"] is True
    assert view["nodes"][0]["last_claim_at"] == poll.stat().st_mtime


def test_future_completion_with_fresh_poll(tmp_path, monkeypatch):
    import os
    monkeypatch.setattr(live, "ROOT", tmp_path)
    node = tmp_path / "worker"
    node.mkdir()
    (node / "poll").touch()
    (node / "completed").touch()
    future = live.time.time() + 600
    os.utime(node / "completed", (future, future))
    assert live.snapshot({"worker": ["test"]})["config"]["worker_online"] is True


def test_long_heartbeat_interval(monkeypatch):
    from unittest.mock import MagicMock
    monkeypatch.setenv("BLASTBOX_NODE_HEARTBEAT_S", "60")
    store = MagicMock()
    db = store.connection.return_value.__enter__.return_value
    db.execute.return_value = [("n", 1, 100, '{"engines":[{"name":"test","busy":1,"selftest_ok":true}]}')]
    with patch.object(live.time, "time", return_value=160):
        db.execute.return_value = [("n", 260, 100, db.execute.return_value[0][-1])]
        view = live.snapshot({}, ("test", store))
        assert view["nodes"][0]["last_heartbeat_at"] == 100
        assert view["nodes"][0]["last_claim_at"] == 0
        assert live.snapshot({}, ("test", store))["config"]["worker_online"] is True


def test_bootstrap_retries_when_db_recovers(tmp_path, monkeypatch):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from blastbox.host.jobs.sql_store import SqlJobStore

    config = tmp_path / "dispatchers.json"
    config.write_text('{"workers":{"worker":["test"]},"shared":"test"}')
    monkeypatch.setattr(live, "CONFIG", config)
    monkeypatch.setattr(live, "ROOT", tmp_path)
    store = SqlJobStore(f"sqlite:///{tmp_path}/db")
    app = FastAPI()
    with patch.object(store, "connection", side_effect=OSError("busy")):
        register_dispatchers(app, store, authenticated=True)
    assert TestClient(app).get("/v1/fleet/liveness").status_code == 200


def test_multiple_capabilities_share_one_dispatch_loop(tmp_path, monkeypatch):
    monkeypatch.setattr(live, "ROOT", tmp_path)
    (tmp_path / "worker").mkdir()
    (tmp_path / "worker/poll").touch()
    view = live.snapshot({"worker": ["email-convert", "ics-ics-baby"]})
    assert view["config"]["shared_claim_loop"] is True
    node, = view["nodes"]
    assert len(node["engines"]) == 2
    assert all(cap["last_claim_at"] == node["last_claim_at"] for cap in node["engines"])
