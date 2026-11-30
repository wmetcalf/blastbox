"""Startup race: two processes initialising one new sqlite file (WAL switch / DDL locks)."""

from __future__ import annotations

import sqlite3
import threading
import time
from pathlib import Path

from blastbox.host.jobs.sql_store import SqlJobStore


def _hold_write_lock(db: Path) -> sqlite3.Connection:
    """A sibling process mid-migration: rollback-journal file with an open write transaction.

    SQLite answers the WAL switch with SQLITE_BUSY immediately here (the busy handler is not
    consulted), which is exactly what sql_store hit at startup.
    """
    holder = sqlite3.connect(db, isolation_level=None, check_same_thread=False)
    holder.execute("CREATE TABLE t(a)")
    holder.execute("BEGIN IMMEDIATE")
    holder.execute("INSERT INTO t VALUES(1)")
    return holder


def test_init_survives_write_lock_held_by_another_connection(tmp_path: Path) -> None:
    db = tmp_path / "race.db"
    holder = _hold_write_lock(db)

    def release() -> None:
        time.sleep(1.0)
        holder.execute("COMMIT")

    t = threading.Thread(target=release)
    t.start()
    try:
        store = SqlJobStore(f"sqlite:///{db}")  # old code: OperationalError: database is locked
    finally:
        t.join()
        holder.close()
    with store.connection() as conn:
        assert conn.execute("PRAGMA journal_mode").fetchone()[0].lower() == "wal"


def test_wal_failure_after_budget_still_raises(tmp_path: Path, monkeypatch) -> None:
    import pytest

    db = tmp_path / "stuck.db"
    holder = _hold_write_lock(db)
    monkeypatch.setattr(SqlJobStore, "_WAL_RETRY_BUDGET_S", 0.3)
    monkeypatch.setattr(SqlJobStore, "_INIT_RETRY_BUDGET_S", 0.3)
    try:
        with pytest.raises(sqlite3.OperationalError, match="locked"):
            SqlJobStore(f"sqlite:///{db}")
    finally:
        holder.close()
