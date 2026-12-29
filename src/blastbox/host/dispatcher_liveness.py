"""Queue contact for local pull dispatchers.

Each claim loop gets a private writable directory. The queue API mounts
the directories read-only. No job data, credentials or network listeners.
"""
import heapq
import json
import math
import os
import time
import tempfile
from contextlib import contextmanager
from pathlib import Path

ROOT = Path("/run/loadout-claims")
_last = float("-inf")


def contact():
    """Run after a successful queue read, including an empty claim."""
    global _last
    now = time.monotonic()
    if now - _last < 2:
        return
    try:
        (ROOT / "poll").touch()
    except OSError:
        # Losing telemetry must never lose a claimed job.
        return
    _last = now


@contextmanager
def dispatching():
    """One exclusive lock per job. A crash releases it even if the file remains."""
    if os.name != "posix":
        yield
        return
    import fcntl
    try:
        stream = tempfile.NamedTemporaryFile(dir=ROOT, prefix=".starting-", delete=False)
    except OSError:
        yield
        return
    marker = Path(stream.name)
    try:
        with stream:
            try:
                # Publish only after locking. Readers cannot race startup.
                fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
                os.fchmod(stream.fileno(), 0o644)
                marker = marker.rename(marker.with_name("busy-" + marker.name[10:]))
            except OSError:
                pass
            yield
            # Publish successful completion before dropping the job lock. A
            # probe in the gap before claim_next must not see a dead worker.
            try:
                (ROOT / "completed").touch()
            except OSError:
                pass
    finally:
        try:
            marker.unlink()
        except OSError:
            pass


def _active(directory):
    import fcntl
    for marker in directory.glob("busy-*"):
        try:
            with marker.open("rb") as stream:
                fcntl.flock(stream, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except BlockingIOError:
            return True
        except OSError:
            continue
    return False


def _busy_heartbeat(engine, body):
    try:
        data = json.loads(body or "{}")
    except (ValueError, TypeError, RecursionError):
        return False
    caps = data.get("engines") if isinstance(data, dict) else None
    return isinstance(caps, list) and any(
        isinstance(cap, dict) and cap.get("name") == engine and cap.get("selftest_ok") is True
        and type(cap.get("busy")) is int and cap["busy"] > 0 for cap in caps)


def snapshot(workers, shared_store=None):
    """workers maps a stable id to the engine names its claim loop serves."""
    now = time.time()
    nodes = []
    busy_window = 45.0
    if shared_store is not None:
        from blastbox.host.node_liveness import heartbeat_interval_s
        busy_window = max(45.0, 1.5 * heartbeat_interval_s())

    def normalize(stamp):
        if not isinstance(stamp, (int, float)) or not math.isfinite(stamp) or stamp <= 0:
            return 0
        return now if now < stamp <= now + 1 else stamp

    def newest(*times):
        # A clock anomaly on one channel cannot cancel fresh independent proof.
        valid = [t for t in times if 0 < t <= now and now - t <= 45]
        return max(valid or times)

    def evidence(stamp, completed, busy_at):
        # Only a busy heartbeat has an extended lifetime. Ordinary polls and
        # completion timestamps cannot borrow it, even during a clock step.
        recent = newest(stamp, completed)
        if 0 < busy_at <= now and now - busy_at <= busy_window:
            return max(busy_at, recent if recent <= now else 0)
        return newest(recent, busy_at)

    def add(node, engines, stamp, active=False, heartbeat=None, completed=0):
        # Keep clock anomalies visible to worker_states as unknown.
        stamp = normalize(stamp)
        busy_at = (heartbeat or now) if active else 0
        nodes.append({"node_id": node, "last_heartbeat_at": evidence(stamp, completed, busy_at),
                      "dispatch_active": active, "last_claim_at": stamp, "last_completed_at": completed,
                      "engines": [{"name": e, "last_claim_at": stamp} for e in engines]})

    for name, names in workers.items():
        try:
            stamp = (ROOT / name / "poll").stat().st_mtime
        except FileNotFoundError:
            stamp = 0
        active = _active(ROOT / name)
        try:
            completed = (ROOT / name / "completed").stat().st_mtime
        except FileNotFoundError:
            completed = 0
        add(name, names, stamp, active, completed=normalize(completed))
    if shared_store is not None:
        # These installations have one job database per engine. The node
        # ingress records blank engine for a poll of its whole queue.
        engine, store = shared_store
        placeholder = "?" if store.param_style == "?" else "%s"
        with store.connection() as conn:
            rows = conn.execute(
                "SELECT c.node_id, c.at, n.last_heartbeat_at, n.body FROM ("
                "SELECT node_id, coalesce(max(CASE WHEN "
                f"at BETWEEN {placeholder} AND {placeholder} THEN at END), max(at)) AS at "
                "FROM node_liveness_claims "
                f"WHERE engine IN ('', {placeholder}) GROUP BY node_id "
                ") c LEFT JOIN node_liveness n ON n.node_id = c.node_id",
                (now - 45, now + 1, engine))

            # A node can report while we wait for the connection.
            now = time.time()

            def ranked():
                for node, stamp, heartbeat, body in rows:
                    heartbeat = normalize(heartbeat)
                    active = (heartbeat > 0 and 0 <= now - heartbeat <= busy_window
                              and _busy_heartbeat(engine, body))
                    claim = normalize(stamp)
                    if heartbeat > now and _busy_heartbeat(engine, body) and now - claim > 45:
                        # Preserve a clock anomaly as unknown, not a stale veto.
                        active = True
                    # Fresh contact sorts before clock anomalies, then stale peers.
                    fresh = (0 < claim <= now and now - claim <= 45) or (active and heartbeat <= now)
                    rank = (fresh, claim > now or (active and heartbeat > now), max(claim, heartbeat if active else 0))
                    yield (rank, node, claim, active, heartbeat)

            # Cap the response after considering busy heartbeats as well as polls.
            for _, node, stamp, active, heartbeat in heapq.nlargest(256, ranked()):
                if node in workers:
                    # One stable identity can have both local and shared contact.
                    local = next(n for n in nodes if n["node_id"] == node)
                    stamp = newest(stamp, local["last_claim_at"])
                    local["last_claim_at"] = stamp
                    if not local["dispatch_active"]:
                        local["last_heartbeat_at"] = evidence(
                            stamp, local["last_completed_at"], heartbeat if active else 0)
                        local["dispatch_active"] = active
                    for cap in local["engines"]:
                        if cap["name"] == engine:
                            cap["last_claim_at"] = stamp
                            break
                    else:
                        local["engines"].append({"name": engine, "last_claim_at": stamp})
                else:
                    add(node, [engine], stamp, active, heartbeat)
    for node_info in nodes:
        # No trustworthy claim age, but an independent completion or active
        # dispatch still proves availability. Leave isolated anomalies unknown.
        hb = node_info["last_heartbeat_at"]
        window = busy_window if node_info["dispatch_active"] else 45
        if node_info["last_claim_at"] > now and 0 < hb <= now and now - hb <= window:
            node_info["last_claim_at"] = 0
            for cap in node_info["engines"]:
                cap["last_claim_at"] = 0
    online = any(0 < n["last_heartbeat_at"] <= now and
                 now - n["last_heartbeat_at"] <= (busy_window if n["dispatch_active"] else 45)
                 for n in nodes)
    if not online and any(max(n["last_claim_at"], n["last_heartbeat_at"]) > now for n in nodes):
        online = None
    return {"generated_at": now, "alerts": [], "nodes": nodes,
            "config": {"claim_contact": True, "shared_claim_loop": True,
                       "worker_online": online, "busy_window_s": busy_window}}


CONFIG = Path("/etc/blastbox/dispatchers.json")


def dispatcher_route(store, *, authenticated):
    """Opt in on submission servers without a node PKI. Trust only operator config."""
    import re

    try:
        config = json.loads(CONFIG.read_text())
    except FileNotFoundError:
        return
    if not authenticated:
        raise ValueError("dispatcher telemetry requires an API key")

    def valid(value):
        return isinstance(value, str) and re.fullmatch(r"[a-z0-9][a-z0-9_.-]{0,62}", value)

    workers = config["workers"]
    if not isinstance(workers, dict) or not workers or not all(
            valid(worker) and isinstance(names, list) and names and all(map(valid, names))
            and len(set(names)) == len(names)
            for worker, names in workers.items()):
        raise ValueError("invalid dispatcher map")
    shared = config.get("shared")
    if shared is not None and (not valid(shared) or any(names != [shared] for names in workers.values())):
        raise ValueError("shared queue requires one engine")

    sql = None
    if shared:
        from blastbox.host.node_liveness import SqlLivenessStore
        if not hasattr(store, "connection"):
            raise ValueError("shared queue requires a SQL job store")
        sql = SqlLivenessStore(store)  # initialize before the first node ingress poll

    def install(app):
        @app.get("/v1/fleet/liveness", tags=["fleet"])
        def dispatcher_liveness():
            if sql is not None:
                sql._ensure()  # retry a transient first-boot DDL failure
            return snapshot(workers, (shared, store) if shared else None)

    return install
