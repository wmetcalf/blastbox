"""JobStore factory — select the backing store from ``BLASTBOX_DATABASE_URL``.

``blastbox serve`` (ingress) and ``blastbox dispatch`` run as SEPARATE processes; an
in-memory store is per-process, so jobs submitted to ``serve`` are invisible to ``dispatch``
unless both point at a SHARED store. This factory wires that one knob into both CLIs.
"""
from __future__ import annotations

import logging
import os
from pathlib import Path
from urllib.parse import urlparse

from blastbox.host.jobs.base import JobStore
from blastbox.host.jobs.memory import InMemoryJobStore

_log = logging.getLogger(__name__)
_warned_in_memory = False


def build_job_store_from_env(env: dict[str, str] | None = None) -> JobStore:
    """Return the JobStore selected by ``BLASTBOX_DATABASE_URL``.

    - unset                        -> ``InMemoryJobStore`` (SINGLE-PROCESS only — warns once,
                                      because ``serve`` + ``dispatch`` won't share it)
    - ``sqlite://`` / ``postgresql://`` (``postgres://``) -> ``SqlJobStore``
    - ``redis://`` / ``rediss://`` -> ``RedisJobStore``
    - ``https://`` / ``http://``    -> ``HttpJobStore`` — a NODE with no database
      credentials, claiming through the control plane, which authorises per engine from its
      own certificate store (#178). This is the scheme a federated node should use: it is
      not a faster database, it is a SMALLER surface (no create, no delete, no enumerate).
    """
    e = os.environ if env is None else env
    url = e.get("BLASTBOX_DATABASE_URL", "").strip()
    if not url:
        global _warned_in_memory
        if not _warned_in_memory:
            _warned_in_memory = True
            _log.warning(
                "BLASTBOX_DATABASE_URL unset -> in-memory JobStore; `blastbox serve` and "
                "`blastbox dispatch` are SEPARATE processes and will NOT share it. Set "
                "BLASTBOX_DATABASE_URL (sqlite:///path, postgresql://..., or redis://...) "
                "for any multi-process deployment."
            )
        return InMemoryJobStore()

    scheme = urlparse(url).scheme.lower()
    if scheme in ("http", "https"):
        # Deliberately the SAME variable rather than a new one. A node either talks to the
        # database or to the control plane -- never both -- so making it a choice of value
        # makes the exclusivity structural. A separate BLASTBOX_CONTROL_PLANE_URL could be
        # set alongside a DSN, and then which one wins is a question with no good answer.
        from blastbox.host.jobs.http_store import HttpJobStore

        # Whether a SERVING process may hold one of these is decided in build_app, structurally
        # -- by the store's type -- not here by an environment flag. An earlier guard keyed on
        # BLASTBOX_ROLE, which nothing ever set, so it never fired.
        if scheme == "http":
            _log.warning(
                "BLASTBOX_DATABASE_URL is http:// -- the node's certificate authenticates "
                "it to the control plane, but the LINK is unencrypted, so job records and "
                "session tokens cross the network in clear. Use https:// outside a trusted "
                "local socket.")
        return HttpJobStore(
            url,
            cert_path=e.get("BLASTBOX_NODE_CERT") or None,
            key_path=e.get("BLASTBOX_NODE_KEY") or None,
            ca_path=e.get("BLASTBOX_NODE_CA") or None,
            # This mapping is the configuration. If it omits the key or the CA, they are
            # derived from the certificate beside it -- never from the ambient process, which
            # would pair an injected certificate with somebody else's key.
            env_only=env is None,
            # Held claims are persisted here so a restarted node can release or fail them.
            # Beside the job trees by default: the same disk, the same owner, the same mode.
            # The DEFAULT is namespaced by node identity (``.node-claims/<node_id>``): a cold
            # and a warm dispatcher sharing a job_root would otherwise each settle the other's
            # LIVE claims as restart orphans. An explicit BLASTBOX_NODE_CLAIMS_DIR is used as
            # given; either way the dir is flock'd for the process lifetime.
            claims_dir=(e.get("BLASTBOX_NODE_CLAIMS_DIR") or "").strip() or Path(
                (e.get("BLASTBOX_JOB_ROOT") or "").strip() or "/var/lib/blastbox/jobs")
            / ".node-claims",
            claims_dir_per_node=not (e.get("BLASTBOX_NODE_CLAIMS_DIR") or "").strip(),
        )

    if scheme in ("redis", "rediss"):
        import redis  # type: ignore[import-not-found]

        from blastbox.host.jobs.redis_store import RedisJobStore

        # NOTE: RedisJobStore list()/count()/claim_next() are O(N) in the live job count
        # (full scan_iter + decode; no server-side ORDER BY/LIMIT). Fine for modest histories
        # bounded by the TTL; for LARGE/high-throughput deployments prefer Postgres
        # (postgresql://...), whose SqlJobStore pushes the window + COUNT down into the query.
        #
        # BLASTBOX_REDIS_TTL_SECONDS overrides the per-key expiry (default 24h). The on-disk
        # job dir under BLASTBOX_JOB_ROOT is reaped by the store-driven retention sweeper, which
        # can only see jobs that still have a Redis key — so if a key TTL-expires before the
        # sweeper runs, its dir is orphaned (no record left for retention/API-delete). Keep the
        # Redis TTL >= BLASTBOX_JOB_RETENTION_SECONDS, or set BLASTBOX_REDIS_TTL_SECONDS=0 to
        # disable key expiry entirely and let retention own all cleanup.
        redis_kwargs: dict[str, int] = {}
        ttl_raw = e.get("BLASTBOX_REDIS_TTL_SECONDS", "").strip()
        if ttl_raw:
            try:
                ttl_val = int(ttl_raw)
            except ValueError:
                _log.warning(
                    "BLASTBOX_REDIS_TTL_SECONDS=%r is not an integer; using the store default",
                    ttl_raw,
                )
            else:
                if ttl_val < 0:
                    _log.warning(
                        "BLASTBOX_REDIS_TTL_SECONDS=%r is negative; using the store default "
                        "(set 0 to disable key expiry)",
                        ttl_raw,
                    )
                else:
                    redis_kwargs["ttl_seconds"] = ttl_val
        return RedisJobStore(redis.from_url(url), **redis_kwargs)

    from blastbox.host.jobs.sql_store import SqlJobStore

    return SqlJobStore(url)
