"""Phase 2 (EMIT): the signed receipt carries the effective egress filters and the net_up
evidence, and they match what was ENFORCED.

Cold: net_filters is what the dispatcher handed netd -- read back from the exact ``docker run``
labels with netd's own parser (netwire.egress_filter_from_inspect) -- never re-derived from the
personality. Warm: the empty record (a filtered personality never routes warm) and, for a
networked FC restore, net_up from the helper's evidence. Every receipt here also passes the
CLIENT verifier, so nothing signed is something an upgraded verifier refuses."""
from __future__ import annotations

import json
import os
import sys
import subprocess

import pytest

from blastbox.client import verify as v
from blastbox.host import attest
from blastbox.host.dispatch import Dispatcher
from blastbox.host.jobs.base import JobStatus
from blastbox.host.jobs.memory import InMemoryJobStore
from blastbox.host.netwire import (FILTER_REPORT_LABEL, egress_filter_from_inspect,
                                   write_filter_report)

from .test_attest_dispatch import (_INPUT_SHA, _blobs, _clean_env, _dispatcher,  # noqa: F401
                                   _ENGINE_NAME, _limits, _make_valid_output_dir, _queue,
                                   _receipt_path, _verify, key)
from .test_dispatch_warm import FakeWarmPool, _make_slot, _start_fake_worker
from .test_dispatch_warm import _engine_spec as _warm_engine
from .test_dispatch_warm import _fake_runtime as _warm_runtime
from .test_dispatch_warm import _make_valid_output_dir as _warm_out

#: A hook the dispatcher tests set to look at the job dir when docker run is called.
_AT_DOCKER_RUN = None

NO_FILTER = {"egress_ports": [], "block_internal": False}


def _client_verify(key, body: dict, job) -> v.VerifiedReceipt:  # noqa: F811
    return v.verify_receipt(json.dumps(body), keys=v.load_pinned_keys(key.public_key_pem),
                            expect_job_id=job.job_id)


def _labels(argv: "list[str]") -> "dict[str, str]":
    out = {}
    for i, a in enumerate(argv):
        if a == "--label":
            k, _, val = argv[i + 1].partition("=")
            out[k] = val
        elif a.startswith("--label="):
            k, _, val = a[len("--label="):].partition("=")
            out[k] = val
    return out


def _cold(tmp_path, key, monkeypatch, decl, *, internal=None, healthy=False,  # noqa: F811
          netd="capable"):
    from blastbox.host.egress import Health

    monkeypatch.setenv("BLASTBOX_NETPOLICY_P", decl)
    store = InMemoryJobStore()
    job = _queue(tmp_path, store)
    out = tmp_path / "jobs" / job.job_id / "output"
    runs: list[list[str]] = []

    def run(argv, **kw):
        if argv[:3] == ["docker", "network", "inspect"]:
            val = (internal or {}).get(argv[-1])
            if val is None:
                return subprocess.CompletedProcess(argv, 1, "", "Error: No such network")
            return subprocess.CompletedProcess(argv, 0, val + "\n", "")
        if argv[:2] == ["docker", "run"]:
            runs.append(list(argv))
            if _AT_DOCKER_RUN is not None:
                _AT_DOCKER_RUN(argv, tmp_path / "jobs" / job.job_id)
            # netd handles the start event while the worker runs: a capable netd reports, with
            # its real writer, for the nonce on THIS container; v0.1.16 writes nothing.
            if netd == "capable":
                write_filter_report(str(tmp_path / "jobs"), _labels(argv))
            elif netd == "stale":
                write_filter_report(str(tmp_path / "jobs"), {
                    **_labels(argv), FILTER_REPORT_LABEL: "0" * 32})
            _make_valid_output_dir(out, input_sha256=_INPUT_SHA)
        return subprocess.CompletedProcess(argv, 0, "", "")

    d = _dispatcher(tmp_path, store, attest_key=key, engine_policy="p", runner=run)
    if healthy:
        monkeypatch.setattr(d, "_node_egress_health", lambda: Health(True, "ok"))
    assert d.dispatch_once() is True
    assert store.get(job.job_id).status == JobStatus.DONE, store.get(job.job_id).error
    body = json.loads(_receipt_path(tmp_path, job).read_bytes())
    doc = _verify(key, body)
    _client_verify(key, body, job)
    assert len(runs) == 1
    return doc, runs[0], job, body


def _as_enforced(argv) -> dict:
    ports, block = egress_filter_from_inspect({"Config": {"Labels": _labels(argv)}})
    return {"egress_ports": sorted(ports or ()), "block_internal": block}


def test_cold_signs_the_filters_it_handed_netd(tmp_path, key, monkeypatch):  # noqa: F811
    doc, argv, job, body = _cold(
        tmp_path, key, monkeypatch,
        "exit=wireguard,gateway=172.30.9.1,egress_ports=443 80 443,block_internal=1",
        internal={"bb-vpn": "true"}, healthy=True)
    assert doc["net_exit"] == "wireguard"
    assert doc["net_filters"] == {"egress_ports": [80, 443], "block_internal": True}
    assert doc["net_filters"] == _as_enforced(argv)      # exactly what netd reads
    r = _client_verify(key, body, job)
    assert r.network is not None
    assert r.network.filters == v.AttestedNetFilters((80, 443), True)
    assert "net_up" not in doc and r.network.net_up is None   # cold never has jail evidence


def test_cold_signs_ports_alone_and_block_internal_alone(tmp_path, key, monkeypatch):  # noqa: F811
    doc, argv, *_ = _cold(tmp_path, key, monkeypatch,
                          "exit=wireguard,gateway=172.30.9.1,block_internal=yes",
                          internal={"bb-vpn": "true"}, healthy=True)
    assert doc["net_filters"] == {"egress_ports": [], "block_internal": True} == _as_enforced(argv)


def test_cold_without_filters_signs_the_empty_record(tmp_path, key, monkeypatch):  # noqa: F811
    doc, argv, *_ = _cold(tmp_path, key, monkeypatch, "exit=inetsim",
                          internal={"bb-fakenet": "true"})
    assert doc["net_exit"] == "inetsim"
    assert doc["net_filters"] == NO_FILTER == _as_enforced(argv)


def test_cold_none_and_a_downgrade_sign_no_filter(tmp_path, key, monkeypatch):  # noqa: F811
    doc, *_ = _cold(tmp_path, key, monkeypatch, "exit=drop")
    assert doc["net_exit"] == "drop" and doc["net_filters"] == NO_FILTER


def test_a_downgraded_run_signs_no_filter(tmp_path, key, monkeypatch):  # noqa: F811
    doc, *_ = _cold(tmp_path, key, monkeypatch, "exit=httpproxy,inspect=1,proxy=http://x:1")
    assert doc["net_downgraded"] is True and doc["net_filters"] == NO_FILTER


def test_an_unverified_cold_posture_signs_no_filters_either(tmp_path, key, monkeypatch):  # noqa: F811
    doc, *_ = _cold(tmp_path, key, monkeypatch,
                    "exit=wireguard,gateway=172.30.9.1,egress_ports=443",
                    internal={"bb-vpn": "true"}, healthy=False)
    assert "net_policy_effective" not in doc and "net_filters" not in doc


# ---------------------------------------------------------------------------- warm
# What the runtime returns after a real net_up: the helper's reply (exit included, AD1-S) as
# JailClient.net_up passes it through, plus the guest configuration.
_EVIDENCE = {"uplink": "mailnet", "exit": "tor", "netns_id": 4026532481, "uplink_addr": "10.251.0.1",
             "state_digest": "c" * 64,
             "blackholes_sha256": attest.blackholes_sha256(["10.250.0.0/28", "10.0.0.0/8"]),
             "allow": ["192.168.7.0/24", "10.20.0.0/16"], "policy": "mailnet",
             "exit_driver": "tor", "guest_cidr": "10.250.0.2/30", "dns": []}


def _warm(tmp_path, key, monkeypatch, *, decl, evidence, tier="firecracker"):  # noqa: F811
    store = InMemoryJobStore()
    if decl is not None:
        monkeypatch.setenv("BLASTBOX_NETPOLICY_MAILNET", decl)
        monkeypatch.setenv("BLASTBOX_ALLOW_NETPOLICY_OVERRIDE", "1")
        job = _queue(tmp_path, store, net_policy="mailnet")
    else:
        job = _queue(tmp_path, store, net_policy="undeclared")

    class Pool(FakeWarmPool):
        configured: list = []

        def supports_net_policy(self, p):
            return True

        def configure_network(self, slot, p, route=None):
            self.configured.append(p.name)
            return dict(evidence)

    slot = _make_slot(tmp_path)
    _start_fake_worker(slot, output_fn=lambda o: _warm_out(o, input_sha256=_INPUT_SHA))
    pool = Pool(slot)
    d = Dispatcher(
        job_store=store, engines={_ENGINE_NAME: _warm_engine()}, limits=_limits(),
        job_root=tmp_path / "jobs", runtime_selector=_warm_runtime,
        subprocess_runner=lambda *a, **kw: subprocess.CompletedProcess(a[0], 0, "", ""),
        worker_timeout_s=10, pool=pool, tier=tier,
        warm_claim_timeout_s=0.5, warm_requeue_backoff_s=0.0, blob_store=_blobs(tmp_path),
        attest_key=key,
    )
    assert d.dispatch_once() is True
    assert store.get(job.job_id).status == JobStatus.DONE, store.get(job.job_id).error
    body = json.loads(_receipt_path(tmp_path, job).read_bytes())
    _client_verify(key, body, job)
    return _verify(key, body), pool.configured, body, job


def test_a_networked_warm_restore_signs_the_helpers_net_up_evidence(tmp_path, key, monkeypatch):  # noqa: F811
    doc, configured, body, job = _warm(tmp_path, key, monkeypatch,
                                       decl="exit=tor,fc_uplink=mailnet", evidence=_EVIDENCE)
    assert configured == ["mailnet"]
    assert doc["net_policy_effective"] == "mailnet" and doc["net_exit"] == "tor"
    assert doc["net_filters"] == NO_FILTER
    assert doc["net_up"] == {"uplink": "mailnet", "gen": 4026532481,
                             "blackholes_sha256": _EVIDENCE["blackholes_sha256"],
                             "allow": ["10.20.0.0/16", "192.168.7.0/24"]}
    r = _client_verify(key, body, job)
    assert r.network is not None and r.network.net_up == v.AttestedNetUp(
        "mailnet", 4026532481, _EVIDENCE["blackholes_sha256"], ("10.20.0.0/16", "192.168.7.0/24"))


@pytest.mark.parametrize("drop", ["blackholes_sha256", "allow", "netns_id"])
def test_an_older_helpers_evidence_omits_net_up_but_keeps_the_rest(tmp_path, key, monkeypatch,  # noqa: F811
                                                                 drop):
    evidence = {k: val for k, val in _EVIDENCE.items() if k != drop}
    doc, *_ = _warm(tmp_path, key, monkeypatch, decl="exit=tor,fc_uplink=mailnet",
                    evidence=evidence)
    assert "net_up" not in doc
    assert doc["net_exit"] == "tor" and doc["net_filters"] == NO_FILTER


def test_malformed_helper_evidence_is_never_signed(tmp_path, key, monkeypatch):  # noqa: F811
    doc, *_ = _warm(tmp_path, key, monkeypatch, decl="exit=tor,fc_uplink=mailnet",
                    evidence={**_EVIDENCE, "allow": ["10.20.0.1/16"]})
    assert "net_up" not in doc and doc["net_filters"] == NO_FILTER


@pytest.mark.parametrize("driver", ["wireguard", "openvpn"])
def test_an_unverified_warm_vpn_exit_signs_none_of_it(tmp_path, key, monkeypatch, driver):  # noqa: F811
    doc, *_ = _warm(tmp_path, key, monkeypatch, decl=f"exit={driver},fc_uplink=mailnet",
                    evidence={**_EVIDENCE, "exit": driver})
    assert "net_policy_effective" not in doc
    assert "net_filters" not in doc and "net_up" not in doc


def test_an_offline_warm_run_signs_no_filter_and_no_net_up(tmp_path, key, monkeypatch):  # noqa: F811
    doc, configured, *_ = _warm(tmp_path, key, monkeypatch, decl=None, evidence=_EVIDENCE,
                                tier="gvisor")
    assert configured == []
    assert doc["net_exit"] == "none" and doc["net_filters"] == NO_FILTER
    assert "net_up" not in doc


def test_build_receipt_signs_the_records_only_beside_the_posture():
    obs = attest.RunObservation(
        job_id="j", engine="e", input_sha256="a" * 64, worker_runtime="warm",
        worker_tier="firecracker", started_at_ms=1, finished_at_ms=2,
        net_filters=attest.net_filters_record((443, 80), True),
        net_up={"uplink": "u", "gen": 1, "blackholes_sha256": "b" * 64, "allow": []})
    doc = attest.build_receipt(obs, key_id="k", metadata_sha256="c" * 64, issued_at_ms=3,
                               host="h")
    assert "net_filters" not in doc and "net_up" not in doc
    assert attest.net_filters_record(None, False) == NO_FILTER
    assert attest.net_filters_record([443, 80, 443], True) == {"egress_ports": [80, 443],
                                                               "block_internal": True}


def test_an_evidence_without_an_exit_signs_no_posture_and_no_net_up(tmp_path, key, monkeypatch):  # noqa: F811
    """AD1-S: no reported exit is unverified -- the posture, the filters and net_up all go."""
    doc, *_ = _warm(tmp_path, key, monkeypatch, decl="exit=tor,fc_uplink=mailnet",
                    evidence={k: val for k, val in _EVIDENCE.items() if k != "exit"})
    assert "net_policy_effective" not in doc and "net_filters" not in doc
    assert "net_up" not in doc


def test_a_keyless_cold_run_does_no_attestation_work(tmp_path, monkeypatch, caplog):
    """RC11: with receipts off (no key) the cold path must not evaluate the receipt's network
    claim at all -- no `docker network inspect` for it, no false attestation warning."""
    import logging

    monkeypatch.setenv("BLASTBOX_NETPOLICY_P", "exit=inetsim")
    store = InMemoryJobStore()
    job = _queue(tmp_path, store)
    out = tmp_path / "jobs" / job.job_id / "output"
    inspects: list[list[str]] = []

    def run(argv, **kw):
        if argv[:3] == ["docker", "network", "inspect"]:
            inspects.append(list(argv))
            return subprocess.CompletedProcess(argv, 0, "false\n", "")
        if argv[:2] == ["docker", "run"]:
            _make_valid_output_dir(out, input_sha256=_INPUT_SHA)
        return subprocess.CompletedProcess(argv, 0, "", "")

    d = _dispatcher(tmp_path, store, attest_key=None, engine_policy="p", runner=run)
    with caplog.at_level(logging.WARNING):
        assert d.dispatch_once() is True
    assert store.get(job.job_id).status == JobStatus.DONE, store.get(job.job_id).error
    assert not inspects, inspects
    assert not [r for r in caplog.records if "attestation:" in r.getMessage()]


# ------------------------------------------------------------- RC4: the netd capability gate
_FILTERED = "exit=wireguard,gateway=172.30.9.1,egress_ports=443 80,block_internal=1"


def test_an_old_netd_gets_no_signed_filters(tmp_path, key, monkeypatch):  # noqa: F811
    """v0.1.16 netd reads no filter labels and still wires the vpn route: it writes no report,
    so the receipt must NOT sign the filters (the posture itself is still signed)."""
    doc, argv, job, body = _cold(tmp_path, key, monkeypatch, _FILTERED,
                                 internal={"bb-vpn": "true"}, healthy=True, netd="old")
    assert doc["net_exit"] == "wireguard" and "net_filters" not in doc
    assert _labels(argv)[FILTER_REPORT_LABEL]           # it asked; nobody answered
    r = _client_verify(key, body, job)
    assert r.network is not None and r.network.filters is None


def test_a_report_for_another_attempt_gets_no_signed_filters(tmp_path, key, monkeypatch):  # noqa: F811
    doc, *_ = _cold(tmp_path, key, monkeypatch, _FILTERED, internal={"bb-vpn": "true"},
                    healthy=True, netd="stale")
    assert "net_filters" not in doc


def test_a_capable_netd_gets_the_filters_signed(tmp_path, key, monkeypatch):  # noqa: F811
    doc, argv, *_ = _cold(tmp_path, key, monkeypatch, _FILTERED,
                          internal={"bb-vpn": "true"}, healthy=True, netd="capable")
    assert doc["net_filters"] == {"egress_ports": [80, 443], "block_internal": True}
    assert doc["net_filters"] == _as_enforced(argv)


def test_an_unfiltered_run_needs_no_report_and_asks_for_none(tmp_path, key, monkeypatch):  # noqa: F811
    """The empty record claims netd applied no filter: true of any netd, so no report."""
    doc, argv, *_ = _cold(tmp_path, key, monkeypatch, "exit=inetsim",
                          internal={"bb-fakenet": "true"}, netd="old")
    assert doc["net_filters"] == NO_FILTER
    assert FILTER_REPORT_LABEL not in _labels(argv)


def test_each_attempt_gets_its_own_nonce(tmp_path, key, monkeypatch):  # noqa: F811
    _, a1, *_ = _cold(tmp_path / "a", key, monkeypatch, _FILTERED, internal={"bb-vpn": "true"},
                      healthy=True)
    _, a2, *_ = _cold(tmp_path / "b", key, monkeypatch, _FILTERED, internal={"bb-vpn": "true"},
                      healthy=True)
    assert _labels(a1)[FILTER_REPORT_LABEL] != _labels(a2)[FILTER_REPORT_LABEL]



def test_a_filtered_run_failed_closed_to_no_network_signs_the_empty_record(
        tmp_path, key, monkeypatch):  # noqa: F811
    """Any fail-closed path that turns a FILTERED run's args into --network=none (today only
    an un-inspectable inspect, which no filtered tier reaches -- so this forces it): the labels
    still ask netd for filters and a capable netd even reports, but nothing could leave. The
    receipt signs the applied posture (exit none, downgraded) and the EMPTY record."""
    import blastbox.host.netapply as netapply

    monkeypatch.setattr(netapply, "docker_network_args", lambda p: ["--network=none"])
    doc, argv, *_ = _cold(tmp_path, key, monkeypatch, _FILTERED,
                          internal={"bb-vpn": "true"}, healthy=True, netd="capable")
    assert "--network=none" in argv
    assert _as_enforced(argv) != NO_FILTER          # the labels did ask netd for filters
    assert doc["net_exit"] == "none" and doc["net_downgraded"] is True
    assert doc["net_filters"] == NO_FILTER



def test_the_dispatcher_creates_netd_dir_before_a_nonce_worker_starts_and_cleanup_removes_it(
        tmp_path, key, monkeypatch):  # noqa: F811
    """netd never creates or chowns a directory (the packaged unit has no CAP_CHOWN): the
    dispatcher pre-creates <job>/netd/ (0755, its own) before the docker run of a filtered,
    nonce-carrying worker -- and only then -- and its terminal purge removes it again."""
    seen: dict = {}

    def at_run(argv, job_dir):
        nd = job_dir / "netd"
        seen["exists"] = nd.is_dir() and not nd.is_symlink()
        seen["mode"] = (nd.stat().st_mode & 0o777) if seen["exists"] else None
        seen["uid"] = nd.stat().st_uid if seen["exists"] else None
    monkeypatch.setattr(sys.modules[__name__], "_AT_DOCKER_RUN", at_run)
    doc, argv, job, _ = _cold(tmp_path, key, monkeypatch, _FILTERED,
                              internal={"bb-vpn": "true"}, healthy=True, netd="capable")
    assert seen == {"exists": True, "mode": 0o755, "uid": os.geteuid()}
    assert doc["net_filters"] == {"egress_ports": [80, 443], "block_internal": True}
    assert not (tmp_path / "jobs" / job.job_id).exists()     # purged, netd/ and report too


def test_an_unfiltered_run_gets_no_netd_dir(tmp_path, key, monkeypatch):  # noqa: F811
    seen: dict = {}
    monkeypatch.setattr(sys.modules[__name__], "_AT_DOCKER_RUN",
                        lambda argv, job_dir: seen.update(exists=(job_dir / "netd").exists()))
    _cold(tmp_path, key, monkeypatch, "exit=inetsim", internal={"bb-fakenet": "true"}, netd="old")
    assert seen == {"exists": False}
