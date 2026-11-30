"""preflight: marla full2 AG6 -- PR 4's networked checks feature-detect the FC runtime."""
from __future__ import annotations

import dataclasses

from blastbox.host import preflight as pf
from blastbox.host.preflight import Status

from tests.host.test_fc_net_preflight import _OLD, _UPLINK_ENV
from tests.host.test_preflight import _by_name, _healthy


def test_the_guard_reads_the_runtimes_own_config_fields():
    from blastbox.host.runtime.firecracker import FCConfig

    want = "fc_net_uplink" in {f.name for f in dataclasses.fields(FCConfig)}
    assert pf._runtime_reads_fc_net_uplink() is want


def test_fc_net_skips_when_the_runtime_ignores_the_knob(monkeypatch):
    """AG6: PR 4 alone has no FCConfig.fc_net_uplink -- 'the FC tier refuses to start' for a
    list the runtime never reads was a false FAIL."""
    monkeypatch.setattr(pf, "_runtime_reads_fc_net_uplink", lambda: False)
    c = _by_name(pf.run_preflight(_healthy(env={"BLASTBOX_FC_NET_UPLINK": "a,b"}),
                                  ["firecracker"]))["fc-net"]
    assert c.status is not Status.FAIL
    assert "does not read BLASTBOX_FC_NET_UPLINK" in c.detail


def test_fc_jailer_skips_the_networked_offer_when_the_runtime_ignores_it(monkeypatch):
    monkeypatch.setattr(pf, "_runtime_reads_fc_net_uplink", lambda: False)
    host = _healthy(env=dict(_UPLINK_ENV))
    host.jail = (_OLD, "", "")                      # a 0.1.52 helper: no net/1
    checks = _by_name(pf.run_preflight(host, ["firecracker"]))
    assert checks["fc-jailer"].status is not Status.FAIL, checks["fc-jailer"].detail
    assert "cannot serve this networked" not in checks["fc-jailer"].detail


def test_a_listed_uplink_with_a_helper_error_is_reported(monkeypatch):
    """AJ1 (marla round 18): the helper refuses every networked spawn while the host treats
    every destination as local -- hello still lists the uplink (netns_ino set) with an error;
    preflight must name it, not report the uplink as usable."""
    from tests.host.test_fc_net_preflight import _NEW, _UPLINK_ENV

    monkeypatch.setattr(pf, "_runtime_reads_fc_net_uplink", lambda: True)
    why = "host treats every destination as local; networked jails refused"   # definite (AK1)
    hello = {**_NEW, "identity": "nsid", "uplinks": {"mailtor": {
        "kind": "routed", "exit": "tor", "netns_ino": 555, "netns_id": 9, "error": why}}}
    host = _healthy(env=dict(_UPLINK_ENV))
    host.jail = (hello, "", "")
    checks = _by_name(pf.run_preflight(host, ["firecracker"]))
    assert "host treats every destination as local" in checks["fc-jailer"].detail
    assert checks["fc-jailer"].status is Status.FAIL


def test_a_stale_transient_helper_error_warns_and_exits_0(monkeypatch):
    """AK1 (marla round 19): one timed-out host read leaves a transient error in hello; the
    next spawn re-reads, so it is not a refusal -- WARN, exit 0."""
    from tests.host.test_fc_net_preflight import _NEW, _UPLINK_ENV

    monkeypatch.setattr(pf, "_runtime_reads_fc_net_uplink", lambda: True)
    why = "transient: cannot read the host's addresses: timed out after 10 seconds"
    hello = {**_NEW, "identity": "nsid", "uplinks": {"mailtor": {
        "kind": "routed", "exit": "tor", "netns_ino": 555, "netns_id": 9, "error": why}}}
    host = _healthy(env=dict(_UPLINK_ENV))
    host.jail = (hello, "", "")
    checks = pf.run_preflight(host, ["firecracker"])
    c = _by_name(checks)["fc-jailer"]
    assert c.status is Status.WARN, c.detail
    assert "next spawn re-reads" in c.detail
    assert pf.exit_code(checks) == 0, [(x.name, x.detail) for x in checks
                                        if x.status is Status.FAIL]
