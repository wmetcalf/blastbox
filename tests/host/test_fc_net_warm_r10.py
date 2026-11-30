"""Marla round 10 pins (PR5): AA4 (an offline personality never counts as routing warm), AA5
(the weak identity is named before the warm-routing advice), and AA7's Z1 guards -- the
cascade honours its member's refusal, and the REAL FC runtime refuses a destination-filter
personality at both gates (supports_net_policy and configure_network): the regression guard of
the full sweep's release blocker."""
from types import SimpleNamespace

import pytest

from blastbox.host import preflight as pf
from blastbox.host.netpolicy import Personality

from .runtime.test_fc_jail_net import UPLINK
from .test_fc_net_preflight import _NEW, _UPLINK_ENV, _net_host
from .test_preflight import _by_name


# --- AA4 -----------------------------------------------------------------------------------
def test_aa4_an_offline_personality_never_counts_as_routing_warm():
    env = {"BLASTBOX_FC_NET_UPLINK": "mailtor",
           "BLASTBOX_NETPOLICY_MAIL": ("exit=tor,gateway=172.30.0.1,fc_uplink=mailtor,"
                                      "egress_ports=443,block_internal=1"),
           "BLASTBOX_NETPOLICY_SEALED": "exit=drop,fc_uplink=mailtor",
           "BLASTBOX_NETPOLICY_OFF": "exit=none,fc_uplink=mailtor"}
    note = pf._warm_routing_note(env, ["mailtor"])
    assert "no personality routes warm" in note and "egress_ports=443" in note
    # AB3 (marla round 11): offline personalities have nothing to route -- never named, never
    # with an empty reason.
    assert "()" not in note and "sealed" not in note and "off (" not in note
    assert pf._warm_routing_note(
        {**env, "BLASTBOX_NETPOLICY_OK": "exit=tor,fc_uplink=mailtor"}, ["mailtor"]) == ""


# --- AA5 -----------------------------------------------------------------------------------
def test_aa5_dispatcher_fc_net_names_the_weak_identity_first():
    env = {**_UPLINK_ENV, "BLASTBOX_NETPOLICY_MAIL": "exit=tor"}
    for ident, text in (("inode", "weak netns identity"), ("pending", "identity pending")):
        host = _net_host(env=env, root=False, hello={**_NEW, "identity": ident})
        c = _by_name(pf.run_preflight(host, ["firecracker"]))["fc-net"]
        assert c.status is pf.Status.WARN and text in c.detail
        assert c.detail.index(text) < c.detail.index("no personality routes warm")


# --- AA7 -----------------------------------------------------------------------------------
def test_aa7_z1_the_cascade_honours_a_members_refusal():           # z1_cascade_ignores_gate
    from blastbox.host.runtime.cascade import CascadingRuntime
    filt = Personality("mail443", "tor", config={"fc_uplink": UPLINK, "egress_ports": "443"})
    ok = Personality("mailtor", "tor", config={"fc_uplink": UPLINK})
    fc = SimpleNamespace(supports_net_policy=lambda p: p.name == "mailtor")
    cas = CascadingRuntime.__new__(CascadingRuntime)
    cas.tiers = [SimpleNamespace(name="gvisor", runtime=SimpleNamespace()),
                 SimpleNamespace(name="firecracker", runtime=fc)]
    assert cas.supports_net_policy(ok) and not cas.supports_net_policy(filt)


def test_aa7_z1_the_fc_runtime_refuses_a_filter_personality_at_both_gates(tmp_path):
    # z1_runtime_claim_gate_skips_filters + z1_configure_skips_filters: drive the REAL runtime.
    from .runtime.test_fc_net_restore import _GuestHelper, _handle, _NetJail, _runtime

    jail = _NetJail(tmp_path)
    rt = _runtime(tmp_path, [_handle(jail, _GuestHelper(), "j1")])
    slot = rt.spawn()
    assert rt.is_ready(slot)
    ok = Personality("mailtor", "tor", config={"fc_uplink": UPLINK})
    assert rt.supports_net_policy(ok)                                # control: a capable slot
    for cfg in ({"egress_ports": "443"}, {"block_internal": "1"}):
        filt = Personality("mail443", "tor", config={"fc_uplink": UPLINK, **cfg})
        assert not rt.supports_net_policy(filt)
        with pytest.raises(RuntimeError):
            rt.configure_network(slot, filt)
    assert jail.net_ups == []
