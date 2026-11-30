"""Z2 (marla full sweep): deploy/firecracker/run_guest.py runs over ANY installed blastbox.

An engine image (RedTusk) vendors this run_guest.py over a pinned PyPI wheel. A wheel whose
VsockWarmControl predates ``retire_when_idle`` must still construct the control and reach
serve_warm (it keeps its old self-retire on idle) -- a TypeError there kills PID 1's agent
before READY."""
from __future__ import annotations

import importlib.util
import sys
import types
from pathlib import Path

import pytest

RUN_GUEST = Path(__file__).resolve().parents[2] / "deploy" / "firecracker" / "run_guest.py"


class _Reached(Exception):
    pass


class _OldControl:
    """blastbox 0.1.52's signature: no retire_when_idle."""

    def __init__(self, *, input_dir, output_dir):
        self.kw = {"input_dir": input_dir, "output_dir": output_dir}


class _NewControl:
    def __init__(self, *, input_dir, output_dir, retire_when_idle=True):
        self.kw = {"input_dir": input_dir, "output_dir": output_dir,
                   "retire_when_idle": retire_when_idle}


def _run(monkeypatch, control_cls):
    seen = {}

    def serve_warm(engine, *, control, limits, idle_timeout_s):
        seen["control"] = control
        raise _Reached
    fakes = {
        "blastbox.worker.fc_warm": types.SimpleNamespace(VsockWarmControl=control_cls),
        "blastbox.worker.warm": types.SimpleNamespace(serve_warm=serve_warm),
        "engines": types.SimpleNamespace(get_engine=lambda name: types.SimpleNamespace(name=name)),
    }
    for name, mod in fakes.items():
        monkeypatch.setitem(sys.modules, name, mod)
    spec = importlib.util.spec_from_file_location("run_guest_under_test", RUN_GUEST)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    with pytest.raises(_Reached):
        mod.main()
    return seen["control"]


def test_an_old_wheel_without_retire_when_idle_still_starts(monkeypatch, caplog):
    control = _run(monkeypatch, _OldControl)
    assert "retire_when_idle" not in control.kw
    assert any("predates host-held idle slots" in r.getMessage() for r in caplog.records)


def test_a_current_wheel_gets_host_held_idle_slots(monkeypatch):
    control = _run(monkeypatch, _NewControl)
    assert control.kw["retire_when_idle"] is False
