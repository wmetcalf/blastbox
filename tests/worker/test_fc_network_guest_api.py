"""AG1 (marla full2): ``fc_network.trusted_network_state`` is GUEST API, not dead code.

An engine learns that the host opened egress -- and through which exit -- from the root-owned
marker the guest network helper publishes. The email-render engine (msg-mbox-to-eml,
``mail_engines.thunderbird.network_state``) imports it on every capture and tolerates only a
MISSING MODULE: a module without the name is an ImportError, so every render job fails.
"""
from __future__ import annotations

import os
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

from blastbox.worker import fc_network

from .test_fc_network import config

#: The consumer's function, verbatim (msg-mbox-to-eml cf3250e src/mail_engines/thunderbird.py).
CONSUMER = textwrap.dedent('''
    def network_state():
        # Published older SDKs still support offline rendering. Never infer egress from params.
        try:
            from blastbox.worker.fc_network import trusted_network_state
        except ModuleNotFoundError as exc:
            if exc.name != "blastbox.worker.fc_network":
                raise
            return None
        return trusted_network_state()
''')


def test_the_engine_import_resolves():
    from blastbox.worker.fc_network import trusted_network_state  # the engine's own import

    assert callable(trusted_network_state)


def test_the_consumers_network_state_runs_on_this_wheel(tmp_path):
    """Exactly as the engine runs it: isolated interpreter, this tree's blastbox, no marker."""
    src = Path(fc_network.__file__).resolve().parents[2]
    probe = tmp_path / "probe.py"
    probe.write_text(CONSUMER + textwrap.dedent('''
        import blastbox.worker.fc_network as m, pathlib, sys
        m.STATE_PATH = pathlib.Path(sys.argv[1])
        print("RESULT", network_state())
    '''))
    got = subprocess.run([sys.executable, "-I", "-c",
                          f"import sys; sys.path.insert(0, {str(src)!r}); "
                          f"sys.argv = ['p', {str(tmp_path / 'absent.json')!r}]; "
                          f"exec(open({str(probe)!r}).read())"],
                         capture_output=True, text=True, timeout=60)
    assert got.returncode == 0, got.stderr
    assert "RESULT None" in got.stdout


class _AsRoot(type(Path())):  # type: ignore[misc]
    """The marker as the guest sees it: owned by root (the helper writes it as root)."""

    def lstat(self):  # type: ignore[override]
        return _root(super().lstat())

    def stat(self, *a, **kw):  # type: ignore[override]
        return _root(super().stat(*a, **kw))

    @property
    def parent(self):  # type: ignore[override]
        return _AsRoot(super().parent)


def _root(st: os.stat_result) -> os.stat_result:
    fields = list(st)
    fields[4] = 0                                     # st_uid
    return os.stat_result(fields)


def _apply(tmp_path: Path) -> Path:
    run_dir = tmp_path / "run"
    run_dir.mkdir(mode=0o755)
    run_dir.chmod(0o755)
    path = run_dir / "blastbox-network.json"
    fc_network.apply_configuration(
        config(), state_path=path, resolver=tmp_path / "resolv.conf", set_clock=lambda t: None,
        run=lambda c: subprocess.CompletedProcess(c, 0, "", ""))
    return path


def test_round_trip_through_apply_configuration(tmp_path, monkeypatch):
    path = _apply(tmp_path)
    monkeypatch.setattr(fc_network, "STATE_PATH", _AsRoot(path))
    state = fc_network.trusted_network_state()
    assert state is not None and state["enforced"] is True
    assert state["exit_driver"] == "tor" and state["policy"] == "tor"


def test_no_marker_is_none(tmp_path, monkeypatch):
    monkeypatch.setattr(fc_network, "STATE_PATH", _AsRoot(tmp_path / "absent.json"))
    assert fc_network.trusted_network_state() is None


def test_a_marker_not_owned_by_root_is_refused(tmp_path, monkeypatch):
    if os.geteuid() == 0:
        pytest.skip("as root every file is root-owned")
    path = _apply(tmp_path)
    monkeypatch.setattr(fc_network, "STATE_PATH", path)      # the real (non-root) owner
    with pytest.raises(ValueError, match="untrusted network marker"):
        fc_network.trusted_network_state()


@pytest.mark.parametrize("which,mode", [("file", 0o664), ("file", 0o646),
                                        ("dir", 0o775), ("dir", 0o757)])
def test_a_group_or_world_writable_marker_or_dir_is_refused(tmp_path, monkeypatch, which, mode):
    path = _apply(tmp_path)
    (path if which == "file" else path.parent).chmod(mode)
    monkeypatch.setattr(fc_network, "STATE_PATH", _AsRoot(path))
    with pytest.raises(ValueError, match="untrusted network marker"):
        fc_network.trusted_network_state()


def test_a_marker_that_does_not_assert_enforcement_is_refused(tmp_path, monkeypatch):
    path = _apply(tmp_path)
    path.write_text('{"enforced": false}')
    monkeypatch.setattr(fc_network, "STATE_PATH", _AsRoot(path))
    with pytest.raises(ValueError, match="enforcement"):
        fc_network.trusted_network_state()
