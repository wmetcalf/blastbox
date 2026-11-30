import os

import pytest

#: FAKE_FC's accept loop: how a leaked fake Firecracker shows in /proc/<pid>/cmdline.
_FAKE_FC_MARK = b"api.accept()"


def _fake_fc_children() -> "list[int]":
    me, out = os.getpid(), []
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        try:
            with open(f"/proc/{name}/stat", "rb") as f:
                ppid = int(f.read().rsplit(b")", 1)[1].split()[1])
            if ppid != me:
                continue
            with open(f"/proc/{name}/cmdline", "rb") as f:
                if _FAKE_FC_MARK in f.read():
                    out.append(int(name))
        except (OSError, ValueError, IndexError):
            continue
    return out


def _kill_and_reap(pids: "list[int]") -> None:
    for pid in pids:
        try:
            os.kill(pid, 9)
            os.waitpid(pid, 0)
        except OSError:          # already reaped by its Popen, or gone
            pass


@pytest.fixture(autouse=True)
def _reap_fake_firecrackers():
    """AB7 (marla round 11): every FAKE_FC child still alive after a test -- pass or fail, a
    jail the test dropped included -- is killed and reaped. Only this process's own children
    whose cmdline is FAKE_FC's are touched (no pid-reuse hazard)."""
    yield
    _kill_and_reap(_fake_fc_children())


@pytest.fixture(autouse=True, scope="session")
def _no_fake_firecracker_outlives_the_run():
    """The run's own check: nothing FAKE_FC is left alive when the session ends."""
    yield
    left = _fake_fc_children()
    _kill_and_reap(left)
    assert not left, f"the test run left {len(left)} live FAKE_FC process(es): {left}"


@pytest.fixture
def vm_dispatcher_factory(tmp_path):
    """Build a VmJobDispatcher with injected stores and a stub validator."""
    from blastbox.host.runtime.vm_dispatch import VmJobDispatcher

    def _factory(*, store, blob_store, validate_ok=False, **dispatcher_kwargs):
        def _validate(in_path):
            out = in_path.parent.parent / "output"
            out.mkdir(parents=True, exist_ok=True)
            (out / "metadata.json").write_bytes(b'{"status":"ok"}')
            return ({"detected": "test"}, validate_ok)

        # Tests exercising the upload-retry policy want a fast, deterministic
        # in-line backoff rather than the production default (1s) — let callers
        # override via dispatcher_kwargs, but keep the suite fast by default.
        dispatcher_kwargs.setdefault("put_output_retry_backoff_s", 0.0)

        return VmJobDispatcher(
            store=store,
            job_root=tmp_path,
            validate=_validate,
            blob_store=blob_store,
            **dispatcher_kwargs,
        )

    return _factory
