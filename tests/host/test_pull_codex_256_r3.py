"""Codex round 3 on PR #256: an output tree that grows after the cap check, and
http.client.HTTPException escaping the upload retry."""
from __future__ import annotations

import contextlib
import http.client
import io
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from blastbox.host import node_tar
from blastbox.host.jobs.http_store import PutResult
from tests.host.test_http_store_data_plane import _plane, _tar, fleet  # noqa: F401  (fixture)


def _tree(tmp_path: Path, files: dict[str, bytes]) -> Path:
    t = tmp_path / "out"
    for rel, data in files.items():
        (t / rel).parent.mkdir(parents=True, exist_ok=True)
        (t / rel).write_bytes(data)
    return t


# -- 1. budgets enforced while tarring ------------------------------------------------------
def test_within_budget_the_tar_is_byte_identical(tmp_path):
    t = _tree(tmp_path, {"metadata.json": b"{}", "sub/a.bin": b"x" * 1000})
    plain, capped = io.BytesIO(), io.BytesIO()
    d1 = node_tar.write_result_tar(t, plain)
    d2 = node_tar.write_result_tar(t, capped, max_bytes=1002, max_entries=3)
    assert d1 == d2 and plain.getvalue() == capped.getvalue()


def test_a_file_that_grows_during_tar_creation_is_refused(tmp_path, monkeypatch):
    t = _tree(tmp_path, {"a.bin": b"y" * 4096})
    real_fstat = os.fstat

    def stale_fstat(fd):
        # the size the tar was sized by -- then the sandbox kept writing
        st = real_fstat(fd)
        if st.st_size == 4096:
            return os.stat_result((st.st_mode, st.st_ino, st.st_dev, st.st_nlink, st.st_uid,
                                   st.st_gid, 1024, st.st_atime, st.st_mtime, st.st_ctime))
        return st

    monkeypatch.setattr(node_tar.os, "fstat", stale_fstat)
    with pytest.raises(node_tar.NodeTarRefused, match="grew") as ei:
        node_tar.write_result_tar(t, io.BytesIO(), max_bytes=1 << 20, max_entries=100)
    assert ei.value.host_io is False                     # the worker's tree: scored worker


def test_too_many_entries_is_refused(tmp_path):
    t = _tree(tmp_path, {f"f{i}": b"" for i in range(20)})
    with pytest.raises(node_tar.NodeTarRefused, match="entries") as ei:
        node_tar.write_result_tar(t, io.BytesIO(), max_bytes=1 << 20, max_entries=10)
    assert ei.value.host_io is False


def test_the_bytes_written_never_exceed_the_budget(tmp_path):
    t = _tree(tmp_path, {"a": b"1" * 3000, "b": b"2" * 3000, "c": b"3" * 3000})
    out = io.BytesIO()
    with pytest.raises(node_tar.NodeTarRefused, match="budget") as ei:
        node_tar.write_result_tar(t, out, max_bytes=5000, max_entries=100)
    assert ei.value.host_io is False
    # only whole, in-budget members were written: file content stays within the budget
    raw = out.getvalue()
    content = sum(raw.count(c * 512) * 512 for c in (b"1", b"2", b"3"))
    assert content <= 5000
    assert len(raw) <= 5000 + 3 * 512 + 512           # content + headers + padding, no more


def test_the_dispatcher_passes_its_caps_to_the_tar_writer(tmp_path, monkeypatch):
    from tests.host import test_dispatch_pull_cold as cold
    from blastbox.host import dispatch, pki

    fl = tmp_path / "cpki"
    pki.ensure_ca(fl).issue_node("alpha", wg_pubkey=cold.WG, grants=pki.NodeGrants(
        engines=(cold.ENGINE,), tiers=("wireguard",), runtimes=("cold",))).write(
        fl, "node-alpha")
    seen: dict = {}
    real = node_tar.write_result_tar

    def spy(tree, out, **kw):
        seen.update(kw)
        return real(tree, out, **kw)

    monkeypatch.setattr(node_tar, "write_result_tar", spy)
    rig = cold._rig(tmp_path, fl, monkeypatch)
    assert rig.dispatcher.dispatch_once() is True
    assert seen == {"max_bytes": rig.dispatcher._limits.max_total_artifact_bytes,
                    "max_entries": dispatch._MAX_OUTPUT_ENTRIES}


# -- 2. HTTPException is a retryable transport error ----------------------------------------
def test_a_truncated_503_body_is_retried_then_accepted(tmp_path, fleet):  # noqa: F811
    p = _plane(tmp_path, fleet)
    assert p.store.claim_next(engine="clamav") is not None
    calls: list[int] = []

    @contextlib.contextmanager
    def stream(method, path, **kw):
        calls.append(1)
        if len(calls) == 1:
            def truncated():
                yield b'{"det'
                raise http.client.IncompleteRead(b'{"det', 40)
            yield SimpleNamespace(status=503, headers={"retry-after": "1"}, chunks=truncated)
            return
        yield SimpleNamespace(status=202, headers={},
                              chunks=lambda: iter([b'{"status": "accepted"}']))

    p.store._stream_transport = stream
    res = p.store.put_result("job-1", _tar(tmp_path), observation=None,
                             worker_runtime="runc", started_at_ms=1, finished_at_ms=2)
    assert res == PutResult("accepted")
    assert len(calls) == 2


def test_a_bare_http_exception_on_upload_is_retried(tmp_path, fleet):  # noqa: F811
    p = _plane(tmp_path, fleet)
    assert p.store.claim_next(engine="clamav") is not None
    calls: list[int] = []

    @contextlib.contextmanager
    def stream(method, path, **kw):
        calls.append(1)
        if len(calls) == 1:
            raise http.client.BadStatusLine("garbage")
        yield SimpleNamespace(status=202, headers={},
                              chunks=lambda: iter([b'{"status": "accepted"}']))

    p.store._stream_transport = stream
    res = p.store.put_result("job-1", _tar(tmp_path), observation=None,
                             worker_runtime="runc", started_at_ms=1, finished_at_ms=2)
    assert res.status == "accepted" and len(calls) == 2


def test_an_incomplete_input_read_is_a_fetch_error(tmp_path, fleet):  # noqa: F811
    from blastbox.host.blobs.base import BlobFetchError

    p = _plane(tmp_path, fleet)
    assert p.store.claim_next(engine="clamav") is not None
    real = p.store._stream_transport

    @contextlib.contextmanager
    def stream(method, path, **kw):
        with real(method, path, **kw) as resp:
            def broken():
                yield b"sam"
                raise http.client.IncompleteRead(b"sam", 10)
            yield SimpleNamespace(status=resp.status, headers=resp.headers, chunks=broken)

    p.store._stream_transport = stream
    with pytest.raises(BlobFetchError):
        p.store.fetch_input("job-1", tmp_path / "in" / "sample.bin", max_bytes=1 << 20)
    assert not (tmp_path / "in" / "sample.bin").exists()




# -- round 3 review: a deep or over-long tree is refused, never a RecursionError -------------
def _nest(root: Path, depth: int, name: str = "d") -> None:
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    try:
        for _ in range(depth):
            os.mkdir(name, dir_fd=fd)
            nxt = os.open(name, os.O_RDONLY | os.O_DIRECTORY, dir_fd=fd)
            os.close(fd)
            fd = nxt
        os.close(os.open("leaf", os.O_WRONLY | os.O_CREAT, 0o600, dir_fd=fd))
    finally:
        os.close(fd)


def _unnest(root: Path, depth: int, name: str = "d") -> None:
    """Remove `_nest`'s tree without recursion (shutil.rmtree -- and so pytest's own tmp_path
    cleanup -- recurses per level and would raise RecursionError on it)."""
    fds = [os.open(root, os.O_RDONLY | os.O_DIRECTORY)]
    try:
        for _ in range(depth):
            fds.append(os.open(name, os.O_RDONLY | os.O_DIRECTORY, dir_fd=fds[-1]))
        os.unlink("leaf", dir_fd=fds[-1])
        while len(fds) > 1:
            os.close(fds.pop())
            os.rmdir(name, dir_fd=fds[-1])
    finally:
        for fd in fds:
            os.close(fd)


def test_1100_nested_directories_are_refused_not_a_recursion_error(tmp_path):
    t = tmp_path / "out"
    t.mkdir()
    _nest(t, 1100)
    try:
        with pytest.raises(node_tar.NodeTarRefused) as ei:
            node_tar.write_result_tar(t, io.BytesIO(), max_bytes=1 << 20, max_entries=1 << 16)
        assert ei.value.host_io is False
    finally:
        _unnest(t, 1100)
    assert not any(t.iterdir())


def test_an_over_long_relative_path_is_refused(tmp_path):
    t = tmp_path / "out"
    (t / ("a" * 200)).mkdir(parents=True)
    (t / ("a" * 200) / ("b" * 60)).write_bytes(b"x")
    with pytest.raises(node_tar.NodeTarRefused, match="255") as ei:
        node_tar.write_result_tar(t, io.BytesIO())
    assert ei.value.host_io is False


def test_the_entry_budget_stops_the_walk_early(tmp_path, monkeypatch):
    t = _tree(tmp_path, {f"f{i:03d}": b"" for i in range(200)})
    seen: list[int] = []
    real = node_tar.os.scandir

    class Counting:
        def __init__(self, it):
            self._it = it

        def __enter__(self):
            return self

        def __exit__(self, *a):
            self._it.close()

        def __iter__(self):
            for e in self._it:
                seen.append(1)
                yield e

    monkeypatch.setattr(node_tar.os, "scandir", lambda fd: Counting(real(fd)))
    with pytest.raises(node_tar.NodeTarRefused, match="entries"):
        node_tar.write_result_tar(t, io.BytesIO(), max_entries=10)
    assert len(seen) == 11
