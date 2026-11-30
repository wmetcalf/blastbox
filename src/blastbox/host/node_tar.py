"""The result-tar writer a node uses for ``PUT /jobs/{id}/result``.

Byte for byte what the Go pull agent writes (``agent/internal/runner/tarw.go``, Go's
``archive/tar``): USTAR, regular files only, paths sorted bytewise, mode 0644, uid/gid 0, empty
uname/gname, mtime 0, no directory entries, 512-byte blocks and the two-block end marker with
NO padding to a 10240-byte record (Go does not pad; Python's ``tarfile`` does by default).
Go writes devmajor/devminor as ``0000000\\0``; Python leaves them NUL, so they are pinned and
the checksum is recomputed.

It refuses, rather than skips or rewrites, anything it cannot represent faithfully: a symlink,
a non-regular entry (fifo, socket, device), or a path that is not ASCII (not representable in
USTAR without PAX, and this writer emits no PAX headers). The ``conformance/v1`` writer vectors
pin the output, and ``scripts/gen_conformance.py`` builds them through this function.
"""
from __future__ import annotations

import errno
import hashlib
import os
import stat
import tarfile
from pathlib import Path
from typing import BinaryIO

_BLOCK = 512
_CHUNK = 1 << 20


class NodeTarRefused(ValueError):
    """The tree cannot be written as a node result tar; the job must fail, not upload.

    ``host_io``: the refusal is THIS HOST's I/O failing (EMFILE, EIO, ENOSPC, ...), not the
    worker's tree. Scored as the node's fault, never the worker's: a host outage must not
    convict the slots that happened to be running.
    """

    def __init__(self, msg: str, *, host_io: bool = False) -> None:
        super().__init__(msg)
        self.host_io = host_io


#: errnos an open/stat on the worker's tree returns because of the tree's SHAPE (a symlink, a
#: swapped or vanished entry, a FIFO, permissions the worker set). Anything else is the host.
_SHAPE_ERRNOS = frozenset({errno.ELOOP, errno.ENOTDIR, errno.ENOENT, errno.EISDIR,
                           errno.ENXIO, errno.EACCES, errno.EPERM, errno.ENAMETOOLONG})


def _refusal(msg: str, exc: OSError) -> NodeTarRefused:
    return NodeTarRefused(msg, host_io=exc.errno not in _SHAPE_ERRNOS)


_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
# O_NONBLOCK: a file swapped for a FIFO after the scan must fail the fstat check below, not
# block the open forever. Cleared once the entry is known to be a regular file.
_FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0)


def _open(name: str, flags: int, dir_fd: int | None = None) -> int:
    """open(2) one path component, never following a symlink; any failure is a refusal."""
    try:
        return os.open(name, flags, dir_fd=dir_fd)
    except OSError as exc:       # ELOOP (symlink), ENOTDIR (swapped), ENOENT, ...
        raise _refusal(f"cannot open {name!r} without following symlinks: {exc}", exc) from exc


#: The longest relative path a USTAR header can carry (100-byte name + 155-byte prefix).
MAX_REL_PATH = 255


def _scan(root_fd: int, found: list[str], max_entries: int | None) -> None:
    """Collect relative POSIX paths of regular files below ``root_fd``.

    ITERATIVE, never recursive: a worker's tree of 1,100 nested directories must be a refusal,
    not a RecursionError. A path longer than `MAX_REL_PATH` is refused before it is descended
    into (USTAR cannot carry it), which also bounds the depth. Every directory is reached by
    ``O_NOFOLLOW|O_DIRECTORY`` opens component by component from the root fd (`_open_dir`), so
    no path is re-resolved through a symlink and only one directory fd is open at a time.
    The entry budget (files and directories) stops the walk the moment it is crossed.
    """
    seen = 0
    pending: list[str] = [""]
    while pending:
        prefix = pending.pop()
        dir_fd = _open_dir(root_fd, prefix)
        try:
            with os.scandir(dir_fd) as it:
                for entry in it:
                    seen += 1
                    if max_entries is not None and seen > max_entries:
                        raise NodeTarRefused(
                            f"result tree has more than {max_entries} entries")
                    name = entry.name
                    rel = f"{prefix}/{name}" if prefix else name
                    if not rel.isascii():
                        raise NodeTarRefused(f"path is not ASCII: {rel!r}")
                    if len(rel) > MAX_REL_PATH:
                        raise NodeTarRefused(
                            f"path longer than {MAX_REL_PATH} bytes: {rel[:64]!r}...")
                    try:
                        mode = os.stat(name, dir_fd=dir_fd, follow_symlinks=False).st_mode
                    except OSError as exc:
                        raise _refusal(f"cannot stat {rel}: {exc}", exc) from exc
                    if stat.S_ISLNK(mode):
                        raise NodeTarRefused(f"symlink in result tree: {rel}")
                    if stat.S_ISDIR(mode):
                        pending.append(rel)
                    elif stat.S_ISREG(mode):
                        found.append(rel)
                    else:
                        raise NodeTarRefused(f"not a regular file: {rel}")
        finally:
            if dir_fd != root_fd:
                os.close(dir_fd)


def _open_dir(root_fd: int, rel: str) -> int:
    """``rel`` (a directory) opened component by component from ``root_fd``; ``""`` is the
    root fd itself (not a new fd)."""
    if not rel:
        return root_fd
    cur, own = root_fd, False
    try:
        for part in rel.split("/"):
            nxt = _open(part, _DIR_FLAGS, cur)
            if own:
                os.close(cur)
            cur, own = nxt, True
        own = False
        return cur
    finally:
        if own:
            os.close(cur)


def _open_file(root_fd: int, rel: str) -> int:
    """Open ``rel`` component by component from ``root_fd``, ``O_NOFOLLOW`` at every step: a
    directory swapped for a symlink after the scan is refused, never followed."""
    *dirs, leaf = rel.split("/")
    cur, own = root_fd, False
    try:
        for part in dirs:
            nxt = _open(part, _DIR_FLAGS, cur)
            if own:
                os.close(cur)
            cur, own = nxt, True
        return _open(leaf, _FILE_FLAGS, cur)
    finally:
        if own:
            os.close(cur)


def _header(name: str, size: int) -> bytes:
    ti = tarfile.TarInfo(name)
    ti.size, ti.mode, ti.uid, ti.gid = size, 0o644, 0, 0
    ti.uname, ti.gname, ti.mtime = "", "", 0
    ti.type = tarfile.REGTYPE
    try:
        h = bytearray(ti.tobuf(tarfile.USTAR_FORMAT, "ascii", "strict"))
    except (ValueError, UnicodeError) as exc:
        raise NodeTarRefused(f"path cannot be written as USTAR: {name!r}: {exc}") from exc
    h[329:337] = b"0000000\0"
    h[337:345] = b"0000000\0"
    h[148:156] = b"        "
    h[148:156] = b"%06o\0 " % sum(h)
    return bytes(h)


def write_result_tar(tree: Path, out: BinaryIO, *, max_bytes: int | None = None,
                     max_entries: int | None = None) -> str:
    """Write ``tree`` to ``out`` as a result tar and return the sha256 hex of the bytes written.

    The root is opened ``O_DIRECTORY|O_NOFOLLOW`` (a symlinked root is refused) and everything
    below it is reached through directory fds, so nothing outside the tree can be archived.

    BUDGETS, enforced while writing, because a live sandbox (warm gVisor) can still be writing
    to the tree after any earlier size check: *max_entries* bounds the walk (files and dirs),
    *max_bytes* the file content actually copied -- a member that would take the total past it
    is refused BEFORE its header is written. A file that grows past the size it was opened at,
    or shrinks, is refused. Every refusal is the tree's (``host_io=False``). Within budget the
    bytes are identical to the unbounded writer's.
    """
    digest = hashlib.sha256()

    def emit(data: bytes) -> None:
        out.write(data)
        digest.update(data)

    root_fd = _open(os.fspath(tree), _DIR_FLAGS)
    try:
        found: list[str] = []
        _scan(root_fd, found, max_entries)
        copied = 0
        for rel in sorted(found, key=lambda s: s.encode("ascii")):
            with os.fdopen(_open_file(root_fd, rel), "rb") as f:
                st = os.fstat(f.fileno())
                if not stat.S_ISREG(st.st_mode):
                    raise NodeTarRefused(f"not a regular file: {rel}")
                os.set_blocking(f.fileno(), True)
                if max_bytes is not None and copied + st.st_size > max_bytes:
                    raise NodeTarRefused(
                        f"result tree exceeds the {max_bytes}-byte budget at {rel}")
                emit(_header(rel, st.st_size))
                left = st.st_size
                while left:
                    chunk = f.read(min(_CHUNK, left))
                    if not chunk:
                        raise NodeTarRefused(f"{rel} shrank while being archived")
                    emit(chunk)
                    left -= len(chunk)
                    copied += len(chunk)
                if f.read(1):
                    # Still being written: the header already promised st_size bytes.
                    raise NodeTarRefused(f"{rel} grew while being archived")
                emit(b"\0" * (-st.st_size % _BLOCK))
        emit(b"\0" * (2 * _BLOCK))
    finally:
        os.close(root_fd)
    return digest.hexdigest()
