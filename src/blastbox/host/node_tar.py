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

import hashlib
import os
import stat
import tarfile
from pathlib import Path
from typing import BinaryIO

_BLOCK = 512
_CHUNK = 1 << 20


class NodeTarRefused(ValueError):
    """The tree cannot be written as a node result tar; the job must fail, not upload."""


def _entries(root: Path) -> list[str]:
    """Relative POSIX paths of every file under ``root``; symlinks and specials refuse."""
    found: list[str] = []
    stack = [""]
    while stack:
        rel_dir = stack.pop()
        try:
            with os.scandir(root / rel_dir if rel_dir else root) as it:
                children = sorted(it, key=lambda e: e.name.encode("utf-8", "surrogateescape"))
        except OSError as exc:
            raise NodeTarRefused(f"cannot read {rel_dir or '.'}: {exc}") from exc
        for e in children:
            rel = f"{rel_dir}/{e.name}" if rel_dir else e.name
            if not rel.isascii():
                raise NodeTarRefused(f"path is not ASCII: {rel!r}")
            if e.is_symlink():
                raise NodeTarRefused(f"symlink in result tree: {rel}")
            if e.is_dir(follow_symlinks=False):
                stack.append(rel)
            elif e.is_file(follow_symlinks=False):
                found.append(rel)
            else:
                raise NodeTarRefused(f"not a regular file: {rel}")
    return found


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


def write_result_tar(tree: Path, out: BinaryIO) -> str:
    """Write ``tree`` to ``out`` as a result tar and return the sha256 hex of the bytes written."""
    root = Path(tree)
    digest = hashlib.sha256()

    def emit(data: bytes) -> None:
        out.write(data)
        digest.update(data)

    for rel in sorted(_entries(root), key=lambda s: s.encode("ascii")):
        # O_NOFOLLOW: a file swapped for a symlink after the scan is refused, not followed.
        try:
            fd = os.open(root / rel, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0))
        except OSError as exc:
            raise NodeTarRefused(f"cannot open {rel}: {exc}") from exc
        with os.fdopen(fd, "rb") as f:
            st = os.fstat(f.fileno())
            if not stat.S_ISREG(st.st_mode):
                raise NodeTarRefused(f"not a regular file: {rel}")
            emit(_header(rel, st.st_size))
            left = st.st_size
            while left:
                chunk = f.read(min(_CHUNK, left))
                if not chunk:
                    raise NodeTarRefused(f"{rel} shrank while being archived")
                emit(chunk)
                left -= len(chunk)
            emit(b"\0" * (-st.st_size % _BLOCK))
    emit(b"\0" * (2 * _BLOCK))
    return digest.hexdigest()
