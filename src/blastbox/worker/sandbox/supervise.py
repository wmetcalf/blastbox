"""Leave nothing running when a sandboxed command ends, and keep what it printed.

``kill_sandbox_group`` signals one process group. A child that called ``setsid`` is in another,
so it outlived a timeout; it also held the output pipes open, and the drain that follows a kill
then gave up and returned no output at all. A command that exited normally was never followed by
a kill, so its background children ran on into the engine's next step. bwrap and nsjail end
everything with their PID namespace. ``container`` and ``nono`` have none: they use this.

The process ``Popen`` starts stays behind as a SUPERVISOR, and its child becomes the command. The
supervisor is a child subreaper, so a descendant whose parent died becomes its child whatever
session it is in. When the command exits, or SIGTERM asks for a stop, it kills and reaps until it
has no child left, then ends the way the command did (same exit code or signal).

Not a security boundary: the command runs as the same user, so it can kill its supervisor, just
as it can kill the worker. What it leaves then lasts until the container is destroyed.
"""
from __future__ import annotations

import ctypes
import os
import signal
import subprocess
import sys
import time
from typing import Callable, NoReturn

from blastbox.worker.sandbox.base import kill_sandbox_group

_PR_SET_PDEATHSIG = 1
_PR_SET_CHILD_SUBREAPER = 36
#: How long the supervisor keeps killing descendants that fork faster than they die.
_KILL_FOR_S = 3.0
#: How long the worker waits for it before falling back to the process group.
_STOP_WITHIN_S = 5.0
_SIGNALS = frozenset({signal.SIGCHLD, signal.SIGTERM})

# Resolved here: a forked child of a threaded worker must not take the loader's lock.
_prctl = ctypes.CDLL(None, use_errno=True).prctl if sys.platform == "linux" else None


def supervised(prepare: Callable[[], None]) -> Callable[[], None]:
    """A ``preexec_fn`` that leaves a supervisor behind and runs ``prepare`` in the command.

    Where the kernel has no subreaper the command runs unsupervised, as it always did."""

    def _preexec() -> None:
        if _prctl is None or _prctl(_PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) != 0:
            prepare()
            return
        before = signal.pthread_sigmask(signal.SIG_BLOCK, _SIGNALS)
        signal.signal(signal.SIGCHLD, signal.SIG_DFL)   # ignored, exit statuses would be lost
        supervisor = os.getpid()
        command = os.fork()
        if command:
            _supervise(command)
        os.setsid()
        _prctl(_PR_SET_PDEATHSIG, signal.SIGKILL, 0, 0, 0)
        if os.getppid() != supervisor:
            os._exit(255)
        signal.pthread_sigmask(signal.SIG_SETMASK, before)
        prepare()

    return _preexec


def _supervise(command: int) -> NoReturn:
    """Never returns: the caller's next step is ``exec``."""
    status = signal.SIGKILL.value
    try:
        # The output pipes, and the pipe on which Popen waits for the command's exec.
        os.closerange(0, os.sysconf("SC_OPEN_MAX"))
        while True:
            stopping = signal.sigwait(_SIGNALS) == signal.SIGTERM
            ended = None
            while not stopping:
                try:
                    pid, code = os.waitpid(-1, os.WNOHANG)
                except ChildProcessError:
                    break
                if pid == 0:
                    break
                if pid == command:
                    ended = code
            if stopping or ended is not None:
                status = status if ended is None else ended
                _kill_children()
                break
    finally:
        _end_like(status)


def _children() -> list[int]:
    me, found = os.getpid(), []
    for name in os.listdir("/proc"):
        if name.isdigit():
            try:
                with open(f"/proc/{name}/stat", "rb") as f:
                    # "pid (comm) state ppid ...", and comm may hold spaces and parentheses.
                    if int(f.read().rpartition(b")")[2].split()[1]) == me:
                        found.append(int(name))
            except (OSError, ValueError, IndexError):
                continue        # gone meanwhile
    return found


def _kill_children() -> None:
    """Kill and reap until none is left: the death of one hands its own children to us."""
    deadline = time.monotonic() + _KILL_FOR_S
    while time.monotonic() < deadline:
        try:
            pid, _status = os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            return
        if pid:
            continue
        for child in _children():
            try:
                os.kill(child, signal.SIGKILL)
            except ProcessLookupError:
                pass
        time.sleep(0.005)


def _end_like(status: int) -> NoReturn:
    try:
        if os.WIFSIGNALED(status):
            number = os.WTERMSIG(status)
            if number != signal.SIGKILL:
                signal.signal(number, signal.SIG_DFL)
                signal.pthread_sigmask(signal.SIG_UNBLOCK, {number})
            os.kill(os.getpid(), number)
    finally:
        os._exit(os.WEXITSTATUS(status) if os.WIFEXITED(status) else 255)


def stop_supervised(proc: subprocess.Popen[bytes]) -> tuple[bytes, bytes]:
    """Stop a command started with :func:`supervised`; what it had printed."""
    if os.getpgid(0) != _group_of(proc):
        proc.terminate()
        try:
            return proc.communicate(timeout=_STOP_WITHIN_S)
        except subprocess.TimeoutExpired:
            pass                # unsupervised and ignoring SIGTERM, or its supervisor is stuck
    return kill_and_drain(proc)


def _group_of(proc: subprocess.Popen[bytes]) -> int | None:
    try:
        return os.getpgid(proc.pid)
    except OSError:
        return None


def kill_and_drain(proc: subprocess.Popen[bytes], timeout_s: float = 2.0) -> tuple[bytes, bytes]:
    """Kill the sandbox's process group and return its output, whole or as far as it was read:
    a survivor that holds the pipes open must not cost what was already printed."""
    kill_sandbox_group(proc)
    try:
        return proc.communicate(timeout=timeout_s)
    except subprocess.TimeoutExpired as exc:
        return exc.output or b"", exc.stderr or b""
