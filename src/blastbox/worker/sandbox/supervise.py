"""Leave nothing running when a sandboxed command ends, and keep what it printed.

``kill_sandbox_group`` signals one process group. A child that called ``setsid`` is in another,
so it outlived a timeout; it also held the output pipes open, and the drain that follows a kill
then gave up and returned no output at all. A command that exited normally was never followed by
a kill, so its background children ran on into the engine's next step. bwrap and nsjail end
everything with their PID namespace. ``container`` and ``nono`` have none: they use this.

The process ``Popen`` starts stays behind as a SUPERVISOR, and its child becomes the command. The
supervisor is a child subreaper, so a descendant whose parent died becomes its child whatever
session it is in. When the command exits, what it left has a moment to finish (a helper still
writing output); then, or as soon as SIGTERM asks for a stop, the supervisor kills and reaps until
it has no child left, and ends the way the command did (same exit code or signal).

Not a security boundary: the command runs as the same user, so it can kill its supervisor, just
as it can kill the worker. What it leaves then lasts until the container is destroyed.
"""
from __future__ import annotations

import ctypes
import logging
import os
import signal
import subprocess
import sys
import time
from typing import Callable, NoReturn

from blastbox.worker.sandbox.base import kill_sandbox_group

_log = logging.getLogger("blastbox.worker.sandbox.supervise")

_PR_SET_PDEATHSIG = 1
_PR_SET_DUMPABLE = 4
_PR_SET_CHILD_SUBREAPER = 36
_PR_GET_CHILD_SUBREAPER = 37
#: How long what a command left running may take to finish on its own.
_FINISH_WITHIN_S = 1.0
#: How long the supervisor keeps killing descendants that fork faster than they die.
_KILL_FOR_S = 3.0
#: How long the worker waits for it before falling back to the process group.
_STOP_WITHIN_S = 5.0
_SIGNALS = frozenset({signal.SIGCHLD, signal.SIGTERM})

# Resolved here: a forked child of a threaded worker must not take the loader's lock.
_prctl = ctypes.CDLL(None, use_errno=True).prctl if sys.platform == "linux" else None


def _can_supervise() -> bool:
    return _prctl is not None and _prctl(
        _PR_GET_CHILD_SUBREAPER, ctypes.byref(ctypes.c_int()), 0, 0, 0) == 0


def supervised(prepare: Callable[[], None]) -> Callable[[], None]:
    """A ``preexec_fn`` that leaves a supervisor behind and runs ``prepare`` in the command.

    Where the kernel has no subreaper the command runs unsupervised: its group is killed on a
    timeout, and nothing else."""
    if not _can_supervise():
        _log.warning("sandbox.unsupervised reason=no_child_subreaper "
                     "impact=processes_a_command_leaves_in_another_session_survive_it")
        return prepare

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
        # This is a copy of the worker, and it may end by the signal that crashed the command:
        # its memory must not become a core dump.
        assert _prctl is not None
        _prctl(_PR_SET_DUMPABLE, 0, 0, 0, 0)
        # The output pipes, and the pipe on which Popen waits for the command's exec.
        os.closerange(0, os.sysconf("SC_OPEN_MAX"))
        ended, finish_by = None, 0.0
        while True:
            if ended is None:
                stopping = signal.sigwait(_SIGNALS) == signal.SIGTERM
            else:
                left = finish_by - time.monotonic()
                got = signal.sigtimedwait(_SIGNALS, left) if left > 0 else None
                stopping = got is None or got.si_signo == signal.SIGTERM
            if stopping:
                break
            try:
                while (reaped := os.waitpid(-1, os.WNOHANG))[0]:
                    if reaped[0] == command:
                        ended, finish_by = reaped[1], time.monotonic() + _FINISH_WITHIN_S
            except ChildProcessError:
                break
        status = status if ended is None else ended
        _kill_children()
    finally:
        _end_like(status)


def _children(parent: int) -> list[int]:
    found = []
    for name in os.listdir("/proc"):
        if name.isdigit():
            try:
                with open(f"/proc/{name}/stat", "rb") as f:
                    # "pid (comm) state ppid ...", and comm may hold spaces and parentheses.
                    if int(f.read().rpartition(b")")[2].split()[1]) == parent:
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
        for child in _children(os.getpid()):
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
    if _can_supervise() and os.getpgid(0) != _group_of(proc):
        proc.terminate()
        try:
            return proc.communicate(timeout=_STOP_WITHIN_S)
        except subprocess.TimeoutExpired:
            # The command stopped its supervisor. Its own group is not the supervisor's.
            for child in _children(proc.pid):
                try:
                    if os.getpgid(child) == child:
                        os.killpg(child, signal.SIGKILL)
                    else:
                        os.kill(child, signal.SIGKILL)
                except ProcessLookupError:
                    pass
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
