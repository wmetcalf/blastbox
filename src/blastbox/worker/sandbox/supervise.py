"""Leave nothing running when a sandboxed command ends, and keep what it printed.

``kill_sandbox_group`` signals one process group. A child that called ``setsid`` is in another,
so it outlived a timeout; it also held the output pipes open, and the drain that follows a kill
then gave up and returned no output at all. A command that exited normally was never followed by
a kill, so its background children ran on into the engine's next step. bwrap and nsjail end
everything with their PID namespace. ``container`` and ``nono`` have none: they use this.

The process ``Popen`` starts stays behind as a SUPERVISOR, and its child becomes the command. The
supervisor is a child subreaper, so a descendant whose parent died becomes its child whatever
session it is in. It waits until the command has exited and nobody is left who could still write to
its output, as ``communicate`` does, or until SIGTERM asks for a stop or the worker is gone; then it kills and reaps every
descendant, and ends the way the command did (same exit code or signal).

Not a security boundary: the command runs as the same user, so it can kill its supervisor, just
as it can kill the worker. What it leaves then lasts until the container is destroyed.
"""
from __future__ import annotations

import ctypes
import logging
import os
import select
import signal
import stat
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
#: How often the supervisor looks whether the output is still held: no signal tells it.
_LOOK_EVERY_S = 0.02
#: How often it looks whether the worker is still there. Without it nobody reads the output, and
#: the supervisor's read end would let a writer block for ever instead of failing.
_WORKER_EVERY_S = 1.0
#: How long the supervisor keeps killing descendants that fork faster than they die.
_KILL_FOR_S = 3.0
#: How long the worker waits for it before falling back to the process group.
_STOP_WITHIN_S = 5.0
_SIGNALS = frozenset({signal.SIGCHLD, signal.SIGTERM})

# Resolved here: a forked child of a threaded worker must not take the loader's lock.
_prctl = ctypes.CDLL(None, use_errno=True).prctl if sys.platform == "linux" else None


def can_supervise() -> bool:
    """Whether the kernel lets us, and /proc is there: sets this process's own subreaper flag to what it is."""
    now = ctypes.c_int()
    return (_prctl is not None and os.path.isdir("/proc/self/fd")
            and _prctl(_PR_GET_CHILD_SUBREAPER, ctypes.byref(now), 0, 0, 0) == 0
            and _prctl(_PR_SET_CHILD_SUBREAPER, now.value, 0, 0, 0) == 0)


def supervised(prepare: Callable[[], None] = lambda: None, *,
               wait_for_output: bool = True) -> Callable[[], None]:
    """A ``preexec_fn`` that leaves a supervisor behind and runs ``prepare`` in the command.

    ``wait_for_output=False`` ends what the command left as soon as it exits, whoever still holds
    its output. Where the kernel has no subreaper the command runs unsupervised: its group is
    killed on a timeout, and nothing else."""
    if not can_supervise():
        _log.warning("sandbox.unsupervised reason=no_child_subreaper_or_proc "
                     "impact=processes_a_command_leaves_in_another_session_survive_it")
        return prepare

    worker = os.getpid()
    own = {_pipe(1), _pipe(2)}       # inherited, it is held for as long as the worker lives

    def _preexec() -> None:
        if _prctl is None or _prctl(_PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) != 0:
            prepare()
            return
        before = signal.pthread_sigmask(signal.SIG_BLOCK, _SIGNALS)
        signal.signal(signal.SIGCHLD, signal.SIG_DFL)   # ignored, exit statuses would be lost
        supervisor = os.getpid()
        command = os.fork()
        if command:
            _supervise(command, worker, own if wait_for_output else None)
        os.setsid()
        _prctl(_PR_SET_PDEATHSIG, signal.SIGKILL, 0, 0, 0)
        if os.getppid() != supervisor:
            os._exit(255)
        signal.pthread_sigmask(signal.SIG_SETMASK, before)
        prepare()

    return _preexec


def _supervise(command: int, worker: int, not_watched: set[int | None] | None) -> NoReturn:
    """Never returns: the caller's next step is ``exec``."""
    status = signal.SIGKILL.value
    try:
        output = _let_go(watch=[] if not_watched is None else
                         [fd for fd in (1, 2) if _pipe(fd) not in {None, *not_watched}])
        # This is a copy of the worker, and it may end by the signal that crashed the command:
        # its memory must not become a core dump.
        assert _prctl is not None
        _prctl(_PR_SET_DUMPABLE, 0, 0, 0, 0)
        ended: int | None = None
        while ended is None or _held(output):
            got = signal.sigtimedwait(_SIGNALS, _LOOK_EVERY_S if ended is not None else _WORKER_EVERY_S)
            if (got is not None and got.si_signo == signal.SIGTERM) or os.getppid() != worker:
                break
            ended = _reap(command, ended)
        if ended is None:
            _kill_with_group(command)       # not reaped yet, so the number is its own
            ended = os.waitpid(command, 0)[1]
        status = ended
        _kill_children()
    finally:
        _end_like(status)


def _pipe(fd: int) -> int | None:
    """Which pipe it is, or None for anything else."""
    try:
        found = os.fstat(fd)
    except OSError:
        return None
    return found.st_ino if stat.S_ISFIFO(found.st_mode) else None


def _let_go(watch: list[int]) -> list[int]:
    """Close everything this copy of the worker holds: the output pipes, and the pipe on which
    Popen waits for the command's exec. Returns new READ ends of the pipes among ``watch``, never
    read, which hang up when the last writer is gone."""
    watched = []
    # One closed for each opened: the worker may be at its limit of open files.
    os.close(0)
    for fd in (1, 2):
        try:
            if fd in watch:
                watched.append(os.open(f"/proc/self/fd/{fd}", os.O_RDONLY | os.O_NONBLOCK))
            os.close(fd)
        except OSError:
            continue
    # Listed, not counted up to the limit, which can be a billion.
    for fd in [int(name) for name in os.listdir("/proc/self/fd")]:
        if fd not in watched:
            try:
                os.close(fd)
            except OSError:
                pass            # the listing's own
    return watched


def _held(output: list[int]) -> bool:
    poll = select.poll()
    for fd in output:
        poll.register(fd, 0)
    return sum(1 for _fd, event in poll.poll(0) if event & select.POLLHUP) < len(output)


def _reap(command: int, ended: int | None) -> int | None:
    """Reap whoever has exited, orphans included; the command's status once it has."""
    while True:
        try:
            pid, status = os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            return ended
        if pid == 0:
            return ended
        if pid == command:
            ended = status


def _children(parent: int) -> list[int]:
    """Its living children: one that has exited only waits to be reaped. Its state is that of the
    main thread alone, so one with other threads still lives."""
    found = []
    for name in os.listdir("/proc"):
        if name.isdigit():
            try:
                with open(f"/proc/{name}/stat", "rb") as f:
                    # "pid (comm) state ppid ...", and comm may hold spaces and parentheses.
                    fields = f.read().rpartition(b")")[2].split()
                state, ppid, threads = fields[0], int(fields[1]), int(fields[17])
                if ppid == parent and (state not in (b"Z", b"X") or threads > 1):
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
            _kill_with_group(child)
        signal.sigtimedwait({signal.SIGCHLD}, 0.005)


def _kill_with_group(child: int) -> None:
    """A whole group at once: one by one, a long chain or a fork bomb outlasts the time for it."""
    try:
        group = os.getpgid(child)
        if group != os.getpgid(os.getpid()):        # a command that has not left ours yet
            os.killpg(group, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass
    try:
        os.kill(child, signal.SIGKILL)      # it may have left that group in between
    except ProcessLookupError:
        pass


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
    if end_supervised(proc):
        return _drain(proc, 2.0)
    return kill_and_drain(proc)


def end_supervised(proc: subprocess.Popen[bytes]) -> bool:
    """Have the supervisor end the command and all it started. False if there is none, or it did
    not answer: then the caller kills the process group."""
    if not can_supervise() or os.getpgid(0) == _group_of(proc):
        return False
    proc.terminate()
    try:
        proc.wait(_STOP_WITHIN_S)
        return True
    except subprocess.TimeoutExpired:
        pass
    # The command stopped it, or it is overwhelmed. Stopped for certain it reaps nothing, so the
    # numbers of its children stay theirs.
    proc.send_signal(signal.SIGSTOP)
    deadline = time.monotonic() + 0.5
    while _state(proc.pid) != "T":
        if proc.returncode is not None:
            return True         # it did answer, just now
        if time.monotonic() > deadline:
            return False
        time.sleep(0.005)
    # It is still the subreaper: whoever loses its parent here becomes its child, and is next.
    deadline = time.monotonic() + _KILL_FOR_S
    while (children := _children(proc.pid)) and time.monotonic() < deadline:
        for child in children:
            _kill_with_group(child)
        time.sleep(0.005)
    return False


def _state(pid: int) -> str:
    try:
        with open(f"/proc/{pid}/stat", "rb") as f:
            return f.read().rpartition(b")")[2].split()[0].decode()
    except (OSError, IndexError):
        return ""


def _group_of(proc: subprocess.Popen[bytes]) -> int | None:
    try:
        return os.getpgid(proc.pid)
    except OSError:
        return None


def kill_and_drain(proc: subprocess.Popen[bytes], timeout_s: float = 2.0) -> tuple[bytes, bytes]:
    """Kill the sandbox's process group and return its output, whole or as far as it was read:
    a survivor that holds the pipes open must not cost what was already printed."""
    kill_sandbox_group(proc)
    return _drain(proc, timeout_s)


def _drain(proc: subprocess.Popen[bytes], timeout_s: float) -> tuple[bytes, bytes]:
    try:
        return proc.communicate(timeout=timeout_s)
    except subprocess.TimeoutExpired as exc:
        return exc.output or b"", exc.stderr or b""
