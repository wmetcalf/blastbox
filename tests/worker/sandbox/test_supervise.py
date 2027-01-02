"""Nothing a command started outlives it, and its output survives a timeout."""
from __future__ import annotations

import os
import resource
import signal
import subprocess
import sys
import threading
import time
from dataclasses import replace

import pytest

from blastbox.errors import SandboxError
from blastbox.limits import Limits
from blastbox.worker.sandbox import supervise
from blastbox.worker.sandbox.base import SandboxRequest
from blastbox.worker.sandbox.container import ContainerSandbox

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="a child subreaper is Linux's")


@pytest.fixture
def left(tmp_path):
    """The live processes that wrote their pid to ``$PIDS``, killed afterwards."""
    pids = tmp_path / "pids"

    def _alive() -> list[int]:
        found = []
        for pid in map(int, pids.read_text().split()) if pids.exists() else ():
            try:
                with open(f"/proc/{pid}/stat") as f:
                    if f.read().rpartition(")")[2].split()[0] not in "ZX":
                        found.append(pid)
            except OSError:
                pass
        return found

    _alive.path = str(pids)  # type: ignore[attr-defined]
    yield _alive
    for pid in _alive():
        os.kill(pid, signal.SIGKILL)


def _until_started(left, running) -> None:
    deadline = time.monotonic() + 10
    while not left():
        assert running() and time.monotonic() < deadline, "the command never said its pid"
        time.sleep(0.01)


def _run(left, script: str, timeout_s: int = 20):
    return ContainerSandbox().run(SandboxRequest(
        argv=["/bin/sh", "-c", script], env={"PIDS": left.path},
        limits=replace(Limits(), timeout_s=timeout_s)))


#: Starts a child in its own session that says who it is, and waits until it has.
_OWN_SESSION = ("setsid sh -c 'echo $$ >> $PIDS; exec sleep 300' {io} & "
                "while [ ! -s $PIDS ]; do sleep 0.01; done; ")


def test_a_timeout_ends_a_child_in_its_own_session_and_keeps_the_output(left):
    started = time.monotonic()
    result = _run(left, "echo found; echo why >&2; " + _OWN_SESSION.format(io="") + "sleep 300", 1)
    assert (result.killed, result.exit_code) == (True, -signal.SIGKILL)
    assert (result.stdout, result.stderr) == (b"found\n", b"why\n")
    assert os.path.getsize(left.path) and left() == []
    assert time.monotonic() - started < 4


def test_a_normal_exit_ends_what_the_command_left_running(left):
    started = time.monotonic()
    result = _run(left, "echo found; " + _OWN_SESSION.format(io=">/dev/null 2>&1") + "exit 7")
    assert (result.killed, result.exit_code, result.stdout) == (False, 7, b"found\n")
    assert os.path.getsize(left.path) and left() == []
    assert time.monotonic() - started < 2


def test_what_still_holds_the_output_is_waited_for_until_the_timeout(left):
    """It may still have evidence to write. At the timeout it ends like the command itself."""
    result = _run(left, "echo found; " + _OWN_SESSION.format(io="") + "exit 7", 2)
    assert (result.killed, result.exit_code, result.stdout) == (True, -signal.SIGKILL, b"found\n")
    assert os.path.getsize(left.path) and left() == []


@pytest.mark.parametrize("late", ["(sleep 1.5; echo evidence) &", "(sleep 1.5; echo evidence >&2) &",
                                  "setsid sh -c '(sleep 1.5; echo evidence) & exit 0' &"])
def test_late_output_is_heard(left, late):
    result = _run(left, late + " exit 0")
    assert (result.exit_code, result.killed) == (0, False)
    assert result.stdout + result.stderr == b"evidence\n"


def test_a_command_that_exits_just_in_time_is_not_reported_killed(left):
    result = _run(left, _OWN_SESSION.format(io=">/dev/null 2>&1") + "sleep 1.5; echo done", 2)
    assert (result.exit_code, result.killed, result.stdout) == (0, False, b"done\n")
    assert left() == []


def test_a_process_whose_main_thread_has_ended_is_still_ended(left):
    """It shows as a zombie, and nobody can reap it while its other threads run."""
    threads = ("import ctypes, os, threading, time\n"
               "os.setsid()\n"
               "threading.Thread(target=time.sleep, args=(20,)).start()\n"
               "open(os.environ['PIDS'], 'a').write(str(os.getpid()))\n"
               "ctypes.CDLL(None).syscall(60 if os.uname().machine == 'x86_64' else 93, 0)\n")
    result = ContainerSandbox().run(SandboxRequest(
        argv=["/bin/sh", "-c", "\"$0\" -c \"$1\" >/dev/null 2>&1 & "
              "while [ ! -s $PIDS ]; do sleep 0.05; done; sleep 0.3", sys.executable, threads],
        env={"PIDS": left.path}, limits=replace(Limits(), timeout_s=10)))
    assert result.exit_code == 0
    with open(left.path) as f:
        assert not os.path.exists(f"/proc/{f.read()}")


def test_orphans_are_reaped_while_the_output_is_held(left):
    """Unreaped they use up the container's process limit."""
    result = _run(left, "P=$PPID; (sleep 0.3; for i in 1 2 3 4 5 6 7 8 9; do (/bin/true &); done; sleep 0.5; "
                        "cat /proc/[0-9]*/stat 2>/dev/null | grep -c \") Z $P \") & sleep 0.1")
    assert result.stdout == b"0\n"


def test_a_pipe_the_worker_itself_writes_to_is_not_waited_for():
    """It hangs up when the worker ends, not when the command does."""
    script = """
import subprocess
from blastbox.worker.sandbox.supervise import supervised
subprocess.Popen(["/bin/true"], stdout=subprocess.PIPE, start_new_session=True,
                 preexec_fn=supervised()).communicate(timeout=5)
"""
    assert subprocess.run([sys.executable, "-c", script], stderr=subprocess.PIPE,
                          timeout=20).returncode == 0


def test_the_command_ends_when_the_worker_dies(left):
    """The supervisor reads nothing, but its read end keeps a writer from failing."""
    worker = subprocess.Popen([sys.executable, "-c", """
import os
from blastbox.worker.sandbox.base import SandboxRequest
from blastbox.worker.sandbox.container import ContainerSandbox
ContainerSandbox().run(SandboxRequest(argv=["/bin/sh", "-c", "echo $$ >> $PIDS; exec yes"],
                                      env={"PIDS": os.environ["PIDS"]}))
"""], env={**os.environ, "PIDS": left.path})
    try:
        _until_started(left, lambda: worker.poll() is None)
    finally:
        worker.kill()
        worker.wait()
    deadline = time.monotonic() + 8
    while left() and time.monotonic() < deadline:
        time.sleep(0.05)
    assert left() == []


def test_a_long_chain_in_one_session_ends_at_once(left, monkeypatch):
    """Killed one generation at a time, a chain can outlast the time there is for it."""
    chain = ("import os,sys,time\n"
             "for _ in range(150):\n"
             "    if os.fork():\n"
             "        time.sleep(20)\n"        # should the kill ever fail, they end by themselves
             "        os._exit(0)\n"           # and never fork again
             "open(os.environ['PIDS'],'a').write(str(os.getpid())+' ')\n"
             "time.sleep(20)\n")
    monkeypatch.setattr(supervise, "_KILL_FOR_S", 0.1)
    result = ContainerSandbox().run(SandboxRequest(
        argv=[sys.executable, "-c", chain], env={"PIDS": left.path},
        limits=replace(Limits(), timeout_s=2)))
    assert result.killed
    assert os.path.getsize(left.path) and left() == []


def test_a_huge_file_limit_does_not_hold_up_the_supervisor(monkeypatch):
    """Where close_range is refused, closing up to the limit takes minutes."""
    monkeypatch.setattr(os, "closerange", lambda low, high: pytest.fail("counted"))
    assert ContainerSandbox().run(SandboxRequest(argv=["/bin/true"])).exit_code == 0


def test_a_kernel_that_reads_but_does_not_set_the_flag_is_no_supervisor(monkeypatch):
    real = supervise._prctl
    monkeypatch.setattr(supervise, "_prctl", lambda option, *rest: -1 if option
                        == supervise._PR_SET_CHILD_SUBREAPER else real(option, *rest))
    assert not supervise.can_supervise()


def test_descendants_that_keep_starting_sessions_are_all_ended(left):
    nested = "echo $$ >> $PIDS; setsid sh -c \"echo \\$\\$ >> $PIDS; exec sleep 300\" & sleep 300"
    result = _run(left, f"setsid sh -c '{nested}' >/dev/null 2>&1 & "
                        "while [ $(cat $PIDS 2>/dev/null | wc -l) -lt 2 ]; do sleep 0.01; done")
    assert result.exit_code == 0 and left() == []
    with open(left.path) as f:
        assert len(f.read().split()) == 2


def test_the_command_ends_as_it_did_without_a_supervisor():
    box = ContainerSandbox()
    for script, code in (("exit 0", 0), ("exit 3", 3), ("kill -TERM $$", -15), ("kill -KILL $$", -9),
                         ("kill -SEGV $$", -11)):
        assert box.run(SandboxRequest(argv=["/bin/sh", "-c", script])).exit_code == code, script
    with pytest.raises(SandboxError, match="failed to start"):
        box.run(SandboxRequest(argv=["/no/such/program"]))


def test_one_run_does_not_end_the_children_of_another(left):
    first = {}
    slow = threading.Thread(target=lambda: first.update(
        r=_run(left, "echo $$ >> $PIDS; sleep 1.5; echo done")))
    slow.start()
    _until_started(left, slow.is_alive)
    assert ContainerSandbox().run(SandboxRequest(argv=["/bin/true"])).exit_code == 0
    slow.join()
    assert first["r"].stdout == b"done\n" and first["r"].exit_code == 0


def test_the_supervisor_of_a_crashed_command_dumps_no_core():
    """It is a copy of the worker, so its core would hold the worker's memory."""
    def _no_core() -> None:         # as the backends' own limits do, for the command alone
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))

    before = resource.getrlimit(resource.RLIMIT_CORE)
    if before[1] == 0:
        pytest.skip("core dumps are off here")
    resource.setrlimit(resource.RLIMIT_CORE, (before[1], before[1]))
    try:
        proc = subprocess.Popen(["/bin/sh", "-c", "kill -SEGV $$"], start_new_session=True,
                                preexec_fn=supervise.supervised(_no_core))
    finally:
        resource.setrlimit(resource.RLIMIT_CORE, before)
    _pid, status = os.waitpid(proc.pid, 0)
    proc.returncode = 0
    assert os.WTERMSIG(status) == signal.SIGSEGV and not os.WCOREDUMP(status)


_SAME_GROUP = "sh -c 'echo $$ >> $PIDS; exec sleep 300' >/dev/null 2>&1 & "


@pytest.mark.parametrize("trap", ["", "trap '' TERM; "])
def test_without_a_subreaper_a_timeout_still_ends_the_group(left, monkeypatch, caplog, trap):
    monkeypatch.setattr(supervise, "_prctl", None)
    result = _run(left, trap + "echo found; " + _SAME_GROUP + "while :; do sleep 0.05; done", 1)
    assert result.killed and result.stdout == b"found\n"
    assert os.path.getsize(left.path) and left() == []
    assert "sandbox.unsupervised" in caplog.text


def test_a_command_that_stops_its_supervisor_still_loses_its_group(left, monkeypatch):
    monkeypatch.setattr(supervise, "_STOP_WITHIN_S", 0.3)
    result = _run(left, "echo found; " + _SAME_GROUP + "kill -STOP $PPID; sleep 300", 1)
    assert result.killed and result.stdout == b"found\n"
    assert os.path.getsize(left.path) and left() == []


def test_a_stopped_supervisor_still_loses_the_sessions_below_the_command(left, monkeypatch):
    monkeypatch.setattr(supervise, "_STOP_WITHIN_S", 0.3)
    result = _run(left, _OWN_SESSION.format(io=">/dev/null 2>&1") + "kill -STOP $PPID; sleep 300", 1)
    assert result.killed
    assert os.path.getsize(left.path) and left() == []


def test_a_survivor_that_holds_the_pipes_does_not_cost_the_output(left):
    """What bwrap and nsjail use: the group is killed, a child elsewhere keeps the pipe open."""
    proc = subprocess.Popen(
        ["/bin/sh", "-c", "echo found; " + _OWN_SESSION.format(io="") + "sleep 300"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True,
        env={"PATH": os.environ["PATH"], "PIDS": left.path})
    try:
        _until_started(left, lambda: proc.poll() is None)
        assert supervise.kill_and_drain(proc, timeout_s=0.3) == (b"found\n", b"")
    finally:
        if proc.poll() is None:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait(5)
