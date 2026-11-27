"""C7 (marla round 1): a warm FC image whose init does not start the guest clock service.

The host always sends host_time now, and a non-root agent with no root clock service refuses a
skewed restore (fail-closed by design: a silently skewed clock is the RedTusk outage class). An
engine repo that vendors an old init but pip-installs this wheel would therefore fail EVERY warm
job on its next rebuild -- found only at run time. The rootfs stamp now records whether the image
ships the service, and preflight FAILs a warm FC image that does not.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from blastbox.host import preflight as pf
from blastbox.host import rootfs_stamp as rs
from blastbox.host.preflight import Status

from .test_preflight import _healthy

#: The init every blastbox image ships (all three Dockerfiles COPY it to /init).
SHIPPED_INIT = (Path(__file__).resolve().parents[2] / "deploy" / "firecracker" / "init").read_bytes()


def _tree(tmp_path: Path, *, service: bool, init_line: bool) -> Path:
    tree = tmp_path / "tree"
    (tree / "opt" / "blastbox").mkdir(parents=True)
    if service:
        (tree / "opt" / "blastbox" / "sync_clock.py").write_text("# service\n")
    if init_line:
        (tree / "init").write_bytes(SHIPPED_INIT)
    else:
        (tree / "init").write_text("#!/bin/sh\nexec setpriv --reuid x python3 "
                                   "/opt/blastbox/run_guest.py\n")
    return tree


@pytest.mark.parametrize("service,init_line,want", [(True, True, "clock-sync"),
                                                     (True, False, ""), (False, True, "-"),
                                                     (False, False, "-")])
def test_the_stamp_records_whether_the_image_ships_the_clock_service(tmp_path, service,
                                                                     init_line, want):
    tree = _tree(tmp_path, service=service, init_line=init_line)
    rs.write_into_tree(tree, rs.RootfsStamp(blastbox_version="0.1.50"))
    stamp = rs.read_from_dir(tree)
    assert stamp.guest_features == want


def test_a_symlinked_init_is_not_followed(tmp_path):
    tree = _tree(tmp_path, service=True, init_line=False)
    host_file = tmp_path / "host-init"
    host_file.write_text("python3 /opt/blastbox/sync_clock.py &\n")
    (tree / "init").unlink()
    (tree / "init").symlink_to(host_file)
    assert rs.detect_guest_features(tree) == ""        # never read through the link: unknown


def test_a_legacy_stamp_has_no_features_and_is_not_judged():
    stamp = rs.RootfsStamp.from_json('{"blastbox_version": "0.1.40"}')
    assert stamp.guest_features == ""
    assert rs.clock_problem_of(stamp) == ""


class _Host(type(_healthy())):  # type: ignore[misc]
    pass


def _warm(problem: str):
    host = _healthy(env={"BLASTBOX_POOL_WARM_SNAPSHOT": "1"})
    host.clock_problems = {"/var/lib/blastbox/fc/rootfs.ext4": problem}
    host.rootfs_clock_problem = lambda p: (  # type: ignore[method-assign]
        ("fail", host.clock_problems[p]) if host.clock_problems.get(p) else ("", ""))
    return host


def test_preflight_fails_a_warm_image_without_the_clock_service():
    host = _warm("image lacks the guest clock service")
    c = {c.name: c for c in pf.run_preflight(host, ["firecracker"])}["fc-guest"]
    assert c.status is Status.FAIL and "clock service" in c.detail


def test_preflight_passes_a_warm_image_with_it_and_ignores_cold():
    host = _warm("")
    assert {c.name: c for c in pf.run_preflight(host, ["firecracker"])}["fc-guest"].status \
        is Status.PASS
    cold = _healthy()
    cold.rootfs_clock_problem = lambda p: ("fail", "image lacks the guest clock service")  # type: ignore[method-assign]
    assert {c.name: c for c in pf.run_preflight(cold, ["firecracker"])}["fc-guest"].status \
        is Status.PASS                              # cold FC boots fresh: no restore skew


def test_the_clock_problem_names_the_fix():
    msg = rs.clock_problem_of(rs.RootfsStamp(blastbox_version="0.1.50", guest_features="-"))
    assert "sync_clock.py" in msg and "init" in msg


# --------------------------------------------------------------------------- marla round 2
import os  # noqa: E402
import stat  # noqa: E402


def _good_tree(tmp_path, init=SHIPPED_INIT):
    t = tmp_path / "t"
    (t / "opt" / "blastbox").mkdir(parents=True)
    (t / "opt" / "blastbox" / "sync_clock.py").write_text("print()\n")
    (t / "init").write_bytes(init)
    return t


def test_an_unreadable_clock_service_is_unknown_not_absent(tmp_path):
    """R9: EACCES (an image exported unprivileged) is 'cannot tell', not 'absent'."""
    if os.geteuid() == 0:
        pytest.skip("root reads anything")
    t = _good_tree(tmp_path)
    os.chmod(t / "opt" / "blastbox" / "sync_clock.py", 0)
    assert rs.detect_guest_features(t) == ""


def test_a_symlinked_init_is_unknown_not_absent(tmp_path):
    t = _good_tree(tmp_path)
    (t / "init").rename(t / "opt" / "blastbox" / "init")
    os.symlink("/opt/blastbox/init", t / "init")
    assert rs.detect_guest_features(t) == ""


@pytest.mark.parametrize("init", [
    b"#!/bin/sh\n# python3 /opt/blastbox/sync_clock.py &\nexec x\n",
    b"#!/bin/sh\n    # start /opt/blastbox/sync_clock.py later\nexec x\n",
    b"#!/bin/sh\necho 'see sync_clock.py docs'  # sync_clock.py\nexec x\n",
])
def test_a_commented_or_mentioned_service_does_not_count(tmp_path, init):
    """R10: only an uncommented INVOCATION counts as init starting the service. Round 5 (ruling
    A): a missing mention is not a FAIL either -- init can source or exec another script."""
    assert rs.detect_guest_features(_good_tree(tmp_path, init)) == ""


def test_a_planted_node_is_never_opened(tmp_path, monkeypatch):
    """R11: lstat and require a regular file BEFORE opening anything from the image (a char
    device opened at stamp time can have host side effects)."""
    t = tmp_path / "t"
    (t / "opt" / "blastbox").mkdir(parents=True)
    os.mkfifo(t / "init")
    os.mkfifo(t / "opt" / "blastbox" / "sync_clock.py")
    opened = []
    real = os.open

    def spy(path, flags, *a, **k):
        fd = real(path, flags, *a, **k)
        opened.append((str(path), stat.S_ISFIFO(os.fstat(fd).st_mode)))
        return fd
    monkeypatch.setattr(rs.os, "open", spy)
    assert rs.detect_guest_features(t) == ""
    assert not [o for o in opened if o[1]]


def test_an_unknown_stamp_warns_in_preflight():
    level, msg = rs.clock_verdict(rs.RootfsStamp(blastbox_version="0.1.50", guest_features=""))
    assert level == "warn" and "could not" in msg
    host = _healthy(env={"BLASTBOX_POOL_WARM_SNAPSHOT": "1"})
    host.rootfs_clock_problem = lambda p: ("warn", "clock service could not be checked")  # type: ignore[method-assign]
    c = {c.name: c for c in pf.run_preflight(host, ["firecracker"])}["fc-guest"]
    assert c.status is Status.WARN and "clock service" in c.detail


def test_the_shipped_init_counts_as_starting_the_service():
    assert rs._init_clock_verdict(SHIPPED_INIT) == "clock-sync"


# --------------------------------------------------------------------------- marla round 3
@pytest.mark.parametrize("line", [
    'python3 /opt/blastbox/sync_clock.py "$U" &',
    "python3 -u /opt/blastbox/sync_clock.py &",
    "exec python3 /opt/blastbox/sync_clock.py",
    "nohup python3 /opt/blastbox/sync_clock.py &",
    "/usr/bin/env python3 /opt/blastbox/sync_clock.py &",
    "PYTHONUNBUFFERED=1 python3 /opt/blastbox/sync_clock.py &",
    "python3 /opt/blastbox/sync_clock.py&",
    "setsid python3 /opt/blastbox/sync_clock.py &",
    "python3.12 /opt/blastbox/sync_clock.py x > /dev/console 2>&1 &",
])
def test_every_ordinary_way_to_start_the_service_counts(line):
    """Ruling E (round 6): no init is parsed any more -- a start line in a custom init is
    unknown (''), never a PASS."""
    assert rs._init_clock_verdict(f"#!/bin/sh\n{line}\n".encode()) == ""


@pytest.mark.parametrize("line", [
    "# python3 /opt/blastbox/sync_clock.py &",
    "echo python3 /opt/blastbox/sync_clock.py",
    "echo 'see sync_clock.py docs'  # sync_clock.py",
    "cat /opt/blastbox/sync_clock.py",
    "python3 -c 'print(1)' /opt/blastbox/sync_clock.py",
    'python3 "unterminated /opt/blastbox/sync_clock.py',
])
def test_mentions_comments_and_garbage_do_not_count(line):
    assert rs._init_clock_verdict(f"#!/bin/sh\n{line}\n".encode()) == ""


def test_a_plainly_absent_service_is_absent_even_with_an_unjudgeable_init(tmp_path):
    """S7: no service file -> '-' without reading init (a usrmerge /sbin link is irrelevant)."""
    t = tmp_path / "t"
    (t / "usr" / "sbin").mkdir(parents=True)
    os.symlink("usr/sbin", t / "sbin")
    assert rs.detect_guest_features(t) == "-"


def test_an_unjudgeable_init_is_unknown_even_with_a_good_sbin_init(tmp_path):
    """T7 (supersedes round 3's S7 tree 2): FC boots init=/init only; a directory there is
    unjudgeable, whatever sbin/init says."""
    t = tmp_path / "t"
    (t / "opt" / "blastbox").mkdir(parents=True)
    (t / "opt" / "blastbox" / "sync_clock.py").write_text("x")
    (t / "init").mkdir()
    (t / "sbin").mkdir()
    (t / "sbin" / "init").write_text("python3 /opt/blastbox/sync_clock.py &\n")
    assert rs.detect_guest_features(t) == ""


def test_only_unjudgeable_inits_is_unknown(tmp_path):
    t = tmp_path / "t"
    (t / "opt" / "blastbox").mkdir(parents=True)
    (t / "opt" / "blastbox" / "sync_clock.py").write_text("x")
    (t / "init").mkdir()
    assert rs.detect_guest_features(t) == ""


# --------------------------------------------------------------------------- marla round 4
_P = "/opt/blastbox/sync_clock.py"


@pytest.mark.parametrize("line,want", [
    # PASS: an unconditional top-level start
    (f'python3 {_P} "$U" &', "clock-sync"),
    (f"python3 {_P} > /dev/console 2>&1 &", "clock-sync"),
    (f'python3 {_P} "$DROP_USER" \\\n    > /dev/console 2>&1 &', ""),
    (f"</dev/null python3 {_P} &", "clock-sync"),
    (f"python3 -W ignore {_P} &", "clock-sync"),
    (f"true; python3 -u {_P} &", ""),
    (f"exec {_P}", "clock-sync"),
    # WARN (''): a mention that is not a provable start
    (f"while true; do python3 {_P}; sleep 1; done &", ""),
    (f"( python3 {_P} & )", ""),
    (f"{{ python3 {_P}; }} &", ""),
    (f"if [ -x /usr/bin/python3 ]; then python3 {_P} & fi", ""),
    (f"test -f /run/enable-clock && python3 {_P} &", ""),
    (f"command -v {_P} >/dev/null || echo missing", ""),
    (f": > {_P}", ""),
    ("> sync_clock.py", ""),
    (f"python3 -c'print(1)' {_P}", ""),
    (f"python3 -m runpy {_P}", ""),
    (f"echo {_P}", ""),
    (f'python3 "unterminated {_P}', ""),
    # round 5 (ruling A): lexing never FAILs -- a missing mention is '' too
    (f"# python3 {_P} &", ""),
    ("exec setpriv --reuid x python3 /opt/blastbox/run_guest.py", ""),
])
def test_the_clock_start_verdict_is_conservative(line, want):
    """Ruling E: every custom init is '' (WARN), whatever it says -- never PASS, never FAIL."""
    assert rs._init_clock_verdict(f"#!/bin/sh\n{line}\n".encode()) == ""


def _linked_init_tree(tmp_path, name, init_text, sbin_text):
    t = tmp_path / name
    (t / "opt" / "blastbox").mkdir(parents=True)
    (t / "opt" / "blastbox" / "sync_clock.py").write_text("x")
    (t / "opt" / "blastbox" / "init.sh").write_text(init_text)
    os.symlink("opt/blastbox/init.sh", t / "init")
    (t / "sbin").mkdir()
    (t / "sbin" / "init").write_text(sbin_text)
    return t


def test_only_slash_init_is_judged_because_fc_boots_init_slash_init(tmp_path):
    """T7: an unjudgeable /init is '' whatever sbin/init says (the kernel never falls back)."""
    start = f"python3 {_P} &\n"
    assert rs.detect_guest_features(_linked_init_tree(tmp_path, "a", start, "#!/bin/sh\n")) == ""
    assert rs.detect_guest_features(_linked_init_tree(tmp_path, "b", "#!/bin/sh\n", start)) == ""
    t = tmp_path / "c"
    (t / "opt" / "blastbox").mkdir(parents=True)
    (t / "opt" / "blastbox" / "sync_clock.py").write_text("x")
    (t / "init").write_bytes(SHIPPED_INIT)
    (t / "sbin").mkdir()
    (t / "sbin" / "init").write_text("#!/bin/sh\n")
    assert rs.detect_guest_features(t) == "clock-sync"
    (t / "init").unlink()
    assert rs.detect_guest_features(t) == "-"                # no /init: nothing starts it


# --------------------------------------------------------------------------- marla round 5/6
# Ruling E (round 6): no shell parser. PASS = the service file is present AND /init is a
# byte-identical blastbox init (its sha256 in KNOWN_CLOCK_INITS); FAIL = either is absent;
# everything else '' (WARN). Every former lexer case is now ''.
_FORMER = [
    f'python3 {_P} "$U" &', f"python3 -u {_P} &", f"exec python3 {_P}",
    f"nohup python3 {_P} &", f"/usr/bin/env python3 {_P} &",
    f"PYTHONUNBUFFERED=1 python3 {_P} &", f"python3 {_P}&", f"setsid python3 {_P} &",
    f"</dev/null python3 {_P} &", f"python3 -W ignore {_P} &", f"2>/dev/null python3 {_P} &",
    f"python3 {_P} > /dev/console 2>&1 &",
    f"cat <<EOF\npython3 {_P}\nEOF", f"cat > /etc/motd <<-'EOF'\n\tpython3 {_P} &\n\tEOF",
    f"while false; do\npython3 {_P} &\ndone", f"if [ -e /run/never ]; then\n  python3 {_P} &\nfi",
    f"clock() {{\n  python3 {_P} &\n}}", f'case "$X" in\n  y)\n    python3 {_P} &\n    ;;\nesac',
    f"exit 0\npython3 {_P} &", f"if [ -e /run/x ]; then :; python3 {_P} & fi",
    f"test -f /run/enable-clock && python3 {_P} &", f"python3 {_P} & echo started",
    f'python3 {_P} "$DROP_USER" \\\n    > /dev/console 2>&1 &',
    # round 6's clock_probe.py false PASSes
    f"false &&\n    python3 {_P} &", f"true ||\n    python3 {_P} &",
    f"if [ -e /run/never ]; then\n    echo done\n    python3 {_P} &\nfi",
    f'if [ -e /run/never ]; then\n    echo "fi"\n    python3 {_P} &\nfi',
    f"false &&(\npython3 {_P} &\n)",
    f"cat > /run/clock.sh <<- 'EOF'\n\t#!/bin/sh\n\n\tpython3 {_P} &\n\tEOF",
    f'echo a#b "\npython3 {_P} &\n"',
    f"cat > /run/clock.sh <<- EOF\n\t#!/bin/sh\n\n\tpython3 {_P} &\n\tEOF",
    f"cat << -EOF\nEOF\npython3 {_P} &\n-EOF",
    f"[ $# -ge 0 ] && cat > /run/x <<EOF\npython3 {_P} &\nEOF",
]


def test_the_repos_init_digest_is_known():
    """Editing deploy/firecracker/init without adding its digest to KNOWN_CLOCK_INITS turns
    this red (every shipped image would then WARN)."""
    import hashlib
    assert hashlib.sha256(SHIPPED_INIT).hexdigest() in rs.KNOWN_CLOCK_INITS


@pytest.mark.parametrize("body", _FORMER)
def test_no_custom_init_is_parsed_into_a_pass(tmp_path, body):
    tree = _good_tree(tmp_path, f"#!/bin/sh\n{body}\n".encode())
    assert rs.detect_guest_features(tree) == ""


@pytest.mark.parametrize("init,want", [
    (SHIPPED_INIT, "clock-sync"),
    (SHIPPED_INIT + b"\n", ""),                                # one byte appended
    (SHIPPED_INIT.replace(b"\n", b"\r\n"), ""),               # CRLF
    (SHIPPED_INIT[:-1], ""),
])
def test_only_the_byte_identical_shipped_init_passes(tmp_path, init, want):
    assert rs.detect_guest_features(_good_tree(tmp_path, init)) == want


def test_an_init_at_the_read_cap_is_unknown(tmp_path, monkeypatch):
    monkeypatch.setattr(rs, "_INIT_READ_CAP", len(SHIPPED_INIT) - 1)
    assert rs.detect_guest_features(_good_tree(tmp_path)) == ""


@pytest.mark.parametrize("service,init,want", [
    (False, SHIPPED_INIT, "-"),           # service file absent: FAIL (dropping it goes red)
    (True, None, "-"),                    # /init absent: FAIL
    (True, b"#!/bin/sh\nexec x\n", ""),   # a custom init: unknown, never FAIL
    (True, SHIPPED_INIT, "clock-sync"),
])
def test_only_existence_facts_fail(tmp_path, service, init, want):
    t = tmp_path / "t"
    (t / "opt" / "blastbox").mkdir(parents=True)
    if service:
        (t / "opt" / "blastbox" / "sync_clock.py").write_text("x")
    if init is not None:
        (t / "init").write_bytes(init)
    assert rs.detect_guest_features(t) == want


def test_the_parser_is_gone():
    for name in ("_lex_line", "_strip_redirections", "_starts_here", "_BLOCK_OPEN",
                 "_BLOCK_CLOSE", "_NOT_ONE_COMMAND", "_WRAPPERS", "_INTERPRETER", "_ASSIGNMENT",
                 "_FLAG_WITH_ARG", "_init_starts_clock_service"):
        assert not hasattr(rs, name), name
