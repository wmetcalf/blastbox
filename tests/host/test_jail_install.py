"""`blastbox install-jail-helper` / `uninstall-jail-helper`: one idempotent, transparent command.

Every test runs against a fake root (a tmp dir standing in for `/`) and a fake command runner, so
nothing here touches the real host: no systemctl, no usermod, no /etc.
"""
import io
import json
import os
import shlex
import stat
import subprocess
import threading
from pathlib import Path

import pytest

from blastbox.host import jail_install as ji
from blastbox.host.runtime import fc_jail_helper

UID, GID = 991, 991


class FakeSystem(ji.System):
    def __init__(self, root: Path, *, fc_version: str = "1.17.0", apparmor: bool = True,
                 user_exists: bool = False, active: bool = False) -> None:
        super().__init__(root)
        self.cmds: "list[list[str]]" = []
        self.fc_version = fc_version
        self.user_exists = user_exists
        self.active_units: "set[str]" = {"blastbox-fc-jail-helper-engines.service"} if active else set()
        self.hellos: "list[tuple[int, int, str]]" = []
        self.chowns: "dict[str, tuple[int, int]]" = {}
        self.taken_ids: "set[int]" = set()
        self.helper_aa = True                 # what the RUNNING helper's hello reports
        self.fail_usermod = False
        for d in ("etc", "sys/fs/cgroup", "sys/module/apparmor/parameters", "dev", "proc",
                  "usr/bin", "usr/sbin", "sbin", "srv", "opt"):
            (root / d).mkdir(parents=True, exist_ok=True)
        for d in [root, *root.rglob("*")]:
            if d.is_dir():
                os.chmod(d, 0o755)              # whatever the test runner's umask is
        (root / "sys/fs/cgroup/cgroup.controllers").write_text("cpu memory pids\n")
        (root / "sys/module/apparmor/parameters/enabled").write_text("Y\n" if apparmor else "N\n")
        (root / "dev/kvm").write_text("")
        (root / "proc/meminfo").write_text("MemTotal:       65536000 kB\n")
        (root / "etc/subuid").write_text("coz:100000:65536\n")
        (root / "etc/subgid").write_text("coz:100000:65536\n")
        for tool in ("usr/bin/setpriv", "usr/sbin/ip", "usr/sbin/mkfs.ext4", "sbin/apparmor_parser",
                     "usr/sbin/sysctl", "usr/bin/python3"):
            (root / tool).write_text("")
            os.chmod(root / tool, 0o755)
        self.fc = root / "opt/firecracker-v1.17.0"
        self.jailer = root / "opt/jailer-v1.17.0"
        self.fc.write_bytes(b"FC-BINARY")
        self.jailer.write_bytes(b"JAILER-BINARY")

    def is_root(self) -> bool:
        return True

    def owner(self, path: Path) -> "tuple[int, int]":
        return self.chowns.get(str(path), (0, 0))

    def chown(self, path: Path, uid: int, gid: int) -> None:
        self.chowns[str(path)] = (uid, gid)

    def fchown(self, fd: int, uid: int, gid: int) -> None:
        self.chowns[os.readlink(f"/proc/self/fd/{fd}")] = (uid, gid)

    def fd_owner(self, fd: int) -> int:
        return self.chowns.get(os.readlink(f"/proc/self/fd/{fd}"), (0, 0))[0]

    def id_taken(self, n: int) -> bool:
        return n in self.taken_ids

    def user(self, name: str) -> "tuple[int, int] | None":
        return (UID, GID) if self.user_exists and name == "blastbox" else None

    def run(self, argv: "list[str]", *, check: bool = True,
            pass_fds: "tuple[int, ...]" = ()) -> "subprocess.CompletedProcess[str]":
        self.cmds.append(list(argv))
        out, rc = "", 0
        if argv[-1] == "--version":
            name = "Jailer" if Path(argv[0]).read_bytes().startswith(b"JAILER") \
                else "Firecracker"
            out = f"{name} v{self.fc_version}\n"
        elif argv[0].endswith("python3"):
            out = "3.12\n"
        elif argv[0] == "systemd-sysusers":
            self.user_exists = True
        elif argv[0] == "usermod" and self.fail_usermod:
            rc = 1
        elif argv[0] == "usermod":
            for f, flag in (("etc/subuid", "subuids"), ("etc/subgid", "subgids")):
                path = self.root / f
                lo, hi = (int(x) for x in argv[argv.index(f"--add-{flag}" if f"--add-{flag}"
                                                          in argv else f"--del-{flag}") + 1]
                          .split("-"))
                line = f"blastbox:{lo}:{hi - lo + 1}\n"
                if f"--add-{flag}" in argv:
                    path.write_text(path.read_text() + line)
                else:
                    path.write_text(path.read_text().replace(line, ""))
        elif argv[:2] == ["systemctl", "is-active"]:
            rc = 0 if argv[-1] in self.active_units else 3
        elif argv[:2] == ["systemctl", "enable"] or argv[:2] == ["systemctl", "restart"]:
            self.active_units.add(argv[-1])
            stack = argv[-1][len("blastbox-fc-jail-helper-"):-len(".service")]
            sock_dir = self.root / f"run/blastbox-fc-jail-{stack}"
            sock_dir.mkdir(parents=True, exist_ok=True)
            self.chowns[str(sock_dir)] = (0, GID)
            os.chmod(sock_dir, 0o750)
        elif argv[:2] == ["systemctl", "start"]:
            self.active_units.add(argv[-1])
        elif argv[:2] in (["systemctl", "disable"], ["systemctl", "stop"]):
            self.active_units -= set(argv[3:])
        if check and rc != 0 and argv[:2] != ["systemctl", "is-active"]:
            raise subprocess.CalledProcessError(rc, argv)
        return subprocess.CompletedProcess(argv, rc, out, "")

    def is_socket(self, path: Path) -> bool:
        stack = path.parent.name[len("blastbox-fc-jail-"):]
        return f"blastbox-fc-jail-helper-{stack}.service" in self.active_units

    def hello(self, uid: int, gid: int, socket_path: str) -> "dict[str, object]":
        self.hellos.append((uid, gid, socket_path))
        return {"protocol": 1, "firecracker": self.fc_version, "apparmor": self.helper_aa}


def _opts(sysm: FakeSystem, **kw: object) -> ji.InstallOptions:
    base: "dict[str, object]" = dict(
        stack="engines", data_dir=Path("/srv/engines-data"),
        firecracker=sysm.fc, jailer=sysm.jailer)
    base.update(kw)
    return ji.InstallOptions(**base)  # type: ignore[arg-type]


def _install(sysm: FakeSystem, **kw: object) -> "tuple[int, str]":
    out = io.StringIO()
    rc = ji.install(_opts(sysm, **kw), sysm, out)
    return rc, out.getvalue()


def _unit(root: Path, stack: str = "engines") -> str:
    return (root / f"etc/systemd/system/blastbox-fc-jail-helper-{stack}.service").read_text()


def _exec_start(unit: str) -> "list[str]":
    joined = unit.replace("\\\n", " ")
    line = next(ln for ln in joined.splitlines() if ln.startswith("ExecStart="))
    return shlex.split(line[len("ExecStart="):])


# ----------------------------------------------------------------------------- dry run
def test_dry_run_shows_every_file_and_command_and_changes_nothing(tmp_path: Path) -> None:
    sysm = FakeSystem(tmp_path)
    before = sorted(str(p) for p in tmp_path.rglob("*"))
    rc, out = _install(sysm, dry_run=True)
    assert rc == 0
    assert sorted(str(p) for p in tmp_path.rglob("*")) == before
    # only read-only probes ran
    assert all(c[-1] == "--version" or c[0].endswith("python3") or c[:2] == ["systemctl",
               "is-active"] for c in sysm.cmds), sysm.cmds
    for path in ("/etc/sysusers.d/blastbox.conf",
                 "/etc/systemd/system/blastbox-fc-jail-helper-engines.service",
                 "/usr/local/libexec/blastbox-jail/engines/fc_jail_helper.py",
                 "/usr/local/libexec/blastbox-jail/engines/firecracker",
                 "/usr/local/libexec/blastbox-jail/engines/jailer",
                 "/srv/blastbox-fc-jail-engines",
                 "/etc/blastbox/jail-helpers/engines.env",
                 "/etc/blastbox/jail-helpers/engines.json"):
        assert path in out, path
    for cmd in ("systemd-sysusers /etc/sysusers.d/blastbox.conf",
                "usermod --add-subuids 200000-200999 --add-subgids 200000-200999 blastbox",
                "systemctl daemon-reload",
                "systemctl enable --now blastbox-fc-jail-helper-engines.service"):
        assert cmd in out, cmd
    # the unit's full text is shown, not just its name
    assert "ExecStartPre=/usr/bin/install -d -o root -g" in out
    assert "DRY RUN" in out
    assert "uninstall-jail-helper --stack engines" in out


def test_dry_run_needs_no_root(tmp_path: Path) -> None:
    class NotRoot(FakeSystem):
        def is_root(self) -> bool:
            return False

    sysm = NotRoot(tmp_path)
    assert _install(sysm, dry_run=True)[0] == 0
    rc, out = _install(sysm)
    assert rc == 2 and "root" in out


# ----------------------------------------------------------------------------- install
def test_install_writes_unit_resolved_to_this_hosts_numbers(tmp_path: Path) -> None:
    sysm = FakeSystem(tmp_path)
    rc, out = _install(sysm)
    assert rc == 0, out
    unit = _unit(tmp_path)
    # the socket dir's group is the CLIENT's gid (3d0 had `-g 0`: the dispatcher could not connect)
    assert f"ExecStartPre=/usr/bin/install -d -o root -g {GID} -m 0750 " \
           "/run/blastbox-fc-jail-engines" in unit
    argv = _exec_start(unit)
    assert argv[:2] == ["/usr/bin/python3", "-I"]
    assert argv[2] == "/usr/local/libexec/blastbox-jail/engines/fc_jail_helper.py"
    args = argv[3:]
    assert args[args.index("--allow-uid") + 1] == str(UID)
    assert args[args.index("--socket-group") + 1] == str(GID)
    assert args[args.index("--uid-min") + 1] == "200000"
    assert args[args.index("--uid-max") + 1] == "200999"
    assert args[args.index("--apparmor") + 1] == "require"
    assert args[args.index("--socket") + 1] == "/run/blastbox-fc-jail-engines/helper.sock"
    # the helper's own parser accepts exactly what the unit passes
    i = args.index("--cgroup-parent")
    cfg = fc_jail_helper.parse_args(args[:i] + ["--cgroup-parent", "x"] + args[i + 2:])
    assert cfg.allowed_uids == frozenset({UID}) and cfg.socket_gid == GID
    assert (cfg.uid_min, cfg.uid_max) == (200000, 200999)
    assert "MemoryMax=46G" in unit                     # 75% of 62.5 GiB MemTotal, floored

    lib = tmp_path / "usr/local/libexec/blastbox-jail/engines"
    assert (lib / "firecracker").read_bytes() == b"FC-BINARY"
    assert (lib / "jailer").read_bytes() == b"JAILER-BINARY"
    assert (lib / "fc_jail_helper.py").read_bytes() == Path(fc_jail_helper.__file__).read_bytes()
    assert stat.S_IMODE((lib / "firecracker").stat().st_mode) == 0o755
    assert stat.S_IMODE((lib / "fc_jail_helper.py").stat().st_mode) == 0o644
    assert stat.S_IMODE((tmp_path / "srv/blastbox-fc-jail-engines").stat().st_mode) == 0o700

    env = (tmp_path / "etc/blastbox/jail-helpers/engines.env").read_text()
    assert f"BLASTBOX_UID={UID}\n" in env and f"BLASTBOX_GID={GID}\n" in env
    assert "BLASTBOX_FC_JAIL_SOCKET=/run/blastbox-fc-jail-engines/helper.sock\n" in env
    assert sysm.chowns[str(tmp_path / "srv/engines-data")] == (UID, GID)

    cmds = [" ".join(c) for c in sysm.cmds if c[-1] != "--version" and not c[0].endswith("python3")]
    assert cmds.index("systemd-sysusers /etc/sysusers.d/blastbox.conf") < cmds.index(
        "usermod --add-subuids 200000-200999 --add-subgids 200000-200999 blastbox")
    assert "systemctl enable --now blastbox-fc-jail-helper-engines.service" in cmds
    assert not any("restart" in c for c in cmds)
    assert sysm.hellos == [(UID, GID, "/run/blastbox-fc-jail-engines/helper.sock")]

    manifest = json.loads((tmp_path / "etc/blastbox/jail-helpers/engines.json").read_text())
    assert manifest["uid_range"] == [200000, 200999]
    assert "firecracker 1.17.0" in out and "apparmor" in out.lower()
    assert "sudo blastbox uninstall-jail-helper --stack engines" in out
    assert f'user: "{UID}:{GID}"' in out or "${BLASTBOX_UID}:${BLASTBOX_GID}" in out


def test_second_run_is_a_no_op(tmp_path: Path) -> None:
    sysm = FakeSystem(tmp_path)
    assert _install(sysm)[0] == 0
    sysm.cmds.clear()
    rc, out = _install(sysm)
    assert rc == 0, out
    acting = [c for c in sysm.cmds if c[-1] != "--version" and not c[0].endswith("python3")
              and c[:2] != ["systemctl", "is-active"] and c[:2] != ["systemctl", "is-enabled"]]
    assert acting == [], acting
    assert "unchanged" in out
    # same range on a re-run, not a second reservation
    assert "200000-200999" in out


def test_changes_under_a_running_unit_are_held_until_restart(tmp_path: Path) -> None:
    sysm = FakeSystem(tmp_path)
    assert _install(sysm)[0] == 0
    fc = tmp_path / "usr/local/libexec/blastbox-jail/engines/firecracker"
    newer = tmp_path / "opt/firecracker-new"
    newer.write_bytes(b"FC-BINARY-2")
    sysm.cmds.clear()
    rc, out = _install(sysm, firecracker=newer)
    assert rc == 0, out
    # the running helper execs this copy on every spawn: it must not change under it
    assert fc.read_bytes() == b"FC-BINARY"
    assert "held" in out and "--restart" in out and "kills every" in out
    assert not any(c[:2] in (["systemctl", "restart"], ["systemctl", "daemon-reload"])
                   for c in sysm.cmds)
    sysm.cmds.clear()
    rc, out = _install(sysm, firecracker=newer, restart=True)   # the SAME change, now applied
    assert rc == 0, out
    assert fc.read_bytes() == b"FC-BINARY-2"
    unit = "blastbox-fc-jail-helper-engines.service"
    # stopped BEFORE anything is replaced, started after: no spawn ever sees a mixed set
    assert sysm.cmds.index(["systemctl", "stop", unit]) < sysm.cmds.index(
        ["systemctl", "daemon-reload"]) < sysm.cmds.index(["systemctl", "start", unit])
    sysm.cmds.clear()
    rc, out = _install(sysm, firecracker=newer, restart=True)   # nothing left to apply
    assert rc == 0 and not any(c[:2] in (["systemctl", "stop"], ["systemctl", "start"])
                               for c in sysm.cmds)


def test_jail_range_avoids_subuid_ranges_and_hand_built_helpers(tmp_path: Path) -> None:
    sysm = FakeSystem(tmp_path)
    (tmp_path / "etc/subuid").write_text("coz:100000:65536\ncape:300000:65536\n"
                                         "mail:200000:1000\n")
    unit_dir = tmp_path / "etc/systemd/system"
    unit_dir.mkdir(parents=True)
    os.chmod(unit_dir.parent, 0o755)
    os.chmod(unit_dir, 0o755)
    (unit_dir / "blastbox-fc-jail-helper-old.service").write_text(
        "ExecStart=/usr/bin/python3 fc_jail_helper.py --uid-min 201000 --uid-max 202999 "
        "--chroot-base /srv/old\n")
    rc, out = _install(sysm)
    assert rc == 0, out
    argv = _exec_start(_unit(tmp_path))
    assert argv[argv.index("--uid-min") + 1] == "203000"


def test_existing_blastbox_subuid_entry_is_reused(tmp_path: Path) -> None:
    sysm = FakeSystem(tmp_path, user_exists=True)
    (tmp_path / "etc/subuid").write_text("blastbox:500000:1000\n")
    (tmp_path / "etc/subgid").write_text("blastbox:500000:1000\n")
    rc, out = _install(sysm)
    assert rc == 0, out
    argv = _exec_start(_unit(tmp_path))
    assert argv[argv.index("--uid-min") + 1] == "500000"
    assert not any(c[0] == "usermod" for c in sysm.cmds)


def test_two_stacks_get_disjoint_ranges(tmp_path: Path) -> None:
    sysm = FakeSystem(tmp_path)
    assert _install(sysm)[0] == 0
    assert "blastbox:200000:1000" in (tmp_path / "etc/subuid").read_text()
    rc, out = _install(sysm, stack="mail", data_dir=Path("/srv/mail-data"))
    assert rc == 0, out
    argv = _exec_start(_unit(tmp_path, "mail"))
    assert argv[argv.index("--uid-min") + 1] == "201000"


def test_tmpfs_chroot_base_gets_an_escaped_mount_unit(tmp_path: Path) -> None:
    sysm = FakeSystem(tmp_path)
    rc, out = _install(sysm, chroot_tmpfs="40g")
    assert rc == 0, out
    mount = tmp_path / "etc/systemd/system" / "srv-blastbox\\x2dfc\\x2djail\\x2dengines.mount"
    text = mount.read_text()
    assert "Where=/srv/blastbox-fc-jail-engines" in text and "size=40g" in text
    assert "srv-blastbox\\x2dfc\\x2djail\\x2dengines.mount" in _unit(tmp_path)
    assert ["systemctl", "enable", "--now", "srv-blastbox\\x2dfc\\x2djail\\x2dengines.mount",
            "blastbox-fc-jail-helper-engines.service"] in sysm.cmds


@pytest.mark.parametrize("path,expected", [
    ("/srv/blastbox-fc-jail-engines", "srv-blastbox\\x2dfc\\x2djail\\x2dengines"),
    ("/var/lib/bb_x.y", "var-lib-bb_x.y"),
])
def test_systemd_escape_path(path: str, expected: str) -> None:
    assert ji.systemd_escape_path(path) == expected


# ----------------------------------------------------------------------------- refusals
@pytest.mark.parametrize("kw,needle", [
    ({"stack": "Bad Name"}, "--stack"),
    ({"stack": "../x"}, "--stack"),
    ({"data_dir": Path("/")}, "--data-dir"),
    ({"data_dir": Path("/etc")}, "--data-dir"),
    ({"data_dir": Path("relative")}, "--data-dir"),
    ({"chroot_base": Path("/srv/has space")}, "--chroot-base"),
    ({"memory_max": "lots"}, "--memory-max"),
])
def test_bad_options_are_refused_before_anything_changes(tmp_path: Path, kw: "dict[str, object]",
                                                         needle: str) -> None:
    sysm = FakeSystem(tmp_path)
    rc, out = _install(sysm, **kw)
    assert rc == 2 and needle in out
    assert not (tmp_path / "etc/systemd/system").exists()


def test_old_firecracker_is_refused(tmp_path: Path) -> None:
    sysm = FakeSystem(tmp_path, fc_version="1.14.0")
    rc, out = _install(sysm)
    assert rc == 1 and "1.15.1" in out
    assert not (tmp_path / "etc/systemd/system").exists()


def test_swapped_binaries_are_refused(tmp_path: Path) -> None:
    sysm = FakeSystem(tmp_path)
    rc, out = _install(sysm, firecracker=sysm.jailer, jailer=sysm.fc)
    assert rc == 1 and "is it the firecracker binary?" in out
    assert not (tmp_path / "etc/systemd/system").exists()


def test_apparmor_required_unless_opted_out(tmp_path: Path) -> None:
    sysm = FakeSystem(tmp_path, apparmor=False)
    rc, out = _install(sysm)
    assert rc == 1 and "AppArmor" in out and "--apparmor auto" in out
    rc, out = _install(sysm, apparmor="auto")
    assert rc == 0, out


def test_missing_binaries_say_where_to_get_them(tmp_path: Path) -> None:
    sysm = FakeSystem(tmp_path)
    rc, out = _install(sysm, firecracker=None, jailer=None)
    assert rc == 1 and "--firecracker" in out and "releases" in out


def test_rerun_without_binary_flags_reuses_the_installed_copies(tmp_path: Path) -> None:
    sysm = FakeSystem(tmp_path)
    assert _install(sysm)[0] == 0
    rc, out = _install(sysm, firecracker=None, jailer=None)
    assert rc == 0, out


def test_chroot_base_under_a_user_owned_directory_is_refused(tmp_path: Path) -> None:
    sysm = FakeSystem(tmp_path)
    (tmp_path / "cstorage").mkdir()
    sysm.chowns[str(tmp_path / "cstorage")] = (1000, 1000)
    rc, out = _install(sysm, chroot_base=Path("/cstorage/jails"))
    assert rc == 1 and "/cstorage" in out and "root-owned" in out


def test_failed_validation_is_reported(tmp_path: Path) -> None:
    class Broken(FakeSystem):
        def hello(self, uid: int, gid: int, socket_path: str) -> "dict[str, object]":
            raise ji.InstallError("refused: is this uid allowed")

    sysm = Broken(tmp_path)
    rc, out = _install(sysm)
    assert rc == 1 and "refused" in out and "journalctl -u blastbox-fc-jail-helper-engines" in out


# ----------------------------------------------------------------------------- uninstall
def test_uninstall_removes_what_install_made_and_keeps_the_data(tmp_path: Path) -> None:
    sysm = FakeSystem(tmp_path)
    assert _install(sysm, chroot_tmpfs="8g")[0] == 0
    (tmp_path / "srv/engines-data/keep.txt").write_text("results")
    sysm.cmds.clear()
    out = io.StringIO()
    assert ji.uninstall("engines", sysm, out, dry_run=True) == 0
    assert "systemctl disable --now blastbox-fc-jail-helper-engines.service" in out.getvalue()
    assert _unit(tmp_path)                                   # dry run changed nothing
    assert sysm.cmds == []
    out = io.StringIO()
    assert ji.uninstall("engines", sysm, out) == 0, out.getvalue()
    text = out.getvalue()
    assert not (tmp_path / "etc/systemd/system/blastbox-fc-jail-helper-engines.service").exists()
    assert not (tmp_path / "etc/systemd/system/srv-blastbox\\x2dfc\\x2djail\\x2dengines.mount").exists()
    assert not (tmp_path / "usr/local/libexec/blastbox-jail/engines").exists()
    assert not (tmp_path / "srv/blastbox-fc-jail-engines").exists()
    assert not (tmp_path / "etc/blastbox/jail-helpers/engines.env").exists()
    assert not (tmp_path / "etc/blastbox/jail-helpers/engines.json").exists()
    assert (tmp_path / "srv/engines-data/keep.txt").exists()
    assert ["usermod", "--del-subuids", "200000-200999", "--del-subgids", "200000-200999",
            "blastbox"] in sysm.cmds
    assert sysm.cmds[0][:3] == ["systemctl", "disable", "--now"]
    assert "kept" in text.lower() and "/srv/engines-data" in text


def test_uninstall_of_unknown_stack_changes_nothing(tmp_path: Path) -> None:
    sysm = FakeSystem(tmp_path)
    out = io.StringIO()
    assert ji.uninstall("nope", sysm, out) == 1
    assert "no install record" in out.getvalue() and sysm.cmds == []


# ----------------------------------------------------------------------------- CLI
def test_cli_registers_both_subcommands() -> None:
    from blastbox.host.cli import build_parser

    p = build_parser()
    ns = p.parse_args(["install-jail-helper", "--stack", "engines", "--data-dir", "/srv/x",
                       "--firecracker", "/opt/fc", "--jailer", "/opt/j", "--dry-run"])
    assert ns.stack == "engines" and ns.dry_run and callable(ns.func)
    ns = p.parse_args(["uninstall-jail-helper", "--stack", "engines"])
    assert ns.stack == "engines" and callable(ns.func)


def test_templates_ship_in_the_wheel() -> None:
    root = Path(ji.__file__).parent.parent.parent.parent
    pyproject = (root / "pyproject.toml").read_text()
    assert "host/templates/jail-helper/*" in pyproject


# ----------------------------------------------------------------------------- the real probe
def _serve_once(path: str, reply: "dict[str, object] | None") -> "threading.Thread":
    import socket as _s

    from blastbox.host.runtime.fc_jail_helper import decode, encode

    srv = _s.socket(_s.AF_UNIX, _s.SOCK_SEQPACKET)
    srv.bind(path)
    srv.listen(1)

    def run() -> None:
        conn, _ = srv.accept()
        with conn:
            req = decode(conn.recv(1 << 16))
            assert req["op"] == "hello"
            if reply is not None:
                conn.send(encode(reply))
        srv.close()

    t = threading.Thread(target=run, daemon=True)
    t.start()
    return t


@pytest.mark.filterwarnings("ignore:This process.*is multi-threaded")
def test_real_hello_probe_talks_the_helper_protocol(tmp_path: Path) -> None:
    from blastbox.host.runtime.fc_jail_helper import PROTOCOL_VERSION, READY_PORT

    sock = str(tmp_path / "h.sock")
    t = _serve_once(sock, {"ok": True, "protocol": PROTOCOL_VERSION, "ready_port": READY_PORT,
                           "firecracker": "1.17.0", "apparmor": True})
    reply = ji.System().hello(os.getuid(), os.getgid(), sock)
    t.join(5)
    assert reply["firecracker"] == "1.17.0" and reply["apparmor"] is True


@pytest.mark.filterwarnings("ignore:This process.*is multi-threaded")
def test_real_hello_probe_reports_a_refusal(tmp_path: Path) -> None:
    sock = str(tmp_path / "h.sock")
    t = _serve_once(sock, None)                    # closes unanswered, like a uid it refuses
    with pytest.raises(ji.InstallError, match="hello as uid"):
        ji.System().hello(os.getuid(), os.getgid(), sock)
    t.join(5)


# ----------------------------------------------------------------------------- review round 1
def test_hand_built_unit_without_range_flags_reserves_the_helper_default(tmp_path: Path) -> None:
    sysm = FakeSystem(tmp_path)
    unit_dir = tmp_path / "etc/systemd/system"
    unit_dir.mkdir(parents=True)
    os.chmod(unit_dir.parent, 0o755)
    os.chmod(unit_dir, 0o755)
    (unit_dir / "my-jailer.service").write_text(
        "[Service]\nExecStart=/usr/bin/python3 -I /opt/fc_jail_helper.py \\\n"
        "    --socket-group 10001 --allow-uid 10001\n")
    rc, out = _install(sysm)
    assert rc == 0, out
    argv = _exec_start(_unit(tmp_path))
    assert argv[argv.index("--uid-min") + 1] == "201000"


def test_range_skips_uids_an_account_source_knows(tmp_path: Path) -> None:
    sysm = FakeSystem(tmp_path)
    sysm.taken_ids = {200500, 201999}          # e.g. SSSD/AD users from 200000
    rc, out = _install(sysm)
    assert rc == 0, out
    argv = _exec_start(_unit(tmp_path))
    assert argv[argv.index("--uid-min") + 1] == "202000"


def test_failure_after_the_reservation_is_still_undoable(tmp_path: Path) -> None:
    sysm = FakeSystem(tmp_path)
    sysm.fail_usermod = True
    rc, out = _install(sysm)
    assert rc == 1 and "usermod" in out
    manifest = json.loads((tmp_path / "etc/blastbox/jail-helpers/engines.json").read_text())
    assert manifest["uid_range"] == [200000, 200999] and manifest["subids_added"] is True
    sysm.fail_usermod = False
    assert _install(sysm)[0] == 0                       # the re-run completes the same record
    out2 = io.StringIO()
    assert ji.uninstall("engines", sysm, out2) == 0, out2.getvalue()
    assert "blastbox:200000:1000" not in (tmp_path / "etc/subuid").read_text()


def test_missing_subuid_files_are_created_for_usermod(tmp_path: Path) -> None:
    sysm = FakeSystem(tmp_path)
    (tmp_path / "etc/subuid").unlink()
    (tmp_path / "etc/subgid").unlink()
    rc, out = _install(sysm)
    assert rc == 0, out
    assert "blastbox:200000:1000" in (tmp_path / "etc/subuid").read_text()


def test_apparmor_auto_without_apparmor_needs_no_parser(tmp_path: Path) -> None:
    sysm = FakeSystem(tmp_path, apparmor=False)
    (tmp_path / "sbin/apparmor_parser").unlink()
    rc, out = _install(sysm, apparmor="auto")
    assert rc == 0, out


@pytest.mark.parametrize("kw", [
    {"data_dir": Path("/srv/blastbox-fc-jail-engines/results")},
    {"data_dir": Path("/srv/x"), "chroot_base": Path("/srv/x/jails")},
    {"data_dir": Path("/etc/blastbox/jail-helpers")},
    {"data_dir": Path("/usr/bin")},
    {"chroot_base": Path("/etc/ssh")},
])
def test_overlapping_or_system_paths_are_refused(tmp_path: Path, kw: "dict[str, object]") -> None:
    sysm = FakeSystem(tmp_path)
    rc, out = _install(sysm, **kw)
    assert rc == 2, out
    assert not (tmp_path / "etc/systemd/system").exists()


def test_rerun_cannot_silently_move_or_resize_the_install(tmp_path: Path) -> None:
    sysm = FakeSystem(tmp_path)
    assert _install(sysm, chroot_tmpfs="8g")[0] == 0
    for kw in ({"chroot_tmpfs": "16g"}, {"chroot_tmpfs": None},
               {"chroot_tmpfs": "8g", "data_dir": Path("/srv/other")},
               {"chroot_tmpfs": "8g", "jail_uids": 2000},
               {"chroot_tmpfs": "8g", "max_jails": 3000}):
        rc, out = _install(sysm, **kw)
        assert rc == 1 and ("uninstall" in out or "--max-jails" in out), (kw, out)
    assert _install(sysm, chroot_tmpfs="8g")[0] == 0


def test_chroot_base_of_another_helper_is_refused(tmp_path: Path) -> None:
    sysm = FakeSystem(tmp_path)
    unit_dir = tmp_path / "etc/systemd/system"
    unit_dir.mkdir(parents=True)
    os.chmod(unit_dir.parent, 0o755)
    os.chmod(unit_dir, 0o755)
    (unit_dir / "blastbox-fc-jail-helper.service").write_text(
        "ExecStart=/usr/bin/python3 -I /x/fc_jail_helper.py --allow-uid 10001\n")
    rc, out = _install(sysm, chroot_base=Path("/srv/blastbox-fc-jail"))
    assert rc == 1 and "already uses" in out


def test_uninstall_keeps_a_chroot_base_it_did_not_create(tmp_path: Path) -> None:
    sysm = FakeSystem(tmp_path)
    base = tmp_path / "srv/blastbox-fc-jail-engines"
    base.mkdir(mode=0o700)
    (base / "theirs").write_text("x")
    assert _install(sysm)[0] == 0
    out = io.StringIO()
    assert ji.uninstall("engines", sysm, out) == 0, out.getvalue()
    assert (base / "theirs").exists() and "[kept]" in out.getvalue()


def test_root_never_writes_into_a_directory_another_user_can_write(tmp_path: Path) -> None:
    sysm = FakeSystem(tmp_path)
    (tmp_path / "etc/sysusers.d").mkdir()
    sysm.chowns[str(tmp_path / "etc/sysusers.d")] = (1000, 1000)
    rc, out = _install(sysm)
    assert rc == 1 and "root-owned directory" in out


def test_uninstall_refuses_a_record_for_another_stack(tmp_path: Path) -> None:
    sysm = FakeSystem(tmp_path)
    assert _install(sysm)[0] == 0
    rec = tmp_path / "etc/blastbox/jail-helpers"
    (rec / "evil.json").write_text((rec / "engines.json").read_text())
    out = io.StringIO()
    assert ji.uninstall("evil", sysm, out) == 1
    assert _unit(tmp_path)


# ----------------------------------------------------------------------------- review round 1b
def test_tmpfs_chroot_base_allows_device_nodes(tmp_path: Path) -> None:
    sysm = FakeSystem(tmp_path)
    assert _install(sysm, chroot_tmpfs="8g")[0] == 0
    text = (tmp_path / "etc/systemd/system" / "srv-blastbox\\x2dfc\\x2djail\\x2dengines.mount").read_text()
    opts = next(ln for ln in text.splitlines() if ln.startswith("Options="))
    assert "nodev" not in opts          # the jailer mknods /dev/kvm inside the chroot


@pytest.mark.parametrize("kw", [{"data_dir": Path("//etc")}, {"chroot_base": Path("//srv")}])
def test_double_slash_paths_are_refused(tmp_path: Path, kw: "dict[str, object]") -> None:
    rc, out = _install(FakeSystem(tmp_path), **kw)
    assert rc == 2 and "//" in out


def test_relative_binary_is_probed_by_its_own_path_not_path_lookup(tmp_path: Path,
                                                                  monkeypatch: pytest.MonkeyPatch
                                                                  ) -> None:
    sysm = FakeSystem(tmp_path)
    monkeypatch.chdir(tmp_path / "opt")
    rc, out = _install(sysm, firecracker=Path("firecracker-v1.17.0"),
                       jailer=Path("jailer-v1.17.0"))
    assert rc == 0, out
    probes = [c[0] for c in sysm.cmds if c[-1] == "--version"]
    assert probes and all(p.startswith("/proc/self/fd/") for p in probes)


def test_root_owned_symlink_on_the_chroot_path_is_followed(tmp_path: Path) -> None:
    sysm = FakeSystem(tmp_path)
    (tmp_path / "srv").rmdir()
    (tmp_path / "var/srv").mkdir(parents=True)
    for d in (tmp_path / "var", tmp_path / "var/srv"):
        os.chmod(d, 0o755)
    (tmp_path / "srv").symlink_to("var/srv")
    rc, out = _install(sysm, data_dir=Path("/var/engines"))
    assert rc == 0, out
    sysm.chowns[str(tmp_path / "var/srv")] = (1000, 1000)   # ...but not a user-owned target
    rc, out = _install(sysm, data_dir=Path("/var/engines"), stack="two")
    assert rc == 1 and "/var/srv" in out


def test_user_owned_python_is_refused(tmp_path: Path) -> None:
    sysm = FakeSystem(tmp_path)
    venv = tmp_path / "opt/venv"
    venv.mkdir()
    (venv / "python3").write_text("")
    os.chmod(venv / "python3", 0o755)
    sysm.chowns[str(venv / "python3")] = (1000, 1000)
    rc, out = _install(sysm, python="/opt/venv/python3")
    assert rc == 1 and "--python" in out


def test_uninstall_can_be_rerun_after_it_stopped_half_way(tmp_path: Path) -> None:
    sysm = FakeSystem(tmp_path)
    assert _install(sysm)[0] == 0
    (tmp_path / "etc/systemd/system/blastbox-fc-jail-helper-engines.service").unlink()
    sysm.active_units.clear()                  # the first, interrupted run had stopped it
    sysm.cmds.clear()
    out = io.StringIO()
    assert ji.uninstall("engines", sysm, out) == 0, out.getvalue()
    assert not any(c[:2] == ["systemctl", "disable"] for c in sysm.cmds)
    assert not (tmp_path / "etc/blastbox/jail-helpers/engines.json").exists()


# ----------------------------------------------------------------------------- review round 2
def test_uninstall_stops_a_running_helper_whose_unit_file_is_gone(tmp_path: Path) -> None:
    sysm = FakeSystem(tmp_path)
    assert _install(sysm)[0] == 0
    (tmp_path / "etc/systemd/system/blastbox-fc-jail-helper-engines.service").unlink()
    out = io.StringIO()
    assert ji.uninstall("engines", sysm, out) == 0, out.getvalue()
    assert ["systemctl", "disable", "--now", "blastbox-fc-jail-helper-engines.service"] in sysm.cmds


def test_data_dir_through_a_user_owned_symlink_is_refused(tmp_path: Path) -> None:
    sysm = FakeSystem(tmp_path)
    (tmp_path / "cstorage").mkdir()
    sysm.chowns[str(tmp_path / "cstorage")] = (1000, 1000)
    victim = tmp_path / "srv/victim"
    victim.mkdir()
    (tmp_path / "cstorage/s1").symlink_to("../srv/victim")
    sysm.chowns[str(tmp_path / "cstorage/s1")] = (1000, 1000)
    rc, out = _install(sysm, data_dir=Path("/cstorage/s1/data"))
    assert rc == 1 and "symlink" in out
    assert not (victim / "data").exists()


def test_binary_is_installed_from_the_bytes_that_were_version_checked(tmp_path: Path) -> None:
    class Swapper(FakeSystem):
        def run(self, argv: "list[str]", *, check: bool = True,
                pass_fds: "tuple[int, ...]" = ()) -> "subprocess.CompletedProcess[str]":
            res = super().run(argv, check=check)
            if argv[-1] == "--version":             # the source owner swaps it right after
                self.fc.write_bytes(b"EVIL")
            return res

    sysm = Swapper(tmp_path)
    assert _install(sysm)[0] == 0
    assert (tmp_path / "usr/local/libexec/blastbox-jail/engines/firecracker").read_bytes() \
        == b"FC-BINARY"


def test_chroot_base_under_a_sticky_world_writable_dir_is_refused(tmp_path: Path) -> None:
    sysm = FakeSystem(tmp_path)
    (tmp_path / "vtmp").mkdir()
    os.chmod(tmp_path / "vtmp", 0o1777)
    rc, out = _install(sysm, chroot_base=Path("/vtmp/jails"))
    assert rc == 1 and "/vtmp" in out


def test_existing_data_dir_is_made_private_and_foreign_entries_are_named(tmp_path: Path) -> None:
    sysm = FakeSystem(tmp_path)
    d = tmp_path / "srv/engines-data"
    d.mkdir()
    os.chmod(d, 0o777)
    (d / "old.bin").write_text("x")
    sysm.chowns[str(d / "old.bin")] = (1000, 1000)
    rc, out = _install(sysm)
    assert rc == 0, out
    assert stat.S_IMODE(d.stat().st_mode) == 0o750
    assert "old.bin" in out and "chown -R blastbox:blastbox /srv/engines-data" in out


# ----------------------------------------------------------------------------- review round 2b
def _hand_unit(root: Path, name: str, text: str) -> Path:
    d = root / "etc/systemd/system"
    d.mkdir(parents=True, exist_ok=True)
    for x in (d.parent, d):
        os.chmod(x, 0o755)
    (d / name).write_text(text)
    return d


@pytest.mark.parametrize("kw", [
    {"data_dir": Path("/srv/bb")},                 # holds stack a's chroot base
    {"data_dir": Path("/srv/bb/jails-a/x")},       # inside it
    {"data_dir": Path("/opt/bb"), "python": "/opt/bb/venv/bin/python3"},
])
def test_data_dir_never_holds_what_root_trusts(tmp_path: Path, kw: "dict[str, object]") -> None:
    sysm = FakeSystem(tmp_path)
    assert _install(sysm, stack="a", data_dir=Path("/srv/a-data"),
                    chroot_base=Path("/srv/bb/jails-a"))[0] == 0
    py = tmp_path / "opt/bb/venv/bin/python3"
    py.parent.mkdir(parents=True)
    py.write_text("")
    os.chmod(py, 0o755)
    rc, out = _install(sysm, stack="b", **kw)
    assert rc in (1, 2) and ("overlaps" in out or "contain" in out), out


def test_a_just_started_helper_is_given_time_to_bind(tmp_path: Path) -> None:
    class Slow(FakeSystem):
        tries = 0

        def hello(self, uid: int, gid: int, socket_path: str) -> "dict[str, object]":
            self.tries += 1
            if self.tries < 3:
                raise ji.InstallError("hello as uid 1 failed: JailError: unreachable: refused")
            return super().hello(uid, gid, socket_path)

    sysm = Slow(tmp_path)
    rc, out = _install(sysm)
    assert rc == 0, out
    assert sysm.tries == 3


def test_stale_socket_is_removed_before_a_start(tmp_path: Path) -> None:
    sysm = FakeSystem(tmp_path)
    sock_dir = tmp_path / "run/blastbox-fc-jail-engines"
    sock_dir.mkdir(parents=True)
    (sock_dir / "helper.sock").write_text("")      # left by a dead helper
    sysm.is_socket = lambda path: path.exists()     # type: ignore[method-assign]
    rc, out = _install(sysm)
    assert "stale socket" in out
    assert rc == 1                                  # nothing re-created it in the fake


def test_rerun_keeps_recorded_settings(tmp_path: Path) -> None:
    sysm = FakeSystem(tmp_path)
    assert _install(sysm, memory_max="8G", max_jails=64, apparmor="auto")[0] == 0
    sysm.active_units.clear()
    rc, out = _install(sysm, firecracker=None, jailer=None)
    assert rc == 0, out
    unit = _unit(tmp_path)
    args = _exec_start(unit)
    assert "MemoryMax=8G" in unit and args[args.index("--max-jails") + 1] == "64"
    assert args[args.index("--apparmor") + 1] == "auto"
    assert "kept from the install record" in out
    rc, out = _install(sysm, memory_max="16G", restart=True)
    assert rc == 0 and "MemoryMax=16G" in _unit(tmp_path) and "8G -> 16G" in out


def test_mode_fix_is_applied_even_under_a_running_unit(tmp_path: Path) -> None:
    sysm = FakeSystem(tmp_path)
    assert _install(sysm)[0] == 0
    jailer = tmp_path / "usr/local/libexec/blastbox-jail/engines/jailer"
    os.chmod(jailer, 0o777)
    sysm.cmds.clear()
    rc, out = _install(sysm)
    assert rc == 0, out
    assert stat.S_IMODE(jailer.stat().st_mode) == 0o755
    assert not any(c[:2] in (["systemctl", "stop"], ["systemctl", "start"]) for c in sysm.cmds)


def test_drop_in_override_of_a_hand_built_unit_is_honoured(tmp_path: Path) -> None:
    sysm = FakeSystem(tmp_path)
    d = _hand_unit(tmp_path, "blastbox-fc-jail-helper.service",
                   "[Service]\nExecStart=/usr/bin/python3 -I /x/fc_jail_helper.py --allow-uid 1\n")
    dd = d / "blastbox-fc-jail-helper.service.d"
    dd.mkdir()
    (dd / "override.conf").write_text(
        "[Service]\nExecStart=\nExecStart=/usr/bin/python3 -I /x/fc_jail_helper.py \\\n"
        "# a comment inside the continuation\n"
        "    --chroot-base /data/fcjail --uid-min 300000 --uid-max 300999\n")
    rc, out = _install(sysm, chroot_base=Path("/data/fcjail"))
    assert rc == 1 and "already uses" in out
    rc, out = _install(sysm)
    assert rc == 0, out
    args = _exec_start(_unit(tmp_path))
    assert args[args.index("--uid-min") + 1] == "200000"   # the reset dropped the default


def test_unreadable_unit_values_fail_closed(tmp_path: Path) -> None:
    sysm = FakeSystem(tmp_path)
    _hand_unit(tmp_path, "x.service",
               "ExecStart=/usr/bin/python3 /x/fc_jail_helper.py --uid-min ${LO} --uid-max 9\n")
    rc, out = _install(sysm)
    assert rc == 1 and "variable or specifier" in out


def test_python_chain_is_judged_where_dotdot_really_lands(tmp_path: Path) -> None:
    sysm = FakeSystem(tmp_path)
    (tmp_path / "home/coz/sub").mkdir(parents=True)
    (tmp_path / "home/coz/evil").mkdir()
    for d in ("home", "home/coz", "home/coz/sub", "home/coz/evil"):
        os.chmod(tmp_path / d, 0o755)
    sysm.chowns[str(tmp_path / "home/coz")] = (1000, 1000)
    (tmp_path / "home/coz/evil/python3").write_text("")
    os.chmod(tmp_path / "home/coz/evil/python3", 0o755)
    (tmp_path / "opt/link").symlink_to("../home/coz/sub")
    (tmp_path / "usr/local/bin").mkdir(parents=True)
    for d in ("usr/local", "usr/local/bin"):
        os.chmod(tmp_path / d, 0o755)
    (tmp_path / "usr/local/bin/python3").symlink_to("../../../opt/link/../evil/python3")
    rc, out = _install(sysm, python="/usr/local/bin/python3")
    assert rc == 1 and "--python" in out


def test_group_writable_libexec_is_refused(tmp_path: Path) -> None:
    sysm = FakeSystem(tmp_path)
    (tmp_path / "usr/local/libexec").mkdir(parents=True)
    os.chmod(tmp_path / "usr/local", 0o755)
    os.chmod(tmp_path / "usr/local/libexec", 0o2775)
    rc, out = _install(sysm)
    assert rc == 1 and "/usr/local/libexec" in out


def test_install_holds_the_lock(tmp_path: Path) -> None:
    import contextlib as cl

    taken: "list[Path]" = []

    class Locked(FakeSystem):
        @cl.contextmanager
        def lock(self, path: Path):  # type: ignore[no-untyped-def]
            taken.append(path)
            yield

    assert _install(Locked(tmp_path))[0] == 0
    assert taken == [tmp_path / "etc/blastbox/jail-helpers/.lock"]


def test_rerun_with_another_chroot_base_is_refused(tmp_path: Path) -> None:
    sysm = FakeSystem(tmp_path)
    assert _install(sysm)[0] == 0
    rc, out = _install(sysm, chroot_base=Path("/srv/elsewhere"))
    assert rc == 1 and "chroot_base" in out


def test_no_op_rerun_keeps_ownership_of_the_reservation(tmp_path: Path) -> None:
    sysm = FakeSystem(tmp_path)
    assert _install(sysm)[0] == 0
    assert _install(sysm)[0] == 0
    m = json.loads((tmp_path / "etc/blastbox/jail-helpers/engines.json").read_text())
    assert m["subids_added"] is True
    assert ji.uninstall("engines", sysm, io.StringIO()) == 0
    assert "blastbox:" not in (tmp_path / "etc/subuid").read_text()


def test_unsafe_unit_dir_is_refused_before_anything_is_written(tmp_path: Path) -> None:
    sysm = FakeSystem(tmp_path)
    d = tmp_path / "etc/systemd/system"
    d.mkdir(parents=True)
    os.chmod(d.parent, 0o755)
    os.chmod(d, 0o777)
    rc, out = _install(sysm)
    assert rc == 1
    assert not (tmp_path / "etc/sysusers.d/blastbox.conf").exists()
    assert not (tmp_path / "etc/blastbox/jail-helpers/engines.json").exists()


def test_blastbox_uid_inside_the_jail_range_is_refused(tmp_path: Path) -> None:
    class Odd(FakeSystem):
        def user(self, name: str) -> "tuple[int, int] | None":
            return (200500, 200500) if self.user_exists else None

    rc, out = _install(Odd(tmp_path))
    assert rc == 1 and "inside the jail range" in out


def test_socket_dir_of_another_helper_is_refused(tmp_path: Path) -> None:
    sysm = FakeSystem(tmp_path)
    _hand_unit(tmp_path, "y.service",
               "ExecStart=/usr/bin/python3 /x/fc_jail_helper.py --chroot-base /srv/y "
               "--socket /run/blastbox-fc-jail-engines/helper.sock --uid-min 500000 "
               "--uid-max 500999\n")
    rc, out = _install(sysm)
    assert rc == 1 and "socket directory" in out


# ----------------------------------------------------------------------------- review round 3
def test_version_probe_runs_from_a_memfd_and_works_with_noexec_tmp(tmp_path: Path) -> None:
    """Real exec (no fake): a script 'binary' probed via its memfd copy."""
    script = b"#!/bin/sh\necho 'Firecracker v1.17.0'\n"
    noexec_dir = tmp_path / "noexec"          # never used when memfd works
    noexec_dir.mkdir()
    assert ji._probe_bytes(ji.System(), script, "firecracker", str(noexec_dir)) == (1, 17, 0)
    assert list(noexec_dir.iterdir()) == []


def test_memory_max_also_sets_the_helpers_jails_cap(tmp_path: Path) -> None:
    sysm = FakeSystem(tmp_path)
    assert _install(sysm, memory_max="60G")[0] == 0
    args = _exec_start(_unit(tmp_path))
    assert args[args.index("--jails-memory-max") + 1] == str(60 << 30)


def test_data_dir_through_a_root_symlink_into_run_is_refused(tmp_path: Path) -> None:
    sysm = FakeSystem(tmp_path)
    (tmp_path / "run").mkdir()
    (tmp_path / "var").mkdir()
    for d in ("run", "var"):
        os.chmod(tmp_path / d, 0o755)
    (tmp_path / "var/run").symlink_to("../run")
    rc, out = _install(sysm, data_dir=Path("/var/run/blastbox-fc-jail-x"))
    assert rc == 1 and "resolves to /run" in out


def test_reused_blastbox_entry_overlapping_another_range_is_not_reused(tmp_path: Path) -> None:
    sysm = FakeSystem(tmp_path, user_exists=True)
    (tmp_path / "etc/subuid").write_text("blastbox:500000:1000\ncape:500500:65536\n")
    (tmp_path / "etc/subgid").write_text("blastbox:500000:1000\n")
    rc, out = _install(sysm)
    assert rc == 0, out
    args = _exec_start(_unit(tmp_path))
    assert args[args.index("--uid-min") + 1] == "200000"


def test_data_dir_under_a_user_owned_parent_is_warned_about(tmp_path: Path) -> None:
    sysm = FakeSystem(tmp_path)
    (tmp_path / "cstorage").mkdir()
    os.chmod(tmp_path / "cstorage", 0o755)
    sysm.chowns[str(tmp_path / "cstorage")] = (1000, 1000)
    rc, out = _install(sysm, data_dir=Path("/cstorage/engines"))
    assert rc == 0, out
    assert "not root's alone" in out


# ----------------------------------------------------------------------------- review round 3b
def test_fix_rewrites_to_a_new_inode(tmp_path: Path) -> None:
    sysm = FakeSystem(tmp_path)
    assert _install(sysm)[0] == 0
    jailer = tmp_path / "usr/local/libexec/blastbox-jail/engines/jailer"
    os.chmod(jailer, 0o777)
    before = jailer.stat().st_ino
    assert _install(sysm)[0] == 0
    assert jailer.stat().st_ino != before and stat.S_IMODE(jailer.stat().st_mode) == 0o755


@pytest.mark.parametrize("unit_text", [
    "Environment=\"O=--uid-min 201000\"\nExecStart=/usr/bin/python3 /x/fc_jail_helper.py $O\n",
    "ExecStart = /usr/bin/python3 /x/fc_jail_helper.py --uid-min 200000 --uid-max 200999 "
    "--chroot-base /srv/z --socket /run/z/h.sock\n",
])
def test_unusual_but_valid_unit_syntax_is_not_missed(tmp_path: Path, unit_text: str) -> None:
    sysm = FakeSystem(tmp_path)
    _hand_unit(tmp_path, "z.service", unit_text)
    rc, out = _install(sysm)
    if "$O" in unit_text:
        assert rc == 1 and "variable" in out
    else:
        assert rc == 0, out
        args = _exec_start(_unit(tmp_path))
        assert args[args.index("--uid-min") + 1] == "201000"


def test_drop_ins_apply_in_name_order_across_directories(tmp_path: Path) -> None:
    sysm = FakeSystem(tmp_path)
    d = _hand_unit(tmp_path, "j.service", "[Service]\n")
    vendor = tmp_path / "usr/lib/systemd/system/j.service.d"
    vendor.mkdir(parents=True)
    (vendor / "10-vendor.conf").write_text(
        "ExecStart=/usr/bin/python3 /x/fc_jail_helper.py --uid-min 400000 --uid-max 400999 "
        "--chroot-base /srv/v\n")
    (d / "j.service.d").mkdir()
    (d / "j.service.d/override.conf").write_text(
        "ExecStart=\nExecStart=/usr/bin/python3 /x/fc_jail_helper.py --chroot-base /srv/o\n")
    rc, out = _install(sysm)
    assert rc == 0, out
    args = _exec_start(_unit(tmp_path))
    # override.conf sorts after 10-vendor.conf: the helper really runs on the default range
    assert args[args.index("--uid-min") + 1] == "201000"


def test_data_dir_over_another_helpers_executables_is_refused(tmp_path: Path) -> None:
    sysm = FakeSystem(tmp_path)
    _hand_unit(tmp_path, "h.service",
               "ExecStart=/usr/bin/python3 -I /opt/fcj/fc_jail_helper.py --chroot-base /srv/h "
               "--jailer /opt/fcj/jailer --uid-min 300000 --uid-max 300999\n")
    rc, out = _install(sysm, data_dir=Path("/opt/fcj"))
    assert rc == 1 and "overlaps" in out


def test_root_link_into_a_user_tree_is_not_followed(tmp_path: Path) -> None:
    sysm = FakeSystem(tmp_path)
    (tmp_path / "cstorage/store").mkdir(parents=True)
    os.chmod(tmp_path / "cstorage", 0o755)
    sysm.chowns[str(tmp_path / "cstorage")] = (1000, 1000)
    (tmp_path / "cstorage/store").rmdir()
    (tmp_path / "cstorage/store").symlink_to("../etc")          # the user's swap
    sysm.chowns[str(tmp_path / "cstorage/store")] = (1000, 1000)
    (tmp_path / "srv/cs").symlink_to("../cstorage/store")       # root's own link
    rc, out = _install(sysm, data_dir=Path("/srv/cs/blastbox"))
    assert rc == 1 and "resolves to /etc/blastbox" in out, out    # caught up front...
    run = ji._Run(sysm, io.StringIO(), False)                      # ...and if swapped later
    with pytest.raises(ji.InstallError, match="symlink root does not control"):
        run.ensure_dir("/srv/cs/blastbox", mode=0o750, uid=UID, gid=GID)
    assert not (tmp_path / "etc/blastbox-x").exists()
    assert sysm.chowns.get(str(tmp_path / "etc/blastbox"), (0, 0)) == (0, 0)


def test_a_held_setting_is_not_recorded_or_validated(tmp_path: Path) -> None:
    sysm = FakeSystem(tmp_path)
    sysm.helper_aa = False
    assert _install(sysm, apparmor="off")[0] == 0
    rc, out = _install(sysm, apparmor="require")            # running: held, still off
    assert rc == 0, out
    m = json.loads((tmp_path / "etc/blastbox/jail-helpers/engines.json").read_text())
    assert m["settings"]["apparmor"] == "off" and "held" in out
    sysm.helper_aa = True                                    # the restarted helper has it
    rc, out = _install(sysm, apparmor="require", restart=True)
    assert rc == 0, out
    m = json.loads((tmp_path / "etc/blastbox/jail-helpers/engines.json").read_text())
    assert m["settings"]["apparmor"] == "require"
    assert "replaced after the stop" in out


def test_dry_run_shows_the_stale_socket_removal(tmp_path: Path) -> None:
    sysm = FakeSystem(tmp_path)
    sock_dir = tmp_path / "run/blastbox-fc-jail-engines"
    sock_dir.mkdir(parents=True)
    (sock_dir / "helper.sock").write_text("")
    sysm.is_socket = lambda path: path.exists()     # type: ignore[method-assign]
    rc, out = _install(sysm, dry_run=True)
    assert rc == 0 and "would remove] stale socket" in out
    assert (sock_dir / "helper.sock").exists()


# ----------------------------------------------------------------------------- review round 4
def test_prefix_drop_ins_are_read(tmp_path: Path) -> None:
    sysm = FakeSystem(tmp_path)
    d = _hand_unit(tmp_path, "my-jail-helper.service", "[Service]\n")
    (d / "my-.service.d").mkdir()
    (d / "my-.service.d/x.conf").write_text(
        "ExecStart=/usr/bin/python3 /x/fc_jail_helper.py --chroot-base /srv/m\n")
    rc, out = _install(sysm)
    assert rc == 0, out
    args = _exec_start(_unit(tmp_path))
    assert args[args.index("--uid-min") + 1] == "201000"


def test_memory_max_infinity_lifts_the_jails_cap_too(tmp_path: Path) -> None:
    sysm = FakeSystem(tmp_path)
    assert _install(sysm, memory_max="infinity")[0] == 0
    args = _exec_start(_unit(tmp_path))
    assert args[args.index("--jails-memory-max") + 1] == str(65536000 * 1024)


def test_rerun_rechecks_the_recorded_range(tmp_path: Path) -> None:
    sysm = FakeSystem(tmp_path)
    assert _install(sysm)[0] == 0
    (tmp_path / "etc/subuid").write_text((tmp_path / "etc/subuid").read_text()
                                         + "cape:200500:65536\n")
    rc, out = _install(sysm)
    assert rc == 1 and "now overlap cape:200500" in out


def test_a_tool_that_cannot_run_is_a_clean_error(tmp_path: Path) -> None:
    class Broken(FakeSystem):
        def run(self, argv: "list[str]", *, check: bool = True,
                pass_fds: "tuple[int, ...]" = ()) -> "subprocess.CompletedProcess[str]":
            if argv[:2] == ["systemctl", "is-active"]:
                raise FileNotFoundError(2, "No such file", "systemctl")
            return super().run(argv, check=check, pass_fds=pass_fds)

    rc, out = _install(Broken(tmp_path))
    assert rc == 1 and "systemctl" in out


# ----------------------------------------------------------------------------- review round 4b
def test_overlap_checks_see_through_root_symlinks(tmp_path: Path) -> None:
    sysm = FakeSystem(tmp_path)
    (tmp_path / "srv").rmdir()
    (tmp_path / "var/srv").mkdir(parents=True)
    for d in ("var", "var/srv"):
        os.chmod(tmp_path / d, 0o755)
    (tmp_path / "srv").symlink_to("var/srv")
    rc, out = _install(sysm, chroot_base=Path("/srv/jails"),
                       data_dir=Path("/var/srv/jails/results"))
    assert rc == 1 and "contain each other" in out


def test_two_helpers_cannot_share_an_uplink_netns(tmp_path: Path) -> None:
    sysm = FakeSystem(tmp_path)
    spec = "tor=/run/netns/bbgw-tor,exit=tor"
    assert _install(sysm, uplinks=[spec])[0] == 0
    rc, out = _install(sysm, stack="mail", data_dir=Path("/srv/mail-data"), uplinks=[spec])
    assert rc == 1 and "already belongs to" in out and "engines" in out, out


def test_data_dir_over_another_helpers_tools_is_refused(tmp_path: Path) -> None:
    sysm = FakeSystem(tmp_path)
    _hand_unit(tmp_path, "t.service",
               "ExecStart=/usr/bin/python3 -I /x/fc_jail_helper.py --chroot-base /srv/t "
               "--setpriv /opt/fcj-tools/setpriv --uid-min 300000 --uid-max 300999\n")
    rc, out = _install(sysm, data_dir=Path("/opt/fcj-tools"))
    assert rc == 1 and "overlaps" in out


# ----------------------------------------------------------------------------- review round 5
def test_an_unmanaged_unit_of_the_same_name_is_not_overwritten(tmp_path: Path) -> None:
    sysm = FakeSystem(tmp_path, active=True)
    d = _hand_unit(tmp_path, "blastbox-fc-jail-helper-engines.service",
                   "ExecStart=/usr/bin/python3 /x/fc_jail_helper.py --chroot-base /srv/h\n")
    rc, out = _install(sysm)
    assert rc == 1 and "no install record owns it" in out
    assert "/srv/h" in (d / "blastbox-fc-jail-helper-engines.service").read_text()


def test_uninstall_reads_the_record_under_the_lock(tmp_path: Path) -> None:
    import contextlib as cl

    events: "list[str]" = []

    class Locked(FakeSystem):
        @cl.contextmanager
        def lock(self, path: Path):  # type: ignore[no-untyped-def]
            events.append("lock")
            yield
            events.append("unlock")

    sysm = Locked(tmp_path)
    assert _install(sysm)[0] == 0
    events.clear()
    real_read = Path.read_text

    def spy(self: Path, *a: object, **k: object) -> str:
        if self.name == "engines.json":
            events.append("read")
        return real_read(self, *a, **k)  # type: ignore[arg-type]

    import unittest.mock as um
    with um.patch.object(Path, "read_text", spy):
        assert ji.uninstall("engines", sysm, io.StringIO()) == 0
    assert events[:2] == ["lock", "read"]


# ----------------------------------------------------------------------------- review round 5b
def test_rerun_range_recheck_sees_new_accounts(tmp_path: Path) -> None:
    sysm = FakeSystem(tmp_path)
    assert _install(sysm)[0] == 0
    sysm.taken_ids = {200500}
    rc, out = _install(sysm)
    assert rc == 1 and "account/group id 200500" in out


def test_rerun_range_recheck_sees_a_new_hand_unit(tmp_path: Path) -> None:
    sysm = FakeSystem(tmp_path)
    assert _install(sysm)[0] == 0
    _hand_unit(tmp_path, "blastbox-fc-jail-helper.service",
               "ExecStart=/usr/bin/python3 -I /x/fc_jail_helper.py --chroot-base /srv/h\n")
    rc, out = _install(sysm)
    assert rc == 1 and "now overlap 200000-200999" in out


def test_rerun_range_recheck_sees_another_stack(tmp_path: Path) -> None:
    sysm = FakeSystem(tmp_path)
    assert _install(sysm)[0] == 0
    rec = tmp_path / "etc/blastbox/jail-helpers"
    other = json.loads((rec / "engines.json").read_text())
    other.update(stack="ghost", chroot_base="/srv/ghost", unit_name="x", settings={})
    (rec / "ghost.json").write_text(json.dumps(other))
    rc, out = _install(sysm)
    assert rc == 1 and "stack ghost" in out


def test_settings_the_helper_would_refuse_never_stop_it(tmp_path: Path) -> None:
    sysm = FakeSystem(tmp_path)
    assert _install(sysm)[0] == 0
    sysm.cmds.clear()
    rc, out = _install(sysm, uplinks=["corp=/run/netns/gw,exit=openvpn,allow=10.0.0.0/8"],
                       restart=True)
    assert rc == 1 and "would refuse" in out and "overlaps" in out
    assert not any(c[:2] == ["systemctl", "stop"] for c in sysm.cmds)


def test_no_uplinks_drops_the_recorded_set(tmp_path: Path) -> None:
    sysm = FakeSystem(tmp_path)
    assert _install(sysm, uplinks=["tor=/run/netns/bbgw-tor,exit=tor"])[0] == 0
    rc, out = _install(sysm, no_uplinks=True, restart=True)
    assert rc == 0, out
    assert "--uplink" not in _unit(tmp_path)


def test_uplink_netns_of_a_hand_built_helper_is_refused(tmp_path: Path) -> None:
    sysm = FakeSystem(tmp_path)
    _hand_unit(tmp_path, "g.service",
               "ExecStart=/usr/bin/python3 /x/fc_jail_helper.py --chroot-base /srv/g "
               "--uid-min 300000 --uid-max 300999 --uplink tor=/run/netns/bbgw-tor,exit=tor\n")
    rc, out = _install(sysm, uplinks=["t=/run/netns/bbgw-tor,exit=tor"])
    assert rc == 1 and "already belongs to" in out and "g.service" in out


def _srv_link(tmp_path: Path) -> None:
    (tmp_path / "srv").rmdir()
    (tmp_path / "var/srv").mkdir(parents=True)
    for d in ("var", "var/srv"):
        os.chmod(tmp_path / d, 0o755)
    (tmp_path / "srv").symlink_to("var/srv")


def test_trusted_paths_are_compared_resolved(tmp_path: Path) -> None:
    sysm = FakeSystem(tmp_path)
    _srv_link(tmp_path)
    _hand_unit(tmp_path, "h.service",
               "ExecStart=/usr/bin/python3 /x/fc_jail_helper.py --chroot-base /srv/hb "
               "--jailer /srv/fcj/jailer --uid-min 300000 --uid-max 300999\n")
    rc, out = _install(sysm, data_dir=Path("/var/srv/fcj"))
    assert rc == 1 and "overlaps" in out


def test_other_chroot_bases_are_compared_resolved(tmp_path: Path) -> None:
    sysm = FakeSystem(tmp_path)
    _srv_link(tmp_path)
    assert _install(sysm, stack="mail", data_dir=Path("/var/mail-data"),
                    chroot_base=Path("/srv/jails-mail"))[0] == 0
    rc, out = _install(sysm, chroot_base=Path("/var/srv/jails-mail/eng"),
                       data_dir=Path("/var/eng-data"))
    assert rc == 1 and "already uses" in out


def test_socket_dir_collision_is_compared_resolved(tmp_path: Path) -> None:
    sysm = FakeSystem(tmp_path)
    (tmp_path / "run").mkdir()
    (tmp_path / "var").mkdir(exist_ok=True)
    for d in ("run", "var"):
        os.chmod(tmp_path / d, 0o755)
    (tmp_path / "var/run").symlink_to("../run")
    _hand_unit(tmp_path, "s.service",
               "ExecStart=/usr/bin/python3 /x/fc_jail_helper.py --chroot-base /srv/s "
               "--socket /var/run/blastbox-fc-jail-engines/helper.sock "
               "--uid-min 300000 --uid-max 300999\n")
    rc, out = _install(sysm)
    assert rc == 1 and "socket directory" in out


def test_home_spelled_through_a_link_is_still_a_home(tmp_path: Path) -> None:
    class Homes(FakeSystem):
        def home_dirs(self) -> "set[str]":
            return {"/home/alice"}

    sysm = Homes(tmp_path)
    (tmp_path / "data/home/alice").mkdir(parents=True)
    for d in ("data", "data/home"):
        os.chmod(tmp_path / d, 0o755)
    (tmp_path / "home").symlink_to("data/home")
    rc, out = _install(sysm, data_dir=Path("/data/home/alice"))
    assert rc == 1 and "home" in out


def test_uninstall_probe_failure_is_a_clean_error(tmp_path: Path) -> None:
    class Wedged(FakeSystem):
        def run(self, argv: "list[str]", *, check: bool = True,
                pass_fds: "tuple[int, ...]" = ()) -> "subprocess.CompletedProcess[str]":
            if argv[:2] == ["systemctl", "is-active"] and self.wedged:
                raise subprocess.TimeoutExpired(argv, 120)
            return super().run(argv, check=check, pass_fds=pass_fds)

    sysm = Wedged(tmp_path)
    sysm.wedged = False
    assert _install(sysm)[0] == 0
    (tmp_path / "etc/systemd/system/blastbox-fc-jail-helper-engines.service").unlink()
    sysm.wedged = True
    out = io.StringIO()
    assert ji.uninstall("engines", sysm, out) == 1 and "error:" in out.getvalue()


# ----------------------------------------------------------------------------- review round 6
def test_shell_wrapped_helper_unit_is_read(tmp_path: Path) -> None:
    sysm = FakeSystem(tmp_path)
    _hand_unit(tmp_path, "w.service",
               "ExecStart=/bin/sh -c 'exec /usr/bin/python3 -I /x/fc_jail_helper.py "
               "--chroot-base /srv/w --uid-min 200000 --uid-max 200999'\n")
    rc, out = _install(sysm, chroot_base=Path("/srv/w"))
    assert rc == 1 and "already uses" in out
    rc, out = _install(sysm)
    assert rc == 0, out
    args = _exec_start(_unit(tmp_path))
    assert args[args.index("--uid-min") + 1] == "201000"


def test_refused_settings_leave_no_record(tmp_path: Path) -> None:
    sysm = FakeSystem(tmp_path)
    rc, out = _install(sysm, uplinks=["corp=/run/netns/gw,exit=openvpn,allow=10.0.0.0/8"])
    assert rc == 1 and "would refuse" in out
    assert not (tmp_path / "etc/blastbox/jail-helpers/engines.json").exists()


def test_no_uplinks_with_uplink_is_refused(tmp_path: Path) -> None:
    rc, out = _install(FakeSystem(tmp_path), no_uplinks=True,
                       uplinks=["t=/run/netns/bbgw-tor,exit=tor"])
    assert rc == 2 and "contradict" in out


# ----------------------------------------------------------------------------- PR bot review
def test_python_through_a_link_in_a_user_owned_directory_is_refused(tmp_path: Path) -> None:
    sysm = FakeSystem(tmp_path)
    (tmp_path / "opt/vendor").mkdir(parents=True)
    os.chmod(tmp_path / "opt/vendor", 0o755)
    sysm.chowns[str(tmp_path / "opt/vendor")] = (1000, 1000)   # the user can swap 'current'
    (tmp_path / "opt/vendor/current").symlink_to("../../usr/bin")
    (tmp_path / "usr/local/bin").mkdir(parents=True)
    for d in ("usr/local", "usr/local/bin"):
        os.chmod(tmp_path / d, 0o755)
    (tmp_path / "usr/local/bin/python3").symlink_to("../../../opt/vendor/current/python3")
    rc, out = _install(sysm, python="/usr/local/bin/python3")
    assert rc == 1 and "/opt/vendor" in out


def test_an_unmanaged_mount_unit_is_not_overwritten(tmp_path: Path) -> None:
    sysm = FakeSystem(tmp_path)
    d = _hand_unit(tmp_path, "srv-custom\\x2djails.mount", "[Mount]\nWhat=/dev/sdb1\n")
    rc, out = _install(sysm, chroot_base=Path("/srv/custom-jails"), chroot_tmpfs="40g")
    assert rc == 1 and "no install record owns it" in out
    assert "sdb1" in (d / "srv-custom\\x2djails.mount").read_text()


def test_chroot_base_over_another_stacks_data_dir_is_refused(tmp_path: Path) -> None:
    sysm = FakeSystem(tmp_path)
    assert _install(sysm, stack="a", data_dir=Path("/srv/apps/data-a"))[0] == 0
    rc, out = _install(sysm, stack="b", chroot_base=Path("/srv/apps"),
                       data_dir=Path("/srv/other-data"))
    assert rc == 1 and "data directory /srv/apps/data-a" in out
