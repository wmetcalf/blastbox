"""Report the blastbox version every running container is actually on.

Answering "what is deployed?" today means exec'ing into each container by hand.
Done that way on 2026-09-01 the fleet turned out to be running host 0.1.26,
cold-worker 0.1.25 and warm/guest images 0.1.17 simultaneously, none of which
matched the published release. Nothing surfaced it because nothing compared
them.

Two traps this encodes, both hit by hand first:

* **A restarting container cannot be exec'd.** ``docker exec`` fails with
  "container is restarting", and reading that as "the variable is unset" is
  how a crash-looping dispatcher was misread as a configuration difference.
  A container that cannot be inspected reports UNKNOWN, never a value.
* **An image label is not the running version.** A container keeps running the
  image it started from, so the label on ``:latest`` today says nothing about a
  container started last week. The version is read from inside the container;
  labels are only a fallback for images that are not running.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from collections.abc import Callable, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path

Runner = Callable[[Sequence[str]], "subprocess.CompletedProcess[str]"]

# Read the INSTALLED distribution, not a source literal: a dev wheel stamps a
# PEP 440 local version (0.1.26+g<sha>) and that suffix is the whole point.
# Prints the version, or the NOPKG sentinel when python works but blastbox is
# not installed. The distinction matters: "this is not a blastbox container" and
# "I could not read this container" must not collapse into one answer.
_PROBE = (
    "import importlib.metadata as m\n"
    "try:\n"
    "    print(m.version('blastbox'))\n"
    "except m.PackageNotFoundError:\n"
    "    print('NOPKG')\n"          # genuinely not installed
    "except Exception as e:\n"
    "    print('PROBEFAIL', type(e).__name__)\n"   # metadata unreadable: NOT the same
)

UNKNOWN = "unknown"
NOPKG = "NOPKG"
#: An artifact whose stamp was READ and records no blastbox (a pure-JVM guest). Known, but
#: exempt from every version comparison -- there is no version to compare.
NO_BLASTBOX = "(no blastbox)"
_PROBEFAIL = "PROBEFAIL"
# Probe output is attacker-influenced (a compromised worker controls stdout), so
# it is never printed raw.
_SAFE = re.compile(r"[^A-Za-z0-9._+:!~<>= -]")
# docker itself refused (container restarting, paused, gone) as opposed to the
# command simply not existing inside a running container.
_DAEMON_ERR = "error response from daemon"
# "the command is not in this image" -- the only exec failure that legitimately
# means "not a blastbox container" rather than "could not look".
_NO_INTERPRETER = ("not found", "no such file or directory", "executable file not found")

# Flags for running an image whose provenance is exactly what is in question.
_CONFINE = (
    "--network", "none",
    "--read-only",
    "--pids-limit", "64",
    "--memory", "256m",
    "--cap-drop", "ALL",
    "--security-opt", "no-new-privileges",
    "--user", "65534:65534",
)


def _looks_like_missing_interpreter(err: str) -> bool:
    low = err.lower()
    return any(marker in low for marker in _NO_INTERPRETER)


def _run(argv: Sequence[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(list(argv), capture_output=True, text=True, timeout=60)


@dataclass(frozen=True)
class Container:
    """One running container and the blastbox it is actually running."""

    name: str
    image: str
    project: str
    status: str
    version: str          # or UNKNOWN
    detail: str = ""      # why it is UNKNOWN

    @property
    def known(self) -> bool:
        return self.version != UNKNOWN


def _sanitise(text: str) -> str:
    """Strip control characters from container-controlled output before display."""
    return _SAFE.sub("", text)[:200]


class DockerUnavailable(RuntimeError):
    """`docker ps` itself failed: the survey saw nothing, which is not "nothing runs"."""


def _ps(runner: Runner) -> list[dict[str, str]]:
    fmt = '{"name":"{{.Names}}","image":"{{.Image}}","status":"{{.Status}}"}'
    try:
        proc = runner(["docker", "ps", "--format", fmt])
    except subprocess.TimeoutExpired as exc:
        raise DockerUnavailable("docker ps timed out") from exc
    if proc.returncode != 0:
        # Returning [] here makes "the daemon is down" indistinguishable from
        # "nothing is running", so --expect would pass having verified nothing.
        raise DockerUnavailable((proc.stderr or "docker ps failed").strip()[:200])
    out: list[dict[str, str]] = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return out


def _project_of(runner: Runner, name: str, image: str = "") -> str:
    try:
        proc = runner([
            "docker", "inspect", name,
            "--format", '{{index .Config.Labels "com.docker.compose.project"}}',
        ])
    except subprocess.TimeoutExpired:
        # One hung inspect must not abort the whole survey. But do not pretend
        # this container has no project: if it IS in a compose stack, filing it
        # under an image/name key would split it from its siblings and hide
        # drift. A distinct key says "we could not tell".
        return f"(unknown-project:{name})"
    value = proc.stdout.strip() if proc.returncode == 0 else ""
    # Go templates render a missing key as "<no value>" on some docker builds
    # (this one emits an empty line). Treat both as absent.
    if value == "<no value>":
        value = ""
    if value:
        return value
    # No compose label. Group by IMAGE, not by container name: blastbox starts
    # its own workers with `docker run`, so a name-unique key would make every
    # worker its own group and drift() -- which compares WITHIN a group -- could
    # never flag them. Two containers from one image must agree; two unrelated
    # `docker run` boxes still do not share a group.
    return f"(image:{image})" if image else f"(none:{name})"


def _version_in(runner: Runner, name: str, status: str) -> tuple[str, str]:
    """The blastbox version running inside ``name``.

    Returns ``(version, detail)`` where version is a version string, ``NOPKG``
    (ran fine, blastbox not installed -- not a blastbox container) or
    ``UNKNOWN`` (could not be read at all).

    Keeping those apart is the point. A container that is restarting cannot be
    exec'd, and reading that failure as "the value is absent" is exactly how a
    crash-looping dispatcher got misdiagnosed as a config difference.
    """
    low = status.lower()
    if "restarting" in low or "created" in low or "paused" in low:
        return UNKNOWN, f"container is {status.strip()}, cannot exec"

    attempts = [
        ["docker", "exec", name, "python3", "-c", _PROBE],
        ["docker", "exec", name, "python", "-c", _PROBE],
        # Consumer images install into a venv that is not on exec's PATH.
        # Stop at the FIRST venv interpreter that reports a version. Running
        # them all and reading the last line drops a container whose blastbox
        # lives in an earlier venv when a later one lacks it.
        ["docker", "exec", name, "sh", "-lc",
         'for p in /opt/*/bin/python; do [ -x "$p" ] || continue; '
         # The pipe belongs on the COMMAND line, before the heredoc body --
         # after the EOF terminator it is a syntax error, not a pipeline.
         # tail -n1 because an interpreter may print a banner before the answer.
         'v=$("$p" - <<\'EOF\' | tail -n1\n' + _PROBE + "EOF\n" + '); '
         'case "$v" in ""|NOPKG*|PROBEFAIL*) continue;; *) printf %s "$v"; exit 0;; esac; '
         'done; printf NOPKG'],
    ]
    last_err = ""
    saw_nopkg = False
    for argv in attempts:
        try:
            proc = runner(argv)
        except subprocess.TimeoutExpired:
            # A hung docker or interpreter is precisely "we do not know".
            return UNKNOWN, "probe timed out"
        # Take the last line FIRST, then sanitise it. Sanitising the whole
        # stream truncates at 200 chars, so any interpreter that prints a
        # banner or warning first would have the version cut off entirely.
        raw_lines = (proc.stdout or "").strip().splitlines()
        line = _sanitise(raw_lines[-1]) if raw_lines else ""
        if proc.returncode == 0 and line:
            if line == NOPKG:
                # This interpreter lacks blastbox, but a venv one may have it.
                # Returning here would DROP a container that does run blastbox.
                saw_nopkg = True
                continue
            if line.startswith(_PROBEFAIL):
                return UNKNOWN, f"metadata unreadable: {line}"
            return line, ""
        err = _sanitise((proc.stderr or "").strip())
        if err:
            last_err = err.splitlines()[-1]
        if _DAEMON_ERR in err.lower():
            # docker refused; retrying another interpreter cannot help.
            return UNKNOWN, last_err[:140]
    if saw_nopkg:
        return NOPKG, ""
    if last_err and not _looks_like_missing_interpreter(last_err):
        # An exec that failed for a reason OTHER than "no such command" --
        # OCI runtime errors, permission/seccomp/AppArmor denials, a read-only
        # rootfs -- means we could not look, not that blastbox is absent.
        # Returning NOPKG here dropped the container from the report entirely,
        # so nothing told the operator a box had been skipped.
        return UNKNOWN, last_err[:140]
    # Every attempt failed because there is no interpreter: for a redis or
    # postgres container that is simply the truth.
    return NOPKG, last_err[:140]


def version_in_image(image: str, runner: Runner | None = None) -> tuple[str, str]:
    """The blastbox version installed in an IMAGE (not a running container).

    Runs the same probe used for containers, in a throwaway container, so a
    stamp's self-reported version can be checked against reality. Returns
    (version, detail); version is UNKNOWN when it could not be read.
    """
    run = runner or _run
    # Pin to one immutable ID: a concurrent pull or rebuild can repoint a tag
    # between the stamp read and this probe, so the two would describe different
    # images while appearing to describe one.
    pinned = run(["docker", "inspect", "--type", "image", image, "--format", "{{.Id}}"])
    if pinned.returncode == 0 and pinned.stdout.strip():
        image = pinned.stdout.strip()
    for interp in ("python3", "python"):
        try:
            proc = run([
                "docker", "run", "--rm",
                # This EXECUTES an image whose provenance is the thing in
                # question -- unlike survey(), which execs into a container the
                # operator already chose to run. Give it as close to nothing as
                # docker allows. (Routing this through blastbox's own gVisor/FC
                # runtime would be stronger still; that is a larger change and
                # is noted in the module docstring.)
                *_CONFINE,
                "--entrypoint", interp, image, "-c", _PROBE,
            ])
        except subprocess.TimeoutExpired:
            return UNKNOWN, "probe timed out"
        raw = (proc.stdout or "").strip().splitlines()
        line = _sanitise(raw[-1]) if raw else ""
        if proc.returncode == 0 and line.startswith(_PROBEFAIL):
            # "metadata unreadable" must not collapse into "no blastbox here".
            return UNKNOWN, f"metadata unreadable: {line}"
        if proc.returncode == 0 and line and line != NOPKG:
            return line, ""
    try:
        proc = run([
            "docker", "run", "--rm",
            *_CONFINE,
            "--entrypoint", "sh", image, "-lc",
            # `tried` distinguishes "there was no interpreter to run" from
            # "an interpreter was there and did not answer" -- the confined UID
            # cannot execute a root-only python, and reporting that as NOPKG
            # says "not a blastbox image" about an image nobody could look
            # inside. Absence and failure are different answers.
            # Three outcomes, kept apart. `nopkg` remembers that an
            # interpreter ANSWERED "not installed" -- without it, a venv python
            # correctly reporting NOPKG fell through to the found-but-failed
            # branch and came back as PROBEFAIL, turning a definite answer into
            # "could not look". No interpreter at all is NOPKG too: an image
            # with no python is not a blastbox image, which is precisely
            # RedTusk's pure-JVM worker base.
            'tried=; nopkg=; for p in /opt/*/bin/python; do [ -x "$p" ] || continue; '
            'tried=1; v=$("$p" - <<\'EOF\'\n' + _PROBE + "EOF\n" + '); '
            'case "$v" in NOPKG*) nopkg=1; continue;; '
            '""|PROBEFAIL*) continue;; '
            '*) printf %s "$v"; exit 0;; esac; '
            'done; '
            'if [ -n "$nopkg" ]; then printf NOPKG; '
            'elif [ -n "$tried" ]; then printf PROBEFAIL; '
            'else printf NOPKG; fi',
        ])
    except subprocess.TimeoutExpired:
        return UNKNOWN, "probe timed out"
    raw = (proc.stdout or "").strip().splitlines()
    line = _sanitise(raw[-1]) if raw else ""
    # The sentinels are checked BEFORE the "looks like a version" branch: they
    # are not versions, and matching that branch first returned the literal
    # string PROBEFAIL to callers as though it were one.
    if proc.returncode == 0 and line.startswith(_PROBEFAIL):
        return UNKNOWN, "an interpreter was present but did not answer"
    if proc.returncode == 0 and line and line != NOPKG:
        return line, ""
    if proc.returncode == 0 and line == NOPKG:
        # The probe RAN and found no blastbox. That is an answer -- "this is not
        # a blastbox image" -- and it is not the same as "the probe failed",
        # which is what returning UNKNOWN here used to say. The distinction is
        # the whole point of the NOPKG sentinel, and collapsing it made
        # verify_contents call a pure-JVM worker base a stamp DISAGREEMENT: the
        # image is not supposed to contain blastbox, so there is nothing to
        # disagree with.
        return NOPKG, "the image contains no blastbox"
    return UNKNOWN, (_sanitise((proc.stderr or "").strip())[:140] or "probe produced no output")


def survey(runner: Runner | None = None) -> list[Container]:
    """Every running container that has blastbox installed."""
    run = runner or _run
    if runner is None and shutil.which("docker") is None:
        # Returning [] here is the vacuous pass this module exists to prevent:
        # "docker is not installed" would read as "nothing is running".
        raise DockerUnavailable("docker is not installed or not on PATH")
    found: list[Container] = []
    for row in _ps(run):
        name = row.get("name", "")
        if not name:
            continue
        version, detail = _version_in(run, name, row.get("status", ""))
        if version == NOPKG:
            continue  # ran fine, no blastbox -- not ours
        found.append(Container(
            name=name,
            image=row.get("image", "?"),
            project=_project_of(run, name, row.get("image", "")),
            status=row.get("status", "?"),
            version=version,
            detail=detail,
        ))
    return found


def drift(containers: list[Container]) -> dict[str, set[str]]:
    """Per compose project, the distinct blastbox versions running in it.

    A project with more than one is running mixed builds -- the shape that had
    an api on 0.1.17 beside dispatchers on 0.1.24 for weeks.
    """
    by_project: dict[str, set[str]] = {}
    for c in containers:
        if c.known:
            by_project.setdefault(c.project, set()).add(c.version)
    return by_project

@dataclass
class Artifact:
    """One warm rootfs and what it says about itself.

    `Container` answers "what blastbox is this process running". This answers the
    question `Container` structurally cannot: a rootfs is a FILE (or a directory
    tree), not a process, and `docker export` drops the image config on the way
    out -- so the labels `stamp.py` attaches never reach it. Three engines drifted
    for two months inside exactly that blind spot.
    """

    path: str
    version: str                      # or UNKNOWN
    runtime: str = ""                 # firecracker | gvisor, from the stamp
    arch: str = ""
    cpu_vendor: str = ""
    image: str = ""
    exported_at: str = ""
    #: The compose project this rootfs serves, when given as `--rootfs PROJECT=PATH`. Paired,
    #: it is checked against THAT project's containers; unpaired, only against the host's
    #: versions as a whole -- where a stale rootfs passes if any product runs its version.
    project: str = ""
    #: The stamp was READ. Its version then stands as written -- even the literal "unknown",
    #: which would otherwise collide with the UNKNOWN sentinel and read as "could not look".
    stamped: bool = False
    #: The stamp was read and records NO blastbox (a pure-JVM worker). A flag, not a version
    #: string: the stamp is image-written text, and one literally reading NO_BLASTBOX must stay
    #: a version -- compared, and refused as the boot gate refuses it.
    no_blastbox: bool = False
    detail: str = ""                  # why it is UNKNOWN, or what disagrees

    @property
    def known(self) -> bool:
        return self.stamped or self.version != UNKNOWN


def survey_rootfs(paths: Sequence[str]) -> list[Artifact]:
    """Read the stamp on each warm artifact. Never raises on a bad path.

    An artifact that cannot be read reports UNKNOWN with the reason, never a
    version -- the same rule `_version_in` applies to a container that cannot be
    exec'd: "I could not look" and "it is absent" must not collapse together.
    """
    from blastbox.host import rootfs_stamp as _rfs

    out: list[Artifact] = []
    for spec in paths:
        project, path = _pairing(spec)
        try:
            stamp = _rfs.read(path)
        except Exception as exc:  # noqa: BLE001 - a survey never dies on one row
            out.append(Artifact(path=path, version=UNKNOWN, detail=str(exc).strip(),
                                project=project))
            continue
        plat = _rfs.platform_of(stamp)
        # Every field below comes from an artifact this host did not create: stripped of
        # control characters, as container output is, so a stamp cannot forge the lines
        # after it or drive the operator's terminal. `path` is the operator's own argument.
        # The values the BOOT GATE judges: already made display-safe at parse (control and
        # format characters stripped). NOT _sanitise, whose allowlist DELETES characters and so
        # changed what was compared -- "0.1.4/2" became "0.1.42" and read OK here while the
        # gate refused the raw value. Whitespace-only means no blastbox, exactly as the gate
        # treats it.
        version = stamp.blastbox_version.strip()
        out.append(
            Artifact(
                path=path,
                # READ, and definitively without blastbox (a pure-JVM worker): the boot gate
                # admits it on arch/runtime, so doctor must not call it unreadable.
                version=version or NO_BLASTBOX,
                no_blastbox=not version,
                runtime=plat.runtime,
                arch=plat.arch,
                cpu_vendor=_sanitise(plat.cpu_vendor),
                # Already display-safe (rootfs_stamp sanitises at parse). NOT _sanitise: its
                # allowlist drops "/" and "@", which turns a digest reference into a name
                # that points at no image.
                image=stamp.image,
                exported_at=_sanitise(stamp.exported_at),
                detail="" if version else "no blastbox in the guest; version not checked",
                project=project,
                stamped=True,
            )
        )
    return out


def _pairing(spec: str) -> tuple[str, str]:
    """`PROJECT=PATH` -> (project, path); a bare path is unpaired.

    Only a leading `name=` with no path separator in `name` counts, so a path that merely
    contains `=` is never split.
    """
    # A path that exists as given is a path, however many `=` it contains.
    from pathlib import Path  # noqa: PLC0415

    try:
        exists = Path(spec).exists()
    except OSError:
        # EACCES / ENAMETOOLONG: unknowable here. Treat as a path; survey_rootfs then reports
        # the real reason as an UNKNOWN row rather than dying before its own try.
        return "", spec
    if exists:
        return "", spec
    head, sep, tail = spec.partition("=")
    if sep and head and "/" not in head and tail:
        return head, tail
    return "", spec


def _release(version: str) -> object:
    """A version as a comparable RELEASE: `+local` dropped, PEP 440 equality.

    The tier's own guest check (rootfs_stamp.compare_to_host) compares releases, so doctor
    must too -- or the two contradict each other about the same artifact (`0.1.42+gabc`
    boots, and doctor calls it a guest that never signals READY).
    """
    base = (version or "").split("+", 1)[0].strip()
    try:
        from packaging.version import InvalidVersion, Version  # noqa: PLC0415

        return Version(base)
    except (ImportError, InvalidVersion):
        return base


def _build(version: str) -> object:
    """A version as a comparable BUILD: PEP 440 equality, local suffix KEPT.

    `0.2` and `0.2.0` are one build; `0.1.42+ga` and `0.1.42+gb` are two (the CLI help says a
    local suffix identifies a different build). Container drift and --expect compare builds;
    only the guest-compatibility check drops the suffix (see _release).
    """
    try:
        from packaging.version import InvalidVersion, Version  # noqa: PLC0415

        return Version((version or "").strip())
    except (ImportError, InvalidVersion):
        return (version or "").strip()


def artifact_problems(artifacts: Sequence[Artifact]) -> list[tuple[Artifact, str]]:
    """Each artifact that will not run on THIS host, with the reason.

    Asked of the live machine rather than of the other artifacts: two rootfs
    agreeing with each other and both disagreeing with the host is the fleet
    state that reads as healthy and serves nothing.
    """
    from blastbox.host import platform_id as _plat

    problems: list[tuple[Artifact, str]] = []
    for art in artifacts:
        if not art.known:
            continue
        recorded = _plat.HostPlatform(
            arch=art.arch, cpu_vendor=art.cpu_vendor, runtime=art.runtime
        )
        # The tier this artifact would be booted BY, from its shape -- not from its own claim.
        # A live platform built from the stamp's runtime compared that claim with itself, so a
        # directory stamped "firecracker" passed here and was refused at boot.
        try:
            expected = "gvisor" if Path(art.path).is_dir() else "firecracker"
        except OSError:
            expected = art.runtime
        live = _plat.host_platform(runtime=expected)
        fatal = _plat.refusals(_plat.compare(recorded, live))
        if fatal:
            problems.append((art, _plat.summarise(fatal)))
    return problems


def verdict(
    containers: Sequence[Container],
    artifacts: Sequence[Artifact] = (),
    *,
    expect: str | None = None,
    allow_mixed: bool = False,
    docker_error: str = "",
) -> list[str]:
    """Every reason the fleet is NOT ok under the given policy; empty means ok.

    The ONE place `--expect` and `--allow-mixed` are applied. The command used to decide
    through a chain of early returns, each seeing part of the policy: JSON mode ignored both
    flags, `--allow-mixed` returned before an unreadable artifact was judged, and a
    rootfs-only fleet was never checked for versions at all. Versions are compared as
    releases (see _release), the same way the tier's own guest check does.
    """
    problems: list[str] = []
    if docker_error:
        # "Could not look" is never "nothing is wrong": artifacts alone cannot vouch for
        # containers nobody inspected.
        problems.append(f"containers could not be inspected: {docker_error}")
    unknown_c = [c.name for c in containers if not c.known]
    unknown_a = [a.path for a in artifacts if not a.known]
    if unknown_c:
        problems.append(f"{len(unknown_c)} container(s) could not be inspected: "
                        + ", ".join(unknown_c))
    if unknown_a:
        problems.append(f"{len(unknown_a)} artifact(s) could not be read: "
                        + ", ".join(unknown_a))
    for art, why in artifact_problems(artifacts):
        problems.append(f"unbootable here: {art.path}: {why}")
    for project, versions in sorted(drift(list(containers)).items()):
        if len({_build(v) for v in versions}) > 1:
            # Within ONE compose project there is no legitimate mix; --allow-mixed is for
            # separate products on one host.
            problems.append(f"compose project {project} runs {', '.join(sorted(versions))}")
    if not containers and not artifacts:
        if expect:
            problems.append(f"expected {expect}, but found nothing to verify")
        return problems
    known_c = [c for c in containers if c.known]
    known_a = [a for a in artifacts if a.known and not a.no_blastbox]
    if expect:
        # Containers must be the exact BUILD named; an artifact is judged by release, the way
        # the tier boots it.
        wrong = sorted({c.name for c in known_c if _build(c.version) != _build(expect)}
                       | {a.path for a in known_a if _release(a.version) != _release(expect)})
        if wrong:
            problems.append(f"expected {expect}, but: " + ", ".join(wrong))
    host_releases = {_release(c.version) for c in known_c}
    # The GUEST CHECK applies whatever --allow-mixed says: that flag is exactly what a
    # multi-product host passes, so it cannot also be what switches this off.
    for art in known_a:
        if art.project:
            mine = {_release(c.version) for c in known_c if c.project == art.project}
            if not mine:
                if docker_error:
                    continue
                # Pairing asserts which containers vouch for this rootfs. None found --
                # scaled to zero, or a project label that could not be read -- is "could not
                # look", which this command never reports as healthy. (With docker down that
                # is already the one problem; repeating it per rootfs blames the pairing.)
                problems.append(
                    f"{art.path} is paired with project {art.project}, but no inspectable "
                    "container of that project is running to check it against")
            elif _release(art.version) not in mine:
                problems.append(
                    f"{art.path} records {art.version} but project {art.project} runs "
                    f"{', '.join(sorted(str(v) for v in mine))} -- a guest that does not "
                    "match its host boots and never signals READY")
        elif host_releases and _release(art.version) not in host_releases:
            problems.append(
                f"{art.path} records {art.version} but no container here runs it "
                f"({', '.join(sorted(str(v) for v in host_releases))}) -- a guest that does "
                "not match its host boots and never signals READY")
    if expect and not known_c and not known_a:
        # Nothing VERSIONED was inspected (only package-free artifacts): --expect has nothing to
        # hold to, and a vacuous pass would read as confirmation.
        problems.append(f"expected {expect}, but nothing versioned was found to verify")
    if not known_c:
        # Regardless of --expect: that is the operator's target, not what this host runs --
        # and the boot gate compares with the host. Asserting the new release with --expect
        # before upgrading the host must not turn its refusal into OK.
        # Nothing running to compare with (a bare-metal/systemd dispatcher, a stack scaled to
        # zero): compare with THIS host's blastbox, as the boot gate would -- not "no comparator,
        # so OK" for a stale stamp.
        import blastbox  # noqa: PLC0415

        here = _release(str(getattr(blastbox, "__version__", "") or ""))
        for art in known_a:
            if not art.project and _release(art.version) != here:
                problems.append(
                    f"{art.path} records {art.version} but this host runs "
                    f"{getattr(blastbox, '__version__', '?')} -- a guest that does not match its "
                    "host boots and never signals READY")
    if not allow_mixed:
        host_builds = {_build(c.version) for c in known_c}
        if len(host_builds) > 1:
            problems.append(f"containers run {len(host_builds)} versions: "
                            + ", ".join(sorted(str(v) for v in host_builds)))
        a_releases = {_release(a.version) for a in known_a}
        if not host_releases and len(a_releases) > 1:
            problems.append(f"artifacts record {len(a_releases)} versions: "
                            + ", ".join(sorted(str(v) for v in a_releases)))
    return problems


def fleet_report(
    containers: Sequence[Container], artifacts: Sequence[Artifact] = ()
) -> dict:
    """The whole fleet as one JSON-able object, for monitoring.

    Everything a check needs without parsing the human output: per-container and
    per-artifact versions, the drift buckets, and the artifacts this host cannot
    boot. `ok` is false when anything is unknown, drifted, or unbootable --
    deliberately strict, because the failure this exists for looked fine.
    """
    versions = sorted({c.version for c in containers if c.known} |
                      {a.version for a in artifacts if a.known and not a.no_blastbox})
    unknown = [c.name for c in containers if not c.known] + [
        a.path for a in artifacts if not a.known
    ]
    # By RELEASE, as verdict() judges it: "0.2" and "0.2.0" are one release, and reporting them
    # as drift beside ok=true gave monitoring a contradictory payload.
    mixed = {p: sorted(v) for p, v in drift(list(containers)).items()
             if len({_build(x) for x in v}) > 1}
    unbootable = [
        {"path": a.path, "reason": why} for a, why in artifact_problems(artifacts)
    ]
    return {
        "versions": versions,
        "containers": [asdict(c) for c in containers],
        "artifacts": [asdict(a) for a in artifacts],
        "drift": mixed,
        "unknown": unknown,
        "unbootable": unbootable,
        # Health judged as verdict() judges it: containers by BUILD, artifacts by RELEASE
        # (the guest check) -- not one raw string set.
        # verdict() itself, at its strictest defaults: a second, hand-copied health rule drifted
        # from it (it ignored --rootfs pairings, so an artifact no container of ITS project
        # vouched for reported ok).
        "ok": not verdict(containers, artifacts),
    }


# -- pull node ---------------------------------------------------------------------------------
#: A node cert renews at half its lifetime (`NodeRenewer`); with less than this fraction left
#: the hourly renewal has been failing for a long time.
PULL_CERT_LOW_FRACTION = 0.25


@dataclass
class PullNodeReport:
    """`check_pull_node`: a pull node's identity, link and claim persistence."""

    cert_days_left: float | None
    challenge_ok: bool
    claims_dir_writable: bool
    problems: list[str]


def _claims_dir_writable(d: Path) -> bool:
    """Can this process create a claim file in *d*? Probes with a temp file it removes, in the
    store's own temp namespace (the claim loader skips it). A missing dir is judged by its
    nearest existing ancestor and is NOT created here (doctor may run as another user)."""
    import os
    import tempfile

    from blastbox.host.jobs.http_store import _CLAIM_TMP_PREFIX

    try:
        if d.is_dir():
            fd, tmp = tempfile.mkstemp(dir=d, prefix=_CLAIM_TMP_PREFIX, suffix=".doctor")
            os.close(fd)
            os.unlink(tmp)
            return True
        anc = d
        while not anc.exists():
            if anc.parent == anc:
                return False
            anc = anc.parent
        return anc.is_dir() and os.access(anc, os.W_OK | os.X_OK)
    except OSError:
        return False


def _org_ca_problem(store: object, cert: object) -> str:
    """Does the node's own cert verify (expiry aside) against its ORG anchor
    (`pull_node.org_ca_path`)? Renewal refuses to send a CSR otherwise. Empty: it does."""
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization

    from blastbox.host import pki
    from blastbox.host.pull_node import org_ca_path

    ca = org_ca_path(store)  # type: ignore[arg-type]
    try:
        anchor = pki.TrustAnchor(x509.load_pem_x509_certificate(ca.read_bytes()))
    except (OSError, ValueError) as exc:
        return f"the org CA {ca} is unreadable ({type(exc).__name__}); set BLASTBOX_NODE_ORG_CA"
    pem = cert.public_bytes(serialization.Encoding.PEM)  # type: ignore[attr-defined]
    try:
        pki.node_identity(anchor, pem, allow_expired=True)
    except ValueError:
        return (f"current cert does not verify against the org CA {ca}: renewal will be "
                "refused (set BLASTBOX_NODE_ORG_CA to the node's org anchor)")
    return ""


def check_pull_node(store: object, *, now: float | None = None) -> PullNodeReport:
    """The ``pull_node`` check: cert days left, the ingress challenge reachable, the claims
    dir writable. *store* is the node's `HttpJobStore`. Never raises."""
    import time

    from cryptography import x509

    problems: list[str] = []
    t = time.time() if now is None else now
    days_left: float | None = None
    cert_path = Path(getattr(store, "cert_path"))
    # EVERY step that touches the identity is contained: `doctor` (and `--json`, which
    # monitoring parses) must report a bad cert as a problem, never a traceback.
    try:
        cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
        nb = cert.not_valid_before_utc.timestamp()
        na = cert.not_valid_after_utc.timestamp()
        days_left = (na - t) / 86400.0
        if t >= na:
            problems.append(f"node certificate {cert_path} has EXPIRED; re-enrol this node "
                            "(`blastbox pki issue-node`), it cannot renew")
        elif na > nb and (na - t) < PULL_CERT_LOW_FRACTION * (na - nb):
            problems.append(f"node certificate {cert_path} has {days_left:.1f} day(s) left and "
                            "has not renewed (renewal starts at half its lifetime)")
        problem = _org_ca_problem(store, cert)
        if problem:
            problems.append(problem)
    except Exception as exc:  # noqa: BLE001 - reported, never raised
        problems.append(f"node certificate {cert_path} is unreadable ({type(exc).__name__})")
    try:
        status = store.challenge_status()  # type: ignore[attr-defined]
    except Exception:  # noqa: BLE001 - "could not reach it"
        status = 0
    challenge_ok = status == 200
    if not challenge_ok:
        problems.append("the ingress /v1/nodes/challenge is not reachable"
                        + (f" (HTTP {status})" if status else ""))
    try:
        # A per-node claims dir is named by the cert's node id, so resolving it reads the cert.
        claims_dir = getattr(store, "claims_dir", None)
    except Exception as exc:  # noqa: BLE001 - reported, never raised
        writable = False
        problems.append(f"the claims dir cannot be resolved ({type(exc).__name__}): it is "
                        "named by the node certificate, which could not be read")
    else:
        writable = claims_dir is None or _claims_dir_writable(Path(claims_dir))
        if not writable:
            problems.append(f"the claims dir {claims_dir} is not writable: a restart could "
                            "not settle this node's claims")
    return PullNodeReport(cert_days_left=days_left, challenge_ok=challenge_ok,
                          claims_dir_writable=writable, problems=problems)
