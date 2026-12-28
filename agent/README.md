# blastbox-agent (Go)

Pull worker agent. Build: `CGO_ENABLED=0 go build ./cmd/blastbox-agent` (Go 1.22, stdlib plus
`BurntSushi/toml`). Checks: `CGO_ENABLED=0 go vet ./... && go test ./... && gofmt -l .`.

## Connect a worker

Use a trusted kit from your engine administrator. The package is executable software.
Place the private, single-use `join.token` beside `worker.toml`. Keep it out of shared directories.

* **Mac** — open `setup-worker.command` as your login user.
* **Linux** — run `./setup-worker.command` as the worker user in a systemd login session.
* **Windows** — run `.\Setup-Worker.ps1` from PowerShell. Use `-Distribution NAME` for a
  prepared WSL 2 distribution other than Ubuntu. This runs Linux engines inside WSL.
  The native Authenticode validator stays on its dedicated KVM host with Windows guests.

Setup verifies the signed binary on first install, checks the local engine and sandbox,
enrolls with the pinned coordinator, runs doctor and the confinement probe, and starts
the service. It waits for heartbeat and polling. Delete the invitation after success.
No worker port needs opening. On Mac and Windows, the worker comes back at login.
Linux requests lingering for boot startup and reports if an administrator must enable it.

Run `./setup-worker.command status` or `.\Setup-Worker.ps1 -Action status`. Use
`repair` instead of `status` to recheck and restart a matching service after fixing a fault.
Allow active jobs to finish first. A pending invitation can be retried with the same key.
Services renew online automatically. After a long absence, managed recovery requires
an independent identity provisioned by the administrator. Without one, have the issuer retire the expired registration and issue a new invitation for
the same node and coordinator. Replace join.token and use `rejoin` instead of `repair`.
If setup failed after issuance but before saving the config, run repair with the original kit
and token. For separate CAs repeat the original --ca-file flag.

### For engine administrators

Install the engine, cosign and platform sandbox prerequisites first. Include a trusted
worker.toml containing only the [[engine]] tables and the pinned [nsjail] section
on Linux (including WSL), using the absolute installed paths described below.
The invitation grants engine names. It cannot install programs or supply command lines.

```sh
./make-worker-kit.sh /signed/release 1.2.3 darwin-arm64 /profiles/worker.toml /new/kit
```

Use the actual version and a platform such as linux-amd64. Deliver this kit through
your trusted software channel. Provide the token separately. Use a release containing
`connect` and operator status. Upgrade older binaries with install.sh before setup.
For separate ingress TLS roots include ingress-ca-path.txt containing the absolute
installed CA path (inside the distro on WSL). The CLI equivalent is
`blastbox-agent connect --ca-file /installed/ca.pem`.
External supervisors can use `connect --prepare-only` then run the verified configuration.
The desktop and CLI read the same private status snapshot.

For optional expiry recovery, follow
[managed enrollment](../deploy/macos/managed-enrollment.md) to authorize the individual
node on the CA host. Provision an SSH alias called blastbox-recovery with a pinned
host key and a dedicated credential restricted to that node's enrollment command.
Put just the node ID in recovery-node.txt in that worker's kit. This installs a
five-minute launchd or systemd timer.  Never give a worker general CA shell access.


## One-command enrolment: a join token

On the CA host (it holds the CA key; grants are bound into the token, never added later):

```sh
blastbox pki join-token create --node-id mac-1 --engine williamtells --runtime seatbelt \
  --url https://ingress.example:8443        # prints the token on stdout; single use, 1 h TTL
```

On the node, with the token on stdin (never in argv):

```sh
blastbox-agent init --token-file -          # enrol, then write agent.toml (one command)
blastbox-agent enrol --token-file -         # or: enrol only, into an existing --dir
```

The agent generates `node.key` (0600) here, fetches the CA from the ingress and accepts it only if
its sha256 matches the token's pin, verifies the token, and POSTs `{token, csr_pem}` to
`/v1/nodes/enrol` until the CA host's `renew-pending` timer has signed it (exit 3 if `--wait`
runs out; re-running resumes with the same key). It installs `node.crt` and `ca.crt` after
checking the chain, the node EKU, the CN and the key. Renewal afterwards is the usual online
renewal. Pass `--ca-file` when the ingress's TLS certificate is not from the node CA (the pinned
CA is then written to `node-ca.crt`; set `node_ca_file`). Design:
`docs/superpowers/specs/2026-12-16-join-token-enrolment.md`.

## Setup: `blastbox-agent init`

```sh
blastbox-agent init --ingress https://ingress.example:8443 --node-id mac-1
```

writes a fully commented `agent.toml` with this OS's defaults and, with `--node-id`, the node key
and CSR (the same files `enrol` writes; the key never leaves the node). It then prints what is
left: have the CA host sign `node.csr`, put `node.crt` and `ca.crt` in place, edit the
`[[engine]]` table, run `doctor` and `probe`, then `install-service --install` (with
`--scope system` when `init` ran as root on Linux).

* Default locations: `~/.config/blastbox-agent/` for `agent.toml`, `node.key`, `node.crt` and
  `ca.crt`, and `~/.local/state/blastbox-agent` for `state_dir`; as root,
  `/etc/blastbox-agent/` and `/var/lib/blastbox-agent`. Override with `--dir`, `--config`,
  `--state-dir`.
* On Linux it finds `nsjail` (`--nsjail PATH`, else `PATH`, `/usr/local/bin`, `/usr/bin`) and
  pins its sha256, and looks for the seccomp policy at `/etc/blastbox-agent/seccomp.policy` and
  `/etc/blastbox/seccomp.policy` (`--seccomp-policy PATH`). What it cannot find is left for you
  to fill in, with a comment; the sandbox setting is never weakened to make the file load.
* The config starts with `claim = false` (shadow mode).
* An existing config is replaced only with `--force`. An existing `node.key` is never replaced.
* `--print` writes the config to stdout and touches nothing.

## Required config keys

```toml
ingress = "https://ingress.example:8443"  # bare https://host[:port]
ca_file = "/etc/blastbox-agent/ca.crt"    # the only TLS root for the ingress
cert_file = "/etc/blastbox-agent/node.crt"
key_file = "/etc/blastbox-agent/node.key" # regular file, owned by the agent's user, mode 0600
state_dir = "/var/lib/blastbox-agent"     # absolute
claim = false                             # false (default) = shadow: no work is claimed

[[engine]]                                # at least one
name = "example"                          # ^[a-z0-9][a-z0-9._-]{0,62}$, unique
argv = ["/path/to/engine", "{input}", "{out}"]  # argv[0] absolute; {input} {out} {scratch}
output = "dir"                            # "dir" (argv needs {out}) or "stdout-envelope"
sandbox = "nsjail"                        # "seatbelt" (macOS), "nsjail" (Linux)

[nsjail]                                  # required when any engine uses sandbox = "nsjail"
path = "/usr/local/bin/nsjail"            # absolute
sha256 = "<64 lowercase hex>"             # of that binary; a mismatch stops the engine
seccomp_policy = "/etc/blastbox-agent/seccomp.policy"  # absolute, must exist
apparmor_profile = "blastbox-sandbox"     # or allow_missing_apparmor = true
```

The agent refuses unknown keys. `sandbox = "none"` is refused unless the engine also sets
`min_sandbox = "none"`. Per-engine optional keys (`min_sandbox`, `ro_paths`, `slots`,
`max_rss_mib`, `max_disk_mib`, `selftest_argv`, `probe_argv`, `accelerators`, `env_params`,
`param_keys`, `reserved_param_keys`) are listed with their defaults in the file `init` writes.

## Optional config keys

```toml
# CA that node certificates must chain to (the node PKI). Absent = ca_file, which then both
# verifies the ingress TLS certificate and the node certificates. Set it when the ingress
# certificate comes from a different CA than the node PKI; ca_file stays the ingress TLS root.
# A blank value is refused rather than treated as absent.
node_ca_file = "/var/lib/blastbox-agent/node-ca.crt"

# Seconds without a successful ingress round trip before the agent logs an ERROR.
# Default 90, minimum 15.
ingress_unreachable_after_s = 90

[sound]
on_connect = "modem"   # "" (default, off) or "modem"
```

`blastbox-agent run --config PATH --modem-sound` turns the modem sound on without editing the
config.

## Check a node: `blastbox-agent doctor`

```sh
blastbox-agent doctor --config ~/.config/blastbox-agent/agent.toml
```

prints one line per check (`ok`, `WARN`, `FAIL` or `skip`) and a summary, and exits 1 if any
check failed. Warnings and skips do not fail it. It changes nothing on disk and never prints
key material: the key is only compared with the certificate, by public key.

```text
config              the file parses and has no unknown keys
key_file            regular file, owned by you, no group/other access
cert_file, ca_file  readable regular files that group/other cannot write (node_ca_file too, if set)
config rules        the agent's own start-up validation (engines, sandbox floor, [nsjail])
node certificate    chains to the node CA, carries the node EKU, and pairs with key_file
certificate expiry  WARN in the last third of its lifetime (the renewal window), FAIL once expired
engine grants       FAIL for an engine configured but not granted by the certificate (it gets
                    no work); WARN for one granted but not configured
ingress             GET /v1/healthz over TLS verified with ca_file only; no credentials sent
session             the node handshake (challenge, signature, token), as the agent does it
sandbox             macOS: /usr/bin/sandbox-exec. Linux: nsjail is executable and matches its pinned sha256, the
                    seccomp policy exists, the AppArmor profile attaches. WARN for sandbox = "none"
```

`--offline` skips `ingress` and `session`. `doctor` does not run an engine; `probe` is the proof
that each engine is confined.

## Ingress unreachable

The agent tracks the last successful ingress round trip (any HTTP answer, 2xx to 5xx, counts as
reachable). When none succeeds for longer than `ingress_unreachable_after_s` it logs once at
ERROR:

```text
ingress unreachable for 95s: <cause> [ingress host:port]
```

then repeats at most every 10 minutes while it stays down, and logs INFO when the ingress
answers again. Causes: `EADDRNOTAVAIL` (local source address not available), connection
refused, no route (`ENETUNREACH`/`EHOSTUNREACH`), timeout, TLS verification failure, DNS failure.
This is local logging only: the heartbeat cannot be sent while the ingress is unreachable, and
the control plane's `node_silent` alert covers the other side. The agent never runs sudo and
never touches routes.

### Route finding

No route pin is needed for plain outbound HTTPS to the ingress. On the Mac, a static host route
to the ingress left over from an old DHCP address made every connect fail with `EADDRNOTAVAIL`
("can't assign requested address") for hours, although the default route would have worked. If
you see that cause: run `route -n get <ingress-host>`, and if it shows a static route, delete
it (`sudo route -n delete -host <ingress-host>`, run by you, not by the agent).

## Run as a service: `install-service`

```sh
blastbox-agent install-service --config ~/.config/blastbox-agent/agent.toml            # print only
blastbox-agent install-service --config ~/.config/blastbox-agent/agent.toml --install  # install, start, probe
blastbox-agent uninstall-service
```

Without `--install` it prints the service file to stdout and, on stderr, where `--install` would
put it and the commands it would run. With `--install` it checks that the config loads, writes
the file, starts the service and ends with `probe`; its exit status is the probe's.

| | file | started with |
| --- | --- | --- |
| macOS | `~/Library/LaunchAgents/io.blastbox.pull-agent.plist` | `launchctl bootstrap gui/<uid>` |
| Linux, `--scope user` (default) | `~/.config/systemd/user/blastbox-agent.service` | `systemctl --user enable` + `restart` |
| Linux, `--scope system` (root) | `/etc/systemd/system/blastbox-agent.service` | `systemctl enable` + `restart` |

* Only `--scope system` needs root. On macOS the agent is always a per-user launchd agent in the
  `gui/<uid>` domain, never a LaunchDaemon; its log is `~/Library/Logs/io.blastbox.pull-agent.log`.
* The service runs the binary path you invoked, symlinks kept, so
  `<prefix>/current/blastbox-agent` follows `install.sh` upgrades and rollbacks. `--bin` overrides.
* A systemd user service stops at logout unless lingering is on (`loginctl enable-linger`).
* `--scope system --run-as USER` sets `User=`. That user must own `key_file`; the agent refuses a
  key owned by anyone else. Only that user can load the config, so run `probe` as them.
* Stopping sends SIGTERM to the agent only (`KillMode=mixed`): it stops claiming and lets
  running jobs finish. SIGKILL follows after 3720 s, the longest drain (a 3600 s job deadline
  plus the agent's graces); an idle agent exits at once.
* `ca_file`, `node_ca_file`, `cert_file` and `key_file` must be absolute paths: a service does
  not run in your working directory.
* An installed service is replaced only with `--force`. `uninstall-service` removes only a file
  `install-service` wrote. `--label` changes the launchd label or the unit name.

## Modem connect sound (off by default)

When enabled, the agent plays a ~4 s dial-up handshake once per process: on the first successful
session handshake after the agent starts (service start, enable, boot). It does not play on
reconnects after a network drop or on session renewal.

* The sound is synthesised in Go, deterministically (8 kHz mono 16-bit PCM WAV): DTMF digits,
  440+480 Hz ringback, a 2100 Hz ANSam answer tone with 180 degree reversals every 450 ms and
  15 Hz AM, then LFSR-scrambled noise band-limited to about 600-3400 Hz with two carrier-ish
  tones. No recordings are embedded.
* The WAV is written once to `<state_dir>/modem.wav` (tmp + rename, mode 0600) and regenerated
  if missing. Nothing is generated or played when the sound is off.
* Playback is best effort and asynchronous, so it never delays a handshake or a claim. macOS
  uses `/usr/bin/afplay`; Linux uses `paplay` if on PATH, else `aplay -q`, else nothing. The
  player runs with an explicit argv, a minimal environment and no shell, is killed after 10 s,
  and a failure is logged at DEBUG only.

### Monitoring expected pull workers

On the ingress, set `BLASTBOX_EXPECTED_NODES` to a comma-separated list of
node IDs that should remain enrolled, for example `mac-wt1`. A missing verified
enrollment raises `node_unhealthy` even after the expired certificate leaves
the one-day alert window. Remove a retired node from this list. This setting
never grants claims or extends a credential. Set `BLASTBOX_ENGINE_ORPHANED_ENGINES`
separately to monitor specific backlogged queues.

### macOS resource reporting

The macOS pull agent adds an optional `resources` object to its normal authenticated
heartbeat. It samples host CPU usage, logical CPU count, memory and the filesystem
containing `state_dir`. Memory usage excludes free and inactive pages. Disk usage
counts space unavailable to the agent. The report contains percentages and byte
capacities only, with no paths, process lists or filenames.

Sampling runs in the background. The first heartbeat can precede the first sample.
Unavailable samples are omitted. The controller drops resource readings when a
node goes silent. Only the operator view shows them. They do not affect scheduling.

### Local operator status

The pull service atomically publishes a private `operator-status.json` in its state directory every
three seconds. It contains heartbeat and claim health, certificate expiry, resource samples, engine
checks and up to 32 recent job IDs and outcomes from this process. The file has no credentials or
job payloads. Treat observations older than eight seconds as stale.

To build the optional desktop adapter, copy the native BlastboxOperator source tree to a staging
directory and run `python3 operator/integrate.py /path/to/staging/desktop/operator_app/blastbox_operator`
from this agent directory. Then use that checkout's normal `build_app.py --output` workflow.
It supports the November 2026 Qt layout and refuses unfamiliar source. The adapter reads the standard
per-user state location or the macOS Application Support location. It adds no network listener.
It reports status only and leaves service management to the installed supervisor.
Run `python3 -m unittest discover -s operator` to test the projection.

### Execution OS

Each engine heartbeat reports its execution OS separately from the agent host.
Native engines default to the host OS. For a Linux adapter already configured
to run a Windows guest, set `execution_os = "windows"` in its engine table
and supply `selftest_argv` that exercises the guest. The setting does not
provision or start a VM. Authenticode requires Windows execution. WilliamTells
requires a native Mac. Install adapters only on their authorized workers.

Update the host liveness service to expose per-engine claim times. A claim
for one engine does not imply the worker is polling for its other engines.
