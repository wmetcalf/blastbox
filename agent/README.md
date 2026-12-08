# blastbox-agent (Go)

Pull worker agent. Build: `CGO_ENABLED=0 go build ./cmd/blastbox-agent` (Go 1.22, stdlib plus
`BurntSushi/toml`). Checks: `CGO_ENABLED=0 go vet ./... && go test ./... && gofmt -l .`.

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
