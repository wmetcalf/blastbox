// Command blastbox-agent is a credential-less pull worker agent.
package main

import (
	"fmt"
	"os"
	"runtime"

	"github.com/wmetcalf/blastbox/agent/internal/agent"
)

// version is set by -ldflags "-X main.version=...".
var version = "dev"

const usage = `usage: blastbox-agent <command>
  connect [--profile worker.toml] [--token-file join.token] [--repair|--rejoin]
                                    enroll, test confinement and start a pull service
  status                            show last local heartbeat and engine readiness
  init   [--ingress URL] [--node-id ID | --token-file F|-] [--dir DIR] [--force]
                                    write a commented agent.toml with this OS's defaults;
                                    with --token-file, enrol first (one command)
  run    --config P                 run the agent
  probe  --config P                 probe and self-test every engine; exit 1 if any is red
  doctor --config P [--offline]     check config, key and certificate files, certificate chain
                                    and expiry, ingress TLS, session, grants, sandbox
                                    prerequisites; one line each, exit 1 if any fails
  enrol  --token-file F|- [--dir DIR] [--ingress URL]
                                    enrol with a join token from the CA host: key generated
                                    here, certificate installed; exit 3 if still pending
  enrol  --node-id ID --dir DIR     manual path: create node.key + node.csr for the CA host
  renew  --config P                 request a certificate renewal now
  install-service --config P [--install] [--scope user|system]
                                    print, or with --install install and start, a launchd
                                    agent (macOS) or systemd unit (Linux); then run probe
  uninstall-service [--scope user|system]
                                    stop the service and remove its file
  version`

func main() {
	runHelper(os.Args)
	agent.Version = version
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	args := os.Args[2:]
	switch os.Args[1] {
	case "version":
		fmt.Printf("blastbox-agent %s (%s/%s)\n", version, runtime.GOOS, runtime.GOARCH)
	case "connect":
		os.Exit(cmdConnect(args))
	case "status":
		os.Exit(cmdStatus(args))
	case "init":
		os.Exit(cmdInit(args, os.Stdout))
	case "run":
		os.Exit(cmdRun(args))
	case "probe":
		os.Exit(cmdProbe(args))
	case "doctor":
		os.Exit(cmdDoctor(args, os.Stdout))
	case "enrol":
		os.Exit(cmdEnrol(args))
	case "renew":
		os.Exit(cmdRenew(args))
	case "install-service":
		os.Exit(cmdInstallService(args, os.Stdout, os.Stderr, realSvcEnv()))
	case "uninstall-service":
		os.Exit(cmdUninstallService(args, os.Stdout, os.Stderr, realSvcEnv()))
	default:
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
}
