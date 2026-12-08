package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"

	"github.com/wmetcalf/blastbox/agent/internal/setup"
)

func cmdInit(args []string, w io.Writer) int {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	var o setup.InitOptions
	fs.StringVar(&o.Dir, "dir", "", "directory for agent.toml, node.key, node.crt and ca.crt (default ~/.config/blastbox-agent; /etc/blastbox-agent as root)")
	fs.StringVar(&o.ConfigPath, "config", "", "path of the config to write (default DIR/agent.toml)")
	fs.StringVar(&o.StateDir, "state-dir", "", "agent state directory (default ~/.local/state/blastbox-agent; /var/lib/blastbox-agent as root)")
	fs.StringVar(&o.Ingress, "ingress", "", "ingress URL, https://host[:port]")
	fs.StringVar(&o.NodeID, "node-id", "", "also create node.key and node.csr for this node id, unless node.key exists")
	fs.StringVar(&o.Nsjail, "nsjail", "", "linux: nsjail binary to pin (default: found on PATH)")
	fs.StringVar(&o.Seccomp, "seccomp-policy", "", "linux: seccomp policy path")
	fs.BoolVar(&o.Force, "force", false, "replace an existing config (a private key is never replaced)")
	print := fs.Bool("print", false, "print the config to stdout and write nothing")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "usage: blastbox-agent init [--ingress URL] [--node-id ID] [--dir DIR] [--config PATH] [--state-dir DIR] [--force] [--print]")
		return 2
	}
	o.GOOS = runtime.GOOS
	o.Home, _ = os.UserHomeDir()
	o.Root = os.Geteuid() == 0
	if *print {
		text, err := setup.Render(o)
		if err != nil {
			fmt.Fprintln(os.Stderr, "blastbox-agent init:", err)
			return 1
		}
		fmt.Fprint(w, text)
		return 0
	}
	if err := setup.Init(o, w); err != nil {
		fmt.Fprintln(os.Stderr, "blastbox-agent init:", err)
		return 1
	}
	return 0
}
