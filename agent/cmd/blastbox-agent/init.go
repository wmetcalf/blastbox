package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/wmetcalf/blastbox/agent/internal/agent"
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
	tokenFile := fs.String("token-file", "", "also enrol this node with a join token from the CA host (file, or - for stdin); --ingress defaults to the token's")
	wait := fs.Duration("wait", 10*time.Minute, "with --token-file: how long to wait for the CA host to sign")
	fs.StringVar(&o.CAFile, "ca-file", "", "with --token-file: CA for the ingress's TLS certificate, when it is not the node CA (the node CA is then written to DIR/node-ca.crt)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "usage: blastbox-agent init [--ingress URL] [--node-id ID | --token-file F|- [--ca-file F]] [--dir DIR] [--config PATH] [--state-dir DIR] [--force] [--print]")
		return 2
	}
	o.GOOS = runtime.GOOS
	o.Home, _ = os.UserHomeDir()
	o.Root = os.Geteuid() == 0
	if o.CAFile != "" && *tokenFile == "" {
		fmt.Fprintln(os.Stderr, "blastbox-agent init: --ca-file is for --token-file enrolment")
		return 2
	}
	if o.CAFile != "" {
		abs, err := filepath.Abs(o.CAFile)
		if err != nil {
			fmt.Fprintln(os.Stderr, "blastbox-agent init: --ca-file:", err)
			return 2
		}
		o.CAFile = abs
	}
	if *tokenFile != "" && (o.NodeID != "" || *print) {
		fmt.Fprintln(os.Stderr, "blastbox-agent init: --token-file takes the node id from the token; not with --node-id or --print")
		return 2
	}
	if *print {
		text, err := setup.Render(o)
		if err != nil {
			fmt.Fprintln(os.Stderr, "blastbox-agent init:", err)
			return 1
		}
		fmt.Fprint(w, text)
		return 0
	}
	if *tokenFile != "" {
		// Enrol FIRST: if the CA host has not signed yet, nothing is written but the key, and
		// re-running this same command resumes (a config written now would need --force).
		if o.NodeID != "" || *print {
			fmt.Fprintln(os.Stderr, "blastbox-agent init: --token-file takes the node id from the token; not with --node-id or --print")
			return 2
		}
		tok, err := readToken(*tokenFile, os.Stdin)
		if err != nil {
			fmt.Fprintln(os.Stderr, "blastbox-agent init: reading the token:", err)
			return 1
		}
		if o.Ingress == "" {
			if t, err := agent.ParseJoinToken(tok); err == nil {
				o.Ingress = t.URL
			}
		}
		r, err := o.Resolved()
		if err != nil {
			fmt.Fprintln(os.Stderr, "blastbox-agent init:", err)
			return 1
		}
		if _, err := os.Lstat(r.ConfigPath); err == nil && !o.Force {
			fmt.Fprintf(os.Stderr, "blastbox-agent init: %s already exists; pass --force to replace it, or use `blastbox-agent enrol --token-file`\n", r.ConfigPath)
			return 1
		}
		if rc := runJoin(agent.JoinOptions{Token: tok, Ingress: o.Ingress, Dir: r.Dir, CAFile: o.CAFile, Wait: *wait}, w); rc != 0 {
			return rc
		}
		o.Joined = true
	}
	if err := setup.Init(o, w); err != nil {
		fmt.Fprintln(os.Stderr, "blastbox-agent init:", err)
		return 1
	}
	return 0
}
