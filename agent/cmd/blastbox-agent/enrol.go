package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/wmetcalf/blastbox/agent/internal/agent"
	"github.com/wmetcalf/blastbox/agent/internal/setup"
)

// readToken reads a join token from a file, or stdin for "-". Never from argv: a token there is
// visible to every user on the host (ps) and lands in shell history.
func readToken(src string, stdin io.Reader) (string, error) {
	var raw []byte
	var err error
	if src == "-" {
		raw, err = io.ReadAll(io.LimitReader(stdin, 64<<10))
	} else {
		raw, err = os.ReadFile(src)
	}
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(raw)), nil
}

// defaultDir is init's per-OS identity directory.
func defaultDir() (string, error) {
	home, _ := os.UserHomeDir()
	o, err := setup.InitOptions{GOOS: runtime.GOOS, Home: home, Root: os.Geteuid() == 0}.Resolved()
	if err != nil {
		return "", err
	}
	return o.Dir, nil
}

// runJoin enrols with a token and maps the outcome to an exit code (3 = still pending).
func runJoin(o agent.JoinOptions, w io.Writer) int {
	ctx, cancel := context.WithTimeout(context.Background(), o.Wait+time.Minute)
	defer cancel()
	if _, err := agent.JoinEnrol(ctx, o, w); err != nil {
		fmt.Fprintln(os.Stderr, "blastbox-agent enrol:", err)
		if errors.Is(err, agent.ErrJoinPending) {
			return 3
		}
		return 1
	}
	return 0
}

func cmdEnrol(args []string) int {
	fs := flag.NewFlagSet("enrol", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	id := fs.String("node-id", "", "manual path: node id (CSR common name)")
	dir := fs.String("dir", "", "directory for node.key, node.csr, node.crt and ca.crt (created 0700; with --token-file, default: init's)")
	tokenFile := fs.String("token-file", "", "join token from the CA host (`blastbox pki join-token create`), in a file or - for stdin")
	ingress := fs.String("ingress", "", "with --token-file: the ingress URL (default: the token's)")
	caFile := fs.String("ca-file", "", "with --token-file: CA for the ingress's TLS certificate, when it is not the node CA")
	wait := fs.Duration("wait", 10*time.Minute, "with --token-file: how long to wait for the CA host to sign")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "usage: blastbox-agent enrol --token-file F|- [--dir DIR] [--ingress URL] [--ca-file F] [--wait D]\n       blastbox-agent enrol --node-id ID --dir DIR")
		return 2
	}
	if *tokenFile != "" {
		if *id != "" {
			fmt.Fprintln(os.Stderr, "blastbox-agent enrol: --node-id comes from the token; do not pass both")
			return 2
		}
		d := *dir
		if d == "" {
			var err error
			if d, err = defaultDir(); err != nil {
				fmt.Fprintln(os.Stderr, "blastbox-agent enrol:", err)
				return 1
			}
		}
		if abs, err := filepath.Abs(d); err == nil {
			d = abs
		}
		tok, err := readToken(*tokenFile, os.Stdin)
		if err != nil {
			fmt.Fprintln(os.Stderr, "blastbox-agent enrol: reading the token:", err)
			return 1
		}
		rc := runJoin(agent.JoinOptions{Token: tok, Ingress: *ingress, Dir: d, CAFile: *caFile, Wait: *wait}, os.Stdout)
		if rc == 0 {
			cfg := filepath.Join(d, "agent.toml")
			if _, err := os.Stat(cfg); err == nil {
				fmt.Printf("next: blastbox-agent doctor --config %s\n", cfg)
			} else {
				fmt.Printf("next: blastbox-agent init --dir %s --ingress <the ingress URL>   (keeps this key and certificate)\n", d)
			}
			if *caFile != "" {
				fmt.Printf("  config: ca_file = %q and node_ca_file = %q\n", *caFile, filepath.Join(d, "node-ca.crt"))
			}
		}
		return rc
	}
	if *id == "" || *dir == "" {
		fmt.Fprintln(os.Stderr, "usage: blastbox-agent enrol --token-file F|- [--dir DIR] [--ingress URL] [--ca-file F] [--wait D]\n       blastbox-agent enrol --node-id ID --dir DIR")
		return 2
	}
	if err := agent.Enrol(*id, *dir, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "blastbox-agent enrol:", err)
		return 1
	}
	return 0
}
