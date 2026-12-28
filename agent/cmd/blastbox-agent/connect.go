package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/wmetcalf/blastbox/agent/internal/agent"
	"github.com/wmetcalf/blastbox/agent/internal/setup"
)

func cmdConnect(args []string) int {
	e := realSvcEnv()
	fs := flag.NewFlagSet("connect", flag.ContinueOnError)
	prepare := fs.Bool("prepare-only", false, "for an external supervisor: stop after enrollment and checks")
	profile := fs.String("profile", "worker.toml", "trusted engine package profile")
	token := fs.String("token-file", "join.token", "one-time invitation file or - for stdin")
	repair := fs.Bool("repair", false, "recheck and restart this agent's installed service using its existing configuration")
	ca := fs.String("ca-file", "", "installed ingress TLS CA if separate from the node CA")
	if fs.Parse(args) != nil || fs.NArg() != 0 {
		return 2
	}
	fail := func(err error) int { fmt.Fprintln(os.Stderr, "connect:", err); return 1 }
	if e.uid == 0 {
		return fail(errors.New("run connect as the worker account, without sudo"))
	}
	o, err := (setup.InitOptions{Home: e.home, GOOS: e.goos}).Resolved()
	if err != nil {
		return fail(err)
	}
	svc := e.options("user", "")
	svc.Config = o.ConfigPath
	if !*prepare {
		svc.Bin, err = e.self()
		if err != nil {
			return fail(err)
		}
		u, err := setup.RenderService(svc)
		if err != nil {
			return fail(err)
		}
		original, err := os.ReadFile(u.Path)
		if err == nil {
			if !*repair || !bytes.Equal(original, []byte(u.Text)) {
				return fail(fmt.Errorf("existing service at %s left intact. Use the installed binary with connect --repair for a matching service", u.Path))
			}
			svc.Force = true
		} else if !errors.Is(err, os.ErrNotExist) {
			return fail(err)
		}
	}
	if !*repair {
		if _, err := os.Lstat(o.ConfigPath); !errors.Is(err, os.ErrNotExist) {
			return fail(errors.New("existing config or inaccessible path. Check permissions or use connect --repair"))
		}
		if *ca != "" {
			if !filepath.IsAbs(*ca) {
				return fail(errors.New("--ca-file must be an absolute installed path"))
			}
			o.CAFile = *ca
		}
		tok, err := readToken(*token, os.Stdin)
		if err != nil {
			return fail(err)
		}
		t, err := agent.ParseJoinToken(tok)
		if err != nil || t.Grants == nil || t.URL == "" {
			return fail(errors.New("expected a node invitation with a coordinator URL"))
		}
		o.Ingress = t.URL
		raw, err := os.ReadFile(*profile)
		if err != nil {
			return fail(err)
		}
		data, iface, err := setup.WorkerProfile(raw, o, t.Grants.Engines)
		if err != nil {
			return fail(err)
		}
		fmt.Println("Enrolling with the coordinator…")
		if rc := runJoin(agent.JoinOptions{IngressInterface: iface, Token: tok, Ingress: o.Ingress, Dir: o.Dir, CAFile: o.CAFile, Wait: 10 * time.Minute}, os.Stdout); rc != 0 {
			return rc
		}
		if err := setup.PublishProfile(o.ConfigPath, data); err != nil {
			return fail(fmt.Errorf("enrolled, configuration incomplete. Preserve %s and contact the engine administrator: %w", o.Dir, err))
		}
	}
	return startChecked(svc, *prepare)
}

func startChecked(svc setup.ServiceOptions, prepare bool) int {
	args := []string{"--config", svc.Config}
	if cmdDoctor(args, os.Stdout) != 0 || cmdProbe(args) != 0 {
		fmt.Fprintln(os.Stderr, "Checks failed. Fix the reported problem and rerun connect --repair. Your identity is saved.")
		return 1
	}
	if prepare {
		fmt.Println("Verified. Start the worker with run --config", svc.Config)
		return 0
	}
	since := time.Now().UnixNano()
	if err := setup.InstallService(svc, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "Service installation failed. Fix the error and rerun connect --repair:", err)
		return 1
	}
	fmt.Println("Service installed. Waiting for a heartbeat and a successful poll…")
	return reportStatus(svc.Config, since, 90*time.Second)
}
