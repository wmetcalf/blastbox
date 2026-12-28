package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"github.com/wmetcalf/blastbox/agent/internal/config"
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
	rejoin := fs.Bool("rejoin", false, "use a new invitation after expiry")
	repair := fs.Bool("repair", false, "recheck and restart this agent's installed service using its existing configuration")
	ca := fs.String("ca-file", "", "installed ingress TLS CA if separate from the node CA")
	if fs.Parse(args) != nil || fs.NArg() != 0 || (*repair && *rejoin) {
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
			if (!*repair && !*rejoin) || !bytes.Equal(original, []byte(u.Text)) {
				return fail(fmt.Errorf("existing service at %s left intact. Use the installed binary with connect --repair for a matching service", u.Path))
			}
			svc.Force = true
		} else if !errors.Is(err, os.ErrNotExist) {
			return fail(err)
		}
	}
	if *rejoin {
		cfg, err := config.Load(o.ConfigPath)
		if err != nil {
			return fail(err)
		}
		token, err := readToken(*token, os.Stdin)
		if err != nil {
			return fail(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 11*time.Minute)
		defer cancel()
		if err := agent.RejoinExpired(ctx, cfg, token, os.Stdout); err != nil {
			return fail(err)
		}
	}
	_, configErr := os.Lstat(o.ConfigPath)
	if !*rejoin && (!*repair || errors.Is(configErr, os.ErrNotExist)) {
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
		if *repair {
			// A failed publication can leave a complete verified pair without a config.
			// Resume only with a signed invitation for that exact installed identity.
			issuer := "ca.crt"
			if o.CAFile != "" {
				issuer = "node-ca.crt"
			}
			caPEM, _ := os.ReadFile(filepath.Join(o.Dir, issuer))
			cert, _ := os.ReadFile(filepath.Join(o.Dir, "node.crt"))
			id, _, err := config.CheckNodeCert(cert, caPEM, time.Now())
			if err != nil || id != t.Sub {
				return fail(errors.New("cannot resume: no matching enrolled identity"))
			}
			if err = t.Verify(caPEM, time.Now()); err != nil && !errors.Is(err, agent.ErrTokenExpired) {
				return fail(err)
			}
		} else {
			fmt.Println("Enrolling with the coordinator…")
			if rc := runJoin(agent.JoinOptions{IngressInterface: iface, Token: tok, Ingress: o.Ingress, Dir: o.Dir, CAFile: o.CAFile, Wait: 10 * time.Minute}, os.Stdout); rc != 0 {
				return rc
			}
		}
		if err := setup.PublishProfile(o.ConfigPath, data); err != nil {
			return fail(fmt.Errorf("enrolled, configuration incomplete. Preserve %s, fix the error and run connect --repair with the same profile and invitation: %w", o.Dir, err))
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
