package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/BurntSushi/toml"

	"github.com/wmetcalf/blastbox/agent/internal/agent"
	"github.com/wmetcalf/blastbox/agent/internal/config"
	"github.com/wmetcalf/blastbox/agent/internal/setup"
)

// svcEnv is what the service commands take from the process, so tests can replace it.
type svcEnv struct {
	goos  string
	home  string
	xdg   string
	uid   int
	user  string // current user name, "" if unknown
	self  func() (string, error)
	run   func(name string, args ...string) ([]byte, error) // nil = os/exec
	probe func(cfg *config.Config, w io.Writer) int
}

func realSvcEnv() svcEnv {
	e := svcEnv{goos: runtime.GOOS, xdg: os.Getenv("XDG_CONFIG_HOME"), uid: os.Geteuid(), self: selfPath,
		probe: func(cfg *config.Config, w io.Writer) int {
			return probeReport(w, agent.New(cfg).CheckEngines(context.Background()))
		}}
	e.home, _ = os.UserHomeDir()
	if u, err := user.Current(); err == nil {
		e.user = u.Username
	}
	return e
}

// selfPath is the path the service should run: the one this process was started by, without
// resolving symlinks, so <prefix>/current/blastbox-agent keeps following upgrades and rollbacks.
func selfPath() (string, error) {
	a := os.Args[0]
	if strings.ContainsRune(a, filepath.Separator) {
		return filepath.Abs(a)
	}
	if p, err := exec.LookPath(a); err == nil {
		return filepath.Abs(p)
	}
	return os.Executable()
}

// relativeFilePaths names the file keys of the config at path whose value is not absolute. The
// agent accepts those (resolved against its working directory); a service must not depend on it.
func relativeFilePaths(path string) ([]string, error) {
	var c config.Config
	if _, err := toml.DecodeFile(path, &c); err != nil {
		return nil, fmt.Errorf("config %s: %w", path, err)
	}
	var rel []string
	for _, f := range []struct{ name, value string }{{"ca_file", c.CAFile}, {"node_ca_file", c.NodeCAFile},
		{"cert_file", c.CertFile}, {"key_file", c.KeyFile}, {"state_dir", c.StateDir}} {
		if f.value != "" && !filepath.IsAbs(f.value) {
			rel = append(rel, f.name)
		}
	}
	return rel, nil
}

func (e svcEnv) options(scope, label string) setup.ServiceOptions {
	return setup.ServiceOptions{GOOS: e.goos, Home: e.home, UID: e.uid, XDGConfigHome: e.xdg,
		Scope: scope, Label: label, Run: e.run}
}

const installUsage = "usage: blastbox-agent install-service --config PATH [--install] [--scope user|system] [--label NAME] [--bin PATH] [--run-as USER] [--force]"

func cmdInstallService(args []string, w, errw io.Writer, e svcEnv) int {
	fs := flag.NewFlagSet("install-service", flag.ContinueOnError)
	fs.SetOutput(errw)
	cfgPath := fs.String("config", "", "path of the agent TOML config")
	install := fs.Bool("install", false, "write the service file, start the service and run probe (default: print the file)")
	scope := fs.String("scope", "user", `"user" (launchd gui/<uid>, systemd --user) or "system" (systemd, needs root)`)
	label := fs.String("label", "", "launchd label (default "+setup.DefaultLaunchdLabel+") or systemd unit name (default "+setup.DefaultSystemdName+")")
	bin := fs.String("bin", "", "blastbox-agent binary the service runs (default: this one, symlinks kept)")
	runAs := fs.String("run-as", "", "--scope system: user the unit runs as; it must own key_file (default root)")
	force := fs.Bool("force", false, "replace an installed service")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *cfgPath == "" || fs.NArg() != 0 {
		fmt.Fprintln(errw, installUsage)
		return 2
	}
	fail := func(err error) int {
		fmt.Fprintln(errw, "blastbox-agent install-service:", err)
		return 1
	}
	o := e.options(*scope, *label)
	o.RunAs, o.Force = *runAs, *force
	var err error
	if o.Config, err = filepath.Abs(*cfgPath); err != nil {
		return fail(err)
	}
	if o.Bin = *bin; o.Bin == "" {
		if o.Bin, err = e.self(); err != nil {
			return fail(err)
		}
	}
	u, err := setup.RenderService(o)
	if err != nil {
		return fail(err)
	}
	if !*install {
		fmt.Fprint(w, u.Text)
		fmt.Fprintf(errw, "not installed. --install writes this to %s and runs:\n", u.Path)
		for _, c := range u.Commands() {
			fmt.Fprintln(errw, "  "+c)
		}
		return 0
	}
	// A service does not start in this shell's working directory.
	if rel, err := relativeFilePaths(o.Config); err != nil {
		return fail(fmt.Errorf("%w (nothing was installed)", err))
	} else if len(rel) > 0 {
		return fail(fmt.Errorf("%s must be absolute in %s: a service does not run in your working directory (nothing was installed)",
			strings.Join(rel, ", "), o.Config))
	}
	// The agent requires key_file to be owned by the user it runs as, so only that user can
	// load the config and probe. For a system unit run as someone else, that is not us.
	other := o.RunAs != "" && o.RunAs != e.user
	var cfg *config.Config
	if !other {
		if cfg, err = config.Load(o.Config); err != nil {
			return fail(fmt.Errorf("%w (nothing was installed)", err))
		}
	}
	if err := setup.InstallService(o, w); err != nil {
		return fail(err)
	}
	if other {
		fmt.Fprintf(w, "check the engines as %s: %s probe --config %s\n", o.RunAs, o.Bin, o.Config)
		return 0
	}
	fmt.Fprintln(w, "probe:")
	return e.probe(cfg, w)
}

func cmdUninstallService(args []string, w, errw io.Writer, e svcEnv) int {
	fs := flag.NewFlagSet("uninstall-service", flag.ContinueOnError)
	fs.SetOutput(errw)
	scope := fs.String("scope", "user", `"user" or "system"`)
	label := fs.String("label", "", "launchd label or systemd unit name, if not the default")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(errw, "usage: blastbox-agent uninstall-service [--scope user|system] [--label NAME]")
		return 2
	}
	if err := setup.UninstallService(e.options(*scope, *label), w); err != nil {
		fmt.Fprintln(errw, "blastbox-agent uninstall-service:", err)
		return 1
	}
	return 0
}
