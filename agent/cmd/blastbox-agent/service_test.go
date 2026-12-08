package main

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wmetcalf/blastbox/agent/internal/config"
)

// loadableConfig writes a config that config.Load accepts on any OS.
func loadableConfig(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	for _, f := range []string{"ca.crt", "node.crt"} {
		if err := os.WriteFile(filepath.Join(d, f), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(d, "node.key"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(d, "agent.toml")
	text := `ingress = "https://ingress.example:8443"
ca_file = "` + d + `/ca.crt"
cert_file = "` + d + `/node.crt"
key_file = "` + d + `/node.key"
state_dir = "` + d + `/state"

[[engine]]
name = "e"
argv = ["/bin/true"]
output = "stdout-envelope"
sandbox = "none"
min_sandbox = "none"
`
	if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

type svcRec struct {
	calls  []string
	probes int
	rc     int
}

func testEnv(t *testing.T, goos string, r *svcRec) svcEnv {
	return svcEnv{goos: goos, home: t.TempDir(), uid: 501, user: "w",
		self: func() (string, error) { return "/opt/bb/current/blastbox-agent", nil },
		run: func(name string, args ...string) ([]byte, error) {
			r.calls = append(r.calls, name+" "+strings.Join(args, " "))
			return nil, nil
		},
		probe: func(*config.Config, io.Writer) int { r.probes++; return r.rc }}
}

func TestInstallServiceDryRunWritesNothing(t *testing.T) {
	for _, goos := range []string{"darwin", "linux"} {
		r := &svcRec{}
		e := testEnv(t, goos, r)
		var out, errw strings.Builder
		// The config need not exist to look at the unit.
		if rc := cmdInstallService([]string{"--config", "/nonexistent/agent.toml"}, &out, &errw, e); rc != 0 {
			t.Fatalf("%s: rc = %d: %s", goos, rc, errw.String())
		}
		if !strings.Contains(out.String(), "/opt/bb/current/blastbox-agent") || !strings.Contains(out.String(), "/nonexistent/agent.toml") {
			t.Fatalf("%s: unit does not point at the binary and config:\n%s", goos, out.String())
		}
		if len(r.calls) != 0 || r.probes != 0 {
			t.Fatalf("%s: dry run ran %q, probes %d", goos, r.calls, r.probes)
		}
		if ents, _ := os.ReadDir(e.home); len(ents) != 0 {
			t.Fatalf("%s: dry run wrote under HOME: %v", goos, ents)
		}
	}
}

func TestInstallServiceInstallsThenProbes(t *testing.T) {
	cfg := loadableConfig(t)
	for goos, unit := range map[string]string{
		"darwin": "Library/LaunchAgents/io.blastbox.pull-agent.plist",
		"linux":  ".config/systemd/user/blastbox-agent.service"} {
		r := &svcRec{rc: 1}
		e := testEnv(t, goos, r)
		var out, errw strings.Builder
		rc := cmdInstallService([]string{"--config", cfg, "--install"}, &out, &errw, e)
		if rc != 1 || r.probes != 1 {
			t.Fatalf("%s: rc = %d probes = %d; want the probe's exit code: %s", goos, rc, r.probes, errw.String())
		}
		blob, err := os.ReadFile(filepath.Join(e.home, unit))
		if err != nil || !strings.Contains(string(blob), cfg) {
			t.Fatalf("%s: unit not installed: %v", goos, err)
		}
		if len(r.calls) == 0 {
			t.Fatalf("%s: service manager not called", goos)
		}
		r.calls = nil
		if rc := cmdUninstallService(nil, &out, &errw, e); rc != 0 || len(r.calls) == 0 {
			t.Fatalf("%s: uninstall rc = %d calls %q", goos, rc, r.calls)
		}
		if _, err := os.Stat(filepath.Join(e.home, unit)); err == nil {
			t.Fatalf("%s: unit still installed", goos)
		}
	}
}

func TestInstallServiceRefusesBadConfig(t *testing.T) {
	r := &svcRec{}
	e := testEnv(t, "linux", r)
	var out, errw strings.Builder
	if rc := cmdInstallService([]string{"--config", "/nonexistent/agent.toml", "--install"}, &out, &errw, e); rc != 1 {
		t.Fatalf("rc = %d", rc)
	}
	if len(r.calls) != 0 || r.probes != 0 {
		t.Fatalf("ran %q", r.calls)
	}
	if ents, _ := os.ReadDir(e.home); len(ents) != 0 {
		t.Fatalf("wrote under HOME: %v", ents)
	}
	if rc := cmdInstallService([]string{"--install"}, &out, &errw, e); rc != 2 {
		t.Fatalf("missing --config: rc = %d", rc)
	}
	if rc := cmdInstallService([]string{"--config", "/x", "--scope", "system", "--install"}, &out, &errw, e); rc != 1 {
		t.Fatalf("system scope as non-root: rc = %d", rc)
	}
}

// A service does not start in the installing shell's directory, so a config that names its
// files relative to it would load now and fail under the service manager.
func TestInstallServiceRefusesRelativeFilePaths(t *testing.T) {
	cfg := loadableConfig(t)
	d := filepath.Dir(cfg)
	b, _ := os.ReadFile(cfg)
	rel := strings.Replace(string(b), `ca_file = "`+d+`/ca.crt"`, `ca_file = "ca.crt"`, 1)
	if rel == string(b) {
		t.Fatal("test config not rewritten")
	}
	os.WriteFile(cfg, []byte(rel), 0o644)
	// The relative path resolves here, so config.Load accepts it.
	wd, _ := os.Getwd()
	if err := os.Chdir(d); err != nil {
		t.Fatal(err)
	}
	defer os.Chdir(wd)
	for _, extra := range [][]string{nil, {"--scope", "system", "--run-as", "someone-else"}} {
		r := &svcRec{}
		e := testEnv(t, "linux", r)
		var out, errw strings.Builder
		rc := cmdInstallService(append([]string{"--config", cfg, "--install"}, extra...), &out, &errw, e)
		if rc != 1 || !strings.Contains(errw.String(), "ca_file") || !strings.Contains(errw.String(), "absolute") {
			t.Fatalf("%v: rc = %d: %s", extra, rc, errw.String())
		}
		if len(r.calls) != 0 || r.probes != 0 {
			t.Fatalf("%v: ran %q", extra, r.calls)
		}
	}
}
