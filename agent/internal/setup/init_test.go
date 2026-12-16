package setup

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/BurntSushi/toml"

	"github.com/wmetcalf/blastbox/agent/internal/config"
)

func noNsjail() string { return "" }

func decode(t *testing.T, text string) *config.Config {
	t.Helper()
	var c config.Config
	md, err := toml.Decode(text, &c)
	if err != nil {
		t.Fatalf("generated config does not parse: %v\n%s", err, text)
	}
	if un := md.Undecoded(); len(un) > 0 {
		t.Fatalf("generated config has unknown keys %v", un)
	}
	return &c
}

func TestRenderDarwinDefaults(t *testing.T) {
	text, err := Render(InitOptions{GOOS: "darwin", Home: "/Users/w", Ingress: "https://ingress.example:8443"})
	if err != nil {
		t.Fatal(err)
	}
	c := decode(t, text)
	dir := "/Users/w/.config/blastbox-agent"
	if c.Ingress != "https://ingress.example:8443" || c.CAFile != dir+"/ca.crt" || c.CertFile != dir+"/node.crt" ||
		c.KeyFile != dir+"/node.key" || c.StateDir != "/Users/w/.local/state/blastbox-agent" {
		t.Fatalf("unexpected paths: %+v", c)
	}
	if c.Claim {
		t.Fatal("a new config must start in shadow mode (claim = false)")
	}
	if len(c.Engines) != 1 || c.Engines[0].Sandbox != "seatbelt" || c.Nsjail != nil {
		t.Fatalf("darwin wants one seatbelt engine and no [nsjail]: %+v %+v", c.Engines, c.Nsjail)
	}
	for _, want := range []string{"node_ca_file", "ingress_unreachable_after_s", "min_sandbox", "ro_paths",
		"selftest_argv", "param_keys", "max_rss_mib", "[sound]", "REQUIRED"} {
		if !strings.Contains(text, want) {
			t.Errorf("generated config does not document %q", want)
		}
	}
}

func TestRenderLinuxPinsNsjail(t *testing.T) {
	d := t.TempDir()
	nsjail := filepath.Join(d, "nsjail")
	if err := os.WriteFile(nsjail, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("#!/bin/sh\n"))
	text, err := Render(InitOptions{GOOS: "linux", Home: "/home/w", Nsjail: nsjail})
	if err != nil {
		t.Fatal(err)
	}
	c := decode(t, text)
	if c.Nsjail == nil || c.Nsjail.Path != nsjail || c.Nsjail.SHA256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("nsjail not pinned: %+v", c.Nsjail)
	}
	if c.Nsjail.AllowMissingAppArmor || c.Nsjail.AppArmorProfile != "blastbox-sandbox" || c.Nsjail.SeccompPolicy == "" {
		t.Fatalf("nsjail layers must stay on by default: %+v", c.Nsjail)
	}
	if c.Engines[0].Sandbox != "nsjail" {
		t.Fatalf("linux engine sandbox = %q", c.Engines[0].Sandbox)
	}
}

func TestRenderLinuxWithoutNsjailStaysFailClosed(t *testing.T) {
	text, err := Render(InitOptions{GOOS: "linux", Home: "/home/w", findNsjail: noNsjail})
	if err != nil {
		t.Fatal(err)
	}
	c := decode(t, text)
	if c.Engines[0].Sandbox != "nsjail" || c.Nsjail == nil || c.Nsjail.SHA256 != "" {
		t.Fatalf("an undetected nsjail must leave the pin empty, never weaken the sandbox: %+v", c.Nsjail)
	}
	if !strings.Contains(text, "nsjail was not found") {
		t.Fatal("config should say nsjail was not found")
	}
}

func TestRenderRootDefaults(t *testing.T) {
	text, err := Render(InitOptions{GOOS: "linux", Root: true, Home: "/root", findNsjail: noNsjail})
	if err != nil {
		t.Fatal(err)
	}
	c := decode(t, text)
	if c.KeyFile != "/etc/blastbox-agent/node.key" || c.StateDir != "/var/lib/blastbox-agent" {
		t.Fatalf("root defaults: %+v", c)
	}
}

func TestRenderRejectsBadInput(t *testing.T) {
	for name, o := range map[string]InitOptions{
		"http ingress":      {GOOS: "linux", Home: "/h", Ingress: "http://x"},
		"ingress path":      {GOOS: "linux", Home: "/h", Ingress: "https://x/y"},
		"relative dir":      {GOOS: "linux", Home: "/h", Dir: "rel"},
		"control char":      {GOOS: "linux", Home: "/h", Dir: "/a\nb"},
		"unsupported os":    {GOOS: "windows", Home: "/h"},
		"missing nsjail":    {GOOS: "linux", Home: "/h", Nsjail: "/nonexistent/nsjail"},
		"relative nsjail":   {GOOS: "linux", Home: "/h", Nsjail: "nsjail"},
		"no home, no dir":   {GOOS: "darwin"},
		"relative statedir": {GOOS: "linux", Home: "/h", StateDir: "s"},
	} {
		if _, err := Render(o); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestRenderQuotesPaths(t *testing.T) {
	text, err := Render(InitOptions{GOOS: "darwin", Dir: `/Users/w/Application Support/a"b\c`, StateDir: "/s"})
	if err != nil {
		t.Fatal(err)
	}
	if c := decode(t, text); c.KeyFile != `/Users/w/Application Support/a"b\c/node.key` {
		t.Fatalf("key_file = %q", c.KeyFile)
	}
}

func TestInitWritesAndRefusesOverwrite(t *testing.T) {
	d := filepath.Join(t.TempDir(), "id")
	o := InitOptions{GOOS: runtime.GOOS, Dir: d, StateDir: filepath.Join(d, "state"), findNsjail: noNsjail}
	var out strings.Builder
	if err := Init(o, &out); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(d, "agent.toml")
	first, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(d); st.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode %v, want 0700", st.Mode().Perm())
	}
	if st, _ := os.Stat(p); st.Mode().Perm()&0o022 != 0 {
		t.Fatalf("config mode %v is group/other writable", st.Mode().Perm())
	}
	if !strings.Contains(out.String(), p) {
		t.Fatalf("output should name the config: %s", out.String())
	}
	o.Ingress = "https://other.example"
	if err := Init(o, &out); err == nil || !strings.Contains(err.Error(), "--force") {
		t.Fatalf("second init must refuse and mention --force, got %v", err)
	}
	if again, _ := os.ReadFile(p); string(again) != string(first) {
		t.Fatal("refused init changed the file")
	}
	o.Force = true
	if err := Init(o, &out); err != nil {
		t.Fatal(err)
	}
	if again, _ := os.ReadFile(p); !strings.Contains(string(again), "https://other.example") {
		t.Fatal("--force did not rewrite the config")
	}
}

func TestInitRefusesSymlinkTarget(t *testing.T) {
	d := t.TempDir()
	victim := filepath.Join(d, "victim")
	os.WriteFile(victim, []byte("keep"), 0o644)
	p := filepath.Join(d, "agent.toml")
	if err := os.Symlink(victim, p); err != nil {
		t.Fatal(err)
	}
	o := InitOptions{GOOS: runtime.GOOS, Dir: d, StateDir: "/s", findNsjail: noNsjail, Force: true}
	if err := Init(o, &strings.Builder{}); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(victim); string(b) != "keep" {
		t.Fatal("init --force wrote through a symlink")
	}
}

func TestInitWithNodeIDEnrols(t *testing.T) {
	d := filepath.Join(t.TempDir(), "id")
	o := InitOptions{GOOS: runtime.GOOS, Dir: d, StateDir: "/s", findNsjail: noNsjail, NodeID: "mac-1"}
	var out strings.Builder
	if err := Init(o, &out); err != nil {
		t.Fatal(err)
	}
	key, err := os.ReadFile(filepath.Join(d, "node.key"))
	if err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(filepath.Join(d, "node.key")); st.Mode().Perm() != 0o600 {
		t.Fatalf("key mode %v", st.Mode().Perm())
	}
	if _, err := os.Stat(filepath.Join(d, "node.csr")); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "PRIVATE KEY") {
		t.Fatal("init printed key material")
	}
	// A second init never replaces an identity, even with --force.
	o.Force = true
	if err := Init(o, &out); err != nil {
		t.Fatal(err)
	}
	if again, _ := os.ReadFile(filepath.Join(d, "node.key")); string(again) != string(key) {
		t.Fatal("init --force replaced node.key")
	}
}

func TestInitBadNodeIDWritesNothing(t *testing.T) {
	d := filepath.Join(t.TempDir(), "id")
	o := InitOptions{GOOS: runtime.GOOS, Dir: d, StateDir: "/s", findNsjail: noNsjail, NodeID: "Bad ID"}
	if err := Init(o, &strings.Builder{}); err == nil {
		t.Fatal("expected an error")
	}
	if _, err := os.Stat(filepath.Join(d, "agent.toml")); err == nil {
		t.Fatal("config written despite a failed enrol")
	}
}

// The generated file, once the identity files exist, is accepted by the real loader.
func TestInitOutputLoads(t *testing.T) {
	d := t.TempDir()
	nsjail := filepath.Join(d, "nsjail")
	seccomp := filepath.Join(d, "seccomp.policy")
	for _, f := range []string{nsjail, seccomp, filepath.Join(d, "ca.crt"), filepath.Join(d, "node.crt")} {
		if err := os.WriteFile(f, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(d, "node.key"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	o := InitOptions{GOOS: runtime.GOOS, Dir: d, StateDir: filepath.Join(d, "state"), Nsjail: nsjail,
		Seccomp: seccomp, Ingress: "https://ingress.example:8443"}
	if err := Init(o, &strings.Builder{}); err != nil {
		t.Fatal(err)
	}
	if _, err := config.Load(filepath.Join(d, "agent.toml")); err != nil {
		t.Fatalf("config.Load refuses the generated config: %v", err)
	}
}

// --config must not name one of the identity files: init --force would replace it with TOML.
func TestInitRefusesConfigPathOnIdentityFile(t *testing.T) {
	d := filepath.Join(t.TempDir(), "id")
	o := InitOptions{GOOS: runtime.GOOS, Dir: d, StateDir: "/s", findNsjail: noNsjail, NodeID: "mac-1"}
	if err := Init(o, &strings.Builder{}); err != nil {
		t.Fatal(err)
	}
	key, _ := os.ReadFile(filepath.Join(d, "node.key"))
	for _, name := range []string{"node.key", "node.csr", "node.crt", "ca.crt", "node-ca.crt", "x/../node.key"} {
		o.ConfigPath, o.Force = filepath.Join(d, name), true
		if name == "x/../node.key" {
			o.ConfigPath = d + "/x/../node.key"
		}
		if err := Init(o, &strings.Builder{}); err == nil || !strings.Contains(err.Error(), "identity") {
			t.Errorf("--config %s: want a refusal, got %v", name, err)
		}
		if _, err := Render(o); err == nil {
			t.Errorf("--config %s: Render should refuse too", name)
		}
	}
	alias := filepath.Join(filepath.Dir(d), "alias")
	if err := os.Symlink(d, alias); err != nil {
		t.Fatal(err)
	}
	o.ConfigPath = filepath.Join(alias, "node.key")
	if err := Init(o, &strings.Builder{}); err == nil {
		t.Error("--config reaching node.key through a symlinked directory: want a refusal")
	}
	if again, _ := os.ReadFile(filepath.Join(d, "node.key")); len(key) == 0 || string(again) != string(key) {
		t.Fatal("node.key was replaced")
	}
}

// The next steps name the commands as they exist: doctor, probe, install-service.
func TestInitNextSteps(t *testing.T) {
	for _, tc := range []struct {
		goos  string
		root  bool
		scope bool
	}{{"linux", false, false}, {"linux", true, true}, {"darwin", false, false}, {"darwin", true, false}} {
		d := filepath.Join(t.TempDir(), "id")
		p := filepath.Join(d, "agent.toml")
		var out strings.Builder
		o := InitOptions{GOOS: tc.goos, Root: tc.root, Dir: d, StateDir: filepath.Join(d, "state"), findNsjail: noNsjail}
		if err := Init(o, &out); err != nil {
			t.Fatal(err)
		}
		doctor := strings.Index(out.String(), "blastbox-agent doctor --config "+p)
		probe := strings.Index(out.String(), "blastbox-agent probe --config "+p)
		svc := strings.Index(out.String(), "blastbox-agent install-service --config "+p+" --install")
		if doctor < 0 || probe < doctor || svc < probe {
			t.Fatalf("%+v: next steps should be doctor, probe, install-service:\n%s", tc, out.String())
		}
		if got := strings.Contains(out.String(), "--install --scope system"); got != tc.scope {
			t.Fatalf("%+v: --scope system = %v:\n%s", tc, got, out.String())
		}
	}
}

func TestRenderWithASeparateIngressCA(t *testing.T) {
	text, err := Render(InitOptions{GOOS: "darwin", Home: "/Users/w", Ingress: "https://i.example",
		CAFile: "/etc/ingress-ca.crt", Joined: true})
	if err != nil {
		t.Fatal(err)
	}
	c := decode(t, text)
	dir := "/Users/w/.config/blastbox-agent"
	if c.CAFile != "/etc/ingress-ca.crt" || c.NodeCAFile != dir+"/node-ca.crt" {
		t.Fatalf("ca_file %q node_ca_file %v", c.CAFile, c.NodeCAFile)
	}
}
