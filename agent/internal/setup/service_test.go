package setup

import (
	"encoding/xml"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type fakeRun struct {
	calls []string
	fail  map[string]error // by first two words
}

func (f *fakeRun) run(name string, args ...string) ([]byte, error) {
	line := name + " " + strings.Join(args, " ")
	f.calls = append(f.calls, line)
	for k, err := range f.fail {
		if strings.HasPrefix(line, k) {
			return []byte("boom"), err
		}
	}
	return nil, nil
}

func svc(t *testing.T, goos string, fr *fakeRun) ServiceOptions {
	t.Helper()
	home := t.TempDir()
	return ServiceOptions{GOOS: goos, Home: home, UID: 501, Bin: "/opt/bb/current/blastbox-agent",
		Config: "/etc/bb/agent.toml", Run: fr.run, sysRoot: filepath.Join(home, "sysroot")}
}

// plistStrings returns the <string> values of a plist, proving it is well-formed XML.
func plistStrings(t *testing.T, text string) []string {
	t.Helper()
	var out []string
	d := xml.NewDecoder(strings.NewReader(text))
	for {
		tok, err := d.Token()
		if err == io.EOF {
			return out
		}
		if err != nil {
			t.Fatalf("plist is not well-formed: %v\n%s", err, text)
		}
		if se, ok := tok.(xml.StartElement); ok && se.Name.Local == "string" {
			var s string
			if err := d.DecodeElement(&s, &se); err != nil {
				t.Fatal(err)
			}
			out = append(out, s)
		}
	}
}

func TestRenderLaunchdPlist(t *testing.T) {
	o := svc(t, "darwin", &fakeRun{})
	o.Bin, o.Config = "/Users/w/a b/blastbox-agent", "/Users/w/x&<y>/agent.toml"
	u, err := RenderService(o)
	if err != nil {
		t.Fatal(err)
	}
	if u.Path != filepath.Join(o.Home, "Library/LaunchAgents/io.blastbox.pull-agent.plist") {
		t.Fatalf("path = %s", u.Path)
	}
	got := strings.Join(plistStrings(t, u.Text), "|")
	for _, want := range []string{"io.blastbox.pull-agent", o.Bin + "|run|--config|" + o.Config,
		filepath.Join(o.Home, "Library/Logs/io.blastbox.pull-agent.log")} {
		if !strings.Contains(got, want) {
			t.Errorf("plist lacks %q in %q", want, got)
		}
	}
	for _, want := range []string{"<key>RunAtLoad</key>", "<key>KeepAlive</key>"} {
		if !strings.Contains(u.Text, want) {
			t.Errorf("plist lacks %s", want)
		}
	}
}

func TestRenderSystemdUserUnit(t *testing.T) {
	o := svc(t, "linux", &fakeRun{})
	o.Bin, o.Config = "/home/w/a b/5%/$b/blastbox-agent", `/home/w/50%/$x/agent.toml`
	u, err := RenderService(o)
	if err != nil {
		t.Fatal(err)
	}
	if u.Path != filepath.Join(o.Home, ".config/systemd/user/blastbox-agent.service") {
		t.Fatalf("path = %s", u.Path)
	}
	for _, want := range []string{
		`ExecStart="/home/w/a b/5%%/$b/blastbox-agent" run --config "/home/w/50%%/$$x/agent.toml"`,
		"Restart=always", "KillMode=mixed", "WantedBy=default.target"} {
		if !strings.Contains(u.Text, want) {
			t.Errorf("unit lacks %q:\n%s", want, u.Text)
		}
	}
	if strings.Contains(u.Text, "User=") {
		t.Error("a user unit must not set User=")
	}
}

func TestRenderSystemdSystemUnit(t *testing.T) {
	o := svc(t, "linux", &fakeRun{})
	o.Scope, o.RunAs = "system", "blastbox"
	u, err := RenderService(o)
	if err != nil {
		t.Fatal(err)
	}
	if u.Path != filepath.Join(o.sysRoot, "etc/systemd/system/blastbox-agent.service") {
		t.Fatalf("path = %s", u.Path)
	}
	for _, want := range []string{"User=blastbox", "WantedBy=multi-user.target", "After=network-online.target"} {
		if !strings.Contains(u.Text, want) {
			t.Errorf("unit lacks %q", want)
		}
	}
}

func TestRenderServiceRejects(t *testing.T) {
	base := svc(t, "linux", &fakeRun{})
	mod := func(f func(*ServiceOptions)) ServiceOptions { o := base; f(&o); return o }
	for name, o := range map[string]ServiceOptions{
		"relative bin":      mod(func(o *ServiceOptions) { o.Bin = "blastbox-agent" }),
		"relative config":   mod(func(o *ServiceOptions) { o.Config = "agent.toml" }),
		"newline in config": mod(func(o *ServiceOptions) { o.Config = "/a\nExecStartPre=/bin/x" }),
		"bad label":         mod(func(o *ServiceOptions) { o.Label = "../x" }),
		"bad scope":         mod(func(o *ServiceOptions) { o.Scope = "global" }),
		"bad run-as":        mod(func(o *ServiceOptions) { o.Scope, o.RunAs = "system", "a b\nUser=root" }),
		"run-as user scope": mod(func(o *ServiceOptions) { o.RunAs = "w" }),
		"darwin system":     mod(func(o *ServiceOptions) { o.GOOS, o.Scope = "darwin", "system" }),
		"windows":           mod(func(o *ServiceOptions) { o.GOOS = "windows" }),
	} {
		if _, err := RenderService(o); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestInstallLaunchd(t *testing.T) {
	fr := &fakeRun{}
	o := svc(t, "darwin", fr)
	var out strings.Builder
	if err := InstallService(o, &out); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(o.Home, "Library/LaunchAgents/io.blastbox.pull-agent.plist")
	st, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o644 {
		t.Fatalf("plist mode %v", st.Mode().Perm())
	}
	if len(fr.calls) != 1 || fr.calls[0] != "launchctl bootstrap gui/501 "+p {
		t.Fatalf("calls = %q", fr.calls)
	}
	// Installed already: refuse without --force, and run nothing.
	fr.calls = nil
	if err := InstallService(o, &out); err == nil || !strings.Contains(err.Error(), "--force") {
		t.Fatalf("want a --force refusal, got %v", err)
	}
	if len(fr.calls) != 0 {
		t.Fatalf("refused install ran %q", fr.calls)
	}
	// --force: boot the old job out and wait until launchd has let go of it (bootout returns
	// before it has), then bootstrap the new definition.
	o.Force = true
	prints := 0
	o.Run = func(name string, args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "print" {
			if prints++; prints < 3 {
				return nil, nil // still loaded
			}
			return nil, errors.New("could not find service")
		}
		return fr.run(name, args...)
	}
	slept := 0
	o.sleep = func(time.Duration) { slept++ }
	if err := InstallService(o, &out); err != nil {
		t.Fatal(err)
	}
	want := []string{"launchctl bootout gui/501/io.blastbox.pull-agent", "launchctl bootstrap gui/501 " + p}
	if strings.Join(fr.calls, "\n") != strings.Join(want, "\n") || prints != 3 || slept != 2 {
		t.Fatalf("calls = %q prints = %d slept = %d", fr.calls, prints, slept)
	}
}

func TestInstallSystemdUser(t *testing.T) {
	fr := &fakeRun{}
	o := svc(t, "linux", fr)
	if err := InstallService(o, &strings.Builder{}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(o.Home, ".config/systemd/user/blastbox-agent.service")); err != nil {
		t.Fatal(err)
	}
	want := []string{"systemctl --user daemon-reload", "systemctl --user enable blastbox-agent.service",
		"systemctl --user restart blastbox-agent.service"}
	if strings.Join(fr.calls, "\n") != strings.Join(want, "\n") {
		t.Fatalf("calls = %q", fr.calls)
	}
}

func TestInstallSystemNeedsRoot(t *testing.T) {
	fr := &fakeRun{}
	o := svc(t, "linux", fr)
	o.Scope = "system"
	err := InstallService(o, &strings.Builder{})
	if err == nil || !strings.Contains(err.Error(), "root") {
		t.Fatalf("want a root refusal, got %v", err)
	}
	if _, serr := os.Stat(filepath.Join(o.sysRoot, "etc")); serr == nil || len(fr.calls) != 0 {
		t.Fatal("a refused system install wrote or ran something")
	}
	o.UID = 0
	if err := InstallService(o, &strings.Builder{}); err != nil {
		t.Fatal(err)
	}
	if len(fr.calls) != 3 || fr.calls[0] != "systemctl daemon-reload" {
		t.Fatalf("calls = %q", fr.calls)
	}
}

func TestInstallFailureIsReported(t *testing.T) {
	fr := &fakeRun{fail: map[string]error{"launchctl bootstrap": errors.New("exit status 5")}}
	o := svc(t, "darwin", fr)
	err := InstallService(o, &strings.Builder{})
	if err == nil || !strings.Contains(err.Error(), "launchctl bootstrap") || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("got %v", err)
	}
}

func TestUninstall(t *testing.T) {
	for _, goos := range []string{"darwin", "linux"} {
		fr := &fakeRun{fail: map[string]error{"launchctl bootout": errors.New("not loaded"),
			"systemctl --user disable": errors.New("not loaded")}}
		o := svc(t, goos, fr)
		var out strings.Builder
		if err := UninstallService(o, &out); err != nil || len(fr.calls) != 0 || !strings.Contains(out.String(), "not installed") {
			t.Fatalf("%s: uninstall with nothing installed: %v %q %s", goos, err, fr.calls, out.String())
		}
		u, _ := RenderService(o)
		o.Run = (&fakeRun{}).run
		if err := InstallService(o, &out); err != nil {
			t.Fatal(err)
		}
		o.Run = fr.run
		// A stop that fails (the service was not loaded) does not keep the file.
		if err := UninstallService(o, &out); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Lstat(u.Path); err == nil {
			t.Fatalf("%s: unit file still there", goos)
		}
		want := "launchctl bootout gui/501/io.blastbox.pull-agent"
		if goos == "linux" {
			want = "systemctl --user disable --now blastbox-agent.service\nsystemctl --user daemon-reload"
		}
		if strings.Join(fr.calls, "\n") != want {
			t.Fatalf("%s: calls = %q", goos, fr.calls)
		}
	}
}

func TestUninstallRefusesForeignFile(t *testing.T) {
	fr := &fakeRun{}
	o := svc(t, "linux", fr)
	u, _ := RenderService(o)
	os.MkdirAll(filepath.Dir(u.Path), 0o755)
	os.WriteFile(u.Path, []byte("[Service]\nExecStart=/usr/bin/other\n"), 0o644)
	if err := UninstallService(o, &strings.Builder{}); err == nil {
		t.Fatal("uninstall removed a unit that does not run blastbox-agent")
	}
	if _, err := os.Stat(u.Path); err != nil || len(fr.calls) != 0 {
		t.Fatal("foreign unit was touched")
	}
}

// The agent drains for up to the longest job deadline (the ingress caps it at 3600 s) plus two
// 30 s graces. The service manager must not SIGKILL it before that.
func TestStopTimeoutCoversTheDrain(t *testing.T) {
	if stopTimeoutS < 3600+30+30 {
		t.Fatalf("stopTimeoutS = %d does not cover a full drain", stopTimeoutS)
	}
	for _, goos := range []string{"darwin", "linux"} {
		u, err := RenderService(svc(t, goos, &fakeRun{}))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(u.Text, "3720") {
			t.Errorf("%s: the stop timeout is not in the service file:\n%s", goos, u.Text)
		}
	}
}
