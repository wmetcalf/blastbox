package setup

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const (
	// DefaultLaunchdLabel is the label the pull agent runs under on macOS.
	DefaultLaunchdLabel = "io.blastbox.pull-agent"
	// DefaultSystemdName is the systemd unit name (without .service).
	DefaultSystemdName = "blastbox-agent"

	// serviceMarker is in every file install-service writes; uninstall-service removes only
	// files that carry it.
	serviceMarker = "written by blastbox-agent install-service"
	// stopTimeoutS is how long the service manager waits after SIGTERM before SIGKILL. The
	// agent stops claiming at SIGTERM and drains: up to the longest deadline of a job in flight
	// (the ingress caps a deadline at 3600 s) plus two 30 s graces. An idle agent exits at once.
	stopTimeoutS = 3720
)

var (
	labelRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`)
	userRE  = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
)

// ServiceOptions are the inputs of install-service and uninstall-service.
type ServiceOptions struct {
	GOOS string // "darwin" (launchd) or "linux" (systemd)
	Home string
	UID  int

	Scope  string // "user" (default) or "system" (linux only; needs root to install)
	Label  string // launchd label / systemd unit name; "" = the default
	Bin    string // absolute path of blastbox-agent
	Config string // absolute path of agent.toml
	RunAs  string // system scope: User= of the unit ("" = root)
	Force  bool   // replace an installed service

	// XDGConfigHome is $XDG_CONFIG_HOME ("" = Home/.config), for systemd user units.
	XDGConfigHome string
	// Run executes a service-manager command and returns its combined output. nil = os/exec.
	Run func(name string, args ...string) ([]byte, error)

	sysRoot string              // test seam: prefix of /etc/systemd/system
	sleep   func(time.Duration) // test seam; nil = time.Sleep
}

// ServiceUnit is a rendered service definition.
type ServiceUnit struct {
	Path string // where it is installed
	Text string
	Name string // launchd label or systemd unit (with .service)

	start [][]string // commands that load and start it
	stop  [][]string // commands that stop and unload it (failures tolerated)
	after [][]string // commands after the file is removed
}

func (o ServiceOptions) run(argv []string) error {
	run := o.Run
	if run == nil {
		run = func(name string, args ...string) ([]byte, error) {
			return exec.Command(name, args...).CombinedOutput()
		}
	}
	if out, err := run(argv[0], argv[1:]...); err != nil {
		return fmt.Errorf("%s: %w: %s", strings.Join(argv, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// systemdQuote renders s as one double-quoted argument of an Exec line: no specifier (%) or
// variable ($) expansion, no word splitting.
func systemdQuote(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, `%`, `%%`, `$`, `$$`).Replace(s) + `"`
}

// systemdQuoteExec is systemdQuote for the program path, the first word of an Exec line.
// systemd expands specifiers there but not variables, so a literal $ must stay single.
func systemdQuoteExec(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, `%`, `%%`).Replace(s) + `"`
}

func xmlText(s string) string {
	var b bytes.Buffer
	xml.EscapeText(&b, []byte(s))
	return b.String()
}

// RenderService returns the launchd plist or systemd unit for o. It writes and runs nothing.
func RenderService(o ServiceOptions) (*ServiceUnit, error) {
	if o.Scope == "" {
		o.Scope = "user"
	}
	if o.Scope != "user" && o.Scope != "system" {
		return nil, fmt.Errorf(`--scope must be "user" or "system", got %q`, o.Scope)
	}
	for name, p := range map[string]string{"--bin": o.Bin, "--config": o.Config} {
		if err := absPath(name, p); err != nil {
			return nil, err
		}
		if err := noControl(name, p); err != nil {
			return nil, err
		}
	}
	if o.Label != "" && !labelRE.MatchString(o.Label) {
		return nil, fmt.Errorf("--label %q must match %s", o.Label, labelRE)
	}
	if o.RunAs != "" {
		if o.Scope != "system" {
			return nil, errors.New("--run-as only applies to --scope system; a user service runs as you")
		}
		if !userRE.MatchString(o.RunAs) {
			return nil, fmt.Errorf("--run-as %q is not a valid user name", o.RunAs)
		}
	}
	if o.Scope == "user" && !filepath.IsAbs(o.Home) && !(o.GOOS == "linux" && filepath.IsAbs(o.XDGConfigHome)) {
		return nil, errors.New("cannot find the home directory")
	}
	switch o.GOOS {
	case "darwin":
		return renderLaunchd(o)
	case "linux":
		return renderSystemd(o)
	}
	return nil, fmt.Errorf("install-service supports darwin (launchd) and linux (systemd), not %s", o.GOOS)
}

func renderLaunchd(o ServiceOptions) (*ServiceUnit, error) {
	if o.Scope != "user" {
		// A LaunchDaemon runs outside the per-user domain the macOS sandboxes are verified in.
		return nil, errors.New("on macOS the agent runs as a per-user launchd agent (gui/<uid>); --scope system is not supported")
	}
	label := o.Label
	if label == "" {
		label = DefaultLaunchdLabel
	}
	path := filepath.Join(o.Home, "Library", "LaunchAgents", label+".plist")
	log := filepath.Join(o.Home, "Library", "Logs", label+".log")
	if err := noControl("home directory", o.Home); err != nil {
		return nil, err
	}
	domain := fmt.Sprintf("gui/%d", o.UID)
	text := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<!-- %[1]s. A per-user launchd agent (%[2]s): not a LaunchDaemon. -->
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>%[3]s</string>
  <key>ProgramArguments</key>
  <array>
    <string>%[4]s</string>
    <string>run</string>
    <string>--config</string>
    <string>%[5]s</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>ThrottleInterval</key>
  <integer>10</integer>
  <key>ExitTimeOut</key>
  <integer>%[6]d</integer>
  <key>ProcessType</key>
  <string>Interactive</string>
  <key>StandardOutPath</key>
  <string>%[7]s</string>
  <key>StandardErrorPath</key>
  <string>%[7]s</string>
</dict>
</plist>
`, serviceMarker, domain, xmlText(label), xmlText(o.Bin), xmlText(o.Config), stopTimeoutS, xmlText(log))
	return &ServiceUnit{Path: path, Text: text, Name: label,
		start: [][]string{{"launchctl", "bootstrap", domain, path}},
		stop:  [][]string{{"launchctl", "bootout", domain + "/" + label}},
	}, nil
}

func renderSystemd(o ServiceOptions) (*ServiceUnit, error) {
	name := o.Label
	if name == "" {
		name = DefaultSystemdName
	}
	unit := name + ".service"
	ctl := []string{"systemctl"}
	var path, deps, user, wanted string
	if o.Scope == "user" {
		cfg := o.XDGConfigHome
		if !filepath.IsAbs(cfg) {
			cfg = filepath.Join(o.Home, ".config")
		}
		path = filepath.Join(cfg, "systemd", "user", unit)
		ctl = append(ctl, "--user")
		wanted = "default.target"
	} else {
		path = filepath.Join(o.sysRoot, "/etc/systemd/system", unit)
		deps = "After=network-online.target\nWants=network-online.target\n"
		if o.RunAs != "" {
			user = "User=" + o.RunAs + "\n"
		}
		wanted = "multi-user.target"
	}
	// No sandboxing directives: nsjail needs namespaces and mounts that systemd hardening
	// (PrivateUsers, ProtectSystem, ...) would take away. Confinement is per run, by the agent.
	text := fmt.Sprintf(`# %[1]s.
[Unit]
Description=blastbox pull agent
%[2]s
[Service]
Type=simple
ExecStart=%[3]s run --config %[4]s
%[5]sRestart=always
RestartSec=5
# SIGTERM goes to the agent only: it stops claiming and lets running jobs finish.
KillMode=mixed
TimeoutStopSec=%[6]d

[Install]
WantedBy=%[7]s
`, serviceMarker, deps, systemdQuoteExec(o.Bin), systemdQuote(o.Config), user, stopTimeoutS, wanted)
	with := func(args ...string) []string { return append(append([]string{}, ctl...), args...) }
	return &ServiceUnit{Path: path, Text: text, Name: unit,
		start: [][]string{with("daemon-reload"), with("enable", unit), with("restart", unit)},
		stop:  [][]string{with("disable", "--now", unit)},
		after: [][]string{with("daemon-reload")},
	}, nil
}

// waitUnloaded waits (up to 10 s) until launchd no longer knows the job: bootout returns before
// the job is gone, and a bootstrap in that window fails.
func (o ServiceOptions) waitUnloaded(u *ServiceUnit) {
	sleep := o.sleep
	if sleep == nil {
		sleep = time.Sleep
	}
	target := u.stop[0][len(u.stop[0])-1]
	for i := 0; i < 50; i++ {
		if o.run([]string{"launchctl", "print", target}) != nil {
			return
		}
		sleep(200 * time.Millisecond)
	}
}

func needRoot(o ServiceOptions) error {
	if o.Scope == "system" && o.UID != 0 {
		return errors.New("a system unit needs root: re-run with sudo, or use --scope user")
	}
	return nil
}

// InstallService writes the service definition and loads it. An installed service is replaced
// only with Force.
func InstallService(o ServiceOptions, w io.Writer) error {
	u, err := RenderService(o)
	if err != nil {
		return err
	}
	if err := needRoot(o); err != nil {
		return err
	}
	_, lerr := os.Lstat(u.Path)
	exists := lerr == nil
	if exists && !o.Force {
		return fmt.Errorf("%s already exists; pass --force to replace it", u.Path)
	}
	if err := os.MkdirAll(filepath.Dir(u.Path), 0o755); err != nil {
		return err
	}
	if o.GOOS == "darwin" {
		// launchd does not create the log's directory.
		if err := os.MkdirAll(filepath.Join(o.Home, "Library", "Logs"), 0o755); err != nil {
			return err
		}
		if exists {
			// launchd keeps the old definition until the job is booted out.
			if err := o.run(u.stop[0]); err != nil {
				fmt.Fprintf(w, "note: %v (continuing: it may not have been loaded)\n", err)
			}
			o.waitUnloaded(u)
		}
	}
	if err := writeFile(u.Path, []byte(u.Text), 0o644, o.Force); err != nil {
		return err
	}
	fmt.Fprintf(w, "wrote %s\n", u.Path)
	for _, c := range u.start {
		if err := o.run(c); err != nil {
			return err
		}
	}
	fmt.Fprintf(w, "started %s\n", u.Name)
	if o.GOOS == "linux" && o.Scope == "user" {
		fmt.Fprintln(w, "note: a user service stops at logout unless lingering is on: loginctl enable-linger")
	}
	return nil
}

// UninstallService stops the service and removes its definition. It removes only a file that
// install-service wrote.
func UninstallService(o ServiceOptions, w io.Writer) error {
	o.Bin, o.Config = "/unused", "/unused" // not needed to find the unit
	u, err := RenderService(o)
	if err != nil {
		return err
	}
	blob, err := os.ReadFile(u.Path)
	if errors.Is(err, os.ErrNotExist) {
		fmt.Fprintf(w, "%s is not installed (%s does not exist)\n", u.Name, u.Path)
		return nil
	}
	if err != nil {
		return err
	}
	if !bytes.Contains(blob, []byte(serviceMarker)) {
		return fmt.Errorf("%s was not written by install-service; not removing it", u.Path)
	}
	if err := needRoot(o); err != nil {
		return err
	}
	for _, c := range u.stop {
		if err := o.run(c); err != nil {
			fmt.Fprintf(w, "note: %v (continuing: it may not have been loaded)\n", err)
		}
	}
	if err := os.Remove(u.Path); err != nil {
		return err
	}
	for _, c := range u.after {
		if err := o.run(c); err != nil {
			fmt.Fprintf(w, "note: %v\n", err)
		}
	}
	fmt.Fprintf(w, "removed %s\n", u.Path)
	return nil
}

// Commands lists what --install would run, for the dry-run output.
func (u *ServiceUnit) Commands() []string {
	out := make([]string, len(u.start))
	for i, c := range u.start {
		out[i] = strings.Join(c, " ")
	}
	return out
}
