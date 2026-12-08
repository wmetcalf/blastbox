// Package setup holds the agent's operator-facing setup commands. Nothing here changes how the
// agent authenticates or confines work: it writes files an operator would otherwise write by hand.
package setup

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/wmetcalf/blastbox/agent/internal/agent"
	"github.com/wmetcalf/blastbox/agent/internal/config"
)

// PlaceholderIngress is written when no --ingress is given. It parses, and resolves nowhere.
const PlaceholderIngress = "https://ingress.example:8443"

var (
	nsjailCandidates  = []string{"/usr/local/bin/nsjail", "/usr/bin/nsjail"}
	seccompCandidates = []string{"/etc/blastbox-agent/seccomp.policy", "/etc/blastbox/seccomp.policy"}
)

// InitOptions are the inputs of `blastbox-agent init`.
type InitOptions struct {
	GOOS string // "darwin" or "linux"
	Home string // the invoking user's home; unused when Dir and StateDir are set
	Root bool   // running as uid 0: system-wide default paths

	Dir        string // holds agent.toml, node.key, node.crt, ca.crt ("" = per-OS default)
	ConfigPath string // "" = Dir/agent.toml
	StateDir   string // "" = per-OS default
	Ingress    string // "" = PlaceholderIngress
	Nsjail     string // linux: nsjail binary ("" = detect)
	Seccomp    string // linux: seccomp policy ("" = detect)
	NodeID     string // non-empty: also create node.key + node.csr in Dir, unless node.key exists
	Force      bool   // replace an existing config (never an existing key)

	findNsjail func() string // test seam; nil = PATH, then nsjailCandidates
}

func detectNsjail() string {
	if p, err := exec.LookPath("nsjail"); err == nil {
		if abs, err := filepath.Abs(p); err == nil {
			return abs
		}
	}
	for _, p := range nsjailCandidates {
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() {
			return p
		}
	}
	return ""
}

func fileSHA256(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// tomlString renders s as a TOML basic string. Paths with control characters are refused
// rather than escaped: none belongs in a config path.
func tomlString(s string) (string, error) {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("%q contains a control character", s)
		}
	}
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`, nil
}

func absPath(name, p string) error {
	if !filepath.IsAbs(p) {
		return fmt.Errorf("%s must be an absolute path, got %q", name, p)
	}
	return nil
}

// resolve fills the per-OS defaults in.
func (o InitOptions) resolve() (InitOptions, error) {
	if o.GOOS != "darwin" && o.GOOS != "linux" {
		return o, fmt.Errorf("init supports darwin and linux, not %s", o.GOOS)
	}
	if (o.Dir == "" || o.StateDir == "") && !o.Root && !filepath.IsAbs(o.Home) {
		return o, errors.New("cannot find the home directory; pass --dir and --state-dir")
	}
	if o.Dir == "" {
		o.Dir = filepath.Join(o.Home, ".config", "blastbox-agent")
		if o.Root {
			o.Dir = "/etc/blastbox-agent"
		}
	}
	if o.StateDir == "" {
		o.StateDir = filepath.Join(o.Home, ".local", "state", "blastbox-agent")
		if o.Root {
			o.StateDir = "/var/lib/blastbox-agent"
		}
	}
	if o.ConfigPath == "" {
		o.ConfigPath = filepath.Join(o.Dir, "agent.toml")
	}
	if o.Ingress == "" {
		o.Ingress = PlaceholderIngress
	}
	for name, p := range map[string]string{"--dir": o.Dir, "--state-dir": o.StateDir, "--config": o.ConfigPath} {
		if err := absPath(name, p); err != nil {
			return o, err
		}
	}
	if err := config.CheckIngress(o.Ingress); err != nil {
		return o, err
	}
	return o, nil
}

// Render returns the commented agent.toml for o. It writes nothing.
func Render(o InitOptions) (string, error) {
	o, err := o.resolve()
	if err != nil {
		return "", err
	}
	q := map[string]string{}
	for k, v := range map[string]string{
		"ingress": o.Ingress, "state": o.StateDir, "config": o.ConfigPath,
		"ca": filepath.Join(o.Dir, "ca.crt"), "nodeca": filepath.Join(o.Dir, "node-ca.crt"),
		"cert": filepath.Join(o.Dir, "node.crt"), "key": filepath.Join(o.Dir, "node.key"),
	} {
		if q[k], err = tomlString(v); err != nil {
			return "", err
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, `# blastbox-agent configuration (%[1]s), written by 'blastbox-agent init'.
#
# Keys marked REQUIRED must be set; the agent refuses to start without them, and refuses any
# key it does not know. Optional keys are commented out and show their default.
# Check this file:  blastbox-agent probe --config %[2]s

# REQUIRED. The ingress, as a bare https://host[:port]: no path, query, fragment or userinfo.
ingress = %[3]s

# REQUIRED. PEM CA that verifies the ingress TLS certificate. It is the only TLS root the agent
# trusts (no system roots, no proxy). Unless node_ca_file is set it also verifies node.crt.
ca_file = %[4]s

# Optional. PEM CA the node certificate must chain to, when the node PKI is a different CA from
# the one that signed the ingress certificate. Absent = ca_file. A blank value is refused.
# node_ca_file = %[5]s

# REQUIRED. This node's certificate, signed by the CA host from node.csr. It names the node and
# carries its grants (the engines it may serve). It is short-lived (7 days by default); the
# agent asks for its renewal itself.
cert_file = %[6]s

# REQUIRED. This node's private key, created on this machine by 'blastbox-agent enrol' (or
# 'init --node-id'). It never leaves the node. It must be a regular file owned by the user the
# agent runs as, with no group/other access (mode 0600).
key_file = %[7]s

# REQUIRED. Absolute path of a directory the agent owns: job scratch space and its lock.
state_dir = %[8]s

# false = shadow mode: session, heartbeat and probes only; no work is claimed.
# Set it to true once 'blastbox-agent probe' reports every engine OK.
claim = false

# Optional. Seconds without a successful ingress round trip before the agent logs an ERROR
# naming the likely cause. Minimum 15.
# ingress_unreachable_after_s = 90

`, o.GOOS, o.ConfigPath, q["ingress"], q["ca"], q["nodeca"], q["cert"], q["key"], q["state"])

	sandbox := "seatbelt"
	if o.GOOS == "linux" {
		sandbox = "nsjail"
	}
	fmt.Fprintf(&b, `# REQUIRED: at least one [[engine]]. Repeat the table for each engine this node serves; an
# engine the node certificate does not grant gets no work. EDIT the example below.
[[engine]]
# REQUIRED. Engine name as the control plane knows it: lowercase letters, digits, '.', '_', '-'.
name = "example"
# REQUIRED. Command to run; argv[0] must be absolute. Placeholders: {input} (the sample),
# {out} (output directory), {scratch} (writable scratch directory).
argv = ["/path/to/engine", "{input}", "{out}"]
# REQUIRED. "dir": the engine writes metadata.json and artifacts into {out} (argv must contain
# {out}). "stdout-envelope": the engine prints the envelope JSON on stdout.
output = "dir"
# REQUIRED. Confinement for every run: "seatbelt" (macOS) or "nsjail" (Linux). Runs get no
# network. "none" is refused unless min_sandbox is also lowered to "none".
sandbox = %q
# Optional. Weakest sandbox this engine accepts; the agent refuses a config below it.
# min_sandbox = "seatbelt"
# Optional. Extra absolute paths the engine may read (its install directory, models).
# ro_paths = ["/path/to"]
# Optional. Concurrent runs of this engine, 1..16.
# slots = 1
# Optional. Per-run limits, in MiB.
# max_rss_mib = 2048
# max_disk_mib = 1024
# Optional. A known-positive self-test run under the sandbox; it must exit 0.
# selftest_argv = ["/path/to/engine", "--selftest"]
# Optional. Replaces the built-in confinement probe; see agent/README.md for its contract.
# probe_argv = []
# Optional. Hardware the engine needs: "ane", "gpu".
# accelerators = []
# Optional. Job params are forwarded as environment variables. param_keys is an allowlist
# (unset = any key that is not reserved; set, even empty = only these);
# reserved_param_keys are never taken from a job. Keys match ^[A-Z][A-Z0-9_]{0,63}$.
# env_params = true
# param_keys = []
# reserved_param_keys = []
`, sandbox)

	if o.GOOS == "linux" {
		if err := renderNsjail(&b, o); err != nil {
			return "", err
		}
	}
	b.WriteString(`
# Optional. "modem" plays a dial-up handshake on the first successful session. Default off.
# [sound]
# on_connect = "modem"
`)
	return b.String(), nil
}

func renderNsjail(b *strings.Builder, o InitOptions) error {
	path, sum, note := o.Nsjail, "", ""
	if path != "" {
		if err := absPath("--nsjail", path); err != nil {
			return err
		}
	} else {
		find := o.findNsjail
		if find == nil {
			find = detectNsjail
		}
		path = find()
	}
	if path != "" {
		s, err := fileSHA256(path)
		if err != nil {
			return fmt.Errorf("nsjail: %w", err)
		}
		sum = s
	} else {
		path = nsjailCandidates[0]
		note = "# nsjail was not found on this host. Install it, then set path and sha256\n" +
			"# (sha256sum <path>). The agent refuses to start without the pin.\n"
	}
	seccomp, snote := o.Seccomp, ""
	if seccomp != "" {
		if err := absPath("--seccomp-policy", seccomp); err != nil {
			return err
		}
	} else {
		for _, c := range seccompCandidates {
			if st, err := os.Stat(c); err == nil && st.Mode().IsRegular() {
				seccomp = c
				break
			}
		}
		if seccomp == "" {
			seccomp = seccompCandidates[0]
			snote = "# NOT FOUND on this host: install deploy/seccomp/blastbox.seccomp.policy from the\n" +
				"# blastbox repository at this path.\n"
		}
	}
	qp, err := tomlString(path)
	if err != nil {
		return err
	}
	qs, err := tomlString(seccomp)
	if err != nil {
		return err
	}
	fmt.Fprintf(b, `
# REQUIRED for sandbox = "nsjail". The agent runs only this exact nsjail binary, with both
# confinement layers below; a host missing one is refused.
[nsjail]
%[1]s# REQUIRED. Absolute path of nsjail and the lowercase hex sha256 of that file.
path = %[2]s
sha256 = %[3]q
# REQUIRED. Absolute path of the seccomp (Kafel) policy.
%[4]sseccomp_policy = %[5]s
# REQUIRED. AppArmor profile attached to every run. It must be loaded on this host
# (deploy/apparmor/blastbox-sandbox; apparmor_parser -r -W). The agent proves it attaches.
apparmor_profile = "blastbox-sandbox"
# Optional. true accepts a host with no AppArmor profile; that layer is then recorded absent.
# allow_missing_apparmor = false
`, note, qp, sum, snote, qs)
	return nil
}

// Init writes the config (and, with NodeID, the node key and CSR) and prints what is left to do.
// It never replaces a private key, and replaces a config only with Force.
func Init(o InitOptions, w io.Writer) error {
	text, err := Render(o)
	if err != nil {
		return err
	}
	o, _ = o.resolve()
	if _, err := os.Lstat(o.ConfigPath); err == nil && !o.Force {
		return fmt.Errorf("%s already exists; pass --force to replace it", o.ConfigPath)
	}
	keyPath := filepath.Join(o.Dir, "node.key")
	enrolled := false
	if o.NodeID != "" {
		if _, err := os.Lstat(keyPath); err == nil {
			fmt.Fprintf(w, "%s already exists; keeping this node's identity\n", keyPath)
		} else {
			if err := agent.Enrol(o.NodeID, o.Dir, w); err != nil {
				return err
			}
			enrolled = true
		}
	}
	if err := os.MkdirAll(o.Dir, 0o700); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(o.ConfigPath), 0o700); err != nil {
		return err
	}
	if err := writeFile(o.ConfigPath, []byte(text), 0o644, o.Force); err != nil {
		return err
	}
	fmt.Fprintf(w, "wrote %s\n", o.ConfigPath)
	fmt.Fprintln(w, "next:")
	n := 1
	step := func(format string, a ...any) {
		fmt.Fprintf(w, "  %d. %s\n", n, fmt.Sprintf(format, a...))
		n++
	}
	if !enrolled {
		if _, err := os.Lstat(keyPath); err != nil {
			step("create this node's key and CSR: blastbox-agent enrol --node-id <ID> --dir %s", o.Dir)
		}
	}
	step("have the CA host sign node.csr; put the certificate at %s and the CA at %s",
		filepath.Join(o.Dir, "node.crt"), filepath.Join(o.Dir, "ca.crt"))
	if o.Ingress == PlaceholderIngress {
		step("set ingress in %s", o.ConfigPath)
	}
	step("edit the [[engine]] table in %s", o.ConfigPath)
	step("blastbox-agent probe --config %s", o.ConfigPath)
	return nil
}

// writeFile writes blob to path through a temp file in the same directory. Without replace an
// existing path (of any kind) is an error; with it the path itself is replaced, so a symlink
// there is never written through.
func writeFile(path string, blob []byte, mode os.FileMode, replace bool) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".blastbox-agent-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err := f.Write(blob); err != nil {
		f.Close()
		return err
	}
	if err := f.Chmod(mode); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if replace {
		return os.Rename(tmp, path)
	}
	if err := os.Link(tmp, path); err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%s already exists; pass --force to replace it", path)
		}
		return err
	}
	return nil
}
