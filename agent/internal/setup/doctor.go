package setup

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/wmetcalf/blastbox/agent/internal/config"
	"github.com/wmetcalf/blastbox/agent/internal/sandbox"
	"github.com/wmetcalf/blastbox/agent/internal/wire"
)

// Status is the outcome of one doctor check.
type Status string

const (
	OK   Status = "ok"
	Warn Status = "WARN"
	Fail Status = "FAIL"
	Skip Status = "skip"
)

// Check is one line of the doctor report. Detail never contains key material: no check formats
// the private key or anything derived from it.
type Check struct {
	Status Status
	Name   string
	Detail string
}

// DoctorOptions are the inputs of `blastbox-agent doctor`.
type DoctorOptions struct {
	ConfigPath string
	Offline    bool             // skip the checks that contact the ingress
	GOOS       string           // "" = the OS the config would run on is this one
	Now        func() time.Time // nil = time.Now
	Timeout    time.Duration    // per network check; 0 = 15 s
	UserAgent  string
}

// Report prints one line per check and a summary, and returns the exit code: 1 if any failed.
func Report(w io.Writer, checks []Check) int {
	var fails, warns int
	for _, c := range checks {
		switch c.Status {
		case Fail:
			fails++
		case Warn:
			warns++
		}
		fmt.Fprintf(w, "%-4s  %s: %s\n", c.Status, c.Name, oneLine(c.Detail))
	}
	if fails > 0 {
		fmt.Fprintf(w, "doctor: %d failed, %d warning(s)\n", fails, warns)
		return 1
	}
	fmt.Fprintf(w, "doctor: no failures, %d warning(s)\n", warns)
	return 0
}

func oneLine(s string) string { return strings.Join(strings.Fields(s), " ") }

// Doctor runs the checks. It changes nothing on disk; online it opens one node session, as
// `renew` does.
func Doctor(ctx context.Context, o DoctorOptions) []Check {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Timeout == 0 {
		o.Timeout = 15 * time.Second
	}
	if o.GOOS == "" {
		o.GOOS = runtime.GOOS
	}
	var cs []Check
	add := func(s Status, name, format string, a ...any) {
		cs = append(cs, Check{s, name, fmt.Sprintf(format, a...)})
	}

	cfg, err := config.Parse(o.ConfigPath)
	if err != nil {
		add(Fail, "config", "%v", err)
		return cs
	}
	add(OK, "config", "%s parses, no unknown keys", o.ConfigPath)

	// Files: present, and not open to other users.
	filesOK := true
	keyOK := false
	if err := config.CheckKeyFile(cfg.KeyFile); err != nil {
		add(Fail, "key_file", "%v", err)
		filesOK = false
	} else {
		add(OK, "key_file", "%s is a regular file owned by you with no group/other access", cfg.KeyFile)
		keyOK = true
	}
	pub := map[string]string{"cert_file": cfg.CertFile, "ca_file": cfg.CAFile}
	names := []string{"cert_file", "ca_file"}
	if cfg.NodeCAFile != "" {
		pub["node_ca_file"] = cfg.NodeCAFile
		names = append(names, "node_ca_file")
	}
	for _, name := range names {
		if err := checkPublicFile(pub[name]); err != nil {
			add(Fail, name, "%v", err)
			filesOK = false
		} else {
			add(OK, name, "%s is readable, and only its owner can write it", pub[name])
		}
	}

	// The agent's own start-up rules (engines, sandbox floor, [nsjail], ...).
	var loaded *config.Config
	if !filesOK {
		add(Skip, "config rules", "fix the files above first")
	} else if loaded, err = config.Load(o.ConfigPath); err != nil {
		add(Fail, "config rules", "%v", err)
	} else {
		add(OK, "config rules", "the agent accepts this config (%d engine(s), claim = %v)", len(cfg.Engines), cfg.Claim)
	}

	certPEM, certErr := os.ReadFile(cfg.CertFile)
	certOK := false
	switch caPEM, caErr := os.ReadFile(cfg.NodeCA()); {
	case certErr != nil || caErr != nil:
		add(Skip, "node certificate", "the certificate or its CA cannot be read")
	default:
		id, _, err := config.CheckNodeCert(certPEM, caPEM, o.Now())
		switch {
		case err != nil:
			add(Fail, "node certificate", "%v", err)
		case !keyOK:
			add(Warn, "node certificate", "node %s chains to %s; the key was not compared (see key_file)", id, cfg.NodeCA())
		case !keyMatchesCert(cfg.KeyFile, certPEM):
			add(Fail, "node certificate", "key_file does not match the certificate (node %s): they are not a pair", id)
		default:
			add(OK, "node certificate", "node %s, chains to %s, key and certificate are a pair", id, cfg.NodeCA())
			certOK = true
		}
	}

	info, infoErr := config.ReadNodeInfo(certPEM)
	if certErr != nil || infoErr != nil {
		add(Skip, "certificate expiry", "the certificate cannot be read")
		add(Skip, "engine grants", "the certificate cannot be read")
	} else {
		cs = append(cs, expiryCheck(info, o.Now()), grantsCheck(info, cfg))
	}

	switch {
	case o.Offline:
		add(Skip, "ingress", "--offline")
		add(Skip, "session", "--offline")
	default:
		ing := ingressCheck(ctx, cfg, o)
		cs = append(cs, ing)
		switch {
		case ing.Status != OK:
			add(Skip, "session", "the ingress check failed")
		case loaded == nil || !certOK:
			add(Skip, "session", "the config, key or certificate checks above failed")
		default:
			cs = append(cs, sessionCheck(ctx, loaded, o))
		}
	}

	return append(cs, sandboxChecks(cfg, o.GOOS, appArmorAttaches)...)
}

// checkPublicFile accepts a readable regular file that group and other cannot write. A CA that another
// user can replace is not a trust root.
func checkPublicFile(path string) error {
	if path == "" {
		return errors.New("not set")
	}
	st, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", path)
	}
	if st.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s has mode %04o: it is writable by group or other", path, st.Mode().Perm())
	}
	// The agent reads these at start-up; metadata alone does not show that it can.
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("%s cannot be read: %v", path, err)
	}
	f.Close()
	return nil
}

// keyMatchesCert compares public keys only. Errors are reduced to false so nothing read from
// the key file can reach the report.
func keyMatchesCert(keyPath string, certPEM []byte) bool {
	blk, _ := pem.Decode(certPEM)
	if blk == nil {
		return false
	}
	cert, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return false
	}
	key, err := wire.LoadKey(keyPath)
	if err != nil {
		return false
	}
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	return ok && pub.Equal(&key.PublicKey)
}

func roughly(d time.Duration) string {
	d = d.Round(time.Minute)
	if d >= 48*time.Hour {
		return fmt.Sprintf("%dd%dh", int(d.Hours())/24, int(d.Hours())%24)
	}
	return fmt.Sprintf("%dh%dm", int(d.Hours()), int(d.Minutes())%60)
}

// expiryCheck warns inside the agent's own renewal window: the last third of the lifetime.
func expiryCheck(info *config.NodeInfo, now time.Time) Check {
	left := info.NotAfter.Sub(now)
	until := info.NotAfter.UTC().Format(time.RFC3339)
	switch life := info.NotAfter.Sub(info.NotBefore); {
	case now.Before(info.NotBefore):
		return Check{Fail, "certificate expiry", "not valid until " + info.NotBefore.UTC().Format(time.RFC3339) + " (check this machine's clock)"}
	case left <= 0:
		return Check{Fail, "certificate expiry", "expired " + until + ": the node needs a new certificate from the CA host (`blastbox-agent enrol` for a new identity)"}
	case left < life/3:
		return Check{Warn, "certificate expiry", fmt.Sprintf("expires in %s (%s), inside the renewal window: a running agent requests renewal itself, or run `blastbox-agent renew`; the CA host must sign it", roughly(left), until)}
	default:
		return Check{OK, "certificate expiry", fmt.Sprintf("expires in %s (%s)", roughly(left), until)}
	}
}

// grantsCheck compares the engines the certificate grants with the engines configured. The
// control plane gives a node work only for engines its certificate grants.
func grantsCheck(info *config.NodeInfo, cfg *config.Config) Check {
	granted := map[string]bool{}
	for _, e := range info.Engines {
		granted[e] = true
	}
	configured := map[string]bool{}
	var notGranted, notConfigured []string
	for _, e := range cfg.Engines {
		configured[e.Name] = true
		if !granted[e.Name] {
			notGranted = append(notGranted, e.Name)
		}
	}
	for _, e := range info.Engines {
		if !configured[e] {
			notConfigured = append(notConfigured, e)
		}
	}
	sort.Strings(notGranted)
	sort.Strings(notConfigured)
	var parts []string
	if len(notGranted) > 0 {
		parts = append(parts, "configured but not granted by the certificate (will get no work): "+strings.Join(notGranted, ", "))
	}
	if len(notConfigured) > 0 {
		parts = append(parts, "granted but not configured here: "+strings.Join(notConfigured, ", "))
	}
	switch {
	case len(notGranted) > 0:
		return Check{Fail, "engine grants", strings.Join(parts, "; ")}
	case len(notConfigured) > 0:
		return Check{Warn, "engine grants", strings.Join(parts, "; ")}
	}
	all := append([]string{}, info.Engines...)
	sort.Strings(all)
	return Check{OK, "engine grants", "every configured engine is granted: " + strings.Join(all, ", ")}
}

// ingressCheck does one GET over TLS verified with ca_file only (no system roots, no proxy,
// no redirects), sending no credentials. Any HTTP answer proves the round trip.
func ingressCheck(ctx context.Context, cfg *config.Config, o DoctorOptions) Check {
	const name = "ingress"
	if u, err := url.Parse(cfg.Ingress); err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return Check{Fail, name, "ingress is not an https://host[:port] URL"}
	}
	caPEM, err := os.ReadFile(cfg.CAFile)
	if err != nil {
		return Check{Fail, name, "ca_file cannot be read"}
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return Check{Fail, name, "ca_file holds no certificate"}
	}
	hc := &http.Client{
		Timeout: o.Timeout,
		Transport: &http.Transport{
			Proxy:               nil,
			TLSClientConfig:     &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
			DialContext:         (&net.Dialer{Timeout: o.Timeout}).DialContext,
			TLSHandshakeTimeout: o.Timeout,
			DisableKeepAlives:   true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	base := strings.TrimSuffix(cfg.Ingress, "/")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/v1/healthz", nil)
	if err != nil {
		return Check{Fail, name, err.Error()}
	}
	if o.UserAgent != "" {
		req.Header.Set("User-Agent", o.UserAgent)
	}
	resp, err := hc.Do(req)
	if err != nil {
		var cve *tls.CertificateVerificationError
		var ua x509.UnknownAuthorityError
		var he x509.HostnameError
		var ci x509.CertificateInvalidError
		if errors.As(err, &cve) || errors.As(err, &ua) || errors.As(err, &he) || errors.As(err, &ci) {
			return Check{Fail, name, fmt.Sprintf("%s: TLS verification with ca_file failed: %v", base, err)}
		}
		return Check{Fail, name, fmt.Sprintf("%s: not reachable: %v", base, err)}
	}
	resp.Body.Close()
	return Check{OK, name, fmt.Sprintf("%s reachable, TLS verified with ca_file (HTTP %d)", base, resp.StatusCode)}
}

// sessionCheck opens a node session: challenge, signature with the node key, token.
func sessionCheck(ctx context.Context, cfg *config.Config, o DoctorOptions) Check {
	const name = "session"
	cl, err := wire.New(cfg, o.UserAgent)
	if err != nil {
		return Check{Fail, name, err.Error()}
	}
	ctx, cancel := context.WithTimeout(ctx, 2*o.Timeout)
	defer cancel()
	if err := cl.Session(ctx); err != nil {
		return Check{Fail, name, fmt.Sprintf("the ingress did not accept node %s: %v", cl.NodeID(), err)}
	}
	return Check{OK, name, fmt.Sprintf("handshake accepted for node %s", cl.NodeID())}
}

func appArmorAttaches(cfg *config.Config) (bool, string) {
	return sandbox.HostFromConfig(cfg).AttachAppArmor(),
		"profile " + cfg.Nsjail.AppArmorProfile + " cannot be attached with aa-exec (is it loaded?)"
}

func sha256File(p string) (string, error) {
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

// sandboxChecks reports what each configured sandbox needs from this host. It does not run an
// engine: `blastbox-agent probe` is the proof of confinement.
func sandboxChecks(cfg *config.Config, goos string, attaches func(*config.Config) (bool, string)) []Check {
	const name = "sandbox"
	var cs []Check
	add := func(s Status, format string, a ...any) { cs = append(cs, Check{s, name, fmt.Sprintf(format, a...)}) }
	by := map[string][]string{}
	for _, e := range cfg.Engines {
		by[e.Sandbox] = append(by[e.Sandbox], e.Name)
	}
	if n := by["none"]; len(n) > 0 {
		add(Warn, `sandbox = "none" (no confinement) for: %s`, strings.Join(n, ", "))
	}
	if n := by["seatbelt"]; len(n) > 0 {
		switch st, err := os.Stat("/usr/bin/sandbox-exec"); {
		case goos != "darwin":
			add(Fail, "seatbelt is only available on macOS (engines: %s)", strings.Join(n, ", "))
		case err != nil || !st.Mode().IsRegular() || st.Mode()&0o111 == 0:
			add(Fail, "/usr/bin/sandbox-exec is missing or not executable")
		default:
			add(OK, "seatbelt: /usr/bin/sandbox-exec present (engines: %s)", strings.Join(n, ", "))
		}
	}
	if n := by["nsjail"]; len(n) > 0 {
		nj := cfg.Nsjail
		switch {
		case goos != "linux":
			add(Fail, "nsjail is only available on Linux (engines: %s)", strings.Join(n, ", "))
		case nj == nil:
			add(Fail, "engines %s use nsjail but there is no [nsjail] table", strings.Join(n, ", "))
		default:
			if sum, err := sha256File(nj.Path); err != nil {
				add(Fail, "nsjail: %v", err)
			} else if st, err := os.Stat(nj.Path); err != nil || !st.Mode().IsRegular() || st.Mode()&0o111 == 0 {
				add(Fail, "nsjail: %s is not an executable file", nj.Path)
			} else if sum != nj.SHA256 {
				add(Fail, "nsjail: %s does not match the pinned sha256 (it is %s)", nj.Path, sum)
			} else {
				add(OK, "nsjail: %s matches the pinned sha256", nj.Path)
			}
			if st, err := os.Stat(nj.SeccompPolicy); nj.SeccompPolicy == "" || err != nil || !st.Mode().IsRegular() {
				add(Fail, "nsjail: seccomp_policy %q is missing", nj.SeccompPolicy)
			} else {
				add(OK, "nsjail: seccomp policy %s present", nj.SeccompPolicy)
			}
			ok, why := false, "no apparmor_profile configured"
			if nj.AppArmorProfile != "" {
				ok, why = attaches(cfg)
			}
			switch {
			case ok:
				add(OK, "nsjail: AppArmor profile %s attaches", nj.AppArmorProfile)
			case nj.AllowMissingAppArmor:
				add(Warn, "nsjail: no AppArmor layer (%s); accepted by allow_missing_apparmor", why)
			default:
				add(Fail, "nsjail: AppArmor: %s", why)
			}
		}
	}
	if len(cs) == 0 {
		add(Skip, "no engines configured")
	}
	return cs
}
