package setup

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/wmetcalf/blastbox/agent/internal/config"
)

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
}

func newTestCA(t *testing.T) *testCA {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test-ca"},
		NotBefore: time.Now().Add(-90 * 24 * time.Hour), NotAfter: time.Now().Add(365 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return &testCA{cert: c, key: k, pem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

func (ca *testCA) node(t *testing.T, id string, engines []string, pub *ecdsa.PublicKey, nb, na time.Time) []byte {
	t.Helper()
	eku, _ := asn1.Marshal([]asn1.ObjectIdentifier{{1, 3, 6, 1, 4, 1, 99999, 1, 2}})
	info, _ := json.Marshal(map[string]any{"v": 2, "node_id": id, "engines": engines, "tiers": []string{"none"}, "credentials": false})
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: id},
		NotBefore: nb, NotAfter: na,
		ExtraExtensions: []pkix.Extension{
			{Id: asn1.ObjectIdentifier{2, 5, 29, 37}, Critical: true, Value: eku},
			{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1, 1}, Value: info}}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca.cert, pub, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// fakeIngress serves healthz and the session handshake over TLS signed by ca.
func fakeIngress(t *testing.T, ca *testCA, sessionCode int) *httptest.Server {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "ingress"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca.cert, &k.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/healthz":
			fmt.Fprint(w, `{"ok":true}`)
		case "/v1/nodes/challenge":
			fmt.Fprint(w, `{"challenge":"c1","expires_in":60,"scope":"claim-next"}`)
		case "/v1/nodes/session":
			if sessionCode != 200 {
				w.WriteHeader(sessionCode)
				fmt.Fprint(w, `{"detail":"node not admitted"}`)
				return
			}
			fmt.Fprint(w, `{"token":"tok","expires_in":600}`)
		default:
			w.WriteHeader(404)
		}
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: k}}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

type node struct {
	dir, cfg string
	ca       *testCA
	key      *ecdsa.PrivateKey
	keyPEM   string
}

// newNode lays out a working node: key, cert granting `granted`, CA, and a config with one
// sandbox = "none" engine per name in `configured` (loadable on any OS).
func newNode(t *testing.T, ingress string, granted, configured []string, na time.Time) *node {
	t.Helper()
	n := &node{dir: t.TempDir(), ca: newTestCA(t)}
	n.key, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKCS8PrivateKey(n.key)
	kp := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	n.keyPEM = string(kp)
	write := func(name string, b []byte, mode os.FileMode) {
		if err := os.WriteFile(filepath.Join(n.dir, name), b, mode); err != nil {
			t.Fatal(err)
		}
	}
	write("node.key", kp, 0o600)
	write("ca.crt", n.ca.pem, 0o644)
	write("node.crt", n.ca.node(t, "node-1", granted, &n.key.PublicKey, na.Add(-7*24*time.Hour), na), 0o644)
	text := fmt.Sprintf("ingress = %q\nca_file = %q\ncert_file = %q\nkey_file = %q\nstate_dir = %q\n",
		ingress, n.dir+"/ca.crt", n.dir+"/node.crt", n.dir+"/node.key", n.dir+"/state")
	for _, e := range configured {
		text += fmt.Sprintf("\n[[engine]]\nname = %q\nargv = [\"/bin/true\"]\noutput = \"stdout-envelope\"\nsandbox = \"none\"\nmin_sandbox = \"none\"\n", e)
	}
	n.cfg = filepath.Join(n.dir, "agent.toml")
	write("agent.toml", []byte(text), 0o644)
	return n
}

func find(t *testing.T, cs []Check, name string) Check {
	t.Helper()
	for _, c := range cs {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("no %q check in %+v", name, cs)
	return Check{}
}

func report(cs []Check) (string, int) {
	var b strings.Builder
	rc := Report(&b, cs)
	return b.String(), rc
}

func TestDoctorHealthyNode(t *testing.T) {
	ca := newTestCA(t)
	_ = ca
	n := newNode(t, "https://placeholder.invalid", []string{"e1"}, []string{"e1"}, time.Now().Add(6*24*time.Hour))
	srv := fakeIngress(t, n.ca, 200)
	n = rewriteIngress(t, n, srv.URL)
	cs := Doctor(context.Background(), DoctorOptions{ConfigPath: n.cfg})
	out, rc := report(cs)
	for _, name := range []string{"config", "key_file", "cert_file", "ca_file", "node certificate", "certificate expiry",
		"engine grants", "ingress", "session"} {
		if c := find(t, cs, name); c.Status != OK {
			t.Errorf("%s: %s: %s", name, c.Status, c.Detail)
		}
	}
	// sandbox = "none" engines are called out, as a warning.
	if c := find(t, cs, "sandbox"); c.Status != Warn || !strings.Contains(c.Detail, "none") {
		t.Errorf("sandbox: %+v", c)
	}
	if rc != 0 {
		t.Fatalf("rc = %d\n%s", rc, out)
	}
	if strings.Count(out, "\n") != len(cs)+1 {
		t.Fatalf("want one line per check plus a summary:\n%s", out)
	}
}

func rewriteIngress(t *testing.T, n *node, url string) *node {
	t.Helper()
	b, _ := os.ReadFile(n.cfg)
	if err := os.WriteFile(n.cfg, []byte(strings.Replace(string(b), "https://placeholder.invalid", url, 1)), 0o644); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestDoctorNeverPrintsKeyMaterial(t *testing.T) {
	n := newNode(t, "https://127.0.0.1:1", []string{"e1"}, []string{"e1"}, time.Now().Add(6*24*time.Hour))
	// Every failure path that touches the key: bad permissions, garbage content, wrong key.
	os.Chmod(n.dir+"/node.key", 0o644)
	out1, _ := report(Doctor(context.Background(), DoctorOptions{ConfigPath: n.cfg, Timeout: time.Second}))
	os.Chmod(n.dir+"/node.key", 0o600)
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKCS8PrivateKey(other)
	otherPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	os.WriteFile(n.dir+"/node.key", otherPEM, 0o600)
	cs := Doctor(context.Background(), DoctorOptions{ConfigPath: n.cfg, Offline: true})
	if c := find(t, cs, "node certificate"); c.Status != Fail || !strings.Contains(c.Detail, "does not match") {
		t.Errorf("a key that does not match the certificate: %+v", c)
	}
	out2, _ := report(cs)
	for _, out := range []string{out1, out2} {
		for _, secret := range []string{"PRIVATE KEY", strings.Split(n.keyPEM, "\n")[1], strings.Split(string(otherPEM), "\n")[1]} {
			if strings.Contains(out, secret) {
				t.Fatalf("doctor printed key material:\n%s", out)
			}
		}
	}
	if !strings.Contains(out1, "FAIL") {
		t.Fatalf("a group/other-readable key must fail:\n%s", out1)
	}
}

func TestDoctorConfigDoesNotParse(t *testing.T) {
	p := filepath.Join(t.TempDir(), "agent.toml")
	os.WriteFile(p, []byte("ingress = \nnope"), 0o644)
	cs := Doctor(context.Background(), DoctorOptions{ConfigPath: p})
	out, rc := report(cs)
	if rc != 1 || find(t, cs, "config").Status != Fail || len(cs) != 1 {
		t.Fatalf("rc = %d\n%s", rc, out)
	}
	cs = Doctor(context.Background(), DoctorOptions{ConfigPath: filepath.Join(t.TempDir(), "missing.toml")})
	if _, rc := report(cs); rc != 1 {
		t.Fatal("a missing config must fail")
	}
}

func TestDoctorUnknownKeyFails(t *testing.T) {
	n := newNode(t, "https://127.0.0.1:1", []string{"e1"}, []string{"e1"}, time.Now().Add(6*24*time.Hour))
	b, _ := os.ReadFile(n.cfg)
	os.WriteFile(n.cfg, append([]byte("typo_key = 1\n"), b...), 0o644)
	cs := Doctor(context.Background(), DoctorOptions{ConfigPath: n.cfg, Offline: true})
	if c := find(t, cs, "config"); c.Status != Fail || !strings.Contains(c.Detail, "typo_key") {
		t.Fatalf("%+v", c)
	}
}

func TestDoctorFilePermissions(t *testing.T) {
	n := newNode(t, "https://127.0.0.1:1", []string{"e1"}, []string{"e1"}, time.Now().Add(6*24*time.Hour))
	os.Chmod(n.dir+"/ca.crt", 0o666)
	os.Remove(n.dir + "/node.crt")
	cs := Doctor(context.Background(), DoctorOptions{ConfigPath: n.cfg, Offline: true})
	if c := find(t, cs, "ca_file"); c.Status != Fail || !strings.Contains(c.Detail, "writable") {
		t.Errorf("a world-writable CA: %+v", c)
	}
	if c := find(t, cs, "cert_file"); c.Status != Fail {
		t.Errorf("a missing certificate: %+v", c)
	}
	if _, rc := report(cs); rc != 1 {
		t.Fatal("rc")
	}
}

func TestDoctorCertFromAnotherCA(t *testing.T) {
	n := newNode(t, "https://127.0.0.1:1", []string{"e1"}, []string{"e1"}, time.Now().Add(6*24*time.Hour))
	os.WriteFile(n.dir+"/ca.crt", newTestCA(t).pem, 0o644)
	cs := Doctor(context.Background(), DoctorOptions{ConfigPath: n.cfg, Offline: true})
	if c := find(t, cs, "node certificate"); c.Status != Fail || !strings.Contains(c.Detail, "verify") {
		t.Fatalf("%+v", c)
	}
}

func TestDoctorExpiry(t *testing.T) {
	// 7-day certificate with 1 day left: inside the last third, so a warning, not a failure.
	n := newNode(t, "https://127.0.0.1:1", []string{"e1"}, []string{"e1"}, time.Now().Add(24*time.Hour))
	cs := Doctor(context.Background(), DoctorOptions{ConfigPath: n.cfg, Offline: true})
	if c := find(t, cs, "certificate expiry"); c.Status != Warn || !strings.Contains(c.Detail, "renew") {
		t.Fatalf("%+v", c)
	}
	if _, rc := report(cs); rc != 0 {
		t.Fatal("a warning alone must not fail doctor")
	}
	// Expired.
	now := func() time.Time { return time.Now().Add(48 * time.Hour) }
	cs = Doctor(context.Background(), DoctorOptions{ConfigPath: n.cfg, Offline: true, Now: now})
	if c := find(t, cs, "certificate expiry"); c.Status != Fail || !strings.Contains(c.Detail, "expired") {
		t.Fatalf("%+v", c)
	}
}

func TestDoctorEngineGrants(t *testing.T) {
	n := newNode(t, "https://127.0.0.1:1", []string{"granted-only", "both"}, []string{"both", "config-only"}, time.Now().Add(6*24*time.Hour))
	cs := Doctor(context.Background(), DoctorOptions{ConfigPath: n.cfg, Offline: true})
	c := find(t, cs, "engine grants")
	if c.Status != Fail || !strings.Contains(c.Detail, "config-only") || !strings.Contains(c.Detail, "granted-only") {
		t.Fatalf("%+v", c)
	}
	// Granted but not configured is only a warning.
	n = newNode(t, "https://127.0.0.1:1", []string{"granted-only", "both"}, []string{"both"}, time.Now().Add(6*24*time.Hour))
	cs = Doctor(context.Background(), DoctorOptions{ConfigPath: n.cfg, Offline: true})
	if c := find(t, cs, "engine grants"); c.Status != Warn || !strings.Contains(c.Detail, "granted-only") {
		t.Fatalf("%+v", c)
	}
}

func TestDoctorIngressWrongCA(t *testing.T) {
	n := newNode(t, "https://placeholder.invalid", []string{"e1"}, []string{"e1"}, time.Now().Add(6*24*time.Hour))
	srv := fakeIngress(t, newTestCA(t), 200) // an ingress the configured CA did not sign
	rewriteIngress(t, n, srv.URL)
	cs := Doctor(context.Background(), DoctorOptions{ConfigPath: n.cfg})
	if c := find(t, cs, "ingress"); c.Status != Fail || !strings.Contains(c.Detail, "TLS") {
		t.Fatalf("%+v", c)
	}
	if c := find(t, cs, "session"); c.Status != Skip {
		t.Fatalf("session should be skipped when the ingress check failed: %+v", c)
	}
}

func TestDoctorIngressDownAndSessionRefused(t *testing.T) {
	n := newNode(t, "https://127.0.0.1:1", []string{"e1"}, []string{"e1"}, time.Now().Add(6*24*time.Hour))
	cs := Doctor(context.Background(), DoctorOptions{ConfigPath: n.cfg, Timeout: 2 * time.Second})
	if c := find(t, cs, "ingress"); c.Status != Fail {
		t.Fatalf("%+v", c)
	}
	n = newNode(t, "https://placeholder.invalid", []string{"e1"}, []string{"e1"}, time.Now().Add(6*24*time.Hour))
	srv := fakeIngress(t, n.ca, 403)
	rewriteIngress(t, n, srv.URL)
	cs = Doctor(context.Background(), DoctorOptions{ConfigPath: n.cfg})
	if c := find(t, cs, "ingress"); c.Status != OK {
		t.Fatalf("%+v", c)
	}
	if c := find(t, cs, "session"); c.Status != Fail {
		t.Fatalf("a refused session must fail: %+v", c)
	}
}

func TestDoctorOfflineSkipsNetwork(t *testing.T) {
	n := newNode(t, "https://127.0.0.1:1", []string{"e1"}, []string{"e1"}, time.Now().Add(6*24*time.Hour))
	cs := Doctor(context.Background(), DoctorOptions{ConfigPath: n.cfg, Offline: true})
	if find(t, cs, "ingress").Status != Skip || find(t, cs, "session").Status != Skip {
		t.Fatalf("%+v", cs)
	}
	if _, rc := report(cs); rc != 0 {
		t.Fatal("skips must not fail doctor")
	}
}

func TestSandboxChecksLinux(t *testing.T) {
	d := t.TempDir()
	nsjail, seccomp := filepath.Join(d, "nsjail"), filepath.Join(d, "seccomp.policy")
	os.WriteFile(nsjail, []byte("bin"), 0o755)
	os.WriteFile(seccomp, []byte("POLICY"), 0o644)
	sum := sha256.Sum256([]byte("bin"))
	cfg := &config.Config{
		Engines: []config.Engine{{Name: "e", Sandbox: "nsjail"}},
		Nsjail:  &config.Nsjail{Path: nsjail, SHA256: hex.EncodeToString(sum[:]), SeccompPolicy: seccomp, AppArmorProfile: "blastbox-sandbox"},
	}
	attach := func(ok bool) func(*config.Config) (bool, string) {
		return func(*config.Config) (bool, string) { return ok, "aa-exec failed" }
	}
	status := func(cs []Check) Status {
		worst := OK
		for _, c := range cs {
			if c.Name != "sandbox" {
				t.Fatalf("unexpected check %+v", c)
			}
			if c.Status == Fail || (c.Status == Warn && worst == OK) {
				worst = c.Status
			}
		}
		return worst
	}
	if cs := sandboxChecks(cfg, "linux", attach(true)); status(cs) != OK {
		t.Fatalf("%+v", cs)
	}
	if cs := sandboxChecks(cfg, "linux", attach(false)); status(cs) != Fail {
		t.Fatalf("an AppArmor profile that does not attach must fail: %+v", cs)
	}
	cfg.Nsjail.AllowMissingAppArmor = true
	if cs := sandboxChecks(cfg, "linux", attach(false)); status(cs) != Warn {
		t.Fatalf("allow_missing_apparmor is a warning: %+v", cs)
	}
	cfg.Nsjail.AllowMissingAppArmor = false
	os.Chmod(nsjail, 0o644)
	if cs := sandboxChecks(cfg, "linux", attach(true)); status(cs) != Fail {
		t.Fatalf("an nsjail that is not executable must fail: %+v", cs)
	}
	os.Chmod(nsjail, 0o755)
	cfg.Nsjail.SHA256 = strings.Repeat("0", 64)
	if cs := sandboxChecks(cfg, "linux", attach(true)); status(cs) != Fail {
		t.Fatalf("a pin mismatch must fail: %+v", cs)
	}
	cfg.Nsjail.SHA256 = hex.EncodeToString(sum[:])
	os.Remove(seccomp)
	if cs := sandboxChecks(cfg, "linux", attach(true)); status(cs) != Fail {
		t.Fatalf("a missing seccomp policy must fail: %+v", cs)
	}
	cfg.Nsjail = nil
	if cs := sandboxChecks(cfg, "linux", attach(true)); status(cs) != Fail {
		t.Fatalf("nsjail engines without [nsjail] must fail: %+v", cs)
	}
}

// A certificate or CA that exists but cannot be read stops the agent, so it must fail doctor.
func TestDoctorUnreadableCertFails(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads any file")
	}
	for _, name := range []string{"node.crt", "ca.crt"} {
		n := newNode(t, "https://127.0.0.1:1", []string{"e1"}, []string{"e1"}, time.Now().Add(6*24*time.Hour))
		os.Chmod(filepath.Join(n.dir, name), 0o000)
		cs := Doctor(context.Background(), DoctorOptions{ConfigPath: n.cfg, Offline: true})
		out, rc := report(cs)
		if rc != 1 || !strings.Contains(out, "cannot be read") {
			t.Fatalf("unreadable %s: rc = %d\n%s", name, rc, out)
		}
	}
}

// An ingress the agent itself refuses fails the check by the shared rule, before any request.
func TestDoctorIngressNotBare(t *testing.T) {
	for _, ing := range []string{"http://127.0.0.1:1", "https://u:p@127.0.0.1:1", "https://127.0.0.1:1/api", "https://127.0.0.1:1?x=1"} {
		n := newNode(t, ing, []string{"e1"}, []string{"e1"}, time.Now().Add(6*24*time.Hour))
		cs := Doctor(context.Background(), DoctorOptions{ConfigPath: n.cfg, Timeout: time.Second})
		want := config.CheckIngress(ing)
		if c := find(t, cs, "ingress"); want == nil || c.Status != Fail || c.Detail != want.Error() {
			t.Errorf("%s: %+v, want FAIL %v", ing, c, want)
		}
		if c := find(t, cs, "session"); c.Status != Skip {
			t.Errorf("%s: session should be skipped: %+v", ing, c)
		}
	}
}
