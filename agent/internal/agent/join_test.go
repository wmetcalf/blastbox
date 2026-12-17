package agent

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wmetcalf/blastbox/agent/internal/conformance"
)

// ---- conformance: the Python reference's verdicts ----

type jtCase struct {
	Name    string         `json:"name"`
	Token   string         `json:"token"`
	Now     int64          `json:"now"`
	Verdict string         `json:"verdict"`
	Payload map[string]any `json:"payload"`
}

func jtVerdict(caPEM []byte, token string, now int64) string {
	t, err := ParseJoinToken(token)
	if err != nil {
		return "malformed"
	}
	switch err := t.Verify(caPEM, time.Unix(now, 0)); {
	case err == nil:
		return "ok"
	case errors.Is(err, ErrTokenPin):
		return "pin"
	case errors.Is(err, ErrTokenExpired):
		return "expired"
	default:
		return "signature"
	}
}

func TestJoinTokenConformance(t *testing.T) {
	dir := filepath.Join(filepath.Dir(conformance.Dir()), "join_token_v1")
	raw, err := os.ReadFile(filepath.Join(dir, "join_token.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		CA        string   `json:"ca"`
		SignedHex string   `json:"signed_message_hex"`
		Cases     []jtCase `json:"cases"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	caPEM, err := os.ReadFile(filepath.Join(dir, doc.CA))
	if err != nil {
		t.Fatal(err)
	}
	if len(doc.Cases) < 10 {
		t.Fatalf("only %d cases", len(doc.Cases))
	}
	for _, c := range doc.Cases {
		if got := jtVerdict(caPEM, c.Token, c.Now); got != c.Verdict {
			t.Errorf("%s: got %s, reference says %s", c.Name, got, c.Verdict)
		}
		if c.Name == "node_ok" {
			tok, _ := ParseJoinToken(c.Token)
			if hex.EncodeToString(tok.SignedMessage()) != doc.SignedHex {
				t.Errorf("signed message bytes differ from the reference")
			}
			if tok.Sub != c.Payload["sub"] || tok.URL != c.Payload["url"] || tok.Grants.Engines[0] != "williamtells" {
				t.Errorf("payload fields differ: %+v", tok)
			}
		}
	}
}

// ---- a fake ingress speaking /v1/nodes/ca + /v1/nodes/enrol ----

type joinIngress struct {
	mu      sync.Mutex
	ca      *pki
	srv     *httptest.Server
	pending int // 202s before the cert is "signed"
	posts   int
	csrs    []string
	status  int    // force a status
	extra   []byte // appended to the served CA PEM
	hangup  bool   // drop the connection on POST (a transport error)
}

func mintJoin(t *testing.T, ca *pki, mut func(p map[string]any)) string {
	t.Helper()
	pin := sha256.Sum256(ca.cert.Raw)
	now := time.Now().Unix()
	p := map[string]any{"v": 1, "kind": "node", "jti": strings.Repeat("ab", 16), "sub": "mac1",
		"iat": now, "exp": now + 3600, "days": 7, "ca": hex.EncodeToString(pin[:]),
		"grants": map[string]any{"engines": []string{"wtqr"}, "tiers": []string{}, "runtimes": []string{"seatbelt"}, "credentials": false}}
	if mut != nil {
		mut(p)
	}
	raw, _ := json.Marshal(p)
	sum := sha256.Sum256(append([]byte(joinTokenDomain+"\x00"), raw...))
	sig, err := ecdsa.SignASN1(rand.Reader, ca.key, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return JoinTokenPrefix + "." + base64.RawURLEncoding.EncodeToString(raw) + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func newJoinIngress(t *testing.T, ca *pki) *joinIngress {
	in := &joinIngress{ca: ca}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(in.serve))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{ca.serverCert(t)}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	in.srv = srv
	return in
}

func (in *joinIngress) serve(w http.ResponseWriter, r *http.Request) {
	in.mu.Lock()
	defer in.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	switch r.URL.Path {
	case "/v1/nodes/ca":
		json.NewEncoder(w).Encode(map[string]string{"ca_pem": string(in.ca.pem) + string(in.extra)})
	case "/v1/nodes/enrol":
		in.posts++
		if in.hangup {
			conn, _, _ := w.(http.Hijacker).Hijack()
			conn.Close()
			return
		}
		var body struct{ Token, CSR string }
		var raw map[string]string
		json.NewDecoder(r.Body).Decode(&raw)
		body.Token, body.CSR = raw["token"], raw["csr_pem"]
		in.csrs = append(in.csrs, body.CSR)
		if in.status != 0 {
			w.WriteHeader(in.status)
			json.NewEncoder(w).Encode(map[string]string{"detail": "refused by the CA host: join token was revoked"})
			return
		}
		if in.pending > 0 {
			in.pending--
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusAccepted)
			json.NewEncoder(w).Encode(map[string]any{"status": "pending"})
			return
		}
		blk, _ := pem.Decode([]byte(body.CSR))
		csr, err := x509.ParseCertificateRequest(blk.Bytes)
		if err != nil || csr.CheckSignature() != nil {
			w.WriteHeader(400)
			return
		}
		pub := csr.PublicKey.(*ecdsa.PublicKey)
		cert := in.ca.issueNodeNoT(csr.Subject.CommonName, pub)
		json.NewEncoder(w).Encode(map[string]any{"status": "issued", "cert_pem": string(cert), "ca_pem": string(in.ca.pem)})
	default:
		w.WriteHeader(404)
	}
}

// issueNodeNoT is issueNode without a *testing.T (called from the server goroutine).
func (p *pki) issueNodeNoT(id string, pub *ecdsa.PublicKey) []byte {
	return p.issueNode(&testing.T{}, id, pub, time.Now().Add(-time.Minute), time.Now().Add(7*24*time.Hour))
}

func joinOpts(t *testing.T, in *joinIngress, token string) JoinOptions {
	return JoinOptions{
		Token: token, Ingress: in.srv.URL, Dir: t.TempDir(), Wait: time.Minute,
		Sleep:    func(context.Context, time.Duration) bool { return true },
		Insecure: in.srv.Client(), // stands in for the unverified fetch; the pin still decides
	}
}

func TestJoinEnrolOneCommand(t *testing.T) {
	ca := newPKI(t)
	in := newJoinIngress(t, ca)
	in.pending = 2
	o := joinOpts(t, in, mintJoin(t, ca, nil))
	o.Insecure = nil // exercise the real InsecureSkipVerify fetch + pin
	var out bytes.Buffer
	res, err := JoinEnrol(context.Background(), o, &out)
	if err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if in.posts != 3 || res.NodeID != "mac1" {
		t.Fatalf("posts=%d res=%+v", in.posts, res)
	}
	k, err := loadKeyForTest(res.KeyPath)
	if err != nil {
		t.Fatal(err)
	}
	pub, _, _ := certPub(mustRead(t, res.CertPath))
	if !pub.Equal(&k.PublicKey) {
		t.Fatal("cert is not for the generated key")
	}
	if st, _ := os.Stat(res.KeyPath); st.Mode().Perm() != 0o600 {
		t.Fatalf("key mode %v", st.Mode())
	}
	if !bytes.Equal(mustRead(t, res.CAPath), ca.pem) {
		t.Fatal("ca.crt is not the pinned CA")
	}
	// the same CSR every time: the POST is the poll
	if in.csrs[0] != in.csrs[2] {
		t.Fatal("CSR changed between polls")
	}
	// the key never crossed the wire
	der, _ := x509.MarshalPKCS8PrivateKey(k)
	for _, c := range in.csrs {
		if strings.Contains(c, base64.StdEncoding.EncodeToString(der)[:40]) {
			t.Fatal("private key material in a request")
		}
	}
	if _, err := os.Stat(filepath.Join(o.Dir, "node.csr")); !os.IsNotExist(err) {
		t.Fatal("node.csr left behind")
	}
}

func loadKeyForTest(p string) (*ecdsa.PrivateKey, error) {
	raw, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(raw)
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, err
	}
	return k.(*ecdsa.PrivateKey), nil
}

func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestJoinEnrolRefusesAWrongPin(t *testing.T) {
	ca, other := newPKI(t), newPKI(t)
	in := newJoinIngress(t, ca)
	in.ca = other // the ingress serves a CA that is not the pinned one
	_, err := JoinEnrol(context.Background(), joinOpts(t, in, mintJoin(t, ca, nil)), &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "pin") {
		t.Fatalf("err = %v", err)
	}
	if in.posts != 0 {
		t.Fatal("posted to an ingress whose CA missed the pin")
	}
}

func TestJoinEnrolRefusesAForgedToken(t *testing.T) {
	ca, other := newPKI(t), newPKI(t)
	in := newJoinIngress(t, ca)
	tok := mintJoin(t, other, func(p map[string]any) {
		pin := sha256.Sum256(ca.cert.Raw)
		p["ca"] = hex.EncodeToString(pin[:]) // pin names ca, but other signed it
	})
	_, err := JoinEnrol(context.Background(), joinOpts(t, in, tok), &bytes.Buffer{})
	if !errors.Is(err, ErrTokenSignature) {
		t.Fatalf("err = %v", err)
	}
}

func TestJoinEnrolSurfacesARefusal(t *testing.T) {
	ca := newPKI(t)
	in := newJoinIngress(t, ca)
	in.status = 403
	_, err := JoinEnrol(context.Background(), joinOpts(t, in, mintJoin(t, ca, nil)), &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("err = %v", err)
	}
}

func TestJoinEnrolPendingThenResumeReusesTheKey(t *testing.T) {
	ca := newPKI(t)
	in := newJoinIngress(t, ca)
	in.pending = 100
	o := joinOpts(t, in, mintJoin(t, ca, nil))
	now := time.Now()
	o.Now = func() time.Time { now = now.Add(20 * time.Second); return now }
	if _, err := JoinEnrol(context.Background(), o, &bytes.Buffer{}); !errors.Is(err, ErrJoinPending) {
		t.Fatalf("err = %v", err)
	}
	first := mustRead(t, filepath.Join(o.Dir, "node.key"))
	in.pending = 0
	o.Now = time.Now
	if _, err := JoinEnrol(context.Background(), o, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, mustRead(t, filepath.Join(o.Dir, "node.key"))) {
		t.Fatal("the key was replaced on resume")
	}
}

func TestJoinEnrolRefusesWhenAlreadyEnrolled(t *testing.T) {
	ca := newPKI(t)
	in := newJoinIngress(t, ca)
	o := joinOpts(t, in, mintJoin(t, ca, nil))
	os.WriteFile(filepath.Join(o.Dir, "node.crt"), []byte("x"), 0o644)
	if _, err := JoinEnrol(context.Background(), o, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "already") {
		t.Fatalf("err = %v", err)
	}
}

func TestJoinEnrolRefusesAServerToken(t *testing.T) {
	ca := newPKI(t)
	in := newJoinIngress(t, ca)
	tok := mintJoin(t, ca, func(p map[string]any) {
		p["kind"] = "server"
		delete(p, "grants")
		p["sans"] = []string{"127.0.0.1"}
	})
	if _, err := JoinEnrol(context.Background(), joinOpts(t, in, tok), &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "enrol-server") {
		t.Fatalf("err = %v", err)
	}
}

func TestJoinEnrolRefusesACertForAnotherKey(t *testing.T) {
	ca := newPKI(t)
	in := newJoinIngress(t, ca)
	other := mustKey(t)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/nodes/ca" {
			json.NewEncoder(w).Encode(map[string]string{"ca_pem": string(ca.pem)})
			return
		}
		cert := ca.issueNodeNoT("mac1", &other.PublicKey)
		json.NewEncoder(w).Encode(map[string]any{"cert_pem": string(cert)})
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{ca.serverCert(t)}}
	srv.StartTLS()
	defer srv.Close()
	in.srv = srv
	o := joinOpts(t, in, mintJoin(t, ca, nil))
	if _, err := JoinEnrol(context.Background(), o, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "different key") {
		t.Fatalf("err = %v", err)
	}
	if _, err := os.Stat(filepath.Join(o.Dir, "node.crt")); !os.IsNotExist(err) {
		t.Fatal("installed a cert for another key")
	}
}

func TestParseJoinTokenStrictness(t *testing.T) {
	ca := newPKI(t)
	for name, mut := range map[string]func(map[string]any){
		"unknown field":      func(p map[string]any) { p["x"] = 1 },
		"node with sans":     func(p map[string]any) { p["sans"] = []string{"a"} },
		"missing grants":     func(p map[string]any) { delete(p, "grants") },
		"long ttl":           func(p map[string]any) { p["exp"] = p["iat"].(int64) + 90000 },
		"bad jti":            func(p map[string]any) { p["jti"] = "XYZ" },
		"url with path":      func(p map[string]any) { p["url"] = "https://h/x" },
		"version as bool":    func(p map[string]any) { p["v"] = true },
		"credentials string": func(p map[string]any) { p["grants"].(map[string]any)["credentials"] = "no" },
		"dup engine":         func(p map[string]any) { p["grants"].(map[string]any)["engines"] = []string{"a", "a"} },
	} {
		if _, err := ParseJoinToken(mintJoin(t, ca, mut)); !errors.Is(err, ErrTokenMalformed) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func TestJoinEnrolRefusesAPinnedCAWithAnAppendedCert(t *testing.T) {
	ca, evil := newPKI(t), newPKI(t)
	in := newJoinIngress(t, ca)
	in.extra = evil.pem
	o := joinOpts(t, in, mintJoin(t, ca, nil))
	_, err := JoinEnrol(context.Background(), o, &bytes.Buffer{})
	if err == nil || in.posts != 0 {
		t.Fatalf("err = %v, posts = %d: an appended CA must not be trusted", err, in.posts)
	}
	if _, serr := os.Stat(filepath.Join(o.Dir, "ca.crt")); serr == nil {
		t.Fatal("wrote ca.crt from a bundle")
	}
}

func TestJoinEnrolUnreachableIngressIsNotPending(t *testing.T) {
	ca := newPKI(t)
	in := newJoinIngress(t, ca)
	in.hangup = true
	o := joinOpts(t, in, mintJoin(t, ca, nil))
	now := time.Now()
	o.Now = func() time.Time { now = now.Add(20 * time.Second); return now }
	_, err := JoinEnrol(context.Background(), o, &bytes.Buffer{})
	if err == nil || errors.Is(err, ErrJoinPending) || !strings.Contains(err.Error(), "cannot reach") {
		t.Fatalf("err = %v", err)
	}
}

func TestJoinEnrolNeverRetriesATLSVerificationFailure(t *testing.T) {
	ca, other := newPKI(t), newPKI(t)
	in := &joinIngress{ca: ca}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(in.serve))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{other.serverCert(t)}} // not the pinned CA's
	srv.StartTLS()
	t.Cleanup(srv.Close)
	in.srv = srv
	o := joinOpts(t, in, mintJoin(t, ca, nil))
	_, err := JoinEnrol(context.Background(), o, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "TLS verification") {
		t.Fatalf("err = %v", err)
	}
	if in.posts != 0 {
		t.Fatalf("posts = %d: the handshake should fail before any request", in.posts)
	}
}

func TestJoinEnrolQueuedThenUnreachableIsStillPending(t *testing.T) {
	ca := newPKI(t)
	in := newJoinIngress(t, ca)
	in.pending = 1
	o := joinOpts(t, in, mintJoin(t, ca, nil))
	now := time.Now()
	o.Now = func() time.Time { now = now.Add(20 * time.Second); return now }
	o.Sleep = func(context.Context, time.Duration) bool {
		in.mu.Lock()
		in.hangup = true
		in.mu.Unlock()
		return true
	}
	if _, err := JoinEnrol(context.Background(), o, &bytes.Buffer{}); !errors.Is(err, ErrJoinPending) {
		t.Fatalf("err = %v, want pending (the enrolment was queued)", err)
	}
}

func TestJoinEnrolPersistent503IsNotPending(t *testing.T) {
	ca := newPKI(t)
	in := newJoinIngress(t, ca)
	in.status = 503
	o := joinOpts(t, in, mintJoin(t, ca, nil))
	now := time.Now()
	o.Now = func() time.Time { now = now.Add(20 * time.Second); return now }
	_, err := JoinEnrol(context.Background(), o, &bytes.Buffer{})
	if err == nil || errors.Is(err, ErrJoinPending) || !strings.Contains(err.Error(), "unavailable") {
		t.Fatalf("err = %v", err)
	}
}
