package agent

// Join-token enrolment: `blastbox-agent enrol --token-file -`. The CA host mints a single-use,
// short-lived token that binds this node's id and grants (blastbox pki join-token create); the
// agent generates its key HERE, sends a CSR with the token to the ingress, and installs the
// certificate the CA host signs. Design: docs/superpowers/specs/2026-12-16-join-token-enrolment.md.

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/wmetcalf/blastbox/agent/internal/config"
	"github.com/wmetcalf/blastbox/agent/internal/wire"
)

// Join-token constants; they mirror blastbox.host.node_enrol.
const (
	JoinTokenPrefix   = "bbjt1"
	joinTokenDomain   = "blastbox/join-token/v1"
	maxJoinTokenChars = 4096
	joinMinTTL        = 60
	joinMaxTTL        = 24 * 3600
	joinMaxDays       = 30
)

// Token verification failures, matching the conformance verdicts.
var (
	ErrTokenMalformed = errors.New("join token is malformed")
	ErrTokenSignature = errors.New("join token does not verify under the CA")
	ErrTokenPin       = errors.New("join token's ca pin does not name the CA that signed it")
	ErrTokenExpired   = errors.New("join token has expired; mint a new one on the CA host")
)

var (
	jtiRE       = regexp.MustCompile(`^[0-9a-f]{32}$`)
	sha256HexRE = regexp.MustCompile(`^[0-9a-f]{64}$`)
	grantNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	b64urlRE    = regexp.MustCompile(`^[A-Za-z0-9_-]*$`)
)

// JoinGrants is a node token's grant set.
type JoinGrants struct {
	Engines     []string `json:"engines"`
	Tiers       []string `json:"tiers"`
	Runtimes    []string `json:"runtimes"`
	Credentials bool     `json:"credentials"`
}

// JoinToken is a parsed token payload.
type JoinToken struct {
	V      int         `json:"v"`
	Kind   string      `json:"kind"`
	JTI    string      `json:"jti"`
	Sub    string      `json:"sub"`
	IAT    int64       `json:"iat"`
	Exp    int64       `json:"exp"`
	Days   int         `json:"days"`
	CA     string      `json:"ca"`
	URL    string      `json:"url,omitempty"`
	Grants *JoinGrants `json:"grants,omitempty"`
	Sans   []string    `json:"sans,omitempty"`

	raw []byte
	sig []byte
}

func b64urlDecode(s string) ([]byte, error) {
	if !b64urlRE.MatchString(s) {
		return nil, errors.New("not unpadded base64url")
	}
	return base64.RawURLEncoding.DecodeString(s)
}

func distinct(xs []string, ok func(string) bool) bool {
	seen := map[string]bool{}
	for _, x := range xs {
		if seen[x] || !ok(x) {
			return false
		}
		seen[x] = true
	}
	return true
}

// ParseJoinToken splits and validates a token's SHAPE without verifying its signature.
func ParseJoinToken(token string) (*JoinToken, error) {
	token = strings.TrimSpace(token)
	if len(token) > maxJoinTokenChars {
		return nil, fmt.Errorf("%w: too long", ErrTokenMalformed)
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] != JoinTokenPrefix {
		return nil, fmt.Errorf("%w: expected %s.<payload>.<signature>", ErrTokenMalformed, JoinTokenPrefix)
	}
	raw, err := b64urlDecode(parts[1])
	if err != nil {
		return nil, fmt.Errorf("%w: payload: %v", ErrTokenMalformed, err)
	}
	sig, err := b64urlDecode(parts[2])
	if err != nil {
		return nil, fmt.Errorf("%w: signature: %v", ErrTokenMalformed, err)
	}
	// Every field present exactly as the kind requires; nothing unknown.
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return nil, fmt.Errorf("%w: payload is not a JSON object", ErrTokenMalformed)
	}
	var t JoinToken
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&t); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrTokenMalformed, err)
	}
	bad := func(why string) (*JoinToken, error) { return nil, fmt.Errorf("%w: %s", ErrTokenMalformed, why) }
	want := []string{"v", "kind", "jti", "sub", "iat", "exp", "days", "ca"}
	switch t.Kind {
	case "node":
		want = append(want, "grants")
		if _, ok := fields["sans"]; ok {
			return bad("a node token carries no sans")
		}
	case "server":
		want = append(want, "sans")
		if _, ok := fields["grants"]; ok {
			return bad("a server token carries no grants")
		}
	default:
		return bad("kind must be node or server")
	}
	for _, k := range want {
		if _, ok := fields[k]; !ok {
			return bad("missing " + k)
		}
	}
	if string(fields["v"]) != "1" {
		return bad("unsupported version")
	}
	if !jtiRE.MatchString(t.JTI) {
		return bad("jti")
	}
	if !nodeIDRE.MatchString(t.Sub) {
		return bad("sub must be a node id")
	}
	if !(0 < t.IAT && t.IAT < t.Exp) || t.Exp-t.IAT < joinMinTTL || t.Exp-t.IAT > joinMaxTTL {
		return bad("token lifetime")
	}
	if t.Days < 1 || t.Days > joinMaxDays {
		return bad("days")
	}
	if !sha256HexRE.MatchString(t.CA) {
		return bad("ca")
	}
	if _, ok := fields["url"]; ok {
		if err := config.CheckIngress(t.URL); err != nil || strings.HasSuffix(t.URL, "/") {
			return bad("url must be a bare https://host[:port]")
		}
	}
	if t.Kind == "node" {
		g := t.Grants
		if g == nil || g.Engines == nil || g.Tiers == nil || g.Runtimes == nil {
			return bad("grants must have engines, tiers, runtimes, credentials")
		}
		var gf map[string]json.RawMessage
		_ = json.Unmarshal(fields["grants"], &gf)
		if len(gf) != 4 {
			return bad("grants must have exactly engines, tiers, runtimes, credentials")
		}
		if string(gf["credentials"]) != "true" && string(gf["credentials"]) != "false" {
			return bad("grants.credentials must be a boolean")
		}
		if !distinct(g.Engines, grantNameRE.MatchString) || !distinct(g.Tiers, grantNameRE.MatchString) ||
			// runtime names: shape only here; the CA host checks them against its own list
			!distinct(g.Runtimes, grantNameRE.MatchString) {
			return bad("grant names")
		}
	} else {
		if len(t.Sans) < 1 || len(t.Sans) > 16 || !distinct(t.Sans, func(s string) bool { return s != "" }) {
			return bad("sans")
		}
	}
	t.raw, t.sig = raw, sig
	return &t, nil
}

// SignedMessage is the exact bytes the CA signed.
func (t *JoinToken) SignedMessage() []byte {
	return append([]byte(joinTokenDomain+"\x00"), t.raw...)
}

// Verify checks the signature against caPEM (the pinned CA), the pin, and expiry at now.
func (t *JoinToken) Verify(caPEM []byte, now time.Time) error {
	blk, _ := pem.Decode(caPEM)
	if blk == nil || blk.Type != "CERTIFICATE" {
		return errors.New("CA: no CERTIFICATE PEM block")
	}
	ca, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return fmt.Errorf("CA: %w", err)
	}
	pub, ok := ca.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return ErrTokenSignature
	}
	sum := sha256.Sum256(t.SignedMessage())
	if !ecdsa.VerifyASN1(pub, sum[:], t.sig) {
		return ErrTokenSignature
	}
	pin := sha256.Sum256(ca.Raw)
	if hex.EncodeToString(pin[:]) != t.CA {
		return ErrTokenPin
	}
	if now.Unix() > t.Exp {
		return ErrTokenExpired
	}
	return nil
}

// JoinOptions are the inputs of JoinEnrol.
type JoinOptions struct {
	next             bool // RejoinExpired holds the certificate lock
	IngressInterface string
	Token            string        // the token text
	Ingress          string        // "" = the token's url
	Dir              string        // node.key, node.csr, node.crt and ca.crt (or node-ca.crt) go here
	CAFile           string        // "" = the pinned CA verifies the ingress's TLS too
	Wait             time.Duration // how long to wait for the CA host to sign
	Now              func() time.Time
	Sleep            func(context.Context, time.Duration) bool
	// Insecure is the transport for the ONE unverified request (fetching the pinned CA); tests
	// replace it. nil = a TLS client that skips verification (the pin is the check).
	Insecure *http.Client
}

// ErrJoinPending is returned when Wait ran out before the CA host signed; re-running resumes.
var ErrJoinPending = errors.New("enrolment pending: the CA host signs on its next `blastbox pki renew-pending` run; re-run this command to resume (the same key is reused)")

// JoinResult says where things were written.
type JoinResult struct {
	NodeID, Ingress, KeyPath, CertPath, CAPath, NodeCAPath string
	NotAfter                                               time.Time
}

func (o JoinOptions) httpClient(tlsCfg *tls.Config) *http.Client {
	return &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			Proxy:               nil,
			TLSClientConfig:     tlsCfg,
			DialContext:         wire.IngressDialer(o.IngressInterface, 10*time.Second).DialContext,
			TLSHandshakeTimeout: 10 * time.Second,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return wire.ErrRedirect },
	}
}

func getJSON(ctx context.Context, hc *http.Client, method, u string, body any) (int, http.Header, map[string]any, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, nil, nil, err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return 0, nil, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "blastbox-agent/"+Version)
	resp, err := hc.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return 0, nil, nil, err
	}
	doc := map[string]any{}
	_ = json.Unmarshal(raw, &doc)
	return resp.StatusCode, resp.Header, doc, nil
}

// pinOf hashes the ONE certificate in caPEM. More than one block (or trailing non-whitespace)
// is refused: the pin covers one certificate, so anything appended to it -- an interposer's
// own CA -- would otherwise be trusted and persisted alongside the pinned one.
func pinOf(caPEM []byte) (string, error) {
	blk, rest := pem.Decode(caPEM)
	if blk == nil || blk.Type != "CERTIFICATE" {
		return "", errors.New("no CERTIFICATE PEM block")
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return "", errors.New("more than one PEM block where exactly one CA certificate belongs")
	}
	if _, err := x509.ParseCertificate(blk.Bytes); err != nil {
		return "", err
	}
	sum := sha256.Sum256(blk.Bytes)
	return hex.EncodeToString(sum[:]), nil
}

// isCertError reports a TLS verification failure: never retried, because it means the
// ingress is not the one the pinned CA vouches for.
func isCertError(err error) bool {
	var cv *tls.CertificateVerificationError
	var ua x509.UnknownAuthorityError
	var ci x509.CertificateInvalidError
	var he x509.HostnameError
	return errors.As(err, &cv) || errors.As(err, &ua) || errors.As(err, &ci) || errors.As(err, &he)
}

// pinnedCA returns the node CA (whose sha256 is the token's pin) and the TLS config for the
// ingress. Without CAFile the CA is fetched over an UNVERIFIED connection and accepted only if
// it hashes to the pin; every later request verifies TLS against it, so an interposer that
// served the right CA still cannot complete the handshake.
func pinnedCA(ctx context.Context, o JoinOptions, ingress, pin string, host string) ([]byte, *tls.Config, error) {
	var fetch *http.Client
	var tlsCfg *tls.Config
	if o.CAFile != "" {
		local, err := os.ReadFile(o.CAFile)
		if err != nil {
			return nil, nil, fmt.Errorf("--ca-file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(local) {
			return nil, nil, errors.New("--ca-file holds no certificate")
		}
		tlsCfg = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12, ServerName: host}
		if p, err := pinOf(local); err == nil && p == pin {
			return local, tlsCfg, nil
		}
		fetch = o.httpClient(tlsCfg)
	} else {
		fetch = o.Insecure
		if fetch == nil {
			fetch = o.httpClient(&tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}) //nolint:gosec // checked by the pin
		}
	}
	st, _, doc, err := getJSON(ctx, fetch, http.MethodGet, ingress+"/v1/nodes/ca?sha256="+pin, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("fetching the CA: %w", err)
	}
	s, _ := doc["ca_pem"].(string)
	if st != http.StatusOK || s == "" {
		return nil, nil, fmt.Errorf("the ingress has no trust anchor matching the token's pin (HTTP %d)", st)
	}
	caPEM := []byte(s)
	if p, err := pinOf(caPEM); err != nil || p != pin {
		return nil, nil, errors.New("the CA the ingress served does not match the token's pin; refusing (wrong URL, or something is interposing)")
	}
	if tlsCfg == nil {
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM(caPEM)
		tlsCfg = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12, ServerName: host}
	}
	return caPEM, tlsCfg, nil
}

// loadOrCreateKey reuses node.key (an `init --node-id` or an interrupted enrol left it) or
// creates it, 0600, exclusively.
func loadOrCreateKey(path string) (*ecdsa.PrivateKey, bool, error) {
	if _, err := os.Lstat(path); err == nil {
		k, err := wire.LoadKey(path)
		if err != nil {
			return nil, false, fmt.Errorf("%s exists but is not a usable P-256 key: %w", path, err)
		}
		return k, true, nil
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, false, err
	}
	if err := writeKeyExcl(path, k); err != nil {
		return nil, false, fmt.Errorf("node.key: %w", err)
	}
	return k, false, nil
}

func retryAfterOr(h http.Header, def time.Duration) time.Duration {
	if h != nil {
		if s, err := strconv.Atoi(h.Get("Retry-After")); err == nil && s > 0 {
			d := time.Duration(s) * time.Second
			if d > 30*time.Second {
				d = 30 * time.Second
			}
			return d
		}
	}
	return def
}

// JoinEnrol enrols this node with a join token. The key is generated here and never sent.
func JoinEnrol(ctx context.Context, o JoinOptions, w io.Writer) (*JoinResult, error) {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Sleep == nil {
		o.Sleep = realSleep
	}
	t, err := ParseJoinToken(o.Token)
	if err != nil {
		return nil, err
	}
	if t.Kind != "node" {
		return nil, errors.New("this is a server token; use `blastbox pki enrol-server` on the engine host")
	}
	ingress := strings.TrimRight(o.Ingress, "/")
	if ingress == "" {
		ingress = t.URL
	}
	if err := config.CheckIngress(ingress); err != nil {
		return nil, fmt.Errorf("no usable ingress URL (pass --ingress, or mint the token with --url): %w", err)
	}
	u, _ := url.Parse(ingress)
	if o.Dir == "" || !filepath.IsAbs(o.Dir) {
		return nil, errors.New("--dir must be an absolute path")
	}
	certPath := filepath.Join(o.Dir, "node.crt")
	if o.next {
		certPath += ".next"
	}
	if _, err := os.Lstat(certPath); err == nil {
		return nil, fmt.Errorf("%s already exists: this node is enrolled. Renewal is automatic; to re-enrol, have the CA host revoke the node, then remove node.crt and node.key", certPath)
	}
	caPEM, tlsCfg, err := pinnedCA(ctx, o, ingress, t.CA, u.Hostname())
	if err != nil {
		return nil, err
	}
	if err := t.Verify(caPEM, o.Now()); err != nil && !errors.Is(err, ErrTokenExpired) {
		return nil, err // an expired token may still fetch a certificate already issued
	}
	if err := os.MkdirAll(o.Dir, 0o700); err != nil {
		return nil, err
	}
	if err := os.Chmod(o.Dir, 0o700); err != nil {
		return nil, err
	}
	keyPath := filepath.Join(o.Dir, "node.key")
	if o.next {
		keyPath += ".next"
	}
	k, reused, err := loadOrCreateKey(keyPath)
	if err != nil {
		return nil, err
	}
	if reused {
		fmt.Fprintf(w, "using the existing key %s\n", keyPath)
	} else {
		fmt.Fprintf(w, "generated %s (private, mode 0600; it never leaves this host)\n", keyPath)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: t.Sub}, SignatureAlgorithm: x509.ECDSAWithSHA256,
	}, k)
	if err != nil {
		return nil, err
	}
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
	if err := writeFileAtomic(filepath.Join(o.Dir, "node.csr"), csrPEM, 0o644); err != nil {
		return nil, err
	}
	hc := o.httpClient(tlsCfg)
	deadline := o.Now().Add(o.Wait)
	body := map[string]string{"token": strings.TrimSpace(o.Token), "csr_pem": string(csrPEM)}
	said := false
	var doc map[string]any
	var lastErr error
	var lastStatus int
	for {
		st, hdr, d, err := getJSON(ctx, hc, http.MethodPost, ingress+"/v1/nodes/enrol", body)
		doc = d
		if err == nil && st == http.StatusOK {
			break
		}
		if err != nil && isCertError(err) {
			return nil, fmt.Errorf("the ingress failed TLS verification against the pinned CA: %w", err)
		}
		lastErr, lastStatus = err, st
		retry := err != nil || st == http.StatusAccepted || st == 502 || st == 503 || st == 504
		if !retry {
			detail, _ := d["detail"].(string)
			return nil, fmt.Errorf("enrolment refused (HTTP %d): %s", st, detail)
		}
		if st == http.StatusAccepted && !said {
			fmt.Fprintln(w, "queued; waiting for the CA host to sign (it does so on its renew-pending timer)")
			said = true
		}
		if !o.Now().Before(deadline) {
			if !said { // never queued as far as we know: not "pending"
				if lastErr != nil {
					return nil, fmt.Errorf("cannot reach the ingress: %w", lastErr)
				}
				return nil, fmt.Errorf("the ingress is unavailable (HTTP %d)", lastStatus)
			}
			return nil, ErrJoinPending
		}
		if !o.Sleep(ctx, retryAfterOr(hdr, 15*time.Second)) {
			return nil, ctx.Err()
		}
	}
	certStr, _ := doc["cert_pem"].(string)
	raw := []byte(certStr)
	nodeID, notAfter, err := config.CheckNodeCert(raw, caPEM, o.Now())
	if err != nil {
		return nil, fmt.Errorf("the ingress returned an unusable certificate: %w", err)
	}
	pub, _, err := certPub(raw)
	if err != nil || !pub.Equal(&k.PublicKey) {
		return nil, errors.New("the ingress returned a certificate for a different key; refusing it")
	}
	if nodeID != t.Sub {
		return nil, fmt.Errorf("the ingress returned a certificate for %q, not %q", nodeID, t.Sub)
	}
	res := &JoinResult{NodeID: nodeID, Ingress: ingress, KeyPath: keyPath, CertPath: certPath, NotAfter: notAfter}
	// The node CA is ca.crt when it also verifies the ingress's TLS (no --ca-file); otherwise it
	// is node-ca.crt and the --ca-file stays the TLS CA (config: ca_file + node_ca_file).
	if o.CAFile == "" {
		res.CAPath = filepath.Join(o.Dir, "ca.crt")
	} else {
		res.CAPath = o.CAFile
		res.NodeCAPath = filepath.Join(o.Dir, "node-ca.crt")
	}
	caOut := res.CAPath
	if res.NodeCAPath != "" {
		caOut = res.NodeCAPath
	}
	if prev, err := os.ReadFile(caOut); err == nil {
		if p, err := pinOf(prev); err != nil || p != t.CA {
			return nil, fmt.Errorf("%s is a different CA; refusing to replace it", caOut)
		}
	} else if err := writeFileAtomic(caOut, caPEM, 0o644); err != nil {
		return nil, err
	}
	if err := writeFileAtomic(certPath, raw, 0o644); err != nil {
		return nil, err
	}
	os.Remove(filepath.Join(o.Dir, "node.csr"))
	fmt.Fprintf(w, "enrolled %s: certificate %s (not after %s)\n", nodeID, certPath, notAfter.UTC().Format(time.RFC3339))
	if g := t.Grants; g != nil {
		fmt.Fprintf(w, "  grants: engines=%v tiers=%v runtimes=%v credentials=%v\n", g.Engines, g.Tiers, g.Runtimes, g.Credentials)
	}
	return res, nil
}
