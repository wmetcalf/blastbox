package wire

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"flag"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/wmetcalf/blastbox/agent/internal/canon"
	"github.com/wmetcalf/blastbox/agent/internal/config"
	"github.com/wmetcalf/blastbox/agent/internal/conformance"
)

var updateGoObservation = flag.Bool("update-go-observation", false,
	"rewrite conformance/v2/"+goObservationFile+" (then refresh SHA256SUMS with scripts/gen_conformance.py --version v2)")

// goObservationFile is the committed-once file of Go-signed observations; the generator's
// --check verifies every entry with node_observation.verify_observation.
const goObservationFile = "node_observation_go_signed.json"

// obsCert is the committed node cert the generator's own observation vector uses.
const obsCert = "v2_without_wg"

type obsVector struct {
	Domain         string          `json:"domain"`
	MaxHeaderBytes int             `json:"max_header_bytes"`
	Cert           string          `json:"cert"`
	Doc            json.RawMessage `json:"doc"`
	CanonicalHex   string          `json:"canonical_hex"`
	Header         string          `json:"header"`
	Cases          map[string]struct {
		Header string            `json:"header"`
		Bound  map[string]string `json:"bound"`
	} `json:"cases"`
	Verdicts map[string]string `json:"verdicts"`
}

type goObsEntry struct {
	Header string            `json:"header"`
	Bound  map[string]string `json:"bound"`
}

type goObsFile struct {
	Cert     string       `json:"cert"`
	GoSigned []goObsEntry `json:"go_signed"`
}

func obsPub(t *testing.T, certFile string) *ecdsa.PublicKey {
	t.Helper()
	blk, _ := pem.Decode(readFile(t, conformance.PathV2("node_certs", certFile)))
	if blk == nil {
		t.Fatal("no PEM in", certFile)
	}
	c, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return c.PublicKey.(*ecdsa.PublicKey)
}

// splitObs is the verifier's view of a header: unpadded base64url payload "." signature, the
// signature over domain || 0x00 || payload. It returns the payload when the signature verifies.
func splitObs(t *testing.T, pub *ecdsa.PublicKey, header string) ([]byte, bool) {
	t.Helper()
	parts := strings.Split(header, ".")
	if len(parts) != 2 || strings.Contains(header, "=") {
		t.Fatalf("header is not two unpadded base64url parts: %d parts", len(parts))
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatal(err)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(append(append([]byte("blastbox/node-observation/v2"), 0), payload...))
	return payload, ecdsa.VerifyASN1(pub, h[:], sig)
}

func obsDocOf(t *testing.T, payload []byte) map[string]any {
	t.Helper()
	d := json.NewDecoder(bytes.NewReader(payload))
	d.UseNumber()
	var doc map[string]any
	if err := d.Decode(&doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

func sortedKeys(m map[string]any) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

// The agent's doc has exactly these keys: no net block (a pull node runs offline).
var obsKeys = []string{"claim_id", "finished_at_ms", "input_sha256", "job_id", "node_id",
	"output_tar_sha256", "sandbox", "started_at_ms", "v", "worker_runtime"}

func TestObservationCanonicalMatchesVector(t *testing.T) {
	var v obsVector
	if err := conformance.ReadJSONV2("node_observation.json", &v); err != nil {
		t.Fatal(err)
	}
	if v.Domain != observationDomain || v.MaxHeaderBytes != maxObservationHeader {
		t.Fatalf("domain %q / max %d differ from the agent's", v.Domain, v.MaxHeaderBytes)
	}
	if got, err := canon.MarshalJSONText(v.Doc); err != nil || hex.EncodeToString(got) != v.CanonicalHex {
		t.Fatalf("canonical(doc) differs from canonical_hex: %v", err)
	}
	pub := obsPub(t, v.Cert)
	c, ok := v.Cases["ok_without_net"]
	if !ok || v.Verdicts["ok_without_net"] != "ok" {
		t.Fatal("vector has no ok_without_net case")
	}
	want, ok := splitObs(t, pub, c.Header)
	if !ok {
		t.Fatal("the Python-signed ok_without_net header does not verify in Go")
	}
	o := Observation{
		JobID: c.Bound["job_id"], ClaimID: c.Bound["claim_id"], NodeID: c.Bound["node_id"],
		InputSHA256: c.Bound["input_sha256"], OutputTarSHA256: c.Bound["output_tar_sha256"],
		Sandbox: "nsjail", StartedAtMs: 1000, FinishedAtMs: 2000,
	}
	got, err := o.Canonical()
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("Go canonical doc\n %s\nwant\n %s (%v)", got, want, err)
	}
	key, err := LoadKey(conformance.PathV2("node_certs", obsCert+".key"))
	if err != nil {
		t.Fatal(err)
	}
	hdr, err := SignObservation(key, o)
	if err != nil {
		t.Fatal(err)
	}
	if p, ok := splitObs(t, pub, hdr); !ok || !bytes.Equal(p, want) {
		t.Fatal("Go-signed header does not verify over the vector's payload")
	}
	// The signature is randomised (Python's vector is RFC 6979); the payload part is identical.
	if strings.Split(hdr, ".")[0] != strings.Split(c.Header, ".")[0] {
		t.Fatal("payload part differs from the Python reference")
	}
}

func TestObservationRefusesWhatTheVerifierWouldDrop(t *testing.T) {
	key, err := LoadKey(conformance.PathV2("node_certs", obsCert+".key"))
	if err != nil {
		t.Fatal(err)
	}
	ok := Observation{JobID: "j", ClaimID: "c", NodeID: "n", InputSHA256: strings.Repeat("a", 64),
		OutputTarSHA256: strings.Repeat("b", 64), Sandbox: "seatbelt", StartedAtMs: 1, FinishedAtMs: 2}
	if _, err := SignObservation(key, ok); err != nil {
		t.Fatal(err)
	}
	for name, mut := range map[string]func(*Observation){
		"docker sandbox":   func(o *Observation) { o.Sandbox = "docker" },
		"empty sandbox":    func(o *Observation) { o.Sandbox = "" },
		"upper input hash": func(o *Observation) { o.InputSHA256 = strings.Repeat("A", 64) },
		"short tar hash":   func(o *Observation) { o.OutputTarSHA256 = "ab" },
		"negative start":   func(o *Observation) { o.StartedAtMs = -1 },
		"empty claim":      func(o *Observation) { o.ClaimID = "" },
		"oversized header": func(o *Observation) { o.ClaimID = strings.Repeat("x", maxObservationHeader) },
	} {
		o := ok
		mut(&o)
		if _, err := SignObservation(key, o); err == nil {
			t.Errorf("%s: signed", name)
		}
	}
	if _, err := SignObservation(nil, ok); err == nil {
		t.Error("nil key signed")
	}
}

// TestObservationSignatureVerifiesInPython checks the Go-signed half of the observation vectors
// (written with -update-go-observation) on the Go side. The Python half is CI's
// scripts/gen_conformance.py --check, which replays every entry through verify_observation and
// requires verdict "ok".
func TestObservationSignatureVerifiesInPython(t *testing.T) {
	if *updateGoObservation {
		writeGoObservations(t)
	}
	var f goObsFile
	if err := conformance.ReadJSONV2(goObservationFile, &f); err != nil {
		t.Fatalf("%v (write it with -update-go-observation)", err)
	}
	if f.Cert != obsCert+".crt" || len(f.GoSigned) == 0 {
		t.Fatalf("cert %q, %d entries", f.Cert, len(f.GoSigned))
	}
	pub := obsPub(t, f.Cert)
	sandboxes := map[string]bool{}
	for i, e := range f.GoSigned {
		payload, ok := splitObs(t, pub, e.Header)
		if !ok {
			t.Fatalf("go_signed[%d] does not verify", i)
		}
		doc := obsDocOf(t, payload)
		if got := sortedKeys(doc); strings.Join(got, ",") != strings.Join(obsKeys, ",") {
			t.Fatalf("go_signed[%d] keys %v", i, got)
		}
		for k, v := range e.Bound {
			if doc[k] != v {
				t.Fatalf("go_signed[%d]: %s is %v, bound %q", i, k, doc[k], v)
			}
		}
		if len(e.Bound) != 5 {
			t.Fatalf("go_signed[%d]: bound has %d fields", i, len(e.Bound))
		}
		sandboxes[doc["sandbox"].(string)] = true
		// The doc is exactly what the agent builds today from those fields.
		st, _ := doc["started_at_ms"].(json.Number).Int64()
		fin, _ := doc["finished_at_ms"].(json.Number).Int64()
		re, err := Observation{JobID: e.Bound["job_id"], ClaimID: e.Bound["claim_id"],
			NodeID: e.Bound["node_id"], InputSHA256: e.Bound["input_sha256"],
			OutputTarSHA256: e.Bound["output_tar_sha256"], Sandbox: doc["sandbox"].(string),
			StartedAtMs: st, FinishedAtMs: fin}.Canonical()
		if err != nil || !bytes.Equal(re, payload) {
			t.Fatalf("go_signed[%d] is not the agent's current canonical doc", i)
		}
	}
	if !sandboxes["seatbelt"] || !sandboxes["nsjail"] {
		t.Fatalf("go_signed must cover both sandboxes, has %v", sandboxes)
	}
}

func writeGoObservations(t *testing.T) {
	t.Helper()
	key, err := LoadKey(conformance.PathV2("node_certs", obsCert+".key"))
	if err != nil {
		t.Fatal(err)
	}
	h := func(s string) string { x := sha256.Sum256([]byte(s)); return hex.EncodeToString(x[:]) }
	var entries []goObsEntry
	for _, o := range []Observation{
		{JobID: "job-1", ClaimID: "claim-1", NodeID: "node-v2", InputSHA256: h("input"),
			OutputTarSHA256: h("tar"), Sandbox: "seatbelt", StartedAtMs: 1000, FinishedAtMs: 2000},
		// non-ASCII claim id (escaped as \uXXXX, astral as a surrogate pair) and ms-scale times
		{JobID: "job-7f3a.x_y", ClaimID: "cläim-\U0001F600", NodeID: "node-v2",
			InputSHA256: h("the sample"), OutputTarSHA256: h(""), Sandbox: "nsjail",
			StartedAtMs: 1764460800123, FinishedAtMs: 1764460861999},
	} {
		hdr, err := SignObservation(key, o)
		if err != nil {
			t.Fatal(err)
		}
		entries = append(entries, goObsEntry{Header: hdr, Bound: map[string]string{
			"job_id": o.JobID, "claim_id": o.ClaimID, "node_id": o.NodeID,
			"input_sha256": o.InputSHA256, "output_tar_sha256": o.OutputTarSHA256}})
	}
	// Through a generic value so keys come out sorted, as the generator's _dumps does.
	raw, _ := json.Marshal(goObsFile{Cert: obsCert + ".crt", GoSigned: entries})
	var generic map[string]any
	if err := json.Unmarshal(raw, &generic); err != nil {
		t.Fatal(err)
	}
	out, err := conformance.Dumps(generic)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(conformance.PathV2(goObservationFile), out, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Log("wrote " + goObservationFile + "; refresh SHA256SUMS with: " +
		".venv/bin/python scripts/gen_conformance.py --version v2")
}

// The result upload carries a signed v2 observation bound to the claim, the node, the input
// the agent verified, and the exact bytes it uploaded; times match the time headers.
func TestUploadSendsObservationHeader(t *testing.T) {
	f, c := setup(t)
	tar := filepath.Join(t.TempDir(), "r.tar")
	tarBytes := []byte("TARBYTES-\x00\xff")
	os.WriteFile(tar, tarBytes, 0o600)
	var hdrs []http.Header
	var bodies [][]byte
	f.handler = func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method == "PUT" {
			hdrs = append(hdrs, r.Header.Clone())
			bodies = append(bodies, f.bodies["PUT /v1/nodes/jobs/j1/result"])
			if len(hdrs) == 1 { // the first try loses its session: the replay must carry it too
				w.WriteHeader(401)
				return true
			}
			w.WriteHeader(202)
			w.Write([]byte(`{"status":"accepted"}`))
			return true
		}
		return false
	}
	in := sum([]byte("the input"))
	cl := &Claim{JobID: "j1", ClaimID: "c1", Receipt: "r1"}
	start := time.Now().Add(-time.Minute)
	o, err := c.PutResult(context.Background(), cl, tar, ResultMeta{
		WorkerRuntime: "seatbelt", StartedAt: start, FinishedAt: time.Now(), InputSHA256: in})
	if err != nil || o.Status != "accepted" || len(hdrs) != 2 {
		t.Fatalf("%+v %v puts=%d", o, err, len(hdrs))
	}
	for i, h := range hdrs {
		obs := h.Get(ObservationHeader)
		if obs == "" || len(obs) > maxObservationHeader {
			t.Fatalf("put %d: observation header missing or oversized (%d)", i, len(obs))
		}
		payload, ok := splitObs(t, f.pub, obs)
		if !ok {
			t.Fatalf("put %d: observation does not verify under the node cert", i)
		}
		if got, want := h.Get(NodeCertSHA256Header), certFileDigest(t, f); got != want {
			t.Fatalf("put %d: %s = %q, want sha256(DER) %q", i, NodeCertSHA256Header, got, want)
		}
		doc := obsDocOf(t, payload)
		if got := sortedKeys(doc); strings.Join(got, ",") != strings.Join(obsKeys, ",") {
			t.Fatalf("keys %v", got)
		}
		want := map[string]string{"job_id": "j1", "claim_id": "c1", "node_id": "node-v2",
			"input_sha256": in, "output_tar_sha256": sum(bodies[i]),
			"sandbox": "seatbelt", "worker_runtime": "seatbelt",
			"started_at_ms":  h.Get("x-blastbox-started-at-ms"),
			"finished_at_ms": h.Get("x-blastbox-finished-at-ms"), "v": "2"}
		for k, v := range want {
			if s, _ := doc[k].(string); s != v && doc[k] != json.Number(v) {
				t.Errorf("put %d: %s = %v, want %s", i, k, doc[k], v)
			}
		}
		if !bytes.Equal(bodies[i], tarBytes) {
			t.Fatalf("put %d: body differs from the tar", i)
		}
		if _, err := strconv.ParseInt(h.Get("x-blastbox-started-at-ms"), 10, 64); err != nil {
			t.Fatal(err)
		}
	}
}

// No observation is better than one the verifier will drop: without the input hash (a result
// recorded by an older agent) or with a runtime outside seatbelt/nsjail, the header is omitted
// and the upload still goes.
func TestUploadOmitsObservationItCannotBind(t *testing.T) {
	for name, meta := range map[string]ResultMeta{
		"no input hash": {WorkerRuntime: "seatbelt", StartedAt: time.Now(), FinishedAt: time.Now()},
		"no runtime":    {StartedAt: time.Now(), FinishedAt: time.Now(), InputSHA256: sum(nil)},
		"no times":      {WorkerRuntime: "nsjail", InputSHA256: sum(nil)},
		"other runtime": {WorkerRuntime: "docker", StartedAt: time.Now(), FinishedAt: time.Now(), InputSHA256: sum(nil)},
	} {
		f, c := setup(t)
		tar := filepath.Join(t.TempDir(), "r.tar")
		os.WriteFile(tar, []byte("T"), 0o600)
		var got http.Header
		f.handler = func(w http.ResponseWriter, r *http.Request) bool {
			if r.Method == "PUT" {
				got = r.Header.Clone()
				w.WriteHeader(202)
				w.Write([]byte(`{"status":"accepted"}`))
				return true
			}
			return false
		}
		if _, err := c.PutResult(context.Background(), &Claim{JobID: "j1", ClaimID: "c1", Receipt: "r1"}, tar, meta); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got == nil || got.Get(ObservationHeader) != "" {
			t.Errorf("%s: header %q", name, got.Get(ObservationHeader))
		}
		if _, present := got[http.CanonicalHeaderKey(NodeCertSHA256Header)]; present {
			t.Errorf("%s: cert selector sent without an observation", name)
		}
	}
}

// certFileDigest is sha256(DER) of the fixture node cert, computed independently of the client.
func certFileDigest(t *testing.T, _ *fake) string {
	t.Helper()
	blk, _ := pem.Decode(readFile(t, conformance.Path("node_certs", "v2_without_wg.crt")))
	sum := sha256.Sum256(blk.Bytes)
	return hex.EncodeToString(sum[:])
}

// A renewal overlap: the client holds the pre-renewal key and cert. When the files on disk are
// swapped to a renewed pair mid-job, the observation is still signed by the old key and the
// header still names the OLD cert (snapshotted together), never the one on disk now.
func TestCertSelectorFollowsTheSigningKeyAcrossRenewalSwap(t *testing.T) {
	ca := newCA(t, "test ingress CA")
	f := newFake(t, ca)
	dir := t.TempDir()
	caFile := filepath.Join(dir, "ca.pem")
	os.WriteFile(caFile, ca.pem, 0o600)
	cfg := &config.Config{Ingress: f.srv.URL, CAFile: caFile,
		CertFile: filepath.Join(dir, "node.crt"), KeyFile: filepath.Join(dir, "node.key")}
	os.WriteFile(cfg.CertFile, readFile(t, conformance.Path("node_certs", "v2_without_wg.crt")), 0o600)
	os.WriteFile(cfg.KeyFile, readFile(t, conformance.Path("node_certs", "v2_without_wg.key")), 0o600)
	c, err := New(cfg, "blastbox-agent/0.0.0 (test/test)")
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode(readFile(t, cfg.CertFile))
	oldCert, _ := x509.ParseCertificate(blk.Bytes)
	f.pub = oldCert.PublicKey.(*ecdsa.PublicKey)
	oldDigest := certFileDigest(t, f)

	// Renewal lands: new key + new cert replace the files on disk.
	nk, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(77), Subject: pkix.Name{CommonName: "node-v2"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	nder, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &nk.PublicKey, nk)
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(cfg.CertFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: nder}), 0o600)
	newSum := sha256.Sum256(nder)

	var got http.Header
	f.handler = func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method == "PUT" {
			got = r.Header.Clone()
			w.WriteHeader(202)
			w.Write([]byte(`{"status":"accepted"}`))
			return true
		}
		return false
	}
	tar := filepath.Join(t.TempDir(), "r.tar")
	os.WriteFile(tar, []byte("T"), 0o600)
	if _, err := c.PutResult(context.Background(), &Claim{JobID: "j1", ClaimID: "c1", Receipt: "r1"}, tar,
		ResultMeta{WorkerRuntime: "seatbelt", StartedAt: time.Now().Add(-time.Minute), FinishedAt: time.Now(),
			InputSHA256: sum(nil)}); err != nil {
		t.Fatal(err)
	}
	if _, ok := splitObs(t, f.pub, got.Get(ObservationHeader)); !ok {
		t.Fatal("observation not signed by the pre-renewal key")
	}
	if h := got.Get(NodeCertSHA256Header); h != oldDigest || h == hex.EncodeToString(newSum[:]) {
		t.Fatalf("selector %q, want the signing (old) cert %q", h, oldDigest)
	}
}
