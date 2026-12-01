package wire

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"regexp"

	"github.com/wmetcalf/blastbox/agent/internal/canon"
)

// ObservationHeader carries the node's signed observation of its run on PUT .../result.
const ObservationHeader = "x-blastbox-node-observation"

// NodeCertSHA256Header names the certificate whose key signed the observation: the lowercase
// hex SHA-256 of its DER (http_store.NODE_CERT_SHA256_HEADER). The ingress only uses it to pick
// among the node's own enrolled, CA-valid certs during a renewal overlap.
const NodeCertSHA256Header = "x-blastbox-node-cert-sha256"

const (
	observationDomain    = "blastbox/node-observation/v2" // node_observation.DOMAIN
	observationVersion   = 2
	maxObservationHeader = 8192 // node_observation.MAX_HEADER_BYTES: the ingress nulls a longer one
)

var hex64RE = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Observation is the v2 node observation the agent signs (node_observation.observation_doc).
// The agent runs offline under a native sandbox, so the doc has no net block and its
// worker_runtime is the sandbox itself.
type Observation struct {
	JobID, ClaimID, NodeID       string
	InputSHA256, OutputTarSHA256 string // lowercase hex
	Sandbox                      string // "seatbelt" | "nsjail"
	StartedAtMs, FinishedAtMs    int64  // server clock, as the x-blastbox-*-at-ms headers
}

func (o Observation) check() error {
	if o.JobID == "" || o.ClaimID == "" || o.NodeID == "" {
		return errors.New("wire: observation needs job, claim and node ids")
	}
	if !hex64RE.MatchString(o.InputSHA256) || !hex64RE.MatchString(o.OutputTarSHA256) {
		return errors.New("wire: observation hashes must be 64 lowercase hex digits")
	}
	if o.Sandbox != "seatbelt" && o.Sandbox != "nsjail" {
		return errors.New("wire: observation sandbox must be seatbelt or nsjail")
	}
	// A negative time (only possible when the server-clock correction pushes a near-zero time
	// below 0) would be dropped as malformed by the verifier, so PutResult sends no observation.
	if o.StartedAtMs < 0 || o.FinishedAtMs < 0 {
		return errors.New("wire: observation times must be non-negative")
	}
	return nil
}

// Canonical returns canonical(doc): the exact bytes the header's payload carries and, after
// the domain, the signature covers.
func (o Observation) Canonical() ([]byte, error) {
	if err := o.check(); err != nil {
		return nil, err
	}
	return canon.Marshal(map[string]any{
		"v": observationVersion, "job_id": o.JobID, "claim_id": o.ClaimID, "node_id": o.NodeID,
		"input_sha256": o.InputSHA256, "output_tar_sha256": o.OutputTarSHA256,
		"sandbox": o.Sandbox, "worker_runtime": o.Sandbox,
		"started_at_ms": o.StartedAtMs, "finished_at_ms": o.FinishedAtMs,
	})
}

// SignObservation returns the header value
// b64url(canonical(doc)) "." b64url(DER ECDSA-P256-SHA256 over domain || 0x00 || canonical(doc)),
// both unpadded (node_observation.sign_observation). It refuses a doc the verifier would drop
// as malformed, and a header the ingress would discard for its size.
func SignObservation(key *ecdsa.PrivateKey, o Observation) (string, error) {
	if key == nil || key.Curve != elliptic.P256() {
		return "", errors.New("wire: observation key must be ECDSA P-256")
	}
	payload, err := o.Canonical()
	if err != nil {
		return "", err
	}
	signed := make([]byte, 0, len(observationDomain)+1+len(payload))
	signed = append(append(append(signed, observationDomain...), 0), payload...)
	h := sha256.Sum256(signed)
	der, err := ecdsa.SignASN1(rand.Reader, key, h[:])
	if err != nil {
		return "", err
	}
	hdr := base64.RawURLEncoding.EncodeToString(payload) + "." + base64.RawURLEncoding.EncodeToString(der)
	if len(hdr) > maxObservationHeader {
		return "", errors.New("wire: observation header too large")
	}
	return hdr, nil
}
