package config

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

var (
	oidNodeInfo = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1, 1}
	oidNodeAuth = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1, 2}
	oidEKU      = asn1.ObjectIdentifier{2, 5, 29, 37}
	oidCN       = asn1.ObjectIdentifier{2, 5, 4, 3}
	nodeIDRE    = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)
)

// CheckNodeCert is the agent's pre-flight check of its own certificate, mirroring the
// dispatcher's admission (pki.node_identity + admit_identity). It is intentionally at least
// as strict: any cert Python refuses is refused here, and so is a cert carrying clientAuth
// or serverAuth alongside the node EKU.
func CheckNodeCert(certPEM, caPEM []byte, now time.Time) (nodeID string, notAfter time.Time, err error) {
	blk, _ := pem.Decode(certPEM)
	if blk == nil || blk.Type != "CERTIFICATE" {
		return "", time.Time{}, errors.New("node cert: no CERTIFICATE PEM block")
	}
	cert, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("node cert: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		return "", time.Time{}, errors.New("CA file holds no certificate")
	}
	if _, err := cert.Verify(x509.VerifyOptions{
		Roots:       roots,
		CurrentTime: now,
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		return "", time.Time{}, fmt.Errorf("node cert does not verify against the CA: %w", err)
	}
	if now.After(cert.NotAfter) || now.Before(cert.NotBefore) {
		return "", time.Time{}, errors.New("node cert is outside its validity window")
	}
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return "", time.Time{}, errors.New("node cert key must be ECDSA P-256")
	}
	hasNode := false
	for _, o := range cert.UnknownExtKeyUsage {
		if o.Equal(oidNodeAuth) {
			hasNode = true
		}
	}
	if !hasNode {
		return "", time.Time{}, errors.New("node cert lacks the node EKU")
	}
	for _, u := range cert.ExtKeyUsage {
		if u == x509.ExtKeyUsageClientAuth || u == x509.ExtKeyUsageServerAuth || u == x509.ExtKeyUsageAny {
			return "", time.Time{}, errors.New("node cert must not carry clientAuth/serverAuth/anyEKU")
		}
	}
	var infoRaw []byte
	for _, ext := range cert.Extensions {
		switch {
		case ext.Id.Equal(oidEKU) && !ext.Critical:
			return "", time.Time{}, errors.New("node cert EKU must be critical")
		case ext.Id.Equal(oidNodeInfo):
			infoRaw = ext.Value
		}
	}
	if infoRaw == nil {
		return "", time.Time{}, errors.New("node cert has no node-info extension")
	}
	var info struct {
		V        int             `json:"v"`
		NodeID   string          `json:"node_id"`
		WG       json.RawMessage `json:"wg"`
		Runtimes json.RawMessage `json:"runtimes"`
	}
	if err := json.Unmarshal(infoRaw, &info); err != nil {
		return "", time.Time{}, fmt.Errorf("node-info is not valid JSON: %w", err)
	}
	if info.V != 1 && info.V != 2 && info.V != 3 {
		return "", time.Time{}, fmt.Errorf("unsupported node-info version %d", info.V)
	}
	// v3 = v2 + the runtimes grant (pki.py issues it whenever a runtime is granted): a
	// non-empty list of distinct names. The name set is the CA host's to police.
	if info.V == 3 {
		var rts []string
		if err := json.Unmarshal(info.Runtimes, &rts); err != nil || len(rts) == 0 {
			return "", time.Time{}, errors.New("node-info v3 runtimes must be a non-empty list")
		}
		seen := map[string]bool{}
		for _, r := range rts {
			if r == "" || seen[r] {
				return "", time.Time{}, errors.New("node-info v3 runtimes must be distinct names")
			}
			seen[r] = true
		}
	}
	// Mirror pki.py: v1 requires a WireGuard key, v2 may omit it, and a key that is present
	// must be exactly 32 bytes of canonically padded base64 whatever the version.
	if info.V == 1 || info.WG != nil {
		var wg string
		if err := json.Unmarshal(info.WG, &wg); err != nil || !validWGKey(wg) {
			return "", time.Time{}, errors.New("node-info carries no valid WireGuard public key")
		}
	}
	if !nodeIDRE.MatchString(info.NodeID) {
		return "", time.Time{}, fmt.Errorf("node-info node_id %q is not a valid node id", info.NodeID)
	}
	var cns []string
	for _, atv := range cert.Subject.Names {
		if atv.Type.Equal(oidCN) {
			s, _ := atv.Value.(string)
			cns = append(cns, s)
		}
	}
	if len(cns) != 1 || cns[0] != info.NodeID {
		return "", time.Time{}, errors.New("subject must carry exactly one CN, equal to node-info node_id")
	}
	return info.NodeID, cert.NotAfter, nil
}

func validWGKey(v string) bool {
	v = strings.TrimSpace(v)
	if strings.ContainsAny(v, "\r\n") {
		return false
	}
	b, err := base64.StdEncoding.Strict().DecodeString(v)
	return err == nil && len(b) == 32
}
