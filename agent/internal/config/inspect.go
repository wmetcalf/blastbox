package config

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
)

// Parse strictly decodes the config at path (unknown keys are refused) WITHOUT validating it.
// Only Load returns a config the agent may run with; Parse is for tools that report on a config
// that may be incomplete.
func Parse(path string) (*Config, error) {
	var c Config
	md, err := toml.DecodeFile(path, &c)
	if err != nil {
		return nil, fmt.Errorf("config %s: %w", path, err)
	}
	if un := md.Undecoded(); len(un) > 0 {
		keys := make([]string, len(un))
		for i, k := range un {
			keys[i] = k.String()
		}
		return nil, fmt.Errorf("config %s: unknown keys: %s", path, strings.Join(keys, ", "))
	}
	// An explicitly blank node_ca_file (say, an empty template variable) is not "unset": falling
	// back to ca_file would verify node certificates against the ingress TLS root unannounced.
	if md.IsDefined("node_ca_file") && strings.TrimSpace(c.NodeCAFile) == "" {
		return nil, fmt.Errorf("config %s: node_ca_file is set but blank; remove it to use ca_file", path)
	}
	return &c, nil
}

// CheckKeyFile reports whether path is acceptable as key_file for the current user: a regular
// file, not a symlink, owned by this uid, with no group/other access. It does not read the key.
func CheckKeyFile(path string) error { return checkKeyFile(path, fileOwner, os.Getuid()) }

// NodeInfo is what a node certificate says about the node. ReadNodeInfo verifies nothing:
// CheckNodeCert is the check.
type NodeInfo struct {
	NodeID              string
	Engines, Tiers      []string // the grants
	NotBefore, NotAfter time.Time
}

// ReadNodeInfo reads the node-info extension and validity window of a node certificate.
func ReadNodeInfo(certPEM []byte) (*NodeInfo, error) {
	blk, _ := pem.Decode(certPEM)
	if blk == nil || blk.Type != "CERTIFICATE" {
		return nil, errors.New("node cert: no CERTIFICATE PEM block")
	}
	cert, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return nil, fmt.Errorf("node cert: %w", err)
	}
	for _, ext := range cert.Extensions {
		if !ext.Id.Equal(oidNodeInfo) {
			continue
		}
		var info struct {
			NodeID  string   `json:"node_id"`
			Engines []string `json:"engines"`
			Tiers   []string `json:"tiers"`
		}
		if err := json.Unmarshal(ext.Value, &info); err != nil {
			return nil, fmt.Errorf("node-info is not valid JSON: %w", err)
		}
		return &NodeInfo{NodeID: info.NodeID, Engines: info.Engines, Tiers: info.Tiers,
			NotBefore: cert.NotBefore, NotAfter: cert.NotAfter}, nil
	}
	return nil, errors.New("node cert has no node-info extension")
}
