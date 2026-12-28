package agent

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/wmetcalf/blastbox/agent/internal/config"
)

// RejoinExpired stages a new pair only with a fresh invitation from the
// existing issuer for the same node and coordinator. The expired identity
// is never accepted by the server as proof of enrollment.
func RejoinExpired(ctx context.Context, cfg *config.Config, token string, w io.Writer) error {
	t, err := ParseJoinToken(token)
	if err != nil || t.Grants == nil || t.URL != cfg.Ingress {
		return errors.New("expected a new node invitation for the installed coordinator")
	}
	for _, e := range cfg.Engines {
		if !slices.Contains(t.Grants.Engines, e.Name) {
			return errors.New("invitation does not cover installed engines")
		}
	}
	dir := filepath.Dir(cfg.KeyFile)
	o := JoinOptions{Dir: dir, Token: token, Ingress: cfg.Ingress, IngressInterface: cfg.IngressInterface, Wait: 10 * time.Minute, next: true}
	issuer := "ca.crt"
	if cfg.NodeCAFile != "" {
		issuer = "node-ca.crt"
		o.CAFile = cfg.CAFile
	}
	if cfg.KeyFile != filepath.Join(dir, "node.key") || cfg.CertFile != filepath.Join(dir, "node.crt") || cfg.NodeCA() != filepath.Join(dir, issuer) {
		return errors.New("rejoin requires standard identity paths")
	}
	unlock, err := lockCert(ctx, cfg)
	if err != nil {
		return err
	}
	defer unlock()
	ca, err := os.ReadFile(cfg.NodeCA())
	if err != nil {
		return err
	}
	// The issuer permits collection of an already-signed response using
	// the original key after token expiry. Never create a key for that retry.
	if err = t.Verify(ca, time.Now()); err != nil {
		if !errors.Is(err, ErrTokenExpired) || config.CheckKeyFile(cfg.KeyFile+".next") != nil {
			return err
		}
	}
	old, err := os.ReadFile(cfg.CertFile)
	if err != nil {
		return err
	}
	pub, cert, err := certPub(old)
	if err != nil || !time.Now().After(cert.NotAfter) || !keyMatches(cfg.KeyFile, pub) {
		return errors.New("rejoin requires an expired matching pair")
	}
	id, _, err := config.CheckNodeCert(old, ca, cert.NotAfter.Add(-time.Second))
	if err != nil || id != t.Sub {
		return errors.New("rejoin requires the installed node and issuer")
	}
	if _, err = os.Lstat(cfg.CertFile + ".next"); !errors.Is(err, os.ErrNotExist) {
		return errors.New("a certificate swap is pending, check managed recovery")
	}
	if _, err = JoinEnrol(ctx, o, w); err != nil {
		return err
	}
	ok, err := RecoverPair(cfg, time.Now())
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("could not promote replacement certificate")
	}
	return nil
}
