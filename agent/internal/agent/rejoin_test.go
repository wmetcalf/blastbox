package agent

import (
	"context"
	"io"
	"os"
	"testing"
	"time"

	"github.com/wmetcalf/blastbox/agent/internal/config"
)

func TestRejoinAfterExpiry(t *testing.T) {
	ca := newPKI(t)
	in := newJoinIngress(t, ca)
	tok := mintJoin(t, ca, func(m map[string]any) { m["url"] = in.srv.URL })
	o := joinOpts(t, in, tok)
	ctx := context.Background()
	res, err := JoinEnrol(ctx, o, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{CAFile: res.CAPath, CertFile: res.CertPath, KeyFile: res.KeyPath, Ingress: in.srv.URL, StateDir: t.TempDir(), Engines: []config.Engine{{Name: "wtqr"}}}
	old, err := loadKeyForTest(cfg.KeyFile)
	if err != nil {
		t.Fatal(err)
	}
	if RejoinExpired(ctx, cfg, tok, io.Discard) == nil {
		t.Fatal("replaced active identity")
	}
	expired := ca.issueNode(t, "mac1", &old.PublicKey, time.Now().Add(-time.Hour), time.Now().Add(-time.Minute))
	if err := os.WriteFile(cfg.CertFile, expired, 0600); err != nil {
		t.Fatal(err)
	}
	wrong := mintJoin(t, ca, func(m map[string]any) { m["url"] = in.srv.URL; m["sub"] = "mac2" })
	if RejoinExpired(ctx, cfg, wrong, io.Discard) == nil {
		t.Fatal("different node accepted")
	}
	expiredInvite := mintJoin(t, ca, func(m map[string]any) {
		m["url"] = in.srv.URL
		m["iat"] = time.Now().Unix() - 4000
		m["exp"] = time.Now().Unix() - 400
	})
	if RejoinExpired(ctx, cfg, expiredInvite, io.Discard) != ErrTokenExpired {
		t.Fatal("expired token accepted without a pending key")
	}
	if _, err := ensureNextKey(cfg.KeyFile + ".next"); err != nil {
		t.Fatal(err)
	}
	if err := RejoinExpired(ctx, cfg, expiredInvite, io.Discard); err != nil {
		t.Fatal(err)
	}
	if keyMatches(cfg.KeyFile, &old.PublicKey) {
		t.Fatal("old key still installed")
	}
	if _, _, err := config.CheckNodeCert(mustRead(t, cfg.CertFile), ca.pem, time.Now()); err != nil {
		t.Fatal(err)
	}
}
