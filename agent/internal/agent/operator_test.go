package agent

import (
	"encoding/json"
	"github.com/wmetcalf/blastbox/agent/internal/config"
	"github.com/wmetcalf/blastbox/agent/internal/wire"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPrivateStatus(t *testing.T) {
	dir := t.TempDir()
	a := New(&config.Config{StateDir: dir, Claim: true, Ingress: "https://secret.example", Engines: []config.Engine{{Name: "test"}}})
	a.inflight["id"] = wire.HeartbeatJob{ClaimID: "secret-claim"}
	a.operator.heartbeat(true, time.Second)
	a.operator.poll("test", true)
	for range 34 {
		a.operator.finished("test", "test-id", "done")
	}
	a.operator.finished("test", "secret/error", "done")
	for _, state := range []string{"connected", "reconnecting", "stopped"} {
		if state == "reconnecting" {
			a.operator.heartbeat(false, time.Second)
		}
		if err := a.writeOperatorStatus(state == "stopped"); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "operator-status.json")
		st, err := os.Stat(path)
		if err != nil || st.Mode().Perm() != 0600 {
			t.Fatal("not private")
		}
		b, err := os.ReadFile(path)
		var got struct {
			Connection string
			Events     []operatorEvent
		}
		if err != nil || json.Unmarshal(b, &got) != nil || got.Connection != state || len(got.Events) != 32 || strings.Contains(string(b), "secret") {
			t.Fatalf("bad status for %s", state)
		}
	}
}
