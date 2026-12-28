package main

import (
	"github.com/wmetcalf/blastbox/agent/internal/config"
	"github.com/wmetcalf/blastbox/agent/internal/wire"
	"testing"
	"time"
)

func TestReadiness(t *testing.T) {
	now := time.Now()
	cfg := &config.Config{Claim: true, Engines: []config.Engine{{Name: "test"}}}
	s := localStatus{Schema: 1, At: now.Unix(), Connection: "connected", LastHeartbeat: now.Unix(), Claim: true, Expires: now.Add(time.Hour), Engines: []wire.HeartbeatEngine{{Name: "test", SelftestOK: true}}, Polls: map[string]bool{"test": true}}
	for _, tc := range []struct {
		name   string
		change func(*localStatus)
		want   bool
	}{
		{"ready", func(*localStatus) {}, true},
		{"stale", func(s *localStatus) { s.At -= 9 }, false},
		{"drain", func(s *localStatus) { s.Draining = true }, false},
		{"expired", func(s *localStatus) { s.Expires = now }, false},
		{"offline", func(s *localStatus) { s.Connection = "reconnecting" }, false},
		{"missing", func(s *localStatus) { s.Engines = nil }, false},
		{"unpolled", func(s *localStatus) { s.Polls = nil }, false},
	} {
		test := s
		tc.change(&test)
		if m, ok := readiness(cfg, test, now, 0); ok != tc.want {
			t.Errorf("%s: %s", tc.name, m)
		}
	}
	if _, ok := readiness(cfg, s, now, now.Unix()+1); ok {
		t.Error("accepted previous instance")
	}
}
