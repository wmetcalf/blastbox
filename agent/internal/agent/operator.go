package agent

import (
	"context"
	"encoding/json"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wmetcalf/blastbox/agent/internal/wire"
)

// Local read model. Never serialize a config, claim, raw error, token or job payload.
type operatorState struct {
	mu         sync.Mutex
	draining   atomic.Bool
	pollTime   map[string]time.Time
	lastBeat   time.Time
	failed     bool
	validUntil time.Time
	polls      map[string]bool
	events     []operatorEvent
}

type operatorEvent struct {
	At      int64  `json:"at"`
	Engine  string `json:"engine"`
	ID      string `json:"id"`
	Outcome string `json:"outcome"`
}

func (o *operatorState) heartbeat(ok bool, interval time.Duration) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.failed = !ok
	if ok {
		o.lastBeat = time.Now()
		// Include room for the next server-selected heartbeat and a slow response.
		o.validUntil = o.lastBeat.Add(interval + 30*time.Second)
	}
}

func (o *operatorState) poll(name string, ok bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.polls == nil {
		o.polls = make(map[string]bool)
		o.pollTime = make(map[string]time.Time)
	}
	o.polls[name] = ok
	o.pollTime[name] = time.Now()
}

func (o *operatorState) finished(engine, id, outcome string) {
	if !wire.ValidJobID(id) {
		return
	}
	switch outcome {
	case "done", "failed", "released", "lost", "refused":
	default:
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.events = append(o.events, operatorEvent{time.Now().Unix(), engine, id, outcome})
	if len(o.events) > 32 {
		o.events = o.events[1:]
	}
}

func (a *Agent) writeOperatorStatus(stopped bool) error {
	hb := a.buildHeartbeat()
	now := time.Now()
	o := &a.operator
	o.mu.Lock()
	state := "connecting"
	if stopped {
		state = "stopped"
	} else if o.failed || (!o.lastBeat.IsZero() && now.After(o.validUntil)) {
		state = "reconnecting"
	} else if !o.lastBeat.IsZero() {
		state = "connected"
	}
	for name, at := range o.pollTime {
		if now.Sub(at) > time.Minute {
			delete(o.polls, name)
		}
	}
	data, err := json.Marshal(map[string]any{
		"schema": 1, "started_ns": a.startedAt.UnixNano(), "at": now.Unix(), "connection": state, "last_heartbeat": o.lastBeat.Unix(),
		"draining": o.draining.Load(), "claim": a.Cfg.Claim, "update_required": a.tooOld.Load(), "certificate_expires": hb.CertNotAfter,
		"engines": hb.Engines, "resources": hb.Resources, "polls": o.polls, "events": o.events,
	})
	o.mu.Unlock()
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(a.Cfg.StateDir, "operator-status.json"), data, 0600)
}

func (a *Agent) operatorLoop(ctx context.Context) {
	tick := time.NewTicker(3 * time.Second)
	defer tick.Stop()
	warned := false
	for {
		if err := a.writeOperatorStatus(false); err != nil && !warned {
			a.Log.Warn("cannot publish local operator status")
			warned = true
		}
		select {
		case <-ctx.Done():
			_ = a.writeOperatorStatus(true)
			return
		case <-tick.C:
		}
	}
}
