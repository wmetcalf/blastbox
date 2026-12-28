package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/wmetcalf/blastbox/agent/internal/config"
	"github.com/wmetcalf/blastbox/agent/internal/wire"
)

type localStatus struct {
	Started         int64 `json:"started_ns"`
	Schema          int
	At              int64
	LastHeartbeat   int64 `json:"last_heartbeat"`
	Connection      string
	Claim, Draining bool
	UpdateRequired  bool      `json:"update_required"`
	Expires         time.Time `json:"certificate_expires"`
	Engines         []wire.HeartbeatEngine
	Polls           map[string]bool
}

func readiness(c *config.Config, s localStatus, now time.Time, since int64) (string, bool) {
	if s.Schema != 1 || s.Started < since || s.At > now.Unix()+3 || now.Unix()-s.At > 8 {
		return "No recent service update. Check the service or run connect --repair.", false
	}
	if !s.Expires.After(now) {
		return "Certificate expired. Check managed recovery or request a new invitation.", false
	}
	if s.Draining {
		return "Draining active jobs.", false
	}
	if s.UpdateRequired {
		return "Agent upgrade required.", false
	}
	if !s.Claim || !c.Claim {
		return "Job polling disabled.", false
	}
	if s.Connection != "connected" || s.LastHeartbeat < since/int64(time.Second) || s.LastHeartbeat <= 0 {
		return "Waiting for coordinator. Check the network and run doctor.", false
	}
	if len(c.Engines) == 0 || len(c.Engines) != len(s.Engines) {
		return "Engine list changed. Run connect --repair.", false
	}
	for _, e := range c.Engines {
		found := false
		for _, h := range s.Engines {
			if h.Name != e.Name {
				continue
			}
			found = true
			if !h.SelftestOK {
				return e.Name + ": engine check failed or pending. Run probe.", false
			}
			if !s.Polls[e.Name] && h.Busy == 0 {
				return e.Name + ": waiting for a successful poll.", false
			}
		}
		if !found {
			return "Engine list changed. Run connect --repair.", false
		}
	}
	return fmt.Sprintf("Connected · %d engines · last heartbeat %s · certificate expires %s", len(s.Engines), time.Unix(s.LastHeartbeat, 0).Format(time.RFC3339), s.Expires.Format(time.RFC3339)), true
}

func reportStatus(path string, since int64, wait time.Duration) int {
	cfg, err := config.Parse(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "Check the installed profile or run connect:", err)
		return 1
	}
	end := time.Now().Add(wait)
	for {
		var s localStatus
		raw, err := os.ReadFile(filepath.Join(cfg.StateDir, "operator-status.json"))
		if err != nil || json.Unmarshal(raw, &s) != nil {
			s = localStatus{}
		}
		msg, ok := readiness(cfg, s, time.Now(), since)
		if ok || !time.Now().Before(end) {
			fmt.Println(msg)
			if ok {
				return 0
			}
			return 1
		}
		time.Sleep(time.Second)
	}
}

func cmdStatus(args []string) int {
	d, err := defaultDir()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	path := filepath.Join(d, "agent.toml")
	if len(args) == 2 && args[0] == "--recovery-interface" {
		cfg, err := config.Load(path)
		if err != nil || cfg.CertFile != filepath.Join(d, "node.crt") || (cfg.NodeCA() != filepath.Join(d, "ca.crt") && cfg.NodeCA() != filepath.Join(d, "node-ca.crt")) || cfg.KeyFile != filepath.Join(d, "node.key") {
			fmt.Fprintln(os.Stderr, "Managed recovery requires standard node identity paths")
			return 1
		}
		cert, _ := os.ReadFile(cfg.CertFile)
		ca, _ := os.ReadFile(cfg.NodeCA())
		id, _, err := config.CheckNodeCert(cert, ca, time.Now())
		if err != nil || id != args[1] {
			fmt.Fprintln(os.Stderr, "Recovery node does not match the installed identity")
			return 1
		}
		iface := cfg.IngressInterface
		if iface == "" {
			iface = "default"
		}
		fmt.Println(iface, filepath.Base(cfg.NodeCA()))
		return 0
	}
	if len(args) == 2 && args[0] == "--config" {
		path = args[1]
	} else if len(args) != 0 {
		fmt.Fprintln(os.Stderr, "usage: blastbox-agent status [--config PATH]")
		return 2
	}
	return reportStatus(path, 0, 0)
}
