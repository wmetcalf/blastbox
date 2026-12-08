package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCmdInit(t *testing.T) {
	d := filepath.Join(t.TempDir(), "id")
	var out strings.Builder
	args := []string{"--dir", d, "--state-dir", filepath.Join(d, "state"), "--ingress", "https://ingress.example:8443"}
	if rc := cmdInit(args, &out); rc != 0 {
		t.Fatalf("init = %d", rc)
	}
	if _, err := os.Stat(filepath.Join(d, "agent.toml")); err != nil {
		t.Fatal(err)
	}
	if rc := cmdInit(args, &out); rc != 1 {
		t.Fatalf("second init = %d, want 1 (no overwrite without --force)", rc)
	}
	if rc := cmdInit(append(args, "--force"), &out); rc != 0 {
		t.Fatalf("init --force = %d", rc)
	}
	if rc := cmdInit(append(args, "stray"), &out); rc != 2 {
		t.Fatalf("stray argument = %d, want 2", rc)
	}
	out.Reset()
	if rc := cmdInit([]string{"--print", "--dir", filepath.Join(d, "other"), "--state-dir", "/s"}, &out); rc != 0 ||
		!strings.Contains(out.String(), "[[engine]]") {
		t.Fatalf("--print = %d: %s", rc, out.String())
	}
	if _, err := os.Stat(filepath.Join(d, "other")); err == nil {
		t.Fatal("--print wrote to disk")
	}
}
