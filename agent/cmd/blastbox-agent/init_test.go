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

func TestCmdEnrolUsage(t *testing.T) {
	for _, args := range [][]string{
		{},
		{"--node-id", "n"},
		{"--token-file", "-", "--node-id", "n"},
		{"stray"},
	} {
		if rc := cmdEnrol(args); rc != 2 {
			t.Errorf("%v = %d, want 2", args, rc)
		}
	}
}

func TestReadTokenNeverFromArgv(t *testing.T) {
	f := filepath.Join(t.TempDir(), "tok")
	os.WriteFile(f, []byte("  bbjt1.a.b\n"), 0o600)
	if got, err := readToken(f, nil); err != nil || got != "bbjt1.a.b" {
		t.Fatalf("file: %q %v", got, err)
	}
	if got, err := readToken("-", strings.NewReader("bbjt1.c.d\n")); err != nil || got != "bbjt1.c.d" {
		t.Fatalf("stdin: %q %v", got, err)
	}
}

func TestCmdInitTokenRefusesNodeID(t *testing.T) {
	d := t.TempDir()
	var out strings.Builder
	if rc := cmdInit([]string{"--dir", d, "--state-dir", d, "--token-file", "-", "--node-id", "n"}, &out); rc != 2 {
		t.Fatalf("rc = %d", rc)
	}
}
