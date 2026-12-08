package main

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestCmdDoctorExitCodes(t *testing.T) {
	var out strings.Builder
	if rc := cmdDoctor(nil, &out); rc != 2 {
		t.Fatalf("no --config: rc = %d", rc)
	}
	if rc := cmdDoctor([]string{"--config", "x", "stray"}, &out); rc != 2 {
		t.Fatalf("stray argument: rc = %d", rc)
	}
	rc := cmdDoctor([]string{"--offline", "--config", filepath.Join(t.TempDir(), "missing.toml")}, &out)
	if rc != 1 || !strings.Contains(out.String(), "FAIL  config:") || !strings.Contains(out.String(), "doctor: 1 failed") {
		t.Fatalf("missing config: rc = %d: %s", rc, out.String())
	}
}
