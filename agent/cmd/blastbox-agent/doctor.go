package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/wmetcalf/blastbox/agent/internal/setup"
)

func cmdDoctor(args []string, w io.Writer) int {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	path := fs.String("config", "", "path of the agent TOML config")
	offline := fs.Bool("offline", false, "skip the checks that contact the ingress")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *path == "" || fs.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "usage: blastbox-agent doctor --config PATH [--offline]")
		return 2
	}
	return setup.Report(w, setup.Doctor(context.Background(), setup.DoctorOptions{
		ConfigPath: *path, Offline: *offline, UserAgent: "blastbox-agent/" + version}))
}
