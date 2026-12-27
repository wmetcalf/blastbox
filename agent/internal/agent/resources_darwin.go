package agent

import (
	"context"
	"math"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/wmetcalf/blastbox/agent/internal/wire"
)

// Never wait for system tools on the claim or heartbeat path.
func (a *Agent) resourceLoop(ctx context.Context) {
	for ctx.Err() == nil {
		sampleCtx, cancel := context.WithTimeout(ctx, 6*time.Second)
		sample := readResources(sampleCtx, a.Cfg.StateDir)
		cancel()
		a.mu.Lock()
		a.resources, a.sampledAt = sample, time.Now()
		a.mu.Unlock()
		select {
		case <-ctx.Done():
			return
		case <-time.After(25 * time.Second):
		}
	}
}

func readResources(ctx context.Context, dir string) *wire.HostResources {
	run := func(path string, args ...string) string {
		cmd := exec.CommandContext(ctx, path, args...)
		cmd.Env = []string{"LC_ALL=C", "PATH=/usr/bin:/bin:/usr/sbin:/sbin"}
		cmd.WaitDelay = time.Second
		out, err := cmd.Output()
		if err != nil {
			return ""
		}
		return string(out)
	}
	total, err := strconv.ParseUint(strings.TrimSpace(run("/usr/sbin/sysctl", "-n", "hw.memsize")), 10, 64)
	if err != nil {
		return nil
	}
	ram, ok := memoryUsage(run("/usr/bin/vm_stat"), total)
	if !ok {
		return nil
	}
	var fs syscall.Statfs_t
	if syscall.Statfs(dir, &fs) != nil || fs.Blocks == 0 || fs.Bavail > fs.Blocks || fs.Bsize == 0 {
		return nil
	}
	cpu, ok := cpuUsage(run("/usr/bin/top", "-l", "2", "-s", "1", "-n", "0"))
	if !ok {
		return nil
	}
	return &wire.HostResources{CPUPercent: cpu, CPUCount: runtime.NumCPU(), MemoryPercent: ram, MemoryTotalBytes: total, DiskPercent: math.Round(1000*float64(fs.Blocks-fs.Bavail)/float64(fs.Blocks)) / 10, DiskTotalBytes: fs.Blocks * uint64(fs.Bsize)}
}
