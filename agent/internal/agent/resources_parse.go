package agent

import (
	"fmt"
	"math"
	"strings"
)

// Use the second sample. The first top line is averaged since boot.
func cpuUsage(output string) (float64, bool) {
	lines := strings.Split(output, "CPU usage:")
	if len(lines) < 3 {
		return 0, false
	}
	var user, system, idle float64
	n, err := fmt.Sscanf(lines[len(lines)-1], " %f%% user, %f%% sys, %f%% idle", &user, &system, &idle)
	// macOS top prints each value independently, sometimes with only one
	// decimal digit. Use idle directly, without requiring the rounded sum to be 100.
	if err != nil || n != 3 || !(idle >= 0 && idle <= 100 && user >= 0 && user <= 100 && system >= 0 && system <= 100) {
		return 0, false
	}
	return math.Round((100-idle)*10) / 10, true
}

// Count free and reclaimable inactive pages as available.
func memoryUsage(output string, total uint64) (float64, bool) {
	var page, free, inactive uint64
	lines := strings.Split(output, "\n")
	if _, err := fmt.Sscanf(lines[0], "Mach Virtual Memory Statistics: (page size of %d bytes)", &page); err != nil || page == 0 || total < page {
		return 0, false
	}
	var f, i bool
	for _, line := range lines {
		if strings.HasPrefix(line, "Pages free:") {
			_, err := fmt.Sscanf(line, "Pages free: %d.", &free)
			f = err == nil
		}
		if strings.HasPrefix(line, "Pages inactive:") {
			_, err := fmt.Sscanf(line, "Pages inactive: %d.", &inactive)
			i = err == nil
		}
	}
	if !f || !i || free > total/page || inactive > total/page-free {
		return 0, false
	}
	return math.Round(1000*float64(total-(free+inactive)*page)/float64(total)) / 10, true
}
