package agent

import "testing"

func TestHostSamples(t *testing.T) {
	if v, ok := cpuUsage("CPU usage: initial\nCPU usage: 5.33% user, 3.59% sys, 91.6% idle"); !ok || v != 8.4 {
		t.Fatal(v, ok)
	}
	if v, ok := cpuUsage("CPU usage: 0% user, 0% sys, 100% idle\nCPU usage: 2.18% user, 7.48% sys, 90.32% idle \n"); !ok || v != 9.7 {
		t.Fatal(v, ok)
	}
	if _, ok := cpuUsage("CPU usage: broken\nCPU usage: NaN% user, 1% sys, 99% idle"); ok {
		t.Fatal("invalid CPU accepted")
	}
	vm := "Mach Virtual Memory Statistics: (page size of 16384 bytes)\nPages free:          1.\nPages inactive:       3."
	if v, ok := memoryUsage(vm, 163840); !ok || v != 60 {
		t.Fatal(v, ok)
	}
	if _, ok := memoryUsage(vm, 16384); ok {
		t.Fatal("bad page count")
	}
	if _, ok := memoryUsage("unavailable", 16384); ok {
		t.Fatal("missing pages")
	}
}
