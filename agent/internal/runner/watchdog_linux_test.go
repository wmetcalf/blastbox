package runner

import (
	"bufio"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// A run member that has exited but is not yet reaped (a shell's `sleep` child between its exit
// and the shell's wait) has a root-owned /proc/<pid>/fd: reading it is EACCES even for its own
// uid. It holds nothing, so the held-file sample must skip it, not fail (the e2e flake: "disk
// watchdog read failed (1/3): open /proc/<pid>/fd: permission denied").
func TestHeldUnlinkedSkipsAnUnreapedChild(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a zombie's fd dir")
	}
	// exec'd sleep never waits, so the backgrounded child stays a zombie.
	cmd := exec.Command("/bin/sh", "-c", "sleep 0 & echo $!; exec sleep 30")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); cmd.Wait() }()
	line, err := bufio.NewReader(out).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	zombie, err := strconv.Atoi(strings.TrimSpace(line))
	if err != nil {
		t.Fatal(err)
	}
	base := "/proc/" + strconv.Itoa(zombie)
	for deadline := time.Now().Add(5 * time.Second); ; {
		if exited, err := taskExited(base); err == nil && exited {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("child never became a zombie")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := os.ReadDir(base + "/fd"); !os.IsPermission(err) {
		t.Fatalf("precondition: a zombie's fd dir should be EACCES, got %v", err)
	}
	if _, err := heldUnlinkedBytes([]int{cmd.Process.Pid, zombie}, []string{t.TempDir()}); err != nil {
		t.Fatalf("held-file sample failed on an unreaped child: %v", err)
	}
}

// fakeTask writes a /proc-like task dir: stat with the given state and flags, and an fd dir
// that is unreadable when locked.
func fakeTask(t *testing.T, dir, state string, flags uint64, locked bool, links ...string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(dir, "fd"), 0o755); err != nil {
		t.Fatal(err)
	}
	stat := "42 (a) b) " + state + " 1 42 42 0 -1 " + strconv.FormatUint(flags, 10) + " 0 0\n"
	if err := os.WriteFile(filepath.Join(dir, "stat"), []byte(stat), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "maps"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	for i, l := range links {
		if err := os.Symlink(l, filepath.Join(dir, "fd", strconv.Itoa(i))); err != nil {
			t.Fatal(err)
		}
	}
	if locked {
		if err := os.Chmod(filepath.Join(dir, "fd"), 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Chmod(filepath.Join(dir, "fd"), 0o755) })
	}
}

func TestHeldUnlinkedExitedTasksAndFailClosed(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores a 0000 dir")
	}
	root := t.TempDir()
	// A file whose name ends in " (deleted)": a fake fd link to it reads like an unlinked file
	// and still stats, so it is charged.
	held := filepath.Join(root, "x (deleted)")
	if err := os.WriteFile(held, make([]byte, 64<<10), 0o644); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name    string
		build   func(proc string)
		wantErr bool
		wantMin int64
	}{
		{"exited process holds nothing", func(p string) {
			fakeTask(t, p, "Z", 0, true)
			fakeTask(t, filepath.Join(p, "task", "100"), "Z", 0, true)
		}, false, 0},
		{"exiting (PF_EXITING) process holds nothing", func(p string) {
			fakeTask(t, p, "R", pfExiting|0x400000, true)
			fakeTask(t, filepath.Join(p, "task", "100"), "R", pfExiting, true)
		}, false, 0},
		{"exited leader: a live thread's descriptors are still charged", func(p string) {
			fakeTask(t, p, "Z", pfExiting, true)
			fakeTask(t, filepath.Join(p, "task", "100"), "Z", pfExiting, true)
			fakeTask(t, filepath.Join(p, "task", "101"), "S", 0, false, held)
		}, false, 1},
		{"unreadable running process fails closed", func(p string) {
			fakeTask(t, p, "S", 0x400000, true)
		}, true, 0},
		{"exited leader with an unreadable running thread fails closed", func(p string) {
			fakeTask(t, p, "Z", pfExiting, true)
			fakeTask(t, filepath.Join(p, "task", "101"), "S", 0, true)
		}, true, 0},
	}
	for i, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fake := t.TempDir()
			prev := procRoot
			procRoot = fake
			defer func() { procRoot = prev }()
			c.build(filepath.Join(fake, strconv.Itoa(100+i)))
			got, err := heldUnlinkedBytes([]int{100 + i}, []string{root})
			if (err != nil) != c.wantErr {
				t.Fatalf("err=%v, wantErr=%v", err, c.wantErr)
			}
			if got < c.wantMin || (c.wantMin == 0 && got != 0) {
				t.Fatalf("held=%d, want >=%d", got, c.wantMin)
			}
		})
	}
}
