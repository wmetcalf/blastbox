package runner

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strconv"
	"strings"
	"syscall"
)

var pageKiB = int64(os.Getpagesize()) / 1024

// groupRSSKiB sums the resident set of the job: the process group leader's group plus every
// descendant of the leader (an nsjail child calls setsid, so it leaves the group but stays in
// the leader's process tree). It reads /proc directly: no cgo, no helper binary. also is the
// darwin sandbox identity and is not needed here: nsjail's PID namespace keeps every descendant
// in the tree.
func groupRSSKiB(pgid int, also func(pid int) bool) (int64, error) {
	procs, err := groupProcs(pgid, also)
	if err != nil {
		return 0, err
	}
	var total int64
	for _, rss := range procs {
		total += rss
	}
	return total, nil
}

// groupProcs returns the job's processes (see groupRSSKiB) with their resident set in KiB.
func groupProcs(pgid int, _ func(pid int) bool) (map[int]int64, error) {
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	type proc struct {
		ppid, pgrp int
		rss        int64
	}
	procs := map[int]proc{}
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		b, err := os.ReadFile("/proc/" + e.Name() + "/stat")
		if err != nil {
			continue
		}
		// comm may contain spaces and parens: fields start after the LAST ')'.
		s := string(b)
		i := strings.LastIndexByte(s, ')')
		if i < 0 {
			continue
		}
		f := strings.Fields(s[i+1:]) // f[0]=state f[1]=ppid f[2]=pgrp
		if len(f) < 3 {
			continue
		}
		ppid, _ := strconv.Atoi(f[1])
		pgrp, _ := strconv.Atoi(f[2])
		var rss int64
		if m, err := os.ReadFile("/proc/" + e.Name() + "/statm"); err == nil {
			if sf := strings.Fields(string(m)); len(sf) >= 2 {
				n, _ := strconv.ParseInt(sf[1], 10, 64)
				rss = n * pageKiB
			}
		}
		procs[pid] = proc{ppid, pgrp, rss}
	}
	in := map[int]bool{pgid: true}
	for changed := true; changed; {
		changed = false
		for pid, p := range procs {
			if !in[pid] && (p.pgrp == pgid || in[p.ppid]) {
				in[pid] = true
				changed = true
			}
		}
	}
	out := make(map[int]int64, len(in))
	for pid := range in {
		if p, ok := procs[pid]; ok {
			out[pid] = p.rss
		}
	}
	return out, nil
}

// procRoot is procfs (a test points it at a fake tree).
var procRoot = "/proc"

// pfExiting is the kernel's PF_EXITING task flag (field 9 of /proc/<pid>/stat).
const pfExiting = 0x4

// heldUnlinkedBytes is what the run's processes hold in files under roots that they have
// unlinked: open descriptors and file mappings still pin those blocks, which no directory
// walk can see. A member that exits mid-scan is skipped; any other read failure is an error
// (the watchdog fails closed on repeated errors). Each file is charged once.
func heldUnlinkedBytes(pids []int, roots []string) (int64, error) {
	const deleted = " (deleted)"
	held := map[[2]uint64]int64{} // (dev, inode) -> the most any view of it showed
	charge := func(dev, ino uint64, n int64) {
		if k := [2]uint64{dev, ino}; n > held[k] {
			held[k] = n
		}
	}
	for _, pid := range pids {
		base, fds, err := liveFDs(pid)
		if err != nil {
			return 0, err
		}
		if base == "" {
			continue // gone, or exited: an exited task holds no descriptors or mappings
		}
		for _, e := range fds {
			fp := base + "/fd/" + e.Name()
			link, err := os.Readlink(fp)
			if err != nil || !strings.HasSuffix(link, deleted) || !underRoots(strings.TrimSuffix(link, deleted), roots) {
				continue
			}
			var st syscall.Stat_t
			if syscall.Stat(fp, &st) != nil {
				continue // closed since it was listed
			}
			charge(uint64(st.Dev), st.Ino, int64(st.Blocks)*512)
		}
		maps, err := os.ReadFile(base + "/maps")
		if err != nil {
			if goneErr(err) {
				continue
			}
			return 0, err
		}
		// A mapping keeps its file after the descriptor is closed: charge its extent
		// (offset + length).
		for _, ln := range strings.Split(string(maps), "\n") {
			if !strings.HasSuffix(ln, deleted) {
				continue
			}
			f := strings.Fields(ln)
			if len(f) < 6 {
				continue
			}
			if !underRoots(strings.TrimSuffix(strings.Join(f[5:], " "), deleted), roots) {
				continue
			}
			lo, hi, ok1 := strings.Cut(f[0], "-")
			maj, min, ok2 := strings.Cut(f[3], ":")
			a, err1 := strconv.ParseUint(lo, 16, 64)
			b, err2 := strconv.ParseUint(hi, 16, 64)
			off, err3 := strconv.ParseUint(f[2], 16, 64)
			ino, err4 := strconv.ParseUint(f[4], 10, 64)
			ma, err5 := strconv.ParseUint(maj, 16, 64)
			mi, err6 := strconv.ParseUint(min, 16, 64)
			if !ok1 || !ok2 || errors.Join(err1, err2, err3, err4, err5, err6) != nil || b < a {
				return 0, fmt.Errorf("maps row %q", ln)
			}
			charge(mkdev(ma, mi), ino, int64(off+(b-a)))
		}
	}
	var total int64
	for _, n := range held {
		total += n
	}
	return total, nil
}

// liveFDs lists the descriptors of process pid through a view of it that can still hold
// them: /proc/<pid> itself, or -- when its thread-group leader has exited while other threads
// run on -- /proc/<pid>/task/<tid> of a live thread (which shares the process's memory map).
// base is "" when the process is gone or every one of its tasks has exited.
//
// An exited task cannot be read: once do_exit has released its mm the kernel makes its
// /proc/<pid>/fd root-owned 0500 (task_dump_owner), so even its own uid gets EACCES for as
// long as it stays a zombie -- e.g. a shell's `sleep` child between its exit and the shell's
// wait. That is the one EACCES skipped here, and only when the task's own stat shows it
// exited (state Z/X or PF_EXITING, which the kernel sets and a task never leaves). An
// unreadable task that is still running is an error: the watchdog stays fail-closed on it.
func liveFDs(pid int) (base string, fds []fs.DirEntry, err error) {
	proc := procRoot + "/" + strconv.Itoa(pid)
	fds, gone, err := readTaskFDs(proc)
	if err != nil || !gone {
		return proc, fds, err
	}
	// The leader has exited (or the whole process is gone): look for a live thread.
	tasks, err := os.ReadDir(proc + "/task")
	if err != nil {
		if goneErr(err) {
			return "", nil, nil
		}
		return "", nil, err
	}
	for _, t := range tasks {
		if t.Name() == strconv.Itoa(pid) {
			continue
		}
		tb := proc + "/task/" + t.Name()
		fds, gone, err := readTaskFDs(tb)
		if err != nil {
			return "", nil, err
		}
		if !gone {
			return tb, fds, nil
		}
	}
	return "", nil, nil
}

// readTaskFDs lists base/fd. gone reports a task that no longer exists or has exited (see
// liveFDs); err is any other failure, including EACCES on a task that is still running.
func readTaskFDs(base string) (fds []fs.DirEntry, gone bool, err error) {
	fds, err = os.ReadDir(base + "/fd")
	if err == nil {
		return fds, false, nil
	}
	if goneErr(err) {
		return nil, true, nil
	}
	if errors.Is(err, fs.ErrPermission) {
		exited, serr := taskExited(base)
		if serr != nil {
			if goneErr(serr) {
				return nil, true, nil // reaped since the listing
			}
			return nil, false, errors.Join(err, serr)
		}
		if exited {
			return nil, true, nil
		}
	}
	return nil, false, err
}

// taskExited reports whether base/stat shows a task that has entered or finished do_exit.
func taskExited(base string) (bool, error) {
	b, err := os.ReadFile(base + "/stat")
	if err != nil {
		return false, err
	}
	s := string(b)
	i := strings.LastIndexByte(s, ')')
	if i < 0 {
		return false, fmt.Errorf("%s/stat: no comm terminator", base)
	}
	f := strings.Fields(s[i+1:]) // f[0]=state ... f[6]=flags
	if len(f) < 7 {
		return false, fmt.Errorf("%s/stat: short row", base)
	}
	if f[0] == "Z" || f[0] == "X" || f[0] == "x" {
		return true, nil
	}
	flags, err := strconv.ParseUint(f[6], 10, 64)
	if err != nil {
		return false, fmt.Errorf("%s/stat flags: %w", base, err)
	}
	return flags&pfExiting != 0, nil
}

func goneErr(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ESRCH)
}

// mkdev is glibc's makedev: the st_dev encoding of a major:minor pair.
func mkdev(major, minor uint64) uint64 {
	return (minor & 0xff) | ((major & 0xfff) << 8) | ((minor &^ 0xff) << 12) | ((major &^ 0xfff) << 32)
}

// uidProcCount counts this uid's processes (used for a seatbelt run, i.e. darwin; nsjail sets
// its own --rlimit_nproc).
func uidProcCount() (int64, error) {
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return 0, err
	}
	me := uint32(os.Getuid())
	var n int64
	for _, e := range ents {
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		var st syscall.Stat_t
		if syscall.Stat("/proc/"+e.Name(), &st) == nil && st.Uid == me {
			n++
		}
	}
	if n == 0 {
		return 0, errors.New("no process of this uid in /proc")
	}
	return n, nil
}
