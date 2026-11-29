//go:build linux

package perf

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

// /proc/stat counts in USER_HZ, which the kernel fixes at 100 for user space
// on every architecture it exports the file on
const userHZ = 100

// the columns of /proc/stat summed over each set of cpuN lines, all from one
// read of the file; ok when every CPU of every set was there
func HostTimesSets(sets ...[]int) ([]CPUTimes, bool) {
	b, err := os.ReadFile("/proc/stat")
	if err != nil {
		return nil, false
	}
	per := map[int]CPUTimes{}
	for _, line := range strings.Split(string(b), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 9 || !strings.HasPrefix(fields[0], "cpu") || fields[0] == "cpu" {
			continue
		}
		cpu, err := strconv.Atoi(fields[0][3:])
		if err != nil {
			continue
		}
		var v [8]time.Duration
		for i := range v {
			n, err := strconv.ParseInt(fields[i+1], 10, 64)
			if err != nil {
				return nil, false
			}
			v[i] = time.Duration(n) * time.Second / userHZ
		}
		// user nice system idle iowait irq softirq steal; idle and iowait come
		// from the nohz clocks when the kernel is tickless, the rest is sampled
		// at the tick
		per[cpu] = fromColumns(v)
	}
	out := make([]CPUTimes, len(sets))
	ok := true
	for i, set := range sets {
		var sum [8]time.Duration
		for _, c := range set {
			t, found := per[c]
			if !found {
				ok = false
				continue
			}
			for k, x := range t.columns() {
				sum[k] += x
			}
		}
		out[i] = fromColumns(sum)
	}
	return out, ok
}

func HostTimes(cpus []int) (CPUTimes, bool) {
	t, ok := HostTimesSets(cpus)
	if !ok {
		return CPUTimes{}, false
	}
	return t[0], true
}

// the run time of tasks on the given CPUs by /proc/schedstat (rq_cpu_time);
// exact, but added only when a task leaves its CPU
func HostTask(cpus []int) (time.Duration, bool) {
	b, err := os.ReadFile("/proc/schedstat")
	if err != nil {
		return 0, false
	}
	want := map[string]bool{}
	for _, c := range cpus {
		want["cpu"+strconv.Itoa(c)] = true
	}
	version, found := 0, 0
	var sum time.Duration
	for _, line := range strings.Split(string(b), "\n") {
		fields := strings.Fields(line)
		switch {
		case len(fields) == 2 && fields[0] == "version":
			version, _ = strconv.Atoi(fields[1])
		case len(fields) >= 10 && want[fields[0]]:
			n, err := strconv.ParseInt(fields[7], 10, 64)
			if err != nil {
				return 0, false
			}
			sum += time.Duration(n)
			found++
		}
	}
	if version < 15 || version > 17 || found != len(want) {
		return 0, false
	}
	return sum, true
}

// the pids of ksoftirqd/N for every N of cpus; nil unless all of them are
// visible, which needs the host pid namespace
func FindKsoftirqd(cpus []int) []int {
	want := map[string]bool{}
	for _, c := range cpus {
		want["ksoftirqd/"+strconv.Itoa(c)] = true
	}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	var pids []int
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		b, err := os.ReadFile(filepath.Join("/proc", e.Name(), "comm"))
		if err == nil && want[strings.TrimSpace(string(b))] {
			pids = append(pids, pid)
		}
	}
	if len(pids) != len(want) || len(pids) == 0 {
		return nil
	}
	slices.Sort(pids)
	return pids
}

// the summed run time of the tasks by /proc/<pid>/schedstat
func TaskCPU(pids []int) (time.Duration, bool) {
	if len(pids) == 0 {
		return 0, false
	}
	var sum time.Duration
	for _, pid := range pids {
		b, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "schedstat"))
		if err != nil {
			return 0, false
		}
		fields := strings.Fields(string(b))
		if len(fields) == 0 {
			return 0, false
		}
		n, err := strconv.ParseInt(fields[0], 10, 64)
		if err != nil {
			return 0, false
		}
		sum += time.Duration(n)
	}
	return sum, true
}

// ok when the kernel config was read, from /proc/config.gz or else
// /boot/config-<release>
func KernelAccounting() (Accounting, bool) {
	var cfg io.Reader
	source := ""
	if f, err := os.Open("/proc/config.gz"); err == nil {
		defer f.Close()
		if z, err := gzip.NewReader(f); err == nil {
			cfg, source = z, "/proc/config.gz"
		}
	}
	if cfg == nil {
		release, err := os.ReadFile("/proc/sys/kernel/osrelease")
		if err == nil {
			path := "/boot/config-" + strings.TrimSpace(string(release))
			if f, err := os.Open(path); err == nil {
				defer f.Close()
				cfg, source = f, path
			}
		}
	}
	if cfg == nil {
		return Accounting{}, false
	}
	open := func(path string) io.Reader {
		b, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		return bytes.NewReader(b)
	}
	a, err := parseKernelConfig(cfg, open("/proc/cmdline"), open("/proc/timer_list"))
	if err != nil {
		return Accounting{}, false
	}
	if b, err := os.ReadFile("/sys/devices/system/clocksource/clocksource0/current_clocksource"); err == nil {
		a.Clocksource = strings.TrimSpace(string(b))
	}
	a.Source = source
	return a, true
}

// a hypervisor flag in /proc/cpuinfo or a hypervisor type in sysfs; ok is
// false when neither can be read
func Virtualized() (virtualized, ok bool) {
	if b, err := os.ReadFile("/sys/hypervisor/type"); err == nil && strings.TrimSpace(string(b)) != "" {
		return true, true
	}
	f, err := os.Open("/proc/cpuinfo")
	if err != nil {
		return false, false
	}
	defer f.Close()
	lines := bufio.NewScanner(f)
	for lines.Scan() {
		key, value, found := strings.Cut(lines.Text(), ":")
		if found && strings.TrimSpace(key) == "flags" {
			return slices.Contains(strings.Fields(value), "hypervisor"), true
		}
	}
	return false, true
}
