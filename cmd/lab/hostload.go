package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/jimichi-org/jimichi/lab/metrics"
)

const hostLoadVersion = "hostload-v1"

// the record of scripts/hostload.ps1: counters in units of hz, the monotonic
// clock in units of qpf, both cumulative
type hostLog struct {
	cpus            int
	hz, qpf, period float64
	vmproc          string
	samples         []metrics.HostSample
	tops            []hostTop
	bad             int
	stopped         bool
}

type hostTop struct {
	wall float64
	top  string
}

var errNoHeader = errors.New("no " + hostLoadVersion + " header")

// a byte order mark, CRLF and keys it does not know are taken; a last line
// without its newline may be half written and is left for the next read; a
// line it cannot read is skipped and counted. Only the header is an error
func parseHostLoad(r io.Reader) (hostLog, error) {
	var l hostLog
	b, err := io.ReadAll(r)
	if err != nil {
		return l, err
	}
	b = bytes.TrimPrefix(b, []byte("\ufeff"))
	lines := strings.Split(string(b), "\n")
	lines = lines[:len(lines)-1]
	header := false
	for _, raw := range lines {
		line := strings.TrimRight(raw, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		if !header {
			if err := l.header(line); err != nil {
				return l, err
			}
			header = true
			continue
		}
		if strings.HasPrefix(line, "#") {
			if strings.HasPrefix(line, "# stop") {
				l.stopped = true
			}
			continue
		}
		if l.stopped {
			continue
		}
		if !l.sample(line) {
			l.bad++
		}
	}
	if !header {
		return l, errNoHeader
	}
	return l, nil
}

func (l *hostLog) header(line string) error {
	f := strings.Fields(line)
	if len(f) < 2 || f[0] != "#" || !strings.HasPrefix(f[1], "hostload-") {
		return errNoHeader
	}
	if f[1] != hostLoadVersion {
		return fmt.Errorf("%s: want %s", f[1], hostLoadVersion)
	}
	kv := pairs(f[2:])
	cpus, err := strconv.Atoi(kv["cpus"])
	if err != nil || cpus < 1 {
		return fmt.Errorf("%s header: cpus %q", hostLoadVersion, kv["cpus"])
	}
	l.cpus, l.vmproc = cpus, kv["vmproc"]
	for name, dst := range map[string]*float64{"hz": &l.hz, "qpf": &l.qpf, "period": &l.period} {
		v, err := strconv.ParseFloat(kv[name], 64)
		if err != nil || !(v > 0) {
			return fmt.Errorf("%s header: %s %q", hostLoadVersion, name, kv[name])
		}
		*dst = v
	}
	return nil
}

func pairs(fields []string) map[string]string {
	kv := map[string]string{}
	for _, f := range fields {
		if k, v, ok := strings.Cut(f, "="); ok {
			kv[k] = v
		}
	}
	return kv
}

func (l *hostLog) sample(line string) bool {
	f := strings.Fields(line)
	if len(f) < 2 {
		return false
	}
	wall, err := time.Parse(time.RFC3339Nano, f[0])
	if err != nil {
		return false
	}
	kv := pairs(f[1:])
	s := metrics.HostSample{Wall: unixSeconds(wall)}
	for name, dst := range map[string]*float64{"mono": &s.Mono, "busy": &s.Busy, "total": &s.Total, "vm": &s.VM, "vmaux": &s.VMAux, "self": &s.Self} {
		v, err := strconv.ParseUint(kv[name], 10, 64)
		if err != nil {
			return false
		}
		*dst = float64(v)
	}
	pids, ok := kv["vmpids"]
	if !ok {
		return false
	}
	s.Mono /= l.qpf
	s.VMPids = pids
	l.samples = append(l.samples, s)
	if top := kv["top"]; top != "" {
		l.tops = append(l.tops, hostTop{wall: s.Wall, top: top})
	}
	return true
}

func unixSeconds(t time.Time) float64 { return float64(t.UnixNano()) / 1e9 }

func (l hostLog) intervals() []metrics.HostInterval {
	return metrics.HostIntervals(l.samples, loadWallStep)
}

// the host wall of the last sample, false without one
func (l hostLog) last() (float64, bool) {
	if len(l.samples) == 0 {
		return 0, false
	}
	return l.samples[len(l.samples)-1].Wall, true
}

func readHostLoad(path string) (hostLog, error) {
	f, err := os.Open(path)
	if err != nil {
		return hostLog{}, err
	}
	defer f.Close()
	return parseHostLoad(f)
}
