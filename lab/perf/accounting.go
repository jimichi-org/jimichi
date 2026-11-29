package perf

import (
	"bufio"
	"io"
	"strconv"
	"strings"
)

// how the kernel accounts processor time, from its config, its command line
// and the tick state of its CPUs
type Accounting struct {
	Tick       bool `json:"tick"`
	IrqTime    bool `json:"irq_time"`
	VirtGen    bool `json:"virt_gen"`
	NoHzIdle   bool `json:"no_hz_idle"`
	NoHzFull   bool `json:"no_hz_full"`
	HzPeriodic bool `json:"hz_periodic"`
	NoHzOff    bool `json:"nohz_off"`
	NoIrqTime  bool `json:"no_irq_time"`
	// every CPU in a nohz mode by /proc/timer_list; nil when it is not readable
	NoHzActive  *bool  `json:"nohz_active"`
	HZ          int    `json:"hz"`
	Clocksource string `json:"clocksource"`
	Source      string `json:"source"`
}

// irq and softirq columns hold exact time, and getrusage leaves it out
func (a Accounting) IrqTimeOn() bool { return a.IrqTime && !a.NoIrqTime }

// idle and iowait come from the nohz clocks of tick-sched and are exact; with
// a periodic tick they are sampled like the other columns
func (a Accounting) IdleExact() bool {
	return (a.NoHzIdle || a.NoHzFull) && !a.HzPeriodic && !a.NoHzOff && (a.NoHzActive == nil || *a.NoHzActive)
}

// any reader may be nil; an error reading cfg is returned, since a part of
// the config would leave flags unset; a timer list that fails midway counts
// as unreadable
func parseKernelConfig(cfg, cmdline, timerList io.Reader) (Accounting, error) {
	var a Accounting
	if cfg != nil {
		lines := bufio.NewScanner(cfg)
		for lines.Scan() {
			key, value, ok := strings.Cut(strings.TrimSpace(lines.Text()), "=")
			if !ok {
				continue
			}
			yes := value == "y"
			switch key {
			case "CONFIG_TICK_CPU_ACCOUNTING":
				a.Tick = yes
			case "CONFIG_IRQ_TIME_ACCOUNTING":
				a.IrqTime = yes
			case "CONFIG_VIRT_CPU_ACCOUNTING_GEN":
				a.VirtGen = yes
			case "CONFIG_NO_HZ_IDLE":
				a.NoHzIdle = yes
			case "CONFIG_NO_HZ_FULL":
				a.NoHzFull = yes
			case "CONFIG_HZ_PERIODIC":
				a.HzPeriodic = yes
			case "CONFIG_HZ":
				a.HZ, _ = strconv.Atoi(value)
			}
		}
		if err := lines.Err(); err != nil {
			return Accounting{}, err
		}
	}
	if cmdline != nil {
		if b, err := io.ReadAll(cmdline); err == nil {
			for _, f := range strings.Fields(string(b)) {
				switch f {
				case "nohz=off":
					a.NoHzOff = true
				case "tsc=noirqtime":
					a.NoIrqTime = true
				}
			}
		}
	}
	if timerList != nil {
		seen, active := false, true
		lines := bufio.NewScanner(timerList)
		for lines.Scan() {
			key, value, ok := strings.Cut(lines.Text(), ":")
			if !ok || strings.TrimSpace(key) != ".nohz_mode" {
				continue
			}
			mode, err := strconv.Atoi(strings.TrimSpace(value))
			if err != nil {
				continue
			}
			seen = true
			active = active && mode > 0
		}
		if seen && lines.Err() == nil {
			a.NoHzActive = &active
		}
	}
	return a, nil
}
