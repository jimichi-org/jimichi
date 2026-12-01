package lab

import (
	"bufio"
	"errors"
	"io"
	"math"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jimichi-org/jimichi/lab/metrics"
)

// a round-trip probe of the profile's address, judged against what the
// profile promises; Reason names the first rule that failed
type Probe struct {
	Planned, Samples              int
	P50, IQR, Min, Max, Want, Tol time.Duration
	OK                            bool
	Reason                        string
}

// replies i and i+1 arrive at least s-4j apart, since each crossed two
// traversals of width 2j, so s above 4j keeps them in order; 2 ms covers the
// echo in user space
func ProbeSchedule(n Network) (spacing time.Duration, conns, per int) {
	return max(20*time.Millisecond, 4*n.Jitter+2*time.Millisecond), 4, 25
}

// one byte per request, sent on a fixed schedule without waiting for the reply,
// on conns connections with their phases spread over a spacing
func ProbeRTT(n Network) ([]time.Duration, error) {
	byConn, err := probeConns(n)
	if err != nil {
		return nil, err
	}
	var out []time.Duration
	for _, c := range byConn {
		for _, rtt := range c {
			if rtt >= 0 {
				out = append(out, rtt)
			}
		}
	}
	return out, nil
}

// the round trips by connection and request, -1 where no reply came
func probeConns(n Network) ([][]time.Duration, error) {
	if err := n.checkHost(); err != nil {
		return nil, err
	}
	spacing, conns, per := ProbeSchedule(n)
	ln, err := net.Listen("tcp", net.JoinHostPort(n.ListenHost(), "0"))
	if err != nil {
		return nil, err
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	cs := make([]net.Conn, 0, conns)
	defer func() {
		for _, c := range cs {
			c.Close()
		}
	}()
	for range conns {
		c, err := net.DialTimeout("tcp", ln.Addr().String(), 5*time.Second)
		if err != nil {
			return nil, err
		}
		cs = append(cs, c)
	}
	// the schedule starts once every connection stands: requests due during a
	// handshake would leave in a burst, closer than the spacing that keeps
	// their replies in order
	deadline := time.Now().Add(time.Duration(per)*spacing + 5*time.Second)
	start := time.Now().Add(10 * time.Millisecond)
	var (
		mu    sync.Mutex
		out   = make([][]time.Duration, conns)
		first error
		wg    sync.WaitGroup
	)
	for k, c := range cs {
		_ = c.SetDeadline(deadline)
		out[k] = make([]time.Duration, per)
		for i := range out[k] {
			out[k][i] = -1
		}
		sent := make(chan time.Time, per)
		wg.Add(2)
		go func() {
			defer wg.Done()
			at := start.Add(time.Duration(k) * spacing / time.Duration(conns))
			for i := range per {
				time.Sleep(time.Until(at.Add(time.Duration(i) * spacing)))
				sent <- time.Now()
				if _, err := c.Write([]byte{byte(i)}); err != nil {
					mu.Lock()
					first = errors.Join(first, err)
					mu.Unlock()
					return
				}
			}
		}()
		go func() {
			defer wg.Done()
			buf := make([]byte, per)
			for got := 0; got < per; {
				m, err := c.Read(buf)
				now := time.Now()
				mu.Lock()
				for i := got; i < got+m; i++ {
					out[k][i] = now.Sub(<-sent)
				}
				mu.Unlock()
				got += m
				if err != nil {
					return
				}
			}
		}()
	}
	wg.Wait()
	if first != nil {
		return nil, first
	}
	return out, nil
}

// the round trip of a link crosses two traversals, a triangle on 2d ± 2j: its
// median has a standard error of j/√n, four of them give a false alarm of
// about 6e-5 per probe, and its quartiles lie (2-√2)j from the middle
func CheckProbe(n Network, planned int, rtts []time.Duration) Probe {
	p := Probe{Planned: planned, Samples: len(rtts), Want: 2 * n.Delay, Tol: time.Millisecond}
	if p.Samples > 0 {
		p.P50, _ = metrics.Percentile(rtts, 0.5)
		q25, _ := metrics.Percentile(rtts, 0.25)
		q75, _ := metrics.Percentile(rtts, 0.75)
		p.Min, _ = metrics.Percentile(rtts, 0)
		p.Max, _ = metrics.Percentile(rtts, 1)
		p.IQR = q75 - q25
	}
	if n.Delay > 0 && p.Samples > 0 {
		p.Tol += time.Duration(4 * float64(n.Jitter) / math.Sqrt(float64(p.Samples)))
	}
	quartile := 2 * (2 - math.Sqrt2) * float64(n.Jitter)
	switch {
	case float64(p.Samples) < 0.9*float64(planned):
		p.Reason = "short"
	case n.Delay == 0:
		if p.P50 > time.Millisecond {
			p.Reason = "lan_shaped"
		}
	case p.Min < 2*(n.Delay-n.Jitter)-500*time.Microsecond:
		p.Reason = "bypass"
	case (p.P50 - p.Want).Abs() > p.Tol:
		p.Reason = "delay"
	case float64(p.IQR) < 0.5*quartile || float64(p.IQR) > 2*quartile:
		p.Reason = "jitter"
	}
	p.OK = p.Reason == ""
	return p
}

func ProbeFailed(n Network, planned int, err error) Probe {
	return Probe{Planned: planned, Want: 2 * n.Delay, Tol: time.Millisecond, Reason: "error"}
}

// OutSegs and RetransSegs of the Tcp lines of /proc/net/snmp, a header line
// and a value line
func parseSNMP(text string) (out, retrans uint64, ok bool) {
	var header []string
	s := bufio.NewScanner(strings.NewReader(text))
	for s.Scan() {
		f := strings.Fields(s.Text())
		if len(f) == 0 || f[0] != "Tcp:" {
			continue
		}
		if header == nil {
			header = f
			continue
		}
		var gotOut, gotRetrans bool
		for i, name := range header {
			if i >= len(f) {
				break
			}
			v, err := strconv.ParseUint(f[i], 10, 64)
			switch {
			case name == "OutSegs" && err == nil:
				out, gotOut = v, true
			case name == "RetransSegs" && err == nil:
				retrans, gotRetrans = v, true
			}
		}
		return out, retrans, gotOut && gotRetrans
	}
	return 0, 0, false
}
