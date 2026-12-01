package lab

import "os"

// the counters of the caller's netns, readable without privileges
func TCPCounters() (out, retrans uint64, ok bool) {
	b, err := os.ReadFile("/proc/net/snmp")
	if err != nil {
		return 0, 0, false
	}
	return parseSNMP(string(b))
}
