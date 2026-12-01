package lab

import "testing"

// the Tcp lines of /proc/net/snmp: OutSegs 1200 and RetransSegs 7, later 1500
// and 9, a difference of 300 and 2
func TestParseSNMPKnownAnswer(t *testing.T) {
	snmp := func(out, retrans string) string {
		return "Ip: Forwarding DefaultTTL\nIp: 1 64\n" +
			"Tcp: RtoAlgorithm RtoMin ActiveOpens InSegs OutSegs RetransSegs InErrs\n" +
			"Tcp: 1 200 4 1000 " + out + " " + retrans + " 0\n" +
			"Udp: InDatagrams NoPorts\nUdp: 3 0\n"
	}
	out0, re0, ok0 := parseSNMP(snmp("1200", "7"))
	out1, re1, ok1 := parseSNMP(snmp("1500", "9"))
	if !ok0 || !ok1 || out0 != 1200 || re0 != 7 || out1-out0 != 300 || re1-re0 != 2 {
		t.Fatalf("(%d, %d, %v) then (%d, %d, %v)", out0, re0, ok0, out1, re1, ok1)
	}
	if _, _, ok := parseSNMP("Udp: InDatagrams\nUdp: 3\n"); ok {
		t.Error("no Tcp lines parsed")
	}
	if _, _, ok := parseSNMP("Tcp: OutSegs RetransSegs\nTcp: x 1\n"); ok {
		t.Error("a value that is not a number parsed")
	}
}
