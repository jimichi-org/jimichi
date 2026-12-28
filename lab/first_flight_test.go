package lab

import (
	"bytes"
	"math"
	"math/big"
	"math/bits"
	"net"
	"slices"
	"sync"
	"testing"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/suite"
	"github.com/jimichi-org/jimichi/lab/metrics"
	"github.com/jimichi-org/jimichi/link"
)

// what a side of a link is set to, and what an observer would like to tell
type speaker struct {
	suite jcrypto.Suite
	kem   link.KEM
	role  string
}

type wireTap struct {
	net.Conn
	out []byte
}

func (c *wireTap) Write(b []byte) (int, error) {
	c.out = append(c.out, b...)
	return c.Conn.Write(b)
}

type speakers struct {
	p          jcrypto.CryptoProvider
	node, peer link.Local
}

func newSpeakers(t *testing.T, s jcrypto.Suite) *speakers {
	t.Helper()
	p, err := suite.New(s)
	if err != nil {
		t.Fatal(err)
	}
	local := func(addr string) link.Local {
		priv, pub, err := p.GenerateEphemeral()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(priv.Release)
		return link.Local{StaticPriv: priv, StaticPub: pub, Identity: bytes.Repeat([]byte{7}, len(pub)), Addr: addr}
	}
	return &speakers{p: p, node: local("relay-2:9000"), peer: local("relay-1:9000")}
}

// both messages of one handshake as they cross the wire
func (s *speakers) handshake(t *testing.T, role string, linkKEM link.KEM) [2][]byte {
	t.Helper()
	a, b := net.Pipe()
	_ = a.SetDeadline(time.Now().Add(30 * time.Second))
	_ = b.SetDeadline(time.Now().Add(30 * time.Second))
	ta, tb := &wireTap{Conn: a}, &wireTap{Conn: b}
	accepted := make(chan error, 1)
	go func() {
		c, err := link.AcceptWithConfig(tb, s.p, link.AcceptConfig{Local: s.node, AllowAnonymous: role == "anonymous", KEM: linkKEM,
			Peers: func(string) (link.Peer, bool) {
				return link.Peer{LinkPub: s.peer.StaticPub, Identity: s.peer.Identity}, true
			}})
		if c != nil {
			_ = c.Close()
		}
		accepted <- err
	}()
	cfg := link.DialConfig{Peer: link.Peer{LinkPub: s.node.StaticPub, Identity: s.node.Identity}, KEM: linkKEM}
	switch role {
	case "node":
		cfg.Local = &s.peer
	case "anonymous":
		cfg = link.DialConfig{Anonymous: true, KEM: linkKEM}
	}
	c, err := link.DialWithConfig(ta, s.p, cfg)
	if c != nil {
		_ = c.Close()
	}
	if other := <-accepted; err != nil || other != nil {
		t.Errorf("%s over %v: %v, %v", role, linkKEM, err, other)
	}
	return [2][]byte{ta.out, tb.out}
}

// what a simple observer takes from a message: its length, its first three
// bytes, where the format before this one had its header, the entropy of its
// bytes and the share of ones. The time of the message is not among them
func flightFeatures(b []byte) []float64 {
	var counts [256]float64
	ones := 0
	for _, x := range b {
		counts[x]++
		ones += bits.OnesCount8(x)
	}
	entropy, n := 0.0, float64(len(b))
	for _, c := range counts {
		if c > 0 {
			entropy -= c / n * math.Log2(c/n)
		}
	}
	return []float64{n, float64(b[0]), float64(b[1]), float64(b[2]), entropy, float64(ones) / (8 * n)}
}

// bytes 1, 1, 2, 3: p = 1/2, 1/4, 1/4 give 1/2 + 2/4 + 2/4 = 1.5 bits, and
// 1 + 1 + 1 + 2 = 5 ones of 32
func TestFlightFeaturesKnownAnswer(t *testing.T) {
	if got, want := flightFeatures([]byte{1, 1, 2, 3}), []float64{4, 1, 1, 2, 1.5, 5.0 / 32}; !slices.Equal(got, want) {
		t.Fatalf("features %v, want %v", got, want)
	}
}

// trained on the first half of each side and scored on the second
func flightAUC(t *testing.T, one, two [][]byte) float64 {
	t.Helper()
	var train, test [][]float64
	var truth []bool
	var scores []metrics.Score
	for side, flights := range [][][]byte{one, two} {
		for i, b := range flights {
			if i < len(flights)/2 {
				train, truth = append(train, flightFeatures(b)), append(truth, side == 0)
			} else {
				test, scores = append(test, flightFeatures(b)), append(scores, metrics.Score{True: side == 0})
			}
		}
	}
	model, ok := metrics.FitDiscriminant(train, truth)
	if !ok {
		t.Fatal("the features do not differ at all, those of random bytes would")
	}
	for i, v := range model.Scores(test) {
		scores[i].Value = v
	}
	return metrics.AUC(scores)
}

var (
	hybridClient    = speaker{jcrypto.SuiteC25519, link.KEMMLKEM1024, "client"}
	hybridNode      = speaker{jcrypto.SuiteC25519, link.KEMMLKEM1024, "node"}
	classicalClient = speaker{jcrypto.SuiteC25519, link.KEMNone, "client"}
	classicalNode   = speaker{jcrypto.SuiteC25519, link.KEMNone, "node"}
	gostClient      = speaker{jcrypto.SuiteGOST, link.KEMNone, "client"}
	gostNode        = speaker{jcrypto.SuiteGOST, link.KEMNone, "node"}
	anonymousClient = speaker{jcrypto.SuiteC25519, link.KEMMLKEM1024, "anonymous"}
)

func recordFlights(t *testing.T, n int) map[speaker][2][][]byte {
	t.Helper()
	sides := map[jcrypto.Suite]*speakers{jcrypto.SuiteC25519: newSpeakers(t, jcrypto.SuiteC25519), jcrypto.SuiteGOST: newSpeakers(t, jcrypto.SuiteGOST)}
	out := map[speaker][2][][]byte{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, who := range []speaker{hybridClient, hybridNode, classicalClient, classicalNode, gostClient, gostNode, anonymousClient} {
		wg.Go(func() {
			var got [2][][]byte
			for range n {
				for i, b := range sides[who.suite].handshake(t, who.role, who.kem) {
					got[i] = append(got[i], b)
				}
			}
			mu.Lock()
			out[who] = got
			mu.Unlock()
		})
	}
	wg.Wait()
	if t.Failed() {
		t.FailNow()
	}
	return out
}

// the same messages with the header the former format had in the clear and the
// length it gave them
func asBefore(who speaker, flights [][]byte) [][]byte {
	version, mode, addr, size := byte(4), byte(1), "", 528
	if who.kem == link.KEMMLKEM1024 {
		version, size = 5, 2112
	}
	if who.role == "node" {
		mode, addr = 2, "relay-1:9000"
	}
	out := make([][]byte, len(flights))
	for i, b := range flights {
		out[i] = append(append([]byte{version, mode, byte(len(addr))}, addr...), b...)[:size]
	}
	return out
}

// neither the length nor a simple classifier tells a client from a node, one
// suite from the other or a hybrid link from a classical one, by either message
// of a handshake. This is a check on made-up handshakes and no measurement: the
// margin is five deviations of the AUC of two samples with nothing between them,
// so it says that no large difference is left, not how small the rest is
func TestFirstFlightsDoNotTellTheirSpeaker(t *testing.T) {
	n := 200
	flights := recordFlights(t, n)
	margin := 5 * metrics.NullAUCSD(n/2, n/2)
	for who, messages := range flights {
		for i, all := range messages {
			for _, b := range all {
				if len(b) != 2112 {
					t.Fatalf("%v: message %d of %d bytes, want 2112", who, i+1, len(b))
				}
			}
		}
	}
	for _, pair := range []struct {
		name     string
		one, two speaker
	}{
		{"client and node, hybrid", hybridClient, hybridNode},
		{"client and node, classical", classicalClient, classicalNode},
		{"client and node, gost", gostClient, gostNode},
		{"clients of the suites", hybridClient, gostClient},
		{"nodes of the suites", hybridNode, gostNode},
		{"clients of the suites without a KEM", classicalClient, gostClient},
		{"hybrid and classical clients", hybridClient, classicalClient},
	} {
		for i := range 2 {
			if auc := flightAUC(t, flights[pair.one][i], flights[pair.two][i]); math.Abs(auc-0.5) > margin {
				t.Errorf("%s: AUC %.3f by message %d, want 0.5 within %.3f", pair.name, auc, i+1, margin)
			}
		}
	}

	// the controls: the same classifier tells each of these apart without an error
	for _, pair := range []struct {
		name     string
		one, two [][]byte
	}{
		{"the former format, client and node, hybrid", asBefore(hybridClient, flights[hybridClient][0]), asBefore(hybridNode, flights[hybridNode][0])},
		{"the former format, client and node, gost", asBefore(gostClient, flights[gostClient][0]), asBefore(gostNode, flights[gostNode][0])},
		{"the former format, clients of the suites", asBefore(hybridClient, flights[hybridClient][0]), asBefore(gostClient, flights[gostClient][0])},
		{"an anonymous client and an authenticated one", flights[anonymousClient][0], flights[hybridClient][0]},
	} {
		if auc := flightAUC(t, pair.one, pair.two); auc != 1 {
			t.Errorf("%s: AUC %.3f, want 1", pair.name, auc)
		}
	}
	checkSuiteShowsInTheKey(t, flights)
}

// id-tc26-gost-3410-2012-256-paramSetA, RFC 7836, A.2
var gostP, gostA, gostB = hexInt("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFD97"),
	hexInt("C2173F1513981673AF4892C23035A27CE25E2013BF95AA33B22C656F277E7335"),
	hexInt("295F9BAE7428ED9CCC20E7C359A9D41A22FCCD9108E17BF7BA9337A6F8AE9513")

func hexInt(s string) *big.Int {
	n, ok := new(big.Int).SetString(s, 16)
	if !ok {
		panic(s)
	}
	return n
}

// the first 64 bytes are a point of the GOST curve
func startsWithAGOSTPoint(b []byte) bool {
	number := func(b []byte) *big.Int {
		b = bytes.Clone(b)
		slices.Reverse(b)
		return new(big.Int).SetBytes(b)
	}
	x, y := number(b[:32]), number(b[32:64])
	if x.Cmp(gostP) >= 0 || y.Cmp(gostP) >= 0 {
		return false
	}
	right := new(big.Int).Mul(x, x)
	right.Add(right, gostA).Mul(right, x).Add(right, gostB).Mod(right, gostP)
	return right.Cmp(y.Mul(y, y).Mod(y, gostP)) == 0
}

// what is left: an observer who tries the equation of the curve on the first
// bytes knows the suite of either message for sure. The envelope hides what it
// holds and not that it starts with a key. When this fails, the keys look like
// random bytes, and LIMITATIONS and THREAT_MODEL have to say so
func checkSuiteShowsInTheKey(t *testing.T, flights map[speaker][2][][]byte) {
	t.Helper()
	for who, messages := range flights {
		if who == anonymousClient {
			continue
		}
		for i, all := range messages {
			for _, b := range all {
				if got := startsWithAGOSTPoint(b); got != (who.suite == jcrypto.SuiteGOST) {
					t.Fatalf("%v: message %d starts with a GOST point: %v", who, i+1, got)
				}
			}
		}
	}
}
