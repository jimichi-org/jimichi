package lab

import (
	"net"
	"sync/atomic"
	"testing"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/crypto/suite"
	"github.com/jimichi-org/jimichi/link"
)

type countingLinks struct {
	jcrypto.CryptoProvider
	generate, encapsulate, decapsulate, dh atomic.Int64
}

func (c *countingLinks) NoiseDH(priv *secmem.Buffer, peerPub []byte) (*secmem.Buffer, error) {
	c.dh.Add(1)
	return c.CryptoProvider.NoiseDH(priv, peerPub)
}

func (c *countingLinks) GenerateKEM() (*secmem.Buffer, []byte, error) {
	c.generate.Add(1)
	return c.CryptoProvider.GenerateKEM()
}

func (c *countingLinks) Encapsulate(pub []byte) (*secmem.Buffer, []byte, error) {
	c.encapsulate.Add(1)
	return c.CryptoProvider.Encapsulate(pub)
}

func (c *countingLinks) Decapsulate(priv *secmem.Buffer, ct []byte) (*secmem.Buffer, error) {
	c.decapsulate.Add(1)
	return c.CryptoProvider.Decapsulate(priv, ct)
}

// h links a circuit, each with one ML-KEM exchange: h of every operation a
// circuit, none over the classical link. Only the handshakes of the links call
// NoiseDH, each side once a token, that of the envelope included: NK has es, es
// and ee, 6 calls, and KK es, es, ss, ee and se, 10, so a circuit of nk and h-1 kk
// makes 6 + 10(h-1). NK between the relays would make 6h and NN 6 + 2(h-1). A
// client that closes right after its echo breaks no circuit at a relay, and with
// the limits per source off no relay refuses one of hundreds from one address
func TestMeasureSetup(t *testing.T) {
	long := 2 * time.Second
	if testing.Short() {
		long = 300 * time.Millisecond
	}
	for _, c := range []struct {
		suite jcrypto.Suite
		kem   link.KEM
		hops  int
		modes string
		per   int
	}{
		{jcrypto.SuiteC25519, link.KEMNone, 1, "nk", 0},
		{jcrypto.SuiteC25519, link.KEMMLKEM1024, 1, "nk", 1},
		{jcrypto.SuiteC25519, link.KEMMLKEM1024, 2, "nk,kk", 2},
		{jcrypto.SuiteC25519, link.KEMDefault, 3, "nk,kk,kk", 0},
		{jcrypto.SuiteC25519, link.KEMMLKEM1024, 3, "nk,kk,kk", 3},
		{jcrypto.SuiteGOST, link.KEMNone, 3, "nk,kk,kk", 0},
	} {
		bare, err := suite.New(c.suite)
		if err != nil {
			t.Fatal(err)
		}
		p := &countingLinks{CryptoProvider: bare}
		var windows []bool
		run, err := MeasureSetup(SetupConfig{Hops: c.hops, Suite: c.suite, LinkKEM: c.kem, Duration: long, Gap: time.Millisecond, provider: p,
			OnWindow: func(open bool) { windows = append(windows, open) }})
		if err != nil {
			t.Fatalf("%+v: %v", c, err)
		}
		n := int64(len(run.Circuits))
		t.Logf("%v over %v, %d hops: %d circuits", c.suite, linkKEM(c.kem), c.hops, n)
		if n == 0 || run.Failed != 0 || run.FailedExtend+run.FailedLocal+run.Dropped+run.Broken+run.TimedOut+run.Expired+run.Refused != 0 {
			t.Errorf("%+v: %d circuits, %d failed, relays: %+v", c, n, run.Failed, run)
		}
		if run.LinkModes != c.modes || run.Relays != c.hops || len(windows) != 2 || !windows[0] || windows[1] {
			t.Errorf("%+v: links %s, %d relays, windows %v", c, run.LinkModes, run.Relays, windows)
		}
		want := n * int64(c.per)
		if g, e, d := p.generate.Load(), p.encapsulate.Load(), p.decapsulate.Load(); g != want || e != want || d != want {
			t.Errorf("%+v: %d generated, %d encapsulated, %d decapsulated, want %d of each", c, g, e, d, want)
		}
		if got, want := p.dh.Load(), n*int64(6+10*(c.hops-1)); got != want {
			t.Errorf("%+v: %d agreements of the links, want %d of %s", c, got, want, c.modes)
		}
		last := time.Duration(-1)
		for i, v := range run.Circuits {
			// the clock of windows moves in steps a circuit can fit into
			if v.At <= last || v.At >= long || v.Dial < 0 || v.Ready < v.Dial || i == 0 && v.At != 0 {
				t.Fatalf("%+v: circuit %d: %+v after one at %v", c, i, v, last)
			}
			last = v.At + v.Ready
		}
	}
}

func TestMeasureSetupRefuses(t *testing.T) {
	good := SetupConfig{Hops: 3, Suite: jcrypto.SuiteC25519, Duration: time.Second}
	for name, edit := range map[string]func(*SetupConfig){
		"no hops":       func(c *SetupConfig) { c.Hops = 0 },
		"four hops":     func(c *SetupConfig) { c.Hops = 4 },
		"no window":     func(c *SetupConfig) { c.Duration = 0 },
		"back in time":  func(c *SetupConfig) { c.Gap = -1 },
		"a KEM on gost": func(c *SetupConfig) { c.Suite, c.LinkKEM = jcrypto.SuiteGOST, link.KEMMLKEM1024 },
	} {
		cfg := good
		edit(&cfg)
		if _, err := MeasureSetup(cfg); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// a roster relay takes no anonymous link, so a chain here cannot fall back to
// the NN links Execute runs between its relays
func TestSetupRelaysRefuseAnonymousLinks(t *testing.T) {
	p, err := suite.New(jcrypto.SuiteC25519)
	if err != nil {
		t.Fatal(err)
	}
	nodes, chain, err := startRoster(p, link.KEMNone, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer stopNode(nodes[0])
	conn, err := net.Dial("tcp", chain[0].Addr)
	if err != nil {
		t.Fatal(err)
	}
	if c, err := link.DialWithConfig(conn, p, link.DialConfig{Anonymous: true, KEM: link.KEMNone}); err == nil {
		_ = c.Close()
		t.Error("a relay of the roster took an anonymous link")
	}
}
