package main

import (
	"flag"
	"log"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/crypto/suite"
	"github.com/jimichi-org/jimichi/mailbox"
	"github.com/jimichi-org/jimichi/wire"
)

// hands out keys as usual and remembers every buffer, so a test can see
// whether they were released
type recordingProvider struct {
	jcrypto.CryptoProvider
	mu   sync.Mutex
	keys []*secmem.Buffer
}

func (p *recordingProvider) record(b *secmem.Buffer) {
	p.mu.Lock()
	p.keys = append(p.keys, b)
	p.mu.Unlock()
}

func (p *recordingProvider) GenerateEphemeral() (*secmem.Buffer, []byte, error) {
	priv, pub, err := p.CryptoProvider.GenerateEphemeral()
	if err == nil {
		p.record(priv)
	}
	return priv, pub, err
}

func (p *recordingProvider) GenerateSigning() (*secmem.Buffer, []byte, error) {
	priv, pub, err := p.CryptoProvider.GenerateSigning()
	if err == nil {
		p.record(priv)
	}
	return priv, pub, err
}

func (p *recordingProvider) GenerateKEM() (*secmem.Buffer, []byte, error) {
	priv, pub, err := p.CryptoProvider.GenerateKEM()
	if err == nil {
		p.record(priv)
	}
	return priv, pub, err
}

func TestFailedStartReleasesTheKeys(t *testing.T) {
	inner, err := suite.New(jcrypto.SuiteC25519)
	if err != nil {
		t.Fatal(err)
	}
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()
	// the size probe of the suite makes a key pair once; it runs here so no case counts it
	if _, err := wire.PublicKeySize(inner); err != nil {
		t.Fatal(err)
	}

	for _, c := range []struct {
		name  string
		addrs [3]string
	}{
		{"cells port taken", [3]string{taken.Addr().String(), "127.0.0.1:0", "127.0.0.1:0"}},
		{"info port taken", [3]string{"127.0.0.1:0", taken.Addr().String(), "127.0.0.1:0"}},
		{"admin port taken", [3]string{"127.0.0.1:0", "127.0.0.1:0", taken.Addr().String()}},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := &recordingProvider{CryptoProvider: inner}
			var out logBuffer
			cfg := config{
				listen: c.addrs[0], info: c.addrs[1], stats: c.addrs[2],
				auth: true, name: testName, advertise: testAddr, descriptorTTL: time.Hour,
			}
			err := serveNode(p, cfg, log.New(&out, "", 0), make(chan os.Signal))
			if err == nil || !strings.Contains(err.Error(), "listen") {
				t.Fatalf("serveNode = %v, want a listen error", err)
			}
			if len(p.keys) != 4 {
				t.Fatalf("%d keys made, want the KEM key of the start check, the static key, the identity key and the one of the key pair check", len(p.keys))
			}
			for i, k := range p.keys {
				if k.Bytes() != nil {
					t.Fatalf("key %d was not released after the failed start", i)
				}
			}
			log := out.String()
			if !strings.Contains(log, "identity_hash=") || strings.Contains(log, "relay listening") {
				t.Fatalf("log of a failed start: %q, want the identity line and no listening line", log)
			}
		})
	}
}

// the flag reaches the relay as it is, the relay refuses a mean above 400 ms,
// and a node without the flag starts as before and says so
func TestDelayFlag(t *testing.T) {
	for _, c := range []struct {
		args []string
		want time.Duration
	}{
		{[]string{"-delay", "33.25ms"}, 33250000},
		{nil, 0},
	} {
		fs := flag.NewFlagSet("relay", flag.ContinueOnError)
		var cfg config
		registerFlags(fs, &cfg)
		if err := fs.Parse(c.args); err != nil {
			t.Fatal(err)
		}
		if got := relayConfig(nil, nil, nil, cfg, &node{}, nil).Delay; got != c.want {
			t.Fatalf("%v: relay delay %d ns, want %d", c.args, got, c.want)
		}
	}

	p, err := suite.New(jcrypto.SuiteC25519)
	if err != nil {
		t.Fatal(err)
	}
	base := config{listen: "127.0.0.1:0", info: "127.0.0.1:0", stats: "127.0.0.1:0", exit: exitMailbox, mailbox: mailbox.DefaultLimits(), descriptorTTL: time.Hour}
	over := base
	over.delay = 401 * time.Millisecond
	if err := serveNode(p, over, log.New(&logBuffer{}, "", 0), make(chan os.Signal)); err == nil || !strings.Contains(err.Error(), "delay 401ms outside") {
		t.Fatalf("serveNode with -delay 401ms = %v, want the relay to refuse it", err)
	}

	var out logBuffer
	stop := make(chan os.Signal, 1)
	done := make(chan error, 1)
	go func() { done <- serveNode(p, base, log.New(&out, "", 0), stop) }()
	limit := time.Now().Add(5 * time.Second)
	for !strings.Contains(out.String(), "relay listening") {
		if time.Now().After(limit) {
			t.Fatalf("the node did not start: %q", out.String())
		}
		time.Sleep(5 * time.Millisecond)
	}
	stop <- os.Interrupt
	if err := <-done; err != nil {
		t.Fatalf("serveNode = %v", err)
	}
	if !strings.Contains(out.String(), "period=0s, delay=0s,") {
		t.Fatalf("the startup line does not name the delay: %q", out.String())
	}
}
