package main

import (
	"errors"
	"flag"
	"io"
	"log"
	"os"
	"strings"
	"testing"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/crypto/suite"
	"github.com/jimichi-org/jimichi/link"
	"github.com/jimichi-org/jimichi/mailbox"
)

// a provider that fails the test once a key of the node is asked for; the KEM
// works, as the start check needs it, unless info or damaged says otherwise
type noKeys struct {
	jcrypto.CryptoProvider
	t       *testing.T
	info    *jcrypto.KEMInfo
	damaged bool
}

func (p noKeys) GenerateEphemeral() (*secmem.Buffer, []byte, error) {
	p.t.Error("a key was made before the start checks passed")
	return nil, nil, errors.New("no key")
}

func (p noKeys) GenerateSigning() (*secmem.Buffer, []byte, error) {
	p.t.Error("an identity was made before the start checks passed")
	return nil, nil, errors.New("no key")
}

func (p noKeys) KEMInfo() jcrypto.KEMInfo {
	if p.info != nil {
		return *p.info
	}
	return p.CryptoProvider.KEMInfo()
}

func (p noKeys) Encapsulate(pub []byte) (*secmem.Buffer, []byte, error) {
	k, ct, err := p.CryptoProvider.Encapsulate(pub)
	if err == nil && p.damaged {
		ct[0] ^= 1
	}
	return k, ct, err
}

func newSuite(t *testing.T, s jcrypto.Suite) jcrypto.CryptoProvider {
	t.Helper()
	p, err := suite.New(s)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLinkKEMFlag(t *testing.T) {
	c, g := newSuite(t, jcrypto.SuiteC25519), newSuite(t, jcrypto.SuiteGOST)
	for _, tc := range []struct {
		p    jcrypto.CryptoProvider
		args []string
		want link.KEM
		text string
	}{
		{c, nil, link.KEMMLKEM1024, ""},
		{g, nil, link.KEMNone, ""},
		{c, []string{"-link-kem", "suite"}, link.KEMMLKEM1024, ""},
		{c, []string{"-link-kem", "mlkem1024"}, link.KEMMLKEM1024, ""},
		{c, []string{"-link-kem", "none"}, link.KEMNone, ""},
		{g, []string{"-link-kem", "none"}, link.KEMNone, ""},
		{g, []string{"-link-kem", "mlkem1024"}, 0, "-link-kem mlkem1024 on suite gost: " + jcrypto.ErrNoKEM.Error()},
		{noKeys{CryptoProvider: c, t: t, info: &jcrypto.KEMInfo{}}, nil, 0, "-link-kem suite on suite c25519: " + jcrypto.ErrNoKEM.Error()},
		{c, []string{"-link-kem", "mlkem768"}, 0, `-link-kem "mlkem768": want suite, mlkem1024 or none`},
	} {
		fs := flag.NewFlagSet("relay", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		var cfg config
		_, name, _ := registerFlags(fs, &cfg)
		if err := fs.Parse(tc.args); err != nil {
			t.Fatal(err)
		}
		got, err := parseLinkKEM(tc.p, *name)
		if tc.text == "" && (err != nil || got != tc.want) || tc.text != "" && (err == nil || err.Error() != tc.text) {
			t.Errorf("%s %v: %s, %v; want %s %q", tc.p.Suite(), tc.args, got, err, tc.want, tc.text)
		}
		cfg.linkKEM = got
		if rc := relayConfig(tc.p, nil, nil, cfg, &node{}, nil); rc.LinkKEM != got {
			t.Errorf("the relay gets %s, want %s", rc.LinkKEM, got)
		}
	}
}

// a node whose link KEM cannot work stops before it makes a key or prints a pin
func TestNodeWithoutAWorkingLinkKEMMakesNoKey(t *testing.T) {
	c := newSuite(t, jcrypto.SuiteC25519)
	foreign := c.KEMInfo()
	foreign.Name = "MLKEM768"
	for name, tc := range map[string]struct {
		p    noKeys
		kem  link.KEM
		want string
	}{
		"ML-KEM on GOST":            {noKeys{CryptoProvider: newSuite(t, jcrypto.SuiteGOST)}, link.KEMMLKEM1024, jcrypto.ErrNoKEM.Error()},
		"c25519 without its KEM":    {noKeys{CryptoProvider: c, info: &jcrypto.KEMInfo{}}, link.KEMDefault, jcrypto.ErrNoKEM.Error()},
		"c25519 with another KEM":   {noKeys{CryptoProvider: c, info: &foreign}, link.KEMDefault, "does not know"},
		"a KEM that does not agree": {noKeys{CryptoProvider: c, damaged: true}, link.KEMDefault, "does not agree"},
	} {
		tc.p.t = t
		var out logBuffer
		cfg := config{
			listen: "127.0.0.1:0", info: "127.0.0.1:0", stats: "127.0.0.1:0", linkKEM: tc.kem,
			auth: true, name: testName, advertise: testAddr, descriptorTTL: time.Hour, onionRotate: time.Hour,
		}
		err := serveNode(tc.p, cfg, log.New(&out, "", 0), make(chan os.Signal))
		if err == nil || !strings.HasPrefix(err.Error(), "link KEM: ") || !strings.Contains(err.Error(), tc.want) || out.String() != "" {
			t.Errorf("%s: serveNode = %v, log %q; want %q and no line", name, err, out.String(), tc.want)
		}
	}
}

func TestStartLineNamesTheLinkKEM(t *testing.T) {
	for _, tc := range []struct {
		suite jcrypto.Suite
		kem   link.KEM
		line  string
		warns bool
	}{
		{jcrypto.SuiteC25519, link.KEMDefault, " suite=c25519, link_kem=mlkem1024, ", false},
		{jcrypto.SuiteC25519, link.KEMNone, " suite=c25519, link_kem=none, ", true},
		{jcrypto.SuiteGOST, link.KEMDefault, " suite=gost, link_kem=none, ", false},
	} {
		var out logBuffer
		stop := make(chan os.Signal, 1)
		done := make(chan error, 1)
		cfg := config{listen: "127.0.0.1:0", info: "127.0.0.1:0", stats: "127.0.0.1:0", exit: exitMailbox, mailbox: mailbox.DefaultLimits(), descriptorTTL: time.Hour, linkKEM: tc.kem}
		go func() { done <- serveNode(newSuite(t, tc.suite), cfg, log.New(&out, "", 0), stop) }()
		for limit := time.Now().Add(5 * time.Second); !strings.Contains(out.String(), "relay listening"); time.Sleep(5 * time.Millisecond) {
			if time.Now().After(limit) {
				t.Fatalf("the node did not start: %q", out.String())
			}
		}
		stop <- os.Interrupt
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if log := out.String(); !strings.Contains(log, tc.line) || strings.Contains(log, "WARNING: -link-kem none, ") != tc.warns {
			t.Errorf("%s, %s: %q; want %q and a warning: %v", tc.suite, tc.kem, log, tc.line, tc.warns)
		}
	}
}
