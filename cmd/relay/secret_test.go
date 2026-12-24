package main

import (
	"log"
	"os"
	"strings"
	"testing"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/suite"
	"github.com/jimichi-org/jimichi/mailbox"
)

// a relay runs nothing under Secret: it starts under all on any build and its
// start line says the measure is n/a
func TestRelaySecretIsNotApplicable(t *testing.T) {
	p, err := suite.New(jcrypto.SuiteC25519)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config{listen: "127.0.0.1:0", info: "127.0.0.1:0", stats: "127.0.0.1:0", exit: exitMailbox, mailbox: mailbox.DefaultLimits(), descriptorTTL: time.Hour, keymem: "all"}
	var out logBuffer
	stop := make(chan os.Signal, 1)
	done := make(chan error, 1)
	go func() { done <- serveNode(p, cfg, log.New(&out, "", 0), stop) }()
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
	if !strings.Contains(out.String(), "keymem=all, lockall=off, secret=n/a,") {
		t.Fatalf("the startup line does not say secret is n/a: %q", out.String())
	}
}
