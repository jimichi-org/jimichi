package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// what the client no longer takes, and any other command line it cannot run:
// status 2 with the flag or the place named, no identity and no connection to
// any listed node. Neither the message nor a stray argument is repeated
func TestRemovedModesAreRefused(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	dialled := make(chan string, 64)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			dialled <- c.RemoteAddr().String()
			_ = c.Close()
		}
	}()
	_, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	mailbox := "127.0.0.3:" + port
	base := []string{"-nodes", "127.0.0.1:" + port + ",127.0.0.2:" + port + "," + mailbox, "-mailbox", mailbox, "-fixed-chain", "-info-port", port,
		"-admin", "127.0.0.1:0", "-auth=false", "-harden=false", "-keymem", "none"}
	stray := func(n int) string {
		return fmt.Sprintf("argument %d is not a flag, and what follows it was not read; a switch takes its value as -name=false", len(base)+n)
	}
	const (
		secret    = "relay-secret.example:9000"
		noOther   = "-peer=false: the client has no mode without the end-to-end session"
		undefined = "flag provided but not defined: "
	)
	for _, c := range []struct {
		name string
		args []string
		want string
	}{
		{"no session", []string{"-peer=false", "-message", secret}, noOther},
		{"no session and no mailbox", []string{"-peer=false", "-mailbox="}, noOther},
		{"no session, the value apart", []string{"-peer", "false", "-message", secret}, stray(2)},
		{"the fixed mode", []string{"-message", secret, "-mode", "fixed"}, undefined + "-mode"},
		{"the immediate mode", []string{"-message", secret, "-mode=immediate"}, undefined + "-mode"},
		{"cover cells", []string{"-message", secret, "-cover", "1s"}, undefined + "-cover"},
		{"no mailbox", []string{"-mailbox=", "-message", secret}, "no -mailbox"},
		{"one hop", []string{"-hops", "1", "-message", secret}, "-hops 1: "},
		{"a message of two words", []string{"-message", "hello", secret, "-count", "1"}, stray(3)},
		{"a switch with its value apart", []string{"-consistency", "true", "-count", "1"}, stray(2)},
		{"a stray address", []string{secret}, stray(1)},
		{"a rate of zero", []string{"-rate", "0"}, "-rate "},
		{"negative count", []string{"-count=-1"}, "-count "},
		{"a message past the record", []string{"-message", secret + strings.Repeat("x", maxText)}, "-message: "},
		{"more hops than nodes", []string{"-hops", "4"}, "-nodes lists 3 nodes"},
		{"an unknown suite", []string{"-suite", "none"}, ""},
		{"an unknown level of the sandbox", []string{"-sandbox", "on"}, `-sandbox "on": want strict`},
		{"no level of the sandbox", []string{"-sandbox="}, `-sandbox "": want strict`},
		{"an unknown link KEM", []string{"-link-kem", "x"}, "-link-kem "},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, self, append(append([]string{}, base...), c.args...)...)
			cmd.Env = append(os.Environ(), asClient+"=1")
			out, _ := cmd.CombinedOutput()
			if code := cmd.ProcessState.ExitCode(); code != exitFlags || !strings.Contains(string(out), c.want) {
				t.Errorf("status %d, want %d and %q:\n%s", code, exitFlags, c.want, out)
			}
			if strings.Contains(string(out), secret) {
				t.Errorf("the refusal repeats the argument:\n%s", out)
			}
			if strings.Contains(string(out), "card_hash=") {
				t.Errorf("an identity before the refusal:\n%s", out)
			}
			// connections are accepted in order, so one of the test's own comes
			// after every one the client made
			last, err := net.Dial("tcp", ln.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer last.Close()
			for {
				select {
				case from := <-dialled:
					if from == last.LocalAddr().String() {
						return
					}
					t.Error("the client reached a node")
				case <-time.After(10 * time.Second):
					t.Fatal("the listener did not take the connection of the test")
				}
			}
		})
	}
}
