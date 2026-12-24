package main

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jimichi-org/jimichi/client"
	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/e2e"
	"github.com/jimichi-org/jimichi/mailbox"
	"github.com/jimichi-org/jimichi/relay"
)

// long enough for no sealed record to hold it by chance
const openMark = "a message no exit may read"

// a payload the exit was handed as a client may send it: a request of the
// mailbox, 427 bytes, with a record of one of the kinds or none at all, and the
// text of no message in it
func asSealed(payload []byte, kinds ...byte) (kind byte, err error) {
	if bytes.Contains(payload, []byte(openMark)) {
		return 0, errors.New("the text of a message")
	}
	req, err := mailbox.ParseRequest(payload)
	switch {
	case err != nil:
		return 0, fmt.Errorf("%d bytes: %w", len(payload), err)
	case !req.Puts() && req.Record != [mailbox.RecordSize]byte{}:
		return 0, errors.New("a record that is put nowhere")
	case !req.Puts():
		return 0, nil
	case !bytes.Contains(kinds, req.Record[:1]):
		return 0, fmt.Errorf("a record of kind %#02x", req.Record[0])
	}
	return req.Record[0], nil
}

// the distinct records of each kind among the payloads, copies counted once
func recordsOf(t *testing.T, payloads [][]byte, kinds ...byte) map[byte]int {
	t.Helper()
	seen, count := map[string]bool{}, map[byte]int{}
	for i, payload := range payloads {
		kind, err := asSealed(payload, kinds...)
		if err != nil {
			t.Fatalf("payload %d of %d at the exit: %v", i, len(payloads), err)
		}
		if rec := string(payload[len(payload)-mailbox.RecordSize:]); kind != 0 && !seen[rec] {
			seen[rec] = true
			count[kind]++
		}
	}
	return count
}

// two clients that nothing tells how to talk but their flags to the mailbox
// and the network: whatever the exit is handed, from the start through the
// handshake to two answered messages, is a request that carries no record or a
// sealed one. A hybrid handshake is five records each way, one on GOST
func TestExitSeesOnlyRecords(t *testing.T) {
	for _, s := range []jcrypto.Suite{jcrypto.SuiteC25519, jcrypto.SuiteGOST} {
		t.Run(s.String(), func(t *testing.T) {
			t.Parallel()
			bed := newPeerBed(t, s)
			bed.tap(nil)
			plain := []string{"-harden=false", "-keymem", "none"}
			a := bed.start(t, "a", nil, append(plain, "-message", openMark, "-count", "2", "-interval", (messageTicks*bed.rate).String())...)
			b := bed.start(t, "b", nil, append(plain, "-respond", "-interval", "0")...)
			a.admin(t)
			b.admin(t)
			a.await(t, "requests before the introduction", func(string) bool { return len(bed.payloads()) >= 8 })
			if got := recordsOf(t, bed.payloads()); len(got) != 0 {
				t.Fatalf("records before the introduction: %v", got)
			}
			bed.introduce(t, a, b)
			bed.wait(t, "two round trips", bed.legs(handshakeLegs+2)+1+messageTicks, func() bool { return roundTrips(a.out.String()) >= 2 })

			parts := 1
			if s == jcrypto.SuiteC25519 {
				parts = 5
			}
			got := recordsOf(t, bed.payloads(), 0x01, 0x02, 0x03)
			if got[0x01] < parts || got[0x02] < parts || got[0x03] < 4 {
				t.Fatalf("records by kind %v, want at least %d of each handshake message and 4 of data", got, parts)
			}
		})
	}
}

// the check above is worth what it refuses: a bare text and a request whose
// record of data holds the text open, both over a circuit to the same exit
func TestTheCheckOfTheExitRefusesOpenText(t *testing.T) {
	bed := newPeerBed(t, jcrypto.SuiteC25519)
	bed.tap(nil)
	c, err := client.Dial(client.Config{Provider: bed.p, Chain: bed.nodes})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	open := mailbox.Request{Put: [mailbox.IDSize]byte{1}}
	open.Record[0] = 0x03
	copy(open.Record[100:], openMark)
	for i, payload := range [][]byte{[]byte(openMark), open.Bytes()} {
		if err := c.Send(payload); err != nil {
			t.Fatal(err)
		}
		for limit := time.Now().Add(time.Minute); len(bed.payloads()) <= i; time.Sleep(10 * time.Millisecond) {
			if time.Now().After(limit) {
				t.Fatalf("payload %d did not reach the exit", i)
			}
		}
		if _, err := asSealed(bed.payloads()[i], 0x01, 0x02, 0x03); err == nil {
			t.Errorf("payload %d passes as sealed", i)
		}
	}
}

func counterOf(out, name string) int {
	all := regexp.MustCompile(`(?m) e2e state=.* `+name+`=(\d+)( |$)`).FindAllStringSubmatch(out, -1)
	if len(all) == 0 {
		return -1
	}
	n, _ := strconv.Atoi(all[len(all)-1][1])
	return n
}

// an exit that keeps no mailbox gets no message, whichever side of the
// handshake the client is on: one that sends every request back, whose answers
// do not parse, and one that says nothing, over which the circuit ends and is
// built again. The initiator offers its handshake and nothing else, the
// responder waits for one and puts nothing. The payloads are counted, not the
// time: at least 20 requests, 3 of the initiator with a put
func TestWrongExitGetsNoMessage(t *testing.T) {
	const requests, puts = 20, 3
	for _, s := range []jcrypto.Suite{jcrypto.SuiteC25519, jcrypto.SuiteGOST} {
		for _, initiator := range []bool{true, false} {
			for name, answer := range map[string]relay.Deliver{
				"echo":   func(_ uint64, payload []byte) []byte { return payload },
				"silent": func(uint64, []byte) []byte { return nil },
			} {
				t.Run(fmt.Sprintf("%s, initiator %v, %s", s, initiator, name), func(t *testing.T) {
					t.Parallel()
					bed := newPeerBed(t, s)
					bed.tap(answer)
					pr := bed.start(t, "client", []string{reportEveryVar + "=" + bed.reportEvery().String()}, "-harden=false", "-keymem", "none",
						"-message", openMark, "-count", "0", "-interval", bed.rate.String(), "-respond")
					text, _ := pr.card(t, bed.p)
					own, err := e2e.ParseCard(text)
					if err != nil {
						t.Fatal(err)
					}
					bed.talkers = []talker{{pr, own.Queue}}
					contact := newPeerID(t, bed.p, bed.addrs[2]).card
					for bytes.Compare(own.Static, contact.Static) < 0 != initiator {
						contact = newPeerID(t, bed.p, bed.addrs[2]).card
					}
					mustCall(t, http.MethodPut, "http://"+pr.admin(t)+"/contact", contact.String(), http.StatusNoContent)
					from := len(bed.payloads())
					withPut := func() (n int) {
						for _, payload := range bed.payloads() {
							if req, err := mailbox.ParseRequest(payload); err == nil && req.Puts() {
								n++
							}
						}
						return n
					}
					bed.wait(t, "requests after the pin", requests, func() bool {
						return len(bed.payloads()) >= from+requests && (!initiator || withPut() >= puts)
					})
					if name == "silent" && !testing.Short() {
						pr.await(t, "the end of the circuit and another", func(out string) bool {
							return strings.Contains(out, " circuit closed: conversation: no reply in time\n") && counterOf(out, "rebuilds") >= 1 && counterOf(out, "unanswered") >= 1
						})
					}
					if name == "echo" {
						pr.await(t, "replies that do not parse", func(out string) bool { return counterOf(out, "bad_replies") >= requests })
					}
					recordsOf(t, bed.payloads(), 0x01)
					out := pr.out.String()
					if n := withPut(); !initiator && n != 0 {
						t.Fatalf("%d puts of a responder nobody has answered", n)
					}
					if roundTrips(out) != 0 || name == "silent" && counterOf(out, "bad_replies") > 0 || strings.Contains(out, openMark) {
						t.Fatalf("over an exit without a mailbox:\n%s", out)
					}
				})
			}
		}
	}
}
