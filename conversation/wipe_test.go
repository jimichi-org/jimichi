package conversation

import (
	"bytes"
	"testing"

	"github.com/jimichi-org/jimichi/crypto/secmem"
)

// an inbox of one that already holds a body: the next body is dropped and,
// under zeroing, its 5 bytes cleared; the counter takes one and the body in
// the channel stays
func TestFullInboxClearsTheDroppedBody(t *testing.T) {
	before := secmem.CurrentPolicy()
	t.Cleanup(func() { _ = secmem.SetPolicy(before) })
	for _, pol := range []secmem.Policy{secmem.Protected, secmem.Baseline} {
		if err := secmem.SetPolicy(pol); err != nil {
			t.Fatal(err)
		}
		c := &Conversation{messages: make(chan []byte, 1)}
		held := []byte("held")
		c.messages <- held
		body := bytes.Repeat([]byte{42}, 5)
		c.deliver(body)
		if got := c.n.inboxDropped.Load(); got != 1 {
			t.Fatalf("under %v InboxDropped = %d, want 1", pol, got)
		}
		if want := pol.Zero; bytes.Equal(body, make([]byte, 5)) != want {
			t.Fatalf("under %v the dropped body is %x", pol, body)
		}
		if got := <-c.messages; string(got) != "held" {
			t.Fatalf("the channel holds %q", got)
		}
	}
}
