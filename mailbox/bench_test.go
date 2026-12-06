package mailbox

import (
	"testing"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/suite"
)

// one request at the exit: the hash of the transcript of F, whose clearing
// NewContext now pays, and a put and a fetch on one queue
func BenchmarkDeliver(b *testing.B) {
	for _, s := range []jcrypto.Suite{jcrypto.SuiteC25519, jcrypto.SuiteGOST} {
		p, err := suite.New(s)
		if err != nil {
			b.Fatal(err)
		}
		b.Run(s.String(), func(b *testing.B) {
			st, err := NewStore(p, DefaultLimits(), time.Now)
			if err != nil {
				b.Fatal(err)
			}
			defer st.Close()
			req := Request{Tag: 1}
			for i := range req.Fetch {
				req.Fetch[i] = byte(i + 1)
			}
			id, err := QueueID(p, req.Fetch[:])
			if err != nil {
				b.Fatal(err)
			}
			req.Put = id
			raw := req.Bytes()
			payload := make([]byte, len(raw))
			for b.Loop() {
				copy(payload, raw)
				st.Deliver(1, payload)
			}
		})
	}
}
