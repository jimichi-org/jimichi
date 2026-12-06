package conversation

import (
	"testing"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/suite"
)

// one tick of two confirmed peers over fake circuits, a message in each: the
// requests reach the mailbox, the replies come back and both conversations
// tick, so the record of the end-to-end layer is sealed and opened under the
// policy in force, Secret included where the build has it
func BenchmarkTick(b *testing.B) {
	for _, s := range []jcrypto.Suite{jcrypto.SuiteC25519, jcrypto.SuiteGOST} {
		p, err := suite.New(s)
		if err != nil {
			b.Fatal(err)
		}
		b.Run(s.String(), func(b *testing.B) {
			n := newNet(b, p, nil)
			pa, pb := parties(b, p)
			ini := n.join("ini", pa, 1, 1, nil)
			resp := n.join("resp", pb, 1, 1, nil)
			n.start(b, ini, resp)
			for b.Loop() {
				ini.send(b, "tick")
				n.step()
				ini.got, resp.got = ini.got[:0], resp.got[:0]
			}
		})
	}
}
