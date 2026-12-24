package e2e

import (
	"testing"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/suite"
)

func eachSuiteB(b *testing.B, run func(b *testing.B, p jcrypto.CryptoProvider)) {
	for _, s := range []jcrypto.Suite{jcrypto.SuiteC25519, jcrypto.SuiteGOST} {
		p, err := suite.New(s)
		if err != nil {
			b.Fatal(err)
		}
		b.Run(s.String(), func(b *testing.B) { run(b, p) })
	}
}

// one handshake of both sides: two sessions with their key checks, kk1 and kk2
func BenchmarkKK(b *testing.B) {
	eachSuiteB(b, func(b *testing.B, p jcrypto.CryptoProvider) {
		idI, idR := identities(b, p, p)
		for b.Loop() {
			ini, err := NewSession(p, idI, idR.Card(), Options{})
			if err != nil {
				b.Fatal(err)
			}
			resp, err := NewSession(p, idR, idI.Card(), Options{})
			if err != nil {
				b.Fatal(err)
			}
			kk1, _ := ini.Handshake()
			if _, err := resp.Receive(kk1); err != nil {
				b.Fatal(err)
			}
			kk2, _ := resp.Handshake()
			if _, err := ini.Receive(kk2); err != nil {
				b.Fatal(err)
			}
			ini.Close()
			resp.Close()
		}
	})
}

// one record: the descents of both ends, a Seal and an Open. The cost of a
// descent depends on the number, so only the mean over many records counts
func BenchmarkRatchetStep(b *testing.B) {
	eachSuiteB(b, func(b *testing.B, p jcrypto.CryptoProvider) {
		idI, idR := identities(b, p, p)
		pr := &pair{idI: idI, idR: idR}
		pr.ini = newSession(b, p, idI, idR.Card(), Options{})
		pr.resp = newSession(b, p, idR, idI.Card(), Options{})
		pr.handshake(b)
		body := make([]byte, MaxBody)
		for b.Loop() {
			rec, err := pr.ini.Seal(body)
			if err != nil {
				b.Fatal(err)
			}
			if _, err := pr.resp.Receive(rec); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func livePairB(b *testing.B, p jcrypto.CryptoProvider) *pair {
	idI, idR := identities(b, p, p)
	pr := &pair{idI: idI, idR: idR}
	pr.ini = newSession(b, p, idI, idR.Card(), Options{})
	pr.resp = newSession(b, p, idR, idI.Card(), Options{})
	pr.handshake(b)
	return pr
}

// the sender's half of a record on the tick of a client before its request
// goes out: the seal with its leaf prepared, under the policy in force, Secret
// included where the build has it
func BenchmarkRecordSeal(b *testing.B) {
	eachSuiteB(b, func(b *testing.B, p jcrypto.CryptoProvider) {
		pr := livePairB(b, p)
		body := make([]byte, MaxBody)
		for i := 0; i < b.N; i++ {
			b.StopTimer()
			pr.ini.Prepare()
			b.StartTimer()
			if _, err := pr.ini.Seal(body); err != nil {
				b.Fatal(err)
			}
		}
	})
}

// the work after the request went out, the mean over the numbers
func BenchmarkPrepare(b *testing.B) {
	eachSuiteB(b, func(b *testing.B, p jcrypto.CryptoProvider) {
		pr := livePairB(b, p)
		for i := 0; i < b.N; i++ {
			b.StopTimer()
			if _, err := pr.ini.SealDummy(); err != nil {
				b.Fatal(err)
			}
			b.StartTimer()
			pr.ini.Prepare()
		}
	})
}

// the receiver's half: the descent and the open, the mean over the numbers;
// the seal of each record is left out of the time
func BenchmarkRecordOpen(b *testing.B) {
	eachSuiteB(b, func(b *testing.B, p jcrypto.CryptoProvider) {
		pr := livePairB(b, p)
		body := make([]byte, MaxBody)
		for i := 0; i < b.N; i++ {
			b.StopTimer()
			rec, err := pr.ini.Seal(body)
			if err != nil {
				b.Fatal(err)
			}
			b.StartTimer()
			if _, err := pr.resp.Receive(rec); err != nil {
				b.Fatal(err)
			}
		}
	})
}
