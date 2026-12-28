package e2e

import (
	"slices"
	"testing"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
)

func eachSuiteB(b *testing.B, run func(b *testing.B, p jcrypto.CryptoProvider)) {
	for _, s := range []jcrypto.Suite{jcrypto.SuiteC25519, jcrypto.SuiteGOST} {
		b.Run(s.String(), func(b *testing.B) { run(b, mustSuite(b, s)) })
	}
}

// one handshake of both sides: two sessions with their key checks, kk1 and kk2,
// in the hybrid five records each
func BenchmarkKK(b *testing.B) {
	run := func(b *testing.B, p jcrypto.CryptoProvider) {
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
			for _, side := range [][2]*Session{{ini, resp}, {resp, ini}} {
				for range side[0].handshakeRecords() {
					rec, _ := side[0].Handshake()
					if _, err := side[1].Receive(rec); err != nil {
						b.Fatal(err)
					}
				}
			}
			ini.Close()
			resp.Close()
		}
	}
	eachKEMB(b, "", run)
}

// the leaves the bench set of cmd/lab pairs by suite and by KEM
func eachKEMB(b *testing.B, name string, run func(b *testing.B, p jcrypto.CryptoProvider)) {
	c25519 := mustSuite(b, jcrypto.SuiteC25519)
	b.Run("c25519/"+name+"kem=none", func(b *testing.B) { run(b, withoutKEM{c25519}) })
	b.Run("c25519/"+name+"kem=mlkem1024", func(b *testing.B) { run(b, c25519) })
	b.Run("gost/"+name+"kem=none", func(b *testing.B) { run(b, mustSuite(b, jcrypto.SuiteGOST)) })
}

// one piece of a renewal, each on a tick of its own after the request went out:
// the initiator starts it, the responder answers, the initiator finishes. The two
// last cut both trees to the record number, so they are means over the numbers
func BenchmarkRenew(b *testing.B) {
	for at, name := range []string{"start", "answer", "finish"} {
		eachKEMB(b, name+"/", func(b *testing.B, p jcrypto.CryptoProvider) {
			clock := newClock()
			opt := Options{RenewEvery: time.Minute, Now: clock.Now}
			idI, idR := identities(b, p, p)
			ini, resp := newSession(b, p, idI, idR.Card(), opt), newSession(b, p, idR, idI.Card(), opt)
			(&pair{idI: idI, idR: idR, ini: ini, resp: resp}).handshake(b)
			dummy := func(from, to *Session) {
				rec, err := from.SealDummy()
				if err != nil {
					b.Fatal(err)
				}
				mustReceive(b, to, rec, EventDummy)
			}
			dummy(ini, resp)
			dummy(resp, ini)
			parts := stepCount(ini.renewalSize())
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				b.StopTimer()
				clock.Add(time.Minute)
				for k, piece := range []struct{ by, to *Session }{{ini, resp}, {resp, ini}, {ini, resp}} {
					if k == at {
						b.StartTimer()
					}
					piece.by.Renew()
					if k == at {
						b.StopTimer()
					}
					if k < 2 {
						for range parts {
							dummy(piece.by, piece.to)
						}
					}
				}
				dummy(ini, resp)
				dummy(resp, ini)
				b.StartTimer()
			}
			b.StopTimer()
			if a, q := ini.Stats(), resp.Stats(); a.Renewals != uint64(b.N) || q.Renewals != uint64(b.N) || a.StepFailures+q.StepFailures != 0 {
				b.Fatalf("%d renewals: %+v %+v", b.N, a, q)
			}
		})
	}
}

// one received part of the hybrid handshake at the responder: a stranger's, one
// of the first four of its own pair, and the fifth, which opens kk1 and writes kk2
func BenchmarkPart(b *testing.B) {
	p := mustSuite(b, jcrypto.SuiteC25519)
	idI, idR := identities(b, p, p)
	recs := message(b, newSession(b, p, idI, idR.Card(), Options{}))
	responder := func(b *testing.B, taken int) *Session {
		s, err := NewSession(p, idR, idI.Card(), Options{})
		if err != nil {
			b.Fatal(err)
		}
		for _, rec := range recs[:taken] {
			mustReceive(b, s, rec, EventPart)
		}
		return s
	}
	b.Run("c25519/stranger", func(b *testing.B) {
		s := responder(b, 0)
		defer s.Close()
		rec := slices.Clone(recs[0])
		rec[RecordSize-1] ^= 1
		for b.Loop() {
			if _, err := s.Receive(rec); err == nil {
				b.Fatal("a stranger's part was taken")
			}
		}
	})
	for _, part := range []struct {
		name string
		at   int
	}{{"own", 0}, {"last", partCount - 1}} {
		b.Run("c25519/"+part.name, func(b *testing.B) {
			for b.Loop() {
				b.StopTimer()
				s := responder(b, part.at)
				b.StartTimer()
				_, err := s.Receive(recs[part.at])
				b.StopTimer()
				if err != nil {
					b.Fatal(err)
				}
				s.Close()
				b.StartTimer()
			}
		})
	}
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
