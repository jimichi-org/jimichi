package crypto_test

import (
	"bytes"
	"errors"
	"strings"
	"sync"
	"testing"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/internal/srccheck"
	"github.com/jimichi-org/jimichi/crypto/providertest"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/crypto/suite"
)

func TestResolveRekey(t *testing.T) {
	for in, want := range map[int]int{0: 50, 1: 1, 49: 49, 8192: 8192, -1: -1, -8193: -1} {
		got, err := jcrypto.ResolveRekey(in)
		if err != nil || got != want {
			t.Errorf("ResolveRekey(%d) = %d, %v, want %d", in, got, err, want)
		}
		if again, err := jcrypto.ResolveRekey(got); err != nil || again != got {
			t.Errorf("ResolveRekey(%d) = %d, %v: a resolved value moved", got, again, err)
		}
	}
	if got, err := jcrypto.ResolveRekey(8193); err == nil {
		t.Errorf("ResolveRekey(8193) = %d", got)
	}
}

func TestParseRekey(t *testing.T) {
	for in, want := range map[string]int{"off": -1, "1": 1, "50": 50, "8192": 8192} {
		if got, err := jcrypto.ParseRekey(in); err != nil || got != want {
			t.Errorf("ParseRekey(%q) = %d, %v, want %d", in, got, err, want)
		}
	}
	for _, in := range []string{"", "0", "-1", "8193", "Off", "none", "+5", "050", " 5", "5s", "99999999999999999999"} {
		if got, err := jcrypto.ParseRekey(in); err == nil {
			t.Errorf("ParseRekey(%q) = %d", in, got)
		}
	}
}

// watched sees what a step hands to the provider: the buffer of the next key
// and the memory the zeroes are sealed into
type watched struct {
	jcrypto.CryptoProvider
	fail      error
	elsewhere bool
	keys      []*secmem.Buffer
	sealed    []byte
	secret    []bool
	aeads     []*watchedAEAD
}

type watchedAEAD struct {
	jcrypto.AEAD
	w         *watched
	destroyed int
}

func (w *watched) NewAEAD(key *secmem.Buffer) (jcrypto.AEAD, error) {
	w.keys = append(w.keys, key)
	w.secret = append(w.secret, secmem.SecretActive())
	if w.fail != nil {
		return nil, w.fail
	}
	a, err := w.CryptoProvider.NewAEAD(key)
	if err != nil {
		return nil, err
	}
	out := &watchedAEAD{AEAD: a, w: w}
	w.aeads = append(w.aeads, out)
	return out, nil
}

func (a *watchedAEAD) Seal(dst, nonce, plaintext, ad []byte) []byte {
	if a.w.elsewhere {
		dst = nil
	}
	out := a.AEAD.Seal(dst, nonce, plaintext, ad)
	a.w.sealed = out
	a.w.secret = append(a.w.secret, secmem.SecretActive())
	return out
}

func (a *watchedAEAD) Destroy() {
	a.destroyed++
	a.AEAD.Destroy()
}

func eachSuite(t *testing.T, f func(t *testing.T, w *watched, nonce []byte)) {
	for _, s := range []jcrypto.Suite{jcrypto.SuiteC25519, jcrypto.SuiteGOST} {
		t.Run(s.String(), func(t *testing.T) {
			p, err := suite.New(s)
			if err != nil {
				t.Fatal(err)
			}
			f(t, &watched{CryptoProvider: p}, providertest.RekeyNoncesOf(s).Link)
		})
	}
}

func policy(t *testing.T, p secmem.Policy) {
	t.Helper()
	was := secmem.CurrentPolicy()
	t.Cleanup(func() { _ = secmem.SetPolicy(was) })
	if err := secmem.SetPolicy(p); err != nil {
		t.Fatal(err)
	}
}

func rekeyer(t *testing.T, p jcrypto.CryptoProvider) *jcrypto.Rekeyer {
	t.Helper()
	r, err := jcrypto.NewRekeyer(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.Close)
	return r
}

func firstAEAD(t *testing.T, p jcrypto.CryptoProvider) jcrypto.AEAD {
	t.Helper()
	k, err := secmem.NewFrom(bytes.Repeat([]byte{7}, p.KeySize()))
	if err != nil {
		t.Fatal(err)
	}
	defer k.Release()
	a, err := p.NewAEAD(k)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// every step uses the same two buffers and leaves them zero, both parts of it
// run under Secret and the old AEAD is destroyed. The policy is that of the
// moment the Rekeyer was made: without zeroing the key stays, which shows the
// check can fail
func TestStepUsesItsOwnBuffersAndClearsThem(t *testing.T) {
	kept := secmem.Policy{OffHeap: true, Lock: true, DontDump: true}
	for _, pol := range []secmem.Policy{secmem.Protected, kept} {
		eachSuite(t, func(t *testing.T, w *watched, nonce []byte) {
			policy(t, pol)
			r := rekeyer(t, w)
			a := firstAEAD(t, w)
			if err := secmem.SetPolicy(secmem.Baseline); err != nil {
				t.Fatal(err)
			}
			var sealed []byte
			for i := range 3 {
				w.secret = nil
				var err error
				if a, err = r.Step(a, nonce); err != nil {
					t.Fatal(err)
				}
				if i > 0 && (w.keys[i+1] != w.keys[1] || &w.sealed[0] != &sealed[0]) {
					t.Fatalf("step %d took other buffers", i+1)
				}
				sealed = w.sealed
				key := w.keys[i+1].Bytes()
				for name, b := range map[string][]byte{"the sealed zeroes": sealed, "the key": key} {
					if clean := bytes.Equal(b, make([]byte, len(b))); clean != pol.Zero {
						t.Errorf("under %v after step %d: %s zero: %v", pol, i+1, name, clean)
					}
				}
				want := pol.Secret && secmem.SecretAvailable()
				if len(w.secret) != 2 || w.secret[0] != want || w.secret[1] != want {
					t.Errorf("under %v the seal and NewAEAD ran under Secret: %v, want %v", pol, w.secret, want)
				}
				if w.aeads[i].destroyed != 1 || w.aeads[i+1].destroyed != 0 {
					t.Errorf("after step %d: old destroyed %d times, new %d", i+1, w.aeads[i].destroyed, w.aeads[i+1].destroyed)
				}
			}
			a.Destroy()
		})
	}
}

// two sides that step together understand each other; what was sealed before
// the step does not open after it, and the other way round
func TestStepSeparatesTheKeys(t *testing.T) {
	eachSuite(t, func(t *testing.T, w *watched, nonce []byte) {
		r := rekeyer(t, w)
		send, recv, late := firstAEAD(t, w), firstAEAD(t, w), firstAEAD(t, w)
		at := make([]byte, send.NonceSize())
		before := send.Seal(nil, at, []byte("before"), nil)
		var err error
		if send, err = r.Step(send, nonce); err != nil {
			t.Fatal(err)
		}
		if recv, err = r.Step(recv, nonce); err != nil {
			t.Fatal(err)
		}
		after := send.Seal(nil, at, []byte("after"), nil)
		if got, err := recv.Open(nil, at, after, nil); err != nil || string(got) != "after" {
			t.Fatalf("after the step: %q, %v", got, err)
		}
		if _, err := recv.Open(nil, at, before, nil); !errors.Is(err, jcrypto.ErrOpen) {
			t.Errorf("a message of the step before: %v", err)
		}
		if _, err := late.Open(nil, at, after, nil); !errors.Is(err, jcrypto.ErrOpen) {
			t.Errorf("a message of the step after: %v", err)
		}
	})
}

// a step that fails gives no AEAD and ErrRekey, the old key is gone and the
// buffers are zero, so nothing goes on under the old key
func TestFailedStepLeavesNoKey(t *testing.T) {
	broken := errors.New("the layout of the library changed")
	for name, tc := range map[string]struct {
		spoil func(w *watched, r *jcrypto.Rekeyer)
		nonce func([]byte) []byte
		cause error
	}{
		"no cipher for the key": {spoil: func(w *watched, _ *jcrypto.Rekeyer) { w.fail = broken }, cause: broken},
		"sealed elsewhere":      {spoil: func(w *watched, _ *jcrypto.Rekeyer) { w.elsewhere = true }},
		"closed":                {spoil: func(_ *watched, r *jcrypto.Rekeyer) { r.Close() }},
		"short nonce":           {nonce: func(n []byte) []byte { return n[1:] }},
	} {
		t.Run(name, func(t *testing.T) {
			eachSuite(t, func(t *testing.T, w *watched, nonce []byte) {
				r := rekeyer(t, w)
				a := firstAEAD(t, w)
				if tc.spoil != nil {
					tc.spoil(w, r)
				}
				if tc.nonce != nil {
					nonce = tc.nonce(nonce)
				}
				fresh, err := r.Step(a, nonce)
				if fresh != nil || !errors.Is(err, jcrypto.ErrRekey) || tc.cause != nil && !errors.Is(err, tc.cause) {
					t.Fatalf("%v, %v", fresh, err)
				}
				if n := w.aeads[0].destroyed; n != 1 {
					t.Errorf("the old AEAD destroyed %d times", n)
				}
				if !bytes.Equal(w.sealed, make([]byte, len(w.sealed))) {
					t.Error("the sealed zeroes stay in memory")
				}
				if len(w.keys) > 1 && !bytes.Equal(w.keys[1].Bytes(), make([]byte, 32)) {
					t.Error("the key stays in the buffer")
				}
			})
		})
	}
}

// MGM panics on a nonce with the top bit set; the panic leaves no old key and
// no lock behind
func TestPanicInAStep(t *testing.T) {
	p, err := suite.New(jcrypto.SuiteGOST)
	if err != nil {
		t.Fatal(err)
	}
	w := &watched{CryptoProvider: p}
	r := rekeyer(t, w)
	a, other := firstAEAD(t, w), firstAEAD(t, w)
	func() {
		defer func() {
			if recover() == nil {
				t.Error("no panic")
			}
		}()
		_, _ = r.Step(a, bytes.Repeat([]byte{0xff}, 16))
	}()
	if w.aeads[0].destroyed != 1 {
		t.Error("the old AEAD survived")
	}
	if _, err := r.Step(other, make([]byte, 16)); err != nil {
		t.Errorf("the next step: %v", err)
	}
}

// links and circuits share one Rekeyer; every chain gets the keys it would get
// alone, and Close waits for the step in progress
func TestStepsOfManyChains(t *testing.T) {
	for _, s := range []jcrypto.Suite{jcrypto.SuiteC25519, jcrypto.SuiteGOST} {
		p, err := suite.New(s)
		if err != nil {
			t.Fatal(err)
		}
		r := rekeyer(t, p)
		nonce := providertest.RekeyNoncesOf(s).Link
		out := make([][]byte, 8)
		var wg sync.WaitGroup
		for i := range out {
			a := firstAEAD(t, p)
			wg.Go(func() {
				var err error
				for range 20 {
					if a, err = r.Step(a, nonce); err != nil {
						t.Error(err)
						return
					}
				}
				out[i] = a.Seal(nil, make([]byte, a.NonceSize()), []byte("probe"), nil)
			})
		}
		wg.Wait()
		for i := range out {
			if !bytes.Equal(out[i], out[0]) {
				t.Errorf("%v: chain %d ended with another key", s, i)
			}
		}

		for range 4 {
			a := firstAEAD(t, p)
			wg.Go(func() {
				var err error
				for err == nil {
					a, err = r.Step(a, nonce)
				}
				if !errors.Is(err, jcrypto.ErrRekey) {
					t.Error(err)
				}
			})
		}
		r.Close()
		r.Close()
		wg.Wait()
	}
}

// a step makes no buffer and takes no lock of the policy itself: a relay out of
// lockable pages still changes the keys of its live circuits
func TestStepSource(t *testing.T) {
	step := srccheck.Func(t, srccheck.Files(t, "."), "Step").Body
	for _, call := range []string{"old.Seal", "p.NewAEAD", "?.NewAEAD"} {
		in, all := srccheck.Within(step, "secmem.SecretUnder", call)
		if in != all {
			t.Errorf("%d of %d calls of %s under Secret", in, all, call)
		}
	}
	if in, _ := srccheck.Within(step, "secmem.SecretUnder", "old.Seal"); in != 1 {
		t.Errorf("%d seals under Secret, want 1", in)
	}
	for _, name := range []string{"New", "NewFrom", "CurrentPolicy", "Zero", "Secret", "ReturnFreed"} {
		if n := len(srccheck.Calls(step, "secmem."+name)); n != 0 {
			t.Errorf("Step calls secmem.%s", name)
		}
	}
}

func TestRekeyErrorsNameTheRange(t *testing.T) {
	_, err := jcrypto.ParseRekey("0")
	if err == nil || !strings.Contains(err.Error(), "off or 1 to 8192") {
		t.Fatalf("%v", err)
	}
}
