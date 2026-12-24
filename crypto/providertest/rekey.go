package providertest

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"runtime/debug"
	"strings"
	"sync/atomic"
	"testing"

	"golang.org/x/crypto/chacha20"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/internal/memscan"
)

// RekeyNonces are the nonces a key is changed under, docs/CRYPTO.md, "Key
// change by count": one no frame of a link has, and for each direction of a hop
// one no cell of that direction has
type RekeyNonces struct{ Link, Forward, Backward []byte }

func RekeyNoncesOf(s jcrypto.Suite) RekeyNonces {
	if s == jcrypto.SuiteC25519 {
		r := bytes.Repeat([]byte{0xff}, 24)
		return RekeyNonces{r, r, r}
	}
	link := bytes.Repeat([]byte{0xff}, 16)
	link[0] = 0x7f
	forward := make([]byte, 16)
	forward[0] = 0x40
	return RekeyNonces{link, forward, make([]byte, 16)}
}

// the first keys after 00 01 .. 1f. Computed by a separate Python
// implementation, not by this code: on c25519 as HChaCha20 of the key and 16
// bytes ff, then the first half of ChaCha20 block 1 under that subkey and the
// nonce 0^4 || ff^8; on GOST as E_K(Y) || E_K(Y + 1) with Y = E_K(R), the
// counter mode of MGM over zeroes. It first gave the block of RFC 8439 (2.3.2),
// the HChaCha20 example of draft-irtf-cfrg-xchacha (2.2.1), the Kuznyechik
// example of GOST R 34.12-2015 and the MGM ciphertext of RFC 9058 (A.1)
var goldenRekey = map[jcrypto.Suite][3][]string{
	jcrypto.SuiteC25519: {
		{"21a6a3ea6a795857e2234cdf920f7109e2f915e33138f86ea55cf426abec075b", "89ed7171df711d1199d99e31e6b79769bb8c1e4f22fe049d0f0587d3e7e60a46", "f395b8a2c8805ea8c43e556bb60dbcf55d78ea72c88f3d633a44aa646991ef39"},
		{"21a6a3ea6a795857e2234cdf920f7109e2f915e33138f86ea55cf426abec075b"},
		{"21a6a3ea6a795857e2234cdf920f7109e2f915e33138f86ea55cf426abec075b"},
	},
	jcrypto.SuiteGOST: {
		{"81ab7da77e01c522da73a9d143a5528e9cb56fdd67fe36b2b3456d488d86d4e0", "384698bf2569bbca49cafef32a4543c93744d12d50b5856ed6eec03683ff1023", "e1097b874269b072162d222b7e926f92fe6c7ef166f86bbd59ed182c22ffe98c"},
		{"b137b7291e663a34b64f1122b987a4da08631dab24a266b5f2adc63c87b524d6", "8157e62d7285a551c3b4fad9d3a62aeaa7307eda3a2ebe49427f2d2052bac139"},
		{"1bd56adc6328ead1f8b697f68ca63f7e4d8fdebddc535f3dbd1d84ae90232f31", "bb278a5b4ac9378d04178356abbb5f6b3bf2ea9da49d3335e6e5209e693205b4"},
	},
}

func testGoldenRekey(t *testing.T, p jcrypto.CryptoProvider) {
	golden, ok := goldenRekey[p.Suite()]
	if !ok {
		t.Fatalf("no vectors for suite %v", p.Suite())
	}
	r, err := jcrypto.NewRekeyer(p)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	nonces := RekeyNoncesOf(p.Suite())
	for i, nonce := range [][]byte{nonces.Link, nonces.Forward, nonces.Backward} {
		name := []string{"link", "forward", "backward"}[i]
		k0 := fixedSecret(t, 0, p.KeySize())
		a, err := p.NewAEAD(k0)
		k0.Release()
		if err != nil {
			t.Fatal(err)
		}
		for e, text := range golden[i] {
			if a, err = r.Step(a, nonce); err != nil {
				t.Fatalf("%s: step %d: %v", name, e+1, err)
			}
			k := hexSecret(t, text)
			want, err := p.NewAEAD(k)
			k.Release()
			if err != nil {
				t.Fatal(err)
			}
			at, msg, ad := wireNonce(t, a.NonceSize()), []byte("a frame of the next step"), []byte("ad")
			if !bytes.Equal(a.Seal(nil, at, msg, ad), want.Seal(nil, at, msg, ad)) {
				t.Errorf("%s: the key after step %d is not %s", name, e+1, text)
			}
			want.Destroy()
		}
		a.Destroy()
	}
}

const (
	rekeySteps = 4
	rekeyEnv   = "JIMICHI_REKEY_CHAIN"
	rekeyLine  = "rekey-sample "
)

// after some steps no replaced key and, on c25519, no subkey of a step is left
// in the memory of the process: the HChaCha20 subkey of a step opens the next
// key and with it every one after. Without secret a subkey may stay, so there
// only the keys are checked. The subkey of the messages is not looked for: it
// stays, docs/CRYPTO.md, "Known gaps"
func testRekeyKeepsNoOldKey(t *testing.T, p jcrypto.CryptoProvider) {
	if text := os.Getenv(rekeyEnv); text != "" {
		printRekeySamples(t, p, text)
		return
	}
	if !memscan.Available {
		t.Skip("the scan needs linux without the race detector")
	}
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	policy := secmem.CurrentPolicy()
	defer secmem.SetPolicy(policy)

	plain := secmem.Protected
	plain.Secret = false
	for _, pol := range []secmem.Policy{secmem.Protected, plain} {
		if err := secmem.SetPolicy(pol); err != nil {
			t.Fatal(err)
		}
		left := rekeyResidue(t, p, changeKeys)
		t.Logf("under %v, pieces of 8 bytes: %v", secmem.Effective(pol), left)
		if left["live"] == 0 {
			t.Errorf("under %v the search did not find the key in use", pol)
		}
		for e := range rekeySteps {
			if n := left[fmt.Sprintf("key%d", e)]; n != 0 {
				t.Errorf("under %v the replaced key %d left %d pieces of 8 bytes", pol, e, n)
			}
			if n := left[fmt.Sprintf("subkey%d", e)]; n != 0 && secmem.Effective(pol).Secret {
				t.Errorf("under %v the subkey of step %d left %d pieces of 8 bytes", pol, e, n)
			}
		}
	}

	// the control: a seal under the nonce of the step, outside Secret and with
	// nothing after it, leaves the subkey in its dead frames
	if p.Suite() == jcrypto.SuiteC25519 {
		left := rekeyResidue(t, p, sealOnly)
		t.Logf("after a bare seal, pieces of 8 bytes: %v", left)
		if left["subkey0"] == 0 {
			t.Error("no subkey found after a seal that erases nothing")
		}
	}
}

func changeKeys(r *jcrypto.Rekeyer, a jcrypto.AEAD, nonce []byte, frames int) error {
	at, frame := make([]byte, len(nonce)), make([]byte, 512)
	var err error
	for range rekeySteps {
		for i := range frames {
			at[len(at)-1] = byte(i)
			a.Seal(nil, at, frame, nil)
		}
		if a, err = r.Step(a, nonce); err != nil {
			return err
		}
	}
	return nil
}

func sealOnly(_ *jcrypto.Rekeyer, a jcrypto.AEAD, nonce []byte, _ int) error {
	a.Seal(nil, nonce, make([]byte, 32), nil)
	return nil
}

// how many pieces of each sample the process holds after work on many stacks
func rekeyResidue(t *testing.T, p jcrypto.CryptoProvider, work func(*jcrypto.Rekeyer, jcrypto.AEAD, []byte, int) error) map[string]int {
	t.Helper()
	first := memscan.NewSecret(p.KeySize())
	samples := rekeySamples(t, p, first)

	k0, err := secmem.New(p.KeySize())
	if err != nil {
		t.Fatal(err)
	}
	defer k0.Release()
	first.Put(k0.Bytes())
	r, err := jcrypto.NewRekeyer(p)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	nonce := RekeyNoncesOf(p.Suite()).Link
	var failed atomic.Pointer[error]
	var turn atomic.Int64
	release := memscan.Spread(func() {
		a, err := p.NewAEAD(k0)
		if err == nil {
			// on every other goroutine no message comes before a step, so there
			// the stack grows inside one
			err = work(r, a, nonce, 3*int(turn.Add(1)%2))
		}
		if err != nil {
			failed.Store(&err)
		}
	})
	defer release()
	k0.Release()
	if err := failed.Load(); err != nil {
		t.Fatal(*err)
	}
	left := make(map[string]int, len(samples))
	for name, s := range samples {
		if left[name], err = s.Count(); err != nil {
			t.Fatal(err)
		}
	}
	return left
}

// the keys and the subkeys are computed by a process of their own: computed
// here they would leave the very copies the search is for
func rekeySamples(t *testing.T, p jcrypto.CryptoProvider, first *memscan.Secret) map[string]*memscan.Secret {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.v", "-test.count=1", "-test.run=^"+strings.ReplaceAll(t.Name(), "/", "$/^")+"$")
	cmd.Env = append(os.Environ(), rekeyEnv+"="+first.String())
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("the process that computes the samples: %v\n%s", err, out)
	}
	samples := make(map[string]*memscan.Secret)
	for line := range strings.Lines(string(out)) {
		if line, ok := strings.CutPrefix(line, rekeyLine); ok {
			name, text, _ := strings.Cut(strings.TrimSpace(line), " ")
			if samples[name], err = memscan.Parse(text); err != nil {
				t.Fatalf("sample %q: %v", line, err)
			}
		}
	}
	want := rekeySteps + 1
	if p.Suite() == jcrypto.SuiteC25519 {
		want += rekeySteps
	}
	if len(samples) != want {
		t.Fatalf("%d samples, want %d\n%s", len(samples), want, out)
	}
	return samples
}

func printRekeySamples(t *testing.T, p jcrypto.CryptoProvider, text string) {
	first, err := memscan.Parse(text)
	if err != nil {
		t.Fatal(err)
	}
	k, err := secmem.New(p.KeySize())
	if err != nil {
		t.Fatal(err)
	}
	defer k.Release()
	first.Put(k.Bytes())
	nonce := RekeyNoncesOf(p.Suite()).Link
	show := func(name string, b []byte) { fmt.Printf("%s%s %s\n", rekeyLine, name, memscan.Hide(b)) }
	for e := range rekeySteps {
		show(fmt.Sprintf("key%d", e), k.Bytes())
		if p.Suite() == jcrypto.SuiteC25519 {
			sub, err := chacha20.HChaCha20(k.Bytes(), nonce[:16])
			if err != nil {
				t.Fatal(err)
			}
			show(fmt.Sprintf("subkey%d", e), sub)
		}
		a, err := p.NewAEAD(k)
		if err != nil {
			t.Fatal(err)
		}
		copy(k.Bytes(), a.Seal(nil, nonce, make([]byte, p.KeySize()), nil))
	}
	show("live", k.Bytes())
}
