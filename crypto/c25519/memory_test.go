package c25519

import (
	"bytes"
	"crypto/mlkem"
	"crypto/rand"
	"errors"
	"go/ast"
	"go/types"
	"io"
	"strings"
	"testing"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/internal/srccheck"
	"github.com/jimichi-org/jimichi/crypto/secmem"
)

// the stretch takes the password bytes of the buffer themselves, the salt and
// the cost of the formula, and its whole output on the heap, any capacity past
// the key included, is cleared once the key is in a secmem buffer; with
// zeroing off it is left as it is, which shows the check can fail
func TestPasswordKeyClearsTheStretchOutput(t *testing.T) {
	orig := argon2id
	t.Cleanup(func() { argon2id = orig })
	var gotPw, gotSalt, out []byte
	var gotCost [4]uint32
	var active bool
	argon2id = func(password, salt []byte, time, memory uint32, threads uint8, size uint32) []byte {
		active = secmem.SecretActive()
		gotPw, gotSalt = password, bytes.Clone(salt)
		gotCost = [4]uint32{time, memory, uint32(threads), size}
		block := make([]byte, 2*size)
		for i := range block {
			block[i] = byte(i + 1)
		}
		out = block[:size]
		return out
	}
	p := New()
	ctx, err := jcrypto.NewContext(p, "vault/password", seq(0x00, 32))
	if err != nil {
		t.Fatal(err)
	}
	pw, err := secmem.NewFrom([]byte("jimichi vault password"))
	if err != nil {
		t.Fatal(err)
	}
	defer pw.Release()
	salt := append([]byte("jimichi/v2/c25519/password/1\x00"), ctx.Sum()...)
	policy := secmem.CurrentPolicy()
	t.Cleanup(func() { _ = secmem.SetPolicy(policy) })

	for _, pol := range []secmem.Policy{secmem.Protected, {OffHeap: true, Lock: true, DontDump: true, Zero: true}, {OffHeap: true, Lock: true, DontDump: true}} {
		if err := secmem.SetPolicy(pol); err != nil {
			t.Fatal(err)
		}
		k, err := p.PasswordKey(pw, ctx)
		if err != nil {
			t.Fatal(err)
		}
		got := bytes.Clone(k.Bytes())
		k.Release()
		if !bytes.Equal(got, seq(0x01, 32)) {
			t.Fatalf("under %v the key is %x, not the stretch output", pol, got)
		}
		if len(gotPw) != pw.Len() || &gotPw[0] != &pw.Bytes()[0] {
			t.Fatalf("under %v the stretch got a copy of the password", pol)
		}
		if !bytes.Equal(gotSalt, salt) || gotCost != [4]uint32{3, 65536, 4, 32} {
			t.Fatalf("under %v the stretch got salt %x and t, m, p, T %v", pol, gotSalt, gotCost)
		}
		if whole := out[:cap(out)]; bytes.Equal(whole, make([]byte, len(whole))) != pol.Zero {
			t.Fatalf("under %v the output is %x once PasswordKey returned", pol, whole)
		}
		if want := pol.Secret && secmem.SecretAvailable(); active != want {
			t.Fatalf("under %v the stretch ran under Secret: %v, want %v", pol, active, want)
		}
	}
}

// what the test above cannot see: a copy of a library output or of a private
// key kept on the heap. The Argon2id output goes only into a secmem buffer and
// the clearing of its own slice, and X25519 takes every private key as the
// bytes of its secmem buffer
func TestKeyMaterialFlow(t *testing.T) {
	files := srccheck.Files(t, ".")
	pk := srccheck.Func(t, files, "PasswordKey").Body
	sinks := srccheck.Sinks(pk, "key")
	if len(sinks) == 0 {
		t.Fatal("PasswordKey: no use of key")
	}
	for _, s := range sinks {
		if s != "copy(out.Bytes())" && s != "secmem.Zero" {
			t.Errorf("PasswordKey: key goes into %q", s)
		}
	}
	// the stretch runs under Secret into a buffer made before it
	if in, all := srccheck.Within(pk, "secmem.Secret", "argon2id"); in != 1 || all != 1 {
		t.Errorf("PasswordKey: %d of %d calls of argon2id inside secmem.Secret, want 1 of 1", in, all)
	}
	if !srccheck.Before(pk, "secmem.New", "secmem.Secret") {
		t.Error("PasswordKey: the output buffer is not made before secmem.Secret")
	}

	calls := 0
	for _, file := range files {
		for _, d := range file.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok || srccheck.CallName(call) != "curve25519.X25519" {
					return true
				}
				calls++
				arg, ok := call.Args[0].(*ast.CallExpr)
				if !ok || len(arg.Args) != 0 || !strings.HasSuffix(srccheck.CallName(arg), ".Bytes") {
					t.Errorf("%s: X25519 takes a scalar other than the bytes of a buffer", fn.Name.Name)
				}
				return true
			})
		}
	}
	// agree and publicOf
	if calls < 2 {
		t.Fatalf("%d calls of curve25519.X25519 found, want 2 or more", calls)
	}
}

// every method that reads or makes a key buffer reads it and calls its
// libraries inside secmem.Secret alone. PasswordKey has a Secret of its own
// with the freed memory returned after it, checked above; NoiseKDF2 is
// noisekdf.Pair, checked there
func TestKeyWorkRunsUnderSecret(t *testing.T) {
	methods := srccheck.KeyMethods(srccheck.Files(t, "."))
	names := make(map[string]bool)
	for _, fn := range methods {
		names[fn.Name.Name] = true
		if fn.Name.Name == "PasswordKey" {
			continue
		}
		if why := srccheck.OutsideSecret(fn, "noisekdf.Pair"); why != "" {
			t.Error(why)
		}
	}
	for _, name := range []string{"GenerateEphemeral", "NoiseDH", "NoiseKDF2", "Agree", "MixKey", "DeriveKey", "DerivePair", "GenerateKEM",
		"Encapsulate", "Decapsulate", "GenerateSigning", "Sign", "NewAEAD", "PasswordKey"} {
		if !names[name] {
			t.Errorf("%s was not checked", name)
		}
	}
}

type secretReader struct {
	r    io.Reader
	seen []bool
}

func (s *secretReader) Read(b []byte) (int, error) {
	s.seen = append(s.seen, secmem.SecretActive())
	return s.r.Read(b)
}

// where a test can stand in for a library call: the randomness of every
// private key, the KEM and the layout check of the cipher all see Secret on
// when the policy has it and the build can erase, and off when it has not
func TestLibraryCallsSeeSecret(t *testing.T) {
	origRand, origLayout, origNew, origEnc, origDec := rand.Reader, aeadLayout, newKEMKey, kemEncapsulate, kemDecapsulate
	t.Cleanup(func() {
		rand.Reader, aeadLayout, newKEMKey, kemEncapsulate, kemDecapsulate = origRand, origLayout, origNew, origEnc, origDec
	})
	for _, on := range []bool{true, false} {
		pol := secmem.Protected
		pol.Secret = on
		setPolicy(t, pol)
		r := &secretReader{r: origRand}
		see := func() { r.seen = append(r.seen, secmem.SecretActive()) }
		rand.Reader = r
		aeadLayout = func() bool { see(); return origLayout() }
		newKEMKey = func(seed []byte) (*mlkem.DecapsulationKey1024, error) { see(); return origNew(seed) }
		kemEncapsulate = func(ek *mlkem.EncapsulationKey1024) ([]byte, []byte) { see(); return origEnc(ek) }
		kemDecapsulate = func(k *mlkem.DecapsulationKey1024, ct []byte) ([]byte, error) { see(); return origDec(k, ct) }

		p := New()
		priv, _, err := p.GenerateEphemeral()
		if err != nil {
			t.Fatal(err)
		}
		signing, _, err := p.GenerateSigning()
		if err != nil {
			t.Fatal(err)
		}
		kem, pub, err := p.GenerateKEM()
		if err != nil {
			t.Fatal(err)
		}
		sent, ct, err := p.Encapsulate(pub)
		if err != nil {
			t.Fatal(err)
		}
		got, err := p.Decapsulate(kem, ct)
		if err != nil {
			t.Fatal(err)
		}
		a, err := p.NewAEAD(priv)
		if err != nil {
			t.Fatal(err)
		}
		a.Destroy()
		for _, b := range []*secmem.Buffer{priv, signing, kem, sent, got} {
			b.Release()
		}
		// three draws, two expansions of a KEM key, one encapsulation, one
		// decapsulation and one layout check
		if len(r.seen) != 8 {
			t.Fatalf("%d calls seen, want 8", len(r.seen))
		}
		for i, active := range r.seen {
			if active != (on && secmem.SecretAvailable()) {
				t.Fatalf("with secret %v call %d ran under Secret: %v", on, i, active)
			}
		}
	}
}

// what the stub of the stretch test cannot see: the real stretch hands
// argon2.IDKey the password parameter as it is, not a copy on the heap where
// nothing wipes it
func TestStretchTakesThePassword(t *testing.T) {
	lit := srccheck.VarFunc(t, srccheck.Files(t, "."), "argon2id")
	keys := srccheck.Calls(lit.Body, "argon2.IDKey")
	if len(keys) != 1 || len(keys[0].Args) != 6 {
		t.Fatalf("argon2id: %d calls of argon2.IDKey, want one", len(keys))
	}
	if !srccheck.Param(lit, "password") {
		t.Fatal("argon2id: password is bound other than as its parameter")
	}
	if arg, ok := keys[0].Args[0].(*ast.Ident); !ok || arg.Name != "password" {
		t.Errorf("argon2id: argon2.IDKey gets %s, not the password parameter", types.ExprString(keys[0].Args[0]))
	}
	if n := len(srccheck.Sinks(lit.Body, "password")); n != 1 {
		t.Errorf("argon2id: %d uses of password, want the argument of argon2.IDKey alone", n)
	}
}

func seq(first byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = first + byte(i)
	}
	return out
}

// the copy x/crypto keeps is the key, 00 01 .. 1f, whose bytes sum to
// 31 * 32 / 2 = 496; Destroy clears it under the zeroing in force when it
// runs, not when the AEAD was made, and a changed layout refuses the cipher
// under any policy
func TestDestroyClearsTheKeyCopy(t *testing.T) {
	policy := secmem.CurrentPolicy()
	t.Cleanup(func() { _ = secmem.SetPolicy(policy) })
	sum := func(k *[keySize]byte) int {
		n := 0
		for _, b := range k {
			n += int(b)
		}
		return n
	}
	for _, tc := range []struct {
		made, destroyed secmem.Policy
		want            int
	}{
		{secmem.Baseline, secmem.Protected, 0},
		{secmem.Protected, secmem.Baseline, 496},
	} {
		if err := secmem.SetPolicy(tc.made); err != nil {
			t.Fatal(err)
		}
		key, err := secmem.NewFrom(seq(0x00, 32))
		if err != nil {
			t.Fatal(err)
		}
		a, err := New().NewAEAD(key)
		key.Release()
		if err != nil {
			t.Fatal(err)
		}
		k := a.(*aead).key
		if k == nil || !bytes.Equal(k[:], seq(0x00, 32)) || sum(k) != 496 {
			t.Fatalf("made under %v: the copy is %x", tc.made, k)
		}
		if err := secmem.SetPolicy(tc.destroyed); err != nil {
			t.Fatal(err)
		}
		a.Destroy()
		a.Destroy()
		if got := sum(k); got != tc.want || (tc.want == 0 && !bytes.Equal(k[:], make([]byte, 32))) {
			t.Fatalf("made under %v, destroyed under %v: the copy sums to %d, want %d", tc.made, tc.destroyed, got, tc.want)
		}
	}

	orig := aeadLayout
	t.Cleanup(func() { aeadLayout = orig })
	aeadLayout = func() bool { return false }
	for _, pol := range []secmem.Policy{secmem.Baseline, secmem.Protected} {
		if err := secmem.SetPolicy(pol); err != nil {
			t.Fatal(err)
		}
		key, err := secmem.NewFrom(seq(0x00, 32))
		if err != nil {
			t.Fatal(err)
		}
		a, err := New().NewAEAD(key)
		key.Release()
		if !errors.Is(err, errLayout) || a != nil {
			t.Fatalf("under %v a changed layout gave %v, %v", pol, a, err)
		}
	}
}

// the real x/crypto has the layout the wipe relies on
func TestAEADLayoutIsKnown(t *testing.T) {
	if !aeadLayout() {
		t.Fatal("x/crypto xchacha20poly1305 changed its layout")
	}
}
