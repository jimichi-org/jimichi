package c25519

import (
	"bytes"
	"crypto/mlkem"
	"crypto/rand"
	"errors"
	"io"
	"reflect"
	"testing"
	"testing/iotest"
	"unsafe"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/internal/srccheck"
	"github.com/jimichi-org/jimichi/crypto/secmem"
)

// what the library left on the heap, and how often each step ran
type kemWatch struct {
	keys, secrets                     [][]byte
	expanded, encapsulated, unwrapped int
}

func watchKEM(t *testing.T) *kemWatch {
	t.Helper()
	w := &kemWatch{}
	k, e, d := newKEMKey, kemEncapsulate, kemDecapsulate
	t.Cleanup(func() { newKEMKey, kemEncapsulate, kemDecapsulate = k, e, d })
	newKEMKey = func(seed []byte) (*mlkem.DecapsulationKey1024, error) {
		w.expanded++
		key, err := k(seed)
		if err == nil {
			w.keys = append(w.keys, unsafe.Slice((*byte)(reflect.ValueOf(key).Elem().Field(0).UnsafePointer()), expandedKEMSize))
		}
		return key, err
	}
	kemEncapsulate = func(ek *mlkem.EncapsulationKey1024) ([]byte, []byte) {
		w.encapsulated++
		s, c := e(ek)
		w.secrets = append(w.secrets, s[:cap(s)])
		return s, c
	}
	kemDecapsulate = func(key *mlkem.DecapsulationKey1024, ct []byte) ([]byte, error) {
		w.unwrapped++
		s, err := d(key, ct)
		w.secrets = append(w.secrets, s[:cap(s)])
		return s, err
	}
	return w
}

func setPolicy(t *testing.T, p secmem.Policy) {
	t.Helper()
	was := secmem.CurrentPolicy()
	t.Cleanup(func() { _ = secmem.SetPolicy(was) })
	if err := secmem.SetPolicy(p); err != nil {
		t.Fatal(err)
	}
}

// the real library has the shape the wipe relies on: 32 d, 32 z, 32 rho, 32
// H(ek), then t of 4, A of 16 and s of 4 polynomials of 256 uint16, which is
// 128 + 24 * 512 = 12416 bytes with no pointer out of them
func TestKEMLayoutIsKnown(t *testing.T) {
	if !kemLayout() {
		t.Fatal("crypto/mlkem changed the layout of its key")
	}
	s := reflect.TypeFor[mlkem.DecapsulationKey1024]().Field(0).Type.Elem()
	for name, want := range map[string]uintptr{"d": 0, "z": 32, "s": 12416 - 4*512} {
		f, ok := s.FieldByName(name)
		off := uintptr(0)
		for i := range f.Index {
			off += s.FieldByIndex(f.Index[:i+1]).Offset
		}
		if !ok || off != want {
			t.Errorf("field %s at %d, want %d", name, off, want)
		}
	}
	var flat func(reflect.Type) bool
	flat = func(u reflect.Type) bool {
		switch u.Kind() {
		case reflect.Uint8, reflect.Uint16:
			return true
		case reflect.Array:
			return flat(u.Elem())
		case reflect.Struct:
			for f := range u.Fields() {
				if !flat(f.Type) {
					return false
				}
			}
			return true
		}
		return false
	}
	if !flat(s) {
		t.Error("the key holds memory outside its struct")
	}
	type DecapsulationKey1024 struct{ b [expandedKEMSize]byte }
	for name, u := range map[string]reflect.Type{
		"not a struct":       reflect.TypeFor[int](),
		"a pointer to a key": reflect.TypeFor[*mlkem.DecapsulationKey1024](),
		"no fields":          reflect.TypeFor[struct{}](),
		"two fields":         reflect.TypeFor[struct{ a, b *[expandedKEMSize]byte }](),
		"no pointer":         reflect.TypeFor[struct{ a [expandedKEMSize]byte }](),
		"another type":       reflect.TypeFor[struct{ a *[expandedKEMSize]byte }](),
		"another package":    reflect.TypeFor[struct{ a *DecapsulationKey1024 }](),
		"the 768 key":        reflect.TypeFor[mlkem.DecapsulationKey768](),
		"the public key":     reflect.TypeFor[mlkem.EncapsulationKey1024](),
	} {
		if kemLayoutOf(u) {
			t.Errorf("%s accepted", name)
		}
	}
}

// under zeroing every byte of the expanded key and of the library's secret,
// the randomness past its length included, is clear once the call returns;
// with zeroing off they stay, which shows the check can fail
func TestKEMClearsWhatTheLibraryLeaves(t *testing.T) {
	for _, pol := range []secmem.Policy{secmem.Protected, secmem.Baseline} {
		setPolicy(t, pol)
		w := watchKEM(t)
		p := New()
		priv, pub, err := p.GenerateKEM()
		if err != nil {
			t.Fatal(err)
		}
		defer priv.Release()
		sent, ct, err := p.Encapsulate(pub)
		if err != nil {
			t.Fatal(err)
		}
		defer sent.Release()
		got, err := p.Decapsulate(priv, ct)
		if err != nil {
			t.Fatal(err)
		}
		defer got.Release()
		if !got.Equal(sent) {
			t.Fatal("the secrets differ")
		}
		if w.expanded != 2 || w.encapsulated != 1 || w.unwrapped != 1 {
			t.Fatalf("%d expansions, %d encapsulations, %d decapsulations; want 2, 1, 1", w.expanded, w.encapsulated, w.unwrapped)
		}
		if len(w.secrets[0]) != 64 || len(w.secrets[1]) != 32 {
			t.Fatalf("the library secrets have capacities %d and %d, want 64 and 32", len(w.secrets[0]), len(w.secrets[1]))
		}
		for i, b := range append(w.keys, w.secrets...) {
			if clean := bytes.Equal(b, make([]byte, len(b))); clean != pol.Zero {
				t.Fatalf("under %v heap copy %d of %d bytes is clear: %v", pol, i, len(b), clean)
			}
		}
		if !pol.Zero {
			for i, k := range w.keys {
				if !bytes.Equal(k[:64], priv.Bytes()) {
					t.Fatalf("expanded key %d does not start with the seed", i)
				}
			}
			for i, s := range w.secrets {
				if !bytes.Equal(s[:32], sent.Bytes()) {
					t.Fatalf("library secret %d is not the secret", i)
				}
			}
		}
	}
}

// a changed shape refuses the operations that expand a key, under any policy,
// and leaves no buffer behind
func TestKEMRefusesAnotherLayout(t *testing.T) {
	p := New()
	priv, pub, err := p.GenerateKEM()
	if err != nil {
		t.Fatal(err)
	}
	defer priv.Release()
	sent, ct, err := p.Encapsulate(pub)
	if err != nil {
		t.Fatal(err)
	}
	sent.Release()

	refused := func(t *testing.T) {
		t.Helper()
		var made []*secmem.Buffer
		p := New()
		p.noiseAlloc = func(n int) (*secmem.Buffer, error) {
			b, err := secmem.New(n)
			made = append(made, b)
			return b, err
		}
		if k, pub, err := p.GenerateKEM(); k != nil || pub != nil || !errors.Is(err, errKEMLayout) {
			t.Fatalf("GenerateKEM = %v, want %v and no output", err, errKEMLayout)
		}
		if s, err := p.Decapsulate(priv, ct); s != nil || !errors.Is(err, errKEMLayout) {
			t.Fatalf("Decapsulate = %v, want %v and no output", err, errKEMLayout)
		}
		if len(made) != 2 {
			t.Fatalf("%d buffers made, want 2", len(made))
		}
		for _, b := range made {
			if b.Bytes() != nil {
				t.Fatal("a refused operation kept its buffer")
			}
		}
	}
	for _, pol := range []secmem.Policy{secmem.Protected, secmem.Baseline} {
		setPolicy(t, pol)
		t.Run("type under "+pol.String(), func(t *testing.T) {
			w := watchKEM(t)
			orig := kemLayout
			t.Cleanup(func() { kemLayout = orig })
			kemLayout = func() bool { return false }
			refused(t)
			if w.expanded != 0 {
				t.Fatal("a key was expanded before the type was checked")
			}
		})
		t.Run("contents under "+pol.String(), func(t *testing.T) {
			w := watchKEM(t)
			inner := newKEMKey
			newKEMKey = func([]byte) (*mlkem.DecapsulationKey1024, error) { return inner(seq(1, 64)) }
			refused(t)
			for _, k := range w.keys {
				if clean := bytes.Equal(k, make([]byte, len(k))); clean != pol.Zero {
					t.Fatalf("the refused key is clear: %v", clean)
				}
			}
			if w.unwrapped != 0 {
				t.Fatal("a refused key was used")
			}
		})
	}
}

// the output buffer comes first, so without memory for it no secret is made
func TestKEMAllocationFailure(t *testing.T) {
	p := New()
	priv, pub, err := p.GenerateKEM()
	if err != nil {
		t.Fatal(err)
	}
	defer priv.Release()
	sent, ct, err := p.Encapsulate(pub)
	if err != nil {
		t.Fatal(err)
	}
	defer sent.Release()
	before := bytes.Clone(priv.Bytes())

	w := watchKEM(t)
	sentinel := errors.New("allocation failure")
	p.noiseAlloc = func(int) (*secmem.Buffer, error) { return nil, sentinel }
	if k, pub, err := p.GenerateKEM(); k != nil || pub != nil || !errors.Is(err, sentinel) {
		t.Fatalf("GenerateKEM = %v, want %v and no output", err, sentinel)
	}
	if s, c, err := p.Encapsulate(pub); s != nil || c != nil || !errors.Is(err, sentinel) {
		t.Fatalf("Encapsulate = %v, want %v and no output", err, sentinel)
	}
	if s, err := p.Decapsulate(priv, ct); s != nil || !errors.Is(err, sentinel) {
		t.Fatalf("Decapsulate = %v, want %v and no output", err, sentinel)
	}
	if w.expanded != 0 || w.encapsulated != 0 || w.unwrapped != 0 {
		t.Fatal("an operation ran without memory for its output")
	}
	if !bytes.Equal(priv.Bytes(), before) {
		t.Fatal("a borrowed private key changed")
	}
	p.noiseAlloc = nil
	got, err := p.Decapsulate(priv, ct)
	if err != nil || !got.Equal(sent) {
		t.Fatalf("a retry with memory: %v", err)
	}
	got.Release()
}

func TestGenerateKEMReleasesOnARandomFailure(t *testing.T) {
	sentinel := errors.New("no randomness")
	orig := rand.Reader
	t.Cleanup(func() { rand.Reader = orig })
	for name, tc := range map[string]struct {
		reader io.Reader
		want   error
	}{
		"failing": {iotest.ErrReader(sentinel), sentinel},
		"short":   {bytes.NewReader(seq(1, 63)), io.ErrUnexpectedEOF},
	} {
		w := watchKEM(t)
		p := New()
		var made []*secmem.Buffer
		p.noiseAlloc = func(n int) (*secmem.Buffer, error) {
			b, err := secmem.New(n)
			made = append(made, b)
			return b, err
		}
		rand.Reader = tc.reader
		if k, pub, err := p.GenerateKEM(); k != nil || pub != nil || !errors.Is(err, tc.want) {
			t.Fatalf("%s reader: GenerateKEM = %v, want %v and no output", name, err, tc.want)
		}
		if len(made) != 1 || made[0].Bytes() != nil {
			t.Fatalf("%s reader: the seed buffer is still held", name)
		}
		if w.expanded != 0 {
			t.Fatalf("%s reader: a key was expanded", name)
		}
	}
}

func TestDecapsulateReleasesOnALibraryError(t *testing.T) {
	p := New()
	priv, _, err := p.GenerateKEM()
	if err != nil {
		t.Fatal(err)
	}
	defer priv.Release()
	w := watchKEM(t)
	setPolicy(t, secmem.Protected)
	sentinel := errors.New("library failure")
	kemDecapsulate = func(*mlkem.DecapsulationKey1024, []byte) ([]byte, error) { return nil, sentinel }
	var out *secmem.Buffer
	p.noiseAlloc = func(n int) (*secmem.Buffer, error) {
		b, err := secmem.New(n)
		out = b
		return b, err
	}
	if s, err := p.Decapsulate(priv, make([]byte, 1568)); s != nil || !errors.Is(err, sentinel) {
		t.Fatalf("Decapsulate = %v, want %v and no output", err, sentinel)
	}
	if out == nil || out.Bytes() != nil {
		t.Fatal("the output buffer is still held")
	}
	if len(w.keys) != 1 || !bytes.Equal(w.keys[0], make([]byte, expandedKEMSize)) {
		t.Fatal("the expanded key is not clear")
	}
}

// what the tests above cannot see: a copy kept on the heap
func TestKEMMaterialFlow(t *testing.T) {
	files := srccheck.Files(t, ".")
	for _, f := range []struct {
		fn, name string
		want     map[string]bool
	}{
		{"Encapsulate", "shared", map[string]bool{"secmem.Zero": true, "copy(out.Bytes())": true}},
		{"Decapsulate", "shared", map[string]bool{"secmem.Zero": true, "copy(out.Bytes())": true}},
		{"Decapsulate", "raw", map[string]bool{"secmem.Zero": true}},
		{"GenerateKEM", "raw", map[string]bool{"secmem.Zero": true}},
	} {
		sinks := srccheck.Sinks(srccheck.Func(t, files, f.fn).Body, f.name)
		if len(sinks) == 0 {
			t.Errorf("%s: no use of %s", f.fn, f.name)
		}
		for _, s := range sinks {
			if !f.want[s] {
				t.Errorf("%s: %s goes into %q", f.fn, f.name, s)
			}
		}
	}
}

func TestEncapsulateChecksTheKeyBeforeMemory(t *testing.T) {
	p := New()
	p.noiseAlloc = func(int) (*secmem.Buffer, error) { t.Fatal("a buffer for a refused key"); return nil, nil }
	if _, _, err := p.Encapsulate(make([]byte, 1567)); !errors.Is(err, jcrypto.ErrBadPublicKey) {
		t.Fatalf("Encapsulate = %v", err)
	}
}
