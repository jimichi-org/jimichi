package providertest

import (
	"runtime/debug"
	"slices"
	"testing"

	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/internal/memscan"
)

// the values an operation works with, by name, each in a buffer of its own,
// where the search does not look
type Values map[string]*secmem.Buffer

// Put makes the buffer of a value and has fill write it
func (v Values) Put(t testing.TB, name string, size int, fill func(dst []byte)) *secmem.Buffer {
	t.Helper()
	b, err := secmem.New(size)
	if err != nil {
		t.Fatal(err)
	}
	fill(b.Bytes())
	v[name] = b
	return b
}

// CopyCase is one operation with a private key or a shared secret
type CopyCase struct {
	Name string
	// Prepare makes fresh inputs and the values they lead to, all under Secret,
	// and gives the operation itself, which adds the values it alone knows
	Prepare func(t testing.TB, v Values) (operate func())
	// values the operation clears itself, so without secret the search may find
	// none; with zeroing off as well it does
	Cleared []string
	// values no search finds even then: the operation holds them in another form
	// or overwrites them, and the test says nothing about them
	Unseen []string
}

const copyRuns = 40

// of the package, so it lies on the heap and no stack that grows copies it
var live []byte

// an operation run 40 times under the policy all leaves no copy of any of its
// values in the memory a core dump holds after one Sweep. Before that, without
// secret and with no collection, the same search finds every value the case
// does not list, so the zero is of a search that can see. It looks for exact
// bytes: a value held in another form passes unseen
func LeavesNoCopy(t *testing.T, cases []CopyCase) {
	if !memscan.Available {
		t.Skip("the scan needs linux without the race detector")
	}
	if !secmem.SecretAvailable() {
		t.Skip("the build has no runtime/secret")
	}
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	was := secmem.CurrentPolicy()
	defer secmem.SetPolicy(was)
	held, bare := secmem.Protected, secmem.Protected
	held.Secret = false
	bare.Secret, bare.Zero = false, false
	for _, c := range cases {
		t.Run(c.Name, func(t *testing.T) {
			uncleared := c.control(t, bare)
			for name, n := range c.control(t, held) {
				cleared, unseen := slices.Contains(c.Cleared, name), slices.Contains(c.Unseen, name)
				if n == 0 && !cleared && !unseen || (uncleared[name] > 0) == unseen {
					t.Errorf("%s: %d pieces without secret and %d without zero as well, listed as cleared: %v, as unseen: %v", name, n, uncleared[name], cleared, unseen)
				}
			}

			// a live copy the same pass has to find, once and whole
			planted := memscan.NewSecret(32)
			live = make([]byte, 32)
			planted.Put(live)
			defer func() { live = nil }()
			names, secrets := []string{"planted"}, []*memscan.Secret{planted}
			for i := range copyRuns {
				v, operate := c.prepare(t)
				defer memscan.At(i*(memscan.Depths/copyRuns), operate)()
				n, s := v.masked()
				names, secrets = append(names, n...), append(secrets, s...)
			}
			secmem.Sweep()
			for i, n := range countDumped(t, secrets) {
				if i == 0 {
					if n != planted.Pieces() {
						t.Errorf("%d pieces of the planted copy, want %d", n, planted.Pieces())
					}
				} else if n != 0 {
					t.Errorf("%d pieces of %s left, value %d of %d", n, names[i], i, len(names)-1)
				}
			}
		})
	}
}

// the inputs of one run, made under the policy all, which stays in force
func (c CopyCase) prepare(t testing.TB) (Values, func()) {
	t.Helper()
	if err := secmem.SetPolicy(secmem.Protected); err != nil {
		t.Fatal(err)
	}
	v := make(Values)
	var operate func()
	secmem.Secret(func() { operate = c.Prepare(t, v) })
	return v, operate
}

// the pieces one run under pol leaves of each value; what Prepare left is
// collected first, and none of it may be there
func (c CopyCase) control(t testing.TB, pol secmem.Policy) map[string]int {
	t.Helper()
	v, operate := c.prepare(t)
	secmem.Sweep()
	names, secrets := v.peek()
	for i, n := range countDumped(t, secrets) {
		if n != 0 {
			t.Fatalf("%d pieces of %s before the operation", n, names[i])
		}
	}
	if err := secmem.SetPolicy(pol); err != nil {
		t.Fatal(err)
	}
	defer memscan.At(0, operate)()
	names, secrets = v.masked()
	out := make(map[string]int, len(names))
	for i, n := range countDumped(t, secrets) {
		out[names[i]] = n
	}
	return out
}

func (v Values) peek() (names []string, secrets []*memscan.Secret) {
	for name, b := range v {
		names, secrets = append(names, name), append(secrets, memscan.Hide(b.Bytes()))
	}
	return names, secrets
}

// peek, and the buffers of the values are gone when it returns
func (v Values) masked() (names []string, secrets []*memscan.Secret) {
	names, secrets = v.peek()
	for _, b := range v {
		b.Release()
	}
	return names, secrets
}

func countDumped(t testing.TB, secrets []*memscan.Secret) []int {
	t.Helper()
	n, err := memscan.CountDumped(secrets)
	if err != nil {
		t.Fatal(err)
	}
	return n
}
