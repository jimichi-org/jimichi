package secmem_test

import (
	"bytes"
	"testing"

	"github.com/jimichi-org/jimichi/crypto/secmem"
)

func TestParsePolicy(t *testing.T) {
	everything := secmem.Protected
	everything.LockAll = true
	cases := []struct {
		in   string
		want secmem.Policy
	}{
		{"all", secmem.Protected},
		{"none", secmem.Baseline},
		{"all,lockall", everything},
		{"all, lockall", everything},
		{"offheap,lock,dontdump,zero,secret,lockall", everything},
		{"zero,lockall", secmem.Policy{Zero: true, LockAll: true}},
		{"lockall", secmem.Policy{LockAll: true}},
		{"offheap,zero", secmem.Policy{OffHeap: true, Zero: true}},
		{"offheap, lock", secmem.Policy{OffHeap: true, Lock: true}},
		{"offheap,lock,dontdump,zero", secmem.Policy{OffHeap: true, Lock: true, DontDump: true, Zero: true}},
		{"secret", secmem.Policy{Secret: true}},
		{"zero,secret", secmem.Policy{Zero: true, Secret: true}},
		{"offheap,lock,dontdump,secret", secmem.Policy{OffHeap: true, Lock: true, DontDump: true, Secret: true}},
	}
	for _, c := range cases {
		got, err := secmem.ParsePolicy(c.in)
		if err != nil || got != c.want {
			t.Fatalf("ParsePolicy(%q) = %+v, %v; want %+v", c.in, got, err, c.want)
		}
		if back, _ := secmem.ParsePolicy(got.String()); back != got {
			t.Fatalf("%q does not round-trip through String", c.in)
		}
	}
	for _, bad := range []string{"lock", "dontdump,zero", "offheap,swap", "lock,secret", "none,lockall", "none,zero", "all,none", "all,zero", "lock,lockall", ""} {
		if _, err := secmem.ParsePolicy(bad); err == nil {
			t.Fatalf("ParsePolicy(%q) accepted", bad)
		}
	}
	if err := secmem.SetPolicy(secmem.Policy{Lock: true}); err == nil {
		t.Fatal("SetPolicy accepted lock without offheap")
	}
}

// all is the five measures and prints as all, lockall comes on top of it; the
// four of the build before secret are a list of their own now
func TestPolicyNames(t *testing.T) {
	all := secmem.Policy{OffHeap: true, Lock: true, DontDump: true, Zero: true, Secret: true}
	if secmem.Protected != all || secmem.Protected.String() != "all" {
		t.Fatalf("Protected = %+v, %q", secmem.Protected, secmem.Protected.String())
	}
	four := secmem.Policy{OffHeap: true, Lock: true, DontDump: true, Zero: true}
	for _, tc := range []struct {
		p    secmem.Policy
		want string
	}{
		{four, "offheap,lock,dontdump,zero"},
		{secmem.Policy{Zero: true, Secret: true}, "zero,secret"},
		{secmem.Policy{Secret: true}, "secret"},
		{secmem.Policy{OffHeap: true, Lock: true, DontDump: true, Zero: true, Secret: true, LockAll: true}, "all,lockall"},
		{secmem.Policy{Zero: true, LockAll: true}, "zero,lockall"},
		{secmem.Baseline, "none"},
	} {
		if got := tc.p.String(); got != tc.want {
			t.Fatalf("%+v prints %q, want %q", tc.p, got, tc.want)
		}
	}
	want := "offheap,lock,dontdump,zero"
	if secmem.SecretAvailable() {
		want = "all"
	}
	if got := secmem.Effective(secmem.Protected).String(); got != want {
		t.Fatalf("Effective(Protected) = %q, want %q", got, want)
	}
	if secmem.Effective(four) != four || secmem.Effective(secmem.Baseline) != secmem.Baseline {
		t.Fatal("Effective changed a policy without secret")
	}
}

// the baseline build keeps keys on the heap and leaves them in place: that is
// the reference the protected build is measured against
func TestBaselineNeitherLocksNorZeroes(t *testing.T) {
	defer func() { _ = secmem.SetPolicy(secmem.Protected) }()
	if err := secmem.SetPolicy(secmem.Baseline); err != nil {
		t.Fatal(err)
	}

	src := []byte{1, 2, 3, 4}
	b, err := secmem.NewFrom(src)
	if err != nil {
		t.Fatal(err)
	}
	if b.Locked() {
		t.Fatal("a baseline buffer reports locked")
	}
	if !bytes.Equal(src, []byte{1, 2, 3, 4}) {
		t.Fatal("baseline NewFrom zeroed its source")
	}
	mem := b.Bytes()
	b.Release()
	if !bytes.Equal(mem, []byte{1, 2, 3, 4}) {
		t.Fatal("baseline Release zeroed the key")
	}

	heap := []byte{5, 6}
	secmem.Zero(heap)
	if heap[0] != 5 {
		t.Fatal("baseline Zero cleared a heap copy")
	}
}

func TestProtectedZeroesOnRelease(t *testing.T) {
	if err := secmem.SetPolicy(secmem.Protected); err != nil {
		t.Fatal(err)
	}
	heap := []byte{5, 6}
	secmem.Zero(heap)
	if heap[0] != 0 || heap[1] != 0 {
		t.Fatal("Zero left key bytes in a heap copy")
	}
}
