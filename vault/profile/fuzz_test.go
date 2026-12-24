package profile

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/e2e"
	"github.com/jimichi-org/jimichi/vault"
)

// a container is synced to its drive, which costs more than the rest of an
// input, so on Linux it lies in memory
func memoryDir(f *testing.F) string {
	f.Helper()
	dir, err := os.MkdirTemp("/dev/shm", "profile")
	if err != nil {
		return f.TempDir()
	}
	f.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

// any content of a volume gives a contact in its one encoding or ErrCard, and
// a refusal leaves the volume its identity
func FuzzParse(f *testing.F) {
	var ps [2]jcrypto.CryptoProvider
	for i, s := range suites {
		p := newSpy(f, provider(f, s))
		ps[i] = p
		size := 32
		if s == jcrypto.SuiteGOST {
			size = 64
		}
		card := e2e.Card{Suite: s, KEM: kemOf(p), Mailbox: testMailbox, Queue: [e2e.QueueSize]byte{1}, Static: bytes.Repeat([]byte{9}, size)}
		good := versioned(card)
		f.Add(i == 1, good)
		f.Add(i == 0, good)
		f.Add(i == 1, append(bytes.Clone(good), 0))
		f.Add(i == 1, append([]byte{version + 1}, good[1:]...))
		if card.KEM != e2e.KEMNone {
			card.KEM = e2e.KEMNone
			f.Add(i == 1, versioned(card))
		}
	}
	pw := password(f, "fuzz")
	dir, made := memoryDir(f), 0
	f.Fuzz(func(t *testing.T, onGOST bool, content []byte) {
		if len(content) == 0 || len(content) > vault.MaxContent {
			return
		}
		p := ps[0]
		if onGOST {
			p = ps[1]
		}
		made++
		path := filepath.Join(dir, strconv.Itoa(made))
		if err := vault.Create(p, path, vault.Contents{Password: pw, Fill: raw(func(*vault.Identity) []byte { return content })}); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = os.Remove(path) }()
		v, err := vault.Open(p, path, pw)
		if err != nil {
			t.Fatal(err)
		}
		defer v.Close()
		pr, err := Parse(p, v)
		if err != nil {
			if pr != nil || !errors.Is(err, e2e.ErrCard) {
				t.Fatalf("%x is refused with %v", content, err)
			}
			if v.Identity().Fetch() == nil {
				t.Fatalf("%x is refused and takes the identity", content)
			}
			return
		}
		defer pr.Close()
		if !bytes.Equal(versioned(pr.Contact), content) || pr.Contact.Suite != p.Suite() || pr.Card.KEM != pr.Contact.KEM || pr.Card.Mailbox != pr.Contact.Mailbox {
			t.Fatalf("%x is read as %+v", content, pr.Contact)
		}
	})
}
