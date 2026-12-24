package main

import (
	"bytes"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/crypto/suite"
	"github.com/jimichi-org/jimichi/e2e"
	"github.com/jimichi-org/jimichi/mailbox"
	"github.com/jimichi-org/jimichi/noise"
	"github.com/jimichi-org/jimichi/pki"
)

// past the longest card in text with its line end
const maxCardLine = 1024

// a card of a key that nobody holds: the stand offers it to a client that
// has pinned its contact, which must refuse it
func runKeygenCard(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("keygen-card", flag.ContinueOnError)
	fs.SetOutput(stderr)
	suiteName := fs.String("suite", suite.Default.String(), "primitive suite: gost or c25519")
	kemName := kemFlag(fs)
	mailboxAddr := fs.String("mailbox", "", "host:port of the mailbox the card names")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	if !pki.ValidAddr(*mailboxAddr) {
		return fmt.Errorf("-mailbox %q: want host:port in printable ASCII, lower case", *mailboxAddr)
	}
	chosen, err := suite.Parse(*suiteName)
	if err != nil {
		return err
	}
	p, err := suite.New(chosen)
	if err != nil {
		return err
	}
	kem, err := chosenKEM(p, *kemName)
	if err != nil {
		return err
	}
	f, err := secmem.New(mailbox.CapSize)
	if err != nil {
		return err
	}
	defer f.Release()
	if _, err := rand.Read(f.Bytes()); err != nil {
		return err
	}
	// F of zeroes asks for no fetch, so it names no queue
	f.Bytes()[0] |= 1
	queue, err := mailbox.QueueIDSecret(p, f.Bytes())
	if err != nil {
		return err
	}
	id, err := e2e.NewIdentity(p, kem, *mailboxAddr, queue)
	if err != nil {
		return err
	}
	card := id.Card()
	id.Close()
	_, err = fmt.Fprintln(stdout, card.String())
	return err
}

func kemFlag(fs *flag.FlagSet) *string {
	return fs.String("e2e-kem", noise.KEMDefault.String(), "KEM of the end-to-end handshake the cards are for: suite, mlkem1024 or none, as -e2e-kem of the clients")
}

func chosenKEM(p jcrypto.CryptoProvider, name string) (e2e.KEM, error) {
	k, err := noise.ParseKEM(name)
	if err != nil {
		return 0, fmt.Errorf("-e2e-kem %w", err)
	}
	if k, err = k.Resolve(p); err != nil {
		return 0, fmt.Errorf("-e2e-kem %s on suite %s: %w", name, p.Suite(), err)
	}
	return k, nil
}

// the hash a client prints as card_hash= for the card it hands out; the card
// comes on stdin, as the arguments of a process are open to every local user
func runCardHash(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("card-hash", flag.ContinueOnError)
	fs.SetOutput(stderr)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("want no argument, the card <suite>:<base64> comes on stdin")
	}
	raw, err := io.ReadAll(io.LimitReader(stdin, maxCardLine+1))
	if err != nil {
		return err
	}
	card, err := e2e.ParseCard(string(cardLine(raw)))
	if err != nil {
		return err
	}
	p, err := suite.New(card.Suite)
	if err != nil {
		return err
	}
	hash, err := e2e.CardHash(p, card)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(stdout, "%x\n", hash)
	return err
}

// one line end goes, of either kind; the parser refuses whatever else is there
func cardLine(raw []byte) []byte {
	raw = bytes.TrimSuffix(raw, []byte("\n"))
	return bytes.TrimSuffix(raw, []byte("\r"))
}

// byte by byte: the passwords may follow on the same stdin, and a buffered
// reader would take them along. A password may also stand where the card
// belongs, so the line is held as one and becomes a string only after the
// prefix of a card
func readCard(r io.Reader) (e2e.Card, error) {
	line, err := secmem.New(maxCardLine)
	if err != nil {
		return e2e.Card{}, err
	}
	defer line.Release()
	b := line.Bytes()
	n := 0
	for n < len(b) && !bytes.HasSuffix(b[:n], []byte("\n")) {
		k, err := r.Read(b[n : n+1])
		n += k
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return e2e.Card{}, err
		}
	}
	card := cardLine(b[:n])
	for _, s := range []jcrypto.Suite{jcrypto.SuiteC25519, jcrypto.SuiteGOST} {
		if bytes.HasPrefix(card, []byte(s.String()+":")) {
			return e2e.ParseCard(string(card))
		}
	}
	return e2e.Card{}, e2e.ErrCard
}
