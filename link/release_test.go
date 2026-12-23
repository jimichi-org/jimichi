package link_test

import (
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/crypto/suite"
	"github.com/jimichi-org/jimichi/link"
)

type trackingProvider struct {
	jcrypto.CryptoProvider
	mu   sync.Mutex
	bufs []*secmem.Buffer
}

func (p *trackingProvider) keep(b *secmem.Buffer) *secmem.Buffer {
	if b != nil {
		p.mu.Lock()
		p.bufs = append(p.bufs, b)
		p.mu.Unlock()
	}
	return b
}

func (p *trackingProvider) GenerateEphemeral() (*secmem.Buffer, []byte, error) {
	priv, pub, err := p.CryptoProvider.GenerateEphemeral()
	return p.keep(priv), pub, err
}

func (p *trackingProvider) GenerateKEM() (*secmem.Buffer, []byte, error) {
	priv, pub, err := p.CryptoProvider.GenerateKEM()
	return p.keep(priv), pub, err
}

func (p *trackingProvider) Encapsulate(peerPub []byte) (*secmem.Buffer, []byte, error) {
	b, ct, err := p.CryptoProvider.Encapsulate(peerPub)
	return p.keep(b), ct, err
}

func (p *trackingProvider) Decapsulate(priv *secmem.Buffer, ciphertext []byte) (*secmem.Buffer, error) {
	b, err := p.CryptoProvider.Decapsulate(priv, ciphertext)
	return p.keep(b), err
}

func (p *trackingProvider) NoiseDH(priv *secmem.Buffer, pub []byte) (*secmem.Buffer, error) {
	b, err := p.CryptoProvider.NoiseDH(priv, pub)
	return p.keep(b), err
}
func (p *trackingProvider) NoiseKDF2(ck, input *secmem.Buffer) (*secmem.Buffer, *secmem.Buffer, error) {
	a, b, err := p.CryptoProvider.NoiseKDF2(ck, input)
	return p.keep(a), p.keep(b), err
}

func (p *trackingProvider) Agree(priv *secmem.Buffer, peerPub []byte, ctx jcrypto.Context) (*secmem.Buffer, error) {
	b, err := p.CryptoProvider.Agree(priv, peerPub, ctx)
	return p.keep(b), err
}

func (p *trackingProvider) MixKey(chain, secret *secmem.Buffer, ctx jcrypto.Context) (*secmem.Buffer, error) {
	b, err := p.CryptoProvider.MixKey(chain, secret, ctx)
	return p.keep(b), err
}

func (p *trackingProvider) DeriveKey(secret *secmem.Buffer, purpose string, ctx jcrypto.Context, size int) (*secmem.Buffer, error) {
	b, err := p.CryptoProvider.DeriveKey(secret, purpose, ctx, size)
	return p.keep(b), err
}

func (p *trackingProvider) counts() (made, live int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, b := range p.bufs {
		if b.Bytes() != nil {
			live++
		}
	}
	return len(p.bufs), live
}

// a relay shakes hands once per link, so a secret left behind costs a locked
// page per link; the frame keys live on inside the AEADs only
func TestHandshakeReleasesEverySecret(t *testing.T) {
	eachMode(t, func(t *testing.T, p jcrypto.CryptoProvider, auth bool) {
		f := formatOn(p)
		hello := f.size
		priv, pub := keyPair(t, p)
		var static []byte
		// an ephemeral key, the agreements and two frame keys; the authenticated
		// mode adds the static agreement and the chained key
		whole, cut := 4, 1
		if auth {
			static = pub
			whole, cut = 6, 1
		}
		// the seed or not, the KEM secret and its two outputs
		if f.ek > 0 {
			whole += 3
		}
		expect := func(t *testing.T, name string, tp *trackingProvider, want int) {
			t.Helper()
			if made, live := tp.counts(); made < want || live != 0 {
				t.Fatalf("%s: %d buffers made, %d still held; want at least %d and 0", name, made, live, want)
			}
		}

		t.Run("a finished handshake", func(t *testing.T) {
			dialer, accepter := &trackingProvider{CryptoProvider: p}, &trackingProvider{CryptoProvider: p}
			a, b := net.Pipe()
			accepted := make(chan *link.Conn, 1)
			go func() {
				srv, err := link.AcceptWithConfig(b, accepter, link.AcceptConfig{Local: link.Local{StaticPriv: priv, StaticPub: pub, Identity: nil}, AllowAnonymous: true})
				if err != nil {
					t.Errorf("Accept: %v", err)
				}
				accepted <- srv
			}()
			client, err := link.Dial(a, dialer, static, nil)
			if err != nil {
				t.Fatalf("Dial: %v", err)
			}
			server := <-accepted
			if server == nil {
				t.FailNow()
			}
			expect(t, "the initiator", dialer, whole)
			expect(t, "the responder", accepter, whole)
			_ = client.Close()
			_ = server.Close()
		})

		// an all-zero key is refused inside the agreement on both suites; in the
		// authenticated mode the initiator has the static agreement in hand by then
		t.Run("the responder sends a key the agreement refuses", func(t *testing.T) {
			dialer := &trackingProvider{CryptoProvider: p}
			a, b := net.Pipe()
			go func() {
				_, _ = io.ReadFull(b, make([]byte, hello))
				_, _ = b.Write(make([]byte, hello))
			}()
			_ = a.SetDeadline(time.Now().Add(5 * time.Second))
			if _, err := link.Dial(a, dialer, static, nil); !errors.Is(err, link.ErrHandshake) {
				t.Fatalf("Dial = %v, want %v", err, link.ErrHandshake)
			}
			expect(t, "the initiator", dialer, cut)
			_ = a.Close()
			_ = b.Close()
		})

		// what a responder under another transcript looks like to the initiator:
		// derived handshake keys are released when the response does not open
		t.Run("the responder handshake does not open", func(t *testing.T) {
			dialer := &trackingProvider{CryptoProvider: p}
			// the KEM ciphertext does not open, so its secret is never made
			opened := whole
			if f.ek > 0 {
				opened -= 3
			}
			ephPriv, ephPub, err := p.GenerateEphemeral()
			if err != nil {
				t.Fatal(err)
			}
			ephPriv.Release()
			a, b := net.Pipe()
			go func() {
				_, _ = io.ReadFull(b, make([]byte, hello))
				_, _ = b.Write(append(ephPub, make([]byte, hello-len(ephPub))...))
			}()
			_ = a.SetDeadline(time.Now().Add(5 * time.Second))
			if _, err := link.Dial(a, dialer, static, nil); !errors.Is(err, link.ErrHandshake) {
				t.Fatalf("Dial = %v, want %v", err, link.ErrHandshake)
			}
			expect(t, "the initiator", dialer, opened)
			_ = a.Close()
			_ = b.Close()
		})

		t.Run("the initiator sends a key the agreement refuses", func(t *testing.T) {
			accepter := &trackingProvider{CryptoProvider: p}
			a, b := net.Pipe()
			zero := make([]byte, hello)
			zero[0] = f.version
			if auth {
				zero[1] = 1
			}
			go func() {
				_, _ = a.Write(zero)
				_, _ = io.ReadFull(a, make([]byte, len(pub)))
			}()
			_ = b.SetDeadline(time.Now().Add(5 * time.Second))
			if _, err := link.AcceptWithConfig(b, accepter, link.AcceptConfig{Local: link.Local{StaticPriv: priv, StaticPub: pub, Identity: nil}, AllowAnonymous: true}); !errors.Is(err, link.ErrHandshake) {
				t.Fatalf("Accept = %v, want %v", err, link.ErrHandshake)
			}
			expect(t, "the responder", accepter, 0)
			_ = a.Close()
			_ = b.Close()
		})
	})
}

// the KEM key and both its secrets count as made and as held
func TestTrackingProviderSeesTheKEM(t *testing.T) {
	inner, err := suite.New(jcrypto.SuiteC25519)
	if err != nil {
		t.Fatal(err)
	}
	p := &trackingProvider{CryptoProvider: inner}
	priv, pub, err := p.GenerateKEM()
	if err != nil {
		t.Fatal(err)
	}
	sent, ct, err := p.Encapsulate(pub)
	if err != nil {
		t.Fatal(err)
	}
	got, err := p.Decapsulate(priv, ct)
	if err != nil {
		t.Fatal(err)
	}
	for i, b := range []*secmem.Buffer{nil, priv, sent, got} {
		if b != nil {
			b.Release()
		}
		if made, held := p.counts(); made != 3 || held != 3-i {
			t.Fatalf("%d buffers made and %d held after %d releases, want 3 and %d", made, held, i, 3-i)
		}
	}
}
