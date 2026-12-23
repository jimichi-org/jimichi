package lab

import (
	"sync"
	"time"

	"github.com/jimichi-org/jimichi/client"
	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/link"
	"github.com/jimichi-org/jimichi/relay"
)

// Node is one relay configured as Execute configures its own, for a chain
// whose exit runs outside Execute; a zero kem is the classical link
type Node struct {
	n    *node
	once sync.Once
}

func StartNode(p jcrypto.CryptoProvider, period time.Duration, kem link.KEM) (*Node, error) {
	n, err := startRelayWith("127.0.0.1", p, nodeTiming{period: period, kem: kem}, echo, false, nil, nil)
	if err != nil {
		return nil, err
	}
	return &Node{n: n}, nil
}

func (n *Node) Client() client.Node { return client.Node{Addr: n.n.addr, StaticPub: n.n.pub} }

func (n *Node) Counters() relay.Counters { return n.n.relay.Stats().Snapshot() }

// what its links run, never the default
func (n *Node) LinkKEM() link.KEM { return n.n.kem }

func (n *Node) KeyLocked() bool { return n.n.priv.Locked() }

// closes the relay and releases its static key
func (n *Node) Stop() { n.once.Do(func() { stopNode(n.n) }) }
