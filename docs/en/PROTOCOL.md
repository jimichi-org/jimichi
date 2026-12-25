# Protocol

English | [Русский](../ru/PROTOCOL.md)

What goes over the wire, byte by byte, and what a side must refuse: enough to write another node or
client that works with this one. The reasons are in [ARCHITECTURE](ARCHITECTURE.md) and
[CRYPTO](CRYPTO.md), the threats in [THREAT_MODEL](THREAT_MODEL.md). Values to check an
implementation against: "Test vectors" at the end.

| Layer | Between | Unit | Version now |
|---|---|---|---|
| link | neighbours | handshake message of 2112 bytes, frame of 528 | 7 hybrid, 6 classical |
| cell | client and the nodes of a circuit | 512 bytes | 2 |
| mailbox | client and the exit | request of 427 bytes, reply of 396 | 1 |
| end-to-end | two clients | record of 392 bytes | card 2 with a KEM, 1 without; prologue 3 |

- Not here: how a client gets the keys of the nodes (certificates, descriptors, roster, mirror:
  ARCHITECTURE, "Formats") and the client container (ARCHITECTURE, "Client container").
- No version is negotiated at any layer. A side that reads another version refuses.

## Conventions

| Notation | Meaning |
|---|---|
| `a \|\| b` | concatenation |
| `u8`, `u16be`, `u32be`, `u64be`, `u64le` | an unsigned integer of that width, big or little endian |
| `0^n` | n zero bytes |
| `x[a:b]` | bytes a to b - 1, counted from zero |
| `H`, `HMAC(key, data)` | the hash of the suite and HMAC over it |
| P | the length of a public key of the suite |

All integers are big endian except the frame number inside a link nonce and the numbers of the GOST
curve.

### Suites

A network uses one suite. Its name is not sent; it enters every key.

| | c25519 | gost |
|---|---|---|
| suite byte in a card | 2 | 1 |
| private key | 32 bytes, any | 32 bytes, d little endian, 0 < d < q |
| public key, P | X25519 (RFC 7748), 32 | the point d·G on id-tc26-gost-3410-2012-256-paramSetA (RFC 7836, A.2) in Weierstrass form, x little endian \|\| y little endian, 64 |
| `DH(d, Q, ukm)` | X25519(d, Q), ukm unused | VKO_GOSTR3410_2012_256 (RFC 7836, 4.3.1): Streebog-256 of x \|\| y, both little endian, of the point 4·(ukm·(d·Q)) |
| H | SHA-256 | Streebog-256 (RFC 6986) |
| AEAD | XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha-03), nonce 24 | Kuznyechik in MGM (RFC 9058), nonce 16 with the top bit 0 |
| tag | 16, after the ciphertext | 16, after the ciphertext |
| KEM | ML-KEM-1024 (FIPS 203), in the link and the end-to-end handshake | none |

ukm is 8 bytes read as a little endian number; zero counts as one. RFC 7836 writes the factor 4·ukm·d
modulo q. For a point of the prime order subgroup it is the same; a point with a component of order 2
or 4 gives another result, so a side that reduces does not agree with one that does not. In the link
handshake ukm is the constant 1 (the argument is in CRYPTO, "Production Noise profile"); every other
agreement takes it from the transcript.

A public key from outside is refused when:

| Suite | Refused |
|---|---|
| c25519 | length not 32; an all-zero X25519 result. The top bit and values from p up are taken as RFC 7748 says |
| gost | length not 64; a coordinate not below p; a point off the curve; a point of order 2 or 4 |

Keys enter the transcripts as the bytes received, so another encoding of the same point gives other
keys.

### Key derivation

Everything but the link handshake and the messages of the hybrid end-to-end one derives keys this way.

```
label(purpose)    = "jimichi/v2/" || suite || "/" || purpose           suite: "c25519" or "gost"
T(name, p1..pn)   = "jimichi/v2/" || suite || "/transcript/" || name || 00 || u8(n)
                    || u16be(len(p1)) || p1 || ... || u16be(len(pn)) || pn
th                = H(T(name, p1..pn))
```

n is 1 to 255 and no part is empty.

| Operation | c25519 | gost |
|---|---|---|
| `Agree(d, Q, th)` | `HMAC(HMAC(th, DH(d, Q)), label("agree") \|\| 00 \|\| th \|\| 01)` | `KDF(DH(d, Q, th[0:8]), label("agree"), th)` |
| `Mix(ck, s, th)` | `HMAC(HMAC(ck, s), label("mix") \|\| 00 \|\| th \|\| 01)` | `KDF(ck, label("mix"), th \|\| s)` |
| `Derive(k, purpose, th, size)` | `HMAC(k, label(purpose) \|\| 00 \|\| th \|\| 01)[0:size]` | `KDF(k, label(purpose), th)[0:size]` |

`KDF(k, l, seed) = HMAC(k, 01 || l || 00 || seed || 01 00)`, KDF_GOSTR3411_2012_256 of RFC 7836, 4.5.
Size is 32 where it is not given.

## Link

One TCP connection between neighbours: a handshake of one message each way, then frames. The
initiator is the side that dialled. A link carries one circuit.

### First message

Both messages of every link have S = 2112 bytes, whatever the suite, the mode and the KEM.

```
header = u8 version | u8 mode | u8 n | address, n bytes | 0^(64 - n)        67 bytes
first  = E0 | AEAD(header | M1)          modes 1 and 2: the envelope, a Noise message to the responder's link key
first  = 0^P | header | M1 | 0^16        mode 0
second = M2
```

M1 and M2 are the two messages of "Handshake"; M1 has S - P - 16 - 67 bytes, M2 has S.

| Mode | Pattern | Used | Address |
|---|---|---|---|
| 0 | NN | only where both sides allow links without authentication | n = 0 |
| 1 | NK | a client to its entry | n = 0 |
| 2 | KK | a node to a node | the initiator's address from the roster, n = 1 to 64 |

| Version | Handshake | Suite |
|---|---|---|
| 7 | hybrid, hfs with ML-KEM-1024 | c25519 |
| 6 | classical | gost; c25519 with the KEM of the link off |

Versions 0, 1, 3, 4 and 5 are those of former formats and are refused.

The address is `host:port`, at most 64 bytes, in one spelling; any other is refused.

| Part | Spelling |
|---|---|
| IPv4 host | four decimal numbers without leading zeroes; never as IPv6 (`::ffff:a.b.c.d`) |
| IPv6 host | the canonical form of RFC 5952, without a zone, in square brackets; nothing else stands in brackets |
| DNS name | labels of a-z, 0-9 and the hyphen joined by dots, none empty, none starting or ending with a hyphen, the last neither all digits nor starting with 0x; no dot at the end |
| port | decimal, 1 to 65535, without a sign or leading zeroes |

The address names the key the responder should expect and proves nothing.

### Envelope

In modes 1 and 2 the initiator knows the link key S_R of the responder beforehand and encrypts the header
and M1 to it with the pattern N of Noise: the pre-message `<- s` and one message `e, es`, with E0 a fresh key
of its own and the payload `header | M1`. The steps are those of "Handshake", the names are

```
Noise_N_25519_JimichiXChaChaPoly_SHA256
Noise_N_JimichiVKO1_JimichiKuznyechikMGM_Streebog256
prologue = "jimichi/link/open/v1/" || suite || 00 || 02
```

02 is the cell version. There is no KEM in the envelope, on a hybrid link either. No value of it enters the
handshake inside or the keys of the frames. The private key of E0 is erased once the message is made.

In mode 0 the initiator knows no key to encrypt to: E0 is zeroes, which no suite takes for a key, and the
rest is in the clear.

### Handshake

Noise (revision 34) with these names. The cipher and, on gost, the DH and the hash are not those of
the Noise specification, so stock libraries do not fit without a change. The hfs patterns follow the
extension [noise_hfs_spec](https://github.com/noiseprotocol/noise_hfs_spec), revision 1; the order of
KKhfs is the one below and not that of its table (CRYPTO, "Hybrid link handshake").

```
Noise_<NN|NK|KK>hfs_25519+MLKEM1024_JimichiXChaChaPoly_SHA256
Noise_<NN|NK|KK>_25519_JimichiXChaChaPoly_SHA256
Noise_<NN|NK|KK>_JimichiVKO1_JimichiKuznyechikMGM_Streebog256
```

| Pattern | Pre-messages | First | Second |
|---|---|---|---|
| NN | | e | e, ee |
| NK | <- s | e, es | e, ee |
| KK | -> s, <- s | e, es, ss | e, ee, se |
| NNhfs | | e, e1 | e, ee, ekem1 |
| NKhfs | <- s | e, es, e1 | e, ee, ekem1 |
| KKhfs | -> s, <- s | e, es, e1, ss | e, ee, ekem1, se |

| Step | Computation |
|---|---|
| start | h = H(name), as every name is longer than 32 bytes; ck = h; no key; then MixHash(prologue) and MixHash of the static keys of the pre-messages, the initiator's first |
| MixHash(d) | h = H(h \|\| d) |
| MixKey(x) | prk = HMAC(ck, x); ck = HMAC(prk, 01); k = HMAC(prk, ck \|\| 02) with the new ck; n = 0 |
| Enc(d) | without a key d itself, else AEAD(k, nonce(n), d, associated data h) and n = n + 1; then MixHash of the result |
| e | a fresh public key as it is; MixHash |
| ee, es, se, ss | MixKey(DH(own, theirs, 01 \|\| 0^7)); the first letter is the initiator's key, the second the responder's |
| e1 | the initiator sends Enc(ek) of a fresh ML-KEM-1024 pair |
| ekem1 | the responder encapsulates to ek and sends Enc(ct); then both MixKey(K). The key of Enc is the one before MixKey |
| payload | Enc of zero bytes that fill the message to its size |
| Split | prk = HMAC(ck, empty); i2r = HMAC(prk, 01); r2i = HMAC(prk, i2r \|\| 02) |

`nonce(n)` is zeroes followed by u64le(n), to the nonce length of the suite.

```
prologue = "jimichi/link/v1/" || suite || "/" || <"nn"|"nk"|"kk"> || 00 || 02
           || u16be(len(header)) || header
           || 01 || u16be(len(idI)) || idI || 02 || u16be(len(idR)) || idR
```

- header is all 67 bytes of it, 02 is the cell version.
- idI and idR are the identity keys of the initiator and the responder: the signing keys their
  certificates certify, 32 bytes on c25519 and 64 on gost. idI is empty in NN and NK, idR in NN.
  Without node authentication an identity is empty on both sides. The sides do not tell each other
  what they put here: a difference is a failed handshake.

Sizes:

| | NN | NK, KK |
|---|---|---|
| zero bytes, first message, classical | 2112 - 83 - 2·P | 2112 - 83 - 2·P - 16 |
| zero bytes, first message, hybrid | 2112 - 83 - 64 - 1568 | 2112 - 83 - 64 - 1584 - 16 |
| zero bytes, second message, classical | 2112 - P - 16 | 2112 - P - 16 |
| zero bytes, second message, hybrid | 2112 - 32 - 1584 - 16 | 2112 - 32 - 1584 - 16 |

### Frames

A frame is a cell under the key of its direction, i2r from the initiator and r2i from the responder:
`AEAD(key, nonce(n), cell, no associated data)`, 528 bytes. n starts at zero in each direction and
grows by one per frame; it is not sent. A key serves at most 2^64 - 1 frames on c25519 and 2^28 on gost;
each side counts on its own, padding and a frame that did not open included.

Link padding is a frame whose cell starts with 02 04; the sender leaves the rest zero. The receiver
drops it after opening it.

### States

| Side | State | Event | Next |
|---|---|---|---|
| initiator | start | wrote the first message | waits for the second |
| initiator | waits | the second message opened, its payload is zeroes | open: may write and read |
| responder | start | read all 2112 bytes | looks at them, not before |
| responder | looks | the envelope opened and its E0 is new, or E0 is zeroes and mode 0 is allowed; the header is good; M1 opened, its payload is zeroes | writes the second, then unconfirmed |
| responder | unconfirmed | a frame opened, padding included | open |
| either | any | a refusal, a short read or write, a deadline | closed for good |

An unconfirmed responder reads and does not write: a first message of KK or NK can be a copy the
responder no longer remembers, and only the first frame proves that the initiator holds the keys.

### Refusals

The answer to each is to close the connection. Nothing is written before that and no reason is given.

| Who | What |
|---|---|
| responder, in this order and only after 2112 bytes | E0 of zeroes where mode 0 is not allowed, or with a mode other than 0 or a last 16 bytes that are not zeroes; another E0 without a link key of its own; an envelope that does not open, which is never read as mode 0 |
| responder | an envelope that opened under an E0 it has seen, before the header is looked at |
| responder | a header of another version; mode 0 in an envelope; mode above 2; n above 64; n = 0 in mode 2 or n > 0 in modes 0 and 1; bytes after the address that are not zeroes |
| responder | an address out of form or not in its roster |
| responder | a bad ephemeral key; ek that fails the modulus check of FIPS 203, 7.2; a tag that does not verify; a payload that is not zeroes |
| initiator | a bad ephemeral key; a tag that does not verify; a payload that is not zeroes. A hybrid initiator does not try another second message: its ML-KEM key serves one |
| both | a frame that does not open: altered, copied, lost, reordered or of the other direction |
| both | a message or a frame cut short |
| both | a frame past the limit of the key of its direction; a sender does not seal it |

A side never tries again with a weaker mode or without the KEM. A responder knows its suite and its KEM and
tries no other. Up to the header the work is one agreement and one tag, however long the roster is.

A responder remembers the E0 of the envelopes that opened, in memory only: at least of the last 131072, by the
first 16 bytes, for all its listeners under one link key. It drops the oldest when full. The set lives as
long as the link key: a responder that starts with an empty set starts with a new link key. E0 of zeroes and an
envelope that did not open are not remembered.

## Cell

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | version, 2 |
| 1 | 1 | kind: 1 data, 3 control, 4 link padding |
| 2 | 8 | circuit, the identifier on this link |
| 10 | 8 | counter |
| 18 | 494 | body |

Payload and cover have one kind. Kind 2 is not used and is refused.

The nonce of a layer comes from the direction (0 forward, 1 backward), the circuit and the counter:

| Suite | Nonce |
|---|---|
| c25519 | `u8(direction) \|\| u64be(circuit) \|\| u64be(counter) \|\| 0^7` |
| gost | `u64be(counter + direction·2^62) \|\| u64be(circuit)` |

A counter is below 2^62; a cell with a larger one does not open. Counter arithmetic below is modulo
2^62.

## Circuit setup

The client picks hops 0 to h - 1, the last one the exit, and a random 64-bit identifier link_i for the
link into each. One control cell then builds the whole circuit. A cell carries at most 4 hops on
c25519 and 3 on gost.

### Keys of a hop

The client makes a fresh pair (e_i, E_i) for each hop; O_i is the hop's onion key and id_i its identity
key.

```
th_i     = H(T("setup", 02, u8(i), u64be(link_i), O_i, E_i [, id_i]))
s_i      = Agree(e_i, O_i, th_i)  at the client,  Agree(o_i, E_i, th_i)  at the node
setup_i  = Derive(s_i, "setup", th_i)              the key of the setup layer
cell_i   = Derive(s_i, "cell", th_i)               the key of the data cells, both directions
tag_i    = Derive(s_i, "setup/replay", th_i, 16)   the node only
f_i, b_i = Derive(s_i, "counter/fwd" and "counter/bwd", th_i, 8), u64be, the top two bits cleared
```

The part id_i is there when nodes are authenticated and is left out, not sent empty, otherwise.

### Layer

A layer is `E_i || AEAD(setup_i, nonce, plain_i, associated data 02 03 u8(i))`, the nonce forward for
link_i and counter 0.

| Offset in plain_i | Size | Field |
|---|---|---|
| 0 | 1 | 1: there is a next hop; 0: this is the exit |
| 1 | 64 | address of the next hop: not empty, no zero byte inside, zeroes behind it to the end of the field; at the exit zeroes only |
| 65 | 8 | link_(i+1), any value; at the exit the counter of the first forward cell, f_0 + ... + f_(h-2), below 2^62 |
| 73 | the rest | the layer of the next hop; at the exit random bytes |

- The first 73 bytes have this one encoding. A node refuses a layer with any other, and a client builds
  none with a zero byte in an address.
- Layer i has 494 - i·(P + 89) bytes, so layer 0 fills the body.
- The client writes the cell with kind 3, circuit link_0 and counter 0. In a control cell the counter
  is the hop index.

### Node

On a control cell that arrives on link L with identifier c and counter i:

1. L already carries a circuit: drop the cell, keep the link.
2. i must be below 8 and layer i longer than P + 16 bytes.
3. Derive the keys from the first P bytes of the body and open the first 494 - i·(P + 89) bytes. A
   node that rotates its onion key tries the current one and the one before. The first 73 bytes must be
   in their one encoding ("Layer").
4. tag_i must be new for that onion key. Remember it as long as the key lives, whatever happens next.
5. c must not be in use at the node.
6. At the exit the circuit is up. Otherwise connect to the next address, make a link, and send the
   control cell: circuit link_(i+1), counter i + 1, body plain_i[73:] and random bytes up to 494.

A node with a roster connects only to its members, by KK, and compares the address with theirs byte
for byte. Any failure in steps 2 to 6 closes L without an answer. So do two limits of the node's own:
setups that come too fast from one address, checked before step 2, and no room for another tag in step 4
(ARCHITECTURE, "Node limits"). The client gets no confirmation of a setup: the first reply is one.

## Data cells

### Forward

The client numbers its data cells n = 0, 1, 2, ..., below 2^60. The counter on the link into hop i is
`v_i = n + f_0 + ... + f_(i-1)`, so v_0 = n.

```
frame   = u16be(length, 0x8000 added for cover) || payload || random bytes, 494 - 16·h bytes in all
body_h  = frame
body_i  = AEAD(cell_i, nonce(forward, link_i, v_i), body_(i+1), associated data 02 01 u64be(v_i) u8(i))
```

for i from h - 1 down to 0. The client sends circuit link_0, counter n, body_0. A payload has at most
492 - 16·h bytes; a cover cell has none.

| Hop | Does |
|---|---|
| i < h - 1 | opens the first 494 - 16·i bytes of the body with the circuit and the counter v of the header; sends circuit link_(i+1), counter v + f_i, the opened bytes and 16·(i + 1) random ones |
| h - 1 | opens its layer and reads the frame |

Bytes behind a layer are filler: no key covers them, and a node drops them.

### Backward

The exit answers every data cell it takes with one cell, cover with cover, and numbers them
r = 0, 1, 2, ....

```
w_(h-1)  = r + b_(h-1),   w_i = w_(i+1) + b_i          the counter on the link into hop i
layer_(h-1) = AEAD(cell_(h-1), nonce(backward, link_(h-1), w_(h-1)), frame, 02 01 u64be(w_(h-1)) u8(h-1))
layer_i     = AEAD(cell_i, nonce(backward, link_i, w_i), layer_(i+1), 02 01 u64be(w_i) u8(i))
```

- The frame has the form and the length of a forward one. A payload that does not fit goes as cover.
- Hop i takes the first 494 - 16·(i + 1) bytes of the body that came, adds its layer, fills the body
  to 494 with random bytes and sends circuit link_i, counter w_i.
- The client opens layers 0 to h - 1, the counter for hop i + 1 being w_i - b_i; what is left after hop
  h - 1 is r.

### Order and refusals

Counters on a link follow one after another, separately each way. Whoever takes the first one as it
comes takes every next one plus one. Two sides know the first: the exit forward, from its setup layer,
and the client backward, r = 0.

| Where | What | Outcome |
|---|---|---|
| node, forward | another version or kind; an unknown circuit, or one of another link | dropped |
| node, forward | the layer does not open; at the exit a length past the frame, or cover with a length | dropped, the expected counter stays |
| node, forward | the layer opens and the counter is not the next | the circuit closes |
| node, backward | another version, a kind other than data, a counter that is not the next | the circuit closes; the node cannot check more |
| node | no room in a queue, a failed write | the circuit closes |
| node and client | a cell past the limit of the hop key in its direction: 2^60 on c25519, 2^27 on gost; cover and cells whose layer did not open count as well | the circuit closes |
| client | another version, kind or circuit; a layer that does not open; r not the next; r not below the number of cells sent | the circuit closes |

A circuit closes by closing its links; there is no message for it. A node that loses either link closes
the other.

### Limits of a node

The numbers are the node's own and are not sent; here are the defaults (ARCHITECTURE, "Node limits").

| What | Default | Outcome |
|---|---|---|
| no circuit on a link by a deadline after its handshake | 10 s | the link closes |
| no circuit on a link within its first frames; every frame counts, link padding and dropped cells too, and the setup is one of them | 8 | the link closes |
| frames of one link, one way, above a rate: twice one per sending period of the node, after a burst; no rate at a node without a period | 10.5 per second at a period of 190 ms, burst 162 | a frame over the rate waits, the link is not read meanwhile, no frame is lost and the reading node closes nothing for the rate |
| a circuit without a cell either way; link padding does not count | 5 min | the circuit closes |
| age of a circuit | 24 h | the circuit closes |

So a side that dials sends the setup as its first frame, and then on average no more than one cell per
period of the node: faster ones fill its queues, which closes the circuit. A sender whose frames wait
sees only that its writes block. If it has a write deadline of its own, as a node and the client do, a write
blocked past it fails and the sender closes the circuit: a neighbour whose period is shorter than half of
the reader's loses circuits this way (ARCHITECTURE, "Node limits").

## Mailbox

An exit that is a mailbox reads the payload of a data cell as a request and answers with a reply.

Whoever holds the fetch capability F, 16 random bytes, takes records from a queue; whoever knows its
identifier `Q = H(T("mailbox/queue", F))[0:16]` puts records into it.

| Request, 427 bytes | Size | Field |
|---|---|---|
| 0 | 1 | version, 1 |
| 1 | 2 | tag, u16be: the number of the request on its circuit modulo 2^16 |
| 3 | 16 | F of the queue to fetch from; zeroes: no fetch |
| 19 | 16 | Q of the queue to put into; zeroes: no put |
| 35 | 392 | record; zeroes without a put |

| Reply, 396 bytes | Size | Field |
|---|---|---|
| 0 | 1 | version, 1 |
| 1 | 2 | tag of the request; 0 when the request is shorter than 3 bytes |
| 3 | 1 | status |
| 4 | 392 | record or zeroes |

| Status | Meaning |
|---|---|
| 0x80 | the request was refused as a whole; no other bit is set |
| bits 0 and 1 | 0 no put asked, 1 stored, 2 no room for the record, 3 no room for a new queue |
| 0x04 | the record is the head of the queue, and the mailbox has forgotten it |
| 0x78 | zero |

The mailbox:

- refuses a request of another length or version;
- binds a circuit to the queue of its first fetch and to the queue of its first put, and refuses a
  request that names another one in either field;
- does the put first and then the fetch, in order of arrival within a queue; a fetch makes no queue;
- forgets a record after its lifetime, by default 5 minutes. A fetched record is gone even if the reply
  is lost.

The client matches a reply to its oldest request without one. It refuses a reply of another length or
version; a status with a bit of 0x78, or 0x80 with any other bit; a record that is not zeroes without
0x04; another tag; 0x80; a put outcome other than what the request asked for (0 with a put, 1 to 3
without); 0x04 without a fetch. After a refused reply the outcome of the put is unknown and the circuit
stays. When the length, the version, the status bits and the empty record are in order and the reply is
refused for the rest, a record under 0x04 still goes to the session: the mailbox has already forgotten
it, and the session checks it by itself.

## End-to-end records

Two handshakes lead to the same key tree and the same data records. The cards say which one a pair
runs: the hybrid one with ML-KEM-1024, the default on c25519, or the classical one, on gost and on c25519
with the KEM of the client off.

### Card

What two people exchange before they talk, by means outside this protocol:

```
01 | u8 suite | u8 n | address of the mailbox, n bytes | Q, 16 bytes | static key, P bytes        no KEM
02 | u8 suite | 01 | u8 n | address of the mailbox, n bytes | Q, 16 bytes | static key, P bytes   ML-KEM-1024, c25519 only
```

As text: `<suite>:<base64 with padding>`. Only this one spelling is taken: no bytes after the key, the
address in its form (see "First message"), Q not all zeroes, the suite in the prefix and in the card the
same. A static key the suite refuses is refused with its card.

Both cards of a pair have one version. A contact with another one is refused: nobody falls back to the
classical handshake.

Both cards of a pair name one mailbox, by the same address: a client puts into the queue of its contact at
the exit of its own circuit. A contact with another address is refused.

The side whose static key is smaller, byte by byte, is the initiator. Equal keys or equal queues are
refused.

### Record

Every record has 392 bytes; the mailbox sees the first byte, in a data record the number,
in a handshake record E and, in the hybrid one, the number of the part.

| Record | Bytes |
|---|---|
| kk1, classical | `01 \|\| E_I \|\| c1` |
| kk2, classical | `02 \|\| E_R \|\| c2` |
| part i of a hybrid kk1 or kk2, i from 0 to 4 | `u8 kind \|\| E \|\| u8(i) \|\| 342 bytes of the message \|\| tag, 16 bytes`; kind 01 or 02, E is E_I or E_R |
| data | `03 \|\| u32be(n) \|\| AEAD(mk_n, 0^nonce, inner, associated data 03 u32be(n))` |

### Classical handshake

KK of Noise over the derivation of this document and not that of the link. MixHash(d) is
`h = H(T("noise/hash", h, d))`.

| Step | Computation |
|---|---|
| start | `h = H(T("noise/e2e/kk", 03, card of the initiator, card of the responder))`; MixHash(S_I); MixHash(S_R) |
| kk1 | MixHash(01); MixHash(E_I); es, ss; c1 = Seal |
| kk2 | MixHash(02); MixHash(E_R); ee, se; c2 = Seal |
| a DH token | `th = H(T("noise/dh", h, u8(token)))`; `s = Agree(own, theirs, th)`; the first time ck = s, later `ck = Mix(ck, s, th)`. Tokens: ee 3, es 4, se 5, ss 6 |
| Seal | `k = Derive(ck, "noise/key", H(T("noise/key", h)))`; `c = AEAD(k, 0^nonce, 0^(375 - P), associated data h)`; MixHash(c) |
| Split | `th = H(T("noise/split", h))`; `i2r = Derive(ck, "noise/split/i2r", th)`, `r2i = Derive(ck, "noise/split/r2i", th)`; SID = h |

The first byte of the prologue is the version of the session: 03 is the key tree and the renewal of the keys
below. A side of another version fails at kk1.

### Hybrid handshake

KKhfs exactly as in the link ("Handshake" there: the tokens, Enc, the KEM, Split), with other inputs:

```
name      = Noise_KKhfs_25519+MLKEM1024_JimichiXChaChaPoly_SHA256
prologue  = T("e2e/kkhfs", 03, card of the initiator, card of the responder)     the transcript, not its hash
payload   = 0^110 in both messages

m1 = E_I || Enc(ek) || Enc(0^110)        32 + 1584 + 126 = 1742 bytes
m2 = E_R || Enc(ct) || Enc(0^110)        1742 bytes
SID = h after the second message;  i2r, r2i = Split
```

The static keys are those of the cards. There is no header. A message goes as five records, one per part:

```
fk      = Agree(own static, static of the peer, H(T("e2e/part/key", 03, card of the initiator, card of the responder)))
part_i  = u8 kind || E || u8(i) || m[32 + 342·i : 374 + 342·i]          376 bytes
kk1     = part_i || Derive(fk, "e2e/part/tag", H(T("e2e/part", part_i)), 16)
kk2     = part_i || Derive(fk, "e2e/part/tag", H(T("e2e/part", E_I, part_i)), 16)
```

E in every part is the first 32 bytes of its message. The tag lets a receiver put together parts of its
contact only; what a message holds is protected by the handshake.

A receiver keeps one assembly. For a record of kind 01 at a responder or 02 at an initiator the first row
that fits decides:

| Condition | Outcome |
|---|---|
| i above 4 | refused |
| E is that of the message the session came from | byte for byte one of its five records: a copy; else refused |
| an initiator that waits for no kk2 | refused |
| kk1 with an E_I among the last 64 that opened | refused, a replay |
| the assembly has part i under this E | the same record: a copy; else refused |
| the tag does not verify | refused, the assembly stays |
| E is not that of the assembly | a new assembly that starts with this part |
| fewer than five parts | waits for the others |
| five parts | the assembly is emptied and the message read as a whole |

### Key tree

Each direction d (1 from the initiator, 2 from the responder) numbers its records n = 0, 1, 2, ... and
has a binary tree of keys of depth 32. Node (l, first) covers the numbers first to first + 2^l - 1. The
root, node (32, 0), is i2r or r2i; leaf n is node (0, n).

```
th                             = H(T("e2e/tree", SID, u8(d), u8(l), u32be(first)))    l from 32 down to 1
node (l - 1, first)            = Derive(node (l, first), "e2e/tree/left", th)
node (l - 1, first + 2^(l-1))  = Derive(node (l, first), "e2e/tree/right", th)
mk_n                           = Derive(leaf n, "e2e/step/key", H(T("e2e/step", SID, u8(d), u32be(n))))

inner  = u8 flags || u16be(length) || body || zeroes, 371 bytes
```

- So a receiver finds the key of any number from the one it expects next, whatever was lost in between.
- For forward secrecy a side erases, once record n is sealed or opened, every node that covers n or a
  number below it, and keeps the right nodes beside the path: one node of level l for each bit l set in
  2^32 - (n + 1).

| Flags | Record |
|---|---|
| 0 | a message, 0 to 368 bytes |
| 1 | a dummy, length 0 |
| 3 | a dummy that asks for a record; only from a responder not yet confirmed |
| 5 | a dummy with a part of a renewal of the keys, length 6 to 368 |

Numbers end at 2^32 - 2; after that the initiator starts a new handshake. No number is used twice.

### Renewal of the keys

Inside a session the initiator runs the same handshake with the responder again once every P, and the keys of
both directions change. P is 10 s to 10 min, 60 s by default. SID here is that of the present keys, t the
number of the attempt, u32, the first one 1, each next one of the session larger.

Without a KEM, by the table of "Classical handshake", with three differences: another start, no MixHash(01)
and MixHash(02), an empty payload:

```
h = H(T("noise/e2e/kk/renew", 03, card of the initiator, card of the responder, SID, u32be(t)))
A = E_I || Seal(empty)        48 bytes on c25519, 80 on gost
B = E_R || Seal(empty)        as many
```

With a KEM, by "Hybrid handshake", with another prologue and an empty payload, without the tags and the
records of that section:

```
prologue = T("e2e/kkhfs/renew", 03, card of the initiator, card of the responder, SID, u32be(t))
A = E_I || Enc(ek) || Enc(empty)        32 + 1584 + 16 = 1632 bytes
B = E_R || Enc(ct) || Enc(empty)        1632 bytes
```

A pair whose cards have a KEM renews with it only, a pair without one without it only.

Split gives the new i2r and r2i, and h the new SID. The trees are the same under the new SID, and the numbers of
the records go on: from each new tree the nodes that cover a number below the next one of its direction are
erased at once.

A message M goes in parts inside dummies with flags 5, the body of each being

```
u32be(t) || u8(i) || M[363·i : 363·(i + 1)]        i from 0; the last part is shorter, the others are 363 exactly
```

- The parts go round, each in a new record under a number of its own. Every part once is a pass: in it a part
  goes before a waiting message, but in turn with the messages. A pass begins no sooner than 10 s after the last
  one began; between passes a part goes in the place of a dummy that would have gone anyway.
- A receiver puts together the parts of one attempt; a part of another attempt starts the assembly over. A part
  is dropped, and its record stays a dummy taken, if i is past the last one, the length is wrong, the part is
  there already, at a responder t is not above the last attempt it is done with, at an initiator t is not that
  of its present attempt or it waits for no B.

| Side | State | Event | Next |
|---|---|---|---|
| initiator | at rest | P passed since the session was made or a renewal ended, and a record of the responder with flags other than 3 has opened | writes A under a new E_I, puts the parts |
| initiator | waits for B | the first part of B | puts no more parts of A |
| initiator | waits for B | B is whole and opened | sends under the new keys; receives under the old and the new ones; owes a record |
| initiator | waits for B | B did not open | E_I and the seed are erased, a new attempt with t + 1 no sooner than 10 s later |
| initiator | sends under the new keys | a record under the new ones opened | the old keys are erased, at rest |
| responder | any but stale | A is whole, 10 s have passed since it read one | reads it; if it opened, an earlier answer and its keys are erased, t is done with, the new keys are built, puts the parts of B; sends under the old keys, receives under the old and the new ones |
| responder | answered | a record under the new keys opened | the old keys of both directions are erased, no more parts of B; owes a record |

- A record is tried under the old keys first, then under the new ones. To owe a record is to put one, a dummy
  if there is no message, also by a client that does not put in every request.
- Every key is erased P + 15 min after its material was made: at the initiator from the writing of A, for the
  first keys from the writing of kk1, at the responder from the reading of A or kk1. The wall clock and the
  running time of the host count, whichever comes first. A session ends with the oldest key it still holds, and
  the initiator starts a new handshake. A side whose P is 0 starts no renewal and erases no key for its age, but
  answers an A.
- Going stale cancels no renewal: a responder keeps the parts and the keys it has, but until a record opens it
  reads no A and puts no part.

### States

| Side | State | Event | Next |
|---|---|---|---|
| initiator | handshaking | puts kk1 until it is stored, all five parts of a hybrid one | waits for kk2 for 60 s, then a new kk1 with a fresh E_I |
| initiator | handshaking | 7.5 min since it wrote kk1, stored or not | a new kk1 with a fresh E_I; the old key pair and the KEM seed are erased |
| initiator | handshaking | the five parts of a hybrid kk2 are there, and the message does not open | a new kk1 at once: the KEM key serves one attempt |
| initiator | handshaking | kk2 opened | established: puts a data record at once, a dummy if there is no message |
| responder | none, unconfirmed, stale or with keys older than P + 7.5 min | a new kk1 opened | established, not confirmed: puts kk2 until it is stored or a data record came; may send dummies, each with flags 3 |
| responder | not confirmed | a data record opened | confirmed: may send messages |
| responder | confirmed, the keys younger | a new kk1 opened | refuses it and keeps the session, but sends dummies only until a data record opens: the initiator may hold the session no more. At most 3 times per session, the parts below included |
| both | established or confirmed | no data record of the peer opened for 90 s of answered fetches; a part of a handshake does not count | stale: seals nothing |
| initiator | stale, or out of numbers | | handshaking with a new kk1 |
| both | any with a session | the keys are P + 15 min old ("Renewal of the keys") | no session, the keys erased; the initiator is handshaking with a new kk1 |
| both | stale | a record opened | as before it went stale |

### Putting records

A request carries one record at most, and its reply tells what became of the put. A refused reply, or
the end of the circuit before the reply, leaves the outcome unknown. What the peer relies on:

| Record | Is put |
|---|---|
| kk1, kk2 | before any other record, with the same bytes until stored, on the next circuits too; kk2 no longer once a data record of the initiator opened. The five parts of a hybrid message go in turn, one per request |
| the first data record of the initiator, a message or a dummy | with the same bytes until stored |
| a data record the mailbox had no room for | the message is sealed again under a new number; while the mailbox goes on refusing, one record is put with the same bytes until it is stored |
| a data record of unknown outcome | by a client that puts a record in every request: the message is sealed again under a new number. By one that does not: with the same bytes until stored, at most 30 s from the last sealed record |

- A part leaves the turn when it is stored. The message is stored when all five were within 60 s, the wait
  for kk2; a part stored earlier than that goes again, as the mailbox may forget it before the rest arrive.
- Five parts each way take time: with a hybrid handshake the wait for kk2 is at least 40 request periods of
  the slower side, so with the 60 s above the period is 1.5 s at most.
- 7.5 min is the lifetime of a record at the mailbox, 30 s until the mailbox has swept it out and two waits
  for kk2: a kk1 that found the queue full can still be stored and answered. It is counted by the wall clock
  and by the running time of the host, whichever comes first, so that the key pair does not outlive a host
  that sleeps.
- Records put again with the same bytes go one at a time in the order of their numbers: the peer refuses a
  number below one it has taken.
- A silent circuit is one whose requests get no reply for 10 s. The mailbox may have handed the record out
  while its reply was lost; the peer then refuses every copy by its number, opens nothing and goes
  stale. So no data record is put with the same bytes after such a circuit. If data records were waiting
  for their outcome, the next circuit starts with a new record in their place, a dummy when there is no
  message, and that one is put until stored; if none was, nothing is sealed for the end of the circuit. A
  client that puts a record in every request drops the old bytes after any end of a circuit, and its next
  record is put until stored only if one was being put that way before.
- For the same reason a client that does not put a record in every request ends the copies of data records
  30 s after its last sealed record. This bounds "until stored" in the table for every data record, the first
  one and the refused one included. As many new records take the place of those put as copies, dummies when
  messages are short: fewer would tell the mailbox which of them were dummies. A client that puts a record in
  every request has no such limit: its copies go until stored or until the circuit ends.
- A client that does not put in every request shows an observer each new seal. It repeats bytes for that
  reason: a mailbox that spoils a reply and a node that closes a circuit could otherwise pick the moment of
  a seal.
- A side with nothing to say puts a dummy at least every 30 s, or the peer goes stale.
- The peer drops a copy by its number. A message sealed again can arrive twice.
- A responder whose puts got no reply for 90 s, a sleep of the host included, sends dummies only for the next 32
  replies: the kk1 of an initiator that went stale meanwhile may wait in its queue. A refused kk1 and data
  records that open do not end this wait. A message without a 01 when those 90 s are over is sealed again after
  the wait, not put as a copy: a client that does not put a record in every request puts no copy from then until
  its next record is due by the 30 s above. All this holds whether the session was confirmed by then, was not yet
  or had gone stale: an old data record may confirm or revive it before the kk1 comes. A stale responder puts no
  copy until one does.
- A confirmed responder that sends dummies only after a refused kk1, or after a part of one (below), puts no
  copy either, if it does not put a record in every request. The copies go on if the wait ends before its next
  record is due by the 30 s above; if not, the message is sealed again after the wait. The session may go stale
  meanwhile, and the wait does not end with that. A client that puts a record in every request goes on with the
  one record it was putting until stored.
- 32 replies cover the kk1, or its next part, only while they take longer than a period of the initiator and two
  round trips.
- A confirmed responder that took a part of a hybrid kk1, with the rest still to come, sends dummies only for
  the next 32 replies. Each further part of the same kk1 starts them over, and a data record that opens ends
  the wait: the initiator puts no data record behind its kk1. A stale responder with a part of a kk1 puts no
  copy until a data record opens or a new session comes, if it does not put a record in every request.
- The period of requests is 3 s at most: with a longer one a silent circuit makes the peer stale.

### Refusals

None of these changes the session, but for a whole hybrid kk2 that does not open ("States"). The peer is
told nothing.

| Record | Refused |
|---|---|
| any | a length other than 392; a first byte other than 1, 2 or 3; kk1 at an initiator, kk2 at a responder; a data record without a session |
| part of a hybrid kk1 or kk2 | by the table in "Hybrid handshake" |
| kk1, whole | the bytes of the accepted one, as a copy; an E_I among those of the last 64 that opened, as a replay; a bad key; an ek that fails the modulus check of FIPS 203, 7.2; a tag; a payload that is not zeroes |
| kk2, whole | after the session is up; a bad key; a tag; a payload that is not zeroes. A classical initiator goes on waiting for the genuine one, a hybrid one starts over |
| data | a number below the next expected: a copy or a late one, the keys are gone; the number 2^32 - 1; a tag |
| inner | flags other than 0, 1, 3 and 5; 3 from the initiator; a length above 368; a dummy with a length, but for flags 5; flags 5 with a length below 6; bytes after the body that are not zeroes |

A record with a number above the expected one is taken, however far it is. Go down the tree on a copy and
keep the result only if the record opens: a forged number must change nothing. The numbers in between are
lost.

## Test vectors

The messages come from separate implementations in Python and not from the code under test, the
primitives from published sets and the examples of their standards. The exception is
XChaCha20-Poly1305: one case is the example of its draft, the other 70 come from a separate
implementation in Python, and no published set is run.

| File | What it holds |
|---|---|
| [link/testdata/link.json](../../link/testdata/link.json) | the three modes of the three links: keys, both prologues, the header, M1, both messages, h, the Split keys, two frames each way |
| [noise/testdata/oneway.json](../../noise/testdata/oneway.json) | the pattern N on both suites, with h and k after the agreement |
| [noise/testdata/hybrid.json](../../noise/testdata/hybrid.json) | the hybrid patterns step by step, with the ML-KEM values the link vectors use |
| [wire/testdata/chain.json](../../wire/testdata/chain.json) | three circuits, the longest of each suite among them: the keys of every hop, the setup cell on every link, data and cover cells both ways on every link |
| [e2e/vectors_test.go](../../e2e/vectors_test.go) | the card, the handshake and the first records with every value in between; the records as hashes |
| [e2e/hybrid_vectors_test.go](../../e2e/hybrid_vectors_test.go) | the cards with a KEM, the hybrid handshake, fk, the tags and the first data records; the ten parts as hashes |
| [e2e/renew_test.go](../../e2e/renew_test.go) | the renewal of the keys on both suites and with the KEM: the parts under a fixed SID and fixed trees, the new SID, the Split keys, record keys and records under them; the records as hashes |
| [e2e/tree_test.go](../../e2e/tree_test.go) | record keys of a tree from a fixed root and SID, the last number among them |
| [mailbox/codec_test.go](../../mailbox/codec_test.go) | queue identifiers and the layout of requests and replies |
| [crypto/c25519/testdata](../../crypto/c25519/testdata) | Wycheproof for X25519, Ed25519 and ML-KEM-1024; XChaCha20-Poly1305: the example of its draft and cases of a separate Python implementation, among them ones that must not open |
| [crypto/providertest](../../crypto/providertest) | Agree, Mix and Derive on both suites; public keys that must be refused (points.go) |

An implementation that reproduces link.json and chain.json talks to the nodes; with the values of
vectors_test.go, hybrid_vectors_test.go and renew_test.go it talks to a client.
