# CryptoProvider

English | [Русский](../ru/CRYPTO.md)

Status: both suites are implemented and pass providertest. c25519 is the default, so results are
comparable with international work. GOST is the second suite and is compared with it on cost. The
suite is chosen with -suite on the node, the client and the testbed; a node publishes its suite
next to its key, and a client on another suite refuses to start.

## Operations

| Operation | GOST (crypto/gost) | Default suite (crypto/c25519) |
|---|---|---|
| Ephemeral pair | GOST R 34.10-2012, 256 bit, paramSetA (TC26) | X25519 |
| Key agreement | VKO_GOSTR3410_2012_256 (R 50.1.113-2016; RFC 7836, 4.3.1), UKM from the transcript hash, then the KDF; in the link handshake UKM=1, without this KDF | X25519, then HKDF-SHA-256 with the transcript hash; in the link handshake raw X25519, without this HKDF |
| KEM | none, ErrNoKEM | ML-KEM-1024 (FIPS 203) |
| KDF | KDF_GOSTR3411_2012_256 (R 50.1.113-2016; RFC 7836, 4.5) | HKDF-SHA-256 (RFC 5869) |
| AEAD | Kuznyechik-MGM (R 1323565.1.026-2019), 16-byte nonce, 16-byte tag | XChaCha20-Poly1305, 24-byte nonce, 16-byte tag |
| Signature | GOST R 34.10-2012, 256 bit | Ed25519 |
| Hash | Streebog-256 | SHA-256 |
| Pair from a secret | KDF_GOSTR3411_2012_256 with the candidate number in the seed, rejection sampling of the scalar in [1, q-1] | HKDF-SHA-256 (the DeriveKey formula), scalar clamping of RFC 7748 |
| Key from a password | PBKDF2 (R 50.1.111-2016; RFC 8018) with HMAC_GOSTR3411_2012_512 | Argon2id (RFC 9106), t = 3, 64 MiB, p = 4 |

Different nonce sizes and overheads are visible through the interface: wire hardcodes no sizes.

The ephemeral pair, the key agreement, the signature and the public half of a pair from a secret rest on
one 256-bit elliptic curve per suite; the KDF, the AEAD, the hash, the key from a password and the KEM do
not. Only c25519 has a KEM, and only the handshakes of the link and of the end-to-end layer use it, so as
a whole neither suite is post-quantum. What fails with the curve at each layer and what is planned:
THREAT_MODEL, "What rests on the elliptic curves".

## Interface

```go
type Suite uint8

type HandshakeInfo struct {
	DHName, CipherName, HashName string
	PublicKeySize, DHSize int
	HashSize, KeySize int
	NonceSize, TagSize int
}

type KEMInfo struct {
	Name string
	PrivateKeySize, PublicKeySize int
	CiphertextSize, SecretSize int
}

func (k KEMInfo) Valid() bool

type CryptoProvider interface {
	Suite() Suite
	HandshakeInfo() HandshakeInfo
	NoiseDH(priv *secmem.Buffer, peerPub []byte) (*secmem.Buffer, error)
	NoiseKDF2(ck, input *secmem.Buffer) (first, second *secmem.Buffer, err error)

	KEMInfo() KEMInfo
	GenerateKEM() (priv *secmem.Buffer, pub []byte, err error)
	Encapsulate(peerPub []byte) (secret *secmem.Buffer, ciphertext []byte, err error)
	Decapsulate(priv *secmem.Buffer, ciphertext []byte) (*secmem.Buffer, error)

	GenerateEphemeral() (priv *secmem.Buffer, pub []byte, err error)
	Agree(priv *secmem.Buffer, peerPub []byte, ctx Context) (*secmem.Buffer, error)
	MixKey(chain, secret *secmem.Buffer, ctx Context) (*secmem.Buffer, error)
	DeriveKey(secret *secmem.Buffer, purpose string, ctx Context, size int) (*secmem.Buffer, error)
	KeySize() int

	DerivePair(secret *secmem.Buffer, ctx Context) (priv *secmem.Buffer, pub []byte, err error)
	PasswordKey(password *secmem.Buffer, ctx Context) (*secmem.Buffer, error)

	NewAEAD(key *secmem.Buffer) (AEAD, error)

	GenerateSigning() (priv *secmem.Buffer, pub []byte, err error)
	Sign(priv *secmem.Buffer, msg []byte) ([]byte, error)
	Verify(pub, msg, sig []byte) bool

	Hash(data ...[]byte) []byte
}

type AEAD interface {
	NonceSize() int
	Overhead() int
	// Seal and Open append to dst and use its memory when the capacity is enough.
	Seal(dst, nonce, plaintext, ad []byte) []byte
	Open(dst, nonce, ciphertext, ad []byte) ([]byte, error)
	// Destroy clears the AEAD's own key copies unless zeroing is off at the time of the call.
	Destroy()
}

const ContextSize = 32

type Context struct{ /* the suite and the transcript hash */ }

func NewContext(p CryptoProvider, exchange string, parts ...[]byte) (Context, error)
func (c Context) Sum() []byte
func (c Context) Suite() Suite
func (c Context) Valid() bool

func TranscriptBytes(s Suite, exchange string, parts ...[]byte) ([]byte, error)
func Label(s Suite, purpose string) ([]byte, error)
func DeriveLabel(s Suite, purpose string) ([]byte, error)

const PasswordMax = 256

func ValidPassword(p []byte) bool

var (
	ErrBadKeySize, ErrOpen, ErrBadPublicKey error
	ErrBadLabel, ErrBadContext             error
	ErrNoScalar                            error // DerivePair on GOST: all 128 candidates out of range
	ErrBadPassword                         error
	ErrNoKEM                               error // the suite has no KEM
	ErrBadCiphertext                       error // the length of a KEM ciphertext
)
```

Decisions taken:
- Secrets cross the interface only as *secmem.Buffer. Public keys and signatures are []byte: they
  are not secret, and a type per suite would complicate wire.
- Agree, MixKey and DeriveKey take a Context: the hash of the exchange transcript, 32 bytes. It
  binds every secret and every key to the public keys of both sides, the parameters of the
  exchange, the suite and the scheme version. The provider refuses the zero Context and a context
  of another suite. These contextual operations require a transcript; NoiseDH and NoiseKDF2
  implement the separate production profile below. The layout and the formulas
  are under "Key derivation". The KEM operations take no Context and return a raw secret (section
  "KEM").
- The provider builds the KDF label from the scheme version, the suite and the purpose. A caller
  passes the purpose only and cannot supply a label string of its own.
- MixKey chains a second agreement onto the first: the result depends on both secrets and stays
  KeySize long.
- Every operation that reads or makes a *secmem.Buffer, Seal and Open aside, runs inside
  secmem.Secret (section "Memory"), and the provider does so itself rather than its caller. Before
  Secret it may only check nil, lengths and the context, build the label and allocate memory for the
  result; the bytes of a secret and library calls with it stay inside. A public key, a KEM ciphertext
  and a signature go into memory allocated before Secret: they are public and live on after the call,
  so the runtime need not track and erase them.
- KeySize reports the AEAD key length so that wire never hardcodes 32 bytes.
- DeriveKey in both suites takes a secret of exactly KeySize bytes and a size from 1 to KeySize;
  a key shorter than KeySize is the prefix of the full one. wire takes 16 bytes for the control
  cell replay tag and 8 bytes for each counter offset.
- An AEAD is safe for concurrent use: a node peels and wraps layers under one key from different
  goroutines. gogost's MGM keeps per-call state, so the GOST suite serialises calls with a lock.
  providertest checks this with concurrent Seal and Open.
- Seal and Open append to dst and return its own memory when the capacity is enough. The caller then
  knows where the output lies and can wipe it; a change of key relies on this and refuses an output
  that lies elsewhere with ErrRekey. providertest checks both calls with an exact capacity.
- Nonces are assigned by the caller: the provider neither stores nor counts them. link numbers the
  frames of one direction of a link from zero and puts the number in the last 8 bytes of the
  nonce, the rest zero. wire builds the nonce of a cell layer from the direction, the circuit id
  and the counter. The cell format rules out a nonce repeating under one key. In a 16-byte nonce
  the top bit is always zero, as MGM requires: wire puts the counter with the direction first and
  the random circuit id last, and link leaves the leading bytes zero.
- The messages under one key are counted by the caller as well; MessageLimit gives the limit of a
  suite (section "Message limit of a key").
- GenerateSigning issues the long-term pair for node authentication, separate from the ephemeral
  one.
- crypto/rand is the only standard-library crypto package used outside crypto/: randomness for
  identifiers, serial numbers, padding and the node delay draws. It is not counted as a primitive.
- Hash leaves no copy of its input behind: after the call neither the heap nor the stack the
  provider worked on holds it, under every keymem policy. A transcript can carry a secret part (F
  in QueueID), and NewContext does not know which part it is, so this holds for every call rather
  than for a method of its own. How each suite does it is in "Libraries", what stays outside in
  "Known gaps". providertest searches the memory of the whole process for the input after calls
  from stacks of different depth; a control checks that the same search finds what the bare hash of
  the library leaves.
- DerivePair gives an agreement pair of the same shape as GenerateEphemeral, but as a function of
  a secret of exactly KeySize bytes and a Context: one secret and ctx give one pair, others an
  independent one. It is a provider method rather than caller code: each suite samples its scalar
  its own way, the private key never appears outside the provider as a plain slice, and the label
  `pair/1` is built by the provider, as for Agree and MixKey. A caller passes no purpose and
  separates pairs through the Context (the exchange name and the parts). The pair serves
  agreement only and is never passed to Sign (section "Signatures").
- In the GOST suite a candidate is the output of KDF_GOSTR3411_2012_256 with the number i from 0
  to 127 at the end of the seed, with bit 255 cleared; the first one with 0 < k < q is taken.
  q = 2^254 + δ, δ about 2^124, so a candidate is taken with probability slightly above 1/2: 2
  candidates on average, more than 8 with probability about 2^-8, and all 128 are refused with
  probability below 2^-128. DerivePair then returns ErrNoScalar, the buffer released and no pair;
  secmem memory errors are returned as they are. The bound of 128 equals the security level and
  fits the byte of the number.
- The candidate number goes into the seed rather than KDF_TREE_GOSTR3411_2012_256 (RFC 7836,
  4.5): gogost has no KDF_TREE, and a loop of our own over HMAC would be an implementation of a
  KDF of our own. A number in the seed of KDF_GOSTR3411_2012_256 is what the TC26
  recommendations do themselves: TLSTREE (RFC 9189) and ESPTREE (RFC 9227) put the key number in
  the seed. Each candidate is one library KDF call, the same one DeriveKey makes.
- Rejection sampling rather than extra bits (FIPS 186-5, A.2.1: k = (c mod (q-1)) + 1 from 512
  bits). Extra bits give a negligible bias and a constant number of calls, but the division on
  math/big leaves the quotient and working words, equivalent to the key, on the heap with no way
  to wipe them, and needs two KDF blocks. Rejection sampling only compares, the number made from
  a candidate is wiped, and the range check is shared with the ephemeral pair. It is the testing
  candidates technique (FIPS 186-5, A.2.2; SP 800-56A rev. 3, 5.6.1.2.2) with a candidate of
  bitlen(q) = 255 bits: the scalar taken is uniform on [1, q-1], with no bias. The ephemeral pair
  takes 256-bit candidates from crypto/rand: the same distribution with twice as many candidates.
- PasswordKey stretches a password into a key of KeySize bytes. The suite fixes the cost under the
  purpose `password/1`, and a caller has no cost parameter, so there is no cheap way to the same
  key. Another cost is the purpose `password/2`; the scheme version stays as it is.
- A password is 1 to PasswordMax = 256 bytes, taken as typed, without normalisation; 0x00, \r and
  \n are refused (ValidPassword), so that the command line, the admin port and the provider read
  one string. Otherwise ErrBadPassword. The call leaves the password buffer as it is.
- The salt of PasswordKey is the transcript hash of ctx, and the provider does not see the parts
  of a context, so it cannot check them. The caller puts a fresh random part of at least 16 bytes
  (RFC 9106, 3.1; SP 800-132, 5.1) into the context of every container and keeps it with the
  container. The client container has one salt of 32 bytes from crypto/rand per file, shared by
  its two volumes: Open stretches one password once and tries both regions (section
  "Container"). A fixed context would give every container of a suite one salt, and one
  computation per guessed password would test it against all of them.
- The stretch runs inside secmem.Secret (section "Memory"), and the output buffer is made before
  it: the stack and registers of the stretch are erased on return, its heap when the collector
  frees it.
- Destroy clears the key copies the AEAD itself holds unless zeroing is off at the time of
  Destroy, not of NewAEAD; the caller's key buffer stays as it is, and a second Destroy is safe.
  c25519 clears the key copy in the x/crypto struct, GOST the Kuznyechik round keys (section
  "Libraries"). providertest checks a double Destroy and that a new AEAD from the same buffer seals
  the same after Destroy.
- The strength of a password, the rate of attempts and reading a password without a string copy
  are the caller's. Under zeroing PasswordKey ends with a forced collection (section "Known
  gaps"), a pause of the whole process, so the caller opens the container before the link and the
  fixed schedule of cells start, and the pause does not show in the timing of cells.
- The GOST suite stretches with PBKDF2 and HMAC_GOSTR3411_2012_512 rather than Argon2id: Argon2id
  has BLAKE2b inside, the GOST suite consists of GOST algorithms only, and the TC26
  recommendations have no memory-hard function. The iteration count c = 2600 was chosen by a
  one-off measurement on the testbed host for 0.8-1.25 of the Argon2id core-seconds per guess
  (user + sys from getrusage) in the c25519 suite; the block 5 series (28e5ca4) measured 0.57
  (0.080 core-seconds against 0.141 in a Linux container on the testbed host, EXPERIMENT,
  block 5), outside that band; recalibration is tracked in
  [#229](https://github.com/jimichi-org/jimichi/issues/229). Outside that container the ratio was
  not measured: the same code outside a container and an optimised Streebog on an ordinary processor
  compute a guess faster, and GPUs and dedicated hardware, where PBKDF2 needs no memory, faster
  still. For an adversary a guess against the GOST suite therefore costs less than against
  Argon2id, by a factor that has not been measured outside the testbed container (LIMITATIONS).

## Key derivation

Every secret and every key depends on the transcript of its exchange, on the suite and on the
scheme version, and, when nodes are authenticated, on the identity of the node. A substituted
public key, identity, mode, suite or version on either side gives different keys, and the first
AEAD check fails.

### Label

`label = ASCII("jimichi/v2/" || suite || "/" || purpose)`, the suite being `c25519` or `gost`.
A label holds no 0x00 byte and is at most 50 bytes long.

| purpose | Label length, c25519 / GOST | Derived by | Key size |
|---|---|---|---|
| `agree` | 23 / 21 | the provider, inside Agree | 32 |
| `mix` | 21 / 19 | the provider, inside MixKey | 32 |
| `setup` | 23 / 21 | wire, the setup layer key | 32 |
| `cell` | 22 / 20 | wire, the hop key | 32 |
| `setup/replay` | 30 / 28 | wire, the control cell replay tag | 16 |
| `counter/fwd`, `counter/bwd` | 29 / 27 | wire, the counter offsets | 8 |
| `noise/key` | 27 / 25 | noise, the key of a handshake message | 32 |
| `noise/split/i2r`, `noise/split/r2i` | 33 / 31 | noise, the direction keys after the handshake | 32 |
| `e2e/step/key` | 30 / 28 | e2e, the record key | 32 |
| `e2e/tree/left` | 31 / 29 | e2e, the left node of a direction's key tree | 32 |
| `e2e/tree/right` | 32 / 30 | e2e, the right node of a direction's key tree | 32 |
| `e2e/part/tag` | 30 / none | e2e, the tag of a part of the hybrid handshake | 16 |
| `vault/volume` | 30 / 28 | vault, the volume key | 32 |
| `vault/block` | 29 / 27 | vault, the region key for one sealing | 32 |
| `vault/fetch` | 29 / 27 | vault, the fetch capability F of a volume | 16 |
| `pair/1` | 24 / 22 | the provider, inside DerivePair | 32 |
| `password/1` | 28 / 26 | the provider, inside PasswordKey | 32 |

- A purpose and an exchange name: `[a-z0-9]+(/[a-z0-9]+)*`, 1 to 32 bytes.
- `agree`, `mix`, `pair`, `password` and anything that starts with `transcript/`, `pair/` or
  `password/` are reserved to the provider: DeriveKey with such a purpose returns an error, so a
  caller cannot reproduce the output of Agree, MixKey, DerivePair or PasswordKey. A provider
  method with a new label reserves its name and its prefix.
- The signature domain strings (section "Signatures") are versioned on their own and are not
  part of this scheme.

### Transcript

```
T  = ASCII("jimichi/v2/" || suite || "/transcript/" || exchange) || 0x00 || u8(n)
     || n times: u16be(part length) || part
th = Hash(T)        SHA-256 or Streebog-256, 32 bytes
```

- 1 to 255 parts, each 1 to 65535 bytes.
- The layout is unambiguous: the string holds no 0x00, and after it come a separator, the number
  of parts and the length of every part. The same bytes cut at other places give another hash.
- NewContext takes the hash and the suite name from the provider it is given, so a context is as
  trustworthy as that provider: the type guarantees that a context is present, not that it is the
  suite hash of a transcript. wire, link and relay pass the provider of the suite itself. The
  hash is not picked by suite inside crypto: the GOST package imports crypto itself, so
  Streebog would have to come into the interface package straight from a third-party library,
  and the interface package imports no crypto library. Nor would it help: a wrapper that returns
  bytes of its choosing from Hash returns them from Agree and DeriveKey just as well.
- NewContext copies the parts into T and hashes it at once: a slice of a cell body cannot change
  between two derivations.
- The transcript consists of public data and is not signed with the node signing key. Sum
  returns a copy of the hash.

Circuit setup, exchange `setup`, one context per hop:

| No. | Part | Bytes | Client | Node |
|---|---|---|---|---|
| 1 | version | 1 | the cell format version | the cell format version |
| 2 | hop index | 1 | the number of the hop in the chain | the counter field of the control cell |
| 3 | link id | 8, big endian | chosen for the hop | from the cell header |
| 4 | onion key | public key | from the verified descriptor | the public half of the onion key being tried |
| 5 | client ephemeral key | public key | generated | the bytes at the start of the layer |
| 6 | node identity key, only when nodes are authenticated | signing key | from the verified certificate | its own, the one its certificate certifies |

T is 120 bytes long on c25519 and 182 on GOST; with part 6, 154 and 248.

The link uses the production constructor `noise.NewNoise`. Its single prologue is:

```text
ASCII("jimichi/link/v1/<suite>/<nn|nk|kk>") || 00 || wire.Version:u8
|| headerLength:u16be || header
|| 01 || identityILength:u16be || identityI
|| 02 || identityRLength:u16be || identityR
```

The header starts with the link version, 06 classical or 07 hybrid. NN has no identities; NK has no
initiator identity. Both endpoints must agree on each identity's presence and bytes. Key-only NK requires an
empty responder identity on both sides; key-only KK requires both identities empty. No negotiation, omission
or anonymous retry occurs. Protected command paths supply verified descriptor identities. Static keys enter
as premessages, initiator first. The roster selector is transcript-bound but is not itself authentication. A
first KK flight can be copied, which a node refuses while it remembers the original, and forged after
responder-static compromise; it is not fresh-initiator proof. `DHStatic` borrows the static owner until
completion.

### Formulas

c25519: HKDF-SHA-256 (RFC 5869: Extract in section 2.2, Expand in section 2.3, one output
block), `info(p) = label(p) || 0x00 || th`.

| Operation | Computation |
|---|---|
| Agree | `Z = X25519(priv, pub)`; `PRK = HMAC(key = th, Z)`; `HMAC(PRK, info(agree) \|\| 0x01)` |
| MixKey | `PRK = HMAC(key = chain, secret)`; `HMAC(PRK, info(mix) \|\| 0x01)` |
| DeriveKey | `HMAC(secret, info(purpose) \|\| 0x01)[0:size]` |
| DerivePair | `raw = HMAC(secret, info(pair/1) \|\| 0x01)`; `priv = raw` clamped as in RFC 7748 (section 5): `priv[0] &= 0xf8`, `priv[31] &= 0x7f`, `priv[31] \|= 0x40`; `pub = X25519(priv, 9)` |
| PasswordKey | `Argon2id(P = password, S = label(password/1) \|\| 0x00 \|\| th, t = 3, m = 65536 KiB, p = 4, T = 32)`, the second recommended option of RFC 9106 (section 4) |

- DerivePair stores the clamped scalar. X25519 clamps the scalar itself, so the public key and
  every agreement are those the raw output would give, and the private key in the vectors is
  unambiguous. GenerateEphemeral puts 32 random bytes in its buffer without clamping; the public
  keys of both are distributed alike.
- S of PasswordKey is 61 bytes long on c25519 and 59 on GOST.

GOST: VKO_GOSTR3410_2012_256 and KDF_GOSTR3411_2012_256 (RFC 7836, sections 4.3.1 and 4.5),
`KDF(K, label, seed) = HMAC_Streebog256(K, 0x01 || label || 0x00 || seed || 0x01 || 0x00)`.

| Operation | Computation |
|---|---|
| Agree | `UKM = th[0:8]` as a little-endian number, zero replaced by one; `KEK = VKO(priv, pub, UKM)` after the point checks; `KDF(KEK, label(agree), th)` |
| MixKey | `KDF(chain, label(mix), th \|\| secret)` |
| DeriveKey | `KDF(secret, label(purpose), th)[0:size]` |
| DerivePair | for i = 0, 1, ..., 127: `c_i = KDF(secret, label(pair/1), th \|\| u8(i))`, `c_i[31] &= 0x7f`; priv is the first c_i with `0 < LE(c_i) < q`; `pub = LE(x) \|\| LE(y)` of the point `LE(priv)·P`, as for an ephemeral pair; all 128 refused: ErrNoScalar |
| PasswordKey | `PBKDF2(PRF = HMAC_GOSTR3411_2012_512, P = password, S = label(password/1) \|\| 0x00 \|\| th, c = 2600, dkLen = 32)`: the start of block T_1 |

The GOST profile:
- K_in is always 256 bits: the KEK, the output of Agree or the output of MixKey; the secret of
  DeriveKey and DerivePair is exactly 32 bytes. That is the lower bound of the key length of
  HMAC_GOSTR3411_2012_256 (RFC 7836, 4.1.1).
- label is a constant of the scheme without 0x00, seed is always 32 bytes, 64 in MixKey, 33 in
  DerivePair (th and the candidate number). RFC 7836 (4.5) requires the protocol to assign label
  and seed and recommends fixing their lengths. The input of DerivePair is unambiguous: the label
  holds no 0x00, the 01 00 tail is fixed, and the label pair/1 is out of a caller's reach, so it
  does not meet DeriveKey or MixKey.
- The output is one block, at most 32 bytes.
- A 64-bit UKM is taken from the start of the transcript hash, and the whole hash goes into the
  seed. RFC 7836 (4.3.1) allows a UKM of up to half the public key size and recommends 64 bits or
  more when at least one side uses a static key. gogost multiplies the shared point by the UKM
  in a separate scalar multiplication, and a wider factor would lengthen it. This holds for Agree;
  the link handshake calls NoiseDH, whose UKM is the constant 1, with the static keys of NK and KK
  too, so there the recommendation is not followed, deliberately: the argument and its limits are in
  "Production Noise profile".
- In MixKey the second secret takes the seed position. The function is the same, but the seed is
  not a public value here: this departs from the usual use of KDF_GOSTR3411_2012_256. The
  reasoning: HMAC is treated as a pseudorandom function in the key chain and as an extractor in
  the message, which holds secret, so the output is unknown as long as at least one of the two
  secrets is unknown. This work gives no formal proof for the composition.

### Who calls what

Setup: the client and the node build the same `ctx = NewContext(p, "setup", ...)`,
`secret = Agree(.., ctx)`, then DeriveKey under the same ctx for `setup`, `cell`, `counter/fwd`,
`counter/bwd`. The node also derives `setup/replay`; the client does not derive the replay tag.
A node holding two onion keys builds a context for each of them: a
layer built for the key of one epoch does not open under the key of another.

The link delegates every agreement, hash operation and Split to the shared noise machine. The
classical patterns, on GOST and on c25519 with the KEM of the link off:

| Pattern | First message | Second message |
|---|---|---|
| NK | e, es | e, ee |
| KK | e, es, ss | e, ee, se |
| NN | e, no agreement and no payload encryption | e, ee |

Each production DH token calls `NoiseDH`, then `NoiseKDF2(ck, dh)`. `SplitTransport`
uses `NoiseKDF2(ck, nil)` and creates both direction AEADs transactionally. Transport starts at
nonce 0 with zero prefix and LE64 counter. The responder cannot send before authenticating the
initiator's first transport frame, including padding. Its early write returns `ErrUnconfirmed`.
The second handshake flight confirms the responder to the initiator. No extra flight is added.
The hybrid patterns, the default on c25519, add the KEM tokens: "Hybrid link handshake". The first message
of NK and KK goes inside a message of the pattern N: "Envelope of the first message".

The key pair check, exchange `relay/keycheck`: the node generates a one-time pair and, under a
context made of the public key being checked and the one-time public key, agrees a secret from
both sides. The two secrets must be equal; no key is derived from them and both are released at
once. The link key is checked at node start, every onion key before the ring takes it: the first
one at start, the next ones at each rotation. A node whose published link key does not agree with
its private key (the public key of another pair, or one the agreement refuses) does not start:
it would otherwise confirm no authenticated link and, with -onion-rotate 0, where the link key
also serves as the onion key, open no setup. An onion pair that does not agree is refused the
same way, since the node would open no setup under it: at start the node does not run, at a
rotation the published key stays in place and the attempt is counted as a failed rotation. A
check that fails for another reason, no room to lock a secret above all, reports that reason and
not a bad pair.

End-to-end layer: the classical handshake runs through noise with the `noise/...` exchanges, the hybrid one
through the production profile of noise, as the link does, with the exchange `e2e/kkhfs` as the prologue and
`e2e/part/key` for the key of the tags (section "Hybrid KK handshake"); e2e derives the nodes of the key
tree under the context `e2e/tree`, one context for both children of a node, and the record key under
`e2e/step` (section "Hash ratchet"). A renewal of the keys is the same two handshakes under names of its
own: the exchange `noise/e2e/kk/renew` and the prologue of the exchange `e2e/kkhfs/renew` (section "Renewal of
the keys"); it adds no DeriveKey label. The name `e2e/step/next` is withdrawn and not used again.

Client container (section "Container"): only vault calls DerivePair and PasswordKey. The
exchanges `vault/password` (the password stretch), `vault/volume` (the volume key), `vault/block`
(the region key for one sealing) and `vault/identity` (the pair and F of a volume). vault/profile
adds no exchange of its own: it checks the key of a contact card through e2e.NewSession, with the
exchange `e2e/check`. The end-to-end packages and the conversation driver do not call DerivePair
or PasswordKey, and the source checks of noise, e2e and conversation hold this.

### Rules for changes

- The scheme version (now `v2`) changes with any change to the transcript layout, to the
  formulas, or to the name or size of an existing purpose. Versions are not compatible with each
  other, and there is no version negotiation: nodes and clients are updated together. KDF
  version v2 is separate from the link handshake version (6 classical, 7 hybrid); the cell
  version byte (wire.Version) does not change with the handshake.
- A new purpose does not change the version: it adds a row to the label table and a golden
  vector in crypto/providertest.
- Golden vectors in crypto/providertest pin Agree, MixKey, DeriveKey and transcripts on fixed
  keys for both suites. Wire tests also check the setup context; link and noise tests check the
  current link handshake. Vector comments describe recomputation without production code. Both
  VKO examples of RFC 7836 (appendix B, examples 7 and 8) use the 512-bit paramSetA; crypto/gost
  checks GOST primitives against standard examples, while the composition on the 256-bit
  paramSetA has its own vectors and intermediate values in crypto/providertest. Everything
  except the KEK can be recomputed with any Streebog implementation.

- The end-to-end layer is pinned by vectors of the whole KK handshake and the first records on
  both suites (e2e/vectors_test.go, noise/vector_test.go), with the intermediate values and the
  way to recompute them in the comment. The c25519 values come from a separate Python
  implementation, the GOST values from a composition harness over the providers that matched the
  Python one byte for byte on c25519; every GOST primitive is held by a standard example as well. A
  separate Python implementation of both suites, with Streebog, Kuznyechik, MGM and VKO written from
  the standards, has since given the same values. Its Streebog tables and curve parameters are those
  of gogost, held by the examples of the standards. e2e/hybrid_vectors_test.go pins the hybrid
  handshake of c25519, computed in Python as well. The vectors in e2e/renew_test.go pin the renewal of the
  keys on both suites and with the KEM, from the same implementation.
- The same implementation gave the whole messages of the link (link/testdata/link.json) and of the setup
  and data cells on every link of a circuit (wire/testdata/chain.json), on both suites. The formats and
  the list of all vectors are in [PROTOCOL](PROTOCOL.md).
- Symbolic ProVerif models in formal/ ([formal/README.md](../../formal/README.md)) describe the
  circuit setup with its tag cache and onion key epochs, the classical KK handshake with the ratchet, the
  classical renewal of its keys, deniability, the hybrid KK handshake and the key tree of a direction. A
  change to the setup transcript or keys, the tag cache, the rotation of the onion key, the tokens,
  prologue or Split of either KK handshake or of a renewal, the KEM step, the key tree or the confirmation
  of the responder updates the model first, and `make formal` must pass: every property with all
  protections, and every protection taken out on its own breaks its properties (ee and MixKey(K), for which
  the KEM and DH stand in, are taken out with the other one given to the adversary as well). Two changes
  went in before their models, as exceptions to this rule: the classical models, that of the renewal
  included, still derive the record keys from a hash chain, and the tree has a model of its own, at depth
  3; the renewal of the hybrid handshake has no model. Nor are the five tagged parts of the hybrid
  handshake and the agreement of its two sides on the transcript modelled, and `make formal` says nothing
  about these three.
- The derivation `pair/1` and the cost `password/1` are fixed: another pair derivation or another
  cost gets a new purpose (`pair/2`, `password/2`), not a new scheme version.
- The DerivePair vectors (both suites: th, priv, pub; in the internal tests also the unclamped raw
  on c25519, and the number of the candidate taken and every refused candidate with its reason on
  GOST) and the PasswordKey values (both suites, -short included) were computed by separate Python
  implementations that are not part of the repository. On c25519 these are hashlib, hmac and the
  X25519 of the cryptography package, with the clamping and Argon2id written in the script;
  Argon2id first reproduces the example of RFC 9106 (5.3) and the vectors of the PHC reference
  implementation. On GOST, Streebog, HMAC, the KDF, PBKDF2 and the curve arithmetic in affine
  coordinates are written from the standards with no dependency, and first reproduce RFC 6986 (M1
  and M2), the examples of RFC 7836 appendix B (HMAC, the KDF and VKO with the public keys of both
  sides), the examples of R 50.1.111-2016 and every earlier GOST value of crypto/providertest.
  pygost and openssl with gost-engine serve only as an extra comparison where they are installed.

The provider checks are the same in both suites and run in this order: sizes of the secrets, the
context, the label, the public key; in PasswordKey the password first, then the context.

| Argument | Rule | Error |
|---|---|---|
| priv | the private key length of the suite | ErrBadKeySize |
| secret, chain | exactly KeySize (DeriveKey, MixKey, DerivePair); a released buffer is refused too | ErrBadKeySize |
| size | 1 to KeySize | ErrBadKeySize |
| password | 1 to PasswordMax bytes, no 0x00, \r or \n; a released buffer is refused too | ErrBadPassword |
| ctx | made by NewContext with a provider of the same suite | ErrBadContext |
| purpose, exchange | the name format; in DeriveKey not one reserved to the provider | ErrBadLabel |
| transcript parts | 1 to 255, each 1 to 65535 bytes | ErrBadContext |
| peerPub | the length; a point of small order (on c25519 X25519 itself refuses it); in GOST also a point off the curve or with a coordinate not below p | ErrBadPublicKey |
| scalar sampling of DerivePair, GOST only | all 128 candidates outside [1, q-1], probability below 2^-128 | ErrNoScalar |

The KEM operations have arguments and errors of their own, listed under "KEM".

## Message limit of a key

An AEAD key processes a bounded number of messages. The limit of a suite is crypto.MessageLimit; noise
counts the frames of a link and wire the cells, each side on its own. It cannot be turned off.

```go
var ErrLimit error

func MessageLimit(s Suite) uint64
```

An unknown suite gets the limit of GOST, the lower one. MaxUint64 means that the number of messages is
bounded only by the nonce. noise.ErrLimit, noise.ErrNonce (the frame numbers ran out) and wire.ErrLimit
all wrap crypto.ErrLimit, so a caller tests for that one with errors.Is.

| Key | GOST | c25519 |
|---|---|---|
| link, a key per direction | 2^28 frames | 2^64 - 1 frames, all numbers of the nonce |
| hop, one key for both directions | 2^27 cells each way | 2^60 cells each way, all numbers of a direction |

- Every frame counts, the setup and link padding included, and every cell, cover included. A frame or a
  layer that does not open counts as well: it is an attempt to forge under the same key.
- GOST. For MGM, RFC 9058 (section 6) gives the confidentiality bound 3(s + 4q)^2 / 2^128, where q
  messages hold s blocks together. A frame holds the 32 blocks of a cell, so s + 4q = 36q, and at q = 2^28
  the bound is about 2^-60. The layer of a cell is shorter, and 2^27 each way are the same 2^28 messages.
  The RFC itself names no number; this one is the choice of the project. The integrity bound of the RFC
  is a separate one and covers a single attempt to forge.
- c25519. For ChaCha20-Poly1305 the confidentiality bound does not grow with the number of messages
  beyond the strength of the cipher itself (draft-irtf-cfrg-aead-limits, 6.3). The draft does not speak
  of XChaCha20; carrying it over rests on HChaCha20 being a pseudorandom function. What remains is the
  limit on the numbers, which keeps a nonce from repeating. Integrity does depend on the attempts to forge:
  the same section bounds the chance of v attempts by v(L' + 1) / 2^103, where L' is the length of a
  message with its associated data in blocks of 16 bytes. A link closes at the first frame that does not
  open; a node drops such a layer and keeps the circuit, so at a hop v is bounded by the count above and by
  the circuit lifetime.
- An ordinary client does not reach the limit. Within the default circuit lifetime, 24 h, a period of
  190 ms gives 454 736 cells and one of 5 ms gives 17 280 000, while 2^27 is 134 217 728: more than 1553
  cells a second without a pause for all 24 h. The limit of a hop comes before that of a link as long as
  the link carries less padding than cells.
- The end-to-end session is not in the table and needs no limit of its own. The key of a record seals that
  record alone, and a message key of a handshake or of a renewal of the keys seals one text. Attempts to forge
  under the key of a record come one per reply of the mailbox, and with renewals no longer than the keys live,
  P + 15 min ("Renewal of the keys"). A renewal does not start the record numbers over, so the records of a
  session are bounded by the last number, 2^32 - 2, however many times its keys were renewed.

At the limit the side that meets it seals and opens nothing more under that key and closes the circuit,
as at any other end:

| Where | What happens |
|---|---|
| link | closes with noise.ErrLimit; it is not ErrFrame, the other side is not at fault |
| node | closes both links of the circuit and counts it once with the circuits it closed (broken) |
| client | closes the link; Send returns ErrLimit together with ErrCircuitClosed, then only ErrCircuitClosed; Refused is empty and Replies is closed. With a schedule or cover cells the circuit closes the same way, only nobody receives ErrLimit |

Cells and replies on their way are lost. A new circuit gets new keys: the -peer client builds it by
itself, as after any end of a circuit. The limit is a number of cells and says nothing of the content,
but the end of the circuit itself shows on its links. On a link with padding (-period) an end at the hop
limit also gives away about how many cells passed in the direction that reached it, and so the share of
padding there over the life of the circuit.

## Key change by count

crypto.Rekeyer replaces an AEAD key with the next one and erases the old. No link and no circuit uses it
yet: their keys live as before (LIMITATIONS).

```go
const DefaultRekeyEvery, MaxRekeyEvery, RekeyOff = 50, 8192, -1

func ResolveRekey(every int) (int, error) // 0 is 50, below 0 is RekeyOff, above 8192 is an error
func ParseRekey(s string) (int, error)    // "off" or 1 to 8192

var ErrRekey error

func NewRekeyer(p CryptoProvider) (*Rekeyer, error)
func (r *Rekeyer) Step(old AEAD, nonce []byte) (AEAD, error)
func (r *Rekeyer) Close()
```

- REKEY(k) is the first 32 bytes of AEAD(k, R, 32 zero bytes, no associated data), as in Noise, 4.2, with
  an R of its own. The Noise default is not used: on XChaCha20 its nonce shares a subkey with every frame,
  so a copy of the subkey would open the keys that follow. The construction is ours and not from the TC 26
  recommendations. TLSTREE (RFC 9367) does not fit: its root stays in memory.
- R is a nonce that no message under the same key has. It is given to Step by the caller:

| Key | R on c25519, 24 bytes | R on GOST, 16 bytes | Why no message has it |
|---|---|---|---|
| link | ff x 24 | 7f, then ff x 15 | the bytes of a frame nonce before the number are zero |
| hop, forward | ff x 24 | 40, then 00 x 15 | c25519: the first byte of a cell nonce is 0 or 1; GOST: the bit of the other direction |
| hop, backward | ff x 24 | 00 x 16 | the same |

  On GOST the top bit of R is zero, as MGM requires. The two rows of a hop are for a key per direction: on
  GOST they do not hold under the present key of both directions.
- The next key is a pseudorandom function of the current one: who has a key computes all that follow, none
  that came before.
- A resolved value stays the same when it is resolved again. Zero in a configuration means the default, so
  a field nobody set does not turn the change off; on a command line zero is refused.
- Step runs one at a time for the whole process. Its two buffers, 48 and 32 bytes, are made with the
  Rekeyer and held until Close, so it takes two locked pages and a step takes none: a process out of
  lockable pages still changes its keys. Under zeroing both are zero after every step.
- The seal and NewAEAD run under secmem.SecretUnder with the policy in force when the Rekeyer was made. On
  c25519 this matters for the subkey HChaCha20(k, ff x 16): it exists only during a step, but opens the next
  key and all that follow. Only a build with runtimesecret erases it (section "Known gaps").
- The old AEAD is destroyed whatever the outcome. A step that failed returns ErrRekey and no AEAD: there is
  no way back to the old key, the link or circuit has to close.
- Golden vectors in crypto/providertest pin the first keys for every R on both suites. They were computed by
  a separate Python implementation, which first reproduced RFC 8439 (2.3.2), the HChaCha20 example of
  draft-irtf-cfrg-xchacha, GOST R 34.12-2015 and RFC 9058 (A.1).
- providertest searches the memory of the process after four steps on stacks of 160 depths: no replaced key
  on either suite, and under secret no subkey of a step. A control checks that the same search finds the key in
  use and, on c25519, the subkey a seal outside Secret leaves. The round keys and block states of Kuznyechik
  are not searched for.

## KEM

Only c25519 has a key encapsulation mechanism: ML-KEM-1024 of FIPS 203 from crypto/mlkem of the
standard library. The link handshake calls it ("Hybrid link handshake") and so does the end-to-end
handshake of two clients ("Hybrid KK handshake"); circuit setup and the signatures stay classical.

| KEMInfo | c25519 | GOST |
|---|---|---|
| Name | MLKEM1024 | empty |
| PrivateKeySize, the seed d \|\| z | 64 | 0 |
| PublicKeySize, the encapsulation key ek | 1568 | 0 |
| CiphertextSize, ct | 1568 | 0 |
| SecretSize, K | 32 | 0 |

| Operation | Steps in c25519 |
|---|---|
| GenerateKEM | 64 bytes of crypto/rand straight into a secmem buffer; the seed expanded into the library key; ek; the expanded key wiped |
| Encapsulate | ek parsed with the length and modulus checks (FIPS 203, 7.2); the output buffer; the encapsulation; K copied into the buffer; the library slice wiped over its whole capacity |
| Decapsulate | the argument checks; the output buffer; the seed expanded; the decapsulation; K copied into the buffer; the library slice and the expanded key wiped |

- K is raw output, like that of NoiseDH: it is fit only as an input of NoiseKDF2 or of MixKey with a
  Context, never as a key. The protocol binds it to the transcript, so the KEM has no label of its
  own and the scheme version v2 stays. The provider does not hash ek and ct with K: no hybrid KEM is
  offered outside.
- Outside the provider the private key is the seed d || z in secmem (FIPS 203, 3.3 allows the seed
  to be stored). The expanded key never leaves the provider and lives for one call.
- A zero KEMInfo means the suite has no KEM: all three operations return nil and ErrNoKEM before
  any check or allocation. A KEMInfo that is neither zero nor Valid is a provider error, not a suite
  without a KEM.
- The output buffer is made before the operation itself, so a memory failure leaves no secret
  computed. On any error every output is nil, and the inputs stay as they are.

| Argument | Rule | Error |
|---|---|---|
| priv | a live buffer of exactly 64 bytes | ErrBadKeySize |
| ek | exactly 1568 bytes, every coefficient below 3329 | ErrBadPublicKey |
| ct | exactly 1568 bytes | ErrBadCiphertext |
| a ct of the right length, foreign or damaged | no error: another K, the same one on a repeat (implicit rejection, FIPS 203, algorithm 18) | none |

The last row means that a substituted ct is caught not by the provider but by the first tag under a
key that K went into.

Why 1024 rather than 768: FIPS 203, section 8, advises a first deployment to take the largest
parameter set it can. The same section names 768 as the default and allows the others where more
strength is needed. The classical half of an exchange stays at the 128-bit level, so the exchange as
a whole is not called category 5.

Why not a ready hybrid:

| Option | Why it is refused |
|---|---|
| crypto/hpke, MLKEM768X25519 | 768 only; a second X25519 next to the Noise agreement; a KDF and a context of its own inside Noise |
| crypto/hpke, MLKEM1024P384 | a second curve |
| a hash of our own over the two secrets | a home-made combiner; the KDF of Noise itself chains the secrets |

Limits:
- Conformance to FIPS 203 is not claimed. The standard (3.3) requires intermediate data to be
  destroyed, while copies inside the library live until a collection (section "Known gaps"), and it requires a random
  bit generator of at least 256 bits of strength for ML-KEM-1024, while the provider does not check
  the strength of the generator of the OS.
- The GOST suite has no KEM: it consists of GOST algorithms only.

Known answers: a subset of C2SP Wycheproof (seed -> ek; seed and ct -> K, with all 22 cases of
implicit rejection and every wrong length; ek and m -> ct and K, with all 16 ModulusOverflow keys,
which hold a coefficient out of range) in crypto/c25519/testdata with the address, the commit and
the SHA-256 of the source files, and an example computed by a separate Python implementation of
FIPS 203. The randomness m is set by crypto/mlkem/mlkemtest, which only tests may use. A source test
allows outside crypto/ only crypto/rand of the standard cryptography (and crypto/sha256 in tests) and
only golang.org/x/sys of the third-party modules, so a KEM cannot be imported past the provider.

## Signatures

The pki package takes signatures and hashes only through the CryptoProvider (Sign, Verify, Hash)
and has no primitives of its own.

| Key | What it signs | Domain string |
|---|---|---|
| CA key | node certificate | `jimichi/cert/v1\x00` |
| node signing key | certificate request | `jimichi/csr/v1\x00` |
| node signing key | node descriptor | `jimichi/descriptor/v1\x00` |

- The domain string precedes the body in the signed message only. A signature over one kind of
  object never verifies as a signature over another, even if the bodies coincide byte for byte.
- ca_id (the first 8 bytes) and cert_hash (32 bytes) come from the suite's Hash: SHA-256 or
  Streebog-256.
- Verify rejects a public key of small order before it looks at the signature: under such a key a
  signature for any message can be made without the private key. crypto/ed25519 verifies without
  the cofactor and accepts such keys (under the neutral point R = [S]B passes), so c25519 first
  decodes the key, requires its canonical encoding and rejects a point that the cofactor 8 takes
  to the neutral point. GOST rejects points off the curve and points of order 2 and 4; the neutral
  point has no affine encoding. providertest checks small-order keys for both suites.
- A rule for callers: in GOST the signing key comes from the same generator on the same curve as
  the ephemeral pair, so a signing key must never be used for key agreement, nor an agreement key,
  a DerivePair key included, for signing. The interface does not check this: Sign takes any scalar
  of the right size.
- Identity signatures never authenticate client messages. A client has no signing key: its
  identity key is an agreement key and never goes into Sign. A sender's signature over a message
  or a transcript would prove to a third party who sent it. The packages of the end-to-end layer
  (noise, e2e) do not call GenerateSigning, Sign or Verify. Their tests check this twice: the
  source of the packages holds no such call, and every test of the packages, the refused,
  replayed and forged inputs included, runs on a provider on which such a call fails the test.
  Only the CA and the nodes sign.
- The CA key and the node signing key are held in secmem buffers, and pki hands out only the
  public keys. The copies libraries make during generation and signing are listed under
  "Known gaps".

## Node keys

| Key | What it does | Lives |
|---|---|---|
| Node signing key | signs the certificate request and the descriptors; its public half (the identity key) goes into the setup and link transcripts of the node when nodes are authenticated (section "Transcript") | until the process ends |
| Link key | static noise key: NK authenticates the responder, KK the selected statics with transport confirmation; accessed through borrowed DHStatic | until the process ends |
| Onion key | the client agrees the layer secret of a circuit setup with it | with -onion-rotate one period as the published key and the grace period after it; without rotation the link key serves in this role until the process ends |
| Hop keys of a circuit | open and seal the cells of one circuit at one node | until the circuit is torn down |
| Frame keys of a link | Split of the noise machine gives one key per direction from every agreement of the chosen pattern (section "Key derivation") | until the link closes |

- The signing, link and onion keys are generated through the CryptoProvider straight into secmem
  buffers. An onion key is released, its buffer zeroed, at the end of its grace period
  (ARCHITECTURE, onion key epochs) and when the process ends.
- A setup costs the node one agreement per onion key it holds: one outside the grace period, two
  within it, which is two VKO on the GOST suite.
- Releasing an onion key wipes its secmem buffer, and a collection right after the release erases the
  copies of the scalar that the libraries made during agreements. Without the measure secret, or with
  `-sweep-every 0`, they stay longer ("Known gaps").

## End-to-end layer

Two clients run a layer of their own on top of the circuit: the contact card, a handshake on the
KK pattern and a hash ratchet per direction (packages noise and e2e). Nodes do not open it: to
them a record of the layer is part of the cell payload. Records travel through a mailbox at the
exit (package mailbox, `-exit mailbox`) and the conversation driver (package conversation); the
client `cmd/client -peer` uses them and has no other mode (ARCHITECTURE, "The -peer client").

Every operation of the layer goes through the provider's Agree, MixKey, DeriveKey, Hash and AEAD, in the
hybrid handshake through NoiseDH, NoiseKDF2 and the KEM operations as well, so the formulas of the suites
are those under "Formulas". The suites differ only in the suite byte of the card, the public key length P,
the nonce length and the length L of the zero handshake payload.

| | c25519 | GOST |
|---|---|---|
| P / nonce / tag | 32 / 24 / 16 | 64 / 16 / 16 |
| record | 392 | 392 |
| L, zeroes in kk1 and kk2 | 343; in the hybrid 110 per message of five records | 311 |
| inner of a data record / largest body | 371 / 368 | 371 / 368 |
| card with a 38-byte address, text | 89 bytes, 90 with a KEM, 127 characters either way | 121 bytes, 169 characters |

### Exchanges

| Exchange | Parts | T length, c25519 / GOST |
|---|---|---|
| `noise/e2e/kk` | 0x03, the initiator's card, the responder's card | 228 / 290 |
| `noise/e2e/kk/renew` | 0x03, the initiator's card, the responder's card, SID, u32be(attempt) | 274 / 336 |
| `noise/hash` | h, data d | 77 + len(d) / 75 + len(d) |
| `noise/dh` | h, the token byte | 76 / 74 |
| `noise/key` | h | 74 / 72 |
| `noise/split` | h | 76 / 74 |
| `e2e/tree` | SID, direction, u8(level), u32be(the first number of the node) | 85 / 83 |
| `e2e/step` | SID, direction, u32be(n) | 82 / 80 |
| `e2e/card` | the card | 130, 131 with a KEM / 160 |
| `e2e/kkhfs` | 0x03, the initiator's card, the responder's card; the whole transcript is the prologue of KKhfs | 227 / none |
| `e2e/kkhfs/renew` | 0x03, the initiator's card, the responder's card, SID, u32be(attempt); the whole transcript is the prologue of KKhfs | 273 / none |
| `e2e/part/key` | 0x03, the initiator's card, the responder's card | 230 / none |
| `e2e/part` | kk1: the first 376 bytes of the record; kk2: E_I, the first 376 bytes of the record | 417 and 451 / none |
| `e2e/check` | a one-time public key, the peer's key | 108 / 170 |
| `mailbox/queue` | the fetch capability F, 16 bytes (package mailbox) | 62 / 60 |

The lengths for cards and for the exchange `e2e/card` assume a 38-byte mailbox address.

### Contact card

```
u8 version = 1 | u8 suite (1 GOST, 2 c25519) | u8 address length | mailbox address | queue, 16 bytes | identity key, P bytes
u8 version = 2 | u8 suite = 2 | u8 KEM = 1 (ML-KEM-1024) | u8 address length | mailbox address | queue, 16 bytes | identity key, 32 bytes
```

- Version 1 means "no KEM" and keeps its bytes. Version 2 with another KEM byte or with the GOST suite is
  refused.
- The KEM of a card is the algorithm only. The card holds no ML-KEM key and no commitment to one: a KEM
  pair lives for one handshake, so there is nothing to pin.
- Cards of different KEMs give no session: the contact is refused when it is pinned, before the first
  record. Nothing is negotiated, and neither side can take the other back to the classical handshake: the
  KEM byte of both cards is in the prologue.

- The canonical form: decoding and encoding give the same bytes, and no trailing bytes are
  allowed. The address passes the pki rules for node addresses, the queue is not all zeroes, and
  the key is exactly P bytes.
- The queue is the first 16 bytes of the hash of the `mailbox/queue` transcript of the fetch
  capability F (`mailbox.QueueID`). A card from a peer carries only the queue, so its parser
  takes any queue that is not all zeroes; the conversation driver checks its own card's queue
  against F.
- The text is `<suite>:<base64 with padding>`; the prefix equals the suite inside the card, and a
  round trip proves the one spelling, as for the trust anchor.
- `card_hash` is the hash of the `e2e/card` transcript of the card, 32 bytes. There is no short
  fingerprint.

### Legacy E2E symmetric profile

State: h (32 bytes, public), ck (secmem, empty until the first agreement), the own static key
(only through the Static interface: the public key and Agree), the peer's static key, the own
ephemeral key (secmem), the peer's ephemeral key, the message number.

| Operation | Definition |
|---|---|
| start | `h = Hash(T("noise/"+name, prologue...))`; then MixHash of the pre-message keys, the initiator's first |
| MixHash(d) | `h = Hash(T(noise/hash, h, d))`; an empty d omits the last part |
| token e, writing | `(e, E) = GenerateEphemeral()`; E into the message; MixHash(E) |
| token e, reading | the next P bytes as the peer's ephemeral key RE; MixHash(RE) |
| DH token t | `ctx = NewContext(noise/dh, h, [t])`; `sec = Agree(own, theirs, ctx)`; the first: `ck = sec`, then `ck = MixKey(ck, sec, ctx)`, the old ck and sec released |
| EncryptAndHash(pt) | `k = DeriveKey(ck, noise/key, NewContext(noise/key, h), 32)`; `c = AEAD(k).Seal(nonce 0, pt, ad = h)`; k released; MixHash(c). Only for the first NN message without ck: c = pt, MixHash(c) |
| DecryptAndHash(c) | the same k, Open, MixHash(c); the first NN message without ck copies and mixes the clear payload |
| Split | `ctx = NewContext(noise/split, h)`; `i2r`, `r2i` = DeriveKey(ck, noise/split/i2r and noise/split/r2i, ctx, 32); SID = h; ck and e released |

`noise.New` retains these contextual formulas for E2E. The token interpreter and message
transactions are shared with production links. E2E binds its record-kind prefix inside atomic
`ReadMessageBound` and `WriteMessageBound` operations, preserving existing serialized vectors.

Tokens: e = 1, s = 2, ee = 3, es = 4, se = 5, ss = 6. The first letter of a DH token names the
initiator's key, the second the responder's:

| Token | Initiator (own, theirs) | Responder (own, theirs) |
|---|---|---|
| ee | e, re | e, re |
| es | e, rs | s, re |
| se | s, re | e, rs |
| ss | s, rs | s, rs |

- The zero nonce is safe: every key from EncryptAndHash serves one Seal, h changes after every
  ciphertext, and the ephemeral key is fresh. The top bit of the zero nonce is 0, as MGM needs.
- Failed message operations preserve exact entry state, including hash, keys, nonce and index.
  Bound operations include their prefix in that transaction. Explicit legacy MixHash commits
  immediately; a later ordinary read failure does not undo it. Rejected plaintext is zeroed.
- Token s inside a message (sending a static key) is not supported yet.
- Only the provider gives an ephemeral key; the API cannot set one. Only the vectors and the
  deniability check need a given ephemeral key, and a wrapper around the CryptoProvider is
  enough for them.

### Production Noise profile

`HandshakeInfo` is a pure, allocation-free metadata query. Names contain ASCII letters and digits.
The engine validates names and sizes before allocating secrets:

| Field | c25519 | GOST |
|---|---|---|
| DHName | 25519 | JimichiVKO1 |
| CipherName | JimichiXChaChaPoly | JimichiKuznyechikMGM |
| HashName | SHA256 | Streebog256 |
| PublicKeySize | 32 | 64 |
| DHSize, HashSize, KeySize | 32 | 32 |
| NonceSize, TagSize | 24, 16 | 16, 16 |

`NoiseDH` borrows live inputs and returns a fresh 32-byte secmem buffer. c25519 returns raw
X25519, rejecting all-zero output. GOST returns validated VKO-2012-256 with fixed UKM=1,
encoded `01 00 00 00 00 00 00 00`, without contextual UKM or an outer labeled KDF. This keeps
the Noise DH signature (Noise, section 4.1): only the own private key and the peer public key; the
public key is 64 bytes and the output 32, where Noise takes one DHLEN for both.

UKM=1 in the link. [RFC 7836, section 4.3.1](https://www.rfc-editor.org/rfc/rfc7836.html#section-4.3.1)
recommends a UKM of 64 bits or more when at least one party uses a static key, as in NK and KK. The
departure is deliberate:

| Argument | Source |
|---|---|
| The UKM is public: a UKM from the transcript would come from h, and in RFC 9189 it comes from randoms sent in the clear. It only diversifies the output: `K(x, y, u) = u * K(x, y, 1)`, where K is the point before the hash, since y * P lies in the subgroup of order q; this holds in gogost as well, which multiplies d * Q by cofactor * u. Whoever knows K under UKM=1, the default of RFC 7836, knows it under any u | the K formula and the default UKM = 1, RFC 7836, 4.3.1; RFC 9189, 8.3.1 |
| Diversification keeps the KEK of a pair of static keys from being the same in every session: many keys under one KEK may reveal it | [RFC 4357](https://www.rfc-editor.org/rfc/rfc4357.html), 6.1 and 6.3 |
| In the link a DH output is never a key: MixKey takes it as HKDF input keying material with ck as the salt, and keys come only from ck | [Noise](https://noiseprotocol.org/noise.html), 4.3 and 5.2 |
| Only ss in KK has a constant output, and before it ck has already absorbed es with the initiator's fresh ephemeral key. Besides ss, ck takes es (needs the initiator's ephemeral or the responder's static private key), ee (needs an ephemeral private key) and se (needs the initiator's static or the responder's ephemeral private key), and in the hybrid c25519 link the ML-KEM secret between ee and se; the GOST link has no KEM. The transcript (the prologue with the header and the identities, the static and ephemeral keys, the ciphertexts) enters h, the AD of the handshake messages; Split derives the keys from ck alone | Noise, 5.2 and 7.5 |
| Noise gets session uniqueness from one-time ephemeral keys and needs no explicit nonces | Noise, 15.3 |
| In standard Noise_KK_25519 and in the c25519 link, ss is constant for a pair as well | Noise, 4.1 and 12.1 |
| The GOST profiles of TLS 1.3 and IKEv2 take the x coordinate of (cofactor * d) * Q with neither VKO nor UKM, and the key schedule binds it to the session. DH in them is ephemeral (IKEv2 allows reuse of the exponentials, RFC 7296, 2.12), and their key schedules also mix explicit session randoms (Ni \| Nr in SKEYSEED, the ClientHello and ServerHello randoms in the transcript hash), which Noise replaces with one-time ephemeral keys: they show that such a schedule works without a UKM, are no precedent for static keys and a weaker analogy for Noise. A UKM from the session randoms appears in TLS 1.2, where the server key is static and the KEG output encrypts the premaster secret directly | [RFC 9367](https://www.rfc-editor.org/rfc/rfc9367.html), 6.1.1; [RFC 9385](https://www.rfc-editor.org/rfc/rfc9385.html), 6; key schedules: [RFC 8446](https://www.rfc-editor.org/rfc/rfc8446.html), 7.1, [RFC 7296](https://www.rfc-editor.org/rfc/rfc7296.html), 2.12 and 2.14; [RFC 9189](https://www.rfc-editor.org/rfc/rfc9189.html), 8.3.1 |

Limits:
- The ss output is one per pair of nodes until either node restarts, in both dial directions. A
  leak of the 32-byte ss output gives it for every link of that pair; with a UKM from the
  transcript that leak would stay in one session. ss alone does not open a link: the keys of the
  first KK message depend on es as well. It does forge the sender authentication of the first KK
  message, which rests on ss (Noise, 7.7, property 1): with its own e the attacker computes es
  itself and passes as either node of the pair to the other while their keys live. The handshake
  still does not complete, because se needs the static key of the initiator or the ephemeral key
  of the responder; the responder only sends the second message and holds an unconfirmed link, and
  the first payload is zeros. With a UKM from the transcript that ss would fit no new message.
- The shared point before the hash and d * Q, which gogost leaves on the heap ("Known gaps"), give
  the VKO result for any UKM, so a UKM from the transcript would not confine a leak of them.
- RFC 7836 gives no reason for the recommendation. The reason above is taken from RFC 4357, which
  states it for a KEK from VKO GOST R 34.10-94 and key wrap; applying it to the recommendation of
  RFC 7836 is an inference of this document.
- The RFCs of the TLS 1.3 and IKEv2 profiles do not say why they have no UKM; the explanation by the
  key schedule is an inference as well, and the link has no session randoms like theirs.
- Disclosure of a link static key gives ss and the static half of es or se under any UKM, so UKM=1
  changes nothing here. With the responder's key every recorded envelope to it opens, with the role and the
  address inside, and es and ss of every KK session open the zero payload of the first message, and the
  attacker can pass as that node to every peer; with the initiator's key, ss and se open nothing passively,
  but it can pass as the initiator. Recorded transport keeps forward secrecy: ee needs an ephemeral private
  key, and the handshake releases those when it is done.
- The link key also works outside Noise: in the key pair check (`relay/keycheck`) and, with
  -onion-rotate 0, in Agree of the circuit setup. Noise, 14 (Static key reuse) advises against it.
  The outputs differ: Agree takes the UKM from the transcript hash and applies the KDF with a label.
  The argument here does not cover this use.
- The argument is informal. Noise requires the Gap-DH problem to be hard for the DH function; for
  hashed VKO this is an assumption. The models in formal/ do not cover the link handshake
  ([formal/README.md](../../formal/README.md)).

`NoiseKDF2(ck, input)` takes a live 32-byte ck and nil or a live 32-byte input. Released,
non-nil empty and incorrectly sized inputs fail. Inputs are unchanged; outputs are distinct
32-byte secmem buffers. Every failure releases partial outputs and returns two nil buffers.
Using the existing HKDF library, `PRK=HMAC-H(ck,input)`, `T1=HMAC-H(PRK,01)`,
`T2=HMAC-H(PRK,T1||02)`, with empty info. H is SHA-256 or Streebog-256.
Accessible raw DH results, VKO full-capacity output and HKDF PRK are wiped on every path,
including allocation failures. Library-internal copies remain outside this guarantee.

| Transition | Production definition |
|---|---|
| Initialize | protocol name padded to 32 bytes, or H(name); h and independent secmem ck; MixHash(prologue), then premessages |
| MixHash(d) | h = H(h || d) |
| DH | d = NoiseDH; ck, k = NoiseKDF2(ck, d); n = 0; release d |
| Encrypt/Decrypt | CipherState with AD=h; MixHash(ciphertext) |
| Split | i2r, r2i = NoiseKDF2(ck, nil); SID=h |

Names are `Noise_<NN|NK|KK>_25519_JimichiXChaChaPoly_SHA256` and
`Noise_<NN|NK|KK>_JimichiVKO1_JimichiKuznyechikMGM_Streebog256`. Both are custom combinations.
GOST's hashed VKO, distinct public/result sizes, hash, cipher and HKDF-HMAC-Streebog depart
from standard Noise algorithms. Neither profile claims standard wire interoperability or an
independent proof of this exact composition. Legacy E2E formulas above remain unchanged.

Production handshake messages and transport ciphertexts are at most 65535 bytes. A 16-byte tag
allows 65519 plaintext transport bytes. Oversize input fails before processing or nonce advance.
`CipherState` uses zero prefix and LE64(n), rejects MaxUint64 and advances only on success.
It is shared by actual links, handshake cipher operations and tagged standard-vector transport.
Both split methods commit only after complete success and release handshake secrets. Statics
remain borrowed. Patterns and persistent public state are copied; only canonical N/NN/NK/KK are
accepted, and their hfs variants where the suite has a KEM. Production rejects external MixHash and
Bound calls.

The `noisevectors` adapter changes only fixed ephemeral inputs, AEAD to standard ChaChaPoly,
and cipher metadata. Public `NewNoise` and `SplitTransport` run the same production transitions
for Cacophony NN/NK/KK ciphertexts, final hash and transport vectors. Independent fixtures use
both production providers directly. These composition checks do not independently prove the
primitives, and standard vectors do not validate GOST.

### Hybrid link handshake

On c25519 the link handshake is hybrid by default: one ML-KEM-1024 exchange on an ephemeral key joins
the X25519 agreements. The construction is the Hybrid Forward Secrecy extension
([noise_hfs_spec](https://github.com/noiseprotocol/noise_hfs_spec), revision 1, sections 4 and 5; its
status is unofficial/unstable): the tokens e1 and ekem1 in the same patterns. The measure is switched
by the KEM of the link (the flag -link-kem: suite, mlkem1024, none); GOST has no KEM and its link stays
as it was.

| Pattern | Pre-messages | First message | Second message |
|---|---|---|---|
| NNhfs | none | e, e1 | e, ee, ekem1 |
| NKhfs | <- s | e, es, e1 | e, ee, ekem1 |
| KKhfs | -> s, <- s | e, es, e1, ss | e, ee, ekem1, se |

| Token | Sender | Receiver |
|---|---|---|
| e1 | (seed, ek) = GenerateKEM; send EncryptAndHash(ek) | ek = DecryptAndHash |
| ekem1 | (K, ct) = Encapsulate(ek); send EncryptAndHash(ct); then MixKey(K) | ct = DecryptAndHash; K = Decapsulate(seed, ct); MixKey(K) |

The name is `Noise_<NN|NK|KK>hfs_25519+MLKEM1024_JimichiXChaChaPoly_SHA256`. MixKey(K) is the same
`NoiseKDF2(ck, K)` the agreements use; there is no combiner of our own.

h and ck step by step, H = SHA-256, Enc(n, x) = the AEAD under the current k, number n and AD = h:

| Step | ck, k | h |
|---|---|---|
| start | ck = h = H(name) | H(h, prologue); NK: H(h, S_R); KK: H(h, S_I), H(h, S_R) |
| e | | H(h, e_I) |
| es (NK, KK) | NoiseKDF2(ck, DH), n = 0 | |
| e1 | | c1 = Enc(0, ek), H(h, c1); NN has no key yet: H(h, ek) |
| ss (KK) | NoiseKDF2(ck, DH), n = 0 | |
| payload 1 | | c2 = Enc(n, zeros), n = 1 in NK and 0 in KK, H(h, c2); in NN the zeros are clear |
| e | | H(h, e_R) |
| ee | NoiseKDF2(ck, DH), n = 0 | |
| ekem1 | after sending, NoiseKDF2(ck, K), n = 0 | c3 = Enc(0, ct) under the key from ee, H(h, c3) |
| se (KK) | NoiseKDF2(ck, DH), n = 0 | |
| payload 2 | | c4 = Enc(0, zeros), H(h, c4) |
| Split | i2r, r2i = NoiseKDF2(ck, nil) | SID = h |

- The KK order follows the text of section 5: e1 goes after the first token that gives a key, "so that
  the public key will be encrypted". The IKhfs row of the table in that section agrees; its KKhfs row
  (e, e1, es, ss) does not, and under it ek would travel in the clear. The word "hfs" where the text
  means e1 is a misprint. The order of the table gives the same Split keys and another h, so the tests
  compare h and the messages, not the keys alone.
- Section 4 does not state the order inside ekem1. It is derived: the receiver needs ct before MixKey,
  so ct opens under the earlier key, and the sender encrypts it before MixKey.
- ek and ct enter h and do not enter ck. K itself depends on ek (FIPS 203, algorithm 17). A substituted
  ek or ct is caught by the tag c4 before the initiator gets a link.
- The initiator does not confirm the SID of the responder: the first frame opens with empty associated
  data and confirms ck only. The SID of a responder must not serve as a channel binding; link drops it.
- One attempt per seed. When the initiator of a hybrid handshake does not take the second message, for
  whatever reason, the state is closed: seed, e, ck and k are released, and a retry returns ErrState. An
  ephemeral pair serves one execution (SP 800-227, 4.2). This is the exception to the rule that a
  refusal changes nothing; the classical patterns allow a retry as before. The hybrid KK handshake keeps
  the same rule.
- The modulus of ek is checked in Encapsulate, when the answer is written. In NK and KK garbage never
  reaches the KEM: a tag fails first. The first NN message has no tag, and any message with a valid ek
  costs the responder one encapsulation.
- Either side refuses a K whose size is not SecretSize, so a KEM that hands out less never passes for a
  hybrid.

Lifetimes: the seed lives in secmem from the writing of the first message to the reading of the second,
K only until MixKey; both are released on completion, on an error and on Close. Copies inside the
library remain ("Known gaps").

The security argument, with C the ck before ekem1; the step NoiseKDF2(C, K) starts with PRK = HMAC(C, K):

| | The curve falls, ML-KEM holds | ML-KEM falls, X25519 holds |
|---|---|---|
| The adversary knows | the recording, every agreement, C, ek, ct | the recording and K |
| Step 1 | K is indistinguishable from random: IND-CCA2 (FIPS 203, 3.2) | C is pseudorandom after ee, the assumption Noise already makes |
| Step 2 | the secret is the HMAC message, the key C is known and always 32 bytes: HMAC as a swap-PRF ([eprint 2023/861](https://eprint.iacr.org/2023/861), theorem 11) | the secret is the HMAC key: an ordinary PRF (the same paper, theorem 10) |
| Step 3 | se, Split and the frame keys: a PRF on a secret ck | the same |
| Result | the frame keys stay closed | no worse than the classical link |

A combiner over the ciphertexts (SP 800-227, 4.6.3) is not needed: no hybrid KEM is offered outside, an
ML-KEM pair serves one handshake, and a changed ek or ct breaks h. No "NIST-approved combiner" is
claimed: Noise extracts the secrets along a chain, not all at once (SP 800-227, 4.6.2). The nearest
published results are the nested combiner N ([eprint 2018/903](https://eprint.iacr.org/2018/903), 3.3)
and PQNoise ([eprint 2022/539](https://eprint.iacr.org/2022/539)); neither covers these patterns
literally.

Assumptions:
- no proof of NKhfs and KKhfs themselves with X25519 and ML-KEM was found; the argument above is a
  composition;
- HMAC-SHA-256 is a PRF both by its key and by its message, against a quantum adversary as well;
- XChaCha20-Poly1305 stands in for a Noise cipher, as in the classical profile;
- HFS is not a standard; the KK order and the order inside ekem1 are chosen as stated above;
- the generator of the OS is sound: GenerateKEM and Encapsulate draw from crypto/rand, and the strength
  of at least 256 bits FIPS 203 (3.3) requires for ML-KEM-1024 is not checked;
- static keys are not hidden from an adversary who broke the curve: ek is encrypted under the key from
  es, so the tag c1 tests a candidate node key, and the envelope around it opens as well, with the address
  of the initiator inside;
- the authentication of a node stays on X25519 and Ed25519. The measure does not stop an adversary who
  breaks the curve during the handshake: that takes post-quantum signatures
  ([#259](https://github.com/jimichi-org/jimichi/issues/259)) and a static KEM in NK and KK
  ([#263](https://github.com/jimichi-org/jimichi/issues/263)).

Known answers: the full messages, h and ck after every token and the Split keys of the three patterns
were computed by a separate Python implementation (FIPS 203 from the text of the standard, X25519 and
ChaCha20-Poly1305 of the cryptography package) and are kept in noise/testdata/hybrid.json; the link
tests pin the same handshakes under the real prologue.

### Envelope of the first message

The first message of NK and KK is the payload of a one-way Noise message to the link key S_R of the
responder, so that the wire carries neither the version, the mode and the address of the initiator nor its
ephemeral key (ARCHITECTURE, "Link encryption"). NN has no key to seal to and goes without.

| Step | ck, k | h |
|---|---|---|
| start | ck = h = H(name) | H(h, prologue), H(h, S_R) |
| E0 | | H(h, E0) |
| es | NoiseKDF2(ck, DH(e0, S_R)), n = 0 | |
| payload | | c = Enc(0, header \|\| M1), H(h, c) |

- The name is `Noise_N_25519_JimichiXChaChaPoly_SHA256` or
  `Noise_N_JimichiVKO1_JimichiKuznyechikMGM_Streebog256`, the prologue
  `jimichi/link/open/v1/<suite> | 00 | wire.Version`.
- It takes the provider operations of the handshake and adds none. The end-to-end profile refuses the
  pattern, as it refuses the hfs ones, and Split of N returns ErrState: no frame key comes from it.
- E0 is a pair of its own. The ephemeral key of the handshake inside is another one, so no value of the
  envelope is used twice. e0 lives in secmem until the message is made. Both sides work on the envelope
  under Secret (section "Memory"). The responder zeroes the buffer it opened the header and M1 into. Copies of the address in the prologue of the handshake and in the lookup of
  the roster, and the header and M1 at the initiator, are not zeroed and stay on the heap until the memory
  is reused. There is no secret key in them.
- S_R serves two protocols, N and NK or KK. Noise, 14 (Static key reuse) allows that only when the uses
  cannot be confused. Here the outputs of DH go into HKDF alone, under a ck that starts from H of another
  name and with other ephemeral keys, and no DH output leaves the machine. With UKM=1 on GOST the es of
  the envelope is like the es of NK: a one-time key of the initiator on one side.
- The key of the envelope seals one message, 2064 bytes on c25519 and 2032 on GOST, 127 blocks there, far
  below the limit of a key ("Message limit of a key").
- Nothing binds the envelope to the message inside, and nothing has to. Whoever opened one can only be the
  responder, and M1 put into another envelope is the same M1: its es is to S_R, so it opens at that node
  alone. The responder tells a copy by E0 (ARCHITECTURE, "Link encryption"), so M1 in a new envelope is not one
  to it. Making that takes M1 in the clear, which its author has, and so does the holder of the responder's
  link key.
- What the envelope proves is that its author knows S_R, a public key. It authenticates nobody and has no
  forward secrecy: whoever takes the link key of a node later, or breaks the curve, reads the header of
  every recorded message to it. The frames do not open by that. There is no KEM in it, on a hybrid link
  either; a static one is planned ([#263](https://github.com/jimichi-org/jimichi/issues/263)).
- E0 itself is a point of its curve and is not hidden to look random ([#74](https://github.com/jimichi-org/jimichi/issues/74)).

Known answers: noise/testdata/oneway.json and link/testdata/link.json, computed by the Python
implementation from the text of PROTOCOL. The Split keys and the frames in link.json are those the link had
before the envelope, since ck never takes the header.

### KK handshake

- The initiator is the side whose identity key is smaller in a byte-wise comparison. Equal keys,
  or the own queue in the peer's card, are refused. There are no simultaneous initiations.
- Before a session the peer's key is checked by a trial agreement of a one-time pair with it under
  the context `e2e/check` (the one-time public key, the peer's key). The output and the one-time
  key are released at once, and the identity key takes no part; a key the agreement refuses
  means the card is refused.
- The rest of this section is the classical handshake: GOST always, c25519 with -e2e-kem none. The hybrid
  one, the default on c25519, is in the next section; the session rules in the table below hold for both,
  and the differences in receiving are there.
- Name `e2e/kk` (exchange `noise/e2e/kk`), prologue `[0x03, the initiator's card, the responder's
  card]`, pre-messages: the initiator's key S_I, then the responder's key S_R.
- The first byte of the prologue is the version of the end-to-end session, 0x03 being the tree of record
  keys and a renewal of the keys inside the session. It enters h, so a client of another version refuses kk1
  itself, not data records: 0x02 knew no renewal and would refuse a record with a part of one.
- Bound operations atomically MixHash([record kind]) with each handshake message: the kind enters h, the ad and every key
  after it.
- kk1: `01 | E_I | c1`, kk2: `02 | E_R | c2`; c is EncryptAndHash of L zero bytes. On reading the
  payload must be all zeroes.
- A side spends 4 Agree, 3 MixKey, 4 DeriveKey (2 message keys and 2 in Split), 16 transcript
  hashes and 1 GenerateEphemeral on the handshake; the check of the peer's key adds one more
  GenerateEphemeral and Agree per session.

| Formula | c25519 | GOST |
|---|---|---|
| output of a DH token, th = the hash of the `noise/dh` context | `HMAC(HMAC(th, X25519(a, B)), label(agree) \|\| 0x00 \|\| th \|\| 0x01)` | `KDF(VKO(a, B, UKM = th[0:8]), label(agree), th)` |
| ck from the second token on | `HMAC(HMAC(ck, sec), label(mix) \|\| 0x00 \|\| th \|\| 0x01)` | `KDF(ck, label(mix), th \|\| sec)` |
| message key, Split, tree node, record key | `HMAC(key, label(purpose) \|\| 0x00 \|\| th \|\| 0x01)` | `KDF(key, label(purpose), th)` |
| record cipher, nonce 0 | XChaCha20-Poly1305: subkey HChaCha20(k, 0^16), ChaCha20-Poly1305 with nonce 0^12 | Kuznyechik-MGM, nonce 0^16 |

Session states: handshaking, established, confirmed (the responder after the initiator's first
data record), stale. The epoch grows with every change of session.

| Rule | Initiator | Responder |
|---|---|---|
| handshake record | kk1 is offered until the mailbox has stored it | kk2 is offered until the mailbox has stored it or the initiator's first record has arrived |
| waiting | kk2 is awaited for 60 s from the moment kk1 was stored and for 7.5 min at most from the moment it was written, stored or not, by the wall clock or the running time of the host, whichever says so first, otherwise a new handshake with a fresh e_I | none |
| copies | a kk2 equal byte for byte to the accepted one is a copy; any other kk2 is refused without a change of state | a kk1 equal byte for byte to the accepted one is a copy; a kk1 whose E_I is in the ring of the last 64 seen (filled after a successful Open, the oldest pushed out) is a replay |
| new handshake | after going stale, or when the record numbers ran out | a fresh kk1 that opens replaces the session if there is none, it is unconfirmed, it is stale or its keys are older than P + 7.5 min ("Renewal of the keys"); otherwise it is refused, and no message is sealed until a record of the initiator opens or a new session comes. A part of a hybrid kk1 that is not whole yet does the same, but for 32 fetches more at most; each further part of it starts them over. The two together at most 3 times per epoch, since the mailbox picks the end |
| first records | right after kk2 a data record (real or dummy): the confirmation for the responder; may answer an opened ask of the responder with a new record | real messages only after the confirmation, dummies at any time; every dummy before the confirmation carries an ask |
| going stale | 450 answered fetches (90 s at a 200 ms period) without an opened record of the responder | the same without a record of the initiator; a stale responder seals nothing, so the initiator goes stale too and starts a handshake the responder will accept |

An opened record clears staleness. A session in which each side puts a record more often than
once in 90 s does not go stale; the schedule of records is set by the conversation driver
(ARCHITECTURE, subsection "Conversation").

The payload security levels from the Noise table for the KK pattern, and what the rules do with
them:

| Message | Authentication | Confidentiality | Rule |
|---|---|---|---|
| kk1 | 1: key-compromise impersonation (KCI), whoever holds the responder's key forges a kk1 in the initiator's name; replayable | 2 | no data; the ring catches a replay; KCI, a replay of an old kk1 outside the ring and a kk1 the mailbox held back and never handed out reset only a session that is absent, unconfirmed, stale or with keys older than P + 7.5 min ("Renewal of the keys"): the data keys need se = DH(s_I, e_R), without them no confirmation comes, so the responder seals no message, and any other live session cannot be reset, only its messages wait: for the next record of the initiator, after a part of a hybrid kk1 for 32 fetches at most, up to 3 times per epoch |
| kk2 | 2 | 4 | no data |
| data | 2 | 5 | the ratchet on top |

- Unknown key share and identity misbinding: both cards are in the prologue, both static keys in
  the pre-messages.
- Reflection: the directions have different Split keys and a direction byte in the context of
  every tree node and every record key, and the record kind enters h.
- Identity hiding: KK sends no static keys.
- A restart with the same identity (the -peer client with -vault): the ring of the last 64 kk1
  lives in the memory of the process, so after a restart every old kk1 is outside it, and under the
  same static key it opens again, where a new key used to refuse it. A restarted responder
  without a session takes an old kk1 from its queue, or one the mailbox replays, since it keeps
  records as long as it likes, answers kk2 and enters an unconfirmed session. This reveals no key:
  the data keys need se = DH(s_I, e_R), and the initiator's ephemeral key of that kk1 is long
  erased. An unconfirmed responder seals no real records, and a fresh kk1 of the initiator replaces
  the unconfirmed session, so the recovery takes as long as without the replay while the mailbox is
  not active. A mailbox that slips stored kk1s in after every fresh one keeps the responder
  unconfirmed for as long as it does so: the responder refuses a kk1 only under a confirmed session
  that is not stale. This is a denial of service of the same class as dropping records at the same
  mailbox; it reveals no key and no record.

### Hybrid KK handshake

On c25519 the end-to-end handshake is hybrid by default: the KKhfs of the link ("Hybrid link handshake")
through the same production profile of noise, with one ephemeral ML-KEM-1024 pair per handshake. The
client's -e2e-kem turns the measure on: suite (the default), mlkem1024 or none. GOST has no KEM, and an
explicit mlkem1024 is refused there. After Split the ratchet is the same ("Hash ratchet").

```
P  = TranscriptBytes(c25519, "e2e/kkhfs", 0x03, the initiator's card, the responder's card)
m1 = E_I (32) | Enc(ek) (1584) | Enc(110 zeroes) (126)     1742 bytes     e, es, e1, ss
m2 = E_R (32) | Enc(ct) (1584) | Enc(110 zeroes) (126)     1742 bytes     e, ee, ekem1, se
i2r, r2i = Split;  SID = h
```

- The name is that of the link: `Noise_KKhfs_25519+MLKEM1024_JimichiXChaChaPoly_SHA256`. The prologue, which
  enters h, and the static keys keep the two apart: a client has no static key in the link, and its
  identity key never goes there. 0x03 is the version of the end-to-end session, the same as in the classical
  prologue.
- Here the order of the tokens is also a condition of indistinguishability: an ek in the clear can be told
  from random bytes (its coefficients are below 3329), and a record must be ciphertext without structure.
  ek is closed by the key from es, ct by the key from ee.
- The SID is confirmed both ways: to the initiator by the tag of the second message, to the responder by the
  first data record that opens, since the SID is in the context of every record key. The reservation the
  link makes about its SID does not apply here.

A message is longer than a record, so it goes as five records of the same size as before:

| Offset | Bytes | Field |
|---|---|---|
| 0 | 1 | kind, 0x01 (kk1) or 0x02 (kk2) |
| 1 | 32 | E of the sender, one for the five records |
| 33 | 1 | number of the part i, 0 to 4 |
| 34 | 342 | the bytes of the message from 32 + 342i |
| 376 | 16 | tag |

```
fk      = Agree(s, S of the peer, NewContext(e2e/part/key, 0x03, the initiator's card, the responder's card))
tag kk1 = DeriveKey(fk, e2e/part/tag, NewContext(e2e/part, record[0:376]), 16)
tag kk2 = DeriveKey(fk, e2e/part/tag, NewContext(e2e/part, E_I, record[0:376]), 16)
```

- The tag guards the assembly and the one-time seed, not the contents: without it anyone with the card would
  put together five parts of its own and burn the handshake. It also binds the record kind and E_I.
- fk is the same for a pair of cards, comes from the identity key only and is not stored: one agreement for
  the writing of the own five parts and one for every part received. A leaked fk lets tags be forged, which
  is a denial of service, and gives neither a key nor authenticity.
- One secret ss = DH(s_I, s_R) enters fk and the token ss. In both it stands as the message of HMAC, and the
  HMAC keys differ: the public hash of the context in fk, the secret ck in the token. Under the swap-PRF
  assumption the link makes as well, the outputs are independent.

Receiving a record of kind 01 or 02, the first row that fits:

| No. | Condition | Outcome |
|---|---|---|
| 1 | a kind this role does not take, or i above 4 | does not open |
| 2 | E is the accepted one | one of the five accepted records byte for byte: a copy; otherwise it does not open, and no tag is computed |
| 3 | an initiator that awaits no kk2 | does not open |
| 4 | kk1, E_I is in the ring of those seen | a replay, no tag is computed |
| 5 | the assembly holds part i under this E already | the same bytes: a copy; otherwise it does not open |
| 6 | the tag does not match | does not open, the assembly stays |
| 7 | E is not the one of the assembly | the assembly starts over with this part |
| 8 | fewer than five parts | a part is taken; the session does not change, and it does not count as a record of the peer |
| 9 | all five | the assembly is erased, and the message is read whole |

- There is one assembly. The records of an earlier kk1 come first in the queue, and the parts of an earlier
  kk2 do not pass the tag under the new E_I.
- The message does not open at the responder: the previous session stays whole. It opens under a confirmed
  session that is not stale: refused without a KEM call. The modulus of ek is checked while kk2 is written,
  and a bad ek is a record that does not open.
- Any failure of the second message at the initiator, one of its own included, closes the state: the seed
  serves one attempt. The initiator starts a new handshake at once.
- A failure of the responder before kk2 is ready leaves the previous session, the epoch and its kk2 alone.
- A side spends 4 NoiseDH, 6 NoiseKDF2, 6 Agree and 10 DeriveKey (the tags of its five records and of the
  five of the peer) and 1 GenerateEphemeral on the handshake, and GenerateKEM and Decapsulate at the
  initiator or Encapsulate at the responder. A record of a stranger costs 1 Agree and 1 DeriveKey.

The security argument follows that of the link; C is ck before ekem1, that is after es, ss and ee:

| | The curve falls, ML-KEM holds | ML-KEM falls, X25519 holds |
|---|---|---|
| The adversary knows | the recording, every agreement, C, ek, ct, fk and the tags | the recording and K |
| Session key | K is indistinguishable from random, HMAC as a swap-PRF; se, Split and the key tree are a PRF on a secret ck | C is pseudorandom after es, ss and ee, HMAC as a PRF by its key |
| Authentication | none against an adversary active during the handshake; what was recorded before stays closed | es, ss and se, as in the classical KK |
| Tag and fk | can be forged: a refusal of service only | rest on ss |
| Result | the contents stay closed | no worse than the classical KK |

- Under the keys derived before K go only ek, ct and zero payloads, no data.
- The assumptions are those of the link; there is no computational proof of KKhfs itself with X25519 and
  ML-KEM. The symbolic model formal/kkhfs.pv ([formal/README.md](../../formal/README.md)) checks both
  columns for the session keys: with every agreement given to the adversary the keys of a session both
  sides agree on stay secret, with every decapsulation key given secrecy, forward secrecy and the origin
  of kk1 hold. The agreement of the two sides on the transcript, the parts and their tags are not
  modelled.
- Identities are not hidden from an adversary who broke the curve, as in the classical KK. Whoever knows s_I
  or s_R, from an opened volume as well, or broke the curve, can check that records belong to a pair of
  cards. For kk1 it was so in the classical handshake too; kk2 is now checked by its tag without an
  ephemeral key.
- Every renewal of the session keys brings a fresh K ("Renewal of the keys"). A client has no static KEM key, so
  the measure does not stop an active
  adversary who breaks X25519 during the handshake and holds both cards.

Known answers (e2e/hybrid_vectors_test.go): the cards, the prologue, fk, the tags, the hashes of the ten
records, the SID, the Split keys and the first data records were computed by a separate Python
implementation, the one used for the link.

### Hash ratchet

Each direction has a binary key tree of depth 32 and a number n. A leaf is a record number, the root is
i2r or r2i from Split. The construction is GGM (Goldreich, Goldwasser, Micali, 1986); MLS uses it the
same way: RFC 9420, sections 9 (Secret Tree) and 9.2 (Deletion Schedule).

```
node (l, first) covers the numbers first .. first + 2^l - 1, the root is (32, 0), leaf n is (0, n)
ctx     = NewContext(e2e/tree, SID, [d], u8(l), u32be(first))     d: 0x01 i2r, 0x02 r2i
left    = DeriveKey(node, e2e/tree/left,  ctx, 32)      node (l-1, first)
right   = DeriveKey(node, e2e/tree/right, ctx, 32)      node (l-1, first + 2^(l-1))
mk_n    = DeriveKey(leaf n, e2e/step/key, NewContext(e2e/step, SID, [d], u32be(n)), 32)
record  = 03 | u32be(n) | AEAD(mk_n).Seal(nonce 0, inner, ad = 03 | u32be(n))
inner   = flags (bit 0: dummy, bit 1: ask, bit 2: part of a renewal, the rest 0) | u16be(length) | body | zeroes, 371 bytes in all
```

- The state of a direction is one secmem buffer of 33 slots, 32 bytes each. Slot l from 0 to 31 holds a
  node of level l if bit l of 2^32 - n is 1; the held slots together cover the numbers from n on and
  none below. Slot 32 holds the root before the first descent, and at the sender the prepared leaf n
  after it.
- A descent to a number m >= n goes from the held node that covers m down to leaf m. The right nodes left
  beside the path go into a new buffer, the nodes of the path are released as soon as their children
  are derived, and the skipped left ones are never derived. The old buffer is released on success.
- After record n the buffers of the session hold nothing from which the key of number n or a lower one
  derives. The copies the libraries make on the heap are under "Known gaps". The symbolic model
  formal/tree.pv checks this at depth 3: a disclosed record key or leaf opens its own record only, a
  disclosed state no record up to its number and every later one.
- The sender assigns n when it seals and never uses it twice; a repeated record is a copy of the
  same bytes. The last number is 2^32 - 2: past it the session ends and the initiator starts a new
  handshake.
- The receiver keeps the next expected number and a bitmap of the 64 numbers below it:
  - a number below the expected one with its bit set: a copy;
  - a number below the expected one without its bit, or below the bitmap: a late record;
  - number 2^32 - 1: past the last number, refused;
  - otherwise a descent to leaf n into a new buffer, the record is opened, and only on success does
    the state change (the skipped numbers count as lost). Skipped keys are not stored.
- A gap in the numbers of any length does not break the session. A forged number costs at most 65
  DeriveKey and one Open, twice as much while a renewal holds the next receiving tree ("Renewal of the
  keys"), and leaves the state as it was.
- The cost depends on the number, L being the count of trailing zero bits of n:

| Case | DeriveKey | Hash |
|---|---|---|
| seal, the leaf prepared | 1 | 1 |
| preparing leaf n >= 1 (`Prepare`) | 2L, 2 on average | L, 1 on average |
| preparing leaf 0 | 64 | 32 |
| receiving in order, n >= 1 | 2L + 1, 3 on average | L + 1 |
| receiving, the worst number: the first record / later ones | 65 / 63 | 33 / 32 |

- So the sender derives the leaf of the next number ahead, after the request went out (`Prepare`), and
  before a send every seal costs the same: 1 DeriveKey, 1 Hash, 1 Seal. Without the preparation the seal
  does the descent itself.
- A dummy record is empty unless it carries a part of a renewal of the keys (bit 2, the next section).
  Non-zero padding, extra flag bits, a length above 368 and any other dummy with a body are refused. A real
  record and a dummy one cost the same provider calls.
- Bit 1 (ask) is set only together with bit 0 and only in the r2i direction: every dummy of the
  responder before its confirmation carries it. Its confirming record may have been lost at the
  mailbox when handed out, and the initiator may answer with a new record (ARCHITECTURE,
  "Conversation"). Flags 02 and an ask in a record of the initiator are refused as a record that
  does not open, without a change of state. The bytes of records without bit 1 are as before.
- A discarded seal (a drain slot of the conversation): the sender seals a dummy with the work of an
  ordinary record, from the same leaf n but with the direction d | 0x80 and, for n, a counter of such
  seals in `e2e/step`, and erases the result. The leaf and n stay, so the numbers run on and
  the receiver sees nothing of it. The direction gives this key to no record, the counter gives it
  to one seal. A confirming record still due and an open ask stay as they were.
- Forward secrecy per record: the nodes of the path are erased, and the ones left are no ancestors of a
  used leaf. It rests on what a key chain rests on: DeriveKey as a PRF.
- The tree gives no post-compromise recovery: a stolen state opens every later record of the direction. The
  renewal of the keys gives it (the next section). A gap in the numbers leads to no new handshake.

### Renewal of the keys

Once every P (-renew-every of the client, 60 s by default) the initiator runs one more KK handshake with the
responder, between the same identities and inside the session, and the keys of both directions change on the
way. A renewal has no key schedule of its own: it is the pattern of the start of the session under its own
name and prologue. With a KEM in the card it is KKhfs only, without one KK only; anything else is an error
before the first record, and nothing falls back: a classical renewal would leave the new keys to the curve
alone.

```
KK:      noise.New, name e2e/kk/renew, prologue [0x03, the initiator's card, the responder's card, SID, u32be(t)]
KKhfs:   noise.NewNoise, prologue TranscriptBytes(c25519, "e2e/kkhfs/renew", the same parts)
A(t), B(t) = the two messages of the pattern with an empty payload
i2r', r2i' = Split;  SID' = h;  the trees of "Hash ratchet" under SID', at once taken down to the current number
```

| | c25519 without a KEM | GOST | c25519 with ML-KEM-1024 |
|---|---|---|---|
| A and B, each | 32 + 16 = 48 bytes | 64 + 16 = 80 | 32 + 1584 + 16 = 1632 |
| parts | 1 | 1 | 5: four of 363 bytes and one of 180 |

- SID is the SID of the keys being renewed, t the number of the attempt within the session, from 1. So an A
  of earlier keys, of another session or of another attempt does not open.
- The messages travel in parts, in the body of dummy records (flags 0x05) under the AEAD of the session. The
  count, the size, the kind and the numbers of the records are those without a renewal; what is put and when
  is in ARCHITECTURE, "Conversation", the bytes and the states in PROTOCOL.
- The record numbers are not reset by the change. A new tree holds only the numbers from the current one on:
  the leaf of the last number taken is erased and there is no root.
- The initiator goes over to the new sending keys once B opened: the tag of B under h confirms the responder.
  The responder changes both trees once the first record under the new one opened, and holds the old ones and
  the new ones until then. The initiator erases its old receiving tree at the first record of the responder
  under the new one.
- A record is tried under the current tree, and if it does not open under the next one, if there is one. Only
  success changes the state. A foreign record then costs up to 2 x 65 DeriveKey and two Open.
- An attempt has one ephemeral pair, with the KEM one KEM pair and one decapsulation, and the initiator reads B
  once: any error closes the handshake, the old keys work on, and the next attempt, with a fresh pair and
  t + 1, comes no sooner than 10 s later. The responder reads an A at most once in 10 s. t is spent only when A
  opened and the answer is built, so a foreign A with a large t does not move the counter; an ek that fails the
  modulus check of FIPS 203, 7.2 spends t as well, since a second reading makes it no better.
- An A with a larger t that opened, or a kk1 that was taken, erases the next trees of the responder and its B
  before the new ones are built: the initiator takes a new attempt only after it gave the last one up, and it
  sealed nothing under those keys.
- The cost of a renewal for a side: 4 agreements, with the KEM also GenerateKEM and Decapsulate at the
  initiator or Encapsulate at the responder, and up to 128 DeriveKey for the two trees. All of it runs after
  the request went out, one piece a tick at most; taking a record only stores the part.

The age of the keys. Material older than P + 15 min is erased, whether a renewal completed or not, and an
ordinary handshake starts.

- The age runs from the making and not from the change: at the initiator from the writing of A (for the first
  keys from the writing of kk1), at the responder from the reading of the A it answered (for the first keys from
  taking kk1). The age of a session is that of the oldest material it holds, and it changes once a renewal is
  complete. Otherwise whoever delays the change would lengthen the life of the keys copied before it.
- The time counts by the wall clock and by the running time of the host, whichever ends first.
- A responder whose keys are older than P + 7.5 min takes a fresh kk1 over a live session as well: the
  initiator erases its keys first.
- With -renew-every 0 there are neither renewals nor the bound; a side answers a renewal of the other one.

What a renewal gives a client whose memory was copied, once access to it is lost:

| Copied | The adversary from then on | What it does not know | Records closed |
|---|---|---|---|
| the trees, the keys of a renewal, a handshake under way | reads | e of both sides, se and ss | yes |
| the same | substitutes | the same; without the identity key it neither answers nor starts | yes, by the time below |
| the whole memory with the identity key | reads | ee of the fresh e, with the KEM also K | yes |
| the same | substitutes | nothing | no ([#160](https://github.com/jimichi-org/jimichi/issues/160)) |
| access stays | anything | nothing | no |

| Closed when, S being the length of a renewal | A copy between two renewals | A copy in the middle of one |
|---|---|---|
| records arrive and the adversary only reads | after the next renewal, P + S at most | after the one that follows, P + 2S at most |
| whatever the mailbox and an adversary without the identity key do | P + 15 min | 2(P + 15 min) |

- Whoever substitutes without the identity key makes renewals fail: a false part ahead of the real one, a part
  of an attempt with a large t, a record far ahead by its number. That gives it no key, and the lower row holds.
- With a copy of a handshake under way or of the next trees such an adversary takes one side over to itself,
  but the next renewal needs the identity key: s_R for es at the responder, s_I for ss at the initiator.
- A renewal reveals nothing of the past: the spent nodes of the trees were erased before it.
- The generator. e, the seed and m come from crypto/rand. On Linux getrandom of the vDSO keeps the state of the
  generator in the memory of the process, and the kernel changes its key on a timer once in 60 s (Linux 6.12,
  drivers/char/random.c). If the copy has that state too, the adversary knows e of the next minute, and the
  times of the table count from the copy plus 60 s.
- The argument is one of composition: each renewal is a KK of its own with its own prologue under the keys of
  the session. The models formal/renew.pv and formal/reader.pv check the classical renewal against a holder of
  the old keys; there is no model of the renewal with a KEM and no computational proof.
- `cmd/lab -set renewal` measures the upper row on the code of the session, for a copy that only reads
  (EXPERIMENT, block 4); its series is planned.

### Client keys

| Key | Made by | Where | Lives |
|---|---|---|---|
| client identity key (static agreement key) | GenerateEphemeral at start; with -vault DerivePair from the volume key at every init or unlock (section "Container") | secmem | until the process ends |
| fetch capability F | crypto/rand; with -vault DeriveKey `vault/fetch` from the volume key | secmem; a copy in every request on the client heap and in the clear at the mailbox | until the -peer client process ends |
| volume password (-vault) | the body of PUT /vault/init or /vault/unlock | secmem; a copy in the read buffer of the net/http connection and in the body buffer of cmd/client ("Known gaps") | in secmem until the end of Prepare or Open at the caller, not only until PasswordKey; the body buffer is cleared once copied into secmem |
| k_s and the volume buffer of a draft (-vault) | Prepare at init | secmem | until the write of the container, a write that reached the link without ending, or the stop |
| buffer of the opened volume (-vault) | Open at unlock | secmem | until Parse, which copies the contact card out |
| one-time key of the card check | GenerateEphemeral | secmem | one agreement when a session is made |
| e_I | GenerateEphemeral | secmem | until kk2 or a new handshake: the wait for kk1 to be stored plus 60 s, at most 7.5 min from the writing of kk1 (ARCHITECTURE, subsection "Conversation"), longer only while the client cannot act (LIMITATIONS) |
| e_R | GenerateEphemeral | secmem | the writing of kk2 only |
| ML-KEM seed of the initiator (hybrid) | GenerateKEM | secmem | as long as e_I |
| K (hybrid) | Encapsulate, Decapsulate | secmem | until MixKey |
| e_I, ck and the seed of a renewal | GenerateEphemeral, GenerateKEM | secmem | from the writing of A to the reading of B, no longer than the keys of the session: P + 15 min from the making of the oldest |
| e_R of a renewal | GenerateEphemeral | secmem | the reading of A and the writing of B |
| the next trees of a responder, the next receiving tree of an initiator | Split, DeriveKey | secmem, buffers of nodes | until the first record under them, the answer to the next attempt, a kk1 taken or the end of the age |
| fk, the key of the part tags (hybrid) | Agree from the identity key | secmem | the writing of five parts or the check of one; not stored, but derived again and the same for a pair of cards |
| Agree outputs, ck, handshake message keys | Agree, MixKey, DeriveKey | secmem | one step |
| nodes of the key tree, 33 slots per direction | Split, DeriveKey | secmem, one buffer of 1056 bytes | a node of level l until a record whose number it covers, so 2^l records at most, and P + 15 min from the making of the keys at most; the root until the first descent |
| leaf of the sender's next record | DeriveKey | secmem, slot 32 of the same buffer | from `Prepare` until the number is sealed |
| mk_n | DeriveKey | secmem; on c25519 a copy in the AEAD struct | one Seal or Open, then Destroy |
| bodies of outgoing messages (no key, but plaintext) | Send of the conversation | secmem, slots of the one buffer of the outbox, 256 x 368 bytes; in the plaintext of a record under secmem.Secret while it is sealed | until the mailbox has stored the record (PutStored) or the conversation ends; the slot is zeroed under zeroing and used again, the buffer released at the end |

An established session holds the identity key and two buffers of nodes; the initiator also holds e_I and ck
until kk2, in the hybrid the seed and a message key as well; a descent adds a new buffer of nodes, a node of
the path and its child while it runs. During a renewal the initiator holds, besides the two trees, as much as
until kk2 and then one next tree; the responder two next ones.

### Deniability

Claim: offline deniability for both parties. A session transcript (kk1, kk2 and every data
record), even together with the recipient's private keys, does not prove to a third party that
the sender took part in the session, unless the judge holds an independent trusted record of who
transmitted these ciphertexts and when. The two parties are symmetric peers: the sender can be the
initiator or the responder, so a forgery by either party in either role is the same procedure with
the labels swapped, and the check below covers the forger in both roles.

The perfect simulation argument:

1. Every byte of a transcript is a deterministic function of public values (both cards, E_I,
   E_R), the plaintexts and four Agree outputs: es, ss, ee and se. The context of each output is
   built from public values only: h at the token and the token byte.
2. Agree is symmetric under one Context on both suites: Agree(a, B, ctx) = Agree(b, A, ctx). The
   conformance tests of the providers check this (agreement both ways and the golden agreement
   vectors), and so do the vectors of the end-to-end layer: both sides of every DH token get one
   output.
3. The recipient knows its own static key and draws both ephemeral keys itself, with the same
   GenerateEphemeral the honest parties use. The sender's key enters two outputs, and the
   recipient computes each of them from its own side; the other two depend only on ephemeral
   keys it drew itself.

| Sender | Outputs with the sender's key | How the recipient computes them |
|---|---|---|
| initiator | ss = DH(s_I, s_R), se = DH(s_I, e_R) | Agree(s_R, S_I), Agree(e_R, S_I) |
| responder | es = DH(e_I, s_R), ss = DH(s_I, s_R) | Agree(e_I, S_R), Agree(s_I, S_R) |

4. The nonces are fixed, the handshake payloads are zero, and the transcript holds no other
   random value. So a forgery is distributed exactly like a genuine transcript with the same
   plaintexts, with no computational assumption, even for a judge handed both static keys.
5. Only a value that the sender alone can compute, that is a signature, would break this. Hence
   the rule under "Signatures": identity signatures never authenticate client messages.

The hybrid handshake adds values, and the recipient makes each of them itself:

| New value | How the recipient makes it |
|---|---|
| ek | GenerateKEM for either side |
| K, ct | Encapsulate for either side |
| fk, the tags | Agree(its own static key, the sender's key): both sides hold the key |
| es, ss, ee, se | the table above; NoiseDH is symmetric as Agree is and has no context |

- The KEM takes no long-term key: the seed and the randomness of the encapsulation are drawn by the code the
  honest parties run. A forgery is distributed like a genuine transcript here too, with no computational
  assumption. A tag is made with a key the pair shares and is no signature.
- A static KEM key in the card would need a new argument; there is none.
- A renewal of the keys adds one more handshake of the same kind: its prologue is made of the public SID and t,
  and e, the KEM and the agreements are those of the tables. The recipient forges it too, in either role.

The witnessed transcript condition: the argument speaks only of the bytes of a transcript. A
mailbox or an observer of the sender's link colluding with the recipient lifts the condition: a
log of put requests by circuit together with the binding of a circuit to the sender's address
(collusion with the entry or a correlation attack) is an independent record of who transmitted
the ciphertexts, and the simulation does not cover it.

The check: the lab/scenario package and `cmd/lab -set deny`.

- Genuine runs a real session of two identities. Forge builds a session with the same plaintexts
  holding the recipient's private keys only. Verify plays a transcript to a fresh session of the
  recipient: every record of the sender must open to the text it claims, every record of the
  recipient must come out again byte for byte.
- Both sides of the forgery are the production e2e session. The sender's side goes through the
  noise.Static interface: a stand-in key knows only the public half of the sender's key and
  answers every agreement with the agreement of the recipient's key, static or ephemeral, with
  that half (step 3). A wrapper over the CryptoProvider records the recipient's ephemeral key and
  hands it back for the check; the production API cannot set an ephemeral key.
- The check runs on both suites, on c25519 with the KEM and without it, with the recipient in both roles. The
  conversation goes through one renewal of the keys, and the last messages are under the new ones.
  The genuine and the forged transcript pass Verify and have the same structure: the same records by author,
  kind and size, the same clear header (the kind and the record number) and the same claimed texts. Two
  forgeries of one script share no ephemeral key and no record.
- The negative control: a forgery made with a fresh key in place of the recipient's passes Verify
  under that key, and under the recipient's key Verify refuses its first record, a cryptographic
  mismatch and not a check of names.
- In the hybrid the stand-in key answers NoiseDH as well, and besides the ephemeral key the evidence of the
  recipient carries the seed and ek when it initiates, or K and ct when it responds. The wrapper keeps Agree
  and NoiseDH apart: fk goes through Agree, and es, ss and se go through NoiseDH, and a key must be seen in
  both.
- A provider wrapper that sees every agreement sees the recipient's private key in the forgery,
  so the forgery goes through it, and sees the sender's private key in the genuine session and
  neither in the forgery nor in the checks. A test draws the sender outside lab/scenario and
  wipes its private key before the first call: the forgery still passes Verify.
- The report `artifacts/deny-<suite>-<time>.json` carries the verdicts with the record at which
  the control is refused, the assumption and the records in hex (the handshake records hold the
  public ephemeral keys), and no byte of a secret key: a test reads it as a closed schema and
  searches it for every piece of every secret of the run. It is a demonstration on concrete keys,
  not a measurement.

Not claimed: online deniability, that is against a judge acting together with the recipient
during the session; deniability of metadata (mailbox records, network observations, circuit
timings); a witnessed transcript; a sender's device compromised before the session. The symbolic
model formal/deny.pv ([formal/README.md](../../formal/README.md)) covers the classical handshake
with the earlier hash chain of record keys and takes step 1 as its structure: the transcript is built from public values, the plaintexts and the four agreements with the key
schedule the KK model uses, and not from the processes of that model. Step 2 is its DH equation.
It checks step 3: the forged agreements are computed in a function that gets no scalar of the
sender, and for a judge holding both static keys and the receiver's ephemeral key the forgery is
equivalent to the real session in both roles of the sender, while a signature of the sender or a
forgery on another key breaks the equivalence. Step 4, one distribution, is outside
the model: it rests on the symmetry of Agree, which the tests check, and on the transcript holding
no other value.

## Container

The client container (package vault, ARCHITECTURE, "Client container") takes PasswordKey,
DeriveKey, DerivePair and the AEAD from the provider and has no primitives of its own.

### Container formulas

```
ctx_pw      = NewContext(p, "vault/password", salt)
W           = PasswordKey(password, ctx_pw)
ctx_s       = NewContext(p, "vault/volume", salt, [s])          s = 0, 1, the region number
k_s         = DeriveKey(W, "vault/volume", ctx_s, 32)            volume key; W is released at once
ctx_b       = NewContext(p, "vault/block", [s], r)               th_b = ctx_b.Sum()
K_b         = DeriveKey(k_s, "vault/block", ctx_b, 32)           one Seal or Open
region      = r || Seal(K_b, nonce = 0^NonceSize, plaintext[4048], ad = th_b)
ctx_id      = NewContext(p, "vault/identity", salt, [s])
(priv, pub) = DerivePair(k_s, ctx_id)                            identity key
F           = DeriveKey(k_s, "vault/fetch", ctx_id, 16)          fetch capability
own card    = (suite, mailbox address of the contact card, QueueID(F), pub)
```

| Exchange | Parts | T length, c25519 / GOST |
|---|---|---|
| `vault/password` | salt 32 | 79 / 77 |
| `vault/volume` | salt 32, region number 1 | 80 / 78 |
| `vault/block` | region number 1, r 32 | 79 / 77 |
| `vault/identity` | salt 32, region number 1 | 82 / 80 |

- The salt is 32 bytes from crypto/rand, one per file and shared by both volumes: Open stretches
  one password once and tries both regions, so the region number in ctx_s, not the salt,
  separates the keys of the volumes. This is the fresh part of the context PasswordKey asks of the
  caller (section "Interface").
- One key per Seal: r is 32 fresh bytes from crypto/rand at every sealing, so the zero nonce is
  safe, as for the records of the end-to-end layer. The file holds no nonce; for MGM the top bit
  of the zero nonce is 0, as the mode requires.
- An empty volume is sealed by the same code, but instead of k_s under a key of 32 bytes from
  crypto/rand, released right after the sealing.
- The volume key carries three labels: `vault/block` for every r, `pair/1` inside DerivePair and
  `vault/fetch`. HMAC under k_s is a PRF, the outputs are independent. The pair and F are told
  apart by their labels under one context ctx_id. The salt and the region number in ctx_id repeat
  what already went into k_s and bind the identity to the place of the volume explicitly. There is
  no separate identity secret before DerivePair: the label `pair/1` separates it anyway.
- The identity derivation (ctx_id, `pair/1`, `vault/fetch`) belongs to file format v1, as the cost
  `password/1` does: another derivation is the purpose `pair/2` together with a new file format
  (another size), otherwise earlier containers would give other identities when opened. The
  version byte of the content describes only the layout of the profile, and vault/profile reads it
  after the derivation.
- A zero F (about 2^-128) and ErrNoScalar (below 2^-128) make a creation fail without a file and
  an opening return ErrCorrupt; nothing retries. Other errors of DerivePair and DeriveKey, secmem
  errors on a shortage of lockable memory included, are returned as they are, not as ErrCorrupt.
- vault and vault/profile do not call GenerateSigning, Sign or Verify: the pair of a volume serves
  agreement only (section "Signatures").

### What the file holds

The file holds no key material in any form, not even encrypted: no identity key, no F, no session
keys, no W, k_s or K_b. It holds only the salt and two sealed regions, and the plaintext of a
written volume holds the version and the contact card. This is a statement about the bytes of the
file, not about strength: the file and a volume password reproduce the identity key and F just as
the password would open them if they were stored in the volume under a key from the password. The
password without the file gives nothing: the salt exists only in the file.

### One and several states of the file

The game: the adversary gets the file in one state and the password pw_a of one volume. World 0:
the second region is an empty volume under a random key that was thrown away. World 1: the second
region has a password pw_b of its own, generated (at least 80 bits) and different from pw_a, and
any content. The place of the volume of pw_a is random in both worlds.

1. Hybrid 1. In world 1 W_b = PasswordKey(pw_b, ctx_pw). While pw_b is outside the search, W_b is
   indistinguishable from random to the adversary (the stretch in the random oracle model), and
   then k_b and K_b are indistinguishable from random given a PRF DeriveKey. The price: the share
   of the password space searched and the advantage against the PRF. For a generated password the
   share is negligible, for a password a person chose it is not, so such a password is outside
   the claim.
2. Hybrid 2. Under a one-time random K_b with the zero nonce the plaintext of the volume is
   replaced by the plaintext of an empty volume of the same length 4048. The price: the advantage
   against an IND-CPA AEAD with a one-time key.
3. The result is an empty volume under a random key with r from the same source, which is the
   region of world 0. The worlds coincide.
4. The key of the second region derived from W_a opens it in neither world, and the work of an
   opening is the same: Open always tries both regions.

- Assumptions: the PasswordKey stretch in the random oracle model, an IND-CPA AEAD with a one-time
  key, a PRF DeriveKey and a generated password of the second volume of at least 80 bits. Under
  them the file in one state and the password of one volume do not show whether a second volume
  exists.
- The identity key of volume b is a function of k_b and is not in the file. The public key of
  volume b held by its contact does not help to distinguish without pw_b: it can be tied to the
  file only through k_b, that is by searching the password. The content of a written volume is at
  most 339 bytes, the rest of the plaintext is zeroes, and the distribution of the region is the
  same.
- Several states: the file is written once, at creation, so the states of the file after creation
  are the same byte for byte and give nothing beyond one.
- That the file without a password cannot be told from uniform bytes needs IND$: ciphertext and
  tag indistinguishable from a random string. For XChaCha20-Poly1305 with a one-time key this is
  the standard assumption. For Kuznyechik-MGM it follows from the structure of the mode (counter
  keystream, the tag as an output of the block cipher) given a Kuznyechik PRP, but the work has no
  proof of it: it is an assumption.
- Where the argument ends: a password within the search, filesystem metadata, the memory of a
  running client, the environment (log line times, the mailbox, shell history). There is no
  formal proof, there is the reasoning; the measuring set is implemented, its series is
  recorded (EXPERIMENT, block 5). An AUC near 0.5 there refutes only the features of the block.

### The card

Under the assumption of a PRF DeriveKey and DerivePair, a card built from a volume cannot be told
from the card of a -peer client without a container. Without a container on c25519
pub = X25519(clamp(u), 9) for a uniform u (GenerateEphemeral, X25519 does the clamping), in GOST
k is uniform on [1, q-1], F is uniform on nonzero 16 bytes. From a volume the same formulas run
over a PRF output under k_s: clamp(raw), rejection sampling on [1, q-1], F from DeriveKey with a
zero refused. A distinguisher between cards with and without a
container would give a distinguisher of the PRF, so neither the contact nor the mailbox learns
about the container from the card.

A contact holding the owner's card checks a password guess through the queue only together with
the salt from the file: PasswordKey, two DeriveKey and a Hash for QueueID(F), with no point
multiplication. The cost is the same as for a check by the tag of a region: one stretch per guess.

### Container keys

| Key or secret | Where | Lives |
|---|---|---|
| password | secmem, the caller's buffer | vault holds it no longer than Prepare or Open; `jimichi vault show` releases it right after Open, `vault init` at its end, after printing the passwords |
| W | secmem | until k_0 and k_1 are derived |
| k_s of the first volume at creation | secmem | until the write |
| k_0, k_1 at opening | secmem | the one that did not open until the attempts end, the one that opened until the pair and F are derived |
| K_b | secmem; on c25519 a copy in the AEAD struct ([#39](https://github.com/jimichi-org/jimichi/issues/39)) | one Seal or Open |
| key of an empty volume | secmem | Prepare only |
| buffer of an opening attempt | secmem, one per attempt | a failed one at once, the successful one until the volume is closed |
| volume buffer in a Draft | secmem | until the write |
| GOST candidates of DerivePair | the private key buffer; the library's slice is zeroed | a refused one is overwritten by the next |
| identity key, F at creation | secmem | the first volume's until Draft.Close or Take (in `vault init` until Create returns), any other volume's until its region is sealed in Prepare |
| identity key, F at opening | secmem | until Close of the volume or of the profile that took them through Take |

## Memory (crypto/secmem)

- A buffer comes from mmap on pages of its own outside the Go heap, then mlock and
  madvise(MADV_DONTDUMP).
- Release: zeroing, munlock, munmap. A second Release does not panic.
- Process: prctl(PR_SET_DUMPABLE, 0), RLIMIT_CORE=0. This closes ptrace and /proc/pid/mem for the
  same uid and does nothing against root.
- On a node and a client the sandbox (-sandbox, ARCHITECTURE) then keeps the process from turning dumps back on
  through prctl or prlimit and from calling munlockall or ptrace. munlock stays allowed, a key buffer
  needs it on release: against foreign code in the process lockall is no bound (LIMITATIONS).
- Off-heap pages, locking, dump exclusion and process hardening work in the Linux build only. On
  other systems a buffer is a slice on the Go heap that reports itself as not locked, and release
  does nothing but zero it, and that only with zeroing on. Process hardening returns an error
  there: with the default flags a node, a client and jimichi enroll refuse to start and run only
  with -harden=false and a -keymem without lock and lockall. A node and a client there also
  need -sandbox off, or auto, which only warns.
- In a container mlock is bounded by RLIMIT_MEMLOCK. A node without lockall checks the budget at
  start, before it makes its first key, and refuses to run below 80 KiB, or when locking was asked for and
  failed. A rotating node holds one locked page per onion key, two at most, and, when memory
  allows, four more that it gives back right before it makes the next key: one for the key,
  three for its key pair check. It takes them at start, after the pair checks of its keys, after
  each rotation and, if there was no room then, again once the replaced key is released. It does
  not take a new onion key whose page is not locked. The limit is sized for one setup at a time:
  one circuit through a rotating node with -auth, which answers the client and extends the circuit
  itself, peaks at 17 pages on c25519 with the hybrid link and at 16 on GOST (68 and 64 KiB; a test under
  the real limit fails on any other peak). A foreign handshake running along
  with an extension is outside it, with the KEM of the link and without it.
- Every measure is switched by configuration, so its contribution can be measured:

| Flag | What it turns on |
|---|---|
| -keymem all,lockall | every measure and all memory of the process under mlockall; the default of a node and of every manifest; needs an unlimited RLIMIT_MEMLOCK |
| -keymem all | every measure on the key buffers and on the outbox of a -peer client, without lockall; the default of the client and jimichi; secret only in a build that has it, otherwise the node, the client and jimichi refuse to start |
| -keymem none | baseline build: keys on the Go heap, no locking, no dump exclusion, no zeroing |
| -keymem offheap,lock,dontdump | everything but zeroing: zeroing's effect on a process dump shows only with keys on the heap (none against zero), since off-heap pages are gone from the process after munmap |
| -keymem offheap,lock,dontdump,zero | any subset; lock and dontdump need offheap, lockall goes with any but none; this is all of a build without secret |
| -keymem offheap,lock,dontdump,secret | everything but zeroing, with secret: the contribution of zeroing and the forced collection under secret |
| -harden | prctl(PR_SET_DUMPABLE, 0) and RLIMIT_CORE=0 for the process |

The measure lockall (secmem.LockProcess):

- Once, after the policy is chosen and before the first secret, the process calls mlockall with
  MCL_CURRENT, MCL_FUTURE and MCL_ONFAULT: the pages it has touched and will touch are not written to
  swap, the Go heap, the stacks and the key copies the libraries make included. Without MCL_ONFAULT
  the kernel would bring in all the address space the runtime reserves.
- It needs an unlimited RLIMIT_MEMLOCK: the kernel holds the limit against the whole address space of
  the process, and a heap that grew to a finite limit would end it. The process raises the soft limit
  to the hard one itself. Under a finite hard limit, and off Linux, it does not start: code 1 before
  the first key and the first port. On Linux the line names the limit and the fallback list, elsewhere it
  says that the measure needs Linux. There is no silent fallback. The capability IPC_LOCK does not stand
  in for the limit.
- When the host has swap, the process says so in a line at its start, and without lockall in a warning.
  The state comes from /proc/swaps and, in a container, the swap limit of its cgroup. A limit set on a
  systemd unit is not read: with MemorySwapMax=0 on a host with swap the line or the warning stays.
  Without lockall a state that cannot be read is a warning too. Off Linux the process always warns that
  its keys can be paged out to disk.
- What lockall does not cover is in [LIMITATIONS](LIMITATIONS.md).

The measure secret (secmem.Secret over runtime/secret):

- The runtime runs the work handed to secmem.Secret in runtime/secret mode: registers and stack
  are erased on return, an old stack after growth too, goroutines started inside are erased when
  they exit, and the heap is erased when the collector frees it. Globals, a panic value and secmem
  memory (mmap) are not tracked by the mode.
- The package exists only in a build with GOEXPERIMENT=runtimesecret and erases only on
  linux/amd64 and linux/arm64; elsewhere Secret just calls the function. secmem.Effective(p) drops
  secret where the build does not erase; lab labels record the policy in force.
- Under Secret run the operations of both providers that read or make a key: GenerateEphemeral,
  GenerateSigning, GenerateKEM, Encapsulate, Decapsulate, NoiseDH, NoiseKDF2, Agree, MixKey, DeriveKey,
  DerivePair, NewAEAD and Sign, in a node, the client and jimichi alike. In a node the whole opening
  of a setup cell runs there too (OnionRing.Open): the opened layer holds the address of the next
  node. What the node does with that address afterwards, the roster lookup and the dial, is outside
  Secret ([LIMITATIONS](LIMITATIONS.md)). Both sides of the envelope of the first link message run there
  whole: its key serves one message, and the header it hides names the node that dials. Seal and Open of
  a hop and of a link, those of the two handshake messages among them, do not run under Secret.
- Whole stretches of work run there as well: the stretch of PasswordKey in both suites (the output buffer is made before
  Secret), vault.Open and vault.Prepare whole, the cryptographic part of Draft.Write (the fill, the
  seal of the image, the read-back check), Seal, SealDummy and Receive of the end-to-end layer, the
  initiator's kk1 write (NewSession, Tick), and the client's QueueID (mailbox.QueueIDSecret).
  vault.Open, Prepare and Write end with ReturnFreed: with zeroing on, the forced collection erases
  what Secret allocated and nothing holds. The end-to-end layer and QueueID have no forced
  collection; their heap is erased at the next natural one. A Secret inside another just calls
  the function: the outer one erases. A step of crypto.Rekeyer runs under SecretUnder, the same with a
  policy taken earlier; no node uses it yet.
- A node collects garbage itself, once every -sweep-every (secmem.RunSweep, 10 s by default) and right
  after a replaced onion key is released and the ring closes. The collection follows the clock, not
  the traffic: otherwise the send times would show it. Its length on GOST still grows with the setups and
  handshakes since the last one. It erases what Secret allocated and nothing
  holds, gives no pages back to the kernel and does nothing without secret or zero. `-sweep-every 0`
  turns it off, and the runtime of an idle node then collects by itself every two minutes. What is
  known of its effect on the send times is in LIMITATIONS. The client and jimichi have no such timer.
- A node, the client and jimichi refuse to start with secret in a build without the experiment and
  name the list to pass instead, the same measures without secret: `offheap,lock,dontdump,zero` for
  `all`, and with `lockall` at the end for the default of a node. The start line of a node says
  `secret=on` or `off` and the period of the collection, `0s` when nothing is collected: without secret
  or zero, or at `-sweep-every 0`. jimichi enroll says `secret=on` or `off`.
- Tests: a check of the source of both providers lets no read of a secret and no library call lie
  outside Secret. The search for copies runs every operation but Seal, Open and PasswordKey, a key
  change and the opening of an envelope 40 times on stacks of different depth and after one collection
  looks in the memory of the process outside the secmem pages for the private key, the shared secret,
  the scalar VKO multiplies by and its random part, ck, the PRK, the HMAC keys XOR ipad and opad, the
  nonce prefix and the one-time number of a signature, σ, r and K of ML-KEM, the round keys, both keys
  of a change, the key of the envelope and, after the opening of a setup layer alone, the address of the
  next node: not one 8-byte piece. A control without secret finds each of them by the same search but for
  those the test names: what an operation zeroes itself the control finds without zero, and an HMAC key
  as it is and the seed in GenerateSigning leave no copy to search for. The search sees exact bytes
  only.
- all includes secret. The label `all` in reports from before this measure means the four earlier
  measures and stays with the revision of its series.

## Libraries

- GOST: gogost 5.14.1 by Sergey Matveev (GPL-3.0-only), eight packages copied into
  crypto/gost/gogost. The copy keeps the import path of the mirror it was taken from,
  github.com/pedroalbanese/gogost, and a replace in go.mod points at it. The packages were checked:
  no network or file I/O, and unsafe only in the fast XOR. Known-answer tests in crypto/gost check
  the standards: VKO against RFC 7836, the KDF against R 50.1.113-2016, Kuznyechik-MGM against
  RFC 9058, Streebog-256 against RFC 6986.
- The copy equals the author's signed release 5.14.1; see "The source of gogost" below.
- The Kuznyechik block cipher (GOST R 34.12-2015) is our own, crypto/gost/internal/kuznyechik;
  MGM, Streebog and GOST R 34.10 come from gogost. The S and L layers of a round are merged into
  tables of 16 x 256 entries of 16 bytes (64 KiB; Decrypt, which MGM never calls, has a second
  64 KiB set for L^-1), built at start-up from pi and the l
  coefficients of the standard: a round is 16 table lookups and XORs instead of 16 R steps with
  GF(2^8) multiplications, as in gogost. The tables are public and hold no key. The key schedule
  follows the standard and the round keys are kept in its byte order, so K_1 || K_2 is the key
  itself, as in the gogost struct. Tests check the cipher against the GOST R 34.12-2015 example
  (appendix A.1: the S, R and L steps, K_1-K_10, encryption and decryption) and against the gogost
  cipher on 100000 random key and block pairs, and the provider AEAD byte for byte against gogost
  MGM on the gogost cipher at lengths 0, 1, 15, 16, 17 and 512 bytes.
- The peer's point is checked before VKO: coordinates below p, the point on the curve and not in
  the subgroup of order 2 or 4. The library does not do this itself, and an off-curve point would
  let a peer draw the node's link or onion key out piece by piece. For mixed points the cofactor
  of 4 is cleared inside VKO.
- After these checks VKO multiplies by `k + r·q` instead of the key k, in Agree and in NoiseDH alike:
  the interface does not tell a static key from an ephemeral one. `r = 2^256 + LE(32 bytes)`, the
  bytes from crypto/rand at every call, read into a secmem buffer. For a peer point Q the point q·Q lies
  in the subgroup of order 4, which the cofactor clears, so the KEK, the vectors and the bytes on the wire stay the same.
  - r is not cut to 64 bits: q is 2^254 plus a number of 124 bits, and a short r would leave the
    upper bits of k as they are. With 256 bits and an odd q the low 256 bits of the sum are uniform
    whatever k is.
  - The fixed bit 2^256 keeps the length of the sum at 511 bits (another length has probability below
    2^-128), so the number of doublings does not depend on the key or on r.
  - A failed random source or secmem buffer is an error of the call, with no fallback to k itself; a
    key that is zero modulo q is refused, as before.
  - There is no switch: a provider with the plain form would be a way to weaken it. The plain form is only
    in the tests and the benchmark of crypto/gost.
  - Not covered: signing, and the public key of a new pair or of DerivePair, which multiply the base
    point; constant-time field arithmetic and point multiplication are planned
    ([#79](https://github.com/jimichi-org/jimichi/issues/79)). The arithmetic modulo q in signing, on the
    private key and the one-time number, is variable in time too.
- In Agree the UKM for VKO is the first 8 bytes of the transcript hash as a little-endian number,
  zero replaced by one; the whole hash seeds the KDF. NoiseDH, the DH of the link handshake, uses
  the constant 1. Agree is not KEG (RFC 9189, section 8.3.1): there the UKM also comes from the start
  of a hash, but it is 16 bytes as a big-endian number, and the KDF takes the next 8 bytes, not the
  whole hash. Replacing zero by one is the same. The provider takes no other UKM length.
- Signing feeds the Streebog digest in gogost's byte order. Only this system verifies the
  signatures, so interoperability with other implementations is not claimed.
- c25519: golang.org/x/crypto (curve25519, chacha20poly1305, hkdf). Ed25519 signing follows
  RFC 8032 on filippo.io/edwards25519, directly over the secmem buffer. Since Go 1.25 crypto/ed25519
  caches the expanded key under a weak pointer to the key: on mmap memory the runtime aborts, and on
  the heap the expanded key lives until garbage collection.
- XChaCha20-Poly1305 in x/crypto keeps a copy of the key in an unexported struct of one [32]byte
  field. NewAEAD checks the shape of that struct under any policy (type, package, one [32]uint8
  field at offset 0) and compares the copy with the key in constant time; with another shape
  NewAEAD refuses (`c25519: x/crypto aead layout changed`) rather than leave the key unwiped.
  Destroy clears the copy unless zeroing is off at the time of Destroy. reflect and unsafe only in
  crypto/c25519; a test checks the shape, the clearing when the policy changes between NewAEAD and
  Destroy, and the refusal of a substituted shape.
- GenerateSigning in c25519 reads the seed from crypto/rand straight into the secmem buffer and
  derives the public key from it by RFC 8032 (section 5.1.5) on filippo.io/edwards25519, wiping
  its own scalars and digests. crypto/ed25519.GenerateKey would leave the seed and the expanded key
  on the heap, while the node signing key lives as long as the process. Secret erases the copies
  inside SHA-512 and edwards25519 ("Known gaps"). A test checks the public key and the
  signatures against ed25519.NewKeyFromSeed.
- ML-KEM-1024 in c25519: crypto/mlkem. The expanded key is a struct of 12416 bytes on the Go heap
  with d, z and the vector s, behind the single pointer of mlkem.DecapsulationKey1024, and the
  library gives no way to wipe it. The provider checks the shape before the expansion (type,
  package, one pointer, size), compares the first 64 bytes with the seed in constant time after it,
  and clears all 12416 bytes after the operation unless zeroing is off at that moment. With another
  shape GenerateKEM and Decapsulate refuse (`c25519: crypto/mlkem key layout changed`) under any
  policy. The K of an encapsulation is a slice with a capacity of 64 bytes, whose second half is the
  randomness r, so the slice is cleared over its whole capacity. Internal tests check the shape, the
  clearing with zeroing on and off, the refusal of a substituted shape, and the capacity.
- PasswordKey in c25519: golang.org/x/crypto/argon2 (IDKey). The 64 MiB matrix lies on the Go
  heap and the four lanes run in goroutines of their own, so the processor time is about four
  times the wall time. The stretch runs under secmem.Secret, and the lane goroutines inherit the
  mode. An internal test checks the function against the vectors of the PHC
  reference implementation and the cost constants against RFC 9106 (section 4).
- Hash wipes what the libraries keep through their public methods, with no access to their fields.
  On c25519 zeroes are written into the digest after Sum: they fill its block buffer and go through
  one compression, which replaces the message schedule in the registers. On GOST the input is
  assembled behind a marshalled empty state and handed to UnmarshalBinary: gogost keeps a slice of
  that memory instead of a copy, and the provider zeroes it; a block of zeroes then replaces the
  input in the working buffers of the hash. secmem.EraseStack zeroes the 4 KiB of stack below Hash
  after the libraries return, and runs before them too, so that the stack grows before the input is
  on it and no old stack keeps it. The price of a call is one compression and two erasures.
- PasswordKey in GOST: crypto/pbkdf2 of the standard library with gogost's Streebog-512.
  golang.org/x/crypto/pbkdf2 is a frozen wrapper over the same function that panics on an error.
  With GODEBUG=fips140=only crypto/pbkdf2 refuses a hash outside SHA-2 and SHA-3, and PasswordKey
  of the GOST suite returns an error. An internal test checks the function against the examples
  of R 50.1.111-2016 (c = 1, 2 and 4096, password and salt with zero bytes, dkLen 100). The
  password goes in as a string that views the bytes of the secmem buffer (unsafe.String), but
  crypto/pbkdf2 copies it into a []byte for the HMAC key, and every HMAC-Streebog state after the
  key block, marshalled ones included (MarshalBinary copies chk), holds the password XOR ipad,
  that is the password itself. These copies are made under secmem.Secret. The library returns the
  start of the whole 64-byte block T_1, and the provider clears the whole block.
- DerivePair in GOST keeps one gogost KDF state (gost34112012256.NewKDF) per call rather than per
  candidate; the public key is computed as for an ephemeral pair. Internal tests check the
  sampling against a stream of candidates of their own, and the composition against a direct
  call of the KDF and gost3410.
- Internal tests of both suites check the steps that keep key material off the heap: the KDF of
  DerivePair is keyed with the secmem bytes of the secret and every candidate it hands out is
  cleared, and the stretch of PasswordKey takes the password bytes of the buffer, the salt and the
  cost of the formula, and its whole output is cleared, with zeroing on and not with it off. Source
  checks cover what such tests cannot see, a copy kept on the heap: a library output goes only into
  a secmem buffer, a copy into one and the clearing of its own slice, every private key number of
  gogost is wiped by a deferred wipe, and X25519 takes every private key as the bytes of its
  buffer. They also check that the stretch of both suites gets the password bytes themselves, not
  a copy (on GOST as an unsafe.String view), and that a GOST candidate is copied only into the
  private key buffer. providertest checks that under zeroing PasswordKey forces one collection
  and without it none, with secret on and off, and that the key is the same under all four pairs.
  Internal tests check that the stretch runs under Secret exactly when the policy asks for it and
  the build has it, and source checks that the call of the stretch lies inside secmem.Secret with
  the output buffer made before it.

### The source of gogost

The eight gogost packages in crypto/gost/gogost equal the author's signed release file by file. The
only difference is the import path: go.cypherpunks.ru/gogost/v5 in the release,
github.com/pedroalbanese/gogost in the copy. The packages' own tests are left out.

| What | Value |
|---|---|
| Release | gogost-5.14.1.tar.zst from http://www.gogost.stargrave.org, SHA-256 `88899d71c4eb0e7911e436dcb25ff835ab211b03e63ca70656f25ed32748086f` |
| OpenPGP signature, valid | the file gogost-5.14.1.tar.zst.asc of 2024-04-22, RSA key `CEBD12822C469C02A81A046782343436696FC85A` of 2016 |
| SSH signature, valid | inside gogost-5.14.1.tar.zst.meta4, element signature of type application/ssh-signature, namespace `file`, Ed25519 key `SHA256:u8X9rPDOhxpyzGs/IugbxXbDeOu/0AttKY+LGAvHBH0` |
| Signature not checked | the file gogost-5.14.1.tar.zst.sig: made with the author's present key of another type (ML-DSA-44 with Ed25519), which the ssh-keygen used here (OpenSSH 9.9) does not read |
| The keys from a second place | the OpenPGP key from copies of the repository kept by others, one of them without updates since 2017, and from keyserver.ubuntu.com; the SSH key from such a copy, signed by the OpenPGP key |
| Second source | the author's git repository, git://git.stargrave.org/gogost.git, tag v5.14.1 (commit `1219c1a98e5ccfed888e1e116c056a4d5d306d929f457ed4e0e02b8627d1d6e0`), valid signature of the same Ed25519 key; its library packages equal the archive |
| Mirror the copy was taken from | github.com/pedroalbanese/gogost v0.0.0-20250117160715-44a1f1ec2524, `h1:L3ryWlHFZS6yPpv7f//uG15iU+f4IDOc2dzandl72Po=` |
| Hash of the eight packages | `71b9eddf945f8b1ece5c8b8cd8b7a17b5ad58a8bcf4d2f545d71eeecc0b0b6c1` |

The last hash is taken in the unpacked release; sed evens out the file mark that sha256sum prints on
Windows:

```
export LC_ALL=C
find gost28147 gost3410 gost34112012256 gost34112012512 gost341194 gost3412128 \
  internal/gost34112012 mgm -type f ! -name '*_test.go' | sort | xargs sha256sum |
  sed 's, \*,  ,' | sha256sum
```

- TestLibraryIsTheSignedRelease (crypto/gost) takes the same hash over every file of the copy,
  whatever its build constraints, with the import path of the release put back. It fails on a
  changed, added or removed file, on another replace in go.mod, and when `go list` shows that the
  build takes gogost from elsewhere, such as a vendor directory or a go.work. A gogost package
  outside the copy does not build under any tag or system.
- Three files of the copy are not in the hash: COPYING, the licence text of the release; NOTICE,
  ours; and go.mod, which is ours and has no requirements: only the packages' own tests need
  golang.org/x/crypto.
- Dependabot leaves gogost out: a new version is compared with its signed release first, by hand.
  The other modules are held by `go mod verify` in CI, and osv-scanner checks go.mod against the
  published advisories. The copy is a local path without a version, so advisories for gogost are
  followed by hand.
- Licence: gogost stays under GPL version 3, its headers have no "or any later version". It is
  combined with the AGPL-3.0-or-later code under section 13 of both licences. The "or later" choice
  does not extend to the copy or to a binary that contains it. The copy is a modified version of the
  release: NOTICE beside COPYING says so and gives the changes and their dates.
- Not established: who holds the OpenPGP key. It is known only as the key that signed this
  release and has lain in the repository since 2016; no certification of it was checked. The archive
  came over HTTP, the author's HTTPS certificate is issued by a certificate authority of his own,
  so its integrity rests on the signatures alone.
- Equality with the release says where the code comes from, not that it is free of errors.

## Known gaps

secmem protects only the secmem buffers themselves. Libraries make their own copies, and some of
them live long. "Until a collection" in the table means: the operation runs under secmem.Secret, the
stack and the registers are erased when it returns, and the heap when the collector frees it. In a node
that is up to 10 s (-sweep-every), in the client and jimichi the next natural collection, up to two
minutes when idle. Without the measure secret, and in a build that cannot erase, the same copies live
until the memory is reused.

| Where | What | How long |
|---|---|---|
| x/crypto chacha20poly1305 | the AEAD working key, copied into the cipher struct; in noise the handshake message key, in the end-to-end layer the key mk_n of every record; the HChaCha20 subkey XChaCha20 derives on every Seal and Open into a cipher struct on the stack of the goroutine. It depends on the first 16 bytes of the nonce: on a link there is one per direction key and it opens every frame under that key, at a hop one per 256 consecutive counters of a direction, in a handshake message one per key of the message | the working key for a circuit or link its whole life; the per-call subkey until that part of the stack is overwritten, Destroy does not reach it; the subkey of a key change (section "Key change by count") and that of a link envelope the same, but under secret they are erased on return; Destroy clears the working key copy unless zeroing is off at the time of Destroy (section "Libraries"); in noise, for an end-to-end record and for a container region the struct serves one Seal or Open and is cleared in Destroy; building the AEAD state per call from the secmem key is planned ([#39](https://github.com/jimichi-org/jimichi/issues/39)) |
| crypto/ecdh | the X25519 scalar, the node's link and onion keys, the client identity key and the DerivePair private key while its public key is computed included, and the shared secret, the static-static one (ss) included, which is the same for every handshake of a pair of static keys before the KDF | until a collection; for an onion key of a node one runs right after its release |
| x/crypto hkdf, crypto/hmac | the HMAC pads (key XOR a constant) holding the PRK, the circuit secret, the link handshake ck and the MixKey chain key, in the end-to-end layer the handshake ck and the nodes of the key tree (a copy of a node of level l opens up to 2^l records); the SHA-256 state holding the X25519 shared secret and the second secret of MixKey; the last derived block, mk_n included, and in DerivePair the unclamped private key, equivalent to it | until a collection; the provider zeroes its own copy of the PRK at once unless zeroing is off (-keymem none or a list without zero); in the container the collection is forced, before Open, Prepare and Write return |
| Ed25519 generation and signing | the SHA-512 state with the seed or the nonce prefix, a copy of the scalar in edwards25519 | until a collection; generation and signing always wipe their own scalars and digests, -keymem none included |
| crypto/mlkem, expansion of the seed (GenerateKEM and again Decapsulate; `kemKeyGen1024`) | σ, the second half of the SHA3-512 output over d: it gives back s and e, so it is equivalent to the decapsulation key; the PRF output for s and e; e in NTT form; products with s; the SHA-3 and SHAKE states with d and σ | until a collection; the provider wipes the expanded key itself (d, z, s) at once unless zeroing is off |
| crypto/mlkem, decapsulation (`kemDecaps1024`, `pkeDecrypt1024`, the re-encryption in `pkeEncrypt1024`) | the product with s, w, m', K' and r, the polynomials made from r, the SHA-3 and SHAKE states with m' and z; for a valid ct K' is K itself | until a collection; the provider wipes the slice returned with K at once |
| crypto/mlkem, encapsulation (`kemEncaps1024`, `pkeEncrypt1024`) | m, the polynomials y, e1 and e2, the SHA-3 states with m; m and the public ek give back K | until a collection; the provider wipes the slice with K and r at once |
| Kuznyechik (crypto/gost/internal/kuznyechik) | the round keys in the cipher struct on the Go heap, the first two being the key itself | the whole life of the circuit or link; Destroy wipes them unless zeroing is off (-keymem none or a list without zero); the intermediate values of the schedule on the stack are erased when NewAEAD returns |
| gogost, KDF | the HMAC-Streebog pads holding the VKO secret, the circuit secret, the link handshake ck and the MixKey chain key, in the end-to-end layer the handshake ck and the nodes of the key tree (a copy of a node of level l opens up to 2^l records), and the DerivePair secret, one state per call; the Streebog message buffer holding the second secret of MixKey; the last block Streebog computed, kept in the working buffer of the hash and in a temporary block after Sum, half of which is the output: a copy of the KEK, of every Agree, MixKey and DeriveKey output and of every DerivePair candidate, the last of which is the private key taken | until a collection; the provider assembles the MixKey seed in a secmem buffer and, unless zeroing is off (-keymem none or a list without zero), zeroes the slices the library returns; in the container the collection is forced, as in the hkdf row |
| gogost, MGM (hop, link, record) | the MGM working buffers (bufP, bufC, padded, sum) with the plaintext and the ciphertext of a layer or frame | for a hop and a link their whole life and after the close until a collection; for an end-to-end record and a container region until a collection |
| gogost, GOST R 34.10 and VKO | the scalar as math/big and intermediate points, the node's link and onion keys, the client identity key and the DerivePair private key while its public key is computed included; in VKO also r and `k + r·q`, which gives back k modulo q, so a copy of it is equivalent to the key | the numbers until a collection; the provider wipes k, r and the sum at once unless zeroing is off (-keymem none or a list without zero); the working memory of math/big **without a term**, the paragraph below the table |
| x/crypto argon2 (PasswordKey c25519) | the BLAKE2b state with the password and the 64 MiB matrix, derived from the password; a block of the matrix checks a password guess for less than the full cost | the stretch runs under secmem.Secret: stack, registers and the lane stacks are erased on return, the heap when freed; under all the forced collection of ReturnFreed erases it before PasswordKey returns, under secret without zero it stays until the next natural collection. Without secret (off, or a build without GOEXPERIMENT=runtimesecret, Windows) the FreeOSMemory heuristic remains under zeroing, and without zeroing the heap stays until reused. During the stretch pages can reach swap without lockall, and the hibernation file under any policy |
| crypto/pbkdf2 (PasswordKey GOST) | a copy of the password made for the HMAC key, the HMAC-Streebog-512 states with the password XOR ipad and opad, marshalled ones included, the last block U, equivalent to the output | under secmem.Secret, as in the argon2 row; the provider clears the whole block T_1 it gets back |
| gogost, GOST R 34.10 signing | the CA or node signing scalar and the one-time number k as math/big, intermediate points; k and the signature give back the key | the numbers until a collection, the working memory of math/big **without a term**; the copies reappear at every signature: the request, the certificate, every descriptor refresh |
| end-to-end layer | plaintexts: the body passed to Seal, the body Receive returns, bodies in the Messages channel unread when the conversation ends (e2e zeroes its own record buffer and allocates it under secmem.Secret) | with the caller; the copy Receive returns is allocated under Secret and erased once the receiver drops it, and by contract the receiver zeroes it; a body the full inbox does not take is zeroed |
| -peer client and mailbox | the records held before pinning (ciphertext), which the conversation driver zeroes once the session took them or when the conversation ends; at the mailbox stack copies of mailbox.Request with F (the client builds none with F in it), and on GOST the MGM working buffers of the exit layer (the gogost MGM row); the cell and the link buffer hold only the ciphertext of the exit layer | until the heap memory is reused; the copies of a request in client.Client (the queue of the fixed schedule: after the seal, when a full queue drops one, and at Close), a reply its full channel drops and the frame of wire.Circuit.Seal are zeroed under zeroing, so is the opened frame of the exit's OpenLast; a payload the exit does not deliver (a replayed cell, an exit without Deliver), the payload of a request with F that the conversation driver builds and the QueueID transcript always |
| wire and relay, a closed circuit | the counter offsets of the hop (at the client those of every hop and their sums), copied out of secmem into plain numbers; at a relay beside them the circuit identifiers of both links, the counters and the connection with the address of the neighbour. They tie the two sides of the circuit at this node together; the offsets are not needed for that, so clearing them alone would close nothing | until the heap memory is reused; Close destroys the layer keys and leaves these |
| the echo exit of the lab harness, a node has none | the delivered payload, which the exit sends back as its reply; the frame sealReply wraps it in; the plaintext reply OpenExit gives the client and the last opened layer it was cut from, which OpenExit does not zero under any policy | until the heap memory is reused; only the lab harness reads an echo reply, and it does not zero it; the mailbox exit zeroes the payload it is given |

Once the seed is released, copies of the decapsulation key live until a collection: wiping the
expanded key does not reach them, Secret erases them, those of the link and those of the end-to-end
handshake alike.

The working memory of math/big lies in a pool of the process (sync.Pool), which takes it back without
zeroing. Secret does not track it, and a collection first moves the pool aside, so neither erases it
and under load it has no term. A few words of the last divisions stay there: the product of the modulus
and a digit of the quotient, which gives back that digit, 64 bits. What a series of such leftovers
gives has not been assessed. The search for copies does not see them: they are no exact copy of a key.
Leaving math/big closes this
([#79](https://github.com/jimichi-org/jimichi/issues/79)).

gogost arithmetic on math/big is not constant time, and the random multiple of q in VKO (section
"Libraries") does not make it so. Every agreement still takes a time of its own, which depends on the
number it multiplies by and on the points; that number is new at every call, so the times of many calls
with one node key no longer add up to one and the same sequence of bits. The conversion of k, the
addition and the operations on coordinates remain variable in time. How far the time still depends on
the key has not been measured (EXPERIMENT, block 6); constant-time work for the GOST suite is planned
([#79](https://github.com/jimichi-org/jimichi/issues/79)). The threat model claims no protection
against side channels (THREAT_MODEL, "A network of several independent operators").

A password together with the Context it was stretched under is equivalent to the output of
PasswordKey and to everything derived from it, so copies of the password and of the working state
of the stretch are equivalent to that key. In the client container the volume key, the identity
key and F are derived from the output of PasswordKey, and the salt sits in the file. So a volume
password together with the file is equivalent to the identity key and F of that volume, and
copies of the password and of the working state of the stretch are equivalent to the identity
key.

Values of the container in the rows of the table:
- x/crypto hkdf, crypto/hmac (c25519): the HMAC pads holding W (`vault/volume`) and the volume
  key k_s (`vault/block`, `vault/fetch`, DerivePair); the last block of the Expand reader is k_s
  in `vault/volume`, K_b in `vault/block`, the unclamped identity key, equivalent to it, in
  DerivePair, and a block that starts with F in `vault/fetch`.
- gogost, KDF: the HMAC-Streebog states holding W and k_s, one per call in DerivePair; the last
  Streebog block, half of which is the output: copies of k_s, K_b, F and every DerivePair
  candidate, the last of which is the identity key taken.
- crypto/ecdh and gogost, GOST R 34.10: the scalar of the identity key while DerivePair computes
  the public key, at every opening of a volume.
- x/crypto chacha20poly1305 and Kuznyechik: the region key K_b in the cipher struct for
  one Seal or Open, as the record key mk_n of the end-to-end layer.

The bodies of PUT /vault/init and PUT /vault/unlock on the admin port of the -peer client with
-vault: net/http reads them through the bufio buffer of the connection, which is neither locked
nor wiped and lives until the heap memory is reused. cmd/client reads a body into one buffer of a
fixed size, so no growing read leaves copies behind, copies each password into secmem and, with
zeroing on, clears that buffer right after the copy.

An init with two blocks through the admin port carries the password of the second volume through
the port-forward (the kube API, the kubelet), these buffers and the heap of a long-lived process
that never runs the second volume, and possibly through the swap of the node: lockall keeps the
pages of the client out of it, but not those of the kubelet and containerd, which relay the
port-forward. The claim about the second volume therefore holds for a -peer client only with a
generated password of the second volume and says nothing about copies on a running device. The
recommended path for two volumes: `jimichi vault init` outside the pod, and only the unlock over the
network.

QueueID(F) holds F outside secmem only while it runs: crypto.NewContext builds the transcript
`mailbox/queue` with F on the heap and always zeroes it, and Hash leaves no copy of its input
(section "Interface"). This holds at the exit too, which computes QueueID on every request without
Secret ([#37](https://github.com/jimichi-org/jimichi/issues/37)): it hashes F in place in the
request and puts no copy of it on the stack before the call. Left outside it:
- The stack can grow inside the call. The runtime then moves it and does not erase the old one, so a
  copy of F the caller itself held on its stack stays there even if the caller clears its own later.
- The runtime can move the stack of the goroutine when a collection shrinks it, or save the
  registers when it preempts the call. The old place is not erased.
- The registers after the call are not cleared but overwritten with the compression of zeroes and
  by the code that follows.

The client, the container (New at creation, Parse at every opening, `vault init` and `vault show`)
and jimichi card compute QueueID under secmem.Secret as well (mailbox.QueueIDSecret), which erases
the registers and an old stack too.

The `-message` text of the client is a string in argv: it shows in /proc/pid/cmdline and is never
zeroed; it is the text of the testbed. Copies of plaintext on stacks and in registers outside the
end-to-end layer (conversation, cmd/client) live until overwritten.

runtime/secret is experimental and outside the Go 1 compatibility promise; the toolchain is
pinned at 1.27.5. The heap is erased only when the collector frees it: while an object is
reachable or not yet swept, it stays as it is. A panic value from inside Secret and globals are
not erased. The cost of Secret on the tick of a client (the end-to-end record and QueueID) is
measured by BenchmarkRecordSeal, BenchmarkPrepare, BenchmarkRecordOpen and BenchmarkTick; numbers follow the block 6
series.

Timing of DerivePair in the GOST suite:
- The number of candidates depends on the secret, but the refused candidates are outputs of the
  pseudorandom function under other numbers, independent of the one taken, and tell nothing about
  the private key. For one secret the number is constant, so repeated calls with the same secret
  on one device narrow down both it and the time of the point multiplication. That multiplication
  takes the private key as it is, without the random multiple of q that VKO adds. In the container
  the secret is the volume key, so the number of candidates is constant for a volume and tells
  volumes apart, and repeated openings on one device narrow it and the multiplication time down; it
  tells nothing about the identity key.
- The check 0 < k < q on math/big is not constant time. The top 64-bit word of q is 2^62, so for
  a candidate that is taken the comparison is decided on the top word, otherwise only with
  probability about 2^-62; SetBytes drops a zero top word with the same probability. There is no
  constant-time comparison: gogost's multiplication (double-and-add on math/big) is not constant
  time anyway.
- gogost's Streebog and Kuznyechik are table-driven: memory accesses depend on the key in every
  KDF and AEAD call. The table-based Kuznyechik does not change this: the 16 lookups of a round are
  indexed by the state bytes after the round key is added, and gogost likewise indexed pi and its
  multiplication table by secret bytes. The cipher is not constant time; the planned
  constant-time arithmetic ([#79](https://github.com/jimichi-org/jimichi/issues/79)) does not cover
  the tables (THREAT_MODEL, "A network of several independent operators").

The Go heap does not move objects, but freed memory is not wiped, and goroutine stacks are copied
when they grow. mlock and MADV_DONTDUMP do not reach these copies: they cover secmem pages only. So
without lockall key copies on the heap and on stacks can be written to swap, and with -harden=false
they can end up in a core dump under any policy.

The target `-target stretch` of the same assay (EXPERIMENT, block 4) searches for the password,
the BLAKE2b block H0, the HMAC-Streebog blocks with ipad and opad and the stretch output W after
vault.Open in two representations. The series cae1ad0, 30 processes per endpoint:

| Policy | c25519 | GOST |
|---|---|---|
| none | the password and W 30 of 30, H0 22 to 29 of 30 | the password, ipad, opad and W 30 of 30 |
| offheap,lock,dontdump,zero | W 30 of 30, H0 at most 3 of 30 | not found |
| offheap,lock,dontdump,secret | W 30 of 30 | the password, ipad, opad and W 30 of 30 |
| all | not found | not found |

The table is the view of resident private pages; not found means 0 of 30 at every endpoint, upper
bound 0.114. These are two views of the own process and exact contiguous bytes only: the Argon2id
matrix, the U blocks and T_1, k_s and the identity key were not searched, swap was not observed, and
there was no external memory acquisition.

The cooperative `lab -set keymem` assay (EXPERIMENT, block 4) counts only exact representations
of three client circuit cell keys in parsed Object payloads of a voluntary Go 1.27.5 export.
It compares `none`/`all` during the circuit and after Close in independent fresh processes; its
registered Go 1.27.3 series is complete ([RESULTS](RESULTS.md#cooperative-key-memory-results)). The copy register above remains applicable: transformed state,
other key classes and regions outside the view are not tested. Protected primary mmap buffers
are excluded even while live. Extra exact matches cannot distinguish library residuals from
compiler/runtime copies induced by reference export. Zero matches establish neither complete
erasure nor a lifetime bound. External acquisition, disk/swap searches and broader persistence
measurements remain unmeasured and deferred beyond v0.4.0
([#192](https://github.com/jimichi-org/jimichi/issues/192)).
