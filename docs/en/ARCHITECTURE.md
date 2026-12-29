# Architecture

English | [Русский](../ru/ARCHITECTURE.md)

## What the system is

Messages travel through a chain of relay nodes under nested encryption. The client draws the
chain, three nodes by default, at random from a list of nodes. In a chain of two or more nodes no
single node sees both the client and the message: the entry knows the client's address, the exit
opens the message. A node keeps key material in process memory and writes none of it to disk, and
every cell is the same size. Two clients talk through a mailbox at the exit of their chains: a
message is sealed under the end-to-end layer between the clients (CRYPTO, "End-to-end layer"), and
the mailbox holds only records of a constant size that it cannot read. The client has no other
mode. Most measurements run on the echo topology of the testbed: its echo client is a part of the
harness cmd/lab and sends messages to an exit that reads them and sends them back. The harness
repeats a conversation through a mailbox separately (the conversation topology, EXPERIMENT, block
1).

## Components

| Component | Purpose |
|---|---|
| client | draws the chain, builds the circuit, encrypts the layers, sends cells, receives replies; holds a conversation with one contact through a mailbox under the end-to-end layer |
| relay | strips its own layer and forwards; writes nothing to disk; as the exit answers as a mailbox or with cover replies only (-exit) |
| noise, e2e | the end-to-end layer between clients: the contact card, the KK handshake, the hash ratchet |
| mailbox | queues of end-to-end records at the exit, in memory only |
| conversation | a client's conversation with its contact: a request on every tick, a window of puts, the rebuild of the circuit |
| crypto | CryptoProvider: two primitive suites behind one interface |
| crypto/secmem | key buffers outside the Go heap: mlock, no dumps, zeroed on release |
| wire | cell format and nested route encryption |
| vault | client container: a file of a constant size with one or two volumes under passwords of their own; a volume holds the contact card, while the identity key and F are derived from the volume password and the salt of the file at every opening (section "Client container"); with -vault the -peer client takes its identity and its contact from a volume (subsection "The -peer client with a container") |
| lab | experiment runs, the observer and metrics; cmd/lab writes the reports to artifacts/ |
| web | planned ([#21](https://github.com/jimichi-org/jimichi/issues/21)), no code yet: testbed dashboard with the network graph, what each node learns and the live attack result |

## Message flow

```
client-a -> entry A -> middle A -> mailbox (exit) <- middle B <- entry B <- client-b
```

The conversation of two -peer clients:

1. The clients are introduced: each has pinned the card of the other, which holds the mailbox
   address, a queue and a static key (subsection "The -peer client").
2. Each builds its own circuit whose exit is the mailbox (the steps below apply to each).
3. On every tick each client sends one request: a fetch from its own queue and a put of a record
   into the queue of its contact.
4. A message is sealed under the end-to-end layer into a record of 392 bytes: the KK handshake
   first, then the hash ratchet (CRYPTO, "End-to-end layer"). The mailbox keeps the record in the
   recipient's queue.
5. The recipient takes the record in the reply to one of its requests and opens it with its
   session.

The lab harness repeats this flow in one process (the conversation topology, EXPERIMENT, block
1): K conversations, 2K -peer clients with the real conversation driver and end-to-end layer over
one chain of Hops relays whose last relay holds the mailbox. Side A sends messages and side B
answers each one; the observer sees only the entry links of the clients.

The echo client of the testbed sends its messages to the exit, and the exit sends each back as the
reply: this is the echo topology of cmd/lab, and the binary of the client takes no part in it.
Building one circuit:

1. The client holds a list of N nodes and the length of the chain, three by default. It draws
   its entry uniformly among the N - 1 nodes other than the mailbox.
2. It obtains the signed bundles of the listed nodes from the entry, the only node it connects to.
   The entry may leave out up to -missing of them (1 by default). A bundle is the node's
   certificate from the CA and a descriptor with the node keys, signed by the node signing key.
3. Before the circuit setup the client checks every bundle against the trust anchor, each on its
   own (section "Node authentication"). A bundle that fails the check counts as a node the entry
   left out, within -missing. The entry's own bundle must pass, or the client refuses to build
   the circuit.
4. It draws the middle hops uniformly among the other nodes whose bundles passed the check, puts
   the mailbox last (section "Choice of the chain"), and agrees an ephemeral session key with each
   node of the chain separately.
5. The client wraps the message in one layer per node: the outer one for the entry, the inner one
   for the exit.
6. Each node strips exactly its own layer and learns only the next hop.
7. Session keys live until the circuit is torn down, and their buffers are then zeroed. Copies the
   libraries keep are described in CRYPTO.

## Choice of the chain

- The node list (-nodes) is static: N addresses, N not less than the length of the chain. There
  is no node discovery. The length of the chain (-hops) is 3 by default and at most what one
  setup cell carries: 4 on c25519, 3 on GOST (section "Cell format").
- The list is checked at start, before any request and before anything is drawn: an address that
  is malformed or listed twice, fewer nodes than hops, or more hops than the setup cell carries
  stop the client.
- The exit is pinned to the mailbox (-mailbox, one of the listed nodes). The entry is drawn
  uniformly among the other N - 1 nodes (ChooseEntryExcept). The middle hops are drawn once the
  bundles the entry served have been checked: uniformly and without replacement among the nodes
  that are neither the entry nor the mailbox and whose bundles passed the check (the first steps of
  a Fisher-Yates shuffle), and the mailbox comes last (ChooseRestTo). When the entry serves all N
  nodes and all pass, every ordered chain of distinct nodes that ends on the mailbox is equally
  likely, and three hops among five nodes give 12 of them. When it leaves nodes out or not all pass
  (-missing), the chain is drawn among the rest (LIMITATIONS).
- The echo client of the testbed pins no exit: the entry is drawn among all N nodes, the other hops
  among the other nodes that passed, and three hops among five nodes give 60 chains. The shares of
  block 3 without a pinned exit follow this rule (EXPERIMENT, block 3).
- The randomness comes from the system generator (crypto/rand). A draw among m nodes reads 64
  bits, throws the value away and reads again while it is below 2^64 mod m, and only then
  reduces it modulo m: without that the low remainders would come up more often.
- The request to the entry does not depend on the rest of the chain: the client asks for the one
  mirror and checks the bundle of every listed node in it, each on its own, not only of the
  nodes it will use. A bundle that fails the check counts as a node the entry left out: the chain
  is drawn among the others, and -missing (1 by default, never more than N minus the chain
  length) bounds the missing and the failing nodes together. A mirror that lacks the entry's own
  bundle, or whose entry bundle fails the check, refuses the circuit: the client connects to the
  entry and needs a verified bundle of it. Bundles of different nodes are not compared with each
  other: the setup layer and the link of every node are bound to its identity (CRYPTO, section
  "Transcript").
- A failure before the first circuit ends the process: an entry that does not answer, a mirror that
  lacks a verified bundle of the entry itself or of the mailbox or more listed nodes than -missing
  allows, a link to the entry that fails. The orchestrator restarts the client, and the new process
  draws a new entry. Within one run the client does not move on to another entry: a setup refused
  by any node of the chain, the entry included, ends the circuit, and the client rebuilds it
  through the same entry.
- The log holds neither the path nor a line per listed node nor any node address: of the
  nodes it gives only the number of hops and of listed nodes. A failed request to the entry and a
  failure on the circuit are logged by class only (a status code, the size limit, a failed
  handshake, a timeout, a failed connection): the error itself names the address of the entry.
- -fixed-chain takes the first -hops nodes of the list in the listed order, the first of them as
  the entry, and draws nothing. The bundle of every listed node the entry serves is still checked,
  but only the nodes of the chain have to be among them and pass. A refusal names no node here
  either, only its class. The flag is for measurements that need a known path; no measurement uses
  it: the lab harness builds its chain itself, in a fixed order.
- With N equal to the length of the chain every node is on it: the mailbox last, the others in a
  random order.
- The mirror must also hold a verified bundle of the mailbox, or the client refuses with
  `the entry holds no bundle for the mailbox` (JudgeMirrorTo). The mailbox is never the entry.
- -hops is at least 2: with one hop the mailbox would be the entry too. With -fixed-chain the node
  at place -hops in the list must be the mailbox.
- The end of a circuit is not the end of the conversation. A rebuild always goes through the same
  entry and a fresh mirror of that entry:
  1. first the same chain: the same middle hops and the same mailbox, with keys from the new
     mirror;
  2. new middle hops are drawn only when that chain cannot be dialled: the mirror lacks one of its
     nodes, the connection to the entry fails, or two circuits in a row through it ended before
     the first reply (a setup that the entry or a middle hop did not carry on shows to the client
     only that way); this happens at most 2 times per process;
  3. after that the client dials its last drawn chain again and again. The entry, the mailbox or
     the middle hop can always stall the conversation, but none can steer the middle hops any
     further.
- A close by the far side, a reply timeout, a refused reply and a failed send all fall under the
  one rule, and none of them gives a draw beyond the bound. A mirror the client does not take
  gives neither a draw nor a setup. The bound and the chance that a rogue entry or a rogue mailbox
  gets its colluder as the middle hop are worked out in LIMITATIONS.
- The pauses between attempts and the time limit come from the conversation driver: 1 s, doubling
  up to 60 s, at most 10 min, then exit code 1; three refused replies within 10 min give code 3
  (subsection "Conversation").
- With -fixed-chain a rebuild always dials the same chain and draws nothing.

## Cell format

Every cell is 512 bytes, payload and cover cells alike. All wire formats byte by byte, with the states
and the refusals of each layer: [PROTOCOL](PROTOCOL.md).

| Field | Size | Purpose |
|---|---|---|
| version | 1 | format version |
| kind | 1 | data, control, link padding |
| circuit | 8 | circuit identifier, different on every link |
| counter | 8 | cell number on the link, the source of the nonce and of replay protection; a value of its own on every link |
| body | 494 | layers: a 16-byte tag per hop, the length prefix and the payload |

- The nonce never travels: it is derived from the direction, the circuit identifier and the
  counter. A key belongs to one hop of one circuit, so the pair never repeats under it.
- The counter takes a value of its own on every link of the circuit. At setup each node derives
  two offsets from the secret it shares with the client, one per direction, and adds its offset
  modulo 2^62 to the counter of every cell it passes on. The client knows the offsets of all
  nodes and seals the layer of each node with the value that arrives on the link into that node.
  The setup cell does not grow for it.
- The cell number stays below 2^60 in each direction, so the values of one link never repeat
  while the circuit lives. On GOST a hop key serves fewer, 2^27 cells each way. At the limit the
  circuit closes ([CRYPTO](CRYPTO.md), "Message limit of a key").
- Every layer is an AEAD over the next layer. The associated data covers the version, the kind,
  the counter on the link into the node and the hop index, so a cell cannot be moved to another
  position in the chain and a node cannot shift the counter without breaking the layer.
- The circuit identifier is rewritten on every link and is not part of the associated data: the
  layer is bound to it through the nonce, and the hop key is derived under the setup transcript,
  which holds the identifier of the link into the node (section "Circuit setup"). Forward, a
  node finds the circuit by the identifier of the cell and builds the nonce from it. Backward, a
  node does not read the identifier of the cell that arrived and sets its own, and the client
  compares the identifier of a reply with that of its own link.
- The layer of hop i occupies the first 494 - 16 * i bytes of the body. After stripping its layer
  a node refills the body with random bytes, so every link carries the same size and the size
  does not show the position in the chain. The exit forwards nothing: it reads the frame of its
  own layer without the refill and zeroes the opened frame, which holds the request with its fetch
  capability. A length in the frame past its room (past 444 with three hops) is refused at the exit
  as a framing error: the lengths 445..492 were covered by the refill before, an honest client
  builds no such frame, and the counter of the exit does not move on such a cell.
- Payload and cover cells share one outer kind, "data". The cover flag sits inside the innermost
  layer, in the top bit of the length field, where only the exit sees it. Nodes on the way,
  including the entry that knows the client, cannot tell a cover cell from a payload cell.
- Inside the innermost layer: two bytes of length, the data, random padding. Three hops leave 444
  bytes for a message, in both suites; four hops, on c25519 only, leave 428.
- The setup cell holds four hops on c25519 and three on GOST: a GOST public key is 64 bytes
  against 32, and every setup layer grows by the difference. This bounds the length of a chain,
  and the client checks -hops against it at start.
- Counters on every link follow strictly one after another: a node accepts a cell only if its
  counter is one above the last one accepted, modulo 2^62. Every node except the exit takes the
  first value in each direction as it comes, since it depends on the offsets of the other nodes.
  The exit expects a fixed first forward value, and the client checks the number of every reply
  (section "Return path"). A copy, a gap, a step back
  or a jump closes the circuit and the cell goes no further: forwarding a replay would hand an
  active observer a free timing mark, and a gap or a reorder would carry on to every later link.
- The exit knows the counter the first forward cell arrives with: the client puts that value in
  the exit's setup layer. Cells lost at the start of a circuit at any node reach the exit as a
  break in the order, and the exit closes the circuit. The nodes before it take the first counter as
  it comes and pass such a circuit on, so this check rests on the exit alone (LIMITATIONS).
- A node opens a forward cell first and checks its counter after. A cell that does not open is
  dropped and does not affect the order.
- The client assigns the counter when it writes the cell to the link, after the random delay, so
  cells leave in counter order.

## Link encryption

A cell crosses a link inside an encrypted frame. An observer cannot see its kind, circuit
identifier or counter. The noise package uses one token interpreter and transaction processor
with two explicitly selected profiles: NewNoise for links and the legacy New for end-to-end KK.
The link profile runs Noise transitions: initialise h and ck from the protocol name, MixHash
with H(h || d), MixKey with NoiseDH and NoiseKDF2, EncryptAndHash, and Split with NoiseKDF2(ck, nil).

CryptoProvider supplies HandshakeInfo, NoiseDH, NoiseKDF2 and the KEM operations; sizes and
ownership rules are in [CRYPTO](CRYPTO.md). The primitive combination names are:

```text
Noise_<NN|NK|KK>hfs_25519+MLKEM1024_JimichiXChaChaPoly_SHA256
Noise_<NN|NK|KK>_25519_JimichiXChaChaPoly_SHA256
Noise_<NN|NK|KK>_JimichiVKO1_JimichiKuznyechikMGM_Streebog256
Noise_N_25519_JimichiXChaChaPoly_SHA256
Noise_N_JimichiVKO1_JimichiKuznyechikMGM_Streebog256
```

The last two seal the first message ("Envelope" below). The first name is the hybrid link, the default on
c25519; the second is the same suite with the KEM of the link off; the third is GOST, which has no KEM. The
combinations are custom; no stock Noise wire interoperability is claimed. GOST additionally
uses VKO with UKM=1 (the argument is in CRYPTO, "Production Noise profile") and separate public-key
and agreement-output sizes. End-to-end KK retains its legacy contextual formulas and exact card,
record, SID, Split and ratchet bytes; the link profile does not fall back to those formulas.

| Mode | Use | Pre-messages | Initiator | Responder |
|---|---|---|---|---|
| 1, NK | client to entry | responder static key | e, es | e, ee |
| 2, KK | between authenticated nodes | both static keys | e, es, ss | e, ee, se |
| 0, NN | explicit unauthenticated baseline | none | e | e, ee |

The hybrid link puts KEM tokens into the same patterns: the ek of the initiator (e1) goes in the first
message right after the first key, the ciphertext of the responder (ekem1) in the second after ee. The
order, h and ck, the security argument and the assumptions are in [CRYPTO](CRYPTO.md), "Hybrid link
handshake".

| Link | Version inside | When |
|---|---|---|
| hybrid, hfs with ML-KEM-1024 | 7 | c25519, -link-kem suite (the default) or mlkem1024 |
| classical | 6 | GOST; c25519 with -link-kem none |

Envelope. Both messages of every link are S = 2112 bytes, 4 x 528, on either suite, with a KEM and without,
between nodes and from a client:

```text
header = version u8 | mode u8 | address length u8 | address | zeroes to 64 bytes      67 bytes
first  = E0 | AEAD(header | M1)          NK, KK: Noise N to the link key of the responder
first  = 0^D | header | M1 | 0^16        NN
second = M2
```

- M1 and M2 are the messages of the handshake itself. The initiator of NK and KK knows the link key of the
  responder beforehand, so already the first message is encrypted to it: the version, the mode, the address
  of the node that dials and its ephemeral key are not on the wire. This costs each side one agreement and
  the initiator one more key pair, once per link. Nothing of the envelope enters the frame keys: h, ck and
  the argument of the handshake are the same as without it, and only the header it mixes in has another
  length.
- The responder takes the whole of the 2112 bytes before it decides anything, so the number of bytes it
  reads does not tell which part was wrong. The time of a refusal still does (LIMITATIONS). One agreement
  and one tag come before the header, however many nodes the roster has: the responder tries neither the
  nodes in turn nor another suite, KEM or version. What does not open is never read as NN.
- A node answers a first message once. As soon as an envelope opens, and before its header is looked at, the
  node compares E0 with those it has seen and refuses a copy in silence, so a copy costs one agreement
  whatever it holds. The set lives in memory only and keeps the first 16 bytes of each E0, at least of the last
  131072 opened envelopes and at most of twice as many. When it is full the older half goes: a link key has no
  epochs, and a set that refused new ones, as the setup-tag cache does, would in time refuse everyone. The
  set and the link key live equally long: a restart empties the set, but the node then has another link key and
  older messages do not open. What does not open is not kept. Full, the set takes about 9 MiB of a 128 MiB
  pod. The size is fixed, and there is no switch.
- NN has no key to encrypt to. A key of zeroes, which no suite accepts, stands in the place of E0 and the
  rest goes in the clear. It is the baseline without authentication, and nothing is claimed for its look.
- There is no switch: a link without the envelope would differ from the others by that alone and would be a
  way down. The test of lab that compares the messages writes the former format out as its control.
- What is still visible is in [LIMITATIONS](LIMITATIONS.md): the addresses of the hosts, the time of the
  messages, the key at the start of either message, whose curve tells the suite, and everything after the
  handshake.

- Version 7 means exactly hfs with ML-KEM-1024. Another KEM or another size takes a new number.
- The format is set by the configuration of a side. There is no negotiation and no retry without the
  KEM: a side opens the envelope and closes a connection of a foreign version without an answer. In NN,
  where the version is in the clear, changing it on the way does not help: it is part of the prologue.
- The default follows from the suite: c25519 takes its KEM, GOST the classical link. A c25519 whose
  provider has no KEM or another one is an error before the first byte on the socket, not a classical
  link. GOST with -link-kem mlkem1024 does not start.
- The flag -link-kem of a node and a client: suite, mlkem1024 or none. Both check the KEM with one
  round at start, before the first key. The start line of a node and the circuit line of a client carry
  `link_kem=<mlkem1024|none>`; c25519 with none prints a WARNING.

- NK authenticates the pinned responder to the initiator; the entry does not authenticate the
  client or establish its roster membership. Protected commands take keys and identities from
  verified descriptors. For KK the initiator sends its roster address; the responder checks the
  matching cache entry once under the existing time policy, including certificate and descriptor lifetime and current
  inconsistency refusal. The address alone proves no key ownership; no request triggers a fetch.
  Public slices are cloned under the cache lock and again by the link constructor. Later cache
  replacement, expiry or refusal does not change the handshake or revoke a live link; existing
  deadlines and connection lifetimes bound its continued use.
- There is one handshake message each way. M1 is an ephemeral public key, ek in a hybrid link (with a
  tag in NK and KK) and the payload. The address in the header is a canonical host:port of at most 64
  bytes, nonempty only for KK; in NK and NN the field is zeroes. The answer contains an ephemeral public
  key, ct with a tag in a hybrid link, and the payload. A message is one write to the socket.
- The payload is zero padding filling the remaining space. A 16-byte AEAD tag protects it in
  every NK/KK message and in the NN answer. The first NN payload is clear and unauthenticated.
  The receiver checks its exact length and zero bytes. The ephemeral key is 32 bytes on c25519
  and 64 on GOST. ek is clear in NN; in NK and KK it is encrypted under the key from es inside the
  envelope.
- For public-key size D, M1 has S - D - 16 - 67 bytes: 1997 on c25519 and 1965 on GOST. Its payload is
  what the key, the tag (none in NN) and ek leave, 1568 bytes or 1584 with a tag; that of the answer is
  what the key, the tag and ct leave, 1584 bytes with its tag:

  | Payload, bytes | NN | NK, KK | Answer |
  |---|---|---|---|
  | hybrid | 397 | 365 | 480 |
  | classical, c25519 | 1965 | 1949 | 2064 |
  | classical, GOST | 1901 | 1885 | 2032 |

  Three blocks (1584 bytes) are too few for a hybrid message.
- The prologue has the exact encoding below. Every length is u16be, the cell version is u8,
  and the suite is c25519 or gost. Static keys enter as pre-messages; the machine mixes in
  ephemeral keys and ciphertexts.

  ```text
  ASCII("jimichi/link/v1/<suite>/<nn|nk|kk>") | 00 | wire.Version
  | headerLength:u16be | header
  | 01 | identityILength:u16be | identityI
  | 02 | identityRLength:u16be | identityR
  ```

  The header is all 67 bytes of it. The prologue of the envelope is
  `ASCII("jimichi/link/open/v1/<suite>") | 00 | wire.Version`.

- Both identities are empty in NN; the initiator identity is empty in NK. Both endpoints must
  configure identical bytes and identical presence for each identity. Key-only NK requires an
  empty responder identity at both endpoints; key-only KK requires both identities empty. Each
  KK identity may be present independently if both endpoints have matching configuration. The
  header does not negotiate this; a mismatch never retries without identities or through NN.
  An empty identity authenticates a key without a certificate-identity claim.
- The initiator sends no setup cell before opening the answer and checking its payload.
  There is no separate confirmation frame. The responder starts unconfirmed: WriteCell returns
  nonfatal ErrUnconfirmed without a write or nonce change. The first authenticated transport
  frame, including padding, confirms the initiator key before cell delivery. Padding is then
  discarded. A first message alone creates no circuit, extension or setup effect.
- A copy of the first KK message is refused only while the node remembers it; compromise of the
  responder static key also permits forging one as a selected initiator (KCI). It is not proof of a
  fresh initiator. The answer
  confirms the responder to the initiator; the responder receives transport-key confirmation
  only with the first initiator frame. Under the Noise payload-property model, the responder's
  outbound direction has weak forward secrecy before that frame and a stronger boundary after
  it, assuming the required secrets remain safe and ephemerals are handled correctly. Applying
  those properties to the custom combinations is an explicit composition assumption. The
  responder sends no transport frame before confirmation, only its handshake answer.
- SplitTransport transfers two CipherState instances to transport. The same CipherState
  operations encrypt protected handshake payloads. Each direction starts its nonce at zero: a zero prefix followed
  by LE64(n). MaxUint64 is rejected before AEAD; the counter advances only on success. A frame
  is a 512-byte cell and a 16-byte tag, 528 bytes, with empty associated data and no clear
  identifiers or counters. The frame is the same on both links. The lab harness runs the classical
  link and skips the first 2112 bytes of each direction as the handshake.
- The generic production noise API limits a complete handshake message and transport ciphertext
  to 65535 bytes, including keys and tags; a 16-byte tag permits at most 65519 transport plaintext
  bytes. Oversize input returns ErrMessageTooLarge without changing state or nonce. The link
  format is always smaller: 2112 bytes per handshake message, 528 per frame.
- With -auth a node extends only to a roster node with a live descriptor and uses KK. Missing
  its own address or a verified peer key never falls back to NK/NN. It refuses inbound NN and
  accepts NK as a client link. A setup naming an address outside the roster is refused without
  a connection (refused_extend); after a failed handshake no setup cell is sent to the next
  node (failed_extend). A handshake, in either direction, that the node itself could not carry
  through, such as with no page left to lock, says nothing about the neighbour and counts apart
  (failed_local). A setup lost to any of the three counts with the dropped setups as well.
- Without -auth a node extends to any address through NN and permits inbound NN. This is the
  explicit baseline: hiding headers from a passive observer without protection against a
  substituted neighbour. The original correlation harness uses this configuration; its results
  do not compare it with authenticated links. `lab/nodeview` node observation uses authenticated links.
- Defaults are c25519, -auth=true and NN disabled. Accept refuses NN; AcceptWithConfig and relay
  allow it only with explicit AllowAnonymous. Without a roster, outbound NN also needs that
  permission. A missing protected-client key or an NK/KK failure never selects NN.
- Versions are not negotiated. First messages of the other link and those of the former formats, whose
  versions 0, 1, 3, 4 and 5 stood in the clear, are refused, with no automatic fallback. Nodes, clients and
  observers are updated together, and a change of -link-kem on c25519 concerns the whole network at
  once;
  the cell version and end-to-end record format do not change.
- The machine borrows the node static key until the handshake ends and does not release it.
  Ephemeral keys, the KEM seed and intermediate secrets in secmem are released after successful
  Split or Close. Messages and Split are transactional: errors preserve prior state bytes and
  ownership. The exception: a refusal of the second message of a hybrid handshake releases the
  secrets of the initiator and closes the state, so the read cannot be repeated (CRYPTO).
  Refused or discarded plaintext is wiped. Borrowed keys must stay live until the handshake
  ends; HandshakeState does not support concurrent operations. Copies inside AEAD, HMAC and
  big-integer libraries remain an implementation limitation (CRYPTO, "Known gaps").
- Dial, DialPeer, Accept and AcceptWithConfig take ownership of the raw socket at entry.
  Configuration, handshake and transport-construction errors close it; success transfers it to
  Conn. ReadFull permits fragmentation; a short write with nil returns io.ErrShortWrite, and a
  partially written message is not resumed. Truncation, write or authentication failure, required
  I/O deadline failure and a key at its message limit close the entire link. It retains the first terminal
  error, closes the socket immediately and destroys both CipherState instances; later operations
  perform no I/O. Close and cipher destruction are idempotent and unblock waiting I/O. The buffer of
  the first message, 2112 bytes, is held from the start: MaxHandshakes, MaxHandshakesPerSource and
  HandshakeTimeout bound how many there are and how long.
- A link padding cell lives on one link only: the receiver drops it before it reaches a circuit.
  From outside it looks like any other transport frame.

Cacophony vectors in a noisevectors build use public NewNoise and SplitTransport. The test adapter
changes only deterministic ephemeral generation, ChaChaPoly and cipher metadata. Initialisation,
hashing, KDF and CipherState are production operations. This checks Noise transitions rather than
stock Noise interoperability of the custom combinations. Separate frozen fixtures cover both
production suites, the three hybrid patterns and the pattern N of the envelope; all previous expected
end-to-end KK bytes are preserved.

## Sending modes

| Mode | How cells leave | What an observer sees |
|---|---|---|
| Immediate | a cell leaves as soon as there is something to send, cover is added on top | the send pattern follows the conversation |
| Constant rate | cells leave on a schedule and a payload takes a cover slot | the pattern on the link does not depend on the conversation |

The mode and the cover cells are settings of the library (client.Config), and only the harness
cmd/lab chooses them, for its echo client.

The second mode is the countermeasure against flow linking. Its price is queueing: a message waits
for its slot, so latency grows at a low schedule rate and shrinks at a high one. The client's queue
holds 256 messages: when messages come faster than the schedule sends them and the queue is full,
a new message is dropped and counted, and the caller gets no error.

The client keeps a schedule of its own and leaves no choice: the conversation driver sends
exactly one request on every tick of -rate through the immediate mode of the library while there
is a circuit, and sends no cover cells on the wire. There is a request on every tick, message or
not, so the pattern on the link does not depend on the conversation. -jitter delays each request
within its tick and must be below -rate.

A constant rate at the client is not enough: a node that forwards a cell at once carries the phase
of the client's schedule onto the next link, and it reaches the exit. So a node can send on its own
clock.

- Node parameter: the send period. Zero means forwarding at once, as without the measure.
- Each circuit and each direction gets its own queue and timer on the node. Every tick sends one
  cell from the queue, or a link padding cell when the queue is empty.
- The first tick falls at a random moment within the period. Otherwise the timer would start with
  the circuit setup, which crosses the chain almost at once, and the client's phase would match
  the node's again.
- The queue is bounded, so neither the node's memory nor the latency grows without limit when a
  client sends faster than the node's period. A cell that arrives at a full queue closes the
  circuit: a node never loses a cell of a circuit, since a loss would break the counter order on
  the later links. Such a close is counted with the closed circuits.
- A queue whose send on the node's clock fails closes its link; the circuit is counted with the
  closed ones at most once, and cells that reach the stopped queue are counted as dropped. The
  link is closed by then and carries nothing more, so such a loss leaves no trace in the counter
  order.
- There is no shuffling across circuits: every circuit runs over its own TCP connections, so
  there is nothing to mix on a link. A mixing mode with reordering across circuits is planned
  ([#82](https://github.com/jimichi-org/jimichi/issues/82)).

Entry and middle send on their own clock in both directions, the exit only backwards: it has
nothing to send forwards. The price: at each such step a cell waits half a period on average, about
two and a half periods per round trip, and the links between nodes and from the entry to the
client carry a constant stream per circuit even while the client is silent.

The measure hides the timing of data cells from an observer on a link whose sending node has it
on. The setup cell and the opening and closing of a circuit's connections do not go by the node's
clock and stay visible (LIMITATIONS). A neighbouring node removes the link encryption and tells
padding from a real cell by its kind, so the measure does not help against a node.

A node can also hold data cells back (node delay):

- Node parameter -delay: the mean of an exponential delay per cell. Zero is the old behaviour: no
  stage, no goroutine and no draw. At most 400 ms: with a larger mean a round trip of five stages
  would run past the client's reply timeout of 10 s.
- A delay stage sits on every direction of the circuit where the node has a clock queue, in front
  of it: forward at the entry and the middle, backward at the middle and the entry, the exit's
  reply. Without -period the stage writes the cell to the link itself.
- Rule: cell i leaves at due_i = max(a_i + X_i, due_(i-1)), where a_i is the arrival and X_i ~
  Exp(-delay) are independent. A cell never overtakes the one ahead of it in the same circuit and
  direction, so the counter order on the next link is kept and nothing is mixed.
- The stage queue is bounded by -queue; a cell arriving at a full one closes the circuit and is
  counted with the closed circuits. Cells left in the stage when the circuit is torn down are
  counted as dropped. A stage whose handoff fails closes its link; the circuit is counted with the
  closed ones at most once, and cells that reach the stopped stage are counted as dropped.
- The draw comes from crypto/rand, 8 bytes per cell; the node takes no seed.
- The setup control cell (the node writes it before the stages exist), padding, and the opening
  and closing of connections are not delayed.
- Without -period there is no back pressure on the previous node: a stall of the next node longer
  than about -queue cells closes the circuit instead of holding back reads.
- Cost: nominally 5 means per round trip at 3 hops (2h - 1 stages); without padding the bandwidth
  does not grow. Counters delayed and delay_held (section "What is recorded during measurements").
- The parameter rule of the conversation (subsection "The -peer client") has no delay term: the
  client window is not recomputed for -delay, and the stand's manifests do not turn it on.

## Return path

A reply travels the same chain in reverse: the exit applies its layer, every relay towards the
client adds its own, and only the client strips them all. The direction enters the nonce, so a
forward and a backward cell never share one under the same key. The backward counter is separate,
and each relay checks the counter order in each direction separately. Like the forward one, it
takes a value of its own on every link: the exit and every relay on the way back add their backward
offset.

A relay cannot check a backward cell: its inner layers do not open for it. It therefore passes back
only cells of kind "data" with the next counter in turn, and any other cell closes the circuit.

The exit numbers its replies from zero, and the client knows the offsets of all nodes and recovers
the number of every reply. The client checks every reply, cover and payload alike, in this order:

| Check | What fails it |
|---|---|
| the header: the version, the kind "data", the circuit identifier of the client's link | a cell of another version or kind, another identifier; a reply that the entry relabels as link padding does not reach this check: the link drops it (link.ReadCell), and it counts as a reply that never arrived |
| every layer opens | an altered body or counter, a cell nobody sealed, a cell of another circuit, direction or position, a bad length under the last layer |
| the number of the reply is strictly the next one | a copy, a gap, a step back, a reorder of genuine replies |
| the number is below the count of cells the client has written to the link | a reply to a cell the client did not write: the exit answers every cell once |

Nothing is tolerated: the first reply that fails a check closes the circuit, and the client reads
nothing after it. A reply out of turn cannot be taken without taking a gap or a replay, and a reply
too many answers no cell of the client. A reply with a bad header or one that does not open takes no
number, and forward a node drops such a cell and keeps the circuit; the client closes the circuit
here as well: an honest chain produces no such reply, and the reply whose place such a cell took is
already lost. Of a circuit it closed the client keeps only which of the four checks the reply
failed, or that a frame on the link from the entry did not open. A circuit closed over the limit of
its own key is not a refusal. A reply that never arrives is not noticed by these checks.

A reply too long for a cell is replaced by a cover reply under the same number. The length is
checked before anything is sealed, so no nonce is used twice. Any other failure to seal a reply
closes the circuit.

The exit answers every data cell with exactly one backward cell: a message with its reply, a cover
cell with a cover reply. Replies to messages only would show every node on the way back, by their
number and timing, which cells were real. The count is the same in every mode; the timing matches
only when the delivery at the exit takes constant time or the nodes send on their own clocks.

With -exit mailbox the answer to every data cell is a mailbox reply of a constant 396 bytes, and
the exit does bounded work per request: one hash, operations on maps and
lists, the copy of one record. That work is not constant (subsection "Store"): the difference of
microseconds shows outside the exit only when the exit forwards at once.

## End-to-end layer and mailbox

The store at the exit (package mailbox, `cmd/relay -exit mailbox`), the end-to-end layer (packages
noise and e2e, CRYPTO), the conversation driver (package conversation, subsection "Conversation")
and the client that uses them (`cmd/client -peer`, subsection "The -peer client"). On the testbed
every relay runs with -exit mailbox, and both clients keep their queues on relay-5.

The -exit flag sets what the exit does with the payload of a data cell:

| -exit | Reply |
|---|---|
| mailbox (the default) | a mailbox reply, always 396 bytes |
| none | a cover reply |

Any other value is a refusal with code 1 before any key. A node does not echo: only the lab harness has
an echo exit.

The cell format does not change. A mailbox request and reply are the payload of an ordinary data
cell, and wire fills the rest of the body with random bytes. The client sends one request per
tick: a fetch from its own queue and, when it has something to put, a put into the peer's queue.
A record is a ciphertext of the end-to-end layer of a constant 392 bytes, opaque to the mailbox.

| Hops | Cell capacity | Left after a 427-byte request | Left after a 396-byte reply |
|---|---|---|---|
| 2 | 460 | 33 | 64 |
| 3 | 444 | 17 | 48 |
| 4 (c25519 only) | 428 | 1 | 32 |

### Queue and fetch capability

- Fetch capability F: 16 random bytes of the queue owner, not all zero.
- Queue identifier: `QueueID(F) = NewContext(p, "mailbox/queue", F).Sum()[0:16]`. The
  transcript is 62 bytes on c25519 and 60 on GOST.
- Whoever knows F fetches; whoever knows the identifier puts. The mailbox sees F in every
  request and keeps only the identifier.

### Request, 427 bytes

| Offset | Bytes | Field |
|---|---|---|
| 0 | 1 | version, 0x01 |
| 1 | 2 | tag, u16be: the number of the request on the circuit modulo 2^16 |
| 3 | 16 | F; zeros: no fetch |
| 19 | 16 | queue identifier for a put; zeros: no put |
| 35 | 392 | record; zeros without a put |

### Reply, 396 bytes

Every data cell gets a reply, never nil.

| Offset | Bytes | Field |
|---|---|---|
| 0 | 1 | version, 0x01 |
| 1 | 2 | tag of the request; 0 when the request is shorter than 3 bytes |
| 3 | 1 | status |
| 4 | 392 | record or zeros |

| Status bits | Meaning |
|---|---|
| 0x80 | bad request: length not 427, version not 1, or an identifier other than the one bound to the circuit; the other bits 0, the record zeros |
| 0-1 | put: 00 not asked, 01 stored, 10 the queue is full or the total record limit is reached, 11 refused: no room for a new queue |
| 0x04 | the record field holds the head of the queue |
| 3-6 | always 0 |

The client matches a reply to its oldest unanswered request by position: the replies of a
circuit arrive strictly in order, and the tag is a check. A reply is bad when:

- its length is not 396, its version not 1, a bit of 3-6 is set, 0x80 comes with another bit, or
  the record is non-zero without 0x04 (ParseReply);
- the tag differs, 0x80 answers a correct request, the put bits are not 00 for a request without
  a put or 00 for a request with one, or 0x04 answers a request without F (Reply.Answers).

A bad reply does not close the circuit: the mailbox can drop everything anyway, and closing would
give it one more cheap lever. The outcome of the put is unknown. A record in a reply that does not
parse is dropped; one in a reply that parsed but fails Reply.Answers still goes to the session
("Conversation").

### Store

Handling one request:

1. The hash QueueID(F) is computed before any check and before the lock, on every request, for a
   zero F and for a bad request too: whether it runs does not depend on the content of the request.
2. Length not 427 or version not 1: reply 0x80.
3. Binding: a circuit (its identifier on the inbound link of the exit, unique among the live
   circuits of the node) gets its fetch queue from the first non-zero F and its put queue from the
   first non-zero put identifier. A request with another identifier in a field already set gets
   0x80 as a whole, neither put nor fetch. An honest client fetches from one queue and puts into
   one.
4. Put: the queue is full or the total record limit is reached: 10. No queue and the queue limit
   reached: the queue fetched least recently is evicted if it was not fetched within the TTL,
   otherwise 11. Then the queue is created and the record is copied with its arrival time: 01.
5. Fetch: if the queue exists, the fetch time is noted, expired records at the head are removed,
   the head is taken into the reply and 0x04 is set. A fetch never creates a queue.
6. The payload slice is zeroed and the reply is built in a new slice.

- A queue lives as long as its owner fetches. It is held while its last fetch, or its creation
  for a queue not fetched yet, is within the TTL, whether or not the circuit that did it is still
  open. Nobody evicts a held queue.
- A circuit is bound to one fetch queue and one put queue for as long as it sends a request at least
  once per TTL; a cover cell is not a request. After a TTL without one the sweep removes the binding,
  and the next request may name other queues. Neither of the earlier two is held by then, so a circuit
  holds at most two at a time. A put does not extend the hold. The cost of holding N queues depends on
  how long the circuits stay open:
  - A circuit that closes after its requests holds the queue its put created for a TTL from the
    creation and the queue it fetched for a TTL from its last fetch, after it closes as well. N
    queues take about N/2 circuit setups per TTL. Every node limits setups per source address, the
    mailbox too, where a preceding relay is one source: at 0.2 per second and a TTL of 5 min one
    source brings about 60 setups, that is about 120 held queues, and the default 1024 queues take
    about 9 sources.
  - A circuit that stays open holds its fetch queue as long as it lives: every fetch restarts the
    TTL and every request restarts the idle timeout of the circuit (-idle-timeout, 5 min; padding
    does not count), so one request per 5 min keeps both until -circuit-lifetime, 24 h. A queue
    its put created is held for a TTL from the creation and after that only by fetches; the next
    sweep removes it, and one more put of the same circuit creates it again. So a circuit holds two
    queues, one of them with a gap of up to 30 s per TTL in which it can be evicted, and N queues
    take about N/2 open circuits with about two requests per TTL each, that is N/2 setups per 24 h.
    At the mailbox
    every open circuit is one inbound link: at most 32 from one preceding relay and 512 in all
    (-max-links-per-source, -max-links), shared with the honest circuits.
- The binding table is bounded; when it is full, the binding seen least recently is evicted. An
  evicted honest circuit binds again to the same identifiers; another one may name two more queues
  while the first two are still held.
- Every 30 s the expired records, the empty queues not fetched within the TTL and the bindings
  not seen for longer than the TTL are removed.
- Removal on fetch is the acknowledgement: there is no second delivery. A node restart loses
  everything.
- A reply carries only the tag, the status and the record: no queue depth, no time, no
  identifiers.
- The array of a record is zeroed when it is fetched, when it expires, when its queue is evicted
  and when the node stops. The request the mailbox is given and the hash transcript are zeroed,
  the opened frame of the exit layer under zeroing; Hash leaves no copy of its input
  ([CRYPTO](CRYPTO.md), "Known gaps"). Stack copies of the parsed request and, on GOST, the MGM
  working buffers of the exit layer remain in memory. The cell and the link buffer hold only the
  ciphertext of the exit layer.
- Work per request is bounded, not constant: one hash, operations on maps and lists, a copy of one
  record for a put or a fetched head, and at most -mailbox-depth removals of expired records at
  the head of the fetched queue. No request walks the queues; only the timed sweep does. The
  difference is microseconds; outside the exit it shows only when the exit forwards at once
  (-period 0).

| Limit | Flag | Default |
|---|---|---|
| TTL of a record and of a held queue | -mailbox-ttl | 5 min |
| records per queue | -mailbox-depth | 16 |
| queues | -mailbox-queues | 1024 |
| records in all | -mailbox-records | 16384, 6.1 MiB of records |
| circuit bindings | none | 4096 |

-mailbox-records is at least -mailbox-queues x -mailbox-depth, or the node does not start: with less,
full queues of others would use up the records, and a put into a queue its owner fetches from would
be refused with 10. Whoever raises the depth or the number of queues raises the records with it, and
the memory limit of the node too: it has to cover the records at 392 bytes each with room for the
collector, which by default lets the heap grow to about twice the live data. A node killed for memory
loses every queue and comes back with a new identity. The other way to satisfy the rule is a lower
-mailbox-queues: a depth of 256 with 64 queues fits the default 16384 records.

The mailbox sees both queues of every circuit, the time of each request and the outcome of each
put, so it links the two circuits of one conversation. It cannot read the records.

Counters (aggregates): mailbox_requests, mailbox_queues, mailbox_records, mailbox_bindings,
mailbox_puts, mailbox_put_full, mailbox_put_refused, mailbox_fetches, mailbox_hits,
mailbox_expired, mailbox_evicted, mailbox_bad. They appear only in /stats on loopback and only
with -exit mailbox together with -counters exact, never in the stdout line: stdout goes to the kubelet logs on
the node's disk, and the number of queues and records would show pending messages.

### Conversation

Package conversation drives a client's conversation with one contact over a circuit that ends on
a mailbox. Package e2e runs the session (the KK handshake, the ratchet, staleness; CRYPTO, section
"End-to-end layer"), and conversation decides what to put and when. The -peer client uses it
(subsection below).

Tick:

- Every rate exactly one request while there is a circuit; no cells while it is being rebuilt.
- First of all a tick erases the keys of a session whose age is over (Renewal of the keys below), without a
  circuit as well: not even the record of this tick goes under them.
- Starting the handshake over and writing the new kk1 come after the request of the tick is sent, so
  they do not delay it: the kk1 of a new epoch is offered from the next tick on. While there is no
  circuit there is nothing to delay, and the handshake limits are checked on every tick all the same. The
  exception is the restart on a failed kk2 (Epochs below).
- The work of a renewal of the keys comes after the send as well, one piece a tick at most, and only with a
  circuit: without one the first message would age while nothing carries it, and the new keys would live
  shorter.
- Every request fetches from the own queue, before the contact is pinned and after. The tag of a
  request is its number on the circuit modulo 2^16; on a new circuit the count starts from zero
  again.
- The put into the peer's queue is chosen by the first row that applies:

| Condition | Put |
|---|---|
| a drain slot (below) | none; if this tick would have sealed a new record, the slot does the same work and erases the result |
| W requests with a put are already in flight | none |
| the session offers a handshake record (kk1 at the initiator, kk2 at the responder) | that record, the same bytes; in the hybrid handshake the next one not yet stored, in turn |
| without CoverPuts: there is a sticky data record, 30 s have passed since the last sealed record, and the session can seal | a new record in place of the data records put as copies (Unknown outcome), which becomes sticky |
| without CoverPuts: there is a sticky data record, and W - 1 requests with a put are in flight | none: the last place in the window is kept for the seal due at the keepalive |
| without CoverPuts: there is a sticky data record, and a responder has learned the outcome of no put for 90 s or its messages wait after a kk1 or a part of one | none: the initiator may hold the session no more (Unknown outcome) |
| there is a sticky record of the current epoch | a copy of it, the same bytes |
| the initiator has not yet sealed its first record after kk2 | a new record, which becomes sticky (the confirming record) |
| without CoverPuts: an unconfirmed responder with an ask raised | a new dummy record with the ask, which becomes sticky |
| without CoverPuts: an ask opened at the initiator and the limiter lets it through | a new record (the answer), which becomes sticky |
| the first new record after the end of a circuit took data records off, with CoverPuts only if a sticky one was among them (Rebuild) | a new record, which becomes sticky |
| stall mode | a new record, which becomes sticky (the probe) |
| without CoverPuts: fewer new records since then than were taken off | a new record |
| otherwise | a new record |

- A new record is real when there is a message and the session can seal it (the responder only after
  confirmation). Otherwise it is a dummy when cover puts (CoverPuts) are on, when the initiator has
  not yet sealed its first record after kk2, when it replaces a data record taken off, or when
  30 s have passed since the last sealed record (keepalive), or when a renewal of the keys asks for one.
  Otherwise there is no put. A stale session
  and a session whose handshake has not finished give no new record.

Drain (DrainEvery, -drain-every at the client; 0 by default, off):

- Only with CoverPuts and once the contact is pinned. A request whose tag is D - 1 modulo D
  (D = 4, 8 or 16) is a drain slot: it carries no put in any state of the session, the handshake
  included. A slot does not count as a full window.
- A slot takes the same branch of the choice as an ordinary tick: if the tick would have sealed a
  new record (fewer than W requests with a put in flight, no sticky record, no handshake record
  offered, a session that can seal), the slot does the same work of sealing under a key no
  record takes and erases the result (CRYPTO, "Hash ratchet"). It takes no record number. On a tick with
  a copy, a handshake record, a full window or no session the slot seals nothing.
- The confirming record, an ask and an answer are not settled on a slot and go on the next tick
  outside the slot.
- Only the peer puts into a queue, so a backlog left in a queue by skipped fetches is drained only
  by the peer's slots: one record per slot, within D x B ticks for a backlog of B (B at most the
  queue depth, 16): at D = 4 and a rate of 200 ms within 64 ticks, 12.8 s.
- The price: a share of puts of (D - 1)/D, a message limit at a rate of 200 ms of 3.75 per second
  at D = 4, 4.375 at 8, 4.6875 at 16; on average a message waits 1/D of a tick longer. D = 2
  would halve the puts and is refused.
- Without CoverPuts there are no slots, and DrainEvery other than 0 is refused: the queue drains
  between messages.

Window and sticky record:

- Puts are pipelined: up to W = 16 requests with a put unanswered, a new record on every tick. As
  long as W x rate exceeds the round trip of the circuit, there is a put on every tick and the
  pattern of puts does not depend on the delay.
- A refused put (10 or 11) turns stall mode on: the real body of a record that is not sticky goes
  back to its place in the outbox by the order it was sent in, a dummy that is not sticky is
  forgotten, a sticky record stays.
- In stall mode one record (the probe) is put as copies of the same bytes on every tick until
  one of the copies gets 01; then stall mode is off and the pipeline resumes. The receiver drops
  the copies by the record number. Without CoverPuts these copies end at the keepalive as well: 30 s after
  the last sealed record the probe is sealed under a new number, so a mailbox that goes on refusing gets
  one more seal every 30 s.
- A handshake record is also put as copies, but the session holds it and not the driver, which asks
  for it on every tick as long as it is offered. An 01 tells the session that the mailbox holds it, and
  from that moment the initiator waits for kk2. Copies of kk2 also stop once the first record of the
  initiator has arrived.
- The outcome of a put of a handshake record the session no longer offers changes nothing: 10 or 11 for
  such a copy does not turn stall mode on.
- The hybrid handshake (the default on c25519, CRYPTO, "Hybrid KK handshake") is five records of the same size
  per side:
  - every tick with a put carries the next record not yet stored, in turn; an 01 takes only its own record
    out of the turn, while 10, 11 and an unknown outcome leave it in;
  - the set is stored once all five got their 01 within one wait for kk2 (-handshake-timeout). A record stored
    earlier than that goes back into the turn with the same bytes at the next 01: its TTL could otherwise run
    out before the rest are queued, and the initiator would wait for the kk2 of a set that is gone. The wait
    for kk2 starts when the set is stored;
  - a part of the peer's set is taken, but it does not change the session and does not count as a record of
    the peer: such a reply is an answered fetch for the staleness rule. At a confirmed responder the messages
    wait after it (Staleness and a new handshake);
  - what is left of kk2 is dropped once the initiator's first data record opened;
  - the handshake takes 8 ticks with a put more than the classical one, four records more on each side. The
    number, the size and the schedule of the requests do not change.
- The initiator's first record after kk2 (the confirming record, real or a dummy) is also put as
  copies until 01: only it lets the responder seal real messages, and without CoverPuts nothing
  else would follow it until the keepalive. In stall mode it is the probe. After 01 it is not put
  again, like any record (Rebuild).
- Without CoverPuts a data record with an unknown outcome becomes sticky too, a message and a dummy
  alike; several go one by one in the order of their numbers, since the peer refuses a number below one
  it has taken, and a later data record already sticky waits behind them. Nothing new is sealed before
  them until 30 s after the last sealed record (Unknown outcome).
- Without CoverPuts copies of a data record take at most W - 1 places in the window. The seal due at the
  keepalive always finds the last one, as long as the reply timeout is shorter than the keepalive: with a
  full window whoever holds the replies back would pick the tick of that seal. So a window of 1 is refused
  without CoverPuts.
- No data record outlives a silent circuit: they are taken off, and the
  first new record of the next circuit is sealed under a new number and becomes sticky again, with
  CoverPuts only in place of a sticky one (Rebuild).
- The outcome of a copy of a sticky record already taken off changes nothing. A sticky record that went
  behind an earlier one is not taken off: an 01 for its copy counts, and it is not put again.

Reply:

- A reply belongs to the oldest unanswered request by position, and the tag is a check; parsing
  is strict (subsection "Reply, 396 bytes").
- 01: the sticky record is taken off; a real body, of the probe, of the confirming record or of a
  record that is not sticky, counts as delivered to the mailbox and is zeroed.
- 10 and 11: stall mode; the sticky record stays and goes on being put.
- A bad reply: the outcome of the put is unknown (Unknown outcome), stall mode stays as it is and
  the circuit is not closed. A record in a reply that parsed still goes to the
  session: the mailbox has already taken it from the queue, and the session authenticates it and
  drops a repeat.
- A record in a reply is held before pinning (up to 16, the oldest pushed out) and goes to the
  session in order after pinning; after pinning it goes to the session at once.
- After pinning, a parsed reply without a record that opened is an answered fetch for the
  staleness rule; a bad reply is not.
- A message that opened goes to the caller through a queue of 256; when the queue is full it is
  dropped and counted.

Outbox:

- One secmem buffer of 256 slots of 368 bytes, 94208 bytes, 23 pages. It is made when the conversation
  starts and released when it ends, so the number of waiting messages does not change the locked memory,
  and a full outbox takes no page from a handshake. If the pages cannot be locked, the conversation does
  not start.
- Send copies a body into a free slot. It stays there while the message waits, while its record is in
  flight, sticky or put again, and while it is given back; sealing reads it from there.
- The 01 of its record frees the slot, zeroed under zeroing. Without a free slot Send drops the message
  and counts it, so 256 is the bound of the messages without an 01, those in flight included.

Unknown outcome (a bad reply, or the end of the circuit before the reply):

- The rule: an unknown outcome does not call for a seal at its moment. The moment of a bad reply or of a
  close is picked by the mailbox or a node, and an observer of the entry could see a seal made at it.

| | Without CoverPuts, where a seal shows | With CoverPuts, where every tick seals |
|---|---|---|
| bad reply | the same record again, sticky, until 01 or the keepalive | a sticky record stays; any other body goes back to the outbox and is sealed on a later tick, a dummy is forgotten |
| the circuit closed, refused or failed | the same record again on the next circuit, sticky, until 01 or the keepalive | sealed anew (Rebuild) |
| the reply timeout ran out | sealed anew at once, the one exception (Rebuild) | sealed anew (Rebuild) |

- Without CoverPuts the copies of data records end 30 s after the last sealed record, when a keepalive would
  be sealed anyway. Holding replies back does not move that moment, since the copies leave a place in the
  window. Without a circuit at that moment the seal goes with the first request of the next one, so a node
  that closes the circuit can put it off that far. The 30 s of the copies and of the keepalive go by the
  running time or the wall clock, whichever shows more. All data records put as copies are taken off, the sticky
  one and those behind it, and the bodies go back to the outbox. The first new record becomes sticky. A stale
  session can seal nothing, so its copies go on, except in the next case.
- A responder without CoverPuts that learned the outcome of no put for 90 s by the same two clocks puts no
  copies from then until that seal, and none while its messages wait after a refused kk1 or a part of one: the
  initiator may have dropped the session, and a copy the mailbox takes would be lost. The seal does not come
  earlier for it, and the record it gives while the messages wait is a dummy (Staleness and a new handshake).
  In a stale session, which has no such seal, the copies stop until a record of the initiator opens or a new
  session comes, and after a part of a kk1 too, however long the other parts take.
- With CoverPuts a sticky record stays until 01 or the end of the circuit, with one exception: a responder that
  learned the outcome of no put for 90 s by the same two clocks takes it off, once 30 s have passed since the
  last sealed record. A refused kk1 does not stop its copies, so one message may still go out under the session
  the initiator dropped.
- As many new records are sealed as were taken off, there and after a silent circuit: the first at once, the
  others from its 01 on, one per tick, a dummy when no message waits. Fewer would tell the mailbox that
  some of the records were dummies.
- So without CoverPuts a mailbox that spoils replies and a node that closes circuits get no new seal of a
  record already sealed before the keepalive, however often they do it, and the mailbox cannot tell a message
  from a dummy by what follows a spoiled reply. Other seals are left to them, the full list is in LIMITATIONS:
  the asks of an unconfirmed responder, at most 2 per epoch (Rebuild), the messages of a confirmed responder
  that wait for a new session (Staleness and a new handshake), in every renewal of the keys the parts of the
  initiator's first message and of the answer, each message once more every 10 s while the peer's record
  that follows it is withheld, and the record each side owes after the change (Renewal of the keys), and the
  messages sent meanwhile. The last wait behind the copies and are sealed from the 01 of the last copied record
  on, one per tick, and the mailbox or a node picks that moment by letting the 01 through. The peer drops the
  copies by their number, so no duplicate comes of a copy.
- Why the copies end: the mailbox may have stored the records, and the peer then opens nothing while their
  copies go out. 16 records of a closed circuit at a round trip of 6 s would take 96 s, past the
  staleness bound.
- The price: the repeats wait for each other, one round trip each, and hold back new messages meanwhile, for
  up to 30 s after one disturbance. A mailbox or a node that keeps the outcome unknown holds back all later
  messages for as long as it does so: at the keepalive the oldest body is sealed first again. Past the 256
  of the outbox Send drops them. A body sealed anew at the keepalive may arrive twice, and once more per 30 s
  of such a disturbance. A record that was in fact refused, while
  a later one was stored and opened, comes behind a taken number, and its message is lost: when the reply
  with the refusal was spoiled, and when the circuit ended before it.

Epochs:

- The epoch of the session grows with every new handshake: a restart of the initiator (no kk2
  60 s after kk1 was stored, a kk1 written 7.5 min ago, staleness, record numbers exhausted, a failed
  kk2) and the responder replacing its session on a fresh kk1.
- A failed kk2 is one that opened, but the initiator could not set up the session for a failure of its
  own. In the hybrid it is also a kk2 whose five parts all carried valid tags, but which did not open or
  met such a failure while it was read. The new kk1 is then written at once, when the reply is handled, and
  not after the send of a tick; it is offered from the next tick on as well.
- The limit of 7.5 min (HandshakeLife) holds whether the mailbox stored kk1 or not: without it a mailbox
  that does not store kk1 would keep the private half of e_I in memory for as long as it likes. It is the
  record TTL of 5 min, the sweep of 30 s and two waits for kk2 of 60 s: if the records ahead of kk1 were
  queued before it was written, it is stored before the limit runs out, with time left to wait for kk2.
- The TTL here is the default one: the client does not learn the -mailbox-ttl of the exit. If the exit has a
  longer one, the records ahead may outlive the limit, and kk1 is written anew before it is stored, or waits
  for kk2 for less than 60 s. That means extra handshakes until the queue has room. A longer -mailbox-ttl
  needs a longer -handshake-timeout, which lets e_I live longer too.
- The limit is counted on the wall clock and on the running time of the host, and acts as soon as either
  says so: the running time stands still while the host sleeps, and the wall clock can be set back. A wall
  clock set forwards costs one extra handshake. In the hybrid the ML-KEM seed and all five records are under
  the same limit, stored or not. The wait of 60 s for kk2 goes by the running time alone:
  after a short sleep a kk2 that is already in the queue is still taken.
- On a change of epoch the sticky record of the previous epoch and those waiting behind it are
  dropped, their real bodies and those of the pending requests of the previous epoch go back to the
  outbox at once, the outcomes of their puts no longer affect anything, and the handshake record of
  the new epoch goes first, after a restart from the next tick on.
- A body sealed anew after an unknown outcome may arrive twice; the order of messages is not guaranteed
  across refusals.

- The hybrid needs time for five records of each side, so a wait for kk2 below 40 request periods is refused:
  in 40 periods a set passes both a full queue and a round trip as long as the window. At a rate of 200 ms
  that is 8 s, and with a wait of 60 s the longest rate is 1.5 s. The classical handshake has no such bound.
- This check knows the client's own -rate alone, while the wait for kk2 is mostly the fetches and the puts of
  the peer. With a slower peer the initiator needs 40 periods of the peer: with less, every handshake can
  start over before its kk2 comes, with no session and no error. The default 60 s cover any peer whose -rate
  is 1.5 s or less. The roles follow from the keys, so with a slower -rate the same longer
  -handshake-timeout goes to both clients.

Renewal of the keys (CRYPTO, "Renewal of the keys"):

- The initiator starts one when P (-renew-every) has passed since the session was made or since the last
  renewal ended, and a record of the responder without an ask has opened. One runs at a time.
- The message of either side goes in parts inside dummies: one part without a KEM, five with it. A part takes
  a place a dummy would have taken and is sealed anew under its own number every time. The parts go round
  until the answer shows: at the initiator until the first part of B, at the responder until the first record
  under the new keys.
- A pass is every part once with priority: they go while messages wait too, but in turn with them, and without
  CoverPuts as well. The first pass begins at once, the next one no sooner than 10 s after the last one began.
  Outside a pass a part waits for the place of a dummy.
- After going over to the new sending keys a side owes one record, without CoverPuts as well: the peer would
  otherwise learn of the change only at the keepalive. That record is not sticky. Copies of records under the
  old keys go before it, their numbers are lower.
- A renewal does not change the epoch: sticky records, bodies and the counts of asks, answers and waits stay.
  The change loses nothing: a record under the new keys has a number above all earlier ones, and the queue of the
  mailbox keeps the order.
- A drain slot seals the same part and erases it, and does not move the round on.
- With CoverPuts the mailbox sees the same requests, numbers and outcomes on the same ticks as without
  renewals, until the keys reach the bound of their age. Without CoverPuts a renewal is extra puts, the parts and
  one record of each side: once every P while the answer arrives, otherwise a pass every 10 s until the renewal
  completes or the keys reach the bound.
- The bound: both sides erase keys older than P + 15 min, and the initiator starts a new handshake. That
  happens when no renewal completes for that long: the circuits are silent, the mailbox drops a part of every
  pass, or the peer is away. Messages under the old keys that still waited in the queue are lost.
- The request period, P and the length of a renewal go together: P below 40 request periods with a KEM or 20
  without one is refused, or the pause would be shorter than the renewal itself. The default of 60 s passes up
  to 1.5 s with a KEM and 3 s without one.
- The initiator sets the pace, and the role follows from the keys of the cards, so -renew-every is set the same
  at both clients. Different values other than 0 lose no messages while records are delivered.
  In a long outage the side with the smaller P erases its keys sooner, and what the other side puts under them
  until it goes stale or takes a new handshake is lost. 0 at the initiator alone means that the
  responder erases its keys once every P + 15 min, and what the initiator puts until it goes stale is lost each
  time; 0 at the responder alone means that it has no bound on the age.

Staleness and a new handshake:

- A session goes stale after 90 s of answered fetches without a record of the peer that opened;
  the session gets it as 90 s / rate fetches, 450 at a rate of 200 ms (CRYPTO, subsection "KK
  handshake").
- An honest conversation does not go stale while its keys are below the bound of their age (Renewal of the
  keys): with CoverPuts each side puts a record on every tick outside
  the drain slots, without them it seals a new one every 30 s, copies waiting or not. Once the initiator
  has sealed its first record after kk2 and the responder no longer offers kk2 (its 01 came, or that
  first record opened), this holds for any number of silent circuits in a row as well, at any rate from
  39.22 ms to 3 s and in any state of the put, if the silence is no longer than the bound, and for circuits
  closed before the reply timeout and
  replies that come late as long as the requests pass (Parameter rule). A silent circuit is one whose
  requests reach the mailbox while no reply comes back until the reply timeout.
- If the circuits of the responder go silent while it still offers kk2, the initiator gets only copies of
  kk2, opens nothing, goes stale after 90 s and starts a new handshake.
- A gap in the record numbers of any length leads to no new handshake (CRYPTO, "Hash ratchet").
  Staleness, the bound on the age of the keys, no kk2 within 60 s, a kk1 older than 7.5 min, the last record
  number and a failed kk2 (Epochs above) do.
- If the requests do not reach the mailbox either, the peer goes stale after 90 s: an initiator
  starts a new handshake, and a live responder refuses its kk1 until it goes stale itself or its keys are
  older than P + 7.5 min. A renewal under way at that moment is not lost: a stale responder keeps the next
  keys, and a record of the initiator under them revives the session.
- Such a responder does not know that the initiator no longer holds the session: the mailbox would take its
  messages, and nobody could open them. So its messages wait in the outbox, those of an unknown outcome are not
  put as copies, and it puts dummies as before:
  - after a refused kk1 that opened, until a record of the initiator opens or a new session comes, also when
    the session goes stale meanwhile. A replayed old kk1 or one forged by KCI therefore holds the messages
    back until the next record of the initiator and resets nothing;
  - after a part of a hybrid kk1, for 32 replies more, and each further part of the same kk1 starts the 32
    over: the parts come as slowly as the initiator puts them. A record of the initiator that opens ends this
    wait too: an initiator that starts over puts its kk1 behind its last record, so from a mailbox that keeps
    the order the part was a replay. A stale session takes the kk1 once it is whole, so there the wait does not
    end after 32 replies;
  - when for 90 s, by the running time or the wall clock, no reply told the outcome of a put, for another 32
    replies from the first that does: kk1 comes behind the records the queue held, and in a full queue it
    takes the first place freed. That is two default queue depths; the client does not learn a larger
    -mailbox-depth. Neither a refused kk1 nor a record of the initiator ends this wait: the mailbox may hand
    out an old kk1 before the records the queue held. The state the session was in when the 90 s began does not
    matter: an old record of the initiator confirms an unconfirmed session and revives a stale one before the
    kk1 behind it comes.
- Whoever holds back the reply that ends a wait picks the moment the messages are sealed. So a session has at
  most 3 waits after a kk1 or its part, and the parts of one kk1 and its refusal are one wait unless 32 replies
  pass between them. An honest new handshake takes one, two when a set before it lost a part. After the third
  the messages go out as before: a mailbox that spent the waits on old kk1s can then have messages sealed under
  a session the initiator holds no more, that is lost, which it can do by dropping them as well. The wait after
  90 s comes at most once in 90 s.
- What the responder sealed or put as a copy between the moment the initiator dropped the session and the
  arrival of its kk1 is lost. After an outage of the responder that is nothing while 32 periods of the
  responder are longer than a period of the initiator and two round trips, but for an outage that ends within
  about a round trip of the 90 s: a message sent just before the bound may come after the initiator went stale.
  It also takes an initiator that has a circuit when the responder comes back. If its kk1 found no room in the
  full queue and it then lost its own circuit, no kk1 comes within the 32 replies, and the messages sealed after
  them are lost.
  After a restart of the initiator under the same identity it is the messages of that time.
- That condition comes of counting the waits in replies: the initiator may go stale only after the responder is
  back, and it puts its kk1, or the next part of it, once in a period of its own. At a period of 200 ms on both
  sides 32 replies take 6.4 s, enough for a round trip of up to 3 s. With slower circuits, or a responder with a
  period some 30 times shorter than that of the initiator, the 32 replies may be over before the kk1 comes, and
  messages go out under the session the initiator dropped.

Rebuild:

- The end of a circuit: the far side closed it, the client refused a reply, a send failed, or the
  oldest request has waited for its reply longer than 10 s (then the driver closes the circuit
  itself).
- The driver closes over the reply timeout only when the same request is late on a second tick, at least half
  a period after the first. A process that stood still for 10 s (SIGSTOP, a frozen container) finds its
  requests late while the replies wait in the socket, and the mailbox no longer has the records in them.
- After a failed send the replies the client had already read from the connection are taken first, for at most
  half a period. Those still in the socket are gone: a failed write closes the connection.
- A send waits at most 5 s for an entry that does not read (client.DefaultWriteTimeout); then it fails. The
  loop of the conversation stands in the send meanwhile, so the wait is half the reply timeout. The end of
  the conversation does not wait for it: Close closes the circuit from the goroutine of its caller.
- Unanswered requests get the outcome "unknown". The session goes on offering its handshake record: the
  bytes cannot be made again without a new epoch. Data records stay too when nothing shows but a close,
  and go on as copies until the keepalive (Unknown outcome). Otherwise, that is with CoverPuts whatever
  ended the circuit and without them when the reply timeout ran out, the bodies go back to the outbox.
  With CoverPuts the first new record of the next circuit becomes sticky only if it takes the place of a
  sticky record, a dummy when no message waits. Without them every data record in flight gets a new one in
  its place, a dummy when no message waits, and the first of these becomes sticky.
- Why not a copy: the mailbox may have stored the record and handed it to the peer while the 01 was
  lost with its reply. From then on the peer would refuse the copies by their number, open nothing
  new and go stale after 90 s. Without CoverPuts a seal shows at the entry by itself, so a node that
  breaks circuits cannot call for one before the keepalive, and after a silence each waiting record is
  sealed again at most once in 11 s, from the first request of the new circuit on.
- So a message of the side whose circuits are silent may arrive once per such circuit and once more,
  with CoverPuts once per circuit closed on it as well, and without them once per 30 s of copies. An ask
  stays an ask, and sealing anew does not add to the count of asks and answers of the epoch.
- A record the mailbox handed out in the reply to an unanswered request is gone: the mailbox
  removes a record when it hands it out, and once a copy got 01 the sender does not put it again.
  Unless another stored copy reaches the receiver (with a round trip shorter than the rate the
  mailbox stores one), a real message is lost, a lost kk1 or kk2 costs the 60 s wait for kk2 and a
  new handshake (in the hybrid one lost part of five is enough, if the mailbox held a single copy of it;
  nothing is sent again), and without the confirming record the responder seals real messages only after
  the initiator's next record opens: with CoverPuts on the next tick, without them after an ask.
- An ask (without CoverPuts only): an unconfirmed responder puts a new dummy record after a lost
  fetch (the end of a circuit with unanswered requests, or a reply that does not parse); every
  dummy before the confirmation carries the ask bit (CRYPTO). It is sticky and put as copies until
  01. If 10 s (the reply timeout) after that 01 the responder is still unconfirmed, it asks again.
  The outbox takes no part in the decision.
- An answer (without CoverPuts only): an initiator at which an ask opened puts a new record, real if
  a message waits, a dummy otherwise; it is sticky. At most once in 10 s, and not within 2 s of the
  last record the initiator sealed: an ask that opens that soon was most likely sealed before the
  record reached the responder. A later record of the responder without the ask bit shows that it is
  confirmed and withdraws the ask. A confirmed responder without cover puts that has no message
  puts no such record before its keepalive, so an ask that crossed the confirming record still
  stands after 2 s and buys one needless answer; so does one that crossed it on a round trip longer
  than that.
- At most 2 stored asks and 2 answers begun per epoch, a record sealed anew after a silent circuit or at
  the keepalive not counted; after that the keepalive in 30 s remains. A change of
  epoch resets both counts, the confirmation the count of asks. With CoverPuts the driver neither
  raises an ask nor answers one: the initiator puts a new record on every tick anyway.
- The caller's Dial builds the new circuit. For the -peer client it is the same entry, a fresh
  mirror from it, first the same chain, and new middle hops to the same mailbox only when that
  chain cannot be dialled, at most 2 times per process (section "Choice of the chain"). The
  session, the identity, the fetch capability, the pin and the outbox live for the whole
  conversation, and a rebuild leaves them alone. Dial takes a context that ends with the conversation: a
  request to the mirror, a connection or a link handshake under way stops at once, so the end of the
  conversation waits for none of their timeouts.
- A pause of 1 s before the first attempt, and the pause doubles after each failure, up to 60 s.
  A circuit whose cell cannot carry a request is a failure.
- The conversation ends when the rebuild fails for 10 min, when three circuits ended in a reply
  refused by the client within 10 min, or when another card arrives after pinning. The circuit is
  then closed, and the session keys, the message bodies the conversation still holds and the
  records held before pinning are zeroed.
- The caller learns only the class of a circuit end: a reply refused by the client, the wait for
  a reply ran out, a failed send, or a close by the far side. No node is named.

Lost request (one that does not reach the mailbox):

- The links are lossless, so a request is lost only at a node or with its link. A broken link ends the
  circuit at once.
- A request lost at a node is noticed in one of two ways. The next request that arrives behind it is out of
  turn, the node that takes it closes the circuit, and the client sees the end no later than a reply to that
  request would have come. If nothing arrives behind it, the reply timeout ends the circuit.
- The request is not repeated on its circuit. Until the end one request still goes on every tick with the next
  tag. Once the window of puts is full, the requests carry none until the end (Window and sticky record). What the
  lost requests carried goes on the next circuit (Unknown outcome, Rebuild), behind the records ahead of them
  whose replies the end took: the first request leaves on the tick after the dial.

| Case | From the tick of the lost request to the first request of the next circuit, at most |
|---|---|
| k requests lost in a row, a later one arrives | k x rate + round trip + 1 s + B + 2 rate |
| nothing arrives any more | 10 s + 1 s + B + 4 rate |

- 1 s is the first pause and B the mirror, the connection and the setup of the new circuit, as in the
  parameter rule; the periods are the rounding up to a tick and, at the timeout, the second late tick. The
  first row holds as long as it is the shorter one. Both take the first dial to succeed and no -jitter.
- Why there is no repeat:

| Who | What a repeat on the same circuit would show |
|---|---|
| nodes | nothing gets through a circuit that lost a request, so a repeat helps only if the nodes let a gap in the counters pass, and a gap is a mark on every later link. If the request was only held back, the repeat is a cell called for by whoever holds it, at a moment of their choice |
| mailbox, the request was lost | a gap in the tags and then the repeat out of turn: that the client misses a reply, and for how long |
| mailbox, only the reply is missing | two requests with one content, which shows the same. The second fetch takes another record, unless the mailbox kept the records it handed out and their tags |
| observer of the entry | a cell beside the schedule; in place of the request of a tick, a tick without the seal of a new record |

- The client cannot tell which of the two mailbox cases it is in: all it sees is that no reply comes.
- A full window gives ticks without a seal in a long silence as well, so the decision does not rest on that sign
  alone.
- Without a repeat a loss shows as the end of the circuit and a new one, which the order of the counters
  brings about in any case. A repeat would add marks and save neither, so the variant that shows less is
  taken. The price is the delay above (LIMITATIONS).
- Copies of a sticky record are not such a repeat: they go on every tick until 01, and no missing reply
  calls for them.

Parameter rule:

- The round trip of a circuit of h hops, when the nodes send on their own clocks, is at most
  (2h - 1) node periods plus the network: on the testbed 5 x 190 ms = 0.95 s for 3 hops and
  1.33 s for 4; on average 2.5-2.8 periods, about 0.5 s.
- The window must cover the maximum: W x rate > (2h - 1) x node period. At W = 16 and a rate of
  200 ms that is 3.2 s.
- The reply timeout of 10 s is 7 times the maximum. At most 256 requests are in flight, the one of the
  tick that finds the oldest late included. That many replies fit the queue in front of the driver, so no
  reply is lost before it is matched; with 256 in flight the circuit ends on the first tick that finds the
  oldest late and does not wait for a second one.
- A silent circuit loses up to one record per request until the reply timeout. No backlog is needed:
  with cover puts the peer adds a record on almost every tick. The gap is up to 10 s / rate + 1 records,
  51 at 200 ms and 256 at 39.22 ms, plus those refused since the last record that opened. It does
  not break the session, whatever earlier circuits lost; the records handed out are gone.
- A silent circuit must be replaced before the peer goes stale. The longest pause in the records of one
  side around one such circuit, B being the mirror, the connection and the setup of the new one:

```
G = keepalive + reply timeout + first pause + B + 5 rate        5 rate: rounding up to a tick, the second late tick
G + 2 rate <= staleness                                         2 rate: rounding of the fetch count, the phase of a fetch
30 + 10 + 1 + B + 7 rate <= 90                                  rate = 3 s: B <= 28 s
```

- Without CoverPuts copies add no term to the rule, however many records wait and however long the round trip
  is: they end at the keepalive. The first tick after it finds a place in the window, but there may be no
  circuit; that lasts the pause and B, and G has both.
- The rule takes the requests to pass at once. A node that holds back the request with the new record adds
  less than the reply timeout, since the circuit ends by then: at a rate of 3 s that leaves B <= 18 s.
- Hence the upper bound of the rate: staleness / 30, which is 3 s. The connection and the link handshake
  take up to 10 + 10 s and the mirror comes on top, so 5 s would leave nothing to spare. Failed rebuilds
  with their pauses are outside the rule. So is -jitter: it holds back the puts of one side and the
  fetches of the other, each by less than a period, so with a jitter close to 3 s B <= 22 s. The
  driver checks this bound only: a caller that sets another keepalive or reply timeout checks the whole
  rule itself.
- A drain slot takes no record number, so the drain adds nothing to the gap.
- Without node clocks the round trip is under a millisecond and the window never fills.
- The rule has no term for the node delay (-delay): the window is not recomputed for it.

| Parameter | Default |
|---|---|
| request period rate | set by the caller, from 39.22 ms to 3 s |
| window W | 16; at least 2 without CoverPuts |
| keepalive without CoverPuts | 30 s |
| drain slot D | 0 (off); 4, 8 or 16 |
| asks and answers per epoch | 2 and 2, at most once in 10 s |
| staleness | 90 s |
| reply timeout | 10 s |
| wait for kk2, limit of the life of kk1 (HandshakeLife) | 60 s, in the hybrid at least 40 rate; TTL + 30 s + 2 waits for kk2 = 7.5 min |
| pause between renewals of the keys P, bound on their age | set by the caller, 0 turns both off; P + 15 min. A pass and the reading of an A at most once in 10 s |
| rebuild | 1 s pause, doubling up to 60 s, at most 10 min |
| replies refused by the client | 3 within 10 min |
| outbox (messages without an 01), records before pinning, received messages | 256, 16, 256 |

What the mailbox sees: put timing/outcomes, public record kinds/numbers and identical copies. Of the hybrid
handshake it also sees the number of a part and the common E, and so that the measure is on; the number of
parts is constant. CoverPuts aims to keep a put on every tick of an established fresh session while fewer
than W requests with a put are in flight. With the drain every D-th request of a circuit carries no put, a
function of the public tag, and the record numbers in the headers run on across a slot; a client with D > 0
is told apart by its requests without a put. Without CoverPuts, puts can still carry real records, keepalive
dummy records or repeated records, and also the responder's ask after a lost fetch and the initiator's
answer to it, at most 2 of each per epoch, and the puts of a renewal of the keys: once every P while the
answer arrives, otherwise a pass every 10 s until the renewal completes or the keys reach P + 15 min. After
an unknown outcome a message and a dummy are repeated alike (Unknown outcome); after a silent circuit and at
the keepalive a new number stands where each record was, not a copy: the mailbox knew of the circuit anyway.
These observations alone do not reveal exact source-message times/counts and, once the responder is
confirmed, do not label real/dummy records, except that without CoverPuts a refused message is sealed again
at once and a refused dummy is not (LIMITATIONS). Before that the responder seals no real message: until the
mailbox has handed out an initiator data record of the epoch intact, it knows that every data record of the
responder is a dummy, an ask after a reply it spoiled included. Sticky copies have identical bytes: the
mailbox sees a repeat, but several requests carrying copies do not imply several source messages. Before
pinning the requests only fetch, so the first put shows when the contact was pinned: at once at the
initiator (kk1), at the responder with kk2 once kk1 has come.

### The -peer client

`cmd/client -peer` holds a conversation with one contact through the mailbox at the exit of its
circuits. One contact, one circuit and one queue per process.

| Flag | Default | Meaning |
|---|---|---|
| -peer | on | a statement: there is no other mode, and -peer=false is refused. The manifests pass it, since an older image without it sends its messages in the clear |
| -mailbox | none | the mailbox address, one of -nodes; the exit of every circuit |
| -admin | 127.0.0.1:9201 | the admin port, a loopback IP literal and a port only |
| -cover-puts | on | a put in every request, a dummy record when no message waits |
| -drain-every | 0 | with -cover-puts every N-th request of a circuit carries no put, so a backlog in the contact's queue drains; 0 turns it off, else 4, 8 or 16; refused without -cover-puts |
| -respond | off | answer every message of the contact with its number and text |
| -handshake-timeout | 60 s | how long the initiator waits for kk2 once the mailbox has stored kk1; the limit of the life of kk1 has two such waits in it (subsection "Conversation"); with a KEM at least 40 x -rate, and 40 x the -rate of a slower peer, which is not checked |
| -e2e-kem | suite | the KEM of the end-to-end handshake: suite, mlkem1024 or none; suite is mlkem1024 on c25519 and none on GOST. The same at both clients of a pair |
| -renew-every | 60 s | the pause between renewals of the keys, 10 s to 10 min and at least 40 x -rate with a KEM, 20 x -rate without one; keys 15 min older than it are erased; 0 turns both off. The same at both clients of a pair |
| -rate | 200 ms | the request period, from 39.22 ms to 3 s |
| -interval, -count | 1 s, 1 | the period and the number of own messages; -interval 0 sends none, -count 0 without end |
| -message | | the text of own messages, at most 363 bytes |
| -vault | empty | the container file the identity comes from (subsection "The -peer client with a container") |
| -sandbox | strict | the rights the client gives up before it reaches the network (section "Client sandbox") |

Refused with code 2 before any network request and before the identity is made: -peer=false; no -mailbox or a
mailbox not among -nodes; -hops below 2; -rate below 39.22 ms (at most
255 requests, one fewer than the reply buffer of 256, may be in flight during the 10 s wait for a reply)
or above 3 s (a silent circuit must be replaced before the contact goes stale); -jitter not below -rate;
-admin not a loopback IP literal; -message longer than 363 bytes; -drain-every other than 0, 4, 8 or 16,
or not 0 with -cover-puts=false; -e2e-kem mlkem1024 on GOST; -handshake-timeout below 40 x -rate with a
KEM; -renew-every other than 0 and outside 10 s to 10 min, or below 40 x -rate with a KEM and 20 x -rate
without one; with -fixed-chain a node at place -hops that is not the mailbox; an unknown -sandbox level; an
argument that is not a flag, named by its place and not repeated; any other error of the flags, the node list
and the anchor.

Start order:

1. The key memory policy and the dump prevention. With locked memory (-keymem all, the default)
   RLIMIT_MEMLOCK must be at least 216 KiB, or the client refuses with code 1 before any key: the outbox
   takes 23 pages for the whole conversation, and at its peak a client without a container holds about 20
   more on GOST and 23 on c25519 (the circuit and its link about 10, the identity and F 2, a session 8, with
   a hybrid renewal of the keys 11: the two buffers of its key trees and a handshake over them), about 26 on
   c25519 while a hybrid entry link is rebuilt, and the bound is set by the client with a container. With `-keymem
   all,lockall`, as in the manifests, the client locks all memory of the process even before this
   check and does not start unless RLIMIT_MEMLOCK is unlimited (section "Deployment").
2. The suite, the KEM of the link and the end-to-end KEM with a trial round, the check of the flags, the
   anchor. c25519 with -e2e-kem none prints a WARNING, and so does -renew-every 0 on either suite. A client
   that cannot hold its sandbox ends here with code 1.
3. The fetch capability F, 16 random bytes drawn straight into secmem, not all zero, and the
   identity: a static agreement key from GenerateEphemeral in secmem and a card with the mailbox
   address and the queue QueueID(F).
4. Exactly one line `card_hash=<64 hex>`, before any network request. The card itself never goes
   to the log: stdout reaches the kubelet logs on the disk of the node, and whoever holds the card
   can put into the owner's queue and push out the contact's puts.
5. The admin listener, then the sandbox and its line. Until the conversation runs every request gets
   503 `the first circuit is not up yet`.
6. The first circuit to the mailbox, built in a goroutine of its own while the client waits for it or for
   SIGTERM: up to 30 attempts at the mirror, about 200 s in all over an entry that does not answer. SIGTERM:
   the line `shutting down`, the build stops at once and leaves no circuit, and code 0. A
   refusal: the line `refusing to build the circuit: <class>` and code 1. Success: the line
   `circuit of N hops among M listed nodes to the mailbox, request period R, link_kem=K, e2e_kem=K, renew=Ss`,
   S being -renew-every in seconds.
7. The conversation, then the line `admin listening on <address>`: from here on the port serves the
   requests below.

The contact card, binary form version 1 (no KEM) and version 2 (with a KEM, c25519 only):

```
u8 version = 1 | u8 suite | u8 address length | mailbox address | queue, 16 | static key, 32 or 64
u8 version = 2 | u8 suite = 2 | u8 KEM = 1 | u8 address length | mailbox address | queue, 16 | static key, 32
```

- -e2e-kem sets the version of the own card. A contact card of another KEM is refused when it is pinned: 400
  `the card is of another KEM`. Nothing is negotiated.

- Only the canonical spelling is taken: parsing and building give the same bytes, with no tail.
  The suite equals the provider's, the address passes pki.ValidAddr, the queue is not zero.
- With the testbed address `relay-5.jimichi.svc.cluster.local:9000` a card is 89 bytes on c25519,
  90 with a KEM, and 121 on GOST. The text is `<suite>:<base64 with padding>`.
- card_hash is the transcript hash of the exchange e2e/card over the card, 32 bytes, 64 hex in the
  log. There is no short fingerprint.
- `jimichi keygen-card -suite S -e2e-kem K -mailbox ADDR` prints the card of a key that is thrown away at
  once, and `jimichi card-hash` reads the text of a card from stdin and prints its card_hash.

The admin port (a body of at most 1 KiB, headers within 5 s):

| Request | Answer |
|---|---|
| GET /card | the text of the own card and a newline |
| PUT /contact | pins the contact's card, the body is its text |

A request is served only when its Host is a loopback IP literal or localhost, with any port, and it
carries no Origin header. Any other gets 403 before every check below, in the stopped state too.

The order of the checks of PUT /contact:

1. A body over 1 KiB: 413; not a canonical card: 400. Neither changes the state, before or after
   pinning.
2. A contact is pinned already: the same card 204; any other card that parses, including one of
   another suite or with another address, 409 and the stopped state.
3. No contact yet: the suite and the KEM are the own ones, the mailbox address equals the own -mailbox, the
   key and the queue are not the own ones, and the contact's key passes a trial agreement with a one-time
   pair (exchange e2e/check); otherwise 400. Then the pin in memory for the process, the line `contact
   pinned card_hash=<hash of the contact's card> role=initiator|responder` and 204.

The stopped state:

- The 409 leaves before the conversation stops. Then the conversation and the circuit are closed,
  the session keys, the identity key and F are released, and the line `contact card changed,
  refusing: pinned card_hash=<hash of the pinned card>` is logged without a byte of the new card.
- The process does not exit and answers 409 to every later request on the admin port; the
  counters line carries state=stopped.
- Only a restart by the operator ends it (scripts/introduce.sh). An exit would let the
  orchestrator restart the client with a new identity and open a new window of trust on first
  use.

Own messages:

- The body on the testbed: `u8 kind (1 message, 2 reply) | u32be number | text`.
- Once the contact is pinned the client sends a message every -interval, at most -count of them.
  After the last it goes on fetching and answering: an exit would take the identity with it.
- The first reply with the same number gives the line `e2e round trip in <time>`; repeats of a
  number are not logged. With -respond a message gets a reply of kind 2 with the same number and
  text. Neither the text nor the number reaches the log.

The log:

| Line | When |
|---|---|
| `card_hash=<hash>` | once at start |
| `sandbox=<level>, landlock=<ABI or off>, seccomp=<on or off>` | the sandbox holds, before the first network request |
| `circuit of N hops among M listed nodes to the mailbox, request period R, link_kem=K, e2e_kem=K, renew=Ss` | the first circuit |
| `admin listening on <address>` | the admin port serves requests |
| `contact pinned card_hash=<hash> role=<role>` | the contact is pinned |
| `e2e round trip in <time>` | the reply to an own message |
| `circuit closed`, `circuit closed: <class>` | the end of a circuit: closed by the far side, a refused reply, no reply within 10 s, a failed send |
| `circuit rebuilt through the same entry` | a rebuild succeeded |
| `the chain could not be dialled again, new middle hops drawn, redraw i of 2` | new middle hops (section "Choice of the chain") |
| `circuit rebuild failed: <class>` | an attempt to rebuild failed |
| `e2e state=... requests= puts= ...` | every minute: the state (unpaired, handshaking, established, confirmed, stale, stopped) and the counters of the conversation and of the session, among them renewals (renewals of the keys that completed), step_failures (attempts that failed), expired (sessions erased for the age of their keys), renewal_last_ms and renewal_worst_ms (the length of the last and of the longest renewal) |
| `e2e peer not reachable for <time>, pinned card_hash=<hash>` | every minute while no record of the contact has opened for more than a minute: a contact with a new identity needs a new introduction |
| `contact card changed, refusing: pinned card_hash=<hash>` | the stopped state |
| `conversation ended: <cause>` | the end of the conversation before an exit |

Card hashes appear only in the lines with card_hash. No line holds a key, a card, F, the text of a
message or a node address.

Exit codes: 0 on SIGTERM, before the first circuit and during a rebuild too; 1 when the rebuild has
failed for 10 min or on another failure; 2 when the flags do not pass the check; 3 when three circuits
within 10 min ended in a refused reply. A changed card gives no exit.

### The -peer client with a container

With -vault the identity key and F come from a volume of the container (section "Client
container") instead of GenerateEphemeral and crypto/rand, so a restart keeps the identity, the
queue and the pin. Without -vault everything is as above.

| Flag | Default | Meaning |
|---|---|---|
| -vault | empty: the identity lives in RAM for the process | the path of the container file |

Refused with code 2: a directory of the file that does not exist. Code 1
before the listener: a file at the path that is not a regular file of 8224 bytes (`the vault file
is not a vault`), a failed Lstat (`the vault file cannot be read`), a leftover of a creation that
cannot be removed (`the leftover of a vault creation could not be removed`) or, with no container yet, a
directory that holds anything else (section "Client sandbox").

Start order with -vault:

1. The key memory policy, the dump prevention, RLIMIT_MEMLOCK of at least 216 KiB, unlimited under
   lockall; the suite, the KEM of the link and the end-to-end KEM, the flags, the anchor, as above.
2. vault.Clean removes a `<path>.tmp` that a creation killed before its link left behind, or a
   write that did not end after its link.
3. The admin listener, the sandbox and its line, then `admin listening on <address>` and `vault
   locked`. No card_hash line and no network request.
4. The client waits for PUT /vault/init (no file) or PUT /vault/unlock (the file exists). SIGTERM:
   code 0.
5. The open of the volume: the identity and F derived from the key of the volume, the own card
   built from them, `vault opened`. Unless the container is still to be written, the client then gives
   up its right to the file (section "Client sandbox").
6. The first circuit is built in a goroutine of its own, and the client waits for it or for
   SIGTERM; then the conversation.
7. A contact the volume fixed is pinned (`contact pinned`), and only then the answer to the init
   or the unlock goes out.

States:

| State | When |
|---|---|
| locked, no file | a start without a file |
| locked, file | a start with a file of 8224 bytes |
| opening | an init or an unlock opened a volume, no answer yet |
| running, draft | the init succeeded, the container is not written |
| running, written | the write succeeded, or the client was opened by an unlock |
| running, unsettled | the write reached the link but did not end (class `sync`) |
| stopped | another card after the contact was fixed |
| leaving | the answer after which the process exits has gone out |

| Request | Locked, no file | Locked, file | Opening | Draft | Written | Unsettled |
|---|---|---|---|---|---|---|
| PUT /vault/init | body below | 409 | 429 | 409 | 409 | 409 |
| PUT /vault/unlock | 409 | body below; 429 in the pause | 429 | 409 | 409 | 409 |
| GET /card | 503 | 503 | 503 `the volume is opening` | the own card | the own card | the own card |
| PUT /contact | 503 | 503 | 503 `the volume is opening` | the write below | the pinned card 204, another one 409 and the stop | the pinned card 500 `vault: not written: sync`, another one 409 and the stop |
| GET /status | 503 | 503 | 503 `the volume is opening` | JSON below | JSON below | JSON below |

The rule on Host and Origin of the admin port (subsection "The -peer client") comes first here too. In
the stopped state every request gets 409, while leaving 503 `shutting down`. The texts of the 4xx and
5xx answers are fixed classes and never the text of an error: the vault errors name the path. A body
over the bound gets 413.

The body of PUT /vault/init, at most 2 KiB:

```
body  = block [ block ]
block = password LF card LF          every line, the last one too, ends in LF or CR LF
```

- A body is taken only whole: the read ends at a clean end of the stream, and with a
  Content-Length the byte count equals it; otherwise 400 `the body did not arrive` before any
  stretch. A body cut short at the end of a block therefore does not read as one volume. The body
  is sent as it is (curl --data-binary, not -d).
- A password is 1 to 256 bytes without NUL and CR, copied into secmem at once.
- The card line may be empty only in the first block: the contact of that volume comes with PUT
  /contact. The second block's card is required.
- Before any stretch: the card is canonical, of the provider's suite and the client's KEM and names
  -mailbox, two cards share neither the key nor the queue, the passwords differ. Each of these is 400 with
  the block number in the answer and no line in the log.
- After the stretch, on the identity of each volume: the key of the card passes a trial agreement
  and is not the own key or queue; otherwise 400 `the key of the card does not pass`, without a
  block number.
- The rule that a contact belongs to one volume is checked only within one body: after Prepare the
  process keeps nothing of the second volume (LIMITATIONS).
- A card in the first block fixes the contact and is written at once, before the first circuit: a
  client that exits there keeps its container.
- For two volumes `jimichi vault init` outside the pod is the recommended path: the password of the
  second volume sent with an init through the admin port passes through the kube API and the
  memory of the pod (CRYPTO, "Known gaps").

The body of PUT /vault/unlock is one password line by the same rules and the same read; anything
else is 400.

The refusals before a volume opens; after each the client stays locked, every key of the attempt
released, and the body is also the line of the log (except for 400):

| Code | Body and line | Cause |
|---|---|---|
| 403 | `vault: no volume opens with this password` | unlock: ErrNoVolume, which a volume of another suite gives as well |
| 409 | `vault: the volume does not fit this client: mailbox` | unlock: the mailbox of the volume's contact is not -mailbox |
| 409 | `vault: the volume does not fit this client: kem` | unlock: the KEM of the contact card is not that of -e2e-kem; a card of version 1 opens with none only |
| 409 | `vault: the volume does not fit this client: contact` | unlock: the contact's key does not pass the check of conv.Pair, run before the first circuit |
| 409 | `vault: the volume is corrupt` | unlock: ErrCorrupt (also a scalar or an F of zeroes) and a content the profile refuses |
| 500 | `vault: not opened: memory` | init and unlock: a secmem error (mmap, mlock) |
| 500 | `vault: not opened: io` | init and unlock: a read error, the file changed after the start, anything else |

The outcomes after a volume opened:

| Outcome | Answer | Then |
|---|---|---|
| unlock, the circuit, the conversation and the pin succeeded | 204 | running, written |
| init without a card in the first block, the circuit and the conversation succeeded | 204 | running, draft |
| init with a card in the first block, the write and the pin succeeded | 204 | running, written |
| the same, the write did not reach the link (`write`, `link`, `memory`) | 500 `vault: not written: <class>` | running, draft, pinned; PUT /contact with the same card repeats the write |
| the same, the write reached the link and did not end | 500 `vault: not written: sync` | running, unsettled, pinned |
| the first circuit is not built | 503 `vault: not started: circuit, <C>` | exit, code 1 |
| the conversation did not start | 503 `vault: not started: conversation, <C>` | exit, code 1 |
| the pin of the contact of the volume or of the first block failed | 503 `vault: not started: pin, <C>` | exit, code 1 |
| the right to the file could not be given up | 503 `vault: not started: sandbox, <C>` | exit, code 1 |
| SIGTERM while opening | 503 `vault: not started: shutdown, <C>` | exit, code 0 |

`<C>` is `the container is on disk` when a file is at the path (always for an unlock, for an init
once its write reached the link), otherwise `no container`. The operator's next step is therefore
plain: after the restart an unlock or an init. An answer after which the process exits is written
before the listener closes (Shutdown within 2 s). One init or unlock at a time: another one in
flight gets 429.

SIGTERM in the stretch of an init with a card writes no container after it: the init answers
`shutdown, no container`. A stretch longer than the 2 s of Shutdown loses that answer, since the
listener closes before it; the next start is locked without a file. SIGTERM stops the build of the
first circuit at once, and one that is ready by then is closed before the exit.

The time of an open: the answer waits for the first circuit, and the mirror of the entry takes up
to 30 attempts of 5 s each with a pause of 1 s, about 180 s, plus the dial and the link handshakes,
about 200 s in all. The client of the request sets a timeout of at least 300 s; SIGTERM ends the
wait.

The unlock pause: after the third 403 in a row every PUT /vault/unlock until the pause ends gets
429 `wait before the next unlock`, with no stretch and no line in the log. The pause is 2^(k-3) s
after the k-th 403, at most 64 s. The answers 400, 409, 500 and 429 do not reset the count; only a
restart of the process does. Guessing passwords through the admin port is bounded by the cost of
PasswordKey, one operation at a time and this pause; whoever can restart the pod resets the count
(LIMITATIONS).

The fixed contact:

- A contact is fixed when it is read from the volume (unlock), comes as the card of the first
  block of an init, or the first PUT /contact filled the draft with it. It is the only card of the
  process: another one gets 409 and stops the client, the file does not change, and this holds even
  before the pin returned.
- With -vault only the fixed contact is pinned. A pin that fails while opening gives 503 `vault:
  not started: pin, <C>`; in PUT /contact the answer is 500 `vault: not pinned:
  <memory|closed|io>` with a line of the same text, then every request gets 503 `shutting down` and
  the process exits: memory and io with code 1, closed with the code of the end of the
  conversation (1 or 3). No running client has a contact that is fixed but not pinned. The answer
  `the conversation has ended` is not used with -vault.
- When the write did not reach the link before such an exit, a restart finds no file and an init
  gives a new identity, though the contact may hold the earlier card from GET /card already. This
  is the same consequence as that of any restart before the write.

The write of the container (the first PUT /contact of a draft):

- The checks of PUT /contact (the suite, the KEM, the mailbox, the own card), then Draft.Write with
  WithContact, then the pin. The write comes before the pairing, so the trial session of WithContact
  and the session of the conversation never hold locked pages at once. The log gives `vault
  written` and then `contact pinned`.
- A key that does not pass the trial agreement: 400 `the key of the card does not pass`, the
  contact is not fixed. A failure before the fill succeeded (a secmem error in the trial session,
  for one): 500 `vault: not written: <class>`, the contact is not fixed.
- The fill succeeded: the contact is fixed. A failed write answers 500 `vault: not written:
  <class>` with a line of the same text, after the pin.

| Class | Cause | Draft | File | The same card again |
|---|---|---|---|---|
| `write` | before the link: the tmp, its write and sync, the seal | alive | none | writes again, the content fixed by the first attempt |
| `link` | the link, or a file that appeared at the path | alive | none | writes again |
| `memory` | a secmem error | alive | none | writes again |
| `sync` | after the link: the removal of the tmp, the sync of the directory or the read back | spent | stays | 500 `vault: not written: sync`, no new attempt and no line |

- Only a write that succeeded logs `vault written`, once in the life of a container.
- The client never removes or changes a file that reached the link: the contact may hold the card
  of its identity already, and with -vault that pin is for good. vault.Clean removes a leftover
  tmp at the next start.
- After `sync` GET /status gives `container` = `unsettled`. The client cannot tell a failed sync
  from a read back that differs. The next unlock after a restart opens the same identity or gives
  403 or 409. The operator should check each volume of a copy of the file (`jimichi vault show`
  with each password); if a volume does not open, both sides need a new container.
- Another card while the write waits: 409 and the stop, the draft is released and nothing is
  written.

GET /status, JSON:

| Field | Type | Value |
|---|---|---|
| state | string | `unpaired`, `handshaking`, `established`, `confirmed`, `stale`; `unpaired` before the pin |
| container | string | `draft`, `written`, `unsettled` |
| the counters of the minute line | integer | under its names: requests, puts, ..., unanswered, drain_slots, asks, answers, asks_received, renewals, step_failures, expired, renewal_last_ms, renewal_worst_ms |
| round_trips | integer | the number of round trips |
| last_round_trip_at | string | RFC 3339 UTC to the second; absent before the first round trip |
| last_round_trip_ms | integer | the length of the last round trip, ms; absent before the first round trip |
| silent_for | integer | seconds since the pin or the last record of the contact that opened; absent before the pin |

The log with -vault, every kind of line:

| Line | When |
|---|---|
| the lines of the memory policy, the dump prevention, memlock, the -auth warning | as without -vault |
| `the leftover of a vault creation could not be removed`, `the vault file cannot be read`, `the vault file is not a vault` | start, code 1 |
| `the directory of the new vault holds something else: ...`, `the directory of the vault cannot be read` | start without a container, code 1; under auto the first is a WARNING and the client goes on |
| `sandbox: <cause>`, `WARNING: -sandbox ...` | the sandbox cannot be held or the files not given up, code 1; what off and auto go without |
| `admin: <error>` | an error of the listener: it names the address, not the identity |
| `sandbox=<level>, landlock=<ABI or off>, seccomp=<on or off>` | the sandbox holds, the same for every volume |
| `admin listening on <address>`, `vault locked` | the locked start |
| `vault opened` | a volume opened |
| the refusal lines before an open (403, 409, 500) | the same text as the body of the answer |
| `refusing to build the circuit: <class>`, `circuit of ...`, the rebuild lines | as without -vault |
| `the conversation did not start` | the conversation did not start |
| `contact pinned` | the pin |
| `vault written` | once in the life of a container |
| `vault: not written: <write\|link\|memory\|sync>` | a failed attempt to write; the repeated answer after `sync` logs no line |
| `vault: not pinned: <memory\|closed\|io>` | a pin that failed |
| `contact card changed, refusing` | the stop after another card |
| `conversation ended: <cause>`, `shutting down` | as without -vault |

There is no `card_hash=`, `role=`, minute line, `e2e round trip in` or `e2e peer not reachable`:
GET /status gives the same values. No line names the region, the number of volumes, a password, a
card hash, the role or the state of the conversation; only the operator sees the block number in a
400 answer. A run with the decoy volume and a run with the real one give the same kinds of lines;
the times of the lines are visible (LIMITATIONS). The operator takes the own card from GET /card or
`jimichi vault show`.

Restart and exit:

- Any exit (SIGTERM, codes 1 and 3 of the conversation driver, the answers `not started` and
  `not pinned`, OOM, a node rollout) leads to a locked start: the orchestrator restarts the
  process and the conversation waits for the operator's unlock. The client fails closed.
- Before the write a restart loses the new profile: init again, a new identity.
- The stopped state is not kept in the file: after a restart the unlock restores the original pin,
  and another card stops the client again. Leaving that contact takes a new container.
- Recovery follows the session rules (subsection "Conversation"), about 4 min at worst, counted
  from the first circuit of the restarted side after the unlock, with the default -handshake-timeout
  of 60 s and stale bound of 90 s. A restarted initiator waits for the confirmed session of the
  contact to go stale (90 s) and for one more handshake timeout (60 s) plus the delivery, about
  150 s, and the messages of the contact wait from the moment it opened the new kk1 (subsection
  "Conversation"); a restarted responder waits for the initiator to go stale and start over. Records of the
  old session in the queue do not open and count as bad. An old kk1 replayed to a restarted
  responder opens again, since the identity is the same, but gives a session that is never
  confirmed; a mailbox that replays old kk1s after every fresh one delays the recovery for as long
  as it does so (CRYPTO, "KK handshake").

Locked memory without lockall (one page a secmem buffer, 23 for the outbox, counted from the code; the
bound is checked by a test under a real RLIMIT_MEMLOCK on both suites):

| Peak, pages at most | X25519 | GOST |
|---|---|---|
| unlock, the check of the contact | 11 | 8 |
| init of two volumes | 20 | 17 |
| running, written | 46 | 43 |
| running, draft, the first PUT /contact | 45 | 43 |
| running, draft, a repeated write during the handshake or a renewal of the keys | 50 | 47 |
| the same, with the circuit being rebuilt | 53 | 49 |

A running client includes the 23 pages of the outbox, the same whether it is empty or full; a test under
the bound fills it and rebuilds the circuits of both sides.

GOST is one page higher at each point of a classical KK handshake: its MixKey holds its input and its output
at once. The hybrid KK of c25519 holds 9 pages at the initiator where the classical one holds 5 (the seed, K,
its chaining and a message key beside ck), and 8 at the responder over the two key trees of its previous
session, which the initiator no longer has by then. In a renewal of the keys the initiator has them, and the
same 9 pages come over them; so a session takes 11 where it took 7. In the last row the NK handshake of the
entry link holds 9 pages at the initiator with the KEM and 8 without it, where the rows above count 6: the
envelope is sealed while the state of the handshake is held, 3 pages or 4 with the seed, and takes 5. The
bound of 216 KiB (54 pages) is one for both suites, one page above the last row.

The rows of a repeated write are sums of peaks, not a peak seen at once: the pages of a renewal are measured
on a session alone, and the test under the bound repeats the write only while the first handshake waits for
its answer. The limit is one for the process: were a sum too low by more than that page, the step that asks
for a page last would fail at the minimum limit, be it the write, the renewal, the rebuild of the circuit or
a record; no key would lie in memory that is not locked.

## Circuit setup

Setup takes one control cell of the same 512 bytes, with no extra round trips.

- The client knows the addresses of the nodes and their onion keys from verified descriptors.
- For each node it generates an ephemeral pair and agrees a shared secret with that node's onion
  key. The secret is bound to the setup transcript of that hop: the format version, the hop
  index, the identifier of the link into that node, the node's onion key, the client's ephemeral
  key and, when nodes are authenticated, the node's identity key from its certificate (CRYPTO,
  section "Key derivation"). The node assembles the same transcript from the cell header, its
  onion key, the start of the layer and its own identity key, so a layer opens only at the node
  it was built for.
- Two keys are derived from the secret under the same transcript, one for the control cell and
  one for data cells, and two counter offsets, and at the node a replay tag as well.
- The binding takes no byte in the cell: a control cell carries four nodes on c25519 and three on
  GOST.
- The control cell is nested like a data cell: the layer of each node holds its ephemeral public
  key, the address of the next node, the identifier of the next link and the layer for the next
  node.
- The hop index travels in the counter field: a node must know its position before it can tell how
  much of the body belongs to its layer.
- After stripping its layer a node refills the cell to 512 bytes and forwards it.
- A node with a roster forwards the control cell only to a roster node, over a link authenticated
  with that node's link key (section "Link encryption"). A setup that names another address, or
  whose next node fails the link handshake, ends at this node, and the link it arrived on closes.
- A node remembers a tag of every control cell it opened for as long as it holds the onion key
  that opened it, and drops a copy, including after the original circuit has closed. Otherwise
  the copy would create the hop key again and the counters would restart from zero under the same
  key. The tag is derived from the shared secret under a KDF purpose of its own. A copy that
  carries another encoding of the ephemeral key (a key shifted by a point of small order, of
  which X25519 has 8 and GOST 4, or an X25519 encoding with the top bit set) does not open the
  layer: the bytes of the key are part of the transcript, and the secret comes out different.
  Only an exact copy of the layer gets the tag.
- Every onion key has a tag cache of its own, bounded by -setup-cache. A full cache refuses new
  setups under its key rather than forget tags, and under that key only: the refusal ends when
  the node publishes its next onion key. A control cell on a link that already carries a circuit
  is dropped before the key agreement and takes no tag.
- The cache protects only because the tags and the onion key go together: a released key takes
  its tags with it, and a restart clears both. The onion key therefore lives only in process
  memory, and the node writes it to no file. Under lockall, the default of a node, the copies the
  libraries leave on the Go heap (CRYPTO, known gaps) stay out of swap too; without it only the
  secmem buffer is locked. The node signing key only signs the
  descriptor that carries it and takes no part in the layer agreement itself.

An empty next address marks the exit node. The exit has no next link, so the field for its
identifier in the exit's layer carries the counter of the first forward cell, and the setup cell
does not grow.

The header of a layer has one encoding, and a node refuses a layer with any other:

| Field | Size | At a node with a next one | At the exit |
|---|---|---|---|
| Flag | 1 byte | 1 | 0 |
| Address of the next node | 64 bytes | not empty, no zero byte inside, zeros up to the end of the field | zeros |
| Number, big-endian | 8 bytes | identifier of the next link | counter of the first forward cell, below 2^62 |

The client builds no layer with a zero byte in the address.

Onion key epochs:

- With -onion-rotate (1 h by default and on the testbed) a node opens setup layers with an onion
  key of its own, separate from the link key, and replaces it every period: it generates a new
  pair in a secmem buffer, raises the epoch by one and signs a descriptor with the new key at
  once, without waiting for the signing timer. The link key stays the same for the life of the
  process.
- The replaced key is held for a grace period after the rotation: the descriptor lifetime plus
  the clock allowance (-descriptor-ttl + Skew, 22 min on the testbed). By then every descriptor
  that names it has expired, also for a verifier whose clock is behind by the allowance and in
  the mirror of a node that could not fetch again. The key is then released, its buffer is zeroed
  and its tags are forgotten. Apart from the copies the libraries left on the heap (LIMITATIONS;
  CRYPTO, known gaps), a setup cell recorded for it no longer opens with anything the node holds.
- A node holds at most two onion keys, and a rotation waits until the replaced key is released.
  The time between rotations is therefore -onion-rotate, or the grace period when that is
  longer: 1 h on the testbed, 1 h 2 min with the default descriptor lifetime of 1 h.
  -onion-rotate must not be shorter than -descriptor-ttl.
- While two keys are held the node tries both on every setup, in one order and to the end: two
  agreements and two attempts to open the layer whichever key the client used, so the time a
  setup takes does not show the epoch. At most one key opens the layer, and the tag goes into the
  cache of that key.
- No key is released while a setup is being opened: the release waits for it.
- The node reads its clocks once a second and takes the moment of a rotation and of a release
  twice: by the wall clock and by the running time of the host (the monotonic clock). It acts as
  soon as either says the moment has come. The running time stands still while the host sleeps,
  so after a sleep the first reading releases a key whose grace has ended by the wall clock and
  then rotates once. A wall clock set back postpones neither moment: the running time still
  brings it. A wall clock set forwards brings both early, which costs clients a refused setup and
  no secrecy. A descriptor is always signed for the key that is current at that moment.
- The published time of a descriptor never decreases within a process: Identity.Refresh takes
  published = max(now, the previous published, the floor) and expires = min(published + ttl,
  not_after). With correct clocks this changes nothing. After a wall clock set back the node's own
  /descriptors waits for its clock to reach published, as it does today, at most until the
  published of the rotation.
- The first descriptor of an epoch is published no earlier than Skew after the expiry of the last
  descriptor of the epoch before the replaced one: a rotation to e+2 that succeeds floors published
  at expires(e) + Skew. With correct clocks the release of key e comes by the wall clock ttl + Skew
  after the rotation to e+1, the floor lies below now, and nothing changes; the floor acts when the
  release came by running time or the clock was set back (section "Descriptor consistency").
- A rotation that fails, because there is no memory for the new key, its page cannot be
  locked or its key pair check (CRYPTO) does not pass, leaves the published key in place. The
  node tries again every second and counts the attempts (onion_rotate_failed). Between rotations
  it holds four key pages when memory allows and gives them back right before the next key is
  made, so that the key and its pair check find room when locked memory is used up. It takes them
  after each rotation and, if there was no room then, again once the replaced key is released.
- A circuit that is already built does not notice a rotation: its cell keys come from its setup
  and live until the circuit is torn down.
- -onion-rotate 0 is the measurement baseline: the link key opens the setup layers as well, for
  the life of the process, under epoch 0, and the node prints one WARNING line at start. The lab
  harness runs its nodes this way.
- Without node authentication a descriptor carries no lifetime. After a rotation the node serves
  an unsigned bundle with the new key and epoch, the other nodes fetch it again within a minute,
  and the replaced key is held for the same grace period.

Circuit teardown:

- A circuit is bound to the link its control cell arrived on. A cell with the same identifier on
  another link is dropped, and so is a second control cell with an identifier already in use.
- Closing a link anywhere closes the neighbouring links of the circuit in both directions, so the
  break reaches the client and the exit node.
- A node closes a circuit itself when a cell arrives out of turn, a cell of another kind or one it
  cannot wrap comes back, a frame on a link of the circuit does not open, a cell finds no room in
  its queue, a cell cannot be written to either neighbour, or the exit cannot seal a reply. The
  close takes the same path as a closed link and is counted with the closed circuits. A node counts
  a circuit with the closed ones at most once, however many of its parts notice the break. A circuit
  whose link the neighbour ended, by its own close or its own limit, is not counted, whether the
  node meets that end in a read or in a write.
- A link that has opened no circuit by the setup deadline after its handshake, or within the frames
  -max-setup-frames gives it, is closed.
- A frame that cannot be written within the write deadline is such a failed write: the peer has
  stopped reading, and a node sending on its own clock would otherwise wait for it. It is counted
  once with the closed circuits and once with the expired deadlines.
- A circuit that carries no cell in either direction for the idle timeout, or that reaches its
  lifetime, is torn down by closing its inbound link and counted with the expired circuits, not
  with the closed ones. Link padding does not count as traffic.
- Circuit keys are released once every goroutine using them has stopped.
- The client sees the break as its reply channel closing and builds the circuit again through the
  same entry (section "Choice of the chain"), while the process lives on. Whichever side ended the
  link, the client closes its own connection, and no cell is sealed once the end is on record: in
  either mode of the library Send returns client.ErrCircuitClosed and queues nothing, and the
  constant-rate schedule stops. A send that was already sealing its cell finishes and fails on the
  closed link. After the caller's own Close, Send returns its own closed error instead.
- When the client closed the circuit itself over a reply or a frame, it logs the line
  `circuit closed: client: reply refused: <check>`, the check being one of five:
  `bad header`, `did not open`, `out of turn`, `more replies than cells written`, and
  `link: frame did not open` for a frame on the link from the entry that does not open under the
  link keys, whether it carried a reply or link padding. Anyone on the wire between the client and
  the entry can produce such a frame, so it does not implicate the entry and must not be counted
  against it. That line names neither a node nor a cell number. Three such ends within 10 min end
  the process with code 3 (subsection "The -peer client"). Any other break gives the line
  `circuit closed`, with the cause when the conversation driver knows it, and does not count
  towards the three. It does not mean the path was honest: a copy, a gap or a reorder made by a node
  past the entry closes the circuit at the node before it, provided that node has already taken a
  backward cell, a damaged frame towards the entry or between nodes closes that link, and a node can
  simply close the connection.
  Before its first backward cell a node has nothing to compare with: every node on the way back
  takes the first backward counter as it comes, so when a node past the entry skips the first
  replies, the later reply passes every node and only the client refuses it, as `out of turn`.

## Node limits

Every limit in the table below is a node parameter with a default, except the fixed 5 s towards
the next hop. A negative value turns a limit off, so its cost can be measured on its own, with two
exceptions: a burst cannot be negative and is refused at start (the rate is what turns that limit
off), and the per-address handshake cap stays on, at 4, when the shared cap is off, unless it is
set to -1 itself.

| Limit | Default | Why |
|---|---|---|
| handshake deadline, -handshake-timeout | 2 s | an initiator sends its hello at once, so a silent peer holds a slot only briefly |
| dial and handshake towards the next hop | 5 s, fixed | a silent next hop holds neither the setup nor the node shutdown |
| setup deadline, -setup-timeout | 10 s | the client and the previous node send the control cell right after the handshake |
| write deadline, -write-timeout | 4 periods and at least 1 s; 5 s without own-clock sending | a peer that stops reading does not stall the sender |
| idle circuit, -idle-timeout | 5 min | an abandoned circuit stops sending padding; the testbed client sends every 200 ms |
| circuit lifetime, -circuit-lifetime | 24 h | bounds how long one set of circuit keys lives |
| concurrent handshakes, -max-handshakes | 32 on c25519, 8 on GOST | counted from the whole first message; more would only queue for the CPU, and on GOST a handshake is dearer. 8 was chosen by trial on half a processor and is not an exact limit ([LIMITATIONS](LIMITATIONS.md)) |
| connections before the end of their handshake | 32, or -max-handshakes when that is larger; off together with it | one that has not sent its first message costs a socket and no processor time, so silent connections do not take the smaller number of GOST |
| the same from one address, -max-handshakes-per-source | 4 on both suites, also 4 when -max-handshakes is off. On c25519 it is an eighth of -max-handshakes and at least 1; on GOST the same, but no less than 4 or half of -max-handshakes, whichever is smaller | one address cannot hold every place, and a preceding relay, which is one address for every circuit it forwards, does not get the single place on GOST that an eighth would give |
| open inbound links, -max-links | 512 | the memory of their circuits stays inside a 128 MiB pod |
| links from one address, -max-links-per-source | 32 | one peer cannot take every slot; a preceding relay is one address for every circuit it forwards. The client holds one circuit, one per contact is planned ([#96](https://github.com/jimichi-org/jimichi/issues/96)) |
| new links from one address, -source-link-rate, -source-link-burst | 10 per second, bursts of up to 50 | every link costs a key pair and an agreement |
| setups from one address, -source-setup-rate, -source-setup-burst | 0.2 per second, bursts of up to 10 | every setup costs an agreement with each onion key the node holds, a dial onwards and a tag kept as long as its key |
| frames of a link that carries no circuit, -max-setup-frames | 8, the setup among them | an honest link opens its circuit with its first frame; one that sends padding or cells of unknown circuits instead is closed after the eighth, not at the setup deadline |
| frames read from one link in one direction, -link-frame-rate, -link-frame-burst | 2 per -period, 10.5 per second at 190 ms, after a burst of up to 162 there; off without -period | every frame is decrypted before the node can tell padding from a cell; a neighbour on its clock sends one per period |
| one request to the info port and the taking of its answer, -info-timeout | 5 s each | a client and a node give up on a request after the same 5 s; the header of a request has 5 s at most whatever the flag says |
| idle connection to the info port, -info-idle-timeout | 3 s | shorter than the 5 s pause before a node asks a peer again, so a connection does not end under a request on its way |
| open connections to the info port, -max-info-conns | 256 | about 20 KiB each, 5 MiB of a 128 MiB pod; a roster of 58 nodes needs at most 114, two per peer |
| connections to the info port from one address, -max-info-conns-per-source | 16 | a client, a kubelet probe and a port-forward hold one each and a node two; the rest is for several of them behind one address |

- The message limit of a key ([CRYPTO](CRYPTO.md)) is not a parameter of a node: the suite sets it, and
  it cannot be turned off, not even together with -circuit-lifetime.
- A connection is admitted or refused when it is accepted, and by -max-handshakes once its first
  message is whole, both before any key agreement. A control cell is checked after the link
  handshake and before the agreement with the onion keys. A refused connection is closed without an answer.
- A full tag cache (-setup-cache) refuses setups only under the onion key it belongs to. With
  rotation the refusal ends when the next key is published, at most the time between rotations
  later (-onion-rotate, or the grace period when that is longer), provided the rotation succeeds;
  without rotation it ends at a restart.
- Every connection costs its address a token of the link rate, admitted or refused, and the limits
  of one address are checked before the shared ones: retrying against a full node spends the
  address's own allowance and leaves the shared slots to others.
- Any node can be an entry, so every node of the testbed keeps the per-address limits at their
  defaults. A node that forwards for many clients is one address at the next node, and the
  circuits it forwards share one address's allowance there (LIMITATIONS). A network policy
  (deploy/base/network.yaml) lets the pods of clients and of relays reach the cell port of every
  relay and no other pod; the info port stays open to the namespace.
- One address is an IPv4 address or an IPv6 /64 prefix. The table of addresses lives only in
  memory, holds at most 16384 of them and forgets an address once it has no open links and its
  buckets have refilled. A new address past the bound is refused and counted with the per-address
  refusals, known addresses are still served.
- Every control cell spends a setup token before it is opened, so an address whose links have
  closed stays in the table until its setup bucket refills: up to 50 s at the default rate and
  burst.
- Both frame limits count every frame, padding and cells alike, over the life of the link. A link
  that opens no circuit is closed (refused_no_circuit). A frame over the rate of its link waits for
  its token and the link stays open (slowed_frames), so nothing is lost and the sender is held back
  by TCP. The rate holds for the link a circuit came in on and for the one onwards, each read in
  one direction.
- Why honest links do not meet the rate. A link carries one circuit, so a neighbour on its clock
  sends one frame per period on it, and the limit is twice that. The burst is the larger of two
  numbers and 4 frames on top. One is what such a neighbour sends in 30 s, so the backlog of a
  connection that stood still that long, or a smaller jitter, passes at once. The other is two full
  -queue: a client is not on the clock, but data cells that come faster than one per period fill the
  queues and close the circuit before they reach this limit. After a longer stall the backlog is
  read at two frames per period until it is gone.
- A rate set by hand has to be at least 1.25 frames per -period, otherwise the node does not start.
  Closer to one per period a link would hardly win back what a stall took from its burst, and at
  exactly one never. At 1.25 the burst is back in four times the length of the stall. The default
  burst rests on one frame per period or on half the rate set, whichever is more, so it covers the
  30 s at any rate the node accepts.
- A burst set by hand has no such floor. Below the default an honest link waits after a shorter
  stall, and with a burst of a few frames after any jitter that bunches them. Its cells are then
  delayed, none is lost and no circuit is closed for it, but a stand run counts as limited.
- While a frame waits, the node does not read the link. The setup deadline ends such a wait, and so
  does the end of the link when a write of the node meets it or the node itself closes. Without
  -period a node with a rate set by hand may write nothing for a while, and then it notices that a
  neighbour has gone only after the frames read ahead of that, each at the rate of the link, or at
  the idle timeout. The keys of the circuit stay in memory as long.
- The rate rests on the node's own -period, so a neighbour with a period shorter than half of it is
  read slower than it sends, and its write deadline ends the circuit in time; nodes of one network
  are set to one period. Without -period a node and its neighbours send as cells come, no rate
  follows from the configuration and the limit is off unless -link-frame-rate sets one; the default
  burst is then what a link sends in 30 s at half that rate, or two full -queue if that is more, and
  4 frames on top.
- A connection to the info port over a limit is closed when it is accepted, without an answer, and
  counted (refused_info). A request header over 8 KiB, a fixed 4 KiB and the 4 KiB net/http reads
  past it, gets status 431 and its connection is closed. The admin port listens on loopback only and
  has no such limits.
- The admin port serves a request only when its Host is a loopback IP literal or localhost, with any
  port, and it carries no Origin header; any other gets 403. A request through a port-forward has to
  name the loopback address the forward listens on. The info port takes any Host, and so does -stats
  of a node without -auth on an address off the loopback.
- Refusals and expired deadlines are added to the aggregated counters, without addresses or
  identifiers.
- A node ends with status 2, before it makes a key, on a command line with an argument that is not
  a flag, on a negative -period, -delay or -log-every, on a -sandbox level or a -counters mode it does not know, and on a
  -queue, -setup-cache, burst or rate outside its range, for -link-frame-rate also below 1.25 frames per -period. The message names the
  flag, or the place of the stray argument.
- A temporary accept error, such as running out of file descriptors, is retried with a pause from
  5 ms doubling up to 1 s. If accepting stops for good, the node exits with an error and the
  orchestrator restarts it; the health check reports ready only while the node accepts.

## Node counters

A node keeps exact sums in memory only. What it tells about them is set by -counters; the start line
names the mode (`counters=`).

| -counters | stdout | /stats on loopback |
|---|---|---|
| off, the default | nothing about traffic | the state of the node: counters (the mode), cert, roster, peers, peers_refused, onion_epoch, onion_rotate_failed |
| coarse | one line at the end of every full 24 h | the state and the same line as fields for the last full 24 h |
| exact, for a testbed only | a warning at start and every counter but those of the mailbox once per -log-every | the state and every counter at the moment of the request |

- The state is there in every mode: it follows from enrollment, the other nodes, the clock and the
  resources of the process. Open circuits use up two of these, and a node that has run out of either
  shows it in every mode:
  - locked memory: every circuit holds locked pages, and without them a rotation fails.
    onion_rotate_failed then grows, onion_epoch stands still and stdout gets the line "onion key
    rotation: ...". The epoch in the published descriptor stands still too, and the info port serves
    it to the network. The pages the node keeps in reserve for the next key make this unlikely but do
    not rule it out. lockall, on by default, needs an unlimited RLIMIT_MEMLOCK; without it a finite
    limit can run out;
  - file descriptors: every circuit holds one or two, so with the default 512 links a limit of 1024
    can run out. The node then accepts no connection on any port and cannot ask the other nodes: peers
    can fall, and stdout can get "peer ...: descriptor: ..." or "peer ...: mirror: ...", as when the
    other node is down. The failed accepts themselves are not printed.
- The fields of coarse: period; circuits, the fewest circuits open at once, sampled once a minute;
  frames, the frames sent, cells and padding in one sum; refused, refusals by the limits and the
  roster; broken, circuits closed for a failure. Delivered, delayed and dropped cells, mirror requests
  and the mailbox counters are not told in this mode: next to frames they would give the share of real
  cells, the entry or the exit.
- A bin stands in place of a number: 0-127, 128-511, 512-2047 and so on, each starting four times
  higher than the one before. If any sample of the period found fewer than 128 open circuits, only
  circuits=0-127 is told and the other fields are left out: the sums cover the whole period, the quiet
  hours too. A node starts with no circuits, so its first period is always told this way. A drop
  between two samples goes unseen.
- An unfinished period is never told, not even when the node stops, and /stats does not change between
  the ends of periods: the bin of the running period, polled often, would show the moment a sum
  crossed an edge.
- The threshold counts circuits open at once, not those set up over the period: one client that
  rebuilds its circuit all day sets up many and holds one.
- Under the default limits one address holds at most 32 links with one circuit each, so at an entry 128
  circuits come from at least four client addresses. Past the entry the addresses are those of the
  preceding relays: one client address with 32 circuits through each of four entries can reach the
  threshold at a common middle node or exit.
- scripts/stats.sh, scripts/e2e.sh and scripts/checks.sh read exact counters, so the testbed manifest
  sets exact explicitly. The lab harness runs relays in its own processes and takes the counters
  straight from them, without cmd/relay and without this flag.

The default is off and not coarse because only its property does not depend on the number of users: while
locked memory and file descriptors suffice, the output of the node is the same whoever sends through it
and however much. Bins and a threshold do not give that: the threshold counts circuits, not people, and a
party that keeps 128 circuits of its own open for the whole period lifts it, while a sum at the edge of a
bin changes with a single circuit. coarse is left for an operator who needs the load of the node and accepts that
remainder. There is no noise on purpose: it guarantees something only if the contribution of one user is
bounded, and a node does not tell users apart and cannot bound it; besides, reports of different days
add up and the noise averages out. Its guarantee cannot be given as a number, so it does not count as a
measure.

## Node sandbox

Once its keys are made and its ports are open, and before it accepts the first connection, a node
hands the kernel the rights it no longer needs (-sandbox, strict by default). The process cannot take
them back.

| Layer | What it refuses |
|---|---|
| Landlock | opening, creating, removing and renaming any file, but for reading /etc/resolv.conf, /etc/hosts and /etc/nsswitch.conf, and running programs from the file system |
| seccomp | every system call outside a list; the list has no opening for writing, no new listening ports, no sockets but IPv4 and IPv6, no executable memory, no files in memory |

- The measure holds for every thread of the process. The build of a node uses no cgo
  (CGO_ENABLED=0): with it Landlock would not reach every thread, and such a node does not start; under
  auto it starts with neither layer and warns.
- execve, fork, ptrace, access to the memory of another process and calls of another ABI (32-bit, x32)
  end the process. The other refused calls return an error. With -harden=false the process gets an
  error instead of ending: its dump would write the keys to disk. The kernel logs such an end on the
  host: program name, pid and call number.
- Before the sandbox the node checks its open descriptors: output redirected to a file is a write to
  disk, and the node does not start; under auto it only warns.
- Whether the measure is available is checked before any key is made, under auto only when the measure
  is applied. After applying it the node tries one refusal of each layer and only then prints its start
  line with sandbox=, landlock= (the ABI version of the kernel) and seccomp=.

| -sandbox | Effect |
|---|---|
| strict | both layers; if the kernel or the container withholds either, the node does not start |
| auto | whatever is available, a warning about the rest |
| landlock, seccomp | one layer, to measure what it is worth |
| off | no sandbox, the baseline for measurements |

Either layer alone leaves gaps, only strict closes both. Landlock lets through a change of mode, times
and attributes of a file, truncation by path before ABI 3 and everything outside the file system, files
in memory included; seccomp lets any file the user may read be read.

strict needs Linux/amd64 5.13 or later with Landlock enabled and a container seccomp profile that lets
the landlock_* and seccomp calls through.

## Client sandbox

The client has the sandbox of a node: the same layers, levels, list of system calls, checks and refusals
to start (section "Node sandbox", -sandbox strict by default). It goes on once the admin port is open and
before the first byte to the network. What differs is the container file of -vault:

| Start | Files besides those of the resolver | Until |
|---|---|---|
| without -vault | none | |
| the container is there | reading that one file; the rest of its directory stays closed | an unlock opened a volume |
| no container yet | in the directory of the file and all its subdirectories: creating files, reading and removing any, listing; no new or removed directories, no renaming, and a file that is there cannot be opened for writing | the container is on disk: before the first circuit when the init has a card, else at the first PUT /contact |

- A container still to be created therefore needs a directory of its own. Under strict and landlock the
  client does not start when that directory holds anything, a subdirectory included, or cannot be read;
  auto warns of what it holds; seccomp and off do not look. On a volume with a file system of its own the
  new container belongs in an empty subdirectory made beforehand, not in the root: a new ext4 holds
  lost+found there. In Kubernetes that is a mount with subPath.
- After that the client gives up these rights too, by a second Landlock domain and a second seccomp
  filter, and a running conversation reaches no file of its own. Neither step can be taken back. A client
  that cannot take the second one exits with code 1.
- Creating a container adds fsync, linkat, unlinkat and an openat with O_CREAT and O_EXCL to the list.
  Everything else, a rebuilt circuit, a renewal of the keys, locked memory and runtime/secret included,
  needs no call beyond the list of a node.
- On another system than Linux/amd64, and in a build with cgo, a client starts only with -sandbox off,
  or with auto, which warns.

## Node authentication

The client takes node keys only from a bundle verified against the trust anchor, and a node takes
the link key of the next node only from such a bundle. The pki package implements the chain of
trust from the CA key to the node keys, certificate issuance and verification; cmd/relay,
cmd/client and cmd/jimichi use it. The client's check of the mirror bundles and a node's check of a
peer bundle run over pki in internal/verify, shared by cmd/client and cmd/relay. The CA key only
signs certificates and takes no part in the layer agreement.

### Chain of trust

| Link | What it binds | Signed by |
|---|---|---|
| Trust anchor | the CA public key as the string `<suite>:<base64>`; ca_id is the first 8 bytes of Hash(key) | nothing, it reaches the client as configuration (ConfigMap jimichi-ca) |
| Node certificate | suite, serial number, ca_id, validity, name, address, node signing key | the CA key |
| Node descriptor | certificate hash, link key, onion key, epoch, validity | the node signing key |
| Certificate request | a nonce chosen by the CA, name, address, node signing key | the node signing key |

- The address in the certificate is exactly the host:port the client dials or writes as the next
  node's address.
- The onion key goes into circuit setup, the link key into the link that leads to the node: from
  the client to the entry, from a node to the next node. With -onion-rotate the onion key is a
  pair of its own that changes by epochs while the link key stays (section "Circuit setup",
  onion key epochs). With -onion-rotate 0 a node publishes one agreement key in both fields.
- The node signing key the certificate certifies is the identity of the node: it goes into the
  setup transcript of the node and into the transcript of every authenticated link to it, on
  both sides (CRYPTO, section "Transcript"). A node with -auth binds it from its start; before
  its certificate it serves no descriptor and extends no circuit.
- The request is used only for issuance and is never shown to clients. It proves possession of the
  signing key, and the nonce chosen by the CA proves freshness. Request.Check accepts a request
  only if the nonce matches and the name and address match the operator roster.
- Identity.Install installs a certificate only if the signing key, suite, name, address and
  validity all match. The node does not check the CA signature: it has no anchor. Whoever issues
  the certificate must therefore verify the node's bundle against the anchor after the install,
  as pki.Verify does for a client; jimichi enroll does exactly that.
- The CA key and the node signing key are generated through the CryptoProvider straight into
  secmem buffers. Close releases them; callers defer it.

### Formats

The formats are binary: big-endian integers, variable-length fields with a one-byte length prefix
and a hard maximum, times in unix seconds (int64). The signature is the last field. What is signed
is the domain string followed by the body without the signature; the domain string itself is not
transmitted.

| Object | Body | Domain string |
|---|---|---|
| Certificate v1 | version 1, suite, serial 16, ca_id 8, not_before, not_after, name, address, signing key | `jimichi/cert/v1\x00` |
| Descriptor v1 | version 1, suite, epoch u32, published, expires, cert_hash 32, link key, onion key | `jimichi/descriptor/v1\x00` |
| Request v1 | version 1, suite, nonce 16, name, address, signing key | `jimichi/csr/v1\x00` |

- Name: 1 to 32 characters from `a-z`, `0-9` and `-`.
- Address: 1 to 64 bytes (the size of the address field in a control cell), printable ASCII
  0x21..0x7e only, parsed as host:port with a non-empty host; the port is decimal, with no sign or
  leading zero, from 1 to 65535. wire fills the address field up with NULs, so an address with a
  NUL, a space or a byte outside ASCII could name one node and lead to another. Host and port have
  one spelling each (host names in lower case without a trailing dot, IP literals in canonical
  form, an IPv4 address only as IPv4 and not as ::ffff:a.b.c.d, square brackets around an IPv6
  address and nothing else) because Verify compares addresses byte for byte. A host is an IP
  literal without a zone or DNS labels of a-z, 0-9 and the hyphen joined by dots, no label empty or
  starting or ending with a hyphen, the last label neither all digits nor starting with 0x (some
  resolvers read such a name as an address): an address carries nothing a URL would read as a path,
  a query, user information or another port.
- Keys and signatures are at most 128 bytes. cert_hash is the Hash of the whole certificate,
  signature included.
- Parsing rejects an unknown version (ErrVersion), an unknown suite (ErrSuite), a field over its
  maximum, trailing bytes and any input that does not re-encode to itself (ErrFormat). Every object
  has one canonical encoding. A suite other than the provider's is rejected right after parsing
  (ErrSuite).
- The node bundle for clients: JSON
  `{"v":1,"suite":"c25519","cert":"<base64>","descriptor":"<base64>"}`. Parsing accepts only the
  spelling Bundle.Marshal writes: lower-case keys in this order, no spaces, repeats, omissions or
  trailing data, base64 in its canonical form. The suite and the descriptor are not empty.
- The unsigned bundle (pki.Unsigned) is what a node started with -auth=false serves: an empty
  certificate, a zero cert_hash, an empty signature. An empty certificate is allowed only there,
  and Verify rejects such a bundle (ErrFormat).
- The roster a node receives after its certificate: JSON
  `{"anchor":"<suite>:<base64>","nodes":[{"name":"<name>","addr":"<host:port>"},...]}`. Parsing
  accepts only the spelling Roster.Marshal writes, at most 4 KiB (pki.MaxRoster); names and
  addresses are well formed, and the names and the hosts of the addresses are pairwise distinct
  (ErrFormat, ErrDuplicate). A node fetches every peer from the host of its address on the one
  -peer-info-port, so a second address on a host would reach the node of the first, and on the
  node's own host its own info port. Hosts are compared in their one spelling, and an IPv4 address
  has no IPv6 spelling, but one host under two names, or under a name and an IP address, is not
  caught.
- The descriptor mirror: JSON `[{"addr":"<host:port>","bundle":{...}},...]`, sorted strictly by
  address, every bundle in its own canonical spelling; parsing accepts only that. An item carries
  either `bundle` or `proof`: `{"addr":...,"proof":[lo,hi]}` is a proof of the node's
  inconsistency, two of its bundles, the first bytewise smaller than the second (section
  "Descriptor consistency"). Parsing rejects an item with both keys or with neither, a proof of
  other than two elements, an element that fails bundle parsing, equal or reversed elements,
  addresses out of order and any input that does not re-encode byte for byte (ErrFormat), and a
  repeated address (ErrDuplicate). A mirror without proofs encodes exactly as before. The mirror
  carries no signature of its own: each bundle in it is verified like any other, and a proof is
  verified by every reader under its own anchor, so an entry cannot forge one.
- The roster limit bounds the number of nodes: 4 KiB hold 58 nodes with names and addresses of
  the testbed form (relay-N, relay-N.jimichi.svc.cluster.local:9000) on c25519 and 57 on GOST.
  The mirror of five nodes takes about 3 KiB on c25519 and 3.6 KiB on GOST, the mirror of the
  largest roster about 35 and 41 KiB, against the 256 KiB a client accepts.

Validity:

- The clock skew allowance Skew = 2 min applies to lower bounds only (not_before, published), so no
  window is ever extended past its end.
- A certificate whose not_after is not after its not_before is rejected (ErrCertTime), as it is at
  issuance.
- A descriptor expires no later than its certificate (expires <= not_after) and lives at most 24 h.
- Identity.Refresh signs a new descriptor with published = max(now, the previous published, the
  floor) and expires = min(published + ttl, not_after) (section "Circuit setup", onion key
  epochs). Without a certificate it returns ErrNoCert, and after not_after it withdraws the bundle.
- The verification policy (pki.Policy) may set a lower bound MinLife on the lifetime: a descriptor
  that lives less is rejected (ErrDescLife) unless the certificate cut it (expires == not_after).
  A node and a client with -consistency set MinLife = pki.MinDescriptorLife, 16 min, the same as
  the least -descriptor-ttl, so an honest node never fails the bound.

### Verification order

pki.Verify checks a node bundle against the anchor, the address being dialled and the current time.
The first failure stops the check; every check after parsing has its own error:

1. the anchor suite, bundle parsing, its version and suite (ErrFormat, ErrVersion, ErrSuite): the
   suite is settled before any key is parsed as a curve point;
2. certificate parsing (ErrFormat, ErrVersion, ErrSuite);
3. ca_id (ErrUnknownCA) and the CA signature (ErrCertSignature);
4. certificate validity (ErrCertTime);
5. the certificate address equals the dialled address byte for byte (ErrWrongAddr);
6. descriptor parsing and cert_hash (ErrFormat, ErrVersion, ErrSuite, ErrCertMismatch);
7. the node signing key's signature (ErrDescSignature);
8. descriptor validity, expires <= not_after, lifetime at most 24 h (ErrDescTime);
9. the link and onion keys have the length of the suite's agreement key (ErrKeySize).

- The client, and a node for the descriptor of a peer, call pki.Verify for every bundle on its
  own.
- pki.VerifyStatement makes the same check without the clock: the anchor, both signatures,
  cert_hash, the address, the suite, not_after > not_before, expires > published, expires <=
  not_after, a lifetime at most MaxLife and at least MinLife unless cut, the key sizes. The
  certificate and descriptor windows against now are not checked, so an expired pair still
  proves. Verify and VerifyStatement are one function with a flag for the clock checks, and the
  error order of Verify stays.
- pki.Compare applies the consistency rules C0..C6 to two statements of one address (section
  "Descriptor consistency"): 0 when they are consistent, otherwise the first broken rule in the
  order identity, certificate hash, link key, then within one epoch the onion key, across epochs
  an equal onion key, then, with lo the smaller epoch, published(hi) < published(lo) and, with
  the epochs at least 2 apart, published(hi) < expires(lo) + Skew. Compare is symmetric, and Skew
  in it is the constant pki.Skew. The texts of the seven rules: `two identities at one address`,
  `two certificates for one identity`, `two link keys`, `two onion keys in one epoch`, `one onion
  key in two epochs`, `an older epoch published after a newer one`, `epochs two apart overlap`.
- pki.VerifyConflict checks both bundles of a proof with VerifyStatement at the node's address and
  returns the inconsistency Compare finds: ErrNoConflict (`pki: not a proof of inconsistency`)
  when there is none, otherwise the pki error of the first bundle that fails. Every reader of a
  proof makes this check. A refused node shows as ErrConflict (`pki: the node signed descriptors
  that contradict each other`) with the text of the rule.
- pki.VerifyChain runs this check for every node of the roster at enroll and requires addresses,
  signing keys and onion keys to be pairwise distinct (ErrDuplicate): the operator sees both
  names and can correct the roster.
- pki.Unverified reads one bundle checking only format, suite and key length, with no
  signatures, validity or addresses, and gives no identity. It is the configuration without node
  authentication, kept so that what the measure is worth can be measured; no experiment block
  makes that measurement.
- Request.Check at issuance checks the suite (ErrSuite), the nonce (ErrNonce), the name and
  address against the roster (ErrRoster) and the request signature (ErrRequestSignature).

### Client check

- Before any network request: with -auth (the default) an empty -ca is fatal, and the anchor
  suite must equal -suite.
- The client requests /descriptors from its entry, the node it drew first (with -fixed-chain the
  first node of -nodes), and from no other node: a 5 s timeout per request and a 256 KiB limit,
  up to 30 attempts 1 s apart, repeated only on a connection error or a 503 answer; decoding is
  strict. A request that fails stops the client with
  `refusing to build the circuit: the entry: <class>`, with -fixed-chain as well.
- pki.Verify checks the bundle of every listed node the entry served on its own, in the listed
  order, whether the chain will hold the node or not. A bundle that fails the check counts as
  missing. A mirror without the entry's own bundle stops the client with
  `refusing to build the circuit: the entry: the entry holds no bundle for it`, an entry bundle
  that fails the check with `refusing to build the circuit: the entry: <class>`, more missing and
  failing listed nodes than -missing allows with `refusing to build the circuit:` and then
  `too many listed nodes left out by the entry or not passing the check: <k> of <N> listed nodes, at most <m> may be`,
  and with -fixed-chain a node of the chain whose bundle is missing or fails with
  `refusing to build the circuit: a node of the fixed chain: <class>`.
  There is no fallback to unverified keys, and with a drawn chain a list is partial only within
  -missing (section "Roster, peer descriptors and the mirror"). Nothing is logged of the verified
  nodes, not even their number: it is taken from the mirror of the entry and would narrow the choice
  of the entry for whoever reads the log.
- A mirror item may be a proof of a node's inconsistency (section "Descriptor consistency"). With
  -consistency (the default) the client verifies it itself under its own -ca (pki.VerifyConflict)
  and refuses the node: it joins no chain and is counted apart from -missing: the list is one
  node shorter, and the missing and failing nodes count against -missing among the rest
  (client.JudgeMirrorToAmong); a draw never numbers a refused node. A proof that holds no
  contradiction or does not verify is a node the entry left out, within -missing. A proof about
  the entry itself refuses the circuit, as a missing entry bundle does; a proof about the mailbox
  is refused with `the entry holds no bundle for the mailbox`. With -fixed-chain a refused node of
  the chain stops the client with `refusing to build the circuit: a node of the fixed chain: pki: the
  node signed descriptors that contradict each other`, with neither the address nor the rule. The
  nodes a relay itself refuses show to its operator in the counter peers_refused. With
  -consistency=false a proof item is a node the entry left out, within -missing, and there is no
  lower bound on the descriptor lifetime.
- A refusal stops the client only before the first circuit. A failure on a rebuild is logged as
  `circuit rebuild failed: <class>`, and the attempts go on (section "Choice of the chain").
- The onion key from the descriptor goes into circuit setup, the entry node's link key into
  link.Dial, and the identity key from the certificate of every node into both transcripts of
  that node. client.Dial refuses a node with an empty key or a key of the wrong size: an empty
  link key would make the link to the entry anonymous.
- With -auth=false the client takes the bundles from its entry in the same way, reads them
  through pki.Unverified and logs one WARNING line. The unverified keys of every hop then come
  from the entry alone: whoever answers for the entry chooses them. A node run with -auth=false
  serves an unsigned bundle (pki.Unsigned). Neither side has an identity, and the transcripts go
  without one; a client with -auth=false and a node with -auth agree on no key (CRYPTO, section
  "Transcript"). This is the configuration without the measure; no experiment block compares it
  with the authenticated one.

### Certificate issuance

Certificates are issued by `jimichi enroll` (cmd/jimichi) outside the cluster: on the operator's
machine or the CI runner. scripts/enroll.sh runs it for every relay of the testbed, which it
finds by the label of their deployments (app=relay).

1. The operator passes a roster: for each node the name and address for its certificate, two
   local addresses that reach the node's admin port and descriptor port, and the hash of the
   node signing key. The node prints this hash once at start, before any port serves
   (identity_hash=). scripts/enroll.sh reads it from the log of the pod's current container
   through the kube API (kubectl logs) and requires exactly one such line. Names, addresses, local
   addresses and hashes must be well formed and pairwise distinct, and so must the hosts of the
   addresses, since a node refuses a roster that names a host twice.
2. The process sets the secmem policy (-keymem, -harden). If memory locking was requested and
   does not work, issuance does not start.
3. Each node gets POST /csr with a fresh 16-byte nonce and answers with a request signed by its
   signing key. Request.Check matches the nonce, name and address against the roster, the key
   hash in the request must equal the hash from the log, and the signing keys of the nodes must
   be pairwise distinct. A node that has already taken a certificate, valid or expired, answers
   POST /csr with 409, and enroll prints the command that restarts it.
4. Only when every request has passed and the roster of the run fits the 4 KiB a node accepts
   (pki.MaxRoster) is the CA key created in a secmem buffer. The CA issues every certificate
   and its key is released at once (Close): it lives for the issuance only.
5. Each certificate goes to its node with PUT /cert. The node accepts a certificate only if it
   has taken none before, within 60 s of POST /csr (pki.InstallWindow), once per request and only
   with a not_before no earlier than the request time minus Skew; otherwise it answers 409 with
   the error class. It then installs the certificate, signs a descriptor and answers 204, or 400
   if the install is refused. Sending the installed certificate again while it is valid gets 204,
   so a retry after a lost answer goes through.
6. enroll reads /descriptor of every node and checks the whole chain with pki.VerifyChain against
   the new anchor, exactly as a client does.
7. enroll sends every node the roster with PUT /roster: the anchor and the name and address of
   every node of this run, the same bytes to each (section "Roster, peer descriptors and the
   mirror").
8. Only when every node has accepted the roster is the anchor printed on stdout. On any error
   before that stdout stays empty and the exit code is 1. An anchor that stdout did not take goes
   to stderr as the line `anchor <suite>:<base64>`, also with exit code 1: the nodes are enrolled
   by then.

- A certificate is installed once per node process: an installed certificate is never replaced, not
  even an expired one, and re-enrollment needs a node restart, which brings a new identity. Install
  does not check the CA signature, so without this rule anyone who reaches the admin port could
  replace a working certificate with their own.
- Installation across the nodes is not atomic. If issuance fails after the first PUT /cert, the
  nodes that already took a certificate keep it under a discarded CA until they restart, and
  clients refuse them. enroll lists those nodes on stderr, together with the nodes whose answer
  was lost or a 5xx (may hold), and prints the `kubectl rollout restart` command for them;
  enroll.sh prints the same guidance. A roster that fails on some node is reported the same way:
  the nodes that hold or may hold a roster of the discarded CA are listed with their restart
  command. Issuance runs again after the restart.
- enroll's -timeout is at most 60 s, so the whole run fits the window in which a node waits for
  its certificate.
- The request, the certificate and the roster travel over `kubectl port-forward` to one specific
  pod, to the node's admin port 127.0.0.1:9101, the same one that serves the counters. The kube
  API lets the operator reach the pod and its log by kubeconfig and the pods/portforward and
  pods/log rights. A port-forward reaches whatever process listens on the pod's loopback, so the
  request is tied to the node by the key hash from the container log: a request under another
  key is refused and no certificate is issued. With -auth a node refuses to start unless the
  -stats address is a loopback IP. Request bodies on that port are capped at 4 KiB.
- The anchor goes into ConfigMap jimichi-ca (key anchor), from there into the JIMICHI_CA variable
  and the client's -ca flag. After a new issuance enroll.sh restarts the client.
- A Windows host has no mlock and no prctl: enroll.sh passes `-keymem zero -harden=false`, and
  enroll warns that the CA key stays in unlocked memory while it issues. The locked path runs in
  Linux: WSL2 and CI.
- `jimichi keygen-ca` prints the anchor of a key that is thrown away at once. e2e uses it to check
  that a client holding a foreign anchor refuses to build the circuit.

### Roster, peer descriptors and the mirror

- A node takes one roster per process: only after its certificate, within 60 s of installing it
  (pki.InstallWindow), and only on the admin port. A roster that does not list the node's own
  name and address is refused (400), and so is a roster under whose anchor the node's own served
  bundle does not verify (pki.Verify at its own address): the roster names the anchor of the CA
  that certified the node. Its node list is not authenticated; it only narrows the set of nodes
  that CA certified, since a peer counts only with a descriptor verified under that anchor. A
  roster before the certificate, after the window, after another roster or while the node
  serves no valid descriptor gets 409. The same bytes again get 204, so a retry after a lost
  answer goes through.
- With the roster the node keeps the descriptors of its peers: it fetches /descriptor from the
  info port of every other roster node (the host of the roster address, the port from
  -peer-info-port, 9100 by default) with a 5 s timeout, a 16 KiB limit on the body and 4 KiB on
  the status line and headers, no redirects and strict decoding, and checks the bundle with
  pki.Verify against the roster's anchor and the roster address. The cache holds public data and
  lives in memory only.
- The node fetches an entry again once its wall-clock age reaches half of its descriptor's
  lifetime: from then on the entry is due. Its timer sleeps until the nearest such moment, at
  most 1 min and at least 5 s. A pass asks every peer that is missing or due, except one paused
  after its certificate has expired (below), and no other, one after another, each with one request
  under the 5 s timeout, and while such a peer is left the next pass starts 5 s after this one
  ends. A due entry stays due until a fetch brings a descriptor signed later, so with a 5 s pause
  between passes the node keeps asking a peer that does not answer, a peer whose bundle does not
  verify and a peer that still serves the descriptor it has not signed again. The last is routine:
  it starts at the middle of the descriptor's lifetime and ends with the first pass after that peer
  has signed its descriptor again. The peer's timer does that within one period, min(ttl/4, 1 min),
  when the wall clocks of the two nodes agree, and a rotation of its onion key does it at once,
  whichever comes first (section "Key lifetime and revocation"). A descriptor whose expires is cut
  to the certificate's not_after is not due before it expires: the peer signs no descriptor that
  ends later, and it holds a replaced onion key until every descriptor naming it has expired, so
  the held one serves to its end. Once the certificate has expired the peer answers 503; when the
  fetch of a peer whose entry ended with its certificate fails, the peer is asked again after
  1 min instead of the 5 s pause, and so on while it fails: a node takes one certificate per
  process and enroll discards the CA key, so no new bundle of that peer is expected to verify
  under the roster's anchor. An entry ends at the expires of its descriptor. A bundle that cannot
  be fetched or does not verify is not taken, and the entry held so far stays until it expires. The
  log gets one line per kind of cause: no answer, a name that did not resolve, the status code or the
  check that failed, and nothing the peer sent. No request and no circuit setup triggers a fetch.
- A circuit is extended from this cache alone: the next address must be a roster node with a
  valid entry, and the link to it is authenticated with the link key of that entry. A node with
  -auth extends nowhere until its roster arrives.
- GET /descriptors on the info port is the mirror: the node's own bundle and the cached
  bundles of its roster peers. It is encoded when the roster is installed, when the cache is
  refreshed and when the node signs its own descriptor. A request copies ready bytes; only the
  first request after a bundle has left the mirror or may join it encodes it again. The answer
  is 503 while the node has no roster or no descriptor of its own in service, and before its
  own bundle may be listed (below).
- A client checks the bundles on its own clock, which it reads once the mirror has arrived,
  after any retries, so the mirror lists a bundle only while a clock that differs from the
  node's within the allowance finds it valid on arrival: from the later of the descriptor's
  published time and the certificate's not_before, on the node's clock, until 2 min 6 s before
  its expires, whatever lifetime the peer signed it for. The margin is Skew, 2 min, plus the
  5 s a request may take, plus 1 s because the node compares whole seconds. A peer whose
  bundle the node does not hold, or holds outside that window, is left out of the mirror and
  counts as one of the nodes the client's -missing allows; the entry in the cache and the
  extension of circuits to that peer still last until expires. A bundle outside that window does not
  displace one the mirror holds, whichever was published later, and the peer is asked again after
  the 5 s pause.
- The node's own bundle starts the same way: a certificate may begin up to Skew after the
  node's clock, and until that clock reaches the later of published and not_before,
  /descriptors answers 503. /descriptor serves the bundle as soon as it is signed: a peer lists
  it in its mirror only from that start, and enroll checks it on the clock that set not_before.
- -descriptor-ttl is at least 16 min and at most 24 h, so a peer that signs again on time stays
  in the mirror while its clock is within Skew of the node's: its next descriptor is signed
  before the age of the held one reaches ttl/2 + 1 min and is taken on the first pass once it
  is signed and its published time has come on the node's clock (unless the held one is cut to
  not_after: that one is kept until it expires and is not replaced by a later one), while the held
  one stays in the mirror until its age reaches ttl - 2 min 6 s. With the peer's clock up to 2 min
  behind, that leaves ttl/2 - 1 min - Skew - 2 min 6 s for the 5 s pause and one pass over the
  peers: 2 min 54 s with the shortest lifetime and 4 min 54 s with the testbed's 20 min. A
  descriptor cut to the certificate's not_after leaves the mirrors of the peers 2 min 6 s before
  not_after; the node itself serves its descriptor and its own mirror, and takes circuits,
  until not_after.
- The client (-missing, 1 by default, at most the listed nodes beyond -hops) accepts a mirror that
  holds a verified bundle of the entry itself and verified bundles of all but that many listed
  nodes, verifies every bundle on its own, and draws the other hops among the nodes whose bundles
  passed. A bundle that is listed and fails the check counts as missing. A fixed chain needs
  verified bundles of its own nodes.
- A cached bundle may name an onion key its node has already replaced. The node holds that key
  until the bundle has expired (section "Circuit setup", onion key epochs), so a client that
  takes the bundle from the mirror still builds its circuit.
- The mirror makes the entry the only node a client contacts. The client trusts the entry with
  nothing: it verifies every bundle against its own anchor, so the entry can withhold bundles,
  and an altered bundle is as good as withheld.
- A node run with -auth=false takes no roster. It lists itself in /descriptors under -advertise
  together with the unsigned bundles of the nodes named in -peers, read without verification,
  and extends circuits to any address. -advertise and -peers name pairwise distinct hosts, as a
  roster does. The node keeps those bundles by passes of the same kind: an unsigned bundle
  carries no times, so an entry is due one minute after the pass that took it. A peer that is
  missing, does not answer or serves no well-formed bundle of the node's suite is asked again
  after the same 5 s pause, and the entry held so far stays, since these entries never expire:
  a peer that went away stays in the mirror with its last bundle. Without -advertise the node
  answers /descriptors with 503 and names the two flags.
- scripts/e2e.sh checks that a client asks its entry alone. It waits until two passes in a row
  show every relay with all its roster peers and unchanged counts of descriptor_requests, then
  runs the clients. Between two readings of the counters mirror_requests must have grown at one
  relay per start of a client, first client-a and client-b (their rebuilds go through the same
  entry and add nothing, and at relay-5, their mailbox, it does not grow at all) and then the
  client with the foreign anchor, and at no other relay; descriptor_requests of every relay must
  be what it was before the clients.

### Descriptor consistency

Nodes publish their descriptors themselves and there is no directory, so without a check a node
could serve each peer a validly signed onion key of its own: the key that opens a setup cell would
then name the mirror the client used, that is the entry. With -consistency (the default) nodes
therefore check each other's descriptors for consistency: every node reads the mirrors of other
roster nodes, compares every statement of every node with the others and refuses a node two of
whose descriptors break a rule. Such a pair is a proof that anyone holding the anchor verifies.

| Term | Meaning |
|---|---|
| node | one identity under one anchor at one roster address: a certificate binds the identity to a name and address, a process takes one certificate, and a restart is a new identity and a new enrollment of everything |
| statement of a node | a bundle whose certificate verifies under the anchor at that address and whose descriptor the identity signed, whatever its time window: the window says when a client may use it, the signature says the node said it |
| inconsistency | two statements of one address under one anchor that break a rule; the proof is self-contained: anyone with the anchor verifies both signatures and reads two descriptors |

The rules. a and b are two statements of one address under one anchor with the fields identity,
cert_hash, epoch, published, expires, link, onion. The rules are symmetric; C7 is about one
statement. Skew is pki.Skew, 2 min, a protocol constant.

| Rule | Statement | Why an honest node never breaks it |
|---|---|---|
| C0 one identity | a.identity == b.identity | one identity per process; a second identity at the address needs a second certificate from the CA, whose key enroll discards; a restart gives a new anchor as well |
| C1 one certificate | a.cert_hash == b.cert_hash | a node refuses a second certificate per process; enroll issues one per address per run |
| C2 one link key | a.link == b.link | the link key is set once per process and goes into every signing unchanged; no clock is involved |
| C3 one onion key per epoch | a.epoch == b.epoch implies a.onion == b.onion | a rotation makes one key per epoch, every signing reads the ring's current (epoch, key), a failed rotation changes neither; with -onion-rotate 0 epoch 0 names the static key for the life of the process; no clock is involved |
| C4 one epoch per onion key | a.onion == b.onion implies a.epoch == b.epoch | a rotation refuses a public key equal to the current one, and every key comes fresh from GenerateEphemeral (two equal keys by chance: 2^-256); no bound depends on this rule |
| C5 epochs published in order | a.epoch < b.epoch implies a.published <= b.published | the epoch only grows, and a signing of the greater epoch comes later in real time than every signing of the smaller. Equality is allowed: the timer may sign e in the second a rotation signs e+1. A wall clock set back between the two signings would decrease the field; clamp 1 rules that out |
| C6 an epoch ends Skew before the epoch after next begins | a.epoch + 2 <= b.epoch implies b.published >= a.expires + Skew | the rotation to e+2 waits for the release of key e, the grace period ttl + Skew after the rotation R1 to e+1. The last descriptor of e was signed at or before R1, so expires(e) <= R1 + ttl, and when the release comes by the wall clock, the wall at the rotation to e+2 reads at least R1 + ttl + Skew >= expires(e) + Skew. When it comes by running time, or the wall was set back since R1, clamp 2 floors published(e+2) at expires(e) + Skew. Equality is allowed |
| C7 a lifetime of at least 16 min unless cut by the certificate | expires - published >= 16 min, or expires == not_after | -descriptor-ttl is at least 16 min (pki.MinDescriptorLife); Refresh signs expires = min(published + ttl, not_after); with clamp 1 the lifetime is counted from published and stays ttl |

Why this is enough. C3 and C4 make the onion key a function of the epoch. By C5 and C6 any one
clock with the Skew allowance (a descriptor is accepted when published <= t + Skew and expires > t)
accepts at most two adjacent epochs of a node at an instant t: were e and e+k, k >= 2, both
accepted, published(e+k) >= expires(e) + Skew > t + Skew. So any one verifier accepts at most two
keys of a node at any instant. C7 bounds how often a new epoch can appear: published(e+2) >=
expires(e) + Skew >= published(e) + 16 min + Skew, so at most two new epochs per 16 min; it also
keeps a node from making its peers fetch it every minute with short descriptors. Without C6 a node
would sign e, e+1, e+2, e+3 in one second and hand each of four mirrors its own epoch, and the key
that opens a setup would name the mirror outright. Without the Skew gap in C6 a verifier with the
allowance would accept e and e+1 ending at T together with e+2 and e+3 starting at T during the
Skew before T: four keys, two bits per circuit at every boundary. Without C5 a node would sign e+1
for one peer and a fresh e for another forever, and both would stay valid. Without C7 it would
step epochs as often as the mirror margin allows and reopen the window as often. There is no rule
"epoch e+1 published at least 16 min after epoch e": it is true only against the first descriptor
of e, and a verifier of a pair cannot know which descriptor of e was first; on the testbed (ttl
20 min, rotation 1 h) the last re-signing of e comes 10 min before the rotation, and such a rule
would refuse every honest node.

Two clamps at the node, inert with correct clocks. The only honest violations of C5 and C6 come
from a wall clock set back, so published is computed with two clamps:

| Clamp | Where | Effect |
|---|---|---|
| 1. published never decreases within a process: published = max(now, the previous published, the floor), expires = min(published + ttl, not_after) | Identity.Refresh | C5 holds under a set-back of any size. Peers with correct clocks accept the bundle: published is a real past moment |
| 2. a floor at the rotation: after a rotation succeeded and before the new descriptor is published, the floor is set to the expires of the last descriptor of the replaced epoch plus Skew, and then the expires of the descriptor now in service is remembered | rotateIfDue | C6 holds under a set-back. With correct clocks the release by the wall clock gives now >= R1 + ttl + Skew >= the expires of the replaced epoch + Skew, the floor lies below now, and nothing changes. The moments of key release and rotation are untouched |

The expires of the replaced epoch is remembered only in the attempt whose rotation succeeded: a
rotation that fails and is retried every second moves neither it nor the floor. Otherwise the
attempt that succeeds would floor published(e+1) at expires(e) + Skew, up to ttl ahead of the node's
clock, and peers more than Skew behind would refuse the live bundle (ErrDescTime). The descriptor in
service at a rotation is the latest signed one; it names the current epoch, or an older one when
every signing since the previous rotation failed, and the floor then bounds every older epoch as C6
needs, since no descriptor of the skipped epoch exists.

What a set-back costs, and what of it the clamps add. After a set-back by s the node's own
/descriptors answers 503 until its clock reaches its last published again, and the re-signing
timer, which measures the age from published, fires s later; both happen today without clamp 1,
since the descriptor signed before the set-back already carries that published. Clamp 1 adds only
this: a rotation that comes by running time while the wall clock is behind signs published =
max(the previous published, the floor) instead of the wall time, so the 503 lasts until the clock
reaches that value instead of ending at the rotation. Peers drop the node from their mirrors when s
exceeds about ttl/2 minus the mirror margin minus the timer period (6 min 54 s on the testbed,
4 min 54 s at ttl 16 min), from expires minus the mirror margin of the held bundle until the late
re-signing reaches them; meanwhile they ask it every 5 s and refuse nothing. /descriptor keeps
answering throughout.

| Case | C0 C1 C2 | C3 C4 | C5 | C6 | C7 |
|---|---|---|---|---|---|
| re-signing by the timer | same | same key, same epoch | later now | n/a | ttl |
| rotation | same | new key, epoch + 1 | same or later second | floor | ttl |
| grace period, the replaced key still opening | the descriptors of e keep their fields | | | | |
| certificate truncation | same | same | n/a | expires only smaller, and e+2 is never signed under a cut e: its published would be at or past not_after, and Refresh refuses | exempt |
| failed rotation, retried every second | same | unchanged | later only | later only; the expires of the replaced epoch is untouched until the attempt that succeeds | ttl |
| host sleep | same | release, then one rotation on waking, by the wall clock | the wall clock advanced | wall clock >= R1 + grace period | ttl |
| wall clock set forwards | same | the moments come early by the wall clock | published grows | expires(e) <= R1 + ttl, the wall clock at the rotation to e+2 >= R1 + ttl + Skew | ttl |
| wall clock set back, any amount | same | same | clamp 1 | clamp 2 | lifetime from published |
| clock skew between nodes up to Skew | the fields are the signer's own clock; the rules compare the fields of one signer | | | | |
| restart and re-enrollment | a new identity, a new anchor: not the same node | | | | |
| -onion-rotate 0 | same | epoch 0, onion == link, forever | one epoch | one epoch | ttl |
| -auth=false | no identity, no statements, the check is off | | | | |

What is checked and how often:

| Party | Fetches | From | When | Limits |
|---|---|---|---|---|
| node | GET /descriptor, the peer's own bundle | every roster peer | when the entry is missing or due, as before | 5 s, 16 KiB; the bundle is also a statement fed to the peer's record under the admission rule; one behind the held entry in the order of adoption, or past its renewal (both below), is not taken |
| node | GET /descriptors/peer, the peer's mirror, the same bytes as /descriptors | k = min(4, roster peers not refused at the start of the pass), drawn uniformly without replacement (client.Choose over crypto/rand); when no such peer is left the pass ends before the draw; a drawn peer refused during the pass, by a proof read earlier in it, is skipped when its turn comes | once per -consistency-every (1 min), inside the keepPeers loop after the refresh of the entries; the first pass one period after the roster | 5 s, 256 KiB, no redirects, strict parsing, one attempt |
| client | GET /descriptors, the mirror of its entry | the entry only | at start and at every rebuild of a -peer client | as before; items may be proofs |

The node draws whom to ask, so the request itself says nothing about its records. Refused peers
are not asked. No request a node receives triggers a fetch. The refresh of the entries runs before
the pass, peer by peer with a 5 s timeout each, so a due peer that stalls delays the pass by 5 s.

The record of statements. Per roster peer X the cache keeps, besides the entry it kept before (the
bundle, relay.Peer, from, due, expires, final), a record of statements (internal/verify Record)
and, after a refusal, the inconsistency itself:

| State | Content | Bound |
|---|---|---|
| record of statements | the identity and certificate hash of the first statement; the link key and its first bundle; per epoch seen the onion key and up to three bundles: the one with the smallest published, the one with the largest published and the one with the largest expires | an epoch is forgotten once its largest expires + Skew + 8 x -consistency-every has passed: a descriptor expired for every clock opens nothing, and 8 passes let a proof against it reach every node at 58 nodes. The bound MaxEpochs = 8 is a memory guard: a ninth epoch is compared first, then the smallest epoch other than that of the held entry is dropped. Under the admission rule and the default period at most four pairwise consistent epochs are held at once (e+4 would have published >= expires(e+2) + Skew >= expires(e) + 16 min + Skew, above now + Skew while e is not forgotten), so the guard is reached only with a period above 6.5 min: the ninth epoch e+8 needs a published no earlier than expires(e) + 56 min, and e is forgotten Skew + 8 periods after its expiry. At most 25 bundles, about 15 KiB per peer on c25519; an honest peer holds 1 or 2 epochs |
| refusal | pki.Conflict: the rule and the canonical proof | one per peer, until the process ends: the identity cannot change under this anchor without a restart of everything |

Statements enter the record from three places: the direct fetch of X's /descriptor, X's item in any
mirror read in a pass (X's own mirror included), and both bundles of a proof item about X. Every
statement passes pki.VerifyStatement under the roster's anchor at X's roster address; what fails
gives a log class and nothing else.

The admission rule: a bundle from a mirror or from a direct fetch enters the record only when its
published <= now + Skew on the reader's clock, the lower bound pki.Verify applies to live bundles;
one published further ahead is logged under the existing class `descriptor outside its validity`
and not recorded. Without this a node could feed each reader eight pairwise consistent statements of
future epochs, push the live epoch out of the record and then serve two keys of the live epoch to
different readers unproven. Both bundles of a proof that VerifyConflict accepted enter
unconditionally: the inconsistency is already found; the bundles of a proof that holds no
contradiction are two ordinary bundles under the same rule. Record.Take compares an admitted
statement with every held bundle (at most 25 comparisons) and returns the first conflict.

Entry choice and adoption:

- Only a live statement is adopted: live means pki.Verify passes now. Between it and the held entry
  the order decides, the same for a direct fetch and for a mirror: a statement this node's mirror can
  list now goes before one it cannot; then a live one goes before one that has run out; then the
  newer goes first, greater by the pair (epoch, published) lexicographically. A statement behind the
  held entry is not taken; the peer stays due and is asked again after the pause, exactly as a
  re-fetched unchanged bundle is.
- So a statement of X that a node's own mirror cannot list never keeps out one that it can.
- A node signs again at half the lifetime. A bundle that X itself hands out 126 s or more (the mirror
  margin) after that moment is not taken, class `descriptor past its renewal`, whether it comes in
  X's /descriptor or in the item about X in X's own mirror; X stays due and is asked again every 5 s.
  From the mirror of another peer such a bundle is taken. A bundle that ends with X's certificate is
  exempt, as X signs no later one. Any other statement taken from X thus stays listed for at least
  16/2 min - 2 x 126 s = 228 s, longer than the window W of the testbed (below), so it reaches every
  honest mirror while the first one still lists it. Where W is longer, with a larger
  -consistency-every or a roster of which a pass reads only a part, this does not follow. A bundle
  that ends with the certificate has no such minimum: it reaches every honest mirror when the first
  one takes it at least W + 126 s before that end.
- A node checks its own descriptor once a minute, so one whose clock is more than 66 s behind may sign
  again up to 54 s after that bound. A peer that holds nothing of it waits that long or takes its
  statement from the mirror of another peer.
- due and expires come from the adopted statement. A newer one puts the direct fetch of X off, so
  descriptor_requests does not grow because of adoption. An older one, adopted because the held one
  cannot be listed, may be due at once: X is then asked again every 5 s, as any due peer.
- A node adopts into an empty slot as well: a peer with no entry (one that never answered, or whose
  fetch failed) gets the live, mirrorable statement a mirror carries. The direct fetch still runs
  while the peer is missing or due, so startup on a testbed where every peer answers is unchanged.
- Adopting is safe: the bundle is X's own signature, verified here; the link key is the same by C2,
  so relay.Peer for X does not change; X holds the replaced onion key for the grace period, so a
  client that took the older bundle still builds its circuit.
- Adoption is also what shortens the legitimate difference between honest mirrors. Today a mirror
  that fetched e just before X rotated keeps e until it is due, ttl/2 later, and if X then fails to
  answer, until expires minus the mirror margin: up to 17 min 54 s on the testbed. With adoption the
  difference lasts at most W after the first honest mirror has listed the newer epoch.

The window W = -consistency-every + Skew + k x the fetch timeout + 1 s, counted from the first
second any honest mirror lists the newer statement, plus one fetch timeout per due peer that stalls
the direct request before the pass. On the testbed 60 + 120 + 4 x 5 + 1 = 201 s with honest peers,
206 s with one stalling peer. Skew in W is the lag of the adopting node's clock behind the
signer's that pki.Verify allows: a statement joins a mirror once the adopter's clock reaches its
published time, so a larger lag widens the window by the difference (the cmd/relay test with
clocks 238 s apart bounds it per pair). Before the first honest mirror lists the newer epoch all
honest mirrors agree on the older one: no peer fetches a node before its entry is due, half the
lifetime after published, so the newer epoch can take minutes to reach the first mirror, and that
is no window.

What happens on detection:

| Effect | Where | Detail |
|---|---|---|
| X leaves the cache | peerCache.refuse | the entry is deleted, the refusal is kept; the wait skips refused peers, since an empty entry would otherwise return the 5 s pause forever |
| no extension to X | relay.Config.Peers does not return X | relay counts RefusedExtend and refuses without dialling, as for an address outside the roster; the relay package does not change |
| X leaves the mirror, the proof enters | publish | the item becomes `{"addr":...,"proof":[lo,hi]}`; the mirror is re-encoded at once; until is computed from bundles only |
| X is not fetched again | the refresh of the entries and the draw skip refused peers | nothing X serves would be taken |
| one log line | `peer <roster addr>: refused: <rule text>` | one of seven fixed texts; never a byte X sent |
| counters | peers_refused (the current number), peer_mirror_requests (GET /descriptors/peer answered) | peers_refused in /stats in every mode, peer_mirror_requests there with -counters exact, both in the counters line; peers does not count a refused peer |
| how long | until the process ends | the identity cannot change under this anchor without a restart of everything |

A node that reads a proof in a peer's mirror verifies both bundles itself (pki.VerifyConflict) and
feeds them into X's record; the conflict comes out of the record as if the node had fetched both, so
what it then publishes is a proof it verified, not one it copied. A proof item whose bundles do not
conflict or do not verify is logged once as `peer <addr>: mirror: not a proof of inconsistency` and
counts as X not served by that mirror; two bundles that verify still go into the record under the
admission rule. An item about the reader's own address is ignored.

Propagation and convergence:

| Question | 5 nodes (testbed) | 58 nodes |
|---|---|---|
| a holder of a divergent statement detects it | within one pass: each node reads all 4 others | a holder reads 4 of 57 per pass; with the other statement held by m of 57 a pass misses with probability about (1 - m/57)^4, 0.07 for an even split, so within 2 passes with probability 0.99 |
| every honest node holds the proof | one more pass | each of the 57 uninformed nodes draws 4 of its 57 peers without replacement: the expected uninformed share is about 0.93, 0.64, 0.08, 0.00 after the passes following detection (hypergeometric, 1, 5, 22, 53 informed), so about 4 passes, 5 as a rounded-up bound |
| every honest mirror holds the newest epoch of an honest node | W = 201 s | about 4 passes plus Skew |
| what a client sees | the proof in its entry's mirror, verified under its own -ca; the node refused and counted apart from -missing | the same |

The client verifies the evidence itself: two signatures under the anchor and a comparison of two
parsed descriptors. It fetches no second mirror and keeps no state across processes; a -peer client
keeps no record across rebuilds either: an honest entry that runs the check would have refused X
before the client could see two statements of X through it, and an entry without the check is the
mixed deployment the switch exists for.

Cost. A bundle is about 600 bytes on c25519 and 720 on GOST; a mirror of 5 nodes about 3 KiB, of 58
about 35 KiB (41 KiB on GOST).

| Nodes | Requests per minute, network | Bytes per minute (c25519 / GOST) | Per node per minute | Today's /descriptor traffic |
|---|---|---|---|---|
| 5 | 5 x 4 = 20 | 60 KiB / 72 KiB | 4 requests, 12 KiB | 5 x 4 = 20 requests per 10 min at ttl 20 min |
| 58 | 58 x 4 = 232 | 7.9 MiB / 9.3 MiB (about 135 KB/s) | 4 requests, 140 KiB | 58 x 57 = 3306 requests and about 2 MB per 10 min: each node fetches each peer every ttl/2, plus one request per 5 s per peer that is due and has not re-signed yet |

A proof is two bundles where one was: 58 proofs make a 70 KiB mirror (82 KiB on GOST), within the
256 KiB a reader takes. At 58 nodes `-consistency-every 5m` divides the traffic by five and makes W
about 7 min.

The switch:

| Flag | Where | Default | Meaning |
|---|---|---|---|
| -consistency | cmd/relay | true | read the mirrors of roster peers, keep a record of every peer's statements, refuse a peer whose descriptors contradict each other, carry the proof in /descriptors, apply pki.MinDescriptorLife to the peers' descriptors. With -auth=false one line `WARNING: -consistency needs -auth, the check is off`, and the check is off |
| -consistency-every | cmd/relay | 1m | the pass period, 30 s to 1 h (the lower bound is above k x the timeout = 20 s, so a pass never outlasts its period); checked with -consistency=false as well, so the baseline differs from the measured configuration in the switch alone |
| -consistency | cmd/client | true | verify the proofs in the entry's mirror, refuse the nodes they name, counted apart from -missing; apply pki.MinDescriptorLife. false: a proof item is a node the entry left out, within -missing; no lower bound on the lifetime |

The startup line of a node carries consistency=<value>. The baseline (nodes with
-consistency=false): no pass, no records, no proofs, mirrors as before, a node with two keys stays a
peer everywhere; /descriptors/peer still answers. The testbed manifests (deploy/base/relay.yaml)
set -consistency=true explicitly, as they set -onion-rotate. The original correlation harness
retains -auth=false and no rosters; `lab/nodeview` separately verifies signed bundles under its own anchor.

What is left to a node that breaks the rules is collected in LIMITATIONS: at most two onion keys
accepted by one verifier at any instant, and three across clients whose clocks differ, around an
epoch boundary; a two-key window of at most W and at most twice per 16 min, on the testbed at most
402 s of every 960 s; one bit about the entry per circuit set up inside the window, which a mailbox
can collect across the rebuilds of one -peer client; a refused node shrinks every client's list by
one.

scripts/e2e.sh (the bullet on the mirror above) tells the traffic of peers and of clients apart by
path: clients fetch GET /descriptors (mirror_requests), nodes fetch GET /descriptors/peer
(peer_mirror_requests), and adoption leaves descriptor_requests alone (it can only postpone a direct
fetch), so both checks it made before keep their meaning. Beyond them, after the settle loop the
script reads peer_mirror_requests and requires peers_refused to be 0 at every relay (otherwise
`a relay refuses a roster peer before the clients started`), and at the final reading of the
counters it requires peer_mirror_requests to have grown at every relay (otherwise `the consistency
check made no request at <relays>`) and peers_refused to still be 0, and prints `consistency: every
relay cross-read its peers, none refused`. The negative case, a two-key node on the kind testbed, is
not an e2e step: it needs a relay that signs two keys, which lives in the Go tests and not in the
testbed's binary.

### Key lifetime and revocation

| Key | Created by | Held in | Lives |
|---|---|---|---|
| CA key | `jimichi enroll`, pki.NewCA, after every request has passed | secmem of the enroll process | the issuance only; Close releases it on every exit path |
| Anchor | the same process | stdout, ConfigMap, client environment | until the next issuance, public |
| Node signing key | cmd/relay at start, before any port opens | secmem; a node told to lock memory does not start without the lock | until the process ends |
| Link key | cmd/relay at start, GenerateEphemeral | secmem | until the process ends; with -onion-rotate 0 it is the onion key as well |
| Onion key | cmd/relay at start and at every rotation, GenerateEphemeral | secmem; with memory locking on, a key that is not locked is not taken | with -onion-rotate one period as the published key and the grace period after it, 1 h 22 min on the testbed; a rotation that fails keeps the published key until one succeeds; released at the end of the grace period and when the process ends |
| Certificate, descriptor | CA, node | node heap, public; the bundle is kept encoded | certificate until not_after or the node restarts; descriptor 1 h by default (-descriptor-ttl), 20 min on the testbed |
| Roster, peer descriptors | enroll, the other nodes | node heap, public | the roster until the node restarts; a peer descriptor until its expires; a peer's record of statements and its refusal by a proof of inconsistency until the node restarts |

- A node restart gives a new signing key, no certificate and no roster. The node is ready
  (readiness on /healthz), but /descriptor and /descriptors answer 503, it extends no circuit,
  and clients refuse to build a circuit through it until scripts/enroll.sh runs. make deploy,
  make start and scripts/e2e.sh run it themselves.
- A new issuance needs fresh node processes. scripts/redeploy.sh restarts the nodes itself, make
  start after make stop brings them up anew, while running make deploy again, make start without
  make stop or scripts/e2e.sh on certified nodes stops with a restart hint. Certificates of the
  previous CA die when the nodes restart with new identities and the clients with the new anchor:
  revocation by forgetting. There is no other revocation.
- A peer refused by a proof of inconsistency (section "Descriptor consistency") stays refused until
  the process ends: it can change its identity under this anchor only by a restart, and the restart
  of one node needs a new issuance for all. The refusal is lifted by the same forgetting.
- The certificate lifetime comes from -cert-ttl: 72 h on the testbed, 1 h in CI.
- The descriptor is signed when the certificate is installed, at every rotation of the onion key
  and otherwise only by the timer; a /descriptor request serves the ready bundle and never
  triggers a signature. The timer fires
  every min(ttl/4, 1 min), where ttl is -descriptor-ttl, and signs again once the descriptor's
  wall-clock age reaches half of ttl or the certificate state changes. The wall clock matters
  because the timer runs on the monotonic clock, which stands still while the host sleeps.
- After the descriptor's expires or the certificate's not_after the node answers 503. A node
  whose certificate expired comes back only through a restart and a new issuance.

### CA compromise

The CA key takes no part in key agreement. Whoever holds it, that is the operator or someone who
stole the key during the issuance, can certify an identity of their own for any name and address
and, with a position in the network, substitute a node. It gives no layer keys of past circuits:
those come from the nodes' agreement keys, which the CA never sees.
A valid certificate alone does not add a roster position: the operator chooses network membership.

## What is recorded during measurements

| Source | Data |
|---|---|
| client | on the testbed the -peer clients: the lines of subsection "The -peer client", that is the round-trip time of every own message through the mailbox, every minute the state and the counters of the conversation, ends and rebuilds of the circuit by class only, the hashes of the own and of the pinned card, with no path, address, text or key; with -vault no card hash, role, counters line or round-trip line, which GET /status of the admin port gives instead (subsection "The -peer client with a container"). In the lab harness, per run: the round-trip time of every message whose echo came back, matched by flow and sequence number, the number of messages a constant-rate schedule dropped, the number left unanswered, the number of clients that refused a reply or a link frame, and per flow whether and when its circuit closed; in the block 7 set also, for every data cell, whether it carries a message, from a wrapper of the client's provider (EXPERIMENT, block 7), a labelling the relays and the observer never see |
| relay | on the testbed, which sets -counters exact (section "Node counters"), aggregated counters on stdout once a minute and on loopback on request: accepted, forwarded, delivered, dropped, padding, delayed by the delay stage and of those held by the cell ahead (delayed, delay_held), closed circuits, refusals by limit, links closed for opening no circuit within their frames (refused_no_circuit), frames that waited for the rate of their link (slowed_frames), setups refused for an address outside the roster (refused_extend), setups whose next node did not finish the link handshake (failed_extend), link handshakes the node itself could not carry through (failed_local), expired deadlines, expired circuits, accept retries, state of the installed certificate (cert: none, valid, expired), roster size and peers with a valid cached descriptor (roster, peers), requests answered on the info port for the node's descriptor and for the mirror (descriptor_requests, mirror_requests), mirror requests answered to peers and peers refused by a proof of inconsistency (peer_mirror_requests, peers_refused), connections to the info port closed over its limits (refused_info), the epoch of the onion key and the failed attempts to rotate it (onion_epoch, onion_rotate_failed). With -exit mailbox also the mailbox counters (section "End-to-end layer and mailbox"), on loopback on request only, not on stdout. No flow identifiers or addresses. The counters are not published on the network: polled often, they would show which ticks carried a real cell. At start the fingerprint and the full hash of the signing key (identity=, identity_hash=), on certificate installation a line with the serial number and not_after, on roster installation a line with the number of nodes and ca_id, on every rotation of the onion key a line with the new epoch and no key material, on a failed rotation one line per kind of cause (pages not mapped, pages not locked, key not locked, key refused by the ring, other), a fixed class with no size and no text of the underlying error, with no new line while consecutive failures share the class and a line again for the first failure after a success, and one line per kind of cause, naming the peer by its roster address and carrying nothing the peer sent, when a peer's descriptor cannot be fetched or verified, the classes `descriptor shorter than the least lifetime`, `descriptor past its renewal` and `not a proof of inconsistency` among them; with -consistency also one line `peer <addr>: refused: <rule>` with one of the seven rule texts when a peer is refused by a proof of inconsistency, one line per kind of cause `peer <addr>: mirror: <class>` when a peer's mirror cannot be fetched or parsed, its proof does not verify or a bundle in it does not pass (the classes of one pass one line each, a class that stays is not logged again), one line `a peer serves a proof against this node: <rule>` per process when a peer's mirror carries a proof against the node itself, and at start with -auth=false one line `WARNING: -consistency needs -auth, the check is off` |
| network | in the lab harness only, inside its process and without a packet capture, in both directions. In the echo topology: the moment every frame crosses the client-entry link and the last link between nodes, the one into the exit. In the conversation topology: the frame moments on the entry links of all 2K clients, over all their circuits; links between nodes are not observed there (EXPERIMENT, block 1). Under a network profile (EXPERIMENT, "Network profiles") also a round-trip probe of the profile's address before and after every run, and the OutSegs and RetransSegs counters of /proc/net/snmp in the netns of the lab process and the MTU of lo from /sys/class/net/lo/mtu, without a packet capture or netlink either |
| memory | `lab -set keymem`: cooperative exact-byte matching of three client circuit cell keys only in Object payloads of a voluntary Go 1.27.5 export ([#24](https://github.com/jimichi-org/jimichi/issues/24), EXPERIMENT, block 4); only aggregate reports are retained; the registered Go 1.27.3 series is complete ([RESULTS](RESULTS.md#cooperative-key-memory-results)). The target `-target stretch` searches for the exact bytes of the container password, the H0 block, the HMAC states and the output W in the resident private pages of its own process as well, the series is recorded at cae1ad0 ([#158](https://github.com/jimichi-org/jimichi/issues/158)). The target `-target e2e` searches both views of a `-peer` client for the plaintext of a record and the fetch capability F, the series is recorded at db6b029 ([RESULTS](RESULTS.md#client-memory-results-plaintext-and-the-fetch-capability), [#254](https://github.com/jimichi-org/jimichi/issues/254)). External relay-memory acquisition remains unmeasured and deferred beyond v0.4.0 ([#192](https://github.com/jimichi-org/jimichi/issues/192)) |
| processor | `lab -set perf` (EXPERIMENT, block 6): processor time of the testbed process and of the child node by getrusage, the /proc/stat columns of the run's CPUs (user, nice, system, idle, iowait, irq, softirq, steal), task time per CPU from /proc/schedstat, the time of the ksoftirqd threads when they are visible, the kernel's time accounting from /proc/config.gz or /boot, /proc/cmdline, /proc/timer_list and clocksource, the thread masks of the child node, whether a hypervisor is present; the aggregated counters of the child node over its stdin and stdout, with no flow identifiers. The child node is hardened as a relay on both memory levels (no dumps and no core dump, dumpable in the row), starts with an environment of PATH and GOTRACEBACK=none and writes nothing to disk, and its stderr stays in the parent's memory and goes out only on a failure: to the console and into failure.error of the summary, up to 64 KiB and up to its first stack (on a fatal error the Go runtime prints stacks with their arguments whatever GOTRACEBACK says, and they are cut). A heartbeat process of the same binary on the reserved CPU, outside the load's CPUs unless no CPU is left outside it (then stall_shared = true), and unpinned off linux, measures only the lateness of its own timer: no keys, nothing written to disk, and its stderr likewise goes out only on a failure, to the console and into failure.error, up to its first stack |
| benchmarks | the go test -bench text of the packages `-bench-packages` names: relay and wire by default, link, crypto/suite, crypto/gost and e2e can be named too, one file per call; `lab -set bench` only reads it |
| host load | `scripts/hostload.ps1` on a Windows host (EXPERIMENT, "Host load"): every 2 s the cumulative processor time of the host (GetSystemTimes), of the VM processes and of itself (NtQuerySystemInformation) and the monotonic clock; the record holds only counters and the names and pids of the VM processes, no other process name, no command lines and no process contents. The sets with the load mark read the record after their last run and measure the guest from /proc/stat in quiet windows around each run |

With the exceptions named below, only cmd/lab writes to artifacts/: the exports for the trained linking attack in
`<work>/shared` and `<work>/private` (EXPERIMENT, "Recorded traces") and JSON reports: rows that carry the run configuration, the seeds
and the code revision (`correlation-*.json`, `paths-*.json`, `cells-cover-*.json`, `perf-*.json`), the frame counts
per window and the score matrix of the first repeat (`detail-*.json`), the moments of the frames of every run with their index
(`traces-*.jsonl.gz`, `trace-*.json`, only with `-traces` and from the trace set; EXPERIMENT, "Recorded traces"), the judgement of a trained linking attack
(`flow-*.json`, by the plan `flownet/plan.json`; EXPERIMENT, "Learned correlator"), the descriptive comparison of network profiles with lan (`compare-*.json`), and the medians across the
repeats in which no circuit closed and no node limit acted (`summary-*.json`; `summary-cover-*.json`
leaves out runs whose labels disagree as well, `summary-perf-*.json` noisy and stalled runs too;
on an abort failure.error carries the stderr of the child node or of the heartbeat up to 64 KiB
and up to its first stack, aggregated output with no keys and no flow identifiers), the benchmark
summary of block 6 (`bench-*.json`), and the verdicts of the forged conversation with the
assumption and the records in hex, without a byte of a secret key (`deny-*.json`). Four exceptions: the
container of flownet/ writes the weights, the record of the freeze and the scores of that attack
(`weights/*.npz`, `frozen.json`, `scores.jsonl.gz`) into `<work>/shared` alone; the
raw go test -bench text is put into `artifacts/bench-raw-<rev>/` by the procedure of block 6, and
cmd/lab -set bench only reads it; scripts/netem.sh writes the snapshot of the netns holder with the
tc configuration, the netem counters and the loss verdict (`netns-<stamp>.txt`) and the list of
pods whose veth carries the profile in kind (`netem-kind-<cluster>.txt`); scripts/sweep.sh with
scripts/hostload.ps1 writes the host load record and the clock verdict (`hostload-<stamp>.log`,
`hostload-<stamp>.clock`). The logs and
counters of the testbed pods are not stored: the logs stay in stdout (kubectl logs), and
scripts/stats.sh prints the counters to the terminal, each relay's through its own port-forward; if
one does not come up, the script ends with a nonzero code.

### Node observation boundary

`lab/nodeview` observes the project's own local nodes through `relay.Config.Provider`, `Dial`,
`Deliver` and `Serve(net.Listener)`. The cell format and CryptoProvider contract are unchanged.
Five relays and every client or conversation side run in separate children of the same binary.
Each participant creates and retains its own keys. Wrappers neither read nor copy a key Buffer
nor open another node's layer. All nodes have identical instrumentation; prediction receives
only selected views.

The own setup exposes the hop index from control Header.Counter, the next node's address and
its local circuit ID; the exit receives First. The index remains exposed beyond three hops
([#78](https://github.com/jimichi-org/jimichi/issues/78)). A confirmed KK predecessor comes from
successful authentication and its verified bundle; NK exposes only its endpoint. Setup opening
alone does not prove circuit admission.

Provenance binds successful own-layer operations, transport AEADs and actual frames by buffer
equality and connection/cipher generations. Complete write, partial write, local processing
without a write and censoring remain distinct. Incoming padding frames are not own-layer data
cells. Forward/backward counters and transitions are checked in RAM; reports contain only sample
and outcome counts. Private truth never resolves ambiguous matches.

Controller and participants require Linux/amd64, process protection and actually locked pages.
`CLOCK_MONOTONIC` belongs to one kernel; callbacks take the timestamps. Events and content stay
in bounded arenas; overflow stops capture without evicting earlier data. Selected-node views and
private client truth use separate inherited RAM channels. Predictions freeze before truth is
joined; the scorer starts after application processes have stopped and released their resources.
Cancellation has bounded deadlines and cleans only owned processes, sockets, arenas and keys.

`cmd/lab` persists only allowlisted aggregate reports, plans and release-guarded encoded-feature
models. Raw events, F, payloads, records, endpoints, circuit IDs, nonces, counters and keys are
never persisted. Ordinary relay logs remain aggregate. EXPERIMENT, block 3, specifies matrices,
statistical conditions and model-release limits.

## Package layout

| Package | Purpose | Depends on |
|---|---|---|
| crypto | CryptoProvider interface, labels and the transcript of key derivation | crypto/secmem |
| crypto/gost, crypto/c25519 | primitive suites | crypto, secmem, external libraries |
| crypto/gost/gogost | a copy of eight gogost packages, a module of its own (CRYPTO, "The source of gogost") | the standard library only |
| crypto/suite | picks a suite by name for entry points and the testbed | crypto/gost, crypto/c25519 |
| crypto/secmem | key memory | x/sys/unix |
| crypto/providertest | contract conformance tests, public keys that must be refused, fixed keys and a count of live secrets for the fuzz targets | crypto, crypto/secmem |
| wire | cell format, layers, counter order | crypto, crypto/secmem |
| link | link encryption between neighbours, the envelope of the first message, the KEM of the link, handshake messages and frames of one size | crypto, crypto/secmem, noise, pki, wire |
| pki | certificate, descriptor and request of a node, roster and mirror formats, issuing and checking, descriptor consistency rules and the proof of inconsistency | crypto, crypto/secmem, wire |
| internal/cmdline | the check of cmd/relay and cmd/client for an argument that is not a flag | standard library |
| internal/fetch | reading bundles and the mirror from an info port | pki |
| internal/leaktest | what tests of teardown count: goroutines, key buffers, ciphers, memory the kernel holds locked; imported by tests only | crypto, crypto/secmem |
| internal/limittest | brings a key close to its message limit, which no test could reach by sending; imported by tests only | none |
| internal/loopback | the rule on Host and Origin of the admin ports | standard library |
| internal/sandbox | Landlock and the seccomp filter of a node and a client, the levels of -sandbox | x/sys/unix |
| internal/sandboxtest | what tests see of a sandbox from outside its process; imported by tests only | x/sys/unix |
| internal/verify | node bundle checks over pki: the client reads every bundle of its entry's mirror on its own (one that fails counts as not served), applies the mirror rule and draws the other hops among those that pass; a node takes a peer's link key and identity only from a verified bundle; the record of a node's statements, mirrors carrying proofs, refused nodes counted apart from -missing. One implementation for cmd/client and cmd/relay, against which a lab test checks the chain sampler | client, crypto, pki, relay |
| relay | relay node, sending on its own clock | crypto, crypto/secmem, link, pki, wire |
| client | choice of the chain, send, receive, cover traffic; the mirror rule with refused nodes (JudgeMirrorAmong) | crypto, crypto/secmem, link, wire |
| noise | shared tokens and transactions of NN/NK/KK, their hfs variants and the one-way N over CryptoProvider, the choice and the check of a KEM, a Noise profile for links and the hybrid end-to-end KK, a legacy profile for the classical end-to-end KK, shared CipherState | crypto, crypto/secmem |
| e2e | the end-to-end layer: contact card, identity, KK session, hash ratchet, session recovery | crypto, crypto/secmem, noise, wire, pki |
| mailbox | queue store at the exit, request and reply format | crypto |
| conversation | a client's conversation with its contact: a request per tick, the window of puts, the sticky record, matching replies, epochs, rebuilding the circuit | crypto, crypto/secmem, e2e, mailbox |
| vault | client container: the file format, the keys from a password, the derivation of a volume's identity, the single write | crypto, crypto/secmem |
| vault/profile | the -peer client profile in a volume: the contact card, the own card from the volume's identity, the parsing rules | crypto, crypto/secmem, e2e, mailbox, noise, vault |
| lab | harness that runs one configuration in one process, chains of one node and a closed-loop load among them, the observer on two links, the conversation topology with a mailbox at the exit and taps on the client entries, seeds, sampling of chains, cell labels of block 7 | client, conversation, e2e, mailbox, relay, link, wire, crypto, crypto/secmem, crypto/suite |
| lab/cputime | processor time of the whole process (getrusage, GetProcessTimes on Windows), one reader for lab/perf, lab/scenario and cmd/lab | standard library only |
| lab/perf | one relay of the harness in a child process on pinned CPUs and a heartbeat process on the reserved CPU, snapshots of aggregated counters, processor time, load on the host CPUs, the kernel's time accounting | lab, lab/cputime, lab/metrics, relay, client, crypto, crypto/secmem, crypto/suite |
| lab/nodeview | own child relay/client observations, isolated prediction/evaluation, bounded RAM capture, aggregate reports | lab, lab/metrics, client, conversation, crypto, crypto/secmem, e2e, internal/verify, link, mailbox, pki, relay, wire |
| lab/metrics | scores of correlation, lag and tick lateness, AUC and its bootstrap interval, traffic multiplier and latency percentiles, rates, goodput, core-nanoseconds per cell, foreign cores by idle time and the noise verdict, foreign cores of the host from its record, the host clock window and the load mark, the stall meter of the heartbeat, timer lateness, pooled rank correlation, share of compromised chains, cell features, discriminant, KS and TV, degrees of anonymity, container area features, D1 and password search time | standard library only |
| lab/scenario | experiments that act on the system: a recipient forging a conversation of the end-to-end layer with the production session (Genuine, Forge, Verify, a recording and injecting provider wrapper), run by `cmd/lab -set deny`; a copy of the session state of one client that reads on through renewals of the keys (CopyState), run by `cmd/lab -set renewal`; block 5 on the client container (a sample through vault and vault/profile, controls, trace, integrity, cost), run by `cmd/lab -set vault` | conversation, crypto, crypto/secmem, e2e, lab/cputime, lab/metrics, mailbox, noise, vault, vault/profile, wire |
| lab/report | an empty package reserved for a report writer; today cmd/lab writes the reports | nothing yet |
| flownet | not a Go package: the learned correlator of block 1 in Python, its training, freeze and scores in a container without a network ([flownet/README.md](../../flownet/README.md)) | the files of `cmd/lab -set flow` in shared; no code of the system |
| web | planned: testbed dashboard ([#21](https://github.com/jimichi-org/jimichi/issues/21)); an empty package today | nothing yet |
| cmd/relay, cmd/client, cmd/lab | entry points and configuration; cmd/client -peer with the admin port, the rebuild of the circuit and, with -vault, the container | the packages above |
| cmd/jimichi | testbed CLI: certificate issuance, the card of a key that is thrown away at once, the hash of a card, creating and showing a client container (vault init, vault show) | pki, e2e, mailbox, crypto, crypto/suite, crypto/secmem, vault, vault/profile |

Rule: no package of the system knows about lab. The experiment harness depends on the system, not
the other way round, and a test of lab reads the imports of every .go file of every other package of
the module, tests included and whatever its build constraints (system, architecture, cgo, tags), and
fails on an import of lab or cmd/lab. The seams lab/scenario uses are the ones production takes as
well: a CryptoProvider and the noise.Static interface.

## Fuzzing of the input parsers

The parsers in the table have native Go fuzz targets next to them. The corpus starts from real
messages made under fixed keys, so a sealed message of the corpus opens in every fuzzing process,
and inputs worth keeping lie in testdata/fuzz of the package. The seeds and the corpus run as
ordinary tests in `make check`.

| Input | Package | What must hold besides no panic |
|---|---|---|
| cells, setup layers, frames of the innermost layer | wire | a layer opens only as it was sealed; what is sealed at one end comes out at the other; the header of a setup layer has one encoding; a refused setup leaves no key; the counter order and the setup cache agree with a model |
| handshake messages and frames of a link | link, noise | an authenticated message is accepted only as its author wrote it; a message is read whole before it is judged, a refusal sends nothing and leaves no key; cells come out in order up to the first foreign frame |
| cells of a stranger's link | relay | only genuine cells in turn are delivered and answered; a link that opens no circuit in its frames is closed; once the link is gone no circuit, no link and no key of either is left |
| cells from the next hop | relay, wire | only data cells with counters in a row go on, the first other one closes the circuit and its keys are destroyed; a genuine reply reaches the client unchanged, a changed one does not open |
| replies that reach the client | client | only a genuine reply opens, in turn and to a cell that was sent; every refusal has its class |
| public keys, KEM keys and ciphertexts, signatures | crypto/gost, crypto/c25519 | a key is taken exactly when the curve equation, the check for a small order and the range check of FIPS 203, computed apart, take it; nothing but the genuine signature verifies |
| certificates, descriptors, requests, rosters, mirrors, proofs, the anchor, node addresses | pki | an accepted encoding is the only one of its value; an address has one spelling, and a URL reads the same host and port in it; a changed bundle, one whose certificate the CA did not sign and one of another address do not pass; two consistent bundles of a node are no proof |
| answers of an info port | internal/fetch | a canonical document or an error after a bounded number of bytes, also from a node that never stops sending |
| mailbox requests and replies, end-to-end records, contact cards | mailbox, e2e | one encoding for each value; the store agrees with a model of its queues, bindings, limits and lifetimes; a refused record leaves the session as it was |
| container files and what they hold, the body of an init | vault, vault/profile, cmd/client | only the canonical form opens; a refusal leaves the volume its identity |
| messages between the processes of a measurement | lab/keymem, lab/nodeview (Linux) | an accepted frame, body or configuration is encoded back to the same bytes or the same value; statuses come in order with the fields they need; a packet of records adds exactly as many as it announces |
| heap dump and stderr of a measured process | lab/keymem, lab/perf | the counts agree with a plain search and do not depend on how the stream is cut; nothing of a stack is passed on |

The JSON lines between the processes of a performance measurement (lab/perf) have no target of their
own: the same binary writes them and encoding/json reads them.

scripts/fuzz.sh runs the targets of the platform one after another: FUZZTIME for each (30s by
default), FUZZWORKERS processes (3), the names of targets as arguments to run only those. CI gives
each target 5 s on every pull request and 5 min every night, in three parallel parts (FUZZ_PART); a
night goes on from the inputs the nights before it gathered. A long run on Linux, where the memory
is locked for real:

```
docker run --rm --ulimit memlock=-1:-1 -v "$PWD":/src -w /src \
  -e GOFLAGS=-buildvcs=false -e GOEXPERIMENT=runtimesecret -e FUZZTIME=30m \
  golang:1.27.5 bash scripts/fuzz.sh
```

A failing input is written to testdata/fuzz of its package and fails the ordinary tests from then
on. The logs of CI name the failed target and the kind of failure (an input, the build, a refused
memory lock), not the input: an input that breaks a node is a vulnerability and is not published
before its fix. A CI run does not keep the input itself: it is looked for with a local run of that
target, longer than the nightly one, and a random search may not find it.

## Client container

Status: the packages vault and vault/profile, the commands `jimichi vault init` and `jimichi
vault show` and the -peer client with a container (-vault, subsection "The -peer client with a
container") are implemented. The set that measures the property (EXPERIMENT, block 5) is
implemented, its series is recorded ([#214](https://github.com/jimichi-org/jimichi/issues/214)). The testbed
overlay with -vault and make vault-demo are implemented (section "Deployment").

The container is a client file of a constant size with one or two volumes, each under its own
password. A written volume holds the pin, that is the contact card, and nothing else. The file
holds no key material in any form, not even encrypted: the identity key and the fetch capability
F are derived from the volume key at every opening (CRYPTO, "Container"). Yet the file and a
volume password reproduce the identity key and F, so against seizure of the file together with
the password the strength is that of a key stored under a password. A volume holds no message
history ([#159](https://github.com/jimichi-org/jimichi/issues/159)).

### Format

```
file      = salt[32] | region 0 [4096] | region 1 [4096]                  exactly 8224 bytes
region    = r[32] | Seal(K_b, nonce 0, plaintext[4048], ad = th_b) [4048 + tag 16]
plaintext = u16be L | content[L] | zeroes                                  L from 0 to 4046
content   = u8 version = 1 | contact card[L-1]                             at most 339 bytes
```

| Offset | Bytes | Field |
|---|---|---|
| 0 | 32 | salt |
| 32 | 4096 | region 0 |
| 4128 | 4096 | region 1 |
| region + 0 | 32 | r |
| region + 32 | 4048 | ciphertext |
| region + 4080 | 16 | tag |
| plaintext + 0 | 2 | L |
| plaintext + 2 | L | content: version 1, then the canonical contact card |
| plaintext + 2 + L | 4046 - L | zeroes |

- The file carries no header, format version, suite, stretching cost or nonce. The size fixes the
  format: a file of another size is ErrNotVault, and another suite cannot be told from a wrong
  password.
- A region without a volume holds an empty volume: L = 0 under a key of 32 bytes from crypto/rand,
  sealed by the same code; the key is thrown away at once. The place of a volume is random:
  volume i goes to region b xor i, where b is a random bit.
- Every sealing takes a fresh r from crypto/rand, and the region key K_b is derived from the
  volume key and r, so every K_b serves one Seal and the zero nonce is safe. No nonce is stored,
  so regions are laid out the same way in both suites: the size and the look of the file do not
  give the suite away.
- vault keeps the content as opaque bytes, vault/profile knows its layout. A volume holds no own
  card: it is built from the derived public key, QueueID(F) and the mailbox address of the
  contact card.
- Another format (history, another stretching cost, another identity derivation) is another file
  size.

### Keys

```
W           = PasswordKey(password, NewContext(p, "vault/password", salt))
k_s         = DeriveKey(W, "vault/volume", NewContext(p, "vault/volume", salt, [s]), 32)   s = 0, 1
K_b         = DeriveKey(k_s, "vault/block", NewContext(p, "vault/block", [s], r), 32)
ctx_id      = NewContext(p, "vault/identity", salt, [s])
(priv, pub) = DerivePair(k_s, ctx_id)                                        identity key
F           = DeriveKey(k_s, "vault/fetch", ctx_id, 16)                      fetch capability
```

- One salt per file, shared by both volumes: Open stretches a password once, and the region
  number s separates the keys of the two regions.
- The region number and the salt enter the volume key, r enters the region key and the
  associated data: swapped regions, another salt or any changed byte of a region make the opening
  fail.
- The identity is derived from the volume key of the region that opened, and only after a
  successful opening; the volume key is released right after the pair and F are derived.
- The identity derivation belongs to file format v1: another derivation is a new format and
  another file size, otherwise earlier containers would give other identities when opened.
- Consequences: another password or a new container gives a new identity, a copy of the file
  keeps it. Changing the password changes the identity, and the pin on the peer's side is
  permanent, so a new introduction needs a new container on both sides.

### Operations

| Operation | What it does |
|---|---|
| `Prepare(p, volumes...)` | one or two volumes, each with a password and a Fill. Equal passwords: ErrSamePassword. A salt from crypto/rand and a random place of the volume. For every volume one PasswordKey, the volume key and at once the identity; Fill gets the identity and writes the content straight into a secmem buffer of MaxContent = 4046 bytes (more: ErrTooLarge; the tail past the length is zeroed). A Fill of a volume other than the first that returns 0: ErrEmpty. The volumes other than the first and the empty volume are sealed and opened back, and their keys and buffers are released. The Draft holds the salt, the sealed regions, the key of the first volume, its identity and its buffer; there is no file yet |
| `Draft.Identity()` | the identity of the first volume before the write: the own card is built from it |
| `Draft.Write(path, fill)` | fill (may be nil) edits the content of the first volume; a failed fill leaves the volume without content; L = 0: ErrEmpty, no file. A file at the path: ErrExists before any byte reaches the drive. Seal of the first volume with a fresh r, the single write (below), a reread: the same bytes, and the first region opens. A Write that linked no file (ErrExists, a write or link error) leaves the Draft fit for another attempt. From the first attempt that reached the drive the bytes of the file are fixed: every later attempt writes the same bytes, and a fill then has to give the same content, otherwise it is refused and the Draft stays as it was. Once the link succeeded, the key and the buffer of the first volume are released and the next Write gives ErrWritten; a failure after the link (removing the tmp name, the directory sync, the reread) is ErrWritten with its cause |
| `Draft.Close()` | releases whatever was not taken through Take |
| `Create(p, path, volumes...)` | Prepare and Write(path, nil) |
| `Open(p, path, password)` | a size other than 8224: ErrNotVault. The file is read whole, one PasswordKey, k_0 and k_1. Both regions are always tried, in one order, each attempt into its own secmem buffer. The identity is derived from the key of the region that opened. Open writes and removes nothing |
| `Volume.Content()`, `Volume.Identity()`, `Volume.Close()` | the content and the identity of the open volume; Close releases whatever was not taken through Take |
| `Identity` | Public: the public key; Agree and NoiseDH: an agreement with the private key, together with Public a noise.Static and a noise.DHStatic; Fetch: F, borrowed; Take: moves the keys to the caller, after which Agree and NoiseDH refuse. The private key sits under an RWMutex, as in noise.KeyPair |
| `Clean(path)` | removes `<path>.tmp`: the one a creation killed before its link left, or the one of a creation on the same path running at that moment, which then fails. Without a leftover it changes nothing, so a container opens from a read-only mount; a leftover that cannot be removed is an error |

- Each attempt has a buffer of its own because on c25519 the AVX2 path zeroes its output on a
  wrong tag: a failed attempt clears its own buffer and not the other one. Both regions are
  always tried, so the work does not depend on which region opens; only a successful opening
  goes on to derive the identity.

| Error | When |
|---|---|
| ErrNotVault | the file size is not 8224, or it is not a regular file |
| ErrNoVolume | no region opens: a wrong password, no such volume, another suite, a changed salt or a changed region; one error for all of these |
| ErrCorrupt | both regions open, a length of 0 or above 4046, a nonzero tail; at opening a refused scalar sampling (crypto.ErrNoScalar) or a zero F |
| ErrExists | a file already exists at the path, before the write or at the link; it is left untouched |
| ErrSamePassword | two volumes share a password |
| ErrTooLarge | Fill returned a length above MaxContent |
| ErrWritten | a Write after this Draft has linked the file; with a cause, a Write whose link succeeded and a later step failed: the file is at the path and the Draft is spent |
| ErrEmpty | a written volume without content |

- A password that breaks the provider's rules is crypto.ErrBadPassword. ErrNoScalar and a zero F
  (about 2^-128 or rarer each) make a creation fail without a file; nothing retries, the creation
  is run again. Other provider and secmem errors, a shortage of lockable memory included, are
  returned as they are, not as ErrCorrupt: a sound container does not look corrupt.
- Both regions open only under equal passwords, which Prepare rules out.

### The single write

- The file is written exactly once, at creation, when every volume has a contact card. The API
  has no write after creation, and Open only reads. So all states of the file after creation are
  the same byte for byte, and the number and the moment of writes do not depend on the number of
  volumes.
- The write: a leftover `<path>.tmp` is removed and an existing file is refused with ErrExists
  before anything is written; a new tmp is created with O_CREATE|O_EXCL and mode 0600, gets
  8224 bytes, fsync and close; then `os.Link(tmp, path)`: if a file appeared at the path
  meanwhile, ErrExists, and that file is left untouched; tmp is removed (a tmp already gone
  counts as removed), and on Linux the directory is synced.
- The first attempt that reaches the tmp fixes the bytes of the file in the Draft: the first
  volume is sealed once, and an attempt after a failed write or link writes the same 8224 bytes.
  So the blocks a failed attempt leaves on the drive hold the version the file holds, not
  another version of this container.
- A hard link never replaces a file, so no existing container is overwritten. One creation per
  path at a time is assumed: every run starts with Clean, which removes `<path>.tmp`, so a run
  that overlaps a creation on the same path makes that creation fail, and two overlapping
  creations can both fail.
- A `<path>.tmp` left by a creation killed before its link is another container with another
  salt, not a version of this one: the next start runs a new Prepare. Clean removes it at the
  next start; removal does not wipe the blocks on the drive (LIMITATIONS).
- The cost: changing the contact means a new container, a new identity and a new introduction,
  and the contact card of a second volume is needed already at creation.

### Client profile (vault/profile)

A volume holds `u8 version = 1 | canonical contact card`, at most 339 bytes.

| Function | What it does |
|---|---|
| `New(p, kem, mailbox, contact)` | a Fill for Prepare: builds the own card from the volume's identity (suite, the client's KEM, mailbox, QueueID(F), public key) and checks it by a parsing round trip. A contact, if given, is checked as PUT /contact checks it (subsection "The -peer client"): the same suite, KEM and mailbox, not the own key and not the own queue, and the key takes a trial agreement (the exchange e2e/check). Writes the version and the contact card; without a contact it writes nothing, which only the first volume may do before Write |
| `WithContact(p, own, contact)` | a Fill for Draft.Write once the identity was taken: checks the contact against the own card by public values, checks its key by a trial agreement with a one-time pair (the exchange e2e/check) and writes the version and the card |
| `Parse(p, volume)` | version 1 and L above 1; the card canonical and of the provider's suite; not the own key and not the own queue. Then the keys move into the profile (Take), and the own card is built with the contact's address and KEM. Every refusal of the content is ErrCard |
| `Profile.Fit(mailbox, kem)` | the address of the contact card equals -mailbox (ErrMailbox otherwise) and its KEM is the client's (ErrKEM otherwise) |
| `Profile.Identity(p)` | the end-to-end identity (e2e.Identity) over the profile's pair; the profile owns the key |
| `Profile.Close()` | releases the identity key and F |

- A zero queue (about 2^-128) is a profile error: New refuses and Prepare creates no file, and
  Parse answers ErrCard.
- The own card has the address of the contact card: the exit is pinned to the mailbox, so the
  volume stores no own address.

### Commands jimichi vault

| Command | stdin | Action |
|---|---|---|
| `jimichi vault init -suite S -e2e-kem K -mailbox ADDR -contact CARD [-contact CARD] FILE` | none | one volume per -contact, at most two; the formal checks of every card (canonical, the suite of -suite, the KEM of -e2e-kem, the address of -mailbox, two cards with neither the key nor the queue in common) and the refusal of an existing file come before any password is stretched, while the key of the contact and the match with the own card are checked after the identity is derived, before the write; the command generates the passwords itself (16 bytes from crypto/rand, base32 without padding, 128 bits) and, once Create succeeds, prints them on stdout one per line in the order of -contact, once; then `created` on stderr. `-contact -` reads the card from a line of stdin, so that it stays out of the process arguments: the cards come first, in the order of -contact, then the passwords of -stdin. The measures of -keymem and -harden are on before stdin is read, and the line of a card is held as a password is. A creation that fails after its link, or whose passwords did not all reach stdout (a full disk, a closed pipe), removes the file: an error leaves no file, and a password already printed opens nothing |
| `jimichi vault init ... -stdin FILE` | passwords, one per line | the user's own passwords; a warning on stderr that the claim about the second volume is not made for them |
| `jimichi vault show -suite S FILE` | the password | the own card derived from the password, its card_hash, the mailbox address and the contact's card_hash, as the lines `card=<suite>:<base64>`, `card_hash=`, `mailbox=`, `contact_card_hash=`; neither the region number nor the number of volumes |

- The password is read from stdin straight into a secmem buffer up to \n or the end of input, a
  final \r is dropped; the byte rules are those of PasswordKey (CRYPTO, "Interface").
- Every run calls Clean first. The stretching cost is always the production one.
- -keymem and -harden are those of enroll: if locked memory is asked for and does not work, the
  command takes no password. A Windows host needs `-keymem zero -harden=false`, and the command
  warns that the password, its stretch and the keys can be paged out to pagefile.sys and written
  to hiberfil.sys; the locked path works in WSL2.
- show reports errors on stderr in the classes of a volume opening: `vault: no volume opens with
  this password`; `vault: the volume is corrupt` (ErrCorrupt and a refused content);
  `vault: not opened: memory: ...` on a secmem error and `vault: not opened: io: ...` on any
  other. A file of another size gives `vault: not a container`.
- show with one password twice gives one card, a new container with the same password another.

### The property and its check

What is claimed and under which assumptions is written in CRYPTO ("Container") and THREAT_MODEL
("Client container"), the limits in LIMITATIONS. A distinguisher of one volume from two with
controls, a trace of the file states, integrity by sampling and the cost of a guess are
implemented by the set `cmd/lab -set vault` (EXPERIMENT, block 5), the series is recorded. Statistical batteries
such as NIST STS are no evidence: they can show that a file differs from random data, not that it
is indistinguishable from it.

## Deployment

- deploy/kind: kind cluster configurations, cluster.yaml for the testbed (a control plane and two
  workers) and ci.yaml for CI (a single node). The testbed's API server listens on 127.0.0.1:16443,
  below the dynamic port range 49152-65535: Windows reserves blocks of that range after a restart,
  and a control plane whose port falls in one does not start. kind fixes the host port when it
  creates a cluster, so a change of the port takes effect only on a new cluster.
- deploy/base: the jimichi namespace, five relays (relay-1 to relay-5), each a Deployment with
  its Service and with -exit mailbox, and two -peer clients, client-a and client-b, which list all
  five, keep their queues on the mailbox of relay-5 and draw chains of three that end on it.
  client-a sends a message every 2 s, client-b answers each (-respond). The mailbox counters of
  the other relays stay at zero, which scripts/e2e.sh checks. There are no volumes, the root
  filesystem is read-only, the user is 65532, the seccomp profile is deploy/seccomp/relay.json for the
  relays and client.json for the clients, and every capability is dropped. IPC_LOCK is not
  added: an added capability has no effect in a process whose uid is not 0, so a pod locks memory
  within its RLIMIT_MEMLOCK. The images have imagePullPolicy Never: a node runs only what
  scripts/e2e.sh loaded into it. Relays and clients resolve full names with ndots:1.
- deploy/kind sets networking.dnsSearch to the empty list: the nodes and their pods take no search
  domain from the host. kind reads it when it creates a cluster, so on an earlier cluster it takes
  effect after make down and make up.
- deploy/kind turns the ContainerCheckpoint gate off: a checkpoint is the memory of a container
  written to the disk of its node, and the kubelet takes them by default. kind reads the gate when it
  creates a cluster too, and scripts/e2e.sh neither removes the running testbed nor deploys
  anything until the configuration every running kubelet shows (configz) has it off, so an earlier
  cluster needs make down and make up.
- The images and the seccomp profiles are for linux/amd64: the testbed needs a Docker host of
  that architecture, elsewhere neither a relay nor a client under strict starts.
- deploy/seccomp/relay.json: the calls a node needs to start and to run, ENOSYS for the rest. client.json
  adds the three calls that create a container; both clients have it, the overlay with -vault too. They need
  no-new-privileges (allowPrivilegeEscalation: false), without it the container is not created.
  scripts/deploy.sh puts both on every kind node under /var/lib/kubelet/seccomp before the relays start,
  and without its profile a pod does not start. User namespaces (hostUsers: false) and AppArmor
  are not used: the first need kernel 6.3 or later, the second is not built into the WSL2 kernel.
- scripts/e2e.sh reads on the kind node how many bytes each relay has sent to a disk (write_bytes in
  /proc/PID/io) after the rollout and after the conversation: the count must not grow. It is not
  compared with zero: the runtime makes the mount points of the container in the same process before
  the relay runs. Then a control pod that keeps writing is read the same way, and its count has to
  grow. The same step checks the open descriptors and the threads: each has NoNewPrivs and one
  seccomp filter more than the control pod, which has the filter of its container alone. The same is read
  for both clients from their last introduction on, with their line of the sandbox.
- At the end scripts/e2e.sh reads in /proc of the kind node what the kernel holds each of the five relays
  and both clients to; the log of a process does not count:

| Measure | What has to hold |
|---|---|
| locked memory | VmLck above zero, and by smaps no page in memory (Rss) lies in a region without the lo flag, except the clock code of the kernel itself (vdso, vvar) and a droppable region (dp: the state of getrandom since Linux 6.11, which the kernel drops and never swaps). VmLck alone does not show it: it also counts reserved address space. Swap over all regions is zero: Rss does not count a page in swap |
| no dump | the files of the process in /proc belong to root while it runs as 65532: so the kernel shows a process that is not dumpable |
| no core file | Max core file size 0, soft and hard. For a core_pattern that is a program the kernel does not apply this limit, there the row above alone holds; the script prints core_pattern |
| privileges | in every thread NoNewPrivs 1, Seccomp 2 and all five capability sets empty |
| GOTRACEBACK | unset, none or single: other values print more stacks, and crash ends in a signal that dumps |

  The control pod, which has neither locking nor hardening, has to read as dumpable and unlocked,
  otherwise the reading counts as blind.
- scripts/e2e.sh also checks that every relay that carried at least 100 cells sent padding, at least
  three relays with relay-5 among them. The counter adds up both directions of a circuit, so this shows
  the clock on, not that each direction has one: the relay test TestPacedChainKeepsTheClockBothWays
  shows one frame per period, with cells and without, each way on every link between relays and from
  the entry to the client.
- The info port of each relay has to answer /healthz, /descriptor, /descriptors and /descriptors/peer
  and to give 404 for the admin and debug paths the script asks. That the node registers no other route
  there is checked by the cmd/relay test TestInfoMuxServesItsPathsAlone.
- The Dockerfile has no cache mounts: modules and compiled packages stay in the layers of the
  build, and `go mod verify` holds the modules to their checksums in the step that compiles them.
- Memory locking: a node by default and every pod of the manifests run with `-keymem all,lockall`
  (CRYPTO, "Memory") and need an unlimited RLIMIT_MEMLOCK. At its start the process sets the policy,
  disables dumps and locks its memory before the first key and the first port; under a finite limit it
  refuses with code 1. A pod spec has no field for this limit, a pod inherits it from containerd. The
  nodes of kind get the limit of Docker, 8 MiB on many Linux hosts, so scripts/e2e.sh lifts it for
  containerd on every node before it deploys and leaves a systemd drop-in with
  `LimitMEMLOCK=infinity`; a node without a limit is left as it is. Another cluster needs the same
  drop-in, Docker needs `--ulimit memlock=-1`. The start line of a relay says
  `lockall=on, secret=on`, and e2e checks it. scripts/swapcheck.sh checks the measure on one node in a cgroup short of memory, with a
  control without lockall.
- The relay and client images are built with GOEXPERIMENT=runtimesecret, the default of the
  Dockerfile, which make images, scripts/redeploy.sh and CI also name; the lab image is built with an
  empty value. Operations with keys run under secmem.Secret, and a build without the experiment
  refuses `-keymem all` with code 1. runtime.Version() of both is `go1.27.5-X:runtimesecret`; the
  version gates of the lab take both forms. The scripts build jimichi with the experiment too, for the same reason.
- Once every -sweep-every, 10 s by default, and right after an onion key is released a node collects
  garbage, which erases what operations with keys left on the heap (CRYPTO, "Memory"). The period
  follows the clock of the node and does not depend on the traffic, and 0 turns it off. The start line
  gives it as `sweep_every`. The length of a collection on GOST grows with the setups and handshakes since
  the last one. Its effect on the lag of frames is bounded for the p99 alone and without a CPU limit, and
  it does not follow that a collection cannot be seen ([LIMITATIONS](LIMITATIONS.md)).
- The clients use the Recreate strategy and the selector `{app: client, client: a|b}`; in
  deploy/base every pod is a new identity. A full deployment, protocol rollout, suite switch or
  rollback requires a complete stop barrier; per-Deployment Recreate does not replace it. make
  deploy, scripts/redeploy.sh and direct scripts/e2e.sh invocation share this path.
- Before workload mutation, preflight checks SUITE (only c25519 or gost), the local kind context,
  NAMESPACE=jimichi, healthy nodes and exclusive control of the stand. Host lab and observer
  processes attached to it are stopped separately. The entire namespace controller and pod
  inventory is checked: only the known client-a, client-b and relay-1 to relay-5 Deployments
  with expected labels and templates, their ReplicaSets and pods with ownership traced to those
  Deployment UIDs are allowed. Missing Deployments and their old ReplicaSets are allowed.
  Unexpected workloads, broken ownership, HPAs or external reconciliation stop the deployment;
  they are never deleted automatically. An app label or namespace membership alone is insufficient.
- The barrier first foreground-deletes only the verified client Deployments, with a 180 s wait,
  and checks deletion of every recorded client pod. It then does the same for only the five
  verified relay Deployments. Before a new process starts, all old pod UIDs and controllers able
  to recreate them must be gone, and the namespace pod set must be empty. Deletion is graceful,
  without force, ignored errors or continuation after timeout. An unhealthy node prevents treating
  pod deletion as process-stop evidence. A confirmed namespace NotFound means an empty stand;
  any other API error aborts deployment.
- After the barrier, the namespace is created if absent, selected images are loaded, public
  configuration is replaced, relays start and all receive certificates under a fresh CA, then
  clients start and are introduced again. Optional lab and observer workloads stay stopped
  until deliberately restarted from the same revision. Rollback selects the previous binaries,
  images, helpers and observers, then repeats the same barrier and fresh enrollment; a rolling
  restart is not rollback evidence.
- ConfigMap jimichi-config holds the public fields suite and link_kem. All five relays and both
  clients take JIMICHI_SUITE and JIMICHI_LINK_KEM from it and explicit `-suite $(JIMICHI_SUITE)` and
  `-link-kem $(JIMICHI_LINK_KEM)` arguments. The suite also selects enrollment and helpers; without
  the ConfigMap or either of its keys no pod silently starts with a default. Relay suite selection
  is checked before enrollment. Deployment evidence ties the ConfigMap values, arguments and
  environment of all seven current pods, relay startup lines with the suite and the link KEM that
  follows from the two, fresh anchor and verified descriptors to a successful three-hop
  conversation.
- The variable LINK_KEM sets the KEM of the links of the stand: suite (the default: ML-KEM-1024 on
  c25519, no KEM on GOST), mlkem1024 (refused on GOST before the barrier) or none. `LINK_KEM=none
  make redeploy` brings up c25519 over the classical link, `make redeploy` returns to the hybrid
  one. The change goes through the same barrier and concerns the whole network at once; the WARNING
  of nodes and clients about `-link-kem none` is expected then. `make enroll` and `make vault-demo`
  run with the same SUITE and LINK_KEM: they hold them to the ConfigMap.
- LINK_KEM concerns the links alone. The manifests do not set -e2e-kem, so the two clients take the
  end-to-end KEM of the suite.
- Network profiles (EXPERIMENT, "Network profiles") in kind: `NET_PROFILE=wan30 make netem` or
  `NET_PROFILE=wan100 bash scripts/e2e.sh`. scripts/netem.sh kind finds the host side veth of every
  running relay and client pod (the route to the pod's address in the node's netns, the address
  inside the node's podCIDR, a node labelled with its own kind cluster) and puts prio and netem on
  it with a filter on port 9000 in both directions; kubelet probes, DNS and port-forward are not
  delayed. tc runs in a one-off `jimichi/netem:dev` container with NET_ADMIN alone,
  no-new-privileges and a read-only root, in the netns of the kind node; nothing changes on the host
  or in the pods, the manifests of deploy/ stay the same and get no NET_ADMIN. A new pod gets a new veth without netem, so e2e.sh applies the profile after
  every rollout and counts a round trip only if it began after that by the node's clock. The window
  of a conversation under a network: W·rate > (2h-1)·period + 2h(d+j) + Ld, with Ld = 3(2(d+j) +
  200 ms) under loss; at W = 16, rate 200 ms, h = 3 and period 190 ms under wan100 3.2 s against
  2.99 s, a small margin. Without NET_PROFILE and under lan e2e.sh does not call netem.sh.
- Profiles in lab: scripts/netem.sh lab-up starts the holder `jimichi-netns` (`--network none`,
  NET_ADMIN alone, no-new-privileges, a read-only root) and puts prio and netem on lo in its netns;
  lab runs in that netns through `--network container:jimichi-netns` with no capabilities.
  Containers with NET_ADMIN start with `--pull never`: only the image built from the testbed
  Dockerfile. The CI jobs netem-lab and cluster-netem load the sch_netem module into the runner
  kernel (`modprobe`) before the probe; on the local testbed the module is built into the kernel.
- scripts/introduce.sh introduces the clients: with RESTART=yes (the default) it restarts both,
  reads from the log of the current container of each exactly one card_hash= line, waits for the
  admin listening line, takes the cards from GET /card through port-forwards to the local ports
  19401 and 19402, checks the hash of each (`jimichi card-hash`, the card on stdin) against the
  log line of the same container, delivers each with PUT /contact to the other client, waits 10 s for the contact pinned
  lines and checks that neither container restarted meanwhile. Any failure starts the attempt over
  with a restart, and after three it exits 1. A restart of either client is a new identity, so
  enroll, deploy, start and e2e.sh run the introduction themselves.
- deploy/vault, the testbed overlay: the same client-a and client-b as deploy/base, with `-vault
  /vault/peer.vault`. The volume /vault lives on the PVCs vault-client-a and vault-client-b
  (ReadWriteOnce, 1Mi, the default storage class, local-path in kind), the pods have fsGroup 65532
  and a memory limit of 256Mi for the stretch of a password (Argon2id with 64 MiB in the c25519
  suite); everything else is byte for byte as in deploy/base, which a test checks. No relay has a
  volume in any manifest. The container file lies in the directory of the PV on the worker node of
  the pod, inside the /var volume of the kind node (with Docker Desktop, the disk of its WSL2 VM);
  the kubelet keeps the client logs there too, and they hold only lines of the kinds in the
  subsection "The -peer client with a container". No key and no password is on the disk of the
  node. Deleting the PVC removes the file without overwriting it: its ciphertext may stay in free
  blocks of the node disk.
- make vault-demo (scripts/vault.sh) shows the container on the development testbed and is not
  part of CI. The script checks the context and the suite, removes the clients and the PVCs of an
  earlier run, applies deploy/vault and checks that both clients start locked: GET /card and GET
  /status answer 503 until a volume is open. Then an init of two volumes at client-a and of one at
  client-b, the introduction through PUT /contact and a round trip of the conversation. A restart
  of client-a with the password of the real volume gives the same card and the conversation
  without a new introduction, and client-b does not restart meanwhile. A restart with the password
  of the cover volume gives another identity, which stays silent and leaves client-b alone. The
  file stays the same byte for byte, the log names no identity and shows the same kinds of line
  with either volume. A wrong password is answered with 403 after one stretch, and the script
  prints that time. At the end the script returns to deploy/base and introduces the clients again.
  The demonstration does not show a plausible cover: the contact of the cover volume is the card of
  a key nobody holds, and such a volume gives itself away by its silence (THREAT_MODEL).
- The passwords of the demonstration are 24 random bytes in base64 in shell variables. They reach
  no file, process argument, environment or here-string, go to curl only on its standard input,
  and the script does not run with xtrace or allexport. curl runs with `-q --noproxy '*'`: it reads
  no ~/.curlrc and no proxy variable, and the body goes straight to the loopback port of the
  forward. The memory of bash, curl and kubectl on the host is not locked and may go to
  pagefile.sys and hiberfil.sys (to swap on Linux); the passwords are new on every run and open
  only the volumes of that run, whose identities are used nowhere else. A failure or an interrupt
  returns to deploy/base by itself. Exit codes: 0 success, 1 a check failed, 130 or 143 an
  interrupt, and in these three cases deploy/base is back; 2 a precondition failed and the testbed
  is untouched; 3 deploy/base could not be restored. make redeploy does not remove the PVCs of the
  overlay; make vault-demo removes them at its start and at its end.
- The manifests hold no Secret at all: node keys are created in process memory and a node stores
  them nowhere else, in no Secret, volume or file. Under lockall no page of a node or a client is
  written to swap. The public anchor is in ConfigMap
  jimichi-ca and suite selection in ConfigMap jimichi-config; neither holds secrets.
- The CA runs outside the cluster: `jimichi enroll` (cmd/jimichi) through scripts/enroll.sh on the
  operator's machine or the CI runner.
- Nodes are deployed with the Recreate strategy, so each Deployment has exactly one live pod and
  issuance finds exactly that one. The -name and -advertise flags set the name and address in the
  certificate, and the address is the one the client knows.
- The relays run with -onion-rotate 1h and -descriptor-ttl 20m: the grace period is 22 min, so
  a node holds a single onion key for the other 38 minutes of every hour.
- deploy/base/network.yaml: a network policy lets the cell port of every relay take connections
  from the pods of clients and of relays only; the info port stays open to the namespace, and
  the port-forward that issuance and the counters use does not pass through it. The policy binds
  only where the cluster's network plugin enforces network policies: scripts/e2e.sh probes it
  from a pod that is neither a client nor a relay, fails without it in CI and only warns on a
  development host whose plugin does not enforce it, such as kindnet under WSL2. The pod of this
  probe, the client with a foreign anchor and the control pod of the write count run outside a
  Deployment; scripts/e2e.sh deletes them however it ends short of SIGKILL.
- The scripts (enroll, e2e, stats, redeploy) take the relays from the deployments labelled
  app=relay, so the manifest alone sets how many there are. The hop label only tells the relays
  apart: any relay takes any place in a chain, and the clients of the testbed pin their exit to
  relay-5.
- Each relay Service exposes the cell port 9000 and the info port 9100. A client uses both ports
  of its entry only; nodes use the info port of every roster node for the peer descriptors and
  the cell port of the next node of a circuit.
- CI runs scripts/e2e.sh in full on c25519 and then on GOST in the same cluster. Separate mandatory delivery evidence checks c25519,
  GOST and c25519 restoration in sequence, each with the complete barrier and a fresh CA.
  artifacts records the revision, images, suite assertions, barrier completion and full E2E
  result. Restoration is attempted after GOST failure too and does not mask that failure. This
  proves deployment and conversation for the named suite; it is no new measurement and does not
  replace negative, vector, memory or rollback tests. Historical numbers retain their original
  revision scope.
