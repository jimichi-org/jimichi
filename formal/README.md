# Formal models

English | [Русский](README.ru.md)

Symbolic models in ProVerif 2.05 of four parts of the protocol: the one-cell circuit setup with
its replay cache and onion key epochs, the classical end-to-end KK handshake with the offline
deniability claim, the hybrid end-to-end KKhfs handshake with ML-KEM-1024, and the key tree of the
records. They check the design as docs/en/CRYPTO.md, docs/en/PROTOCOL.md and docs/en/ARCHITECTURE.md
describe it. The Go code is not extracted: a model follows wire, relay, noise and e2e by hand and
changes before them.

One change of the code went in before its model and is still an exception to that rule: kk.pv and
deny.pv take the records from the earlier key schedule, a hash chain per direction (ck_n+1 from ck_n),
while the code derives the record keys from a key tree (CRYPTO, "Hash ratchet"). The tree has a model
of its own, tree.pv; kkhfs.pv stops at its root and derives the one record it needs from i2r by one
function.

The tokens, the prologue, Split and the confirmation of kk.pv are those of the classical handshake in
the code, except for the version byte of the prologue, which is left out; kkhfs.pv follows the
production profile of noise (PROTOCOL, "Hybrid handshake"), except for the constants of the prologue
and the name, which are left out.

| File | What it holds |
|---|---|
| primitives.pvl | the CryptoProvider operations: DH with its one equation, public keys as bytes with an encoding, Agree, DeriveKey, AEAD, signatures |
| setup.pv | circuit setup, the setup cache per onion key, epochs and release of onion keys |
| kk.pvl | the key schedule of KK and of the ratchet, shared by kk.pv and deny.pv |
| kk.pv | the KK handshake and two records in each direction |
| deny.pv | offline deniability as an equivalence of the real and the forged transcript |
| kkhfs.pv | the hybrid KKhfs handshake with an abstract KEM and the record that confirms the responder |
| tree.pv | the key tree of one direction at depth 3 and what a disclosed key or state opens |
| run.sh | every model with all protections and once without each protection, compared with the expected results, with the time of each run |
| Dockerfile | ProVerif 2.05 from source, checked by SHA-256 |

## Run

```sh
make formal                                    # docker build, then every run
docker run --rm jimichi/formal:dev setup deny  # only these models
```

ProVerif is only installed in the image. There are 34 runs, and the longest, kk with
with_confirmation taken out, sets the time of the set (see "Times"); JOBS sets how many go at once, by
default one per core, and RUN_TIMEOUT stops a run that gives no result, 60 minutes by default. CI runs
the same image on every pull request that changes formal/.

## Attacker

- Controls the network: reads, drops, replays and composes messages; runs any number of sessions.
- Primitives are perfect: Agree and DeriveKey are free functions of the secret and the whole
  context, an AEAD neither leaks nor opens under another key, nonce or associated data.
- DH has one equation, `dh(dh(base, x), y) = dh(dh(base, y), x)`. A public key is `bytes(point,
  encoding)`: X25519 takes several encodings of one point, and the transcript holds the bytes.
- An abstract KEM, IND-CCA: K and ct are functions of ek and the coins, so K depends on ek, and only
  the decapsulation key gives K from ct (kkhfs.pv).
- Protections are switches `letfun with_... = true.` in the models. run.sh turns each one off in
  a run of its own; a protection whose removal breaks no query would be one the model does not need.
  In kkhfs.pv the assumptions are switches as well, with_dh and with_kem, and a protection that the
  KEM or DH can stand in for is also taken out with the other one given.

## setup.pv

A CA certifies the identity key of each node, a node signs a descriptor for each onion key with
its epoch, the client builds a layer for an index and an inner part the attacker chooses. With
the layers of all hops in its hands the attacker composes every nested cell, so a property of
one layer holds for the setup cell on the wire. A node opens a layer under each onion key it
holds; the tag `setup/replay` goes into the cache of that key, and `SetupCache.Add` under its
mutex is a restriction: one cache takes one tag once. An onion key may be taken while the node
holds it. Phase 1 is after the grace period: the onion keys are released, and the attacker gets
the identity key of every node.

| Query | Statement | Result |
|---|---|---|
| layer-secrecy | the cell key of a layer an honest client built stays secret, after the release of the key and with every identity key taken, unless the node is the attacker's or its onion key was taken while held | true |
| binding | a node that accepts a layer has the cell key, identity, onion key, index, link and ephemeral key the client built it for, unless the onion key was taken | true |
| no-key-twice | no two accepted setups share a cell key, of whatever client, the attacker included | true |
| reach-exit | must be false: a setup of an honest client reaches the third hop | false |
| reach-two | must be false: one onion key accepts more than one setup | false |

| Protection taken out | In the code | Breaks |
|---|---|---|
| with_cache | relay: every tag goes into SetupCache | no-key-twice: a copy of a setup recreates the hop key with counters from zero |
| with_cache_kept_with_key | the cache lives exactly as long as its onion key | no-key-twice: a cache forgotten while the key still opens setups |
| with_identity_in_transcript | part 6 of the setup transcript, with node authentication | binding: a node of the attacker names the onion key of an honest node in its own descriptor, and the honest node opens the layer built for it |
| with_key_release | the onion key is released at the end of the grace period | layer-secrecy: no forward secrecy of the layers |

## kk.pv

Each identity has a card (queue, static key) and plays initiator and responder in any number of
sessions with any card the attacker gives it. The four tokens es, ss, ee, se and MixKey are one
chaining key per message, a function of every agreement so far and of the hash h. The responder
remembers every kk1 it accepted from a peer in a ring and seals records only after the first record
of the initiator opens. A static key may be taken at any moment of phase 0. In phase 1, after the
sessions, the attacker gets every static key, and the chains past the last record are public from
the start.

| Query | Statement | Result |
|---|---|---|
| message-secrecy | a record for an honest peer stays secret, also after every static key is taken, unless the key of that peer was taken during the sessions | true |
| responder-authentic | an initiator that finishes the handshake has a responder with the same cards, session id and keys, one for one, unless the responder's key was taken | true |
| initiator-authentic | a confirmed responder has an initiator with the same cards, session id and keys, one for one, unless the initiator's key was taken | true |
| record-authentic | a record that opens was sealed in the same session, direction, number and text, unless the peer's key was taken | true |
| responder-live | the responder seals only in a session an initiator holds, unless the initiator's key was taken | true |
| first-flight-fresh | an accepted kk1 was sent by the initiator, and is accepted once while it is in the ring, unless one of the two keys was taken | true |
| first-flight-kci | must be false: the responder's key alone forges kk1 (authentication level 1 of KK, CRYPTO) | false |
| reach-confirmed | must be false: two honest parties finish the exchange | false |

| Protection taken out | In the code | Breaks |
|---|---|---|
| with_es | token es | message-secrecy, responder-authentic, record-authentic: with the initiator's key the attacker plays the responder |
| with_ss | token ss | first-flight-fresh: anyone makes a kk1 |
| with_ee | token ee | message-secrecy: no forward secrecy once the static keys are taken |
| with_se | token se | message-secrecy, initiator-authentic, record-authentic, responder-live: with the responder's key the attacker plays the initiator |
| with_cards_in_prologue | both cards in the prologue | responder-authentic, initiator-authentic, first-flight-fresh: the queue of a card is swapped unnoticed |
| with_confirmation | the responder waits for the first record of the initiator | message-secrecy, responder-live: the responder seals into a session opened by a kk1 forged with its own key, and the records open once the initiator's key is taken later (confidentiality level 4 of a responder payload in Noise) |
| with_directions | Split keys and the direction byte of each step | record-authentic: a record reflected to its sender opens |
| with_ratchet | ck_n+1 from ck_n by DeriveKey, in the earlier schedule; now the erased nodes of the key tree | message-secrecy, initiator-authentic, record-authentic, responder-live: a later chain gives the keys of earlier records |
| with_ring | the ring of the kk1 seen, the last 64 in the code | first-flight-fresh: a replayed kk1 is accepted twice |

## deny.pv

Diff-equivalence of two processes. Left: a real session of two parties. Right: the forgery of
lab/scenario, made by the receiver alone: it picks both ephemeral keys and answers each agreement of
the sender's static key by an agreement of its own key, static or ephemeral, with the sender's
public half (CRYPTO, "Deniability", step 3). The forged agreements come from forgeI and forgeR,
whose arguments are the receiver's static scalar, both ephemeral scalars and public points, so no
scalar of the sender can enter them. Step 1 is the structure of the model, not a result: the letfun
session builds the transcript from public values, the plaintexts and the four agreements with the
key schedule of kk.pvl, and not from the processes of kk.pv. The judge gets both cards, both static
keys and the receiver's ephemeral key, chooses the two plaintexts and sees kk1, kk2 and two records
in each direction. Both roles of the sender run, each in any number of sessions.

| Run | Result |
|---|---|
| all protections | equivalence holds: the judge does not tell the forgery from the real session |
| with_unsigned taken out: the sender signs the session id with a key the judge can check | cannot be proved, with a trace: a test of the judge holds on one side only |
| with_receiver_key taken out: the forger uses a fresh key instead of the receiver's, the negative control of lab/scenario | cannot be proved, with a trace: a test of the judge holds on one side only |

The equivalence is symbolic: every value of the forged transcript is, as a term, the value of the
real one. That two such transcripts also have one distribution rests on CRYPTO, step 4: fixed
nonces, zero handshake payloads, the same GenerateEphemeral and no other random value.

## kkhfs.pv

Each identity has a card (queue, static key) and plays initiator and responder in any number of
sessions with any card the attacker gives it. The tokens and MixKey of the production profile are one
chaining key per message, a function of every secret so far and not of h, as in the code; the payload
of each message is the tag under the last key, with h as its associated data. ek and ct go in the
clear: the code seals them under the keys from es and ee so that a record has no structure, and a model
without that seal gives the adversary more; h holds them in place of their ciphertexts. The responder
takes an ek only if it is the public key of some decapsulation key, the modulus check of FIPS 203,
7.2. The initiator sends the first data record, and the responder is confirmed when it opens. A static
key may be taken at any moment of phase 0; in phase 1, after the sessions, the attacker gets every
static key.

Two assumptions are switches: with with_dh taken out every scalar, static and ephemeral, is public at
once, so the adversary has every agreement; with with_kem taken out every decapsulation key is public.

| Query | Statement | Result |
|---|---|---|
| session-key-secrecy | the keys of Split of an established initiator and of a confirmed responder stay secret, also after every static key is taken, unless the key of the peer was taken during the sessions: only the peer of the card can hold them | true |
| first-flight-origin | an accepted kk1 was sent by the initiator with these cards and E_I, unless one of the two keys was taken | true |
| hybrid-i2r, hybrid-r2i | the keys i2r and r2i of a session whose honest initiator and honest responder hold the same cards and SID stay secret, whatever static key is taken when | true |
| reach-confirmed | must be false: two honest parties finish the exchange | false |
| reach-matched | must be false: an honest initiator and an honest responder hold the same cards and SID, so the hybrid queries are not empty | false |

The hybrid claim, each primitive with the other one given to the adversary:

| Run | session-key-secrecy | first-flight-origin | hybrid-i2r, hybrid-r2i | Reading |
|---|---|---|---|---|
| all | true | true | true | |
| with_dh taken out | false | false | true | ML-KEM alone keeps the keys of a session the two sides agree on, a recorded one included; nothing is authenticated |
| with_kem taken out | true | true | true | X25519 alone: secrecy, forward secrecy and the origin of kk1 as in the classical KK |
| with_dh and with_kem taken out | false | false | false | the control: with both given nothing is left |
| with_dh and with_ekem1 taken out | false | false | false | ML-KEM protects only through MixKey(K) |

| Protection taken out | In the code | Breaks |
|---|---|---|
| with_es | token es | session-key-secrecy: with the initiator's key the attacker plays the responder |
| with_ss | token ss | first-flight-origin: anyone makes a kk1 |
| with_se | token se | session-key-secrecy: with the responder's key the attacker plays the initiator, and the responder is confirmed with keys the attacker holds |
| with_ee | token ee | nothing while ML-KEM holds: K is ephemeral and gives forward secrecy as well. With with_kem taken out too: session-key-secrecy, hybrid-i2r, hybrid-r2i, no forward secrecy once the static keys are taken |
| with_ekem1 | MixKey(K) after ekem1 | nothing while X25519 holds. With with_dh taken out too: every query, in the table above |
| with_cards_in_prologue | both cards in the prologue | first-flight-origin: the queue of a card is swapped unnoticed |
| with_confirmation | the responder waits for the first record of the initiator | session-key-secrecy: the responder holds keys of a session opened by a kk1 forged with its own key, and they open once the initiator's key is taken later |

## tree.pv

One direction at depth 3 instead of 32: leaves 0 to 7 and records 0 to 6, the last number being
2^3 - 2 as 2^32 - 2 is in the code. The root is a fresh key and stands for a key of Split; the nodes and
the record keys are derived as in PROTOCOL, "Key tree", with the SID in every context. The sender seals
the seven records, and a receiver opens a record of each number under its key. In each session the
attacker may take any record key, any leaf and the state after any record: the nodes held after record
j, one of level l for each bit l set in 2^3 - (j + 1), as the code keeps them in its slots. The event
Reaches(n) is what the documents say a disclosure gives: a record key or a leaf gives its own record,
the state after record j every later one (CRYPTO, "Hash ratchet").

| Query | Statement | Result |
|---|---|---|
| tree-secrecy | a record is lost only by a disclosure that reaches it: its own record key or leaf, or the state after an earlier record | true |
| tree-authentic | a record that opens under the key of number n was sealed as number n, unless a disclosure reaches n | true |
| reach-last | must be false: the state after record 0 opens the last record, 6, with every other disclosure that reaches 6 excluded | false |
| reach-open | must be false: the receiver opens the last record | false |

So a disclosed record key or leaf opens its own record and no other, a disclosed state opens no record
up to its own number and every record after it, to the last.

| Protection taken out | In the code | Breaks |
|---|---|---|
| with_erasure | the nodes of the path are released once their children are derived, the old buffer on success | tree-secrecy, tree-authentic: the root kept in the state gives every earlier record |
| with_two_children | the purposes e2e/tree/left and e2e/tree/right | tree-secrecy, tree-authentic: the two children of a node are one key, so the leaf kept after record 0 is the leaf of record 0 |

## Times

The time of each run with JOBS=4 on four cores (`docker run --cpus 4`), the size of the CI runner, on
the host the set was checked on; four runs go at once, so a run is slower than alone. CI took 19 min
43 s for the first 18 runs, before kkhfs.pv and tree.pv. Results are those of run.sh, in the order of the
queries: T true, F false, ? cannot be proved, with a trace.

| Model | Taken out | Results | Time |
|---|---|---|---|
| setup | none | TTTFF | under 1 s |
| setup | with_cache | TTFFF | under 1 s |
| setup | with_cache_kept_with_key | TTFFF | under 1 s |
| setup | with_identity_in_transcript | TFTFF | under 1 s |
| setup | with_key_release | FTTFF | 1 s |
| kk | none | TTTTTTFF | 5 min 37 s |
| kk | with_es | FFTFTTFF | 1 min 40 s |
| kk | with_ss | TTTTTFFF | 1 min 13 s |
| kk | with_ee | FTTTTTFF | 2 min 10 s |
| kk | with_se | FTFFFTFF | 1 min 22 s |
| kk | with_cards_in_prologue | TFFTTFFF | 3 min 34 s |
| kk | with_confirmation | FTTTFTFF | 16 min 35 s |
| kk | with_directions | TTTFTTFF | 7 min 4 s |
| kk | with_ratchet | FTFFFTFF | 4 min 14 s |
| kk | with_ring | TTTTTFFF | 6 min 17 s |
| deny | none | T | 2 min 5 s |
| deny | with_unsigned | ? | 1 min 36 s |
| deny | with_receiver_key | ? | 1 min 54 s |
| kkhfs | none | TTTTFF | 55 s |
| kkhfs | with_dh | FFTTFF | 47 s |
| kkhfs | with_kem | TTTTFF | 53 s |
| kkhfs | with_dh, with_kem | FFFFFF | 50 s |
| kkhfs | with_dh, with_ekem1 | FFFFFF | 50 s |
| kkhfs | with_es | FTTTFF | 6 s |
| kkhfs | with_ss | TFTTFF | 4 s |
| kkhfs | with_se | FTTTFF | 10 s |
| kkhfs | with_ee | TTTTFF | 10 s |
| kkhfs | with_ekem1 | TTTTFF | 1 min 8 s |
| kkhfs | with_kem, with_ee | FTFFFF | 12 s |
| kkhfs | with_cards_in_prologue | TFTTFF | 51 s |
| kkhfs | with_confirmation | FTTTFF | 1 min 2 s |
| tree | none | TTFF | 1 s |
| tree | with_erasure | FFFF | under 1 s |
| tree | with_two_children | FFFF | under 1 s |

The whole set took 18 min 48 s; the longest run, kk with with_confirmation taken out, 16 min 35 s of it.

## What the models do not show

- Anything computational: the models assume perfect primitives and do not separate c25519 from
  GOST. The GOST profile (UKM, MixKey with the secret in the seed) has no proof (CRYPTO).
- Of the hybrid end-to-end handshake: the five parts, their tags and fk, the assembly; one attempt per
  seed; the ring of kk1, so first-flight-origin is not injective; implicit rejection of ML-KEM, where a ct
  that does not decapsulate stops the initiator as the tag would; the order of e1 after es, a condition
  of records without structure. The agreement of the two sides (responder-authentic and
  initiator-authentic of kk.pv) is not in the set: with ek and ct in the transcript ProVerif did not
  finish such a query in 8 to 15 minutes and grew past 3 GB of memory, also with that query alone,
  without injectivity and with the KEM given to the adversary. In the model the hybrid has the implicit authentication of
  session-key-secrecy and the origin of kk1. ek and ct stand in h in place of their ciphertexts, the
  payload ciphertexts are left out of h and of the SID, and the constructors of h are data the attacker
  can take apart, so the model binds less than the code.
- The link layer and its hybrid handshake, data cells, counter offsets, the size and format of the
  cell.
- A full cache: the model holds only that a cache takes one tag once, not the refusal of new setups
  or its denial of service. Neither the time of a setup nor the order of the keys tried.
- The copies of the onion key the libraries leave on the heap (LIMITATIONS): a released key is
  taken as erased. Small-order points: only other encodings of one point; the provider rejects
  such points, and the model has no group of them.
- The ring of kk1 holds every kk1 of a pair of cards for ever; the code holds the last 64 in the
  memory of the process. A kk1 older than the last 64, or any kk1 after a restart, is accepted
  again, and resets only a session that is absent, unconfirmed or stale (CRYPTO, "KK handshake").
- In the key tree: the depth of 32, the direction byte and two directions, the slots of the buffer
  themselves (the model lists the held nodes by hand), copies, late records and the bitmap, the
  discarded seal, a forged number; GGM as a PRF is assumed, not shown.
- In KK: two records per direction, each read once per session, no gaps in the numbers, no
  stale sessions, epochs, restarts, dummy records, the ask bit or the mailbox. The payload
  ciphertexts are left out of h, and the hash of the transcript is a constructor the attacker can
  take apart, so the model binds less than the code.
- Deniability: online deniability, metadata, a transcript witnessed by a mailbox or an observer of
  the sender's link, a sender's device compromised before the session (CRYPTO, "Deniability").
