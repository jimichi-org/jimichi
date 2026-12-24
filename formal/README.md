# Formal models

English | [Русский](README.ru.md)

Symbolic models in ProVerif 2.05 of two parts of the protocol: the one-cell circuit setup with
its replay cache and onion key epochs, and the classical end-to-end KK handshake with the hash ratchet and
the offline deniability claim. They check the design as docs/en/CRYPTO.md and
docs/en/ARCHITECTURE.md describe it. The Go code is not extracted: a model follows wire, relay,
noise and e2e by hand and changes before them.

Two changes of the code went in before their models, as exceptions to that rule:

- The handshake is the classical KK, which the code runs on GOST and on c25519 with `-e2e-kem none`. The
  hybrid KKhfs with ML-KEM-1024 in five tagged records, the default on c25519, has no model.
- The records are those of the earlier key schedule, a hash chain per direction (ck_n+1 from ck_n), while
  the code derives the record keys from a key tree (CRYPTO, "Hash ratchet").

So the results are about the classical handshake and the chain. The tokens, the prologue, Split and the
confirmation are those of the classical handshake in the code, except for the version byte of the
prologue, which is left out.

| File | What it holds |
|---|---|
| primitives.pvl | the CryptoProvider operations: DH with its one equation, public keys as bytes with an encoding, Agree, DeriveKey, AEAD, signatures |
| setup.pv | circuit setup, the setup cache per onion key, epochs and release of onion keys |
| kk.pvl | the key schedule of KK and of the ratchet, shared by kk.pv and deny.pv |
| kk.pv | the KK handshake and two records in each direction |
| deny.pv | offline deniability as an equivalence of the real and the forged transcript |
| run.sh | every model with all protections and once without each protection, compared with the expected results |
| Dockerfile | ProVerif 2.05 from source, checked by SHA-256 |

## Run

```sh
make formal                                    # docker build, then every run
docker run --rm jimichi/formal:dev setup deny  # only these models
```

ProVerif is only installed in the image. There are 18 runs, and the longest, kk with
with_confirmation taken out, sets the time of the set; JOBS sets how many go at once, by default
one per core, and RUN_TIMEOUT stops a run that gives no result, 60 minutes by default. CI runs the
same image on every pull request that changes formal/.

## Attacker

- Controls the network: reads, drops, replays and composes messages; runs any number of sessions.
- Primitives are perfect: Agree and DeriveKey are free functions of the secret and the whole
  context, an AEAD neither leaks nor opens under another key, nonce or associated data.
- DH has one equation, `dh(dh(base, x), y) = dh(dh(base, y), x)`. A public key is `bytes(point,
  encoding)`: X25519 takes several encodings of one point, and the transcript holds the bytes.
- Protections are switches `letfun with_... = true.` in the models. run.sh turns each one off in
  a run of its own; a protection whose removal breaks no query would be one the model does not need.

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

## What the models do not show

- Anything computational: the models assume perfect primitives and do not separate c25519 from
  GOST. The GOST profile (UKM, MixKey with the secret in the seed) has no proof (CRYPTO).
- The hybrid end-to-end handshake: the KEM, the tags and the assembly of its parts, the secrecy of a
  recorded conversation once the curve is broken.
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
- The key tree of the records: that the nodes a side keeps give no key of an earlier number is held by
  the tests of e2e, not by a model.
- In KK: two records per direction, each read once per session, no gaps in the numbers, no
  stale sessions, epochs, restarts, dummy records, the ask bit or the mailbox. The payload
  ciphertexts are left out of h, and the hash of the transcript is a constructor the attacker can
  take apart, so the model binds less than the code.
- Deniability: online deniability, metadata, a transcript witnessed by a mailbox or an observer of
  the sender's link, a sender's device compromised before the session (CRYPTO, "Deniability").
