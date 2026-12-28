# Glossary

English | [Русский](../ru/GLOSSARY.md)

| Term | Meaning |
|---|---|
| Cell | the unit of transmission, constant 512 bytes |
| Layer | one level of encryption, stripped by one node of the chain |
| Hop | a step between neighbouring nodes of the chain |
| Circuit | the nodes a message travels through, three by default, drawn by the client from its node list; also called the chain |
| Node list | the static list of nodes a client draws its chains from; before a chain is built every listed node whose bundle the entry serves is verified; for a random chain the entry may leave out at most -missing nodes (one by default, never more than the list holds beyond -hops), and those are not used |
| Entry, middle, exit | the places of a node in a chain: the entry is the first node and the only one the client connects to, the middle is between the entry and the exit, the exit is the last node: it opens the innermost layer and answers as a mailbox or with cover replies only (-exit), with an echo only in the lab harness; a -peer client pins its exit to the mailbox |
| Rogue node | a node the adversary holds: a compromised one or one inserted with a valid certificate |
| Sybil nodes | many nodes of one owner that look like nodes of different ones |
| Node directory | a service that tells all clients which nodes the network has and what their keys are; the system has none, it has a static node list and descriptor mirrors |
| Transparency log | a public append-only log by which anyone can check that they were shown the same as everyone else; planned |
| Autonomous system (AS) | a part of the internet run by one network operator; its observer sees every link that crosses it |
| Fixed chain | the first nodes of the list in the listed order instead of a random choice, for measurements that need a known path |
| Ephemeral key | a key that lives for one session; its buffer is zeroed afterwards, while the heap copies of operations under Secret live until a garbage collection, up to 10 s in a node, and without the measure secret until that memory is reused; the HChaCha20 subkeys of Seal and Open outside Secret on c25519 and the working memory of math/big on GOST have no term (CRYPTO, "Known gaps") |
| Node sandbox | the rights a node gives up once started: files through Landlock, system calls through seccomp (ARCHITECTURE) |
| Client sandbox | the same for the client, which keeps its container file until it is read or written (ARCHITECTURE) |
| KEM | key encapsulation mechanism: from the public key of the recipient the sender makes a secret and a ciphertext, and the recipient gets the same secret out of the ciphertext with the private key (CRYPTO, "KEM") |
| ML-KEM | the lattice KEM of FIPS 203; ML-KEM-1024 in the c25519 suite, the GOST suite has no KEM |
| Hybrid | an exchange whose key is derived from two secrets, a classical agreement and a KEM, so that exposing the key takes breaking both halves |
| UKM | the public factor of VKO; in Agree of the GOST suite it is the first 8 bytes of the transcript hash and binds the agreed secret to a session, and in the link handshake it is the constant 1, where the Noise chaining key binds the keys to the session (CRYPTO) |
| Transcript | the public data of one key exchange in an unambiguous layout: the version, the parameters of the exchange, the public keys of both sides and, when nodes are authenticated, the identity key of the node (CRYPTO, "Key derivation") |
| Key context | the transcript hash together with the suite (Context); it enters every agreement and every key derivation, and the provider derives no key without it |
| AEAD | authenticated encryption with associated data |
| Cover traffic | cells with no payload, sent to mask when a real message leaves: on top of the messages or in the empty slots of a constant-rate schedule; how much they mask is measured, not assumed (EXPERIMENT, blocks 1 and 7) |
| Link padding | a frame a node sends to its neighbour on an empty tick of its schedule; the neighbour drops it |
| Own-clock sending | a node sends one cell per tick of its own timer, not at the moment the cell arrives |
| Node delay | a node holds every data cell for an exponential time of mean -delay, never letting it out before the one ahead in the same circuit; cells are not mixed |
| Padding | bytes added to reach the constant cell size |
| Correlation attack | linking sender and recipient by timings and volumes |
| Foreign cores | processor time per second spent by neither the stand nor its VM: in the guest from the quiet windows before and after a run (G), on the host from the hostload-v1 record without the VM process (H) (EXPERIMENT, "Host load") |
| Load mark | load_flagged of a row: foreign cores above a limit in the guest or on the host, or a gap in the host record; the run stays in the medians, with the median without the marked runs next to them |
| Unlinkability | the property that an observer cannot link sender and recipient |
| Forward secrecy | compromise of a long-term key does not expose past sessions |
| Post-quantum | of a primitive: expected to hold against an adversary with a large quantum computer; of the primitives here only ML-KEM-1024 is, in the handshakes of the link and of the end-to-end layer on c25519, so neither suite is as a whole (THREAT_MODEL, "What rests on the elliptic curves") |
| Hybrid scheme | a classical and a post-quantum primitive combined so that the result holds while at least one of them does; on c25519 the link handshake (CRYPTO, "Hybrid link handshake") and the end-to-end handshake (CRYPTO, "Hybrid KK handshake") are such, the other layers are planned ([#261](https://github.com/jimichi-org/jimichi/issues/261)) |
| Envelope | the one-way Noise message to the link key of the responder that carries the header and the first message of a link handshake (CRYPTO, "Envelope of the first message") |
| KK pattern | a handshake in which both sides know each other's static keys in advance: each of the two messages carries a fresh ephemeral key and mixes in agreements with the peer's keys; in the end-to-end layer these are the records kk1 and kk2 (CRYPTO, "End-to-end layer") |
| Handshake part | one of the five records a message of the hybrid end-to-end handshake is cut into: the kind, the common E, the number of the part, a piece of the message and a tag under a key of the pair; the message is read once all five have come (CRYPTO, "Hybrid KK handshake") |
| Hash ratchet | the key tree of one direction, a leaf being a record number: the descent to a number wipes the nodes of its path, so a record opens after a gap of any length in the numbers, and compromise of the current state does not expose past records; it gives no post-compromise recovery, the renewal of the keys does (CRYPTO, "Hash ratchet") |
| Renewal of the keys | a new KK handshake inside a session once every -renew-every, in parts inside dummy records: the keys of both directions change, the record numbers and the session stay (CRYPTO, "Renewal of the keys") |
| Post-compromise recovery | whoever copied the memory of a side once and lost access to it opens no later record after a renewal of the keys; forward secrecy speaks of the past ones |
| KCI | key compromise impersonation: whoever knows a side's private key poses as someone else to that side; in KK this forges kk1, and the session rules reduce it to resetting a session that is absent, unconfirmed, stale or with keys halfway to the bound on their age |
| Offline deniability | a property of a transcript: the recipient can build one distributed like the genuine one without the sender's key, so a transcript together with the recipient's keys does not prove the sender's participation to a third party. It does not hold for a witnessed transcript, where the judge also holds an independent record of who transmitted the ciphertexts, such as a mailbox log tied to the sender's address; online deniability, against a judge acting with the recipient during the session, is not claimed (THREAT_MODEL, "Deniability") |
| End-to-end layer | encryption between two clients on top of the circuits: the KK handshake and the hash ratchet; nodes and the mailbox see only its records (CRYPTO, "End-to-end layer") |
| Mailbox | an exit that keeps queues of end-to-end records in memory and answers every request with a reply of a constant length (-exit mailbox) |
| Queue | the queue of records of one client at the mailbox; its identifier is the first 16 bytes of the hash of the fetch capability, and the first put into it creates it |
| Fetch capability (F) | 16 random bytes of the queue owner: whoever knows them takes records off the queue; the mailbox sees F in every request and keeps only the queue identifier |
| Record | an end-to-end ciphertext of a constant 392 bytes: the handshake record kk1 or kk2, in the hybrid a part of it, or data under a ratchet key |
| Dummy record | a data record with an empty body that the client puts when no message waits; after the responder's confirmation neither the mailbox nor the nodes can tell it from a real one by the record itself; before it the mailbox knows that the responder's data records are dummies (ARCHITECTURE, subsection "Conversation") |
| Sticky record | the one record a client puts as copies of the same bytes on every tick until the mailbox answers that it stored it: the confirming record, an ask, an answer, the probe after a refused put or, without cover puts, a data record whose outcome is unknown; after a silent circuit, and without cover puts 30 s after the last sealed record, a new record takes the place of a sticky data record. A handshake record goes as copies too, but the session offers it, and it does not count as sticky |
| Silent circuit | a circuit whose requests reach the mailbox while no reply comes back until the reply timeout, 10 s (ARCHITECTURE, subsection "Conversation") |
| Drain slot | a request with cover puts whose tag is D - 1 modulo D (-drain-every): it carries no put, so a backlog in the peer's queue drains; if the tick would have sealed a new record, the slot does the same work and erases the result, and no record number is taken (ARCHITECTURE, "Conversation") |
| Responder's ask | bit 1 of the flags of a dummy record of the responder before its confirmation; without cover puts the responder puts one after a lost fetch, and the initiator may answer with a new record, at most 2 times per epoch (CRYPTO, "Hash ratchet") |
| Contact card | the public data of a client for one contact: the suite, the mailbox address, the queue and the static key; the text `<suite>:<base64>`, its hash card_hash |
| Pin | the client takes a contact card once per process and afterwards refuses any other and stops |
| Client container | a client file of a constant size, 8224 bytes: the salt and two regions, each holding a volume or an empty volume. The file holds no keys, while the file and a volume password reproduce the identity key and F (ARCHITECTURE, "Client container") |
| Region | one of the two 4096-byte parts of the container file: r, the ciphertext and the tag; the region number enters the volume key |
| Volume | the content of one region under a key from a password: the version and the contact card; a container has one or two volumes, each under its own password |
| Decoy volume | the volume whose password the owner may surrender under coercion; the file in one state and this password do not show whether a second volume exists, under the assumptions of CRYPTO ("Container") and only for a generated password of the second volume |
| Empty volume | a region without a volume: empty content under a key from crypto/rand that is thrown away at once; sealed by the same code as a volume |
| Key from a password | the output of PasswordKey: the password stretched with the salt from the context at the suite's cost (Argon2id or PBKDF2 with HMAC-Streebog-512); in the container it is W |
| Volume key | k_s: the key derived from the key from a password, the salt of the file and the region number; the key of every sealing of the region, the identity key and F of the volume are derived from it |
| Pair from a secret | an agreement pair that DerivePair derives from a 32-byte secret and a context: one secret and context give one pair, others an independent one |
| File state | the bytes of the container file at one moment; the file is written once, so all states after creation are the same |
| Trust anchor | the CA public key the client trusts in advance, as the string `<suite>:<base64>` |
| Node certificate | a CA-signed record binding a node's name, address and signing key for a validity period |
| Node signing key | the node's long-term signing pair (identity key): it signs the certificate request and the descriptor and takes no part in key agreement; when nodes are authenticated its public half goes into the setup and link transcripts of the node |
| Onion key | the node key the client agrees a layer secret with during circuit setup; with rotation a node replaces it by epochs |
| Link key | the node public key (LinkPub in the descriptor) the initiator of a link to that node mixes into the handshake: the client for its entry, a node for the next node of a circuit |
| Node descriptor | a record signed by the node signing key: certificate hash, link key, onion key, epoch and a short validity |
| Onion key epoch | the number of the node's onion key in its descriptor: 0 for the first key of a process, one more after every rotation; the link key does not change with it |
| Grace period | the time a node still holds a replaced onion key: the descriptor lifetime plus the clock allowance after the rotation |
| Node bundle | the node certificate and descriptor in one JSON object, which the node serves to clients |
| Operator roster | the list of node names and addresses the operator allows certificates for |
| Node roster | the anchor with the names and addresses of the nodes of one issuance, sent to each of them; a node extends circuits only to roster nodes |
| Descriptor mirror | the node's own bundle and the bundles of the roster nodes it currently holds, served on /descriptors so that a client asks its entry alone; a roster node is left out while its bundle is missing, not yet started on the node's clock or within the mirror margin of its expiry; in place of the bundle of a refused node the mirror carries the proof of inconsistency (ARCHITECTURE) |
| Statement of a node | a bundle whose certificate verifies under the anchor at the node's address and whose descriptor its identity signed, whatever its time window: the signature says the node said it, the window says when it may be used (ARCHITECTURE, "Descriptor consistency") |
| Descriptor consistency rules | what any two statements of one node satisfy: one identity, one certificate, one link key, one onion key per epoch and one epoch per onion key, epochs published in order, an epoch ending Skew before the epoch after next begins; and one statement: a lifetime of at least 16 min unless the certificate cut it. An honest node never breaks them |
| Inconsistency proof | two signed statements of one node that break a consistency rule, in canonical order; every reader verifies it under its own anchor, the mirror carries it in place of the node's bundle, and the node is refused by nodes and clients |
| Mirror cross-check | a node with -consistency reads the mirrors of four randomly drawn roster nodes once per -consistency-every (1 min), feeds every statement of every node into that node's record, adopts the one that goes before the held one in the order of adoption (ARCHITECTURE) and refuses a node whose statements break a rule |
| Certificate issuance | the CA checks a node's signed request, carrying a nonce the CA chose, against the operator roster and signs the certificate |
| Counter order | on every link a node accepts only the counter one above the previous one, anything else closes the circuit; the client takes the numbers of replies the same way; the replay defence |
| Memory dump | a snapshot of selected process-memory regions; its coverage depends on the acquisition mechanism, not on the name |
| Process core dump | an OS diagnostic image of process state, subject to core limits, dumpability and mapping exclusions; the cooperative keymem assay does not acquire it |
| Runtime heap export | a voluntary `runtime/debug.WriteHeapDump` stream; keymem parses the Go 1.27.5 format and scores only Object payloads, not stacks, globals or every process region |
| Cooperative known-secret exposure assay | exact-byte matching of three known client cell keys in one evaluated runtime-export Object view; no unknown-key discovery, external acquisition or proof of erasure (EXPERIMENT, block 4) |
| ROC, AUC | the error curve and the area under it, the measure of success of the correlation attack and of the cell distinguisher |
| Discriminant | a linear rule that turns the features of a cell into one number, its score: w = S_t^-1 (mu1 - mu0), trained on the training runs (EXPERIMENT, "Traffic indistinguishability") |
| Silent flow | a flow of the silent set that is open for the whole window and sends by the client mode, cover or slots, while the harness hands it no message; the silent flows are drawn at random from a seed stream of their own (EXPERIMENT, block 7) |
| Cell labels | the truth "the cell carries a message" for every data cell of a client; a wrapper of the client's provider in the lab gives it, and the observer has no access to it (EXPERIMENT, block 7) |
| Rank of the true sender | for an exit flow, the number of entry flows scoring no lower than the true one, averaged over the exit flows; 1 when the true one is the only best |
| Degree of anonymity | the entropy of the adversary's distribution of the sender divided by log2 F, from 0 to 1; computed from ranks, an upper bound, and from the posterior distribution (EXPERIMENT, "Linking sender and recipient") |
| Effective anonymity set size | 2^H, the number of equally likely candidates with the same entropy H, from 1 to F |
| Bootstrap | a resampling method for confidence intervals |
| Echo topology | the measured path in which the last relay of the chain returns each message as an echo; the main, rates and paced sets (block 1), cover and silent (block 7), mark, perf and the three-relay echo of keymem run over it (EXPERIMENT) |
| Echo client | the load generator of `cmd/lab`: it sends a message to the exit and gets it back, with no end-to-end layer and no pinned exit; the binary of the client has no such mode |
| Conversation topology | the measured path of K conversations: 2K -peer clients over one chain of Hops relays whose last relay holds the mailbox, with taps only on the entry links of the clients (EXPERIMENT, block 1, "Conversation topology") |
| Side A, side B | the load roles of a conversation: A sends messages, B answers each one; the protocol picks the initiator of the end-to-end layer, not the harness |
| Client entry | the TCP connection of a client to the first relay; after a circuit rebuild a new connection through the same tap |
| Harness tap | a wrapper of the client connection in the lab harness that records the moments of the frames of each direction after the link handshake |
| Trace | the frame moments of one client in one direction over all its circuits of a run |
| Pair truth | conversation c is side A_c and side B_c with one index; only the scoring reads it, the correlator never sees it |
| Direction | forward: from the client to the entry; backward: from the entry to the client |
| Schedule removal | subtracting from a series of frame counts the mean of its phase class t mod p, where p is the client tick period in bins; removes a series repeating with the tick |
| Span L | the number of bins over which the correlator sums the series of side B forward from a bin of side A |
| Fetch schedule | the request period of a -peer client: one request per tick, each fetching one record; for the recipient it is BRate |
| Leak control | a level on which the harness sends a cover cell on the current circuit of A at each send and on the circuit of B at each delivery; the system has no such send-at-once schedule, it is the positive control of the instrument |
| Conversation readiness | both sides are paired with the contact, neither is handshaking or stale, and one is confirmed (only the responder is ever confirmed) |
| Tick lag | \|g - R round(g/R)\| for a gap g between consecutive forward frames of one trace with period R; descriptive, on levels without the leak |
| Lag of a pair | the median time from an entry frame to the next exit frame (EXPERIMENT, block 1) |
| Tick lateness | the deviation of a frame from the grid of the node's clock, taken over its neighbours; what the two tick attacks read, not the tick lag above |
| Broken pairs | the entries of one run with the exits of another: nothing links them, so an attack that does reads something it should not (EXPERIMENT, "Learned correlator") |
| Planted leak | a known shift put into recorded traces to measure the sensitivity of an attack |
| Run classes | broken, limited, unready, degenerate and clean; only clean runs enter the values (EXPERIMENT, block 1) |
