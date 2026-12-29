# Limits of applicability

English | [Русский](../ru/LIMITATIONS.md)

- The testbed is a lab. In the cluster nodes are containers on one machine. The original correlation
  series run all nodes and clients in one process over loopback; the node part of the perf set runs
  one node in a child process of `lab/perf` on pinned CPUs of the same host and a heartbeat process
  on the reserved CPU that measures only the lateness of its own timer; `lab/nodeview` launches
  its own participants in separate processes on the same host. These are not independent operators.
- Network emulation exists (EXPERIMENT, "Network profiles"): the profiles lan, wan30 and wan100
  through netem of the Linux kernel in the netns of a holder (`scripts/netem.sh lab-up`) and on the
  veth of pods in kind (`netem.sh kind`); the series over the profiles is recorded as a table of
  its own. The other published series ran on the bare loopback. Bounds of the model:
  - modelled are the delay of one traversal, uniform jitter and independent Bernoulli loss, the
    same on every link;
  - not modelled are a rate, queues and competing traffic, bursty loss, heavy tails, asymmetric
    directions and heterogeneous links; an AUC under a profile bounds a real network neither from
    above nor from below;
  - in kind the traffic on a veth comes after GSO and GRO of the pod and the node, and a loss may
    take a whole GSO packet; kind shows the profile is in place, the numbers come from lab alone;
  - blocks 2-5 ran on loopback only, block 6 measures only latency under a profile;
  - under loss a stalled link builds a tail in the queue of the relay pacer (64 cells), and its
    overflow closes the circuit; the lines both-35ms and both-70ms under wan100 may stay without a
    median claim; a change of the pacer belongs to
    [#44](https://github.com/jimichi-org/jimichi/issues/44);
  - a setup that fails under loss (the link handshake with its 2 s limit) counts as
    net_setup_failed, and the node limits do not change between profiles;
  - the randomness of netem is not seeded, and the network probe runs before and after a run, not
    during it.
- The load mark (EXPERIMENT, "Host load") does not see everything:
  - the host measure H exists only from a Windows host where sweep.sh runs from Git Bash; on a
    virtual guest without a record (Linux CI, WSL, another host) the rows are absent and not
    checked;
  - on a Linux host without a VM (native) the host inside the run is not judged, G sees the quiet
    windows only; such runs are counted on their own and are not checked by default;
  - foreign work in the guest only inside the run is not judged: the residual of the run window
    grows with the run's own traffic;
  - frequency, cache, SMT and other VMs of the host below the limit do not mark; a burst is marked
    only when c·min(d, 2L)/(2L) > T_host + 0.3;
  - the host limit is not set: the condition on the spread of the levels failed in both calibrations
    (1.69 and 0.56 cores at an allowed 0.5), so a series runs without the host measure, its runs count
    as unchecked and its numbers do not go to the README; the paced series at c042a78 is such a one;
  - that H does not grow with the testbed's own load is checked by the next calibration (EXPERIMENT,
    "Accepting the measure H"), and the code does not enforce it: by default sweep.sh keeps the host
    record and the rows are marked against the provisional limit. Until the measure is accepted a series
    on this host runs with `HOSTLOAD=off` and its rows are absent; an accepted measure still allows a
    shift below 0.5 cores;
  - the other checks passed: four busy loops in the guest left H_peak in place, so the guest's vCPU time
    is charged to the VmmemWSL process (K3), and an editor with gopls started on the host gave peaks of 10.9, 9.7 and 8.5 cores and was marked in all three repeats
    at the provisional limit of 4.0 (K2);
  - stops of the host's VM are not caught by the mark; the Docker Desktop backend log sees them.
- One/two-node observation in `lab/nodeview` covers actual API buffers and metadata of the own
  layer, transport and Deliver. It neither snapshots all memory nor proves other copies absent.
  Same-user processes have separate address spaces but are not isolated from each other's OS
  capabilities. Participant keys never reach the controller; this is a measurement boundary,
  not protection against root or the same user.
- The 128 MiB bound covers combined raw controller/scorer/evaluator data, not all program memory.
  Earlier released aggregates and serialization have a separate finite budget and current host
  capacity checks. Unresolved cgroup limits cause refusal. `Manifest.Resources` reports the maximum
  individual owned-process peak through finalization, including pooled fitting, rather than a sum,
  simultaneous stand RSS or OOM guarantee. Later serialization and subsequent loss of host memory
  are outside that measured peak.
- Node views use ideal one-kernel clocks and a fixed five-position roster. Four per-source-IP
  limits are explicitly disabled for the shared loopback address; aggregate handshake/link caps
  remain (EXPERIMENT, block 3). Signed-bundle verification measures neither HTTP, gossip, rotation,
  Sybil admission nor arbitrary roster expansion. A trusted, including compromised, CA certificate
  does not replace a roster position.
- Linking depends on the selected score, exact ties, partner availability, exposure and close
  timing. Local cryptographic processing does not guarantee a later channel write. Post-cutoff
  drain establishes provenance without adding measured events. Merged-view R uses private choice
  of component/order and remains an upper bound for that rule. The model neither replaces absent
  views nor proves protection against node compromise or arbitrary linking attacks.
- Block 3 mailbox distinguishers cover the declared 30-second workload, Rate 35 ms, ReplyTimeout
  7 s, Keepalive 1 s and 18 coarse observable features. They do not test arbitrary distinguishers
  or default Keepalive 30 s. Missing classes, directions or mandatory scenarios remain unavailable.
  Cover puts does not guarantee q = 0 during a full window, stale state or failure. Even releasable
  aggregates, ranks and models can disclose statistics and encoded categories given side information;
  raw counters, times, F, records, messages and events are never released. The
  [reported series](EXPERIMENT.md#recorded-controlled-node-results) cover the declared cooperative
  views at their own source revisions.
- The GOST implementation is not a certified cryptographic facility. It applies to systems handling
  commercial data, not to state information systems or significant critical infrastructure. The
  algorithms are the same and conformance is checked against the test vectors from the standards,
  but no protection class is claimed.
- The two suites do not mix. A node runs one suite, and a client refuses an anchor or descriptor
  of the other one, so GOST and c25519 users form separate networks and anonymity sets. The
  transport frames are 528 bytes and the handshake messages 2112 on both suites, with the KEM of the link
  and without, but the suite is not hidden: either message starts with a public key, and whoever tries it
  against the equation of the curve knows the suite for sure
  ([#74](https://github.com/jimichi-org/jimichi/issues/74)). Descriptors travel over plain HTTP with its name.
- The envelope of the first message (ARCHITECTURE, "Link encryption") hides the role, the address of the node
  that dials, the version and with it the KEM setting. A test of lab compares the messages of clients and
  nodes and of both suites by length, first bytes, entropy and the share of ones; it is a check for a large
  difference and no measurement. Still visible:
  - the addresses and ports of both hosts. The list of the nodes is public, so whoever knows it knows the
    role by the address. The envelope helps where an address does not say it: a client behind one address
    with a node, a node missing from the observer's list, a recording without addresses;
  - time: from the opening of the connection to the first message and from it to the second. KK makes more
    agreements than NK, the suites differ in work, and so do a hybrid and a classical link. The time of the
    answer is not evened out;
  - the time of an answer to a recorded message sent again, but rarely. A node answers a first message once and
    refuses a copy after one agreement whatever it holds. It remembers a bounded number of messages
    (ARCHITECTURE, "Link encryption"), so once enough later messages have come, a copy is answered once more,
    and one more time of an answer is seen, from which the role can be guessed. Anyone can send such later
    messages; only the limits on connections slow them. A restart does not bring the answer back: the node
    forgets the messages but has another link key, to which they do not open. The work of NK and KK is not
    made equal. If a copy comes before the original, the original is the one refused;
  - the key at the start of the second message too, and so the suite;
  - what follows the handshake: the number and the rate of frames, the life of the link, whether it was
    closed at once;
  - everything about NN, whose header is in the clear behind a key of zeroes: the baseline claims nothing
    here;
  - the header of a recorded message to whoever takes the link key of the responder later or breaks its
    curve: the envelope has no forward secrecy and no KEM
    ([#263](https://github.com/jimichi-org/jimichi/issues/263)). The frames stay closed.
- Link keys are public, so anyone can make an envelope that opens. A node answers none of the wrong ones
  and closes the connection after 2112 bytes or at the deadline, but that behaviour is itself visible to
  whoever probes it ([#74](https://github.com/jimichi-org/jimichi/issues/74)). The time of a refusal differs by
  how far the message got: an envelope that does not open, a header, version or address the node does not take,
  a message inside that does not open. So it shows which version the node runs and whether the named address is
  in its current list with a verified key; the roster itself is public.
- The set of seen first messages is in the memory of a node: whoever has an image of it can check which
  recorded messages this node opened. It holds neither roles nor addresses nor times.
- As a whole neither suite is post-quantum: all signatures and all key agreement, except the hybrid
  handshakes of the link and of the end-to-end layer on c25519, rest on one 256-bit elliptic curve per
  suite. If it fails later, what is recorded now opens in spite of the ephemeral keys, the rotation of the
  onion key and the ratchet: a setup cell, together with the descriptors of that time, which any node serves
  to anyone, gives the route from the point it was taken at and the recorded cells of the circuit, and for the
  testbed's echo client the messages. The nodes of the chain have it, and a recorded link only without a KEM
  (GOST; c25519 with -link-kem none): a recorded hybrid link stays closed while ML-KEM-1024 holds. For -peer
  clients a setup cell gives F and the queues without any contact card, so such cells of both clients, taken
  at their entries, show who talks to whom, and F still takes records off the queue while that identity is
  in use. On c25519 the hybrid handshake closes the content of end-to-end records while ML-KEM-1024 holds;
  without a KEM (GOST; -e2e-kem none) both contact cards open it. The AEAD, the hashes, the password stretch
  and the container file do not depend on the curves (THREAT_MODEL, "What rests on the elliptic curves").
  Hybrid onion layers, hybrid signatures and a static KEM key of a node are planned
  ([#77](https://github.com/jimichi-org/jimichi/issues/77),
  [#259](https://github.com/jimichi-org/jimichi/issues/259),
  [#263](https://github.com/jimichi-org/jimichi/issues/263); the order is in
  [#261](https://github.com/jimichi-org/jimichi/issues/261)) for the c25519 suite only. The GOST suite stays
  classical at every layer; for it only a pre-shared secret per contact pair is under evaluation
  ([#260](https://github.com/jimichi-org/jimichi/issues/260)).
- A key from a password is cheaper to guess offline in the GOST suite than in c25519. The GOST
  suite stretches a password with PBKDF2 and HMAC-Streebog-512, which needs no memory, since the
  TC26 recommendations have no memory-hard function; c25519 uses Argon2id with 64 MiB. c = 2600
  was chosen by a one-off measurement for 0.8-1.25 of the Argon2id core-seconds per guess; the
  block 5 series (28e5ca4) measured 0.57 (0.080 core-seconds against 0.141 in a Linux container on
  the testbed host), outside that band; recalibration is tracked in
  [#229](https://github.com/jimichi-org/jimichi/issues/229). Outside a container, with an
  optimised Streebog and above all on GPUs and dedicated hardware a guess costs less; by how much has not been measured
  ([#161](https://github.com/jimichi-org/jimichi/issues/161)). The client container takes this
  key (ARCHITECTURE, "Client container").
- Go runtime: libraries keep their own copies of keys on the heap. What operations with keys left there
  the measure secret erases (below), but not the working state of a live cipher. The AEAD working key in
  x/crypto stays there for the life of the circuit or link; Destroy clears it at close unless
  zeroing is off, but until then it lies on the heap. Every Seal and Open of XChaCha20 also derives
  an HChaCha20 subkey into a struct on the stack of the goroutine that no Destroy wipes; it lives until
  that part of the stack is overwritten. The subkey depends on the first 16 bytes of the nonce: on a
  link there is one per direction key and it opens every frame under that key, at a hop one per 256
  consecutive counters, in a handshake message one per key of the message. secmem protects only its own
  buffers; CRYPTO lists the copies.
  Building the AEAD state per call from the secmem key is planned
  ([#39](https://github.com/jimichi-org/jimichi/issues/39)).
- The cooperative `keymem` assay (EXPERIMENT, block 4) matches only the three selected client
  cell keys as exact contiguous bytes in parsed Object payloads of one voluntary Go 1.27.5 export
  (`go-exported-object-payloads-v1`). It excludes stacks, globals, runtime/system regions and mmap
  payloads; the protected primary buffers lie outside this view even while live. A complete parse
  is not complete heap or process coverage. The runtime ignores some export-write results, so even
  structural validity and passing controls cannot rule out silent omission.
- `keymem` with the target `cell` compares combined `none`/`all` policies. A reduction may reflect offheap view exclusion;
  it isolates neither locking, zeroing, MADV_DONTDUMP nor process hardening. Extra exact matches
  cannot be attributed uniquely to application/library copies rather than compiler/runtime copies
  induced by reference export. Transformed or reconstructed key states are not searched.
- `keymem` with the target `cell` takes one snapshot per fresh child. Natural GC and actual endpoint delays vary and are
  recorded; no forced GC is used. Non-observation means only absence of the selected exact
  representation in evaluated payloads, not erasure or an erasure deadline. The registered Go 1.27.3 series is complete ([RESULTS](RESULTS.md#cooperative-key-memory-results)).
  c25519 exact bytes remained observable under all after Close; GOST post-Close zeros do not prove
  erasure. External acquisition, resistance to root, disk/swap/history, relay, link and setup
  secrets and end-to-end and ratchet keys remain unmeasured. Of the vault secrets only the password, the
  H0 block, the HMAC states and the output W are measured (the stretch target, below), of those of a -peer
  client the plaintext of a record and F (the e2e target, the item on plaintext below);
  broader work is deferred beyond v0.4.0 ([#192](https://github.com/jimichi-org/jimichi/issues/192)).
- mlock keeps only the secmem buffers out of swap: the keys and, at a -peer client, the bodies waiting in
  the outbox. The heap and stack copies of the Go runtime item and the received bodies lie on ordinary
  pages and can be written to swap when the process runs without `lockall`, as the client and jimichi do
  by default. A node by default and every manifest run with `lockall`.
- `lockall` keeps every page of the process in memory. It does not cover hibernation, a
  snapshot or a migration of the virtual machine, or a host that pages out the memory of its guest, WSL2
  included. It does not stop root from reading memory.
- `lockall` needs an unlimited RLIMIT_MEMLOCK. Under a finite limit the process does not start, and what
  remains is to lift the limit or to run it with `-keymem all` on a host without swap. Windows and macOS
  have no such measure.
- mlock and mlockall do not stop reading by a process with sufficient privileges. Against root on the
  machine hosting a node, process-level measures do not work; that is the expected result.
- Plaintext and the fetch capability F are not wiped everywhere. Under zeroing these are zeroed: a
  body the full inbox of a conversation does not take; the copies of a request in the fixed-schedule
  queue of the client (after the seal, when a full queue drops one, at Close); the frame
  wire.Circuit.Seal wraps in the layers, on an error too; the opened frame of the exit in OpenLast;
  a reply the full reply channel of client.Client drops. Always zeroed are the QueueID transcript
  with F in crypto.NewContext and the copies its hash makes, the payload of a request with F that the
  conversation driver builds and a payload the exit does not deliver (a cell replayed by a middle
  node, an exit without Deliver). Not zeroed: bodies in the Messages channel unread when the
  conversation ends; stack copies of mailbox.Request with F at the exit; at the echo exit of the lab
  harness the delivered payload the exit sends back as its reply, the frame sealReply wraps it in and
  the plaintext echo reply OpenExit gives its caller, with the last opened layer it was cut from; the
  ciphertext of replies and layers, which carries no secret. The body Receive returns is allocated under
  secmem.Secret and erased by the first collection after the receiver drops it; by contract the receiver
  zeroes it. The list and the reasons are in CRYPTO, "Known gaps". What of this shows in the memory of a
  client is measured by the target `lab -set keymem -target e2e` at db6b029
  ([RESULTS](RESULTS.md#client-memory-results-plaintext-and-the-fetch-capability), [#254](https://github.com/jimichi-org/jimichi/issues/254)): with zero on,
  under `all` as well, the bodies and F were found in 0 of 30 processes at every endpoint, in both views and on
  both suites; upper bound of the share 0.114 for each such count. That is no proof of erasure. The protected
  buffers lie outside both views, so a zero speaks only of copies outside them: while the client runs, F itself
  and the bodies waiting in the outbox are in its memory. With secret and without zero copies of F were found
  after a forced collection too, the bodies only before it. Only exact contiguous copies were searched, in
  two snapshots a process takes of itself, after one message each way with classical handshakes; unread
  bodies, the memory of the exit, keys, registers and swap were not checked.
- The node sandbox (ARCHITECTURE) does not cover:
  - stdout and stderr: the runtime keeps everything written there on the disk of the host. The node
    itself writes its start lines, counters and events; what foreign code in the process writes there the
    sandbox does not limit;
  - root on the host, faults of the kernel itself, hibernation and a VM snapshot; lockall covers swap;
  - the memory of the process: foreign code inside a node reads it and sends over open and new
    connections, to any address the network lets the node reach;
  - lockall against that code: munlockall is refused, but munlock is not, since key buffers need it;
  - the time before it is applied: only the container profile covers the start;
  - stat: whether a file exists and when it changed is visible.
- A node reads the /etc/resolv.conf and /etc/hosts it had at start. If a service of the host replaces a
  file with a new one, the names of its peers stop resolving until the node restarts ("name not resolved"
  in its log). For resolv.conf, options no-reload in the file itself helps. In a pod the files are not
  replaced.
- A node the kernel ended for a refused call restarts with a new identity and waits for a new certificate.
  The readiness probe does not show that, cert=none in /stats does.
- For the client sandbox the same holds, and:
  - until a new container is written, foreign code in the client can create files in its directory and all
    its subdirectories and read and remove those that are there, while the conversation may already use the
    network; an init with a card closes them before the network if its write succeeds. Under strict the
    client starts only when that directory is empty, but what another program puts there later is within
    reach, and under auto, which only warns, so is everything it held at the start;
  - until an unlock such code can read the container, and the sandbox does not limit the addresses it could
    send it to;
  - a container replaced or restored while the client waits for a password opens only after a restart, since
    the right is to the file that was there at start;
  - on a workstation a change of network often replaces /etc/resolv.conf. The names of the nodes may then
    stop resolving until a restart: a circuit that is up goes on, a new one cannot be dialled, and the client
    exits when the rebuild has failed for 10 min. Without -vault the restart loses the identity and the
    pinned contact, with it only the unlock is needed again. The names stay out of it when -nodes lists IP
    addresses, which the nodes must then be certified for; options no-reload in resolv.conf helps as long
    as the servers it named at start still answer.
- The cost of the sandbox is not measured, neither at a node nor at a client. The nodes and clients of the
  lab, the child node of the perf set included, run without it, so the published performance is not that of
  a node under strict.
- Sending on a node's own clock requires the node's period to be shorter than the client's, with a
  margin of a few percent. The node does not know how fast a client sends: if the client sends more
  often, the node's queue fills up and the circuit closes, since the node cannot lose a cell of a
  circuit. With equal or longer periods a missed tick can never be caught up, and the queue fills
  up sooner or later. The testbed gives nodes a period 5% shorter than the client's.
- The client sends messages only through the end-to-end layer; the binary has no mode without it. This is a
  property of our builds, not of the network: an exit cannot check that a foreign client sealed its record.
  A node does not echo: the echo topology, where the exit sees the content, exists only in the testbed
  `cmd/lab`, and most published numbers are measured on it. A foreign client can still hand the exit its
  plaintext. While there is no session the peer holds too, messages wait in the memory of the process and
  are lost with it; at most 256 wait, later ones are dropped, and only the counter outbox_dropped shows it.
- Delivery is not guaranteed. At a constant rate the echo client of the testbed queues at most 256 messages
  and drops a new one without an error when the queue is full, counting it only; a message in the queue or
  on the way is lost when its circuit closes. Nothing acknowledges or resends a message, and a reply is
  dropped when the application has 64 of them unread. A reply the exit did not send cannot be told from a
  delayed one by the client. A -peer client gives no reliable delivery either: a refused put (10 or 11) only
  delays a real message: its body goes back to the outbox and is sealed again. A record with an unknown
  outcome is put again as it is without cover puts, until 30 s after the last sealed record, and is sealed
  anew then; with cover puts, and after a silent circuit in both cases, it is sealed anew at once
  (ARCHITECTURE, subsection "Conversation", Unknown outcome and Rebuild). A record the mailbox has stored is
  not put again, so a real message is lost with it when its lifetime at the mailbox runs out, its queue is
  evicted, it is lost in a fetch reply or it came after a record with a higher number, and it is dropped
  when the queue of received messages is full; a body sealed anew after an unknown outcome may arrive twice,
  and the order of messages is not kept across refusals. Without cover puts a message is also lost when the
  mailbox refused its record and stored a later one that the peer opened, while the sender does not learn of
  the refusal, because the reply was spoiled or the circuit ended before it: its copy then comes behind a
  higher number. New messages also wait there until the copies are stored, up to 30 s after one closed
  circuit with slow replies. A mailbox or a node that keeps the outcome unknown holds back all later
  messages for as long as it does so: every 30 s the oldest is sealed again first, the peer gets one more
  duplicate of it, and past the 256 of the outbox new messages are dropped (the item above). A message of
  the side whose circuits are silent may arrive once per such circuit and once more, with cover puts once
  per closed circuit as well, and without them once per 30 s of copies. A mailbox that drops almost every
  record shows only in the receiver's count of lost records. Delivery acknowledgements are planned
  ([#84](https://github.com/jimichi-org/jimichi/issues/84)).
- Any break in the counter order closes the circuit. A neighbouring node can cause one with a
  single cell. One reply that fails a check at the client does the same, and any node of the
  chain can cause it: the client tolerates no such reply and keeps no count across restarts. A
  party on the wire cannot put a frame of its own on an authenticated link, but a frame it
  damages or a connection it breaks closes the circuit all the same. This is a denial of service.
- A request lost before the mailbox is not repeated on its circuit and costs a rebuild (ARCHITECTURE,
  subsection "Conversation", Lost request). These are rules of the design, in ticks and timeouts, not
  measurements:
  - What it carried goes again on the next circuit. The first request of that circuit leaves, if its first
    dial succeeds and -jitter is not set (a failed dial doubles the pause, up to 60 s), after k requests
    lost in a row, no later than k periods, a round trip, the pause of 1 s, the build of the circuit and 2
    periods after the first lost one; when nothing passes any more, no later than 10 s, the pause, the build
    and 4 periods. For example, at a period of 200 ms, a round trip of 4 periods and an immediate build one lost
    request puts its message 11 ticks back, and a circuit that carries nothing 57, if the end took no reply with
    it.
  - The end of a circuit may come before the replies still on their way and take them with it. The records in
    them are gone, and the records whose 01 was among them go again, ahead of the lost one. Without cover puts
    each of these adds a round trip to its delay, until the copies end at the keepalive; after the reply timeout
    they add one round trip in all. In the example an end that takes one reply puts the message 13 ticks back.
    With cover puts, outside stall mode, they go one per tick, and the lost one still leaves within the time above.
  - Every loss costs that much again. When every n-th request is lost, the lost one and those sent within the
    round trip behind it do not get through, and none is sent during the rebuild: a side with a message on every
    tick falls further behind with each loss. Every loss also shows as the end of one circuit and the
    setup of another.
  - With cover puts the messages behind the lost one are as late as it is. Without them the records in flight at
    a close go as copies, one round trip each, and new messages wait behind them; after the reply timeout only
    the first record takes a round trip, the others go one per tick.
  - The messages of the contact wait for the first request of the new circuit. Without cover puts nothing is
    left of the delay once the queue is empty. With them the contact goes on putting, so each tick without a
    fetch keeps its later messages a tick later, up to 15 ticks at the default queue depth, until ticks without
    a put drain the queue (the item on cover puts below).
  - A loss while the session is set up holds the session back by the same time, if the end took no reply with a
    record of the handshake. A kk1 or kk2 in such a reply, or one part of it, is gone: unless another stored
    copy of it comes, that costs the wait of 60 s for kk2 and a new handshake.
  - All this is about a loss on the way to the exit. An exit that takes a request, gives no reply of the mailbox
    to it and goes on with the circuit keeps the outcome of the puts unknown (the item on delivery above).
- NK from a client to its entry authenticates the pinned responder to the initiator; the entry
  does not authenticate the client. It neither authorises the client nor proves roster membership.
  KK uses static keys from verified roster entries but does not prove honest node behaviour.
  NN needs explicit AllowAnonymous, through -auth=false in commands, and does not protect against
  a substituted neighbour. Defaults are c25519 and -auth=true; an NK/KK failure or missing
  protected-client key never retries through NN.
- Node identities enter the link prologue with separate role tags and u16be lengths, including
  empty fields. Both endpoints must match the bytes and presence of each identity. Key-only NK
  requires an empty responder identity at both endpoints; key-only KK requires both empty.
  They are always empty in NN, and the NK initiator is empty too. Each KK identity may be present
  independently if both endpoints have matching configuration. There is no negotiation: a
  key-only link does not interoperate with a peer binding identities. Empty fields establish no
  certificate-identity claim. Protected commands supply verified descriptor identities.
- The prologue binds the domain with suite and mode, the cell version, the length and exact
  bytes of the header with the link version, then length-prefixed, role-tagged identities. The KK initiator address
  enters the header; the responder address and certificate hash are not mixed separately: the
  certificate certifies the address, and its bytes change on renewal. The setup transcript binds
  an identity only with -auth. The client does not compare bundles of different nodes; enroll
  compares addresses, signing keys and onion keys, but not link keys.
- A copy of the first KK message is refused only while the node remembers it (at least the last 131072;
  after a restart it does not open, the link key is another one), and responder static-key compromise
  permits forging one as a selected initiator (KCI). Acceptance proves no initiator freshness. Handshake
  payloads contain only zeroes, no setup or application data. A responder starts unconfirmed: WriteCell
  before the first authenticated initiator frame returns nonfatal ErrUnconfirmed without I/O or a nonce
  change. Padding also confirms the key and is then discarded. A first message alone creates no circuit
  or setup effect.
- The answer confirms the responder to the initiator; only the first authenticated initiator
  frame confirms transport keys to the responder. A fresh responder ephemeral prevents old
  transport from opening. Under the Noise payload-property model, responder outbound transport
  has weak forward secrecy before confirmation and a stronger boundary afterward, assuming the
  required secrets remain safe and ephemerals are handled correctly. Applying those properties
  to the custom primitive combinations is a composition assumption, without an independent
  proof. The responder sends no transport before confirmation. The first NN message carries
  a clear header and clear unauthenticated padding.
- The hybrid link handshake (CRYPTO, "Hybrid link handshake") acts only on c25519 with the KEM of the
  link on: a recording of such a link does not open while at least one of the two halves, X25519 or
  ML-KEM-1024, holds, under the assumptions of CRYPTO; there is no ready proof of these exact patterns.
  Limits:
  - the measure closes a recorded link only; what stays classical and what a node that kept a setup cell
    gets is in the item on the suites not being post-quantum;
  - the measure does not stop an adversary who breaks the curve during the handshake: nodes are
    authenticated by X25519 keys and Ed25519 signatures
    ([#259](https://github.com/jimichi-org/jimichi/issues/259)), and it takes both post-quantum
    signatures and a static KEM ([#263](https://github.com/jimichi-org/jimichi/issues/263));
  - it does not hide static keys from whoever broke the curve: the envelope opens, ek is encrypted under the
    key from es, and the tag tests a candidate node key;
  - once the seed is released, copies made by the library live until a garbage collection, up to 10 s in
    a node: σ, which gives back the decapsulation key, m' and K' (CRYPTO, "Known gaps"). An image of the
    memory of a node taken within that time can open the KEM half of a recent handshake. The copies of the
    handshake ck, its PRK and the last derived block open a recorded link on their own for as long, with
    neither half broken, hybrid or classical. Without the measure secret all of them live until the memory
    is reused;
  - the strength of the generator of the OS is not checked and conformance to FIPS 203 is not claimed;
  - any 2112 bytes cost the responder one agreement and the check of one tag, on either suite; before the
    envelope a foreign version cost nothing and a valid header, open to anyone, the same agreement. A good
    envelope around a foreign message costs one agreement more than that message did. The buffer of the
    message is held from the start of the connection;
  - a valid foreign NN or NK message costs the responder one more encapsulation, and an NN one can be
    composed by anyone, without a key of the node. A copy of a first message costs one agreement and gets no
    answer while the node remembers the message; once it does not, the copy costs as much as the message, KK
    included, and gives no link. A copy of an NN message is not told apart. A foreign setup costs a node one
    more key generation and decapsulation. The cost is not measured; the existing limits on connections,
    handshakes and setups hold it back;
  - the measurement series ran over the classical link, and the effect of the hybrid one on circuit setup
    is not measured.
- The hybrid end-to-end handshake (CRYPTO, "Hybrid KK handshake") acts only on c25519 with -e2e-kem suite or
  mlkem1024 at both clients of a pair. Limits:
  - it closes the content and not the fact of talking: the route, F and the queues rest on the curve
    ([#77](https://github.com/jimichi-org/jimichi/issues/77));
  - an adversary who breaks X25519 during the handshake and holds both cards passes for either side: the card
    carries the KEM algorithm only and no key ([#258](https://github.com/jimichi-org/jimichi/issues/258));
  - with -renew-every 0 the KEM enters once per session: whoever took the key tree from memory reads on until a
    new handshake;
  - what was recorded before the measure was on, sessions with -e2e-kem none and GOST stay classical
    ([#260](https://github.com/jimichi-org/jimichi/issues/260));
  - the mailbox tells the handshake from data, as before, and now sees that the measure is on: five records a
    side with the number of a part and a common E ([#137](https://github.com/jimichi-org/jimichi/issues/137));
  - identities are not hidden from whoever broke the curve, as in the classical KK. That adversary, like the
    holder of the identity key of either side, can check that records belong to a pair of cards; for kk2 now
    without an ephemeral key as well, by its tag;
  - one lost part, if the mailbox held a single copy of it, costs the 60 s wait for kk2 and a new handshake,
    under 70 s in all with a round trip of up to 5 ticks at a rate of 200 ms (counted on a model of the ticks, not
    measured). In the classical handshake a copy more often makes up for the same loss: a single record has
    more of them. Nothing is sent again: a resend on silence would be called for by the mailbox;
  - the holder of a card can queue records of its own: each costs one Agree and one DeriveKey and touches
    neither the assembly nor the seed. Whoever knows the identity key of either side, or broke the curve,
    makes valid tags and can burn a handshake, which starts over at once. A mailbox can hold one part back or
    hand out valid parts of an old kk1 between the new ones: the denial of service it has anyway by handing
    out no kk1;
  - a container and a card made without a KEM do not work with one: the container opens with -e2e-kem none
    only, and the hybrid takes a new container and a new introduction;
  - with a 60 s wait for kk2 the request period is at most 1.5 s: the handshake needs up to 40 periods
    of the slower client. A client checks its own period only: an initiator with a shorter wait than 40
    periods of its peer can start over without end, with no session and no error;
  - there is no ready proof of KKhfs itself with X25519 and ML-KEM, the argument is a composition. The
    symbolic model ([formal/README.md](../../formal/README.md)) covers the secrecy of the session keys with
    either X25519 or ML-KEM given to the adversary, not the agreement of the two sides on the transcript,
    the parts or their tags ([#138](https://github.com/jimichi-org/jimichi/issues/138)). Conformance to
    FIPS 203 is not claimed, and the client keeps the same library copies as a node (CRYPTO, "Known gaps");
  - the cost of the handshake and the lag of the request after the last part are not measured, the
    conversation series ([#23](https://github.com/jimichi-org/jimichi/issues/23)) is planned.
- A peer entry is checked once at admission under the existing time policy: roster membership, certificate and descriptor
  lifetime, and current inconsistency refusal. The handshake receives an independent snapshot
  of public fields. Later cache replacement, expiry or refusal does not change that snapshot
  or revoke live links. Existing deadlines and lifetimes bound continued use; trust is not
  continuously revalidated.
- The production link profile runs Noise transitions through provider HandshakeInfo, NoiseDH and NoiseKDF2
  and a shared CipherState. These are distinct from legacy contextual Agree, MixKey and DeriveKey, retained
  in the separate compatible profile of the classical end-to-end KK with exact previous bytes; the hybrid
  end-to-end handshake runs through the production profile. c25519 uses the custom JimichiXChaChaPoly name,
  and the hybrid handshake adds the hfs modifier and 25519+MLKEM1024 to it; GOST combines JimichiVKO1,
  JimichiKuznyechikMGM and Streebog256, VKO with UKM=1 (a departure from the recommendation of RFC 7836,
  4.3.1, argued in CRYPTO) and separate public-key and agreement-output sizes. The combinations are
  custom; stock Noise interoperability is not claimed (CRYPTO).
- A noisevectors build runs Cacophony through public NewNoise and SplitTransport and production
  initialisation, hashing, KDF, CipherState and Split. The adapter changes only deterministic
  ephemeral generation, standard ChaChaPoly and cipher metadata. This checks the real transitions,
  unlike replacing the symmetric backend separately. Frozen fixtures check the custom
  combinations separately. This is no independent composition proof. The setup has a symbolic
  ProVerif model ([formal/README.md](../../formal/README.md)): perfect primitives, no cache size
  and no copies of the key on the heap; the link handshake has no formal model.
- The generic production noise API accepts a complete handshake message or transport ciphertext
  of at most 65535 bytes; a 16-byte tag permits at most 65519 transport plaintext bytes. The bound
  includes keys and tags, not associated data; oversize input changes no state or nonce. link
  accepts only its own sizes: a frame of 528 bytes (a 512-byte cell and tag) and a handshake message
  of 2112 bytes. A nonce is a
  zero prefix followed by LE64(n); MaxUint64 is not used. Success advances the counter;
  authentication failure does not.
- A failed noise message or Split preserves prior state and ownership, but for a refusal of the
  second message of a hybrid handshake, which closes the state of the initiator (CRYPTO). Close and
  Destroy are idempotent. Static keys are borrowed and their owner must keep them live until the handshake
  ends. HandshakeState does not support concurrent operations. secmem does not erase inaccessible
  copies inside AEAD, HMAC, HKDF or big-integer libraries; complete heap erasure is not claimed.
- Dial, DialPeer, Accept and AcceptWithConfig take socket ownership at entry: any configuration,
  handshake or transport-construction error closes it; success transfers it to Conn. Fragmented
  reads are valid; a partial write is not resumed. Truncation, write or authentication failure,
  required I/O deadline failure and a key at its message limit close the entire link and both ciphers.
  Later calls return the first terminal error without I/O. ErrUnconfirmed is a nonfatal
  exception. These failures give no availability against a neighbour that breaks the connection.
- There is no version negotiation or automatic fallback. A link takes one version, 7 with the
  KEM or 6 without it, and rejects the other of the two and the former 0, 1, 3, 4 and 5. A
  node or a client with another -link-kem builds no link with the network. Nodes, clients, helpers and
  observers update together;
  the cell version, cards and end-to-end records do not change. A full rollout, suite switch
  or rollback needs a complete verified-cohort stop barrier: clients, then relays, every old
  pod gone before new startup, and fresh enrollment. Unexpected workloads or unhealthy nodes
  abort the procedure; unrelated workloads are never deleted automatically. A rolling restart
  does not replace the barrier (ARCHITECTURE, "Deployment").
- All five relays and both clients select their suite with explicit arguments from ConfigMap
  jimichi-config. Separate delivery evidence checks c25519, GOST and c25519 restoration through
  the complete barrier; restoration is attempted even after GOST failure without masking that
  failure. This proves deployment and conversation for the named suite, not an experiment or
  every attack. Historical numbers apply only to their stated original revisions.
- Frame keys and hop keys do not change while the link and circuit live, so a key from a memory dump
  opens everything that passed under it. Only the number of messages is bounded (CRYPTO, "Message limit
  of a key"). On GOST a link closes after 2^28 frames under one key and a circuit after 2^27 cells one
  way; on c25519 the limits are 2^64 - 1 frames and 2^60 cells. The second GOST limit comes first
  unless padding prevails on the link, but within the default circuit lifetime, 24 h, only at more than
  1553 cells a second without a pause. A circuit that reaches a limit closes: cells and replies on
  their way are lost, and its end shows on the links. On a link with padding an end at the hop limit
  also gives away about how many cells passed in the direction that reached it, and so the share of
  padding there over the life of the circuit. A change of keys within links and circuits is planned
  ([#58](https://github.com/jimichi-org/jimichi/issues/58)).
- The baseline without node authentication (-auth=false) extends a circuit to any address named
  in the setup cell, and its links between nodes are anonymous: they hide headers from a passive
  observer only. Its client takes the unverified keys of every hop from the entry alone, and a
  node serves them only when started with -advertise and -peers. No experiment block compares it
  with the authenticated configuration. The lab harness works without certificates as well: its
  nodes have no roster, the links between them are anonymous, and its clients get the node keys
  from the harness.
- The entry serves the bundles of the listed nodes it holds. It cannot alter them, since an altered
  bundle fails the check and counts as left out, but it can withhold the mirror: before
  its first circuit the client then exits and draws another entry at its next start, and on a rebuild
  it asks the same entry again until it exits after 10 min (ARCHITECTURE,
  "Choice of the chain"). It can also leave out up to -missing listed nodes (one by default), and
  the chain is then drawn among the rest; a listed bundle that fails the check counts against the
  same bound. By the rule of the testbed's echo client, which pins no exit (five nodes, chains of
  three, two rogue nodes), both ends of a chain are
  rogue with probability 2/5 x 1/4 = 0.1 when no node is left out, and 2/5 x 1/3 = 2/15 when a rogue
  entry leaves out one honest node: the exit is then drawn among three nodes, one of them rogue.
  Both values are computed and sampled (EXPERIMENT, block 3). The entry also sees when a client
  prepares a circuit: the request for the descriptors precedes the setup.
- A node that withholds its descriptor from the others removes itself from their mirrors, and
  they extend no circuit to it. When more nodes do so than -missing allows, the mirrors of honest
  nodes no longer satisfy a client and only the mirrors of the withholding nodes do: for the
  testbed's echo client, with two such nodes of five and -missing 1 three attempts of five are refused, one
  in ten chooses a chain that fails at setup, with an honest node before the other withholding node, and
  every chain that comes up enters through one of the two and ends at an honest node (EXPERIMENT, block 3).
  So -missing has to be at least the number of nodes assumed to misbehave, and a larger value gives a rogue
  entry more room to steer. There is no directory signed by several parties that would settle which nodes
  exist. The withholding has to be from all: a node with -consistency that holds no entry for a peer adopts
  that peer's statement from another peer's mirror, so a node that withholds its descriptor from some peers
  only is mirrored by them through the others (ARCHITECTURE, "Descriptor consistency"), at the latest W
  after the first of them lists it (W is in the next item). In three cases such a node can be missing from
  some honest mirrors for longer:
  - W is longer than 228 s, with a larger -consistency-every or a larger roster;
  - a second roster node acts together with it and carries its statements in its own mirror after
    they were due for renewal: a node does not take such a statement from the peer it is about, but
    does from the mirror of another;
  - its statement ends with its certificate and was first taken less than W + 126 s before that end,
    327 s on the testbed.
- A node can sign different onion keys for different peers. With -consistency (the default) nodes
  read each other's mirrors once a minute, and two signed descriptors of one node that break a
  consistency rule become a proof: the node is refused by every honest node and by the client
  (ARCHITECTURE, "Descriptor consistency"). What remains is a bound, not zero:
  - one verifier accepts at most two onion keys of a node at any instant, the adjacent epochs e
    and e+1, which honest rotation needs; across clients whose clocks differ by up to 2 x Skew
    three keys e, e+1 and e+2 are in play around an epoch boundary, for no longer than the
    difference;
  - a two-key window, with some honest mirrors carrying e and others e+1, lasts at most W after
    the newer statement first reached any honest mirror: W = -consistency-every + Skew + 4 x 5 s +
    1 s = 201 s on the testbed, plus 5 s per due peer that stalls before the pass (206 s with one
    such peer), plus whatever the adopting node's clock lags the signer's beyond Skew; the newer
    epoch can take minutes to reach the first honest mirror, but all honest mirrors agree on the
    older one until then;
  - a node can open such a window at most twice per 16 min: on the testbed at most 402 s of every
    960 s;
  - the key that opens a setup cell tells the node which group of mirrors, the holders of e or of
    e+1, the client's entry belongs to: 1 bit per circuit set up inside the window. A mailbox
    links the circuits of one -peer client by its queue and can end a circuit at will, and the
    client rebuilds through the same entry at once, so a mailbox can place a rebuild inside each
    window and collect one bit per window: 2 bits name the entry among the 4 other nodes of the
    testbed in about 16 min;
  - a statement published more than Skew ahead of the reader's clock is not recorded: a node can
    keep such statements out of every record until they come due, when they are live anyway;
  - a wall clock set back by s costs the node a 503 on its own /descriptors until its clock
    reaches its last published, and a re-signing s later; that is so without the check. The clamp
    on published adds only that a rotation by running time while the clock is behind signs
    published no lower than the previous one and the floor, and the 503 lasts until that value.
    Peers drop such a node from their mirrors when s exceeds about ttl/2 minus the mirror margin
    minus the timer period (6 min 54 s on the testbed), until its late re-signing;
  - a node or client with -consistency=false and a node with -auth=false have no protection: that
    is the baseline;
  - the cost at 58 nodes: 232 requests and 7.9 MiB per minute on the network (about 135 KB/s),
    140 KiB per minute per node, against the 58 x 57 = 3306 requests and about 2 MB per 10 min of
    the /descriptor fetches; -consistency-every 5m divides it by five and makes W about 7 min;
  - a refused node shrinks every client's list by one: it is counted apart from -missing, so the
    entry keeps its whole -missing budget over the smaller list; on the testbed (5 nodes, 3 hops,
    -missing 1) a refused node plus one withheld node leaves two others, and the entry fixes the
    chain, where today two absent nodes would exceed the budget. A node that gets itself refused
    on purpose plus a rogue entry is two nodes, outside this item; while a refusal is live and the
    node is not yet removed from the list, -missing 0 is advisable;
  - two colluding nodes are other items: rogue nodes and the correlation attack.
- The node list of a client is static: there is no node discovery and no directory. The setup
  cell bounds a chain at four hops on c25519 and three on GOST. The roster a node accepts bounds
  the network: 4 KiB hold 58 nodes of the testbed address form on c25519 and 57 on GOST.
- A node that refuses or breaks the circuits it does not like decides which chains survive. When
  the entry gives no usable mirror or the link to it fails before the first circuit, the client
  exits and draws a new chain at its next start. A setup refused by any node of the chain, the
  entry included, only ends the circuit, even the first one: the same process rebuilds it through
  the same entry and changes its middle hops up to 2 times (the next item). The client keeps no
  account of failures, so rogue nodes can raise the share of surviving chains that run through
  them. This selective denial of service is neither prevented nor measured.
- A -peer client does not exit when a circuit ends but rebuilds it through the same entry from a
  fresh mirror of that entry (ARCHITECTURE, "Choice of the chain"): first the same chain, and new
  middle hops only when that chain cannot be dialled (the mirror lacks one of its nodes, the
  connection to the entry fails, or two circuits in a row through it ended before the first
  reply), at most 2 times per process; after that it dials its last chain again and again. A
  close by the far side, a reply timeout, a refused reply and a failed setup all fall under the
  one rule. So a rogue entry that closes every circuit with an honest middle hop before the first
  reply, or refuses it at setup, gets at most 3 draws of the middle hop per process: the first
  and two more.
  Past that it can only stall the conversation, which it can do anyway. The bound on the testbed
  (five nodes, chains of three, the mailbox on relay-5, two rogue nodes among the other four,
  -missing 1), with an honest mailbox:
  - the entry is rogue with probability 2/4 = 1/2;
  - such an entry leaves one of the three possible middle hops, an honest one, out of its mirror,
    so every draw is between its colluder and one honest middle hop, 1/2 each;
  - the colluder ends up as the middle hop with probability 1 - (1/2)^3 = 7/8 under a rogue entry
    and 1/2 x 7/8 = 7/16, about 0.44, overall;
  - for comparison: a single draw without a rebuild gives 1/2 and 1/4, a full mirror 1/3 and 1/6,
    and without the bound on rebuilds the entry would get its colluder with probability 1 and
    1/2.

  The value 7/8 is checked by enumerating every outcome of the draws (a cmd/client test). With the
  middle hop the entry learns which mailbox the client uses.

  The far side drives the redraws as well: a rogue mailbox, or an active attacker on the links of
  the chain, leaves every request through an honest middle hop unanswered, and two silent circuits
  in a row count as a chain that cannot be dialled. With a rogue mailbox and an honest entry (the
  mailbox and one other node rogue, k = 2; 3/4 on the testbed) every draw is among the three other
  nodes of a full mirror, the colluder one of them, so the colluder becomes the middle hop with
  probability 1 - (2/3)^3 = 19/27 per process instead of 1/3, and 3/4 x 19/27 = 19/36, about 0.53,
  instead of 1/4 overall. The middle hop sees the entry, so the rogue mailbox learns the entry node
  of its client. The value 19/27 is checked by enumeration as well. With a rogue mailbox and a rogue
  entry the middle hop is always honest.

  A process that cannot build a circuit for 10 min exits with code 1, and the new process draws a
  new entry, but also a new identity that has to be introduced again. The bound holds per
  process: a long-lived client changes its middle hops at most 2 times, even when an honest
  middle hop has gone for good. Across processes it bounds nothing: a rogue node that stalls the
  conversation for 10 min makes the client exit, the restarted client draws with a fresh budget,
  and every introduction after such a restart keeps the pairs whose chains survived. Which
  processes survive is the same unmeasured selective denial of service (the item above).
- With cover puts (CoverPuts) each side of a conversation puts one record into the peer's queue
  and fetches one from its own on every tick, so nothing works off a backlog: every tick on which
  a side does not fetch (a rebuild of its circuit, a pause or a missed tick of its process) leaves
  one more record of the peer in its queue, and every later record of the peer waits that many
  ticks longer. A tick on which the peer puts nothing (its window full, its own rebuild) takes one
  off. The backlog is bounded by the queue depth (-mailbox-depth, 16 by default): puts past it are
  refused with 10 and the peer goes over to stall mode (a refused message is sent again, possibly
  out of order), so a record waits at most 16 ticks longer, 3.2 s at a rate of 200 ms. Without
  cover puts the queue drains between messages. This holds with `-drain-every 0`, the default.
  With `-drain-every D` (4, 8 or 16) every D-th request of a circuit goes without a put, and the
  backlog is drained within D x B ticks (B at most the queue depth) at the price of 1/D of the
  put throughput; with a -mailbox-depth above 16 the bound grows with the depth, and
  -mailbox-records has to grow with it: a depth of 256 at 1024 queues takes 262144 records, 98 MiB
  when all are full. The memory limit of the node has to cover them with room for the collector, and
  the 128 MiB of the testbed pod do not (an estimate, not measured): strangers who fill the queues
  would get the node killed, and every queue with it. A lower -mailbox-queues satisfies the rule as
  well: a depth of 256 with 64 queues fits the default 16384 records. A client with D > 0 is told
  apart at the mailbox by its requests without a put (ARCHITECTURE, subsection "Conversation", drain).
- Without cover puts (-cover-puts=false) a tick that seals a record (a message, a keepalive dummy
  or a record the session asks for, the responder's ask and the initiator's answer to it
  included) sends after the seal, while other ticks send at once: the lag of the request after the
  tick can mark the ticks with a record, and among them the ticks with a message, to an observer
  of the entry link. Some of these seals can be called for at a moment an adversary picks, and
  seen at the entry together with an observer of the link:
  - at the initiator, by the mailbox: the confirming record follows the moment it hands out kk2, and
    an ask it hands out buys an answer, up to 2 per epoch;
  - at the responder while it is unconfirmed, by the mailbox, which spoils a reply, or by any node
    of its circuit, which ends the circuit: up to 2 asks per epoch;
  - at the same responder with messages waiting, by the mailbox, which holds back the initiator's
    records: the responder seals the first message on the tick after it opens one, with no ask;
  - at a confirmed responder with messages waiting, by the mailbox, which hands out a kk1 or a part of one it
    withheld before: the messages then wait and are sealed from the next record of the initiator on, which the
    mailbox holds back, and after a part from the 32nd reply on: up to 3 times per epoch;
  - at the same responder after 90 s in which no reply told the outcome of a put, by the mailbox or a node of
    its circuit: the messages are sealed from the 32nd reply after that on, which either can hold back: at
    most once in 90 s, with no limit per epoch;
  - at a stale responder, by the mailbox, which hands out a record of the initiator it held back: the next
    record is sealed on the tick after it opens, a message or an overdue keepalive, at most once per 90 s of
    withheld records;
  - at either side with messages in flight, by the mailbox, which refuses their puts: one new seal per
    refusal, and the message that waits longest then goes as copies, so nothing more is sealed until the
    mailbox stores it or until 30 s after the last sealed record, when it is sealed anew: one more seal
    every 30 s for as long as the refusals go on. A refused dummy is not sealed again, so a refusal tells the
    mailbox a message from a dummy;
  - at either side, by the mailbox or a node that holds the replies back until their timeout: the records
    without a reply are sealed again after a silent circuit, from the first request of the new one on, each
    once per circuit and so at most once in 11 s, with no limit per epoch;
  - at either side, by the mailbox or a node that keeps the outcome of the puts unknown until 30 s after the
    last sealed record: the records put as copies are sealed again. The first goes when a keepalive would be
    sealed anyway, or with the first request of the next circuit if a node has closed this one, the others, at
    most 15, from its 01 on, one per tick, a moment the mailbox or a node can pick by holding that 01 back.
    Each at most once in 30 s, with no limit per epoch;
  - at either side with new messages waiting behind copies, by the mailbox or a node that keeps the outcome of
    the puts unknown and then lets a good reply through: the messages are sealed from the 01 of the last
    copied record on, one per tick, with no limit per epoch;
  - at both sides in every renewal of the keys, of a pair that says nothing too, by the mailbox, while a node of
    the circuit can hold the reply back: the last part of the initiator's message, once handed out, makes the
    responder seal the parts of its answer, the last part of the answer makes the initiator seal one record under
    the new keys, and that record makes the responder seal one of its own, these two once per renewal. The parts
    of the answer are sealed in a pass at once and, while a part of it is withheld, in one more pass every 10 s
    until the renewal completes or the keys reach their age, -renew-every + 15 min. No limit per epoch;
  - at the initiator, of a pair that says nothing too, by the mailbox, while a node of the circuit can hold the
    reply back: the parts of its first message are sealed P (-renew-every) after the last renewal ended or, in
    a new session, with the first record of the confirmed responder if P has passed by then. The mailbox delays
    either by what it withholds, the confirming record of the initiator included, so it picks this moment too.
    Until a part of the answer comes, a pass follows every 10 s, with no limit per epoch.

  A spoiled reply and a closed circuit call for no seal of a waiting record at their moment, a message or a
  dummy: the same bytes go out again until 01 or the keepalive (ARCHITECTURE, subsection "Conversation",
  Unknown outcome). A dummy gets a new record in its place as a message does, so the number of new records
  does not tell them apart. Marks from asks, answers and old kk1s are thus bounded per epoch, from refusals by
  the messages the mailbox stores in between or the 30 s the copies last, from held replies by the 10 s each
  takes, from copies by the same 30 s, from messages that wait behind copies by the number of messages, and
  from renewals by the pause P between them and the 10 s between two passes of one; marks on both sides still
  link the two entries. With cover puts, the default, a record is sealed on every tick while the
  session can seal: the ticks of a handshake and of a stale session seal nothing, nor do
  those with a copy or with a full window. A drain slot does the same work of sealing as an ordinary tick in
  the same state. A record opened right before a tick delays the request by a time that depends on its
  number, with cover puts as well (CRYPTO, "Hash ratchet", the cost). A record that does not open costs the
  same descent, so with a forged number the mailbox picks both the moment and the size of the delay, up to
  65 DeriveKey per reply, and up to 2 x 65 DeriveKey and two Open while a renewal holds the next receiving
  keys, a time the mailbox can prolong by holding records back. A kk1 or kk2 handed out right before a tick
  delays the request by the key
  agreements and the preparation of leaf 0 (64 DeriveKey), once per accepted handshake, with cover puts as
  well; a new kk1 at a restart is written after the send and does not delay the request of its tick, except
  after a failed kk2, where it is written when the reply is handled (ARCHITECTURE, Epochs). A forged kk1
  costs the responder 2 Agree per reply in any state of the session, a forged kk2 costs the initiator as
  much while it waits for kk2; a forged part of the hybrid handshake costs 1 Agree and 1 DeriveKey. The
  heavy work of the hybrid falls on the last of the five parts, and the mailbox picks its moment: at the
  responder the KEM, 6 agreements and six tags, at the initiator the KEM, 3 agreements and one tag, the
  check of the part itself included. The other 3 agreements of the initiator, its KEM key and the five tags
  of kk1 are done when kk1 is written, at a restart by the timer after the send. The size of the lag, on a
  slot as well, is not measured; the conversation set records it only descriptively (EXPERIMENT, block 1).
  Sealing a dummy record on every tick or sending at a fixed offset after the tick would keep the switch a
  pure baseline; neither is done.
- The mailbox removes a record when it hands it out, and the conversation driver does not put a record again
  once a copy of it got 01: a record whose every stored copy is lost in fetch replies with the receiver's
  circuit is gone (ARCHITECTURE, subsection "Conversation", Rebuild). A real message is then lost; a lost
  kk1 or kk2, in the hybrid one part of them too, costs the 60 s wait for kk2 and a new handshake; after a
  lost confirming record (the initiator's first record after kk2) the responder sends no real message until
  the initiator's next record opens. Without cover puts the responder asks for a new record after a lost
  fetch, and the recovery takes a few ticks from the moment the loss is noticed and there is a circuit
  again. The answer goes no sooner than 2 s after the last record the initiator sealed. An unparsed reply is
  noticed at once, so there the answer waits out most of these 2 s and the recovery takes up to about 2 s
  and a few ticks; the end of a circuit adds the rebuild (a pause of 1 s, doubling up to 60 s after
  failures, and the dial); a circuit that goes silent adds the reply timeout of 10 s before the rebuild. If
  the ask or the answer is lost too, the ask is repeated 10 s after the mailbox stored it, and if its
  circuit went silent as well, the timeout and the rebuild are added again. There are at most 2 asks and 2
  answers per epoch, after that the keepalive remains, up to 30 s. Until 01 the ask is put as copies on
  every tick.
- A circuit of the receiver that goes silent loses up to one record per request until the reply
  timeout: the mailbox removed them when it handed them out, and they are not sent again
  ([#84](https://github.com/jimichi-org/jimichi/issues/84)). A confirmed session survives any number of
  such circuits up to the bound on the age of its keys (the renewal of the keys below), and with
  -cover-puts=false circuits closed before the reply timeout and late replies as
  well: copies end 30 s after the last sealed record. If the requests do not reach the mailbox either, the
  peer goes stale after 90 s: a stale initiator starts a new handshake, and a confirmed responder refuses it
  until it goes stale itself or its keys are older than P + 7.5 min. The messages of the responder wait for the
  new session, up to about 4 min from
  its return (ARCHITECTURE, subsection "Conversation").
- A message stored under a session the initiator holds no more is lost, and its sender does not learn of it
  ([#84](https://github.com/jimichi-org/jimichi/issues/84)). It happens in these cases:
  - an initiator restarted under the same identity loses what the responder sealed or put as a
    copy before the new kk1 reached it, and with cover puts one message more, if the mailbox had refused it:
    its copies go on after the kk1;
  - a restarted responder loses what the initiator sealed before it went stale, up to 90 s of messages;
  - when the age of the keys is over, what waited in the queue under them is lost, and what the side whose keys
    end later sealed before the new handshake reached it;
  - a responder back within about a round trip of the 90 s without the mailbox may have a message on its way
    when the initiator goes stale;
  - with a queue deeper than the default 16 a responder back after 90 s without the mailbox may seal messages
    before it comes to the kk1 behind the old records;
  - a responder back while the initiator, gone stale meanwhile, has no circuit itself may seal messages after its
    32 replies: the full queue had no room for the kk1, and the initiator lost its circuit before there was any;
  - a responder whose 32 periods are shorter than a period of the initiator and two round trips (at 200 ms, a
    round trip above 3 s) may seal messages before the kk1, or its next part, reaches it;
  - a mailbox can have messages sealed under such a session: when it has made them wait 3 times in an epoch by
    old kk1s, or when it withholds a data record of the initiator and hands it out after the new kk1. It can drop
    them as well.
- A step of the wall clock counts as time that passed. After one forwards by 30 s or more a side without cover
  puts seals its next record on the next tick, and after one by 90 s or more the messages of a
  responder wait for 32 replies, 6.4 s at 200 ms and 96 s at 3 s. Whoever can set the clock of the host, over
  NTP without authentication for one, picks that moment. A step backwards changes neither, since the running
  time counts as well (ARCHITECTURE, subsection "Conversation").
- There are no guard nodes: the client draws a fresh entry for every process, and its rebuilds go
  through the same entry. The exit is pinned to the mailbox, so under an honest mailbox both ends are
  never rogue, and under a rogue one the entry is rogue as well with probability p = (k-1)/(N-1), 1/4
  for two rogue nodes of five (EXPERIMENT, block 3). By the rule of the testbed's echo client, which
  pins no exit and draws an entry for every circuit, p = k(k-1)/(N(N-1)), 0.1 for the same numbers.
  Over c independent draws (processes, or circuits for the echo client) the chance that at least one
  had both ends rogue is 1 - (1 - p)^c, which grows towards one with every restart of the client.
- Only the exit notices a loss at the start of a circuit: every other node takes the first forward
  counter as it comes, and from then on a gap closes the circuit. A rogue entry can remove the
  first k cells, and a rogue exit reads k from the first counter it gets and answers the missing
  cells itself: with cover to the testbed's echo client, with forged mailbox replies to the client,
  whose tags start at 0 on every circuit. Neither the honest middle hop nor the client then closes the
  circuit. Such a pair holds both ends and can link the circuit by time without this; here it gets
  an exact link that does not depend on -period. Closing it takes a first counter that both ends
  of every link derive, a change of the wire format that is not made.
- A node keeps a peer's descriptor until it expires. After a peer restarts, the mirror serves its
  previous bundle for up to the descriptor lifetime (20 min), and circuits through that peer fail
  at setup: the new process holds another link key and does not pass the link handshake. A
  rotation of the peer's onion key has no such effect: the peer holds the replaced key until
  that bundle has expired.
- Whoever installs a roster chooses which hosts a node polls on the info port: the node sends a
  GET for /descriptor to port -peer-info-port of every roster address when its entry is due,
  and goes on asking, with a 5 s pause between passes, for as long as the peer is missing or the
  entry stays due, which includes a peer that still serves the descriptor it has not signed
  again. A pass asks such peers in turn, each within the 5 s fetch timeout, so no roster address
  is asked for /descriptor more often than once in 5 s; with -consistency the node also sends GET
  /descriptors/peer once per -consistency-every (1 min) to four roster peers drawn at random, the
  refused ones excepted (ARCHITECTURE, "Descriptor consistency"). A roster names every host once,
  so the bound holds per
  host as well, but only per spelling: a host reached under several names, or under a name and
  an IP address, gets one request per such address in a pass. An address whose answer does not
  verify is asked in every pass. A peer whose entry ended with its certificate is asked once a
  minute from then on, until the node restarts. The addresses are IP literals and DNS names only,
  and an answer counts only if it verifies under the roster's anchor.
- A link is covered by own-clock sending only if the node sending on it has the measure turned on.
  The client cannot check that the nodes of its chain do: a node without the measure carries the
  timing onwards, and the protection is gone on its outgoing links.
- A node does not mix and gathers no batches: it changes the order of cells neither within a
  circuit nor across circuits. Without measures a cell leaves at once or, with own-clock sending,
  one frame per tick in the order of arrival. With -delay every data cell waits an exponential time
  of mean -delay, but never leaves before the one ahead of it in the same circuit and direction;
  under a dense flow the wait is longer than the draw, and a burst of k cells leaves in H_k groups
  on average, the last at about μ H_k. The measure only blurs timing and mixes nothing; it makes no
  claim of unlinkability. A delay without padding does not change the number of cells: with an
  observation window much longer than the mean, the counts per window are almost the same.
  In the recorded series (EXPERIMENT, block 1, "Results of the node delay level") a mean of 33.25 ms per
  stage left the linking nearly as without protection, AUC 0.973 at 10 ms and 1.000 at 100 ms for an
  observer who knows the mean delay: at this mean and load, without own-clock sending, -delay added
  latency and gave no protection against this attack; larger means were not measured. The setup
  control cell, padding, and the opening and closing of connections are not delayed ([#43](https://github.com/jimichi-org/jimichi/issues/43)).
  The measure is off by default and in the stand's manifests; the client cannot check that the
  nodes turned it on. Mixing with reordering across circuits is planned ([#82](https://github.com/jimichi-org/jimichi/issues/82)).
- With -period and -delay together a circuit holds up to 2 x -queue + 2 cells per direction in
  memory.
- With -delay and no -period a node does not wait for a slow next node: a stall longer than about
  -queue cells closes the circuit instead of holding back the previous node.
- -delay is at most 400 ms: with a larger mean the replies of a conversation and mailbox client
  would run past its reply timeout of 10 s; the client window formula of -peer has no delay term.
- Every circuit runs over a connection of its own, and a second setup on a link that already
  carries a circuit is dropped. Otherwise a second timer on the same link would double its frame
  rate and give away the number of circuits.
- There is no isolation per contact. A -peer client has one contact per process, one circuit and
  one queue; a second contact needs a second process. Circuits and queues per contact are planned
  ([#96](https://github.com/jimichi-org/jimichi/issues/96)).
- Without own-clock sending the exit's reply leaves once the request is handled, and at once for a
  cover cell. A mailbox reply has a constant length, but the work per request is only bounded,
  not constant (ARCHITECTURE, "Store"): the difference of microseconds enters the moment of the
  reply when the exit forwards at once. On the testbed the exit sends on its own clock.
- The mailbox sees both circuits of a conversation and links them through the queues: per
  circuit the fetch capability F in clear, the put queue, the time of every request, the outcome
  of a put, the kind of a record (kk1, kk2, data), its number, of a hybrid handshake the number of
  a part, and the copies of one record.
  Together with the entries it gets the graph of the pair, and together with an observer of the
  links of both entries it may link client-a and client-b by a correlation attack. How well such
  an attack does is not measured: the correlation numbers in [RESULTS](RESULTS.md) describe the echo topology. The external
  observation of the entries of a conversation is implemented by the set `cmd/lab -set
  conversation` (EXPERIMENT, block 1), its series is planned
  ([#23](https://github.com/jimichi-org/jimichi/issues/23)); the joint view of the mailbox and the
  entries is not measured. Queues without a lasting identifier
  and circuits per contact are planned
  ([#84](https://github.com/jimichi-org/jimichi/issues/84),
  [#96](https://github.com/jimichi-org/jimichi/issues/96)).
- The exit of a -peer client is pinned to the mailbox: a rogue mailbox is in every conversation of
  its clients, and with a rogue entry it holds both ends of the chain with probability
  (k - 1)/(N - 1), 1/4 on the testbed (EXPERIMENT, block 3). What such a mailbox knows of the
  route when it follows the protocol is derived from the protocol: on the side of a -peer client
  it names only the middle hop, 1/3 of the positions (EXPERIMENT, block 3); a rogue mailbox that
  leaves the requests through an honest middle hop unanswered gets its colluder as the middle hop
  with probability 19/27 under an honest entry and so learns the entry (the item on rebuilding the
  chain above). The previous item describes the request view. Block 3 reports request and record
  distinguishability for cooperating mailboxes. Selective refusal remains a protocol calculation.
- Before the session the puts carry handshake records only, so the mailbox sees the handshake
  timing. Put times, public record kinds/numbers, outcomes and repeated bytes are observable.
  Without -cover-puts these are activity features, not direct real/dummy labels or exact source
  message times/counts: keepalive can produce dummy records, while sticky copies repeat one record
  in several requests. The exception, with cover puts as well, is a responder before its
  confirmation: until the mailbox has handed out an initiator data record of the epoch intact, it
  knows that the responder's data records are dummies. Block 3 computes q from actual labels, not
  from put presence alone. Production Keepalive defaults to 30 s; the primary matrix explicitly uses
  1 s and the separate descriptive controls explicitly use 30 s. With a round trip longer than
  W x rate, ticks without put show.
  A refused put shows the contact and the mailbox that the other side does not fetch.
- Recovery after a compromise is bounded (CRYPTO, "Renewal of the keys"). Whoever copied the memory of a client
  once and lost access stops opening records after the next renewal of the keys, or after the one that follows if
  the copy was taken in the middle of a renewal: about a minute and two renewals while records are delivered.
  Under any delay the time is at most 2(P + 15 min), where P is -renew-every: 32 min with the defaults, 50 min at
  10m. Whoever substitutes records without the identity key can make renewals fail, and then the same bound
  holds. Whoever also took the identity key and substitutes records instead of only reading them stays in the
  conversation ([#160](https://github.com/jimichi-org/jimichi/issues/160)). Lasting access to the device is not
  covered.
- The times of a renewal count by the wall clock and by the running time of the host, whichever ends first. The
  client looks at them on the ticks of the conversation, so the bound is exceeded while it cannot act: a sleeping
  host or a stuck process holds the keys until the next tick. A machine paused and resumed with neither clock
  moved forward holds them longer by the length of the pause. Setting the wall clock forwards past the bound
  costs one handshake.
- If the copy holds the state of the random generator of the process, the first renewal may not help: the times
  count from the moment the kernel renews the key of its generator, up to 60 s after the copy on Linux 6.12.
- Keys older than P + 15 min are erased even if a renewal did not complete, and a new handshake follows;
  messages under the old keys that still waited in the queue are lost. So a confirmed session survives silent
  circuits only while they are silent for no longer than what is left of that time, and two long silences in a row
  share it. When -renew-every is 0 at the initiator alone, the responder erases its keys once every P + 15 min,
  and what the initiator puts until it goes stale is lost each time, up to 90 s of messages. With two different
  values other than 0 the side with the smaller P erases its keys sooner in a long outage, and what the other
  side puts under them until it goes stale or takes a new handshake is lost.
- Without cover puts a renewal adds puts: once every P while the answer arrives, otherwise a pass over the parts
  every 10 s until the renewal completes or the keys reach P + 15 min. The mailbox can pick when
  the parts of the initiator's first message, those of the answer and the record each side owes after the change
  are sealed (the list of seals above).
- The longer the request period, the larger the share of requests a renewal takes and the longer it lasts. Under
  load a part takes a place a message would have taken.
- The work of a renewal comes after the request, but the mailbox picks its tick as well, by handing out the last
  part. If it takes longer than the period, the next request is late. By how much is not measured.
- With -renew-every 0 there are neither renewals nor the bound, and a copy of the keys opens every later record of
  the session.
- Whoever holds the recipient's private identity key (KCI), or a mailbox that replays an old kk1 or held back one
  it never handed out, can only reset a session that is absent, unconfirmed, stale or with keys older than
  P + 7.5 min (CRYPTO, "End-to-end layer"). It gives no content: the responder seals no message before a record of
  the initiator. The conversation stands until the initiator goes stale, and a new handshake after that.
- The private half of e_I, and in the hybrid the ML-KEM seed too, stays in the memory of the initiator until
  kk2 comes. A mailbox that does not store kk1 keeps it there for up to 7.5 min from the writing of kk1, and
  one that stored it and does not hand kk2 out for 60 s; then the initiator erases them and starts over with
  new ones. A memory dump within that time gives them together with the identity key, and all of it opens
  the session this handshake has yet to establish. The 7.5 min are counted on the wall clock and on the
  running time of the host, whichever is first, the 60 s on the running time alone. The client looks at them
  on the ticks of the conversation, so the limit is exceeded while it cannot act: a sleeping host, a frozen
  process and a loop held up in a call keep e_I until the next tick, and a machine paused and resumed with
  neither clock moved forward keeps it longer by the length of the pause.
- Denial of service: any node of either circuit or the mailbox stops the conversation while it
  keeps at it. Once it stops, the conversation recovers by a rebuild and a new handshake within
  about 5 min: up to 60 s until the next attempt to rebuild, then at most 2 x 90 s plus 60 s
  once the circuit is back. Three refused replies within 10 min or 10 min without a circuit end
  the client (codes 3 and 1).
- Exhaustion of the mailbox: N queues that cannot be evicted cost about N/2 setups of short
  circuits per TTL or about N/2 open circuits with about two requests per TTL, for up to 24 h
  (ARCHITECTURE, "Store"); such queues stand in the way of new pairs. The mailbox is the default
  exit, so this applies to every node started without -exit none. Quotas are planned
  ([#84](https://github.com/jimichi-org/jimichi/issues/84)).
- Without -vault the identity and the pin of a -peer client live only in process memory: a
  restart of either client gives a new identity and needs a new introduction
  (scripts/introduce.sh). With -vault the identity and the pin survive a restart, but the client
  comes back locked (the item on the -peer client with a container); the testbed runs its clients
  without it by default, and make vault-demo runs them with it for the time of the demonstration
  and returns to deploy/base. The stopped state after a foreign card is ended only by the operator.
- The introduction trusts the kube API: whoever has pods/log and pods/portforward on the client
  pods can pin any card before the first pin or after a restart of the client. This is the same
  root of trust as certificate issuance. A script, not people, compares the card hashes
  ([#90](https://github.com/jimichi-org/jimichi/issues/90)). With -vault there is no card hash in
  the log, so pods/portforward alone is enough to pin a card before the first pin, and that card
  stays in the container for its whole life, until a new container is made.
- The body of a record is at most 368 bytes, the text of a testbed message at most 363; there is
  no fragmentation ([#68](https://github.com/jimichi-org/jimichi/issues/68)). There are no groups
  and no multiple devices ([#98](https://github.com/jimichi-org/jimichi/issues/98),
  [#93](https://github.com/jimichi-org/jimichi/issues/93)).
- The logs of the testbed clients reach the disk of the node through kubelet: the round trip line
  per message and the counters line every minute give the time and number of messages, and the
  hash of the pinned card in the contact pinned line links the logs of the two clients of a pair.
- The classical end-to-end handshake is a Noise-shaped machine, not an instance of Noise. The hybrid one
  follows the rules of Noise for KKhfs under a cipher name of its own, and no interoperability with stock
  Noise libraries is claimed. The symbolic model
  ([formal/README.md](../../formal/README.md)) covers the classical KK handshake over CryptoProvider with
  the record keys from a hash chain and two records in each direction, the classical renewal of its keys,
  the hybrid one with an abstract KEM for the secrecy of the session keys and not the agreement of the two
  sides, and the key tree at depth 3, all with perfect primitives. The renewal of the hybrid one has no
  model. The GOST composition is checked by a harness matched on c25519 and by a separate Python
  implementation (CRYPTO).
- Deniable authentication between clients is offline only (THREAT_MODEL, "Deniability"). Not
  claimed: online deniability, against a judge acting together with the recipient during the
  session; deniability of metadata: the mailbox sees which circuit puts a record into which queue
  and when, the entry sees the client's address, an observer sees the timing; a transcript
  witnessed by a mailbox or an observer of the sender's link colluding with the recipient; a
  sender's device compromised before the session. The perfect simulation argument rests on the
  symmetry of Agree under one context, which the provider tests and the vectors check, and on the
  transcript holding no other random value. The symbolic model (formal/deny.pv) checks the
  equivalence of the real and the forged transcript as terms, not as distributions.
  `cmd/lab -set deny` shows a forgery on concrete keys and measures nothing.
- The circuit setup cell leaves at once, not on the node's clock. Together with the TCP connection
  opening it marks the start of the circuit on every link, which is the same signal as the moment
  the connection opens.
- Forward secrecy of the circuit layers reaches as far as the life of the onion key. With
  -onion-rotate a setup cell kept by a neighbour opens only while the node holds the key it was
  built for: at most the rotation period plus the descriptor lifetime plus the clock allowance
  (Skew, 2 min) after that key was first published. The rotation period is -onion-rotate, or the
  descriptor lifetime plus the allowance when that is longer, since a rotation waits for the
  release of the replaced key. On the testbed (-onion-rotate 1 h, -descriptor-ttl 20 min) that
  is 1 h + 20 min + 2 min = 1 h 22 min; with the defaults of the binary (1 h and 1 h) it is
  1 h 2 min + 1 h + 2 min = 2 h 4 min. The shortest window a node can be configured for is
  36 min: -descriptor-ttl is at least 16 min and -onion-rotate is not shorter, so the rotation
  period is 16 min + 2 min = 18 min and the window 18 min + 16 min + 2 min. Node memory taken
  after the release does not open the cell. A wire capture cannot be read without the links'
  ephemeral keys while the agreement of the link holds (the item on the suites not being post-quantum).
- The window is counted on two clocks, the wall clock and the running time of the host, and each
  of its two steps, the rotation and the release, happens as soon as either clock says so. The
  node reads them once a second, so each step can come up to a second late. A host that sleeps
  does not extend the window beyond its waking: the first reading after it goes by the wall
  clock. A wall clock set back does not extend it: the running time ends the period. A wall
  clock set forwards ends it early, and clients holding the replaced key are refused. The window
  is exceeded while the node cannot act: a sleeping host and a frozen process keep their memory
  until they run again, and a machine paused and resumed with neither clock moved forward keeps
  a key longer by the length of the pause.
- The window holds only while rotations succeed. A node that cannot make its next key, cannot
  lock its page or whose key pair check (CRYPTO) does not pass keeps the published key, tries
  again every second and counts the attempts (onion_rotate_failed); until one succeeds that key
  has no bound.
- Onion key rotation does not cover: the hop keys of circuits that are alive when memory is
  taken, which open the cells of those circuits, recorded ones included, for as long as the
  circuit lives (24 h at most by default); the link key, which lives as long as the process and
  lets whoever holds it answer links in place of the node, though it opens no layer and no
  recorded link; the working memory of math/big on GOST; heap copies of the secret a setup was
  opened with and of hop keys, those of circuits already torn down included, which live until a
  garbage collection, up to 10 s, and open the recorded cells of their circuit without any onion key
  (CRYPTO, known gaps); on c25519 the HChaCha20 subkeys that Seal and Open of a cell, of a frame and
  of a link handshake message left on the stacks, those of closed links and circuits included, which
  the collection does not erase: they stay until that memory is overwritten, without a term, and on a
  link such a subkey opens every recorded frame under the key of its direction
  ([#39](https://github.com/jimichi-org/jimichi/issues/39)). The copies of a released onion key are erased by a collection right after the
  release; without the measure secret or with `-sweep-every 0` they and the other copies stay longer.
- With -onion-rotate 0, the measurement baseline and the way the lab harness runs its nodes, the
  link key is the onion key as well and lives until the node restarts: a neighbour that kept the
  setup cells can, once the key is stolen, open that node's layers for the time it ran.
- Rotation is the node's own doing and a client cannot check it: the epoch in a descriptor shows
  that the published key changed, not that the replaced one was released. The property holds for
  a node that ran the published code and was compromised later.
- During the grace period every setup costs the node two key agreements instead of one, two VKO
  on the GOST suite (EXPERIMENT, block 6). On the testbed that is 22 minutes of every hour.
- Without node authentication a descriptor carries no lifetime, so nothing bounds how long a
  client or a mirror holds one. A setup built from an unsigned descriptor that is older than the
  grace period is refused, and the client has to fetch the descriptors again.
- Control cell tags live as long as the onion key that opened them. Once their number under a
  key reaches the bound the node refuses new setups under that key: forgetting a tag would mean
  accepting a copy again. With rotation the refusal ends when the next key is published, one
  rotation period later at most; without rotation it lasts until the node restarts. Anyone who
  builds circuits can fill the cache, each tag costing a TCP connection and a link handshake.
  This is a denial of service. At the default setup rate of 0.2 per second one address needs
  about 91 hours to fill the default 65536 tags, n addresses 91/n hours; within one rotation
  period of the testbed that takes about 90 addresses. The estimate holds for every node, since
  each keeps the per-address limits. On the testbed a cell port takes connections from client
  and relay pods only, where the cluster's network plugin enforces network policies (in CI the
  e2e fails without it).
- A tag takes 16 bytes (about 36 bytes of heap) of ordinary node memory per opened control cell
  until its onion key is released, or until restart without rotation. It holds no key, but a
  memory dump gives an upper bound on the number of circuits set up under the keys the node
  holds, and together with the onion key and a kept control cell it confirms that the node
  carried that circuit.
- Node counters (ARCHITECTURE, "Node counters"):
  - by default (-counters off) a node tells nothing about its traffic, and its operator sees neither
    the load nor the refusals by the limits. The exception, in every mode, is a process out of
    resources that open circuits hold. Without locked memory, which a finite RLIMIT_MEMLOCK without
    lockall allows, a rotation fails: onion_rotate_failed and the log show that the node is loaded, and
    so does the epoch of the published descriptor, which anyone on the network can read. Without file
    descriptors the node loses touch with the other nodes: peers and the log can show it;
  - coarse tells bins over 24 h. They carry no guarantee in numbers: the threshold of 128 circuits
    counts circuits, not people, a party that keeps that many of its own open for the whole period
    lifts it, and a sum at the edge of a bin changes with a single circuit. Past the entry one client
    address can hold that many, through four entries. The threshold has to hold at every sample, one a
    minute, so a drop between samples goes unseen, and a node with a quiet hour every day never tells
    its sums. Without -period frames are cells alone, and one active client may make a visible part
    of the sum;
  - exact is what the testbed runs. The counters carry no circuit identifiers, but with few circuits
    a sum describes single ones: with two clients the nodes whose cell counters grow are the nodes of
    their chains, the entries shown by mirror_requests and the mailbox by delivered. Whoever reads
    the node output learns that; the mailbox counters are on loopback only;
  - in every mode the exact sums lie in ordinary memory of the process, and a dump of it shows them.
- Trust in certificate issuance rests on the operator's kubeconfig and the path from the kube API
  through the kubelet into the pod: both the port-forward that carries the request and the
  certificate and the container log that gives the hash of the node signing key take that path.
  kind does not verify the kubelet certificate, so whoever controls the host or its docker network
  can substitute both during issuance and impersonate a node. That is the runtime administrator
  of the threat model.
- While a port-forward to an admin port is open, every local process of the operator's machine
  reaches that port: the port asks for no credentials, and its rule on Host and Origin
  (ARCHITECTURE, "The -peer client") binds a browser, not a program that writes its own headers. The
  scripts of the testbed keep contact cards off command lines and ask the port without a proxy, and
  close the forwards when they end; the operator's machine itself is trusted.
- The names of the relays stay inside the cluster only where the cluster was created with the empty
  networking.dnsSearch of deploy/kind. A cluster created earlier or in another way keeps the search
  domain of its host, and a name that does not resolve as written is then tried with that domain;
  make down and make up recreate the cluster.
- The checks of scripts/e2e.sh in /proc (ARCHITECTURE, "Deployment") show the state of the processes when
  they are read, not between the readings and not for a pod that starts later. The gate
  ContainerCheckpoint closes the request to the kubelet alone: root on the node and whoever controls
  containerd go around it.
- The integrity of the anchor equals write access to ConfigMap jimichi-ca and to the client pod
  spec: whoever can change them decides which nodes the client trusts.
- A certificate is installed once per node process, and re-enrollment, including after the
  certificate expires, needs a restart. Whoever holds the pods/portforward right on a node's pod
  can enroll a fresh node process under a CA of their own before the operator does: clients
  holding the operator's anchor refuse that node, and it stays out of service until it restarts.
  The same right lets them send a node its roster before enroll does, within the window after
  the certificate. The node list of a roster is not authenticated: such a roster must name the
  anchor that certified the node and gives it as peers only nodes whose descriptors verify under
  that anchor, so it can leave nodes out but not add one, and enroll then fails on that node.
  That is operator-level power, the runtime administrator of the threat model.
- There is no revocation beyond not_after and a node restart with a new issuance under a new CA.
  A signing key extracted from the memory of a live node impersonates that node until whichever
  of the two comes first.
- Every node restart needs scripts/enroll.sh, and enrollment needs fresh processes of all nodes:
  a process takes one certificate and one roster. The new process gets a new signing key, no
  certificate and no roster. Until then clients refuse the node and it extends no circuit, and
  readiness does not show it; it shows as a 503 on /descriptor, as cert=none and roster=0 in
  /stats and in the client log.
- Whoever holds the CA key, that is the operator or someone who stole it during issuance, can
  certify an identity of their own for any name and address and, with a position in the network,
  substitute nodes. A node certified by another CA joins no chain of the testbed's echo client while
  the client holds the testbed's anchor and node authentication is on (-auth, the default), which
  a test with real nodes in one process checks (EXPERIMENT, block 3); for the client the choice rule
  is checked over a mirror of real bundles, without the nodes themselves. A client that draws such a node as
  its entry still asks it for its mirror before refusing it, so that node sees the client's address and the
  moment of its start (the test does not model this request). How often a uniformly drawn chain meets the
  nodes of the key holder is computed and sampled (EXPERIMENT, block 3); what each of them knows of the
  route is derived from the protocol (same section). The registered cooperative views and trust cases are
  measured in Block 3. The cost of keeping pairs of honest nodes busy and its effect on the share of chains
  their nodes hold remain open ([#125](https://github.com/jimichi-org/jimichi/issues/125), the node limits
  below). Past circuits stay closed to such a substitution.
- Nodes publish their descriptors themselves and there is no directory: a node can show
  different keys to different roster nodes, and so to the clients of different entries. With
  -consistency the cross-check of the mirrors detects such keys and the node is refused, within
  the bounds of the onion-key item above.
- The clocks of nodes and clients must agree within 2 minutes (the Skew allowance). kind nodes run
  on the host clock.
- On the GOST suite every signature leaves on the heap, until a garbage collection, copies of the
  signing scalar and the one-time number k as math/big: the request, the certificate, every timer re-signing of the descriptor,
  each half of -descriptor-ttl, and the signing at every rotation of the onion key (CRYPTO, known
  gaps). When issuance runs on a Windows host, the CA key stays in unlocked memory of a process
  without dump prevention while it issues.
- The node limits (ARCHITECTURE) give one address at most 32 of the 512 links, 4 connections before the
  end of their handshake, 10 new links per second after a burst of 50 and 0.2 setups per second after a
  burst of 10; an IPv6 /64 counts as one address. The shared caps equal 16 per-address shares of links and
  8 of the 32 connections before the end of their handshake, on both suites. Of these a GOST node works on
  8 at once, counted from the whole first message, and that is two shares: first messages from two
  addresses may take them all. Each does so only for as long as the node works on it, but the next ones may
  follow at once within the link rate of an address, so the places can stay taken; a silent
  connection takes none. The share is not below four because a preceding node is one address for every
  circuit it forwards; a -max-handshakes-per-source below 4 leaves more places to the others and fewer to
  it. Once a shared cap is used up the node refuses new connections. This is a denial of service; each
  slot is held at most until its deadline (2 s for a handshake), the idle timeout or the circuit lifetime runs out. The info port gives one
  address 16 of 256 connections, again 16 shares: with all of them in use clients get no mirror,
  peers no descriptor and the readiness probe no answer until a connection ends, and callers
  behind one translated address share its 16. A pod whose probe keeps failing leaves its Service,
  which carries the cell port as well, so new circuits through that node stop too. The shared cap
  also tells whoever holds all places but one, by whether its next connection is accepted, that
  someone else is connected to the info port at that moment; a client asks its entry there before it
  sets up a circuit.
- A held link costs processor time as well as its place, since a node decrypts every frame before it
  can tell padding from a cell. A link without a circuit gets 8 frames and is closed. One with a
  circuit is read at up to 2 frames per -period after its burst, so whoever floods it with padding
  or cells of no circuit costs at most twice the frames of an honest circuit: 10.5 per second at
  190 ms, 337 from the 32 links of one address and 5389 from all 512, and as many again from the
  links onwards. That is for links held open: a new link has its 8 frames and full burst again.
  One address may open 10 links and set up 0.2 circuits per second, so closing and reopening them
  brings up to about 111 frames per second more at 190 ms: 0.2 x 162 on links with a circuit and
  9.8 x 8 on links without one. A flooded link is slowed, not closed; it ends with the idle timeout,
  which only a cell of its own circuit extends, or with the circuit lifetime. These are products of
  the limits: the processor time of such a load and the delay it adds to other circuits are not
  measured.
- Without -period the frame rate of a link is off, because nothing in the configuration says how
  often an honest neighbour sends. There one link with a circuit takes as much processor time as its
  connection brings frames; -link-frame-rate sets a limit by hand.
- KK authenticates a roster relay and NK leaves the client unauthenticated. Any node can be an
  entry, so every node keeps the per-address limits for both link types. At a
  middle or exit node every circuit that came through one relay arrives from that relay's one
  address, and those circuits share one address's allowance: 32 links and 0.2 setups per second
  with bursts of 10. One client can use it up for every other client whose chain crosses the
  same two nodes in the same order. The testbed runs two clients with one circuit each, so the
  allowance does not bind there.
- One address can keep several such ordered pairs of nodes busy at once. Its own allowance is
  counted at every node separately, so it has the whole of it at each node it enters through. The
  length of its chains is its own choice, not -hops of the clients: a node checks only that its own
  place in a chain is below 8, and the setup cell holds four hops on c25519 and three on GOST, so
  one chain crosses up to three ordered pairs on c25519 and two on GOST. Its 32 circuits held open
  through the same nodes in the same order fill the link allowance of every pair on that path; or
  one setup every 5 s along the same path spends the setup allowance of those pairs as fast as it
  refills. On an otherwise idle network that is, through N entries, up to 3N of the N(N - 1) ordered
  pairs on c25519 and 2N on GOST: 15 and 10 of 20 with five nodes. Where the circuits of other
  clients already take part of a pair's allowance, the address only tops it up and can split its own
  allowance at one entry over several paths, so it keeps more pairs busy than that. A chain that
  crosses a busy pair fails at setup. The client sees only a circuit that ends before its first reply, its
  first circuit included, and two such circuits in a row give one of its two redraws (the bullet on the
  bounded rebuild above). So the address influences which chains survive. A holder of the CA key with rogue
  nodes in the roster can keep the pairs between honest nodes busy and leave the pairs through its own nodes
  free. What that costs in addresses and circuits, and how far it raises the share of surviving chains the
  rogue nodes hold, is not measured: the measurement is planned (EXPERIMENT, block 3,
  [#125](https://github.com/jimichi-org/jimichi/issues/125)).
- A circuit is torn down after the idle timeout and after its lifetime, and the client rebuilds it
  through the same entry.
  The moment depends only on the node parameters and the last cell: with constant-rate sending a
  circuit is never idle, and the lifetime shows only the age of a circuit, which the connection open
  time already shows.
- The cell format uses constant size and replay protection but is not full Sphinx: beyond the
  constant size there is no processing that hides the position of a node in the chain.
- A message has to fit into one cell: at most 444 bytes over three hops on either suite and 428
  over four on c25519. A longer one is refused with an error and not sent, there is no
  fragmentation and there are no size classes. The wire length says nothing about a message only
  because a message never spans cells; fragmentation with size classes is planned
  ([#68](https://github.com/jimichi-org/jimichi/issues/68)). For a -peer client a request is
  always 427 bytes, and the body of a message is at most the 368 bytes of a record.
- Each circuit opens its own TCP connections between nodes and closes them in a cascade when it
  breaks. The open and close times match along the whole chain. Anyone who watches both ends sees
  them, and an active adversary causes them by cutting one connection; nodes sending on their own
  clocks do not hide this. The AUC over cells and the timing mark results leave this signal out.
  Recording the events and the attack on them are implemented (EXPERIMENT, block 2), the series is
  planned and there are no numbers yet
  ([#43](https://github.com/jimichi-org/jimichi/issues/43)); a measure is planned
  ([#65](https://github.com/jimichi-org/jimichi/issues/65), [#66](https://github.com/jimichi-org/jimichi/issues/66)).
- The correlation attack runs in laboratory conditions where the true flow labels are known.
  Transferring the estimates to a real network requires care.
- The baseline passive attack counts frames per window
  on the client-entry link and on the last link between nodes and ranks pairs of flows by Pearson
  correlation, on the forward direction only. The windows of the last link are shifted by the nominal
  network delay, zero on the bare loopback, and for auc_node_offset further by the mean delay the
  measures of the nodes add (EXPERIMENT, block 1); the attack does not search for the shift. Replies
  cross the same links and are not scored. An AUC near 0.5 says that this attack fails, not that another one would;
  the learned correlator is implemented ([flownet/README.md](../../flownet/README.md)), its series is planned
  ([#67](https://github.com/jimichi-org/jimichi/issues/67)). It bounds one family of models at the training
  size of the testbed and is no upper bound.
  On fixed-* the baseline window attack understates linking by construction: the nodes forward at once,
  and a window blurs the constant lag between an entry frame and an exit frame. The lag attack sees it,
  field auc_lag. The published fixed-* rows predate it and read as a lower bound. Whether that holds
  for nodes with a delay and no clock (delay-70ms) is open until a series. For nodes on their own
  clocks neither the lag attack nor the learned correlator is claimed to be stronger than the baseline:
  the first can tie all pairs there, the second is not measured.
  The separate implemented timing-mark experiment (`cmd/lab -set mark`, EXPERIMENT block 2)
  delays one encrypted client-entry connection and scores completed frames into relay 3.
  It uses a known epoch, common loopback clock, six candidates and a fixed code/lag search.
  Its global no-mark randomization p does not bound marked-run wrong attribution. Shared-host
  effects, synchronous backpressure and closure can affect timing evidence. Queue overload or
  a nonresponsive circuit is an availability loss, not demonstrated protection. Passive results
  do not become active-attack results; neither experiment establishes resistance to arbitrary attacks.
  The recorded c25519 series f0f1885 is complete ([RESULTS](RESULTS.md#timing-mark-results)).
  Its primary endpoint combines a correct declaration with an original circuit that remains open
  and echoes the reserved probe before cutoff. At 75 ms all six original circuits closed in every
  active/sham execution, an availability loss. Wrong active and sham declarations remain reported;
  zero observed primary outcomes establish neither zero probability nor a safe period threshold.
  The independent unit is the repeat block. Load was observed, not experimentally isolated;
  no load-based exclusion or unconditional service-performance conclusion follows.
- The cell distinguisher of block 7 (EXPERIMENT) applies only to the testbed's echo client: its cover
  cells travel on the link to the entry, and the exit answers every data cell. A -peer client sends
  a request on every tick. A request can contain a real or dummy record.
  Block 3 measures the request and record views at the cooperating mailbox. The observation of the
  entry links of a conversation is implemented (`cmd/lab -set conversation`, block 1), its series is
  planned ([#23](https://github.com/jimichi-org/jimichi/issues/23)). The
  distinguisher sees ideal timestamps in one process; it was measured on loopback, and under a
  network profile the set may run, but r_next then belongs to the reply to an earlier cell and
  changes its meaning (EXPERIMENT, block 7), and the labels of cells come from a
  wrapper of the client's provider in the lab, which the observer does not have: this estimates
  distinguishability with the truth known on the testbed, not an attack in a network.
- The conversation topology (EXPERIMENT, block 1, `cmd/lab -set conversation`) measures only the
  external observation of the entry links of one conversation, its series is planned
  ([#23](https://github.com/jimichi-org/jimichi/issues/23)). Bounds of the set:
  - there is no baseline without the measure: the constant tick of a -peer client cannot be
    switched off, so the contribution of the tick is not measured, and the levels of the set
    compare measures on top of the tick;
  - relay clocks are outside the set: a leak cell on top of the tick would load a relay with a
    clock above one cell per period, so the stand setting with `-period` is not measured by it;
  - with CoverPuts and equal periods the queue of the peer is fully loaded, the delay tail grows
    on missed ticks and may leave the span of the correlator, and then the control weakens; the
    set runs with `-drain-every 0`, a level with the drain is not measured;
  - the level without CoverPuts includes the responder's ask after a lost fetch and the
    initiator's answer to it;
  - the correlator knows the tick period (on the wire it shows in the gaps between frames) and
    knows which entry belongs to side A and which to side B: this knowledge favours the observer,
    and nothing is claimed of an observer without it;
  - the AUC corridor is out of reach with few conversations: the spread of the AUC of a run is
    wider than the corridor;
  - without CoverPuts a tick that seals a record (a message, a keepalive dummy or a record the
    session asks for) sends after the seal, and other ticks send at once, so the frame with a
    message can be late; on GOST this time is not estimated,
    and a distinction at a small window may be a leak of the implementation rather than a fault of
    the instrument;
  - a failed seal leaves the message in the client queue without a counter; such a run falls among
    the limited runs by the messages undelivered after the drain;
  - every client and relay runs in one process on loopback, without network noise (the set takes
    no network profile) and without connection signals
    ([#43](https://github.com/jimichi-org/jimichi/issues/43)).
- The levels add-1x and fixed-2x of the block 7 set run relays without own-clock sending and do not
  describe the testbed relays, which send on their own clocks. The level both-2x
  (`-cover-plan clock`) runs them with clocks, a period of 95 ms at a client slot of 100 ms: the
  ratio of the testbed, the absolute values half its 190 and 200 ms; lan only, the testbed's
  echo client, no numbers before the series. Without own-clock sending the exit answers a payload cell after
  handling it and a cover cell at once, and the features r_next and r_idx see that difference at a constant
  rate too. The feature r_idx exists only without relays sending on their own clocks: with it, padding
  frames travel back to the client too, and the k-th backward frame is no longer the reply to the k-th cell.
  A reply on loopback comes some tens of microseconds after its cell (true on loopback; under a profile the
  reply is an echo round trip away), so the set does not start when the monotonic clock of the host moves in
  steps above 10 µs: the reply would be marked at the reading of its cell. This happens on Windows, where
  the step is about 0.5 ms; on Linux it is below a microsecond.
- The flow distinguisher (`cmd/lab -set silent`, EXPERIMENT, block 7) takes only the forward gaps
  on the client-entry link, every client and relay in one process on loopback, echo clients of
  the testbed in two modes (immediate with cover and constant rate); the null level is one draw
  of a split per run, and no equivalence is claimed; no numbers before the series.
- The middle part of the perf set (EXPERIMENT, block 6) runs the load generator in one process with
  the entry and the exit of the chain; with the class generator or other the capacity of the middle
  is not established.
- The correlation series run with as many nodes as hops, in a fixed order, all in one process over
  the loopback interface: without certificates or onion key rotation, with anonymous links
  between nodes and with the per-address limits off. The choice of the chain is measured
  separately and without traffic (EXPERIMENT, block 3).
- The dataset is synthetic: message traffic is generated, messages of one size with exponential
  gaps between them, not captured from real users.
- Client container (ARCHITECTURE, "Client container"): no key is on disk, but the file and a
  volume password reproduce the identity key and F. Against seizure of the file together with the
  password the strength is that of a key stored under a password.
- Changing the password changes the identity. The pin on the peer's side is permanent, so a new
  introduction needs a new container on the peer's side too.
- A password a person chose: the claim about the second volume is not made for it. On GOST PBKDF2
  needs no memory and is cheaper than Argon2id on GPUs; the GPU cost is not measured
  ([#161](https://github.com/jimichi-org/jimichi/issues/161)). A generated password is printed
  once; terminal history and redirected output are the user's responsibility.
- Coercion: the software is known to have two regions, and a coercer will demand a second
  password. This is a cover story, not immunity. The cover story is plausible only while it is
  used: an inactive queue of the decoy at the mailbox and a decoy contact that never answers give
  it away.
- A surrendered volume gives the identity key and F (by derivation) for the whole life of the
  container: one can pose as the owner to the contact, take and delete the records of the owner's
  queue, see the tie to the contact. There is no rotation or revocation
  ([#160](https://github.com/jimichi-org/jimichi/issues/160)), the only way out is a new
  container on both sides.
- An active adversary between seizures: replacing the other region with a fresh empty volume does
  not disturb the decoy, while the owner of the second volume gets the same error as for a wrong
  password. If the owner recreates the container on the same device, the next seizure shows it
  (THREAT_MODEL, advice to the owner).
- Filesystem metadata of one state: mtime, ctime and the creation time show the moment of
  creation, atime the openings. The filesystem journal, shadow copies, wear-leveling and TRIM see
  one version of any container: an attempt that failed before the link and its retry write the
  same bytes, and the number of attempts depends on write errors, not on the number of volumes.
  How many traces of the creation they keep is not measured
  ([#162](https://github.com/jimichi-org/jimichi/issues/162)).
- A `<path>.tmp` left by a creation killed before its link or by a failed attempt, and a file
  that `jimichi vault init` removes after a failure past the link, are removed, but removal does
  not wipe the blocks on the drive.
- One creation per path at a time: every run on the path starts by removing `<path>.tmp`, so two
  overlapping runs on one path make the creation fail; there is no lock.
- The single write: changing the contact means a new container, a new identity and a new
  introduction; the contact card of a second volume is needed already at creation.
- The -peer client with a container (-vault, ARCHITECTURE, "The -peer client with a container")
  is implemented, with limits of its own:
  - a constant F is a constant queue by which the mailbox links all runs with that container
    ([#84](https://github.com/jimichi-org/jimichi/issues/84),
    [#87](https://github.com/jimichi-org/jimichi/issues/87));
  - a restart for any reason leaves the client locked until the operator opens the volume; after
    the unlock the conversation recovers in about 4 min at worst, counted from the first circuit
    of the restarted side, and a mailbox that replays old kk1s to a restarted responder delays the
    recovery for as long as it does so while revealing nothing (the same denial of service as
    dropping records);
  - before the write a restart loses the new profile, though the contact may hold its card
    already;
  - log lines carry no identity values, and the decoy volume and the real one give the same kinds
    of lines, but the times of the lines in the process logs on the node's disk show the starts,
    the openings and the work of the circuits;
  - an init with two blocks takes one more PasswordKey stretch and a longer body than an init
    with one block, so whoever sees when the request arrives (the port-forward) reads the number
    of volumes from the length of the request and the time of `vault opened`; an unlock does not
    differ, it stretches once whatever the volume. This is one more reason for `jimichi vault
    init` outside the pod;
  - the passwords reach the admin port in a request body, which net/http buffers outside secmem
    (CRYPTO, "Known gaps");
  - an init with two blocks carries the password of the second volume through the port-forward
    (the kube API, the kubelet), the net/http buffers and the heap of a process that never runs
    that volume, and possibly through the swap of the node: `lockall` keeps the pages of the client
    out of it, but not those of the kubelet and containerd, which relay the port-forward; the claim
    about the second volume holds for a -peer client only with a generated password of the second
    volume and says nothing about copies on a running device. The recommended path for two volumes:
    `jimichi vault init` outside the pod, the file in the pod's storage, and only the unlock over
    the network;
  - guessing passwords without the file is open to whoever holds the right pods/portforward on the
    client's pod; its speed is bounded by the cost of PasswordKey, one operation at a time and the
    unlock pause, about one guess in 64 s after nine refusals; a restart of the process (the right
    pods/delete or a failure) resets the count. Against a generated password guessing is of no
    use; a guessed password of the second volume opens and runs it in that pod;
  - the rule that a contact belongs to one volume is checked only within the body of an init: a
    contact card of the second volume sent later with PUT /contact to the first volume is accepted,
    since after Prepare the client keeps nothing of the second volume;
  - a write that reached the link and did not end (class `sync`) leaves the file as it is. The
    client cannot tell a failed sync from a read back that differs, so the second volume may turn
    out corrupt with no signal of its own; the operator should check each volume of a copy of the
    file.
- A running client: the password stretch, vault.Open, vault.Prepare and the cryptographic part of
  Draft.Write run under secmem.Secret, and under all their heap is erased by a forced collection
  before they return; copies of the password, the Argon2id matrix and the PBKDF2 state on the heap
  during the stretch, k_s in HMAC buffers and the identity key in library copies (on c25519 the
  unclamped key in the hkdf reader and the scalar in crypto/ecdh, on GOST the candidate in the
  Streebog buffers and the math/big scalar) live until that collection and can reach swap and the page
  file without `lockall`, and the hibernation file under any policy. The
  end-to-end layer, the handshake and every record, also runs under secmem.Secret, with no forced
  collection: the copies of the identity key and the handshake ck made there are erased at the next
  natural collection. Without the measure secret, in a build without GOEXPERIMENT=runtimesecret and
  on Windows they stay until the memory is reused.
- What of the stretch is visible after an open is measured only by the stretch target of the
  `keymem` assay (cae1ad0, EXPERIMENT, block 4):
  - under all the password, the H0 block, the HMAC states and the output W are found in none of the
    30 processes per endpoint on both suites; the upper bound of the share is 0.114 per endpoint,
    not zero;
  - the list without secret leaves W on c25519 in 30 of 30 in the resident pages, 0 of 30 in the
    exported heap objects, and the H0 block with the password in at
    most 3 of 30, and on GOST nothing was found under it. The fallback list
    `offheap,lock,dontdump,zero` is therefore weaker than all on c25519;
  - secret without zero, that is without the forced collection, leaves in 30 of 30 W on c25519 and
    the password, the HMAC states and W on GOST;
  - bounds: two views of the memory of the own process after Open returned, exact contiguous bytes
    only. The Argon2id matrix, the PBKDF2 blocks, k_s and the identity key were not searched, swap
    was not observed, and external memory acquisition remains unmeasured
    ([#192](https://github.com/jimichi-org/jimichi/issues/192)).
- The measure secret rests on the experimental runtime/secret: the node, the client and jimichi are
  built with GOEXPERIMENT=runtimesecret on Go 1.27.5, the package is outside the Go 1 compatibility
  promise and erases only on linux/amd64 and linux/arm64. A build without the experiment refuses
  `-keymem all` in the node, the client and jimichi. The heap under Secret is erased only when the
  collector frees it: the copies of an operation live up to 10 s in a node and up to two minutes in a
  client; a panic value and globals are not erased by the measure. It takes away no live key: root reads
  those while the circuit lives.
- The GOST suite computes on math/big, whose working memory sits in a pool of the process. Neither Secret nor one garbage
  collection erases it: a few words of the last divisions stay there. The time within which other copies go does not cover it.
- A setup and a link handshake on GOST are dear. VKO multiplies a point by a longer number than q alone,
  because of the random multiple of q, and the envelope of the first link message takes one agreement more:
  a node pays for both without Secret as well. Under Secret it also pays for every allocation of math/big,
  and one multiplication of a point makes many, so a setup and a handshake are noticeably dearer than
  without the measure; that cost is not measured in a series yet. When many circuits come at once to a node
  with a small share of a processor, some handshakes may not fit into the time limits of the node
  (-handshake-timeout, -setup-timeout), and those circuits are not built, with Secret or without it; a
  burst of setups from several addresses does that to honest circuits too. The default -max-handshakes is
  therefore 8 on GOST and stays 32 on c25519; a number set by the flag wins on both. The 8 was chosen by
  trial, 10 runs for each number, on revision 4e25e74, a state before the merge
  that is not in the history of main:
  - a GOST middle node with Secret on half a processor and a burst of circuits from 8 addresses, as many
    circuits as its -max-handshakes. At 8, one circuit from each address, all were built; at every larger
    number tried some were lost, and at the largest a node without Secret lost some too;
  - 8 is the largest passing number of those tried and not an exact limit: nothing between 8 and 16 was
    tried;
  - the node ran without lockall and without the sandbox. The trial says nothing about a smaller share
    of a processor, another processor, or many circuits from one address;
  - in that revision the default was still 32 on both suites, one address had an eighth of the limit on GOST
    too, and the limit counted a connection from its acceptance; now it counts from the whole first message.
    The rest of the node code was the same when the default changed, and the trial never went over the limit;
  - over the limit a node closes a connection as soon as its first message is whole, and its circuit is
    not built either. With more processor -max-handshakes can be raised.
- The collection of -sweep-every, on by default in a node, stops every link of the node for a moment at
  the same time. Its period does not depend on the traffic. Its length on GOST does: it grows with the
  setups and handshakes since the last collection. The stop may therefore tell an observer of one link how
  busy the node is with setups on the others, which is its load and not a link between flows.
  - The effect is bounded only for the p99 of the lag of a frame, that is of how far the gap between frames
    departs from the period. Over 10 pairs of runs of a minute on each suite, with the collection and
    without it, the upper bound of the interval of the median difference, at level 0.95 by order statistics,
    stayed below the threshold of 1 ms set before the measurement, on both suites. The revision is the one
    of the trial above, 4e25e74.
  - The conditions: 64 circuits, a period of 190 ms, a collection every 10 s, one host, no CPU limit,
    without lockall and the sandbox, and no setup inside the measured window. The measurement says nothing
    about a node with a small share of a processor, with more circuits or with setups under way.
  - It bounds the p99 and nothing else: a collection touches a small share of the frames, and the p99 does
    not show a short stop. An observer of the wire may be able to see it by the rare gaps. On GOST gaps
    above 2 ms were somewhat more frequent with the collection; the rule set beforehand does not judge them, and
    no conclusion is drawn.
  - `-sweep-every 0` turns it off, and the copies then live up to two minutes on an idle node.
- The route is not a key, and secret covers only a part of it. In a node the address of the next node
  passes from the opened setup layer to the roster lookup and the dial, which run outside Secret, and
  the network packages keep copies of it on the heap. In a client the whole route lies as strings in
  client.Config.Chain. Neither secret nor the collection erases these copies: whoever reads the memory
  of a node after a circuit has closed may still find its next hop.
- Opening time on the device itself: the number of GOST candidates is constant for a volume and
  tells volumes apart, and repeated openings narrow it down; it tells nothing about the key.
  gogost's multiplication and the table-driven Streebog and Kuznyechik vary in time and in memory
  access.
- The container is bound to the scheme jimichi/v2, the cost password/1 and the derivation pair/1.
  Changing the scheme or the cost makes earlier containers impossible to open, changing the pair
  derivation gives them other identities. There is no migration.
- An updatable container with a message history is not implemented; against several states it
  would need a measure of its own ([#159](https://github.com/jimichi-org/jimichi/issues/159)).
- Latency measurement needs a clock finer than a millisecond. On a Windows host short intervals
  read as zero, so latency runs happen in Linux (a container or the cluster), not on the
  development host.
- What the model accepts without protection, and what is only planned in a network of several
  operators, is listed in THREAT_MODEL, "A network of several independent operators".
