# Research programme

English | [Русский](../ru/EXPERIMENT.md)

The work answers one question: **what does resistance to traffic analysis cost in bandwidth and
latency in a three-hop chain with constant-size cells, and where does that resistance stop
working**. Everything else serves that answer.

Every run is reproducible: the configuration, the generator seed, the code version and the time
go into the report. Results live in artifacts/ and the figures are produced from those files.

Real clients start at unrelated moments, so in the lab harness each client's schedule gets a random
phase drawn from the run's seed. Clients started back to back would tick almost in phase and hand
the attack ties that a real network does not produce. The observation window also opens at a
random moment relative to the schedules; otherwise the last client to start would tick in step with
the windows.

Seeds: each repeat's seed is derived from the series' base seed, and separate streams for client
phases and for each flow's gaps are derived from it (splitmix64). Neighbouring repeats and flows
share no random sequence. The chains sampled in block 3 are drawn from a stream of their own,
derived from the seed in the same way. The seeds of the training runs of block 7 come from the base
seed through a stream of their own, and the shift and the permutation of the labels of its null
level from streams of their own of the run's seed. The silent flows of the silent set and its null
split come from streams of their own of the run's seed (30 and 31), the order of the levels in a
repeat of the clock plan of the cover set, of the main set with `-order shuffled` and of the trace set
from the base seed and the repeat number (stream 32), the permutation of the exits and the names of the
runs of the flow set and the frames its planted leak moves from streams 37, 38 and 39, over hashes of the
recorded runs and not a seed.
The events set takes the arrivals, the target and the moment of the event, the order of the links for
the detectors and the delays of the linger model from streams 34, 35 and 36 of the seed of a block; the
arrivals with `-arrivals` are stream 33, the order of the conditions in a block stream 32. The renewal set
takes the moments of the copies from stream 40. The phases of node clocks and the draws of the node delay come
from the node's own generator, not from the seed, as in a real deployment. Every
report row records the configuration, the seeds, the code revision, the run window, loadavg before
and after and the load mark (section "Host load") for these traffic sets.
Block 4 records its own schedule and environment without seeded secrets.

## Adversary models

The codes are used in every results table. Measured so far: A1 with the count correlation attack
(block 1) and the choice of chains for A4 (block 3). The A3 timing-mark series is measured on its recorded historical revision
(block 2). Block 4 implements a narrow cooperative client
cell-key assay with a completed descriptive series, without full A5 validation. For the container file (A5 and A6) the block 5
series is recorded: the variants A2 and A1 do not distinguish, the controls passed; broader A5 memory and disk experiments remain planned. For A2 the cell distinguisher is implemented (block 7) and its series remains planned.

| Code | Adversary | What it sees and can do |
|---|---|---|
| A1 | Passive on both sides | timestamps and packet sizes on the client-to-entry and exit-to-recipient links. The observation point is implemented in two topologies (block 1): in the echo topology the lab observer takes the link into the last node as the far side, and the last node echoes the message back; in the conversation topology the observer sees the entry links of both sides of a conversation through a mailbox, and the series of the conversation topology is planned ([#23](https://github.com/jimichi-org/jimichi/issues/23)) |
| A2 | Passive on one side | the same, but only at the entry |
| A3 | Active network | delays, duplicates and drops cells, embeds a timing watermark in a flow; a dropped, copied or reordered link frame closes the link and the circuit (block 2) |
| A4 | Node compromise | full access to some of the nodes, including process memory: one or two of the three nodes of a chain, k of the N nodes a client draws its chains from |
| A5 | Local on a machine | memory and disk of a node or a client during a session and after |
| A6 | Local with history | several states of the container file: snapshots over time, backups, earlier versions |

The adversary knows the design and the source code. Security rests on keys and statistical
indistinguishability, not on the secrecy of the implementation.

## Metrics

### Linking sender and recipient

| Metric | Definition | Why it is used |
|---|---|---|
| ROC AUC | area under the error curve of the linking attack; a tie between a true and a false pair counts as half a pair | one number, comparable across configurations |
| Top-1 accuracy | share of entry flows whose highest-scoring exit flow is their own; when k exit flows tie for the highest score and the own one is among them, the flow counts 1/k | what an adversary that picks the best pair gets |
| TPR at FPR 0.01 | fraction of correctly linked pairs at a fixed false positive rate | an attack matters in the low false positive region |
| Precision at the base rate | TPR pi / (TPR pi + FPR (1 - pi)) at the operating point FPR 0.01 with the TPR there (row above): the share of true pairs among those the adversary calls linked, when a share pi of the candidate pairs is true. For linking pi = 1/F, F being the number of flows in the network the conclusion is about; the summary also gives it at the F of the testbed. It is a projection, not a measurement: the TPR and FPR measured on the testbed are taken to hold at F flows. The summary computes the TPR over the scores of all clean runs of a configuration together, with one threshold, and reports (pooled_negatives) the number of false pairs the FPR rests on. An adversary that reaches the same TPR at a lower FPR gets a higher precision. Undefined for pi outside (0, 1) and without positive decisions (TPR pi + FPR (1 - pi) = 0). Example: TPR 0.9, FPR 0.01 and pi = 1/1000 give 10/121, about 0.083 | guards against a false claim: with a thousand flows AUC 0.9 is nearly useless to the adversary |
| Rank of the true sender | for each exit flow the number of entry flows scoring at least as high as the true one (the true one included, a tie counted whole), averaged over the exit flows of a run: 1 when the true one is the single best, F when all tie. It is not a set of indistinguishable candidates: the adversary tells them apart but cannot drop any of them without risking the true one. Example: scores 0.9 for the true entry and 0.95, 0.9, 0.3 for the others give 3 | the intuitive form for the defence |
| Degree of anonymity by rank (upper bound) | r is the place of the true entry among the F entries of an exit flow by descending score; when t more entries share its score, each of the t + 1 places gets 1/(t + 1); scores are compared exactly, as for top-1 accuracy. q_r is the share of exit flows at place r over all clean runs of a configuration together, H = -sum over r of q_r log2 q_r in bits, d = H / log2 F. An adversary that knows only the order of the scores and judges each exit flow by itself gives the entry at place r probability q_r. One that sees the scores themselves knows at least as much, so against these scores the anonymity is at most d: an upper bound, not a measure of a strong adversary. An adversary that uses the fact that each entry is linked to exactly one exit and looks at the whole score matrix can know more, so against it the anonymity is no higher and d bounds it as well. A low d shows a low anonymity; a d near 1 shows only that this attack learns little. H over N exit flows is biased low, to first order by (K - 1)/(2N ln 2) bits, K being the number of places with q_r > 0, so H with the Miller-Madow correction, at most log2 F, is given beside it; its remaining bias is small and can have either sign, and near log2 F the cap leaves it slightly low; H is not taken over one run. Example: q = (1/2, 1/4, 1/4, 0) with F = 4 gives H = 1.5 and d = 0.75; with counts 20, 10, 10, 0 over all runs (N = 40) the corrected H is 1.5 + 2/(80 ln 2), about 1.536 | the formula of the degree after Díaz et al. (2002); the number belongs to this attack |
| Degree of anonymity by posterior | pair scores are calibrated on the other runs of the same configuration by isotonic regression of the pair truth on the score (equal scores in one block), with one true pair added below all scores and one false pair above all, so every block holds a true and a false pair and the calibrated probability c lies strictly between 0 and 1; a score between training scores takes the block of the nearest training score not above it, a score below all the lowest block. For an exit flow of the held-out run the probability of an entry is proportional to c/(1 - c): the posterior under equal prior probabilities and entry scores independent given the sender. d is the mean entropy of the posterior over exit flows, divided by log2 F; it holds only when the calibration holds for the held-out run, and by itself it is neither an upper nor a lower bound. The mean -log2 of the probability of the true sender (the cross-entropy) is given beside it: with the calibration taken from other runs its expectation is at least the entropy of the sender given the entry scores of that exit flow, without the independence assumption, so it bounds from above the anonymity against the strongest adversary that judges by these scores. An adversary that uses the fact that each entry is linked to exactly one exit and looks at the whole score matrix can know more; against it the anonymity is no higher, and the cross-entropy bounds it as well. When the cross-entropy is below the mean entropy, the posterior is underconfident and d overstates the anonymity: against that adversary the degree is at most the cross-entropy divided by log2 F. When it is above, the posterior is miscalibrated for the held-out run and d is unreliable, while the cross-entropy still bounds the anonymity from above. Numbers are planned on the data of the full series ([#23](https://github.com/jimichi-org/jimichi/issues/23)). Example: calibrated c = 1/3, 1/2 and 2/3 for three entries give odds 1/2, 1 and 2 and the posterior (1/7, 2/7, 4/7) | a measure against an adversary that uses the score values |
| Effective anonymity set size | 2^H, the number of equally likely candidates with the same entropy, from 1 to F; Serjantov and Danezis (2002) call H itself, in bits, the effective size. By rank 2^H for H without and with the correction, by posterior 2 to the mean entropy. In the rank example 2 sqrt 2, about 2.83 | the intuitive form for the defence |

Every report row carries ROC AUC, top-1 accuracy, TPR at FPR 0.01, the rank of the true sender
(true_rank) and the places of the true entry (rank_counts). The summary over the clean runs of a
line gives the median rank, the precision at the base rate at the F of the testbed and at a pi fixed
before the series (-base, 1/1000 by default), with the TPR over the scores of all runs together and
the number of wrong pairs, the degree of anonymity by ranks and the effective set size, plain and
with the Miller-Madow correction, given two clean runs or more (with one those fields are null).
The posterior degree is in lab/metrics and checked by tests with hand-computed answers; its numbers
are planned on the data of the full series ([#23](https://github.com/jimichi-org/jimichi/issues/23)).

### Compromised chains

| Metric | Definition |
|---|---|
| Share of chains with a rogue entry and exit | share of the chains whose first and last node are both rogue, that is held by the adversary, who then links the two ends of the circuit; a chain of one node counts when that node is rogue. A uniform choice of h distinct nodes among N, k of them rogue, gives k(k-1)/(N(N-1)), and k/N for h = 1 |
| Share of chains with a rogue node | share of the chains that hold at least one rogue node; a uniform choice gives 1 - C(N-k,h)/C(N,h) |
| Share of refused attempts | share of the attempts to build a chain whose entry serves a mirror the client refuses, one that lacks more than min(-missing, N - h) listed nodes or lacks a verified bundle of the entry itself; a listed bundle that fails the check counts as lacking |
| Share of attempts failed at setup | share of the attempts in which the client chooses a chain the nodes do not set up: an honest node extends a circuit only to a node whose verified descriptor it holds, so a chain with an honest node directly before a node that withholds its descriptor fails. The two shares of chains above are taken over the chains that come up |
| Share of the route recovered | R, the share of route positions whose occupant the adversary names right. Positions for echo: the client, then the nodes of the chain in order. For a -peer client the mailbox of the testbed is known to everyone and is not a position: a side is the client, the entry and the middle hop. A rogue node that follows the protocol knows the position before it (the client for the entry), its own and the next. The views of rogue nodes are joined only when the adversary has linked their circuits (linked pair below); a linked view fills unknown positions while a conflicting occupant does not replace an already named one, so the result depends on the order of joining. The R of a chain is taken over one linked component of its rogue views and one order of joining the views of that component, those under which the most positions of the chain are named right; unlinked views are not joined. The harness, not the adversary, picks the component and the order by the truth, so R is an upper bound on what the adversary can claim by such joining. An order that starts with the chain's own views keeps all they know, so the R of a chain is at least the R of each of its views alone and, when all of them are in one component, at least the R of its views joined; when each echo chain has its own client and a -peer process keeps its entry, no joining at three hops names right more positions of the chain than its views know together, and when all its views share a component, R is exactly that. A position the adversary does not name, or names wrong, does not count. With three hops R is 3/4 for the echo entry, 3/4 for the middle and 2/4 for the exit; for a -peer side R is 1 for the entry, 2/3 for the middle and 1/3 for the mailbox. The attack in which a node hands its neighbours different onion keys is not part of it (THREAT_MODEL) |
| Model of the share of the route recovered | the distribution of the number of known positions when the chain is drawn uniformly from full mirrors and the views of the rogue nodes of a chain are joined. The exit is drawn with the chain (echo) or pinned to an honest or a rogue node (the mailbox of a -peer client). It is summed over the positions of the chain, each holding a rogue or an honest node drawn without replacement, and gives the mean and the standard deviation of R, the share of chains with a rogue exit and the shares of chains with a rogue entry and exit and with a rogue node. Current setup exposes the hop index even at h > 3 ([#78](https://github.com/jimichi-org/jimichi/issues/78)); the model assumes linked views. The h = 3 merge-exactness argument does not automatically extend to longer chains |
| Share of chains with content revealed | the share of chains at least one message of which was found byte for byte inside anything the rogue nodes recorded, among the chains that sent at least one message; the number of the others is given. In node-observation scenarios (block 3) a whole message has 128 random bytes without flow/sequence numbers or other labels, since a containment search would otherwise find, for example, a message of zeros in any record that holds zeros; the metric refuses a message whose bytes are all equal. The unit is the chain, not the message: the messages of one chain are revealed together, and a binomial error over the messages would be too small. Model: the share of chains with a rogue exit for echo (k/N for a uniform choice); 0 for a -peer client, since the mailbox holds only end-to-end records. Over the revealed chains the share of messages found is given as well; it is close to 1, messages that had not reached the exit when the run ended are not found |
| Lag score of a pair | two colluding nodes record on one clock one event of each of their circuits, setup or close: a_i at the first node and b_j at the second. When either event was not recorded the score is undefined. Setup: 1/(1 + (b_j - a_i) in seconds) when b_j is not before a_i; when it is, the order of events rules the pair out (the second node gets a setup only after the first has extended it), and the pair scores below the undefined score: a ruled-out pair is certainly false, while an undefined one only lacks a record. A close travels both ways along the circuit, and the exit may close it before the entry (idle time, age, a break further on), so the order of closes rules no pair out and the score is symmetric, 1/(1 + \|b_j - a_i\|). The score is bounded, so no lag drops an admissible pair below a ruled-out one. ROC AUC and TPR at FPR 0.01 are taken over all pairs, top-1 accuracy over the circuits of the first node that pass the second, as for linking sender and recipient |
| Shared link score of a pair | for adjacent rogue nodes: 1 when the outgoing link of one and the incoming link of the other are one link (the address and port of each end match crosswise; an IPv4 address in IPv6 form equals the IPv4 address), 0 when not, undefined when the link was not recorded. A link carries one circuit, so as long as no address pair of a link repeats within a run (the block 3 scenario checks this in every run, planned), ROC AUC and top-1 are 1 here by construction |
| Linked pair | the adversary links a circuit of the first node to a circuit of the second when the score of the pair is above 0 and the single highest both among the pairs of that circuit of the first node and among the pairs of that circuit of the second: a circuit passes each node once, so the link is mutual. When several pairs share the highest score (exact equality) there is no link: a pick between equals is not a link. A circuit of the first node that does not pass the second can link to another one; the share of false links among those made is given separately. The views of linked pairs are joined for the share of the route recovered |
| Time to link | the smallest observation window of a grid set before the series from which on top-1 accuracy over the circuits that pass both nodes is 1 at that window and at every larger window of the grid; null when it is below 1 at the largest window. A single tie keeps top-1 below 1. The top-1 at every window is given next to it. The setup lag score does not depend on the window: the time is 0 when its top-1 is 1, and null otherwise. Over runs the median is given in which runs that never linked rank above every window of the grid (null when such a run falls in the middle), with the number of such runs |
| Joining of conversations at the mailbox | the mailbox joins two circuits when one puts into the queue the other fetches from; one direction is enough. The share is the number of conversations at least two circuits of which are joined, over the number of conversations of the run; pairs of circuits of different conversations are counted separately as false |
| Request feature at the mailbox | the ROC AUC of a feature of a request, such as "the request carries a put", against the truth "the request's record holds a message", over the requests sent while the sender's session is established and not stale: before the session is established a put carries only the handshake record until the mailbox has stored it, and while the session is stale no new record is sealed, so there the put follows the handshake, not the messages or the cover, even with -cover-puts. A message always rides a put, so the AUC of the put feature is 0.5 + q/2, q being the share of requests without a message that carry no put either. With -cover-puts and -drain-every 0 a request lacks a put only on a tick where the window of puts is full, and the AUC is exactly 0.5 only when there was no such tick; the number of requests without a put is given, and equality with guessing is claimed only by equivalence. The requests of the two circuits of one conversation and of a rebuilt circuit are dependent, so the bootstrap runs over conversations and gives an interval inside one run; the unit of comparison is the run |
| Standard error of a share | sqrt(p(1-p)/n) for a share of n independent draws at the value p the model gives; n is the number of chains that came up, and the number of attempts for the refused and the failed shares; for the mean share of the route recovered over n chains (over n processes for -peer clients) it is sigma/sqrt(n), sigma being the standard deviation of R the model gives: R takes several values, and the binomial formula does not apply to it |

### Traffic indistinguishability

Status: implemented, no numbers yet. The distinguisher separates payload cells from cover cells on
the client-entry link by the moments of the cells of a flow and of the replies to them (adversary
A2); the set `cmd/lab -set cover`, the labelling of cells, the features and the report are described
in block 7. The flow distinguisher is implemented (`cmd/lab -set silent`, block 7), the series is
planned.

| Metric | Definition |
|---|---|
| Cell distinguisher AUC | a linear discriminant over the features of a cell: w = S_t^-1 (mu1 - mu0), mu1 and mu0 being the feature means of payload and cover cells and S_t the sum of (x - mu)(x - mu)^T over all training cells, mu their mean. For two classes S_t = S_w + (n1 n0 / n)(mu1 - mu0)(mu1 - mu0)^T, S_w being the within-class scatter, so when S_w is invertible w points as Fisher's discriminant S_w^-1 (mu1 - mu0); it is also the least-squares direction for the class label (Hastie, Tibshirani, Friedman, 2009). When a combination of features is constant within each training class and differs between the classes, S_w is singular and w follows that combination: dropping it would hide the strongest leak. A feature constant over the training cells or a linear function of the features before it (1 - R^2 at most 1e-9) is not used; this rule also loses a combination whose spread is below about 1e-4 of the feature standard deviation, so the feature set is built without exact linear relations and the features left out are printed. A cell scores w·(x - (mu1 + mu0)/2) / (w·(mu1 - mu0)): the training class means score +1/2 and -1/2, so, while no feature is left out by the rule above, the scores do not depend on the units of the features and all runs of the series share one scale. AUC against the truth "the cell carries a message", the interval within a run by a bootstrap over flows. Training uses the cells of separate training runs of the same configuration, run before the series with seeds from a stream of their own and not part of it; every run of the series is a test run. The direction is fixed before the series and is the same for all of its runs, so the per-run AUCs of the series are independent given it, an AUC below 0.5 is not replaced by 1 - AUC, and under indistinguishability it is 0.5 on average, with no upward shift. Undefined (NaN, null in the report) when the test run lacks cells of one class (in the immediate mode without cover traffic there are no cover cells); when the training gives no direction (it lacks cells of one class, no feature is left, or the class means agree on every feature left), the AUC is undefined for the whole configuration. Such a run stays out of the medians and is counted separately in the summary, with the reason; a configuration without a direction makes no indistinguishability claim by AUC, and its D and TV are given as usual. Example: training (2, 0), (4, 0) with a message against (0, 1), (0, 3) gives S_t = [[11, -6], [-6, 6]] and w = (1/5, -2/15), that is 2/15 of Fisher's w (3/2, -1); the test (3, 1), (1, 1) against (1, 0), (0, 2) scores 9/26 and -3/26 against 1/26 and -1/2 and orders 3 pairs of 4 right, AUC 0.75 |
| AUC of a feature | the same distinguisher on one feature: the direction by the sign of the difference of the class means over the training runs, AUC on a run of the series without folding; undefined when the feature is constant in training or the class means are equal. Shows which feature separates the classes |
| Kolmogorov-Smirnov distance | D = max over x of \|F_a(x) - F_b(x)\| between the empirical distribution functions of a feature of payload cells (a) and of cover cells (b) of one run; equal values by the rule of section "Comparisons" make one step. When D and AUC take values as equal by one rule, \|AUC - 0.5\| <= D for the feature itself as a score on the same sample. No p is given within a run: the values of one flow are dependent, and even for independent values the asymptotic formula is not exact at these sizes (8 and 8 values, D = 1/2: 0.188 against the exact 1819/6435, about 0.283). Beside it the null level: D of the same run after a random circular shift of the label sequence of each flow, one draw of the shift per run. The shift keeps the group sizes, on which D depends, and the clustering of messages in time, and breaks only the link between labels and features; the null level holds when, without a leak, the labels do not depend on the features and the processes within the run are stationary. A random permutation of the cell labels keeps the sizes but not the clustering: with clustered labels and slowly changing features its D is too low. Runs are compared by D and the null level, section "Comparisons". Example: a = {1, 2, 3, 4} and b = {3, 4, 5, 6} give D = 1/2 |
| Total variation over bins | TV = 1/2 sum over k of \|p_k - q_k\| for B = 16 bins of equal frequency of the pooled sample of N values of both groups: a group of equal values whose smallest place in ascending order is r (from 0) goes whole into bin floor(B r / N); the bins are built without the labels. (1 + TV)/2 is the accuracy of the best rule that judges the group by the bin of one value at equal group shares. Bins coarsen the distributions (for the interleaved samples 1, 3, ..., 31 and 2, 4, ..., 32, TV over 16 bins is 0 although they share no value), and for small groups the sample TV is biased up even for one distribution, so it is neither an upper nor a lower bound; the null level is given beside it, as for D. Example with three bins: a = {1, 3} and b = {2, 4, 5, 6} give p = (1/2, 1/2, 0), q = (1/4, 1/4, 1/2), TV = 1/2 |
| Precision at the base rate | as for linking, over the scores of the cell distinguisher of all runs of the series together: they share one direction, so one threshold over them is meaningful; pi is the share of payload cells in the network the conclusion is about; the summary of block 7 gives it at the share of payload cells in the clean runs of the series with a defined AUC, with the number of cover cells the FPR rests on |
| Flow distinguisher | D and TV of the forward gaps on the client-entry link of silent flows against talking ones (the set `cmd/lab -set silent`, block 7). A silent flow is open for the whole window and sends by the client mode (cover or slots), while the harness hands it no message; the silent flows are drawn at random from a seed stream of their own and do not depend on the data. A gap is the difference between the moment of a data frame in the window and that of the previous data frame of the same flow, which may lie before the window, as for g_prev; the setup frame does not count. A holds the gaps of the silent flows, B those of the talking ones; an empty group leaves D and TV undefined (degenerate empty_group). The null level D_0 and TV_0: the same distances for a second random split of the flows into groups of the same sizes, from a seed stream of its own, one draw per run; it may coincide with the true one (1/C(F, k), 1/45 at F = 10 and k = 2). With no leak and a random true set, D and D_0 are the distances of two independent equally likely splits of the same data, so D - D_0 is symmetric about 0, which is the null of Wilcoxon over runs. Beside it, descriptively, the exact permutation p of the run: the share of the C(F, k) splits whose distance is at least the observed one (equality by the rule of section "Comparisons"); the unit of permutation is the flow, so the dependence of the gaps within a flow harms neither the null nor p. Example: flows with gaps {1, 2}, {3, 4}, {3, 4}, {5, 6}, the first two silent: A = {1, 2, 3, 4}, B = {3, 4, 5, 6}, D = 1/2; TV over 8 bins (N = 8, places 1 to 0, 2 to 1, the tie 3 to 2, the tie 4 to 4, 5 to 6, 6 to 7) is 1/2 sum \|p_k - q_k\| = 16/(2 · 4 · 4) = 1/2 |

### The price of protection

| Metric | Definition |
|---|---|
| Bandwidth multiplier | frames on a link within the observation window over messages handed to the clients. Reported separately for the client-entry link and for the observed link between nodes, in each direction. The window opens when the flows start sending, once the setup of every flow has crossed every observed link: circuit setup and anything sent before it are excluded. Clients send only while the window is open. A frame at the moment the window opens counts, a frame at the moment it closes does not. A message handed over just before the window closes can cross a link, or come back, after it closes, so a single run without protection can read one frame per such message below x1 there; such runs are rare, and the median of a series without protection stays at x1 |
| Goodput | payload bytes per second per client: in the closed loop of block 6 G_mean = Σ_f N_f P / ((D - w) F) and G_min = min_f N_f P / (D - w), P = MaxPayload(h); at a constant client rate the ceiling MaxPayload(h)/Rate by construction of the schedule, a formula, not a measurement |
| Latency | median, 95th and 99th percentile. In the echo topology the lab harness measures the round trip: from handing a message to the client to the exit's echo coming back, matched to its message by sequence number, not by order |
| Delivery latency | in the conversation topology by side: from handing a message to the conversation of A to its arrival at B (A->B) and from the answer of B to its arrival at A (B->A), by message number; median, 95th and 99th percentile. It follows from the schedule: about (ARate + BRate)/2 plus loopback |
| Entry multiplier of a side | in the conversation topology: forward frames on the entries of a side within the window over the messages of that side, for A and for B apiece; about SendEvery/Rate frames per message by construction of the tick |
| Cost per cell | nanoseconds of CPU and allocations per layer operation by position (client, entry, middle, exit), on both suites |
| Cost per session | nanoseconds to agree a key, per suite |
| Setup at a node | nanoseconds of CPU per setup with one and with two live onion keys, per suite |
| Node throughput | T, cells forward per second with a reply at the exit of a one-node chain on n pinned CPUs, and c, core-nanoseconds of the node process per such cell |

### Key material hygiene

The cooperative assay ([#24](https://github.com/jimichi-org/jimichi/issues/24)) compares exact
representations of three client circuit cell keys in voluntarily exported Go Object payloads.
Its registered series is complete ([results and provenance](RESULTS.md#cooperative-key-memory-results)). The stretch and e2e
targets of block 4 add what the password stretch leaves, the plaintext of a record and the fetch capability F.
External acquisition, disk/swap searches, other secrets and recorded-traffic decryption remain unmeasured
([#192](https://github.com/jimichi-org/jimichi/issues/192), block 4).

| Metric | Definition |
|---|---|
| Exact occurrences | overlapping contiguous occurrences of one selected 32-byte key within one parsed Object payload; no matching across objects |
| Trial presence | at least one occurrence of any of the three keys in an evaluated trial |
| Presence proportion | trials with a match / evaluated trials, separately by suite, policy and checkpoint; each per-hop proportion uses the same denominator |
| View and timing | parsed stream bytes, Object records and payload bytes, unscored blob bytes, monotonic endpoint timings and natural-GC counters; no estimate of full-memory coverage |

A zero count means only that the selected exact representation was not observed in the evaluated
object payloads. It gives neither a key lifetime nor an erasure deadline. Relay tests separately
check that a replaced onion key stops opening setups after release; this assay never uses observed
key bytes to open recorded cells.

### Client container

Status: the series is recorded at revision 28e5ca4 (block 5, [#214](https://github.com/jimichi-org/jimichi/issues/214)), the variants A2
and A1 do not distinguish. The object to
tell apart is the area the cover password does not open. Statistical batteries such as NIST STS
and entropy per byte are not metrics here: they can show that the ciphertext differs from random
data, not that one volume cannot be told from two.

| Metric | Definition | Expected |
|---|---|---|
| AUC of distinguisher A2 | three features of the area the cover password does not open, two-volume containers against one-volume ones; BCa interval over containers at level 1 - 0.05/3 | the interval of every feature contains 0.5 |
| AUC of distinguisher A1 | the same features on the whole file against random bytes of the same size | the interval of every feature contains 0.5 |
| D1 | of the 15 pairs of six states of the file after creation, the number of pairs that differ in the area the cover password does not open | 0 of 15 |
| Share of refused opens | for each case of damage to and substitution of the file | 1 when the volume that opens is changed; 0 when only the other area is changed |
| Cost of a guess | core-seconds and wall clock of a wrong open, guesses per core-second, expected time to search 2^(H-1) guesses for H = 40, 60 and 80 | the numbers as they are |

## Network profiles

Status: the series over the profiles is recorded at revision 8b7b963, results at the end of the
section. A network profile is a condition of the
testbed, not a protection measure: the system has no switch for it, nodes and clients stay the
same. Delay and loss come from netem of the Linux kernel, not from testbed code.

| Profile | d, one traversal | j, half width | Distribution | Loss per traversal | Listener address |
|---|---|---|---|---|---|
| lan | 0 | 0 | - | 0 | 127.0.0.1, netem leaves it alone |
| wan30 | 30 ms | 5 ms | uniform on [d-j, d+j] | 0 | 127.0.30.1 |
| wan100 | 100 ms | 20 ms | uniform | 0.5%, independent | 127.0.100.1 |

- No rate on purpose: with it netem becomes one queue, and the delay of one connection spreads to
  every connection of the band, while the attack of block 1 looks for exactly that coupling.
- limit 100000: the delay queue does not overflow into unplanned loss.
- Packets of one connection closer than 2j apart may reorder; TCP restores the order, and the
  reordering shows as spurious retransmissions in tcp_retrans_segs.

Traversals and round trips:

| Term | Definition |
|---|---|
| Traversal | one pass of a packet through the emulation point: egress of lo in the holder's netns or egress of the host side veth of a pod in kind |
| Link | one link TCP connection between neighbours (client-entry or relay-relay), both directions |
| Link round trip | two traversals, triangular on [2d-2j, 2d+2j] |
| Echo through h relays | 2h traversals, nominally 2h·d, never shorter than 2h(d-j) |
| Where the delay acts, lab | every packet of both directions of a link, ACKs included, exactly once: one end of each link sits on the profile's address, and a filter on src or dst catches both directions |
| Where the delay acts, kind | packets with port 9000 (the cell port) on the veth of relay and client pods; kubelet probes, DNS and port-forward are not delayed |

The netns holder (`scripts/netem.sh lab-up`): container `jimichi-netns` from the netem stage of the
Dockerfile (package versions fixed exactly), `--network none`, NET_ADMIN as its only capability,
no-new-privileges, a read-only root. Inside, `lo` with MTU 1500, without tso and gso, a root prio
with three classes: 1:1 without netem (127.0.0.1), 1:2 wan30, 1:3 wan100. lab runs in its netns
through `--network container:jimichi-netns` without capabilities. A snapshot of the configuration,
`tc -V`, the installed packages and `uname -r` goes to `artifacts/netns-<stamp>.txt`, and `lab-down`
adds the netem counters and the loss verdict. A lab-up that fails takes the holder down.

Where the observer sits: the taps are unchanged. Forward, a frame is marked when Write of the
dialling side returns, before the delay of its link; backward, when Read returns, after the delay.
Between the Entry and Exit taps lie h-1 links: the marks stay ideal and on one clock, the network
noise lies between the points of observation.

Window offsets: the window of each trace opens behind the client's send by the nominal network
delay. Otherwise a constant shift of 60-200 ms against a 10 ms bin would destroy the lag-free
correlation through the observer's fault, and a drop of the AUC would read as a defence.

| Trace | Offset | h = 3, wan30 | h = 3, wan100 | Used in |
|---|---|---|---|---|
| Entry | 0 | 0 | 0 | AUC, top-1, ranks, multiplier |
| Exit | (h-1)d | 60 ms | 200 ms | AUC, top-1, ranks, link multiplier |
| ExitBack | (h+1)d | 120 ms | 400 ms | only the backward link multiplier |
| EntryBack | 2h·d | 180 ms | 600 ms | only the backward entry multiplier |

Under lan every offset is 0 and the analysis is as before. auc_zero_offset in a row: the point AUC
without the offset, the size of the artefact the offset removes.

An explicit profile:

- without `-net` (series on the bare loopback, `scripts/sweep.sh` without NET_PROFILES): profile
  lan, no probes, net_mismatch always false, the clean run rule unchanged; rows carry the net_*
  fields with the values of lan;
- with `-net` (`-net lan` too, as the control inside the holder): each profile is probed before the
  first run, and a profile that does not act here stops the invocation with code 2 before any
  report.

The round-trip probe (`lab.ProbeRTT`): an echo server on the profile's address, 4 connections of 25
one-byte requests spaced max(20 ms, 4j + 2 ms) without waiting for the reply; the schedule starts
once all 4 connections stand, or the requests due during a handshake would leave in a burst. The
rule, in order:

1. short, with fewer samples than 0.9 of the plan;
2. lan: median at most 1 ms, else lan_shaped;
3. not lan: minimum at least 2(d-j) - 0.5 ms, else bypass;
4. |median - 2d| ≤ 4j/√n + 1 ms, else delay;
5. IQR in [0.5, 2]·2(2-√2)j, else jitter.

A profile acts on a run with an explicit `-net` when:

1. the holder recorded its configuration when it came up;
2. the probes before and after the run were accepted;
3. for a profile with loss, with tcp_out_segs ≥ 4000 over the run, tcp_retrans_segs > 0: if at
   least half of the segments are data, P(no loss in 2000) = 0.995^2000 ≈ 4.4e-5. The check is one
   sided: retransmissions also come from reordering, so it does not confirm the loss;
4. the echo floor: under a delay no echo is shorter than 2h(d-j) - 0.5 ms; it catches a relay that
   listens off the profile's address.

At the level of the series a fifth condition: the holder's teardown verdict is ok, wan30 dropped =
0, wan100 with sent + dropped ≥ 200000 has a drop share in [0.4%, 0.6%]. Without it `sweep.sh`
exits non-zero and the series is not published.

- A run that fails condition 2, 3 or 4 gets net_mismatch and net_mismatch_reason (probe_before,
  probe_after, retrans, bypass_run), stays out of medians, pairs, the training of block 7 and the
  summary of block 6, and is counted in net_mismatch_runs.
- A failed chain setup under a profile other than lan (the hello of a link handshake lost twice in
  a row against the 2 s handshake deadline) gives rows with net_setup_failed: the run is broken, it
  has no metrics, and the series goes on. Under lan such a failure still stops the invocation.

Order and pairs: a block is (variant, repeat). Inside a block the profiles run one after another in
an order derived from the seed (stream StreamNetOrder); the seed of a repeat does not depend on the
profile. A pair (lan, p) of one repeat is minutes apart. Realised client phases coincide only for
variants without a schedule (none): with a schedule the setup takes longer under a profile, and the
phases drift apart while sharing the draws. Phases of relay clocks and draws of the node delay are
never seeded, under any profile. Under a profile the setup takes longer than a millisecond to cross
the chain, but the first phase of a relay pacer is still random, so a relay clock does not share the
client's phase under a profile either. The randomness of netem is not seeded: repeatability is only
in distribution.

Fields:

| Field | Meaning |
|---|---|
| net_profile, net_delay, net_jitter, net_loss | the profile: name, traversal, half width, loss |
| net_host | the listener address of the run's relays |
| net_lo_mtu, net_netns | MTU of lo from /sys/class/net/lo/mtu; bare (65536, bare loopback), shaped (1500, the holder), unknown |
| net_offsets | offsets exit, exit_back, entry_back; null in the perf environment, the rows carry those of their hop count |
| net_explicit | `-net` given explicitly |
| net_probe_before, net_probe_after | the probe: planned, samples, rtt_p50, rtt_iqr, rtt_min, rtt_max, want, tolerance, ok, reason; null without `-net` |
| net_mismatch, net_mismatch_reason | the profile not confirmed on the run |
| net_setup_failed | a setup failure under the profile |
| tcp_out_segs, tcp_retrans_segs | difference of the /proc/net/snmp counters of lab's netns over the run; null outside Linux and on a reset |
| auc_zero_offset | block 1 only, null when the exit offset (h-1)d is 0 |
| order_index, kernel | the run's place in the invocation, the kernel |

Sets: main, rates and paced take several profiles, cover and perf one (perf other than lan only
with the latency part); mark, events, keymem, vault, paths, deny, renewal, bench, conversation and the nodeview
sets refuse an explicit `-net`.

### Recorded series over the profiles

Revision 8b7b963 ([#46](https://github.com/jimichi-org/jimichi/issues/46)), `make sweep-profiles`:
`main`, `rates` and `paced` under lan, wan30 and wan100, 10 flows, 5 x 30 s per point, seed 1,
c25519, in a Linux container under Docker Desktop (WSL2 VM on kernel 5.15.167.4 with sch_netem, 32
vCPU), kind stopped, Windows host load 3.7% on average, 35% at most in samples every 10 s. 330
runs: 328 clean, 2 with net_mismatch (wan100, one in main add-2x and one in paced both-35ms), 0
broken, 0 net_setup_failed. The three holder verdicts were ok: wan30 dropped 0, wan100 dropped
0.500%, 0.503% and 0.504% of its packets. Every line has at least 4 clean runs of 5, so the report rule
(a line with fewer than 3 clean runs of 5 gives no median claim) leaves every median claim in
place. Medians of the clean runs:

| Protection | AUC 10 ms, lan / wan30 / wan100 | AUC 100 ms, lan / wan30 / wan100 | Median round trip, lan / wan30 / wan100 |
|---|---|---|---|
| none | 1.000 / 1.000 / 1.000 | 1.000 / 1.000 / 1.000 | 0.138 / 181 / 607 ms |
| cover on top, +2x | 1.000 / 1.000 / 0.998 | 1.000 / 1.000 / 1.000 | 0.122 / 181 / 618 ms |
| constant rate at the client, 70 ms | 0.939 / 0.951 / 0.920 | 0.939 / 0.956 / 0.856 | 48 / 228 / 661 ms |
| constant rate at the client, 35 ms | 0.942 / 0.932 / 0.664 | 0.947 / 0.906 / 0.453 | 20 / 200 / 645 ms |
| relays on their own clocks, 66.5 ms | 0.441 / 0.501 / 0.460 | 0.506 / 0.552 / 0.573 | 185 / 365 / 811 ms |
| relays on their own clocks, 33.25 ms | 0.426 / 0.461 / 0.451 | 0.462 / 0.463 / 0.488 | 84 / 265 / 713 ms |
| both, client 70 ms, relays 66.5 ms | 0.523 / 0.586 / 0.508 | 0.508 / 0.608 / 0.464 | 212 / 424 / 1217 ms |
| both, client 35 ms, relays 33.25 ms | 0.538 / 0.541 / 0.453 | 0.493 / 0.556 / 0.513 | 103 / 304 / 1339 ms |

- The rows of a constant client rate come from `rates`, the rows of relay clocks and both from
  `paced`; the windows are shifted by the nominal delay, so the attack knows the mean delay.
- Under wan100 the jitter of the path blurs a constant client rate at 35 ms: the 10 ms AUC fell
  from 0.942 under lan to 0.664, the 100 ms AUC from 0.947 to 0.453. At 70 ms the 10 ms AUC stayed
  at 0.920. This is the network model, not a protection of the system.
- Relay clocks and both kept the median AUC at 0.426-0.608 under every profile (relay clocks alone
  0.426-0.573); single clean runs ranged 0.229-0.787.
- `paced` repeats the constant client rate: under wan100 its 10 ms / 100 ms AUC is 0.629 / 0.584
  at 35 ms and 0.876 / 0.777 at 70 ms, the same direction as `rates` with a different size.
- lan in the holder differs from the bare loopback of the published tables (MTU 1500, prio, GSO
  off); the link between them is only descriptive. Five runs per point give no significance claim.

## Host load

Status: the rule is implemented and was calibrated twice. The guest limit stands; the host limit
T_host is not set, because the spread of H_peak over the levels missed its condition both times
("Outcome of the calibration" below), so no series runs under the whole rule yet. The next calibration
goes by the rule of "Accepting the measure H", written after these two; it has not been run. The paced
series at c042a78 (block 1, "Results of the node delay level") has the guest measure and no host
record. The tables of earlier series were taken before the rule, and the load mark was not measured in
them.

The load mark names a run next to which foreign work ran: in the guest (the Linux VM where the sets
run) or on the host outside it. The guest's loadavg does not see this: processes of the Windows
host (an editor, a build) do not show in it. The mark does not exclude a run: every median,
interval, corridor and test rests on all clean runs as before, and the median without the marked
runs stands next to it.

| Set | Mark |
|---|---|
| main, rates, paced | yes, in the result row |
| cover | yes, on the series runs and on the training runs; the direction of the distinguisher is not trained again, the number of marked training runs is written |
| conversation | yes |
| silent | yes, on every run |
| events | yes, on every run |
| trace | yes, in `trace-<stamp>.json`, not in the file of traces: the host measure is known only after the last run |
| flow | no mark of its own: there is no traffic. The mark of the recorded runs goes into private and from there into `flow-<stamp>.json`, whose verdicts stand with and without the marked runs |
| mark | no: the mark-v1 format is frozen, and the published series was taken without the rule |
| compromise, collude, mailbox | no: the json shape is frozen, the outcome is structural |
| keymem, vault, paths, deny, bench | no: the outcome is not timing, or there are no runs in time |
| perf | no: block 6 has its own noise rule; the host record is written for review |

### Window and clocks

- The run window W = [s, e] on the VM's wall clock in UTC, the started_at and ended_at of the row.
  The network probes inside a run belong to the window.
- A step of the VM's wall clock: for neighbouring labels of the set (the start, s and e of each
  run) |Δwall - Δmonotonic| > 0.25 s. Rows whose window closed after the step get the host status
  clock.
- The offset off = t_VM - t_host: sweep.sh reads the host's wall clock five times before and after
  `docker info --format '{{.SystemTime}}'` (the wall clock of dockerd in the VM); off lies in
  [g - h1, g - h0], and the intersection [lo, hi] of the probes goes to lab as
  `-host-clock lo,hi`. An empty intersection: the flag is not passed, the rows are clock.
- The host window W_h = [s - hi, e - lo]. Freshness at the start: the last sample is no older than
  P + 2 s given [lo, hi], otherwise the whole set is clock. At the end of the set lab reads the
  record again until a sample lies past the end of W_h of the last run, for at most 2P + 2 s; rows
  without such a sample are stopped. The age of the last sample is printed at the start and at the
  end.
- After the set sweep.sh probes again and writes `<SWEEP_OUT>/hostload-<stamp>.clock`: ok when the
  intervals before and after meet, otherwise drift; the last line of its output is
  `clock after: ...`. The lab summary writes clock_after: pending. A series for the README needs
  `.clock` ok of the same stamp.

### Measure G, the guest

- Quiet windows of length q (`-load-quiet`, 1 s) before and after the run, without traffic of the
  stand, by the rule of block 6: Q = (|S| Δt - Δ(idle + iowait) - X - own)/Δt, S the allowed CPUs,
  own the processor time of the lab process (the relays and clients of the sets live in it),
  X = Δ(irq + softirq) with interrupt time accounting.
- G = max(Q before, Q after) with `-load-guest-window both`, only Q before with `pre`.
- The check of block 6: the windows before, after and of the run [p1, q0] are no lower than minus
  their bound with an exact idle, with either window of G. The run window does not judge: its residual grows with the run's
  own traffic (load_guest_run_cores, a diagnostic). B, the guest's busy time over the run window
  without the own share taken out, is written for H_B.
- guest_tail_cores: the largest median over the levels of (Q after - Q before) over the runs with
  guest ok, the tail of the run's own work in the window after it.
- The reading error: the NoiseBound is about 0.64 cores at worst on 32 vCPUs.

### Measure H, the host

- The sampler `scripts/hostload.ps1` (Windows PowerShell 5.1, no administrator rights, no WMI)
  writes every P = 2 s cumulative counters in the hostload-v1 format: busy and total of the host
  (GetSystemTimes), the time of the VmmemWSL process (vm), of vmwp and vmcompute (vmaux), of other
  vmmem processes (vmother) and its own (self), in 100 ns units, with the QPC monotonic clock. No
  process name but those of the VM goes into the record.
- Over interval i between samples h_i = (Δbusy - Δvm - Δself)/(hz·Δt_i) host cores; with
  `-load-host-subtract vm+aux` Δvmaux is taken out as well. vmother stays in H: other VMs of the
  host are foreign work.
- The rule: H_peak = max h_i over the intervals that meet W_h. Diagnostics: the mean weighted by
  the overlap, L the longest interval in W_h, the number of intervals and
  H_B = (host busy over W_h) - B.
- A valid interval: no counter went back, Δtotal/(hz·Δt·cpus) lies in [0.95, 1.05], the same
  VmmemWSL processes, at least one, stand at both ends. A step of the host's wall clock,
  |Δwall - Δmonotonic| > 0.25 s, gives clock.
- The guarantee of H: a load of c cores for d seconds inside the window is marked when
  c·min(d, 2L)/(2L) > T_host + 0.3 (0.3 cores the counter error over 2 s, an estimate, not a measurement). An interval entirely
  inside the burst gives c; when the burst touches two intervals no longer than L, the larger share
  is at least d/(2L). At T_host 4.0 and L = 2 s, 8 cores for 3 s give 8·3/4 = 6.0, marked; at
  L = 3 s, 8·3/6 = 4.0, not guaranteed. So L is written in the row and the gap limit is 1.5P.
- The guarantee of G: foreign work in the guest above T_guest in a quiet window. Work only inside
  the run is not judged.

### Statuses and the rule

| load_guest_status | When | Checked |
|---|---|---|
| ok | the check of the windows passed | yes |
| inexact | the kernel accounting was not read or idle is not exact | no |
| unavailable | no allowed CPUs, /proc/stat not read, `-load-quiet 0` | no |
| inconsistent | the window before, after or of the run below minus its bound | no |

| load_host_status, the first that matches | When | Checked |
|---|---|---|
| native | no record, the host is no VM | no, counted on its own (load_native_runs) |
| absent | no record, the host is a VM or unknown (Linux CI, WSL, another host) | no |
| clock | no `-host-clock`, the freshness at the start failed, a step of the VM's wall clock up to the end of the window or a step of the host's | no |
| uncovered | no sample at or before the start of W_h | no |
| stopped | no sample at or after the end of W_h after the wait | no |
| gap | an interval in W_h longer than g | yes, marked host_gap |
| invalid | an interval in W_h that is not valid | no |
| ok | otherwise | yes |

```
load_flagged    = (guest ok and G > T_guest) or (host ok and H_peak > T_host) or host gap
load_flagged_by = a subset of [guest, host, host_gap] in this order
load_checked    = guest ok and host in {ok, gap}
```

- The comparison is strict: a value equal to its limit does not mark. A measure that is not checked
  neither marks nor clears the mark of the other.
- A sampler that got no CPU for longer than g on a schedule of P witnesses an overloaded or sleeping
  host, so a gap marks.
- native (a Linux host without a VM) is weaker: G sees the quiet windows only, a burst inside the
  run is not judged; such a series goes to the README only by a decision of its own, with a note.
- The mark does not depend on the outcome but may depend on the level: main and cover run their
  variants in order, and host drift falls on the first levels. For main `-order shuffled` removes
  this: the outer loop runs over the repeats, and a repeat runs every level once in a random order
  drawn from `-seed`.

### Limits and calibration

| Parameter | Provisional | Set before the series |
|---|---|---|
| T_guest, `-load-max-guest` | 0.25 cores | part A: p95 of G at most 0.10; the value does not move, it is a limit of sensitivity |
| T_host, `-load-max-host` | 4.0 cores | part A: the smallest of 2.0, 2.5, ..., 6.0 at which H_peak > T for at most floor(n/28) of the n valid runs |
| g, `-load-gap` | 3 s (1.5P) | the smallest of 3, 4, 6 s at which L > g for at most floor(n/28) runs of part A and at most 1 phase of part B |
| window of G, `-load-guest-window` | both | part A: guest_tail_cores at most 0.1, otherwise pre |
| subtraction, `-load-host-subtract` | vm | fixed: the rule below accepts the measure with it or does not; vm+aux is printed and decides nothing |
| `SWEEP_SETTLE` | 60 s | K1a: the time from the end of the build until G and H return to their floor plus 30 s, at least 60 |

Parts A and B are those of "Accepting the measure H"; the two calibrations made so far went by the
earlier conditions, given in "Outcome of the calibration". p95 is the ceil(0.95n)-th value in ascending
order. One pair of limits per host for the sets with the mark, in absolute cores; the guest's CPUs and
the host's logical processors are written in the summary. The calibration runs before the series, its
reports go to a directory of their own through SWEEP_OUT, and its runs do not enter a series. An
acceptance holds for one host and one revision of the sampler: a change of Windows, Docker Desktop, WSL
or hostload.ps1 asks for a new calibration.

#### Outcome of the calibration

The two calibrations were made on seed 157 by these steps and conditions:

| Step | What | Condition |
|---|---|---|
| K1a | the first call after the image build, `SWEEP_SETTLE=0` | the tail of the build over order_index sets SWEEP_SETTLE |
| K1 | `SWEEP_OUT=artifacts/<dir> bash scripts/sweep.sh -set main -flows 10 -duration 30s -repeats 4 -seed 157`, 28 runs, kind stopped, a quiet host | p95 of G at most 0.10; guest_tail_cores at most 0.1, otherwise the window is pre; a gap for at most 1 of 28 runs, otherwise g is 2P, then 3P; T_host the smallest of 2.0, 2.5, ..., 6.0 at which H_peak > T for at most 1 of 28 runs; medians of H_peak over the levels within 0.5 cores, otherwise the same record again with vm+aux; when that does not fit either, the host does not qualify; G of the first run on its own |
| K2 | the same set three times, an editor with gopls started in the middle of run k | run k marked by host in every repeat; otherwise the outcome goes to LIMITATIONS |
| K3 | a container with 4 busy loops for 60 s during the set | G of the runs next to it about 4 and marked by guest, H_peak moved by at most 0.5; a failure: H_B becomes the rule; a failure of H_B too: H does not qualify on this host |
| K4 | the age of the last sample at the start and at the end | at most P + 2 s |

The whole calibration ran on 2026-12-22, 22:21-23:46 UTC, at cae1ad0 (K1, K2 three times, K3; 140
runs). K1 was repeated whole on 2026-12-23, 13:02-13:18 UTC, at c042a78, after 90 minutes with the
stand and builds stopped, by the same conditions and seed. All 168 runs have both measures ok, every
`.clock` is ok. Reports: artifacts/night-20261223 and artifacts/day-20261223/k1.

| Condition | First, cae1ad0 | Second K1, c042a78 | Outcome |
|---|---|---|---|
| p95 of G in K1 at most 0.10 | 0.029 | 0.035 | holds, T_guest stays 0.25 |
| guest_tail_cores in K1 at most 0.1 | 0.009 | 0.010 | holds, the window stays both |
| an interval longer than 3 s in at most 1 of 28 runs | 0 of 140, the longest 2.02 s | 0 of 28, the longest 2.02 s | holds, g stays 3 s |
| medians of H_peak over the levels within 0.5 cores, vm / vm+aux | 1.69 / 1.69 | 0.56 / 0.56 | **fails twice**, T_host is not set |
| H_peak in K1, median and maximum | 2.10 and 6.87 | 1.07 and 2.30 | for information |
| K1a | G 0.023 in the first run; the tail of the build: h_i above 3 cores in the first 4 s, then none until 792 s | - | `SWEEP_SETTLE` stays 60 s |
| K2: the run with the editor marked in every repeat | H_peak 10.9, 9.7 and 8.5, marked at the provisional 4.0 | - | holds |
| K3: G about 4 and marked, H_peak moved by at most 0.5 | G 4.01 in three runs, H_peak in them 1.06-1.37 at a set median of 1.17 | - | holds |
| K4: the last sample at most P + 2 s old | at most 1.9 s | at most 0.4 s | holds |

- In the first K1 background work of the host fell on the end of the set (h_i up to 6.87 from 792 s
  of the record on). The second K1 had a quiet host and still missed the condition, by 0.06.
- In K3 the host marked two later runs as well, fixed-2x at 8.96 and 7.92 cores: background work
  about four minutes after the planned load had ended. The condition of K3 is judged on the three runs
  with the guest load.
- The condition is weak at four runs per level: with the levels of the second K1 relabelled at random
  (50000 draws, seed 157, permute.py and permute.json next to the report) the spread reaches 0.56 in
  12% of the draws and stays within 0.5 in 78%. The second K1 alone therefore neither shows nor rules
  out a leak of the stand's own work into H. Both calibrations are judged by the condition they ran
  under, and no limit was taken from these data.
- Signs of a possible leak: fixed-2x has the highest median H_peak in both K1 runs, 3.21 and 1.51
  cores, and in the second K1 rho of H_peak with the median latency is -0.307, over the footnote limit
  of 0.3 (0.014 in the first). Neither decides it: main ran its levels in order, so the level is
  confounded with time, and in the first K1 the background work fell on fixed-2x and fixed-4x.
- The first K1 is over the footnote limit as well, by the guest measure: rho of G with auc is -0.302
  (0.029 in the second).
- The condition on the spread is replaced by the rule "Accepting the measure H" below. It was written
  after these two calibrations and is not applied to them: T_host stays unset. Until a calibration
  accepts the measure a series on this host runs with `HOSTLOAD=off`: G judges, the host is absent, the
  runs count as unchecked, and by the README rule below such a series does not go to the README.

### Accepting the measure H

When the subtraction leaves a part of the testbed's own load in H, H grows with the traffic level and
the marks fall on the loud levels. The measure is accepted when the shift of H_peak by the own load is
shown to be below 0.5 cores (the step of the T_host grid), not when no difference is found. Both parts
run in one session, B right after A.

The steps of the next calibration:

| Step | What | Condition |
|---|---|---|
| K1a | the first call after the image build, `SWEEP_SETTLE=0` | the tail of the build over order_index sets SWEEP_SETTLE |
| K1 and the host half of K3 | parts A and B of the rule below, after 90 min of quiet, with kind, builds and other work stopped and no input on the host | the acceptance of the measure H and the limits of the table above |
| K2 | the main set three times, an editor with gopls started in the middle of run k | run k marked by host in every repeat; otherwise the outcome goes to LIMITATIONS; it does not decide the acceptance |
| K3, the guest | a container with 4 busy loops for 60 s during the main set | G of the runs next to it about 4 and marked by guest; it does not decide the acceptance |
| K4 | the age of the last sample at the start and at the end | at most P + 2 s, otherwise the wait for the record is raised before the series; it does not decide the acceptance |

| | Part A, traffic | Part B, a CPU step |
|---|---|---|
| What | `SWEEP_OUT=artifacts/<dir> bash scripts/sweep.sh -set main -order shuffled -flows 10 -duration 30s -repeats 28 -seed 157`, 7 levels, 196 runs | 20 pairs of 40 s phases in one container without the testbed: 4 busy loops and rest, the order within a pair random and given below |
| Observation | H_peak of the run | H_peak over a 31 s window that opens 4 s after the start of the phase |
| Comparisons | 21 pairs of levels, differences within a repeat | one, the difference within a pair |
| Time | about 111 min | about 27 min |

The interval of a shift: two-sided 95%, the Wilcoxon signed-rank test inverted. The n differences give
n(n+1)/2 Walsh averages in ascending order, and the bounds are the (c+1)-th from each end:

| n | 18 | 19 | 20 | 26 | 27 | 28 |
|---|---|---|---|---|---|---|
| c | 40 | 46 | 52 | 98 | 107 | 116 |

The first row that matches gives the outcome. Rows 1-4 are checked first, without reading H, and do not
depend on it:

| # | Condition | Outcome |
|---|---|---|
| 1 | part A or B ended with an error, or there is no report, no phase labels or no samples of the host record | technical stop |
| 2 | `.clock` of part A or B is not ok | not decided |
| 3 | fewer than 26 valid repeats of A or fewer than 18 valid pairs of B | not decided |
| 4 | the step did not act: in the valid pairs the VM took, on average over the window of the phase, less than 3.5 cores in any load phase or more than 0.5 in any rest phase | technical stop |
| 5 | any of the 22 intervals lies wholly 0.5 or more from zero | leak shown |
| 6 | all 22 intervals lie strictly inside (-0.5, 0.5), and the conditions of T_host, g and the p95 of G hold | accepted |
| 7 | otherwise | not decided |

- The order of pairs 1-20 of part B from left to right, 1 when the load runs first: `10010110010100101110` in
  attempt 1, `11011000110001001000` in attempt 2. The order of part A follows from `-seed`.
- A run is valid with guest ok, host ok or gap and no broken circuit, node limit or profile mismatch;
  one that is not drops its whole repeat. A phase is not valid with a clock step, an interval that is
  not valid or an uncovered edge of its window, and drops its pair. Nothing is left out by the value of
  H, the cause of a load or the time.
- A false acceptance needs no correction for the 21 comparisons: the measure is accepted only when all of
  them pass, so it is no more likely than with one comparison. This does not cover row 5: there any one of
  the 22 intervals is enough, and the 2.5% do not bound the error of "leak shown".
- Leak shown: H minus vm is rejected on this host without a repeat; another measure is accepted only by
  the same rule on new data. Not decided: one second attempt, whole, on another day and on seed 158, the
  data of the attempts are not pooled; after the second H is absent on this host. A third attempt under
  this rule is possible only with another measure or another host, and the tolerance, the level and the
  number of repeats do not change for it.
- A technical stop does not spend the attempt: it starts again whole, with the same seed and order, and
  the data of the stopped one are not used. At most two are allowed over both attempts together; after
  the third H is absent. An attempt interrupted by hand is not decided.
- An attempt can be put off until it starts. Input on the host after that does not stop it and stays in
  the data.
- The code does not enforce any of this: by default sweep.sh keeps the host record, and the rows are marked
  against the provisional T_host. Until the measure is accepted, and when H is absent by the rows above, a
  series on this host runs with `HOSTLOAD=off`, which gives its rows the host status absent.
- Every attempt and every stop is published.
- The scripts that check rows 1-4, compute rows 5-7 and simulate the errors below are not in the repository:
  the rule can be applied from this text, the table of errors cannot be recomputed from it.

Errors on a synthetic host record with autocorrelation, spikes and episodes of foreign work, level 2.5%,
2000 repetitions per cell (8000 for a shift of exactly 0.5 in one pair of levels):

| Share in which the measure is accepted | quiet host | 2 foreign episodes per hour | rare spikes | busy host |
|---|---|---|---|---|
| no leak, the 21 intervals of part A | 0.998 | 0.724 | 0.326 | 0.000 |
| a shift of 0.5 in one pair of levels, part A | 0.021 | 0.017 | 0.007 | 0.000 |
| no leak, both parts and T_host, one attempt | 0.99 | 0.65 | 0.23 | 0.00 |

Two attempts give at most 5% false acceptances. The bound assumes that a leak shifts H_peak by a constant,
so that the differences are symmetric around the shift; for a leak of another shape, such as the bursts
below, it is not guaranteed. The simulation leaves out the clock check, g, the p95 of G and dropped repeats and
pairs, so the real chance of an acceptance is lower than in the last row. On a busy host the rule answers
"not decided".

The earlier condition asked for the medians of H_peak over the 7 levels at 4 repeats to lie within 0.5
cores. It compared estimates without their error, and the levels ran one after another, so host drift
could not be told from a level. The spread was 1.69 at cae1ad0 and 0.56 at c042a78, and the measure was
not accepted either time ("Outcome of the calibration").

These data give no acceptance under the new rule and do not enter its decision: the K3 that held does not
count, part B repeats it. But the rule was designed after them. The noise models of the error table were
fitted to the spread of H_peak in their host records: the quiet host to the second K1, the busy host to
the first K1, the rare spikes to a K2 set of the first calibration. The number of repeats, 28, was chosen
from the acceptance rates on these models; the tolerance of 0.5 cores and the 2.5% level were not. The 5%
bound covers the two attempts under the new rule, not the two calibrations before it.

What an acceptance does not prove:

- it does not rule out a leak below 0.5 cores: the statement is "the shift is below 0.5 cores", not "there
  is no leak";
- rare bursts of the own load (4 cores in 10% of the runs of one level) pass on a quiet host in 67% of the
  cases; the number of runs with H_peak > T_host per level and the outcome of the series show them;
- the scope is the levels of main at 10 flows and up to 4 busy cores in the guest.

The outcome, the limits and the distribution of H_peak are written here before the series.

### Summaries and the README

- The summary of a line (a cover or silent level, a conversation line, a detector of the events set):
  load_flagged_runs, load_unchecked_runs, load_native_runs over the clean runs; unflagged, the same summary without
  the marked rows; load_note. The load object: the limits, the host record file, its CPUs and
  period, the clock offset, clock_after, virtualized, the guest's CPUs, the bad lines of the record,
  guest_tail_cores, first_run_guest_cores and outcome.
- The median without the marked runs checks the sensitivity of a line; levels are not compared by
  it.
- outcome: PooledRankCorrelation of a measure (G with guest ok, H_peak with host ok or gap) and the
  outcome (the AUC; for main, rates and paced also the median latency, for silent D, for events whether
  D2 was right) over the lines, the clean rows, marked or not, together. rows counts line rows, not runs:
  a main run enters once per bin.
- Printing: a `load:` line before the table, flg, unc and the AUC median without the marked runs
  with its minimum and maximum in each line; for cover and conversation the median without the
  marked runs with its 95% interval and the corridor verdict; for silent the median of D without the
  marked runs with its 95% interval, no corridor; for events how many of
  the runs without a mark named the target; a `load outcome rho` line at the end.

The README rule, which covers [RESULTS](RESULTS.md) as well. The code computes the first three rows; the last is applied at review from
load_unchecked_runs, virtualized and clock_after of the summary and from the `.clock` file, whose
verdict comes only after lab exits:

| Level | Condition | Action |
|---|---|---|
| call | any \|rho\| in outcome above 0.3 | a footnote at the table: the load moves with the outcome, both medians for the lines with marks |
| line | load_flagged_runs > 0 and 5·unflagged_clean < 3·clean_runs | load_note withhold: the number of the line does not go to the README |
| line | the corridor verdicts of all runs and without the marked ones are both defined and differ | load_note footnote: a footnote with both |
| call | load_unchecked_runs > 0 on a virtual host, `.clock` not ok, clock_after without the file | the series does not go to the README |

- A verdict that becomes undefined is not a footnote: the rule of the number covers it.
- After withhold the set is measured again once, whole, on a quiet host; every attempt is written. Which
  verdict of the events set then stands is in its own rule.
- Tables of new series carry the line "marked by load: k of n clean runs", earlier ones "load mark
  not measured (series before the rule)".
- No causal claim: a marked run is not necessarily spoilt.

### Running

- `scripts/sweep.sh` from Git Bash on Windows starts the sampler before the image build, writes
  `<SWEEP_OUT>/hostload-<stamp>.log`, waits SWEEP_SETTLE after the build, probes the clocks and
  passes `-host-load` and `-host-clock` to the sets with the mark; for the other sets the record is
  written without the flags.
- `-ExecutionPolicy Bypass` holds for the sampler's process alone. Add-Type compiles the sampler
  once before the first sample, through csc.exe with its files in %TEMP%; after that the script
  only reads counters and writes only its record.
- The sampler stops on its stop file, when the shell of the sweep is gone (a sweep killed before
  its trap) or after 24 h. Without the Windows pid of its shell sweep.sh stops with code 2.
- `HOSTLOAD=off` turns the sampler off: such a series without H is not checked. There is no sampler
  from WSL or on Linux.
- The cost: two quiet windows of 1 s per run, about 6.7% of a 30 s main run; `-load-warm`, 5 s
  before the first run with a host record. Without a record there is no such pause, and
  first_run_guest_cores shows the first run.

## The link of the testbed

The lab harness builds its nodes and clients with the classical link (KEM none) on both suites, although a
node and a client default to the hybrid one on c25519: rows stay comparable with the recorded series. The flag
`-link-kem` picks another link; there is one choice for a run, and it holds for the nodes, the clients and the
frame taps together. A source test lets no configuration in lab and cmd/lab leave the KEM to the default of
the suite.

| Case | What `-link-kem` does |
|---|---|
| main, rates, paced, cover, conversation, silent | one value: none (the default) or mlkem1024 |
| perf | none or the pair none,mlkem1024: both links in every repeat, at one `-perf-keymem` level. The control comes first in the value of the flag, and the cells of a repeat run in random order. GOST runs over none alone |
| suite, mlkem1024 alone for perf, a repeated value, mlkem1024 on GOST | refused before the first run, code 2: a row names a link and not the rule that picks it |
| an ML-KEM library that does not agree with itself | code 1 before the first run |
| the other sets | the flag is refused: they measure no link or their plan is frozen |

- A handshake message is 2112 bytes over any link, exactly four frames of 528. A tap that skipped 528 would
  keep its frames aligned and silently add (2112 - 528)/528 = 3 frames in each direction, so a test holds
  the number of frames over either KEM.
- The recorded series, all but the e2e target of keymem (db6b029), sent classical handshake messages of 528
  bytes, with the version, the mode and the address of a node in the clear. Now the first message is sealed
  and both take 2112 bytes (ARCHITECTURE, "Link encryption"). The taps leave the handshake out and the
  frames after it are the same, byte for byte under the same keys, so the numbers about frames keep their
  meaning. Whatever times a handshake is another measurement: the setup of a circuit, the handshake
  benchmarks, the start of a node observation.
- A lab test compares the handshake messages of clients and nodes, of both suites and of a hybrid and a
  classical link by length and by the discriminant of block 7 over the first three bytes, the entropy of the
  bytes and the share of ones. It is a check on made-up handshakes with a wide margin, with the former format
  as its control, and no measurement: the time of a message is not in it, and it gives no number.
- The child node of the perf set names the KEM of its links in its answer; a difference from the cell
  ends the invocation.
- Rows and summaries of runs over a link that name a suite carry the field `link_kem`; an earlier report
  of such runs without the field reads as `none`. Rows with different link_kem never share a line, a
  median or a pair. A repeat of the levels of the cover plan that came over another link than that of the
  summary counts in dropped_pairs, and a perf row that is not in the plan in `unplanned_rows`; a series
  is accepted only without that field.
- With mlkem1024 the link is named in the print and in the names of the summary's tests
  (`lda_auc kem=mlkem1024`); with none the print is as before.
- The `lab/nodeview` report has no such field: its plan is frozen, and the setting follows from the
  revision and from the check of the handshake size (2112) before a run. The reports of the deny and vault
  sets and of the stretch target of keymem have none either: they measure no link. The cell and e2e
  targets of keymem name it, always none. In the bench report
  only the benchmarks of link measure one, and the KEM is named in the leaf.

| Published numbers | Comparable |
|---|---|
| main, rates, paced at 8a7b140, the network profiles at 8b7b963, the timing mark at f0f1885 | as far as the link goes, with runs at link_kem = none; the cell path changed after these revisions too (block 6), which the round trips below a millisecond can show |
| paced at c042a78 | the classical link, link_kem = none; compared with paced at 8a7b140 in block 1, "Results of the node delay level" |
| perf, 7435107 | as far as the link goes, with runs at link_kem = none; the changes of the cell path after 7435107 are listed in block 6 |
| the relay and wire benchmarks, 7435107 | the link is not in them: BenchmarkSetupAtNode measures a setup without the link handshake; the changes of the cell path after 7435107 are listed in block 6 |
| block 5 (the container), the sampling of paths | there is no link |
| block 3, node observations ee804c8 and 8a7b140 | the classical link and the classical end-to-end handshake only. A node then read the address of the node before it in the clear; now it opens the first message with its own link key, as the node itself does. The record keys, the order of work on a tick and the rules of repeated puts changed after these revisions, so new -peer rows are neither pooled nor compared with the published ones without a new series |
| block 4, key memory eddddb2 | cell keys and the classical link only; neither zero nor nonzero matches say anything about ML-KEM keys |
| block 4, the stretch target cae1ad0 | there is no link |
| block 4, the e2e target db6b029 | the classical link, its first message already sealed, and the classical end-to-end handshake, no renewal of the keys, no drain slots; says nothing about ML-KEM secrets. Rows with another end-to-end handshake, a renewal or drain slots are not pooled with it |

The cover (plans modes and clock), silent and conversation sets and the middle part of the perf set have
no recorded series; their future rows carry link_kem as well.

## The end-to-end layer of the testbed

The -peer clients of the harness (the conversation set, the events set, `lab/nodeview`, the e2e target of keymem, the cards
of the vault set) run the
classical end-to-end handshake (KEM none) on both suites, although a client defaults to the hybrid one on
c25519, for the same reason as the link. KEM none is necessary for comparing with the recorded -peer rows
and not sufficient: the end-to-end layer changed under it as well (the table above). The choice is explicit in the code as well and held by the source
test. There are no conversation runs with `e2e_kem=mlkem1024` yet: they come with the series over the
conversation topology ([#23](https://github.com/jimichi-org/jimichi/issues/23)), a second line beside none,
with the fields `tick_lag_p99_*` apart for the ticks of a handshake restart and the ticks after the last
part.

- The conversation report carries the field `e2e_kem` in its rows, lines and summary, always `none` now; an
  earlier report without the field reads as `none`. Rows with different e2e_kem never share a line, and
  with a KEM the print and the names of the summary's tests carry `e2e_kem=mlkem1024`.
- The events report carries `e2e_kem` in its rows and summary, always `none`, and `e2e_renew` beside it.
- The deny set is no measurement and runs both handshakes: four rows on c25519, `none` and `mlkem1024` with
  the recipient in both roles, and two on GOST; `e2e_kem` is in every row. Its conversation goes through one
  renewal of the keys, and the records with its parts are marked `part`.
- The conversations of the lab testbed, those of the events set included, run without a renewal of the keys
  (-renew-every 0 of the client), as in the recorded series. The conversation and events reports say so in
  the field `e2e_renew` beside `e2e_kem`, always `0s` now; an earlier report without the field reads as
  `0s`, and in the conversation report rows with different pauses never share a line. The deny and the
  renewal sets (block 4) have renewals, and the report of the second one has the same field. So no set
  measures yet how late a request goes after a tick with the work of a renewal.
- The `lab/nodeview` report, the e2e target of keymem and the vault set have no such field: the plan of the
  first is frozen, the second names the handshake in the limitations of its manifest, and in the third the
  card lies encrypted in a region of constant size.

## Experiment blocks

### Block 1. Flow linking, adversary A1

Status: partly implemented. The lab runs the baseline attack over the series with cover traffic,
a constant rate at the client, nodes on their own clocks and one level of exponential delay at the
nodes in the echo topology; the paced series with the delay level is recorded at c042a78; the correlator of the
two entries of the conversation topology is implemented, its series is planned ([#23](https://github.com/jimichi-org/jimichi/issues/23)); the rest of
this block is planned.

Baseline attack, implemented: Pearson correlation of cell counts per window on the client-entry
link and on the link into the last node, every entry flow against every exit flow.

Three attacks without training are scored beside it. The lag attack takes the median time from an
entry frame to the next exit frame, which is small for the true pair when nodes forward at once. The
tick attack looks for a link between the number of cells that could be waiting on the clocks of the
nodes and how late a tick is against its own grid. The third takes the largest such link over eight
periods back and does not know the number of nodes. Fields auc_lag, top1_lag, auc_tick, auc_tick_lag,
defined in the section "Statistics"; no series has them yet.

The learned attack is a convolutional network with two towers and a correlation over lags, trained on
runs of its own ([flownet/README.md](../../flownet/README.md)); its series is planned
([#67](https://github.com/jimichi-org/jimichi/issues/67)), its rule and its controls are below, in
"Learned correlator". Training, selection and test are split by run and by seed, and the test runs are
recorded after the model is frozen. Gradient boosting over window features is not built: it asks the
same question, and the network also sees the frame times.

Beside it an informed observer: the windows of the link to the exit are shifted further forward by
the expected wait of the node measures, (h - 1)(period/2 + mean delay), the field auc_node_offset;
null without node measures. The main field auc is shifted by the network delay only, as in the
published series, and for rows with node measures serves only comparability with them. Claims on
the node measures (clocks, delay) and comparisons of their levels rest on auc_node_offset: without
padding a constant shift of several windows would otherwise pass for protection. A shift search
is not implemented, and the learned correlator ([#67](https://github.com/jimichi-org/jimichi/issues/67))
is not measured, so neither is claimed to be stronger. On fixed-*, where nodes forward at once, the lag
attack reads the constant shift that a window blurs; under node clocks it can tie all pairs at 0.5, so
a low auc_lag there does not show protection.

| Factor | Levels | Topology |
|---|---|---|
| Cover traffic | none, 0.5 of payload, 1.0, 2.0 | echo |
| Client schedule | at once, constant rate where a payload takes the slot of a cover cell | echo |
| Node delay | none; sending on the node's own clock (-period); an exponential delay per cell with a mean of 33.25 ms that keeps the order (-delay, level delay-70ms of the paced set); series recorded at c042a78 | echo; relay clocks and delay are off in the conversation |
| Concurrent flows | 2, 5, 10, 20; 128 in the series of the learned correlator | echo; K conversations in the conversation, from the pilot |
| A record in every request (CoverPuts) | yes, no | conversation |
| Fetch schedule of the recipient | BRate = ARate, BRate = 2 ARate | conversation |
| Leak, positive control | no, yes | conversation |
| Primitive suite | GOST, X25519 | both |
| Network profile | lan, wan30, wan100 (section "Network profiles"); series recorded at 8b7b963 | echo |

Not factors of the block:

- Uniform delay: the plan of the work has one level; the exponential one is taken because it has an
  exact test of its distribution and a closed model of the held cells (held share, mean, tail). A
  second shape would double the series without a new question. The memorylessness of the
  exponential buys nothing here: the order is kept and nothing is mixed.
- Batching by k cells: every circuit runs over a connection of its own and a second setup on a
  taken link is dropped, so there is nothing to gather on a link; a batch of cells of one circuit
  under strict order is a delay up to the k-th cell. Mixing across circuits is a separate measure
  ([#82](https://github.com/jimichi-org/jimichi/issues/82)).
- Variable cell size: the size is fixed by the format, 512 bytes, with no switch; the
  indistinguishability of payload, cover and control cells rests on it. Message size classes
  ([#68](https://github.com/jimichi-org/jimichi/issues/68)).

Plan: one factor at a time against the baseline, then a full factorial over the subset where cover
traffic and the node measures (clocks, delay) are expected to interact. The headline result is the curve of bandwidth
multiplier against attack AUC; confidence intervals across runs are planned with the full series
([#23](https://github.com/jimichi-org/jimichi/issues/23)).

#### Recorded traces

Status: implemented, the series is planned ([#67](https://github.com/jimichi-org/jimichi/issues/67)). The
reports of the block hold frame counts per window, and an attack on the moments of frames needs the
moments themselves.

| Run | What it does |
|---|---|
| `-traces` of main, rates, paced | writes the traces of every run beside the reports; the other reports stay the same. When the traces cannot be written they end with the last whole run, and the series goes on to its reports. On a full disk the traces give the reports their room, the last run first, down to none: a disk that holds the reports alone holds them with `-traces` too. Both end with code 1. A report without room even so is not there at all, and the others are still written. The index takes its room the same way and with the same code, here and in `-set trace`, but leaves the last run |
| `-set trace` | only writes the traces of the `-levels` of the paced set: none, fixed-70ms, relay-70ms, both-70ms by default, 128 flows, 30 s. The order of the levels in a repeat is always random, over lan, c25519 and a link without a KEM. It neither computes nor prints a score: a number seen here could decide which runs are kept |
| `-set flow -flow-phase fit`, then `test` | lays the recorded runs out for a trained attack, with the broken pairs and the planted leaks of its controls; no traffic |
| `-set flow -flow-phase score` | reads the scores of the trained attack, scores the other five on the same runs, and judges all by the plan |

| File | What it holds |
|---|---|
| `traces-<stamp>.jsonl.gz`, schema trace-v1 | one line per run, a gzip member of its own and on the disk at once: the configuration, the seeds, the revision, whether the run is clean and why not, and the moments of the frames of the four traces in microseconds from the opening of the window, negative before it. No addresses, no keys, no circuit identifiers. The entry and the exit of a flow stand under one index, which is the truth, so the file is as secret as private: mode 0600, except on a mount without modes |
| `trace-<stamp>.json` | the same lines without the traces, with the load mark, and the SHA-256 of the file of traces; written after the last run, whole or not at all: it names the runs that stayed, and is missing when there was no room for it beside a single run or the recording was cut short. The runs then have no load mark |
| `<work>/shared/` | what the attacker gets: the plan, the parts fit and choose with the truth, the part test without it (`plan.json`, `fit.jsonl.gz`, `choose.jsonl.gz`, `test.jsonl.gz`) |
| `<work>/private/` | what the names of the runs stand for: `fit.json` and `truth.json` with the repeat, the seeds, the time, the truth, the load mark and the SHA-256 of the files the phase wrote to shared; `report.json`, the copy of the report |
| `flow-<stamp>.json`, schema flow-report-v1 | in `-out`: every run by every attack, the levels, the controls, the curves of the planted leak, the verdicts over all clean runs and without the marked ones, the plan, the hashes of the files, the revisions of the traces and of the code that scored |

- Frames after the run was read are not written: the harness closes the clients in the order of
  their index, and the last frame would give the pair away.
- The shared files hold the frames from the opening of the window to its close plus
  (h - 1)(period/2 + mean delay); no attack reads further on the lan profile. Under another one the exit
  windows shift by the network delay too, so the plan takes lan alone. The setup frames before the
  window come flow after flow in the order of the truth and stay outside shared, in the file of traces.
- The exits of every run are permuted (stream 37, the variant and the SHA-256 of the line of the run in
  the file of traces), and the runs are named in a random order (stream 38 and the same of all the rows of
  the part). The line holds what shared does not: the setups, the backward traces and the time of the run. So
  the order does not follow from the plan and its seeds, and a repeated export of the same traces gives
  the same bytes. A test line carries no repeat, no seed and no time. The runs of one repeat can
  still be recognised: its levels share the message schedule, and their entry traces are alike. Hence a
  permutation for every level and variant: the pairs of an easy level do not name those of another.
- Before a phase shared holds nothing but the files of the phases before it: nothing at fit; the plan,
  fit, choose, `frozen.json` and the weights it lists at test, the test and `scores.jsonl.gz` at score. Any
  other file is named and refused with code 1, and so are traces that lie in the directory of
  `-flow-work`. A temporary file `.tmp-*` of a killed export is such a file too and is removed by hand.
- The moments are rounded down to a microsecond, while the reports score nanoseconds: auc_lag, auc_tick
  and auc_tick_lag computed again from the traces can differ slightly from those of the report. Attacks
  are compared with one another on the same traces.
- The plan (flow-plan-v1) names the parts with their base seeds and repeats and the configuration of
  every level. One run seed in two parts, the repeats 0-99 of the seeds 1, 157 and 158, a run of
  another configuration or revision or outside the plan, and a missing run are refused with code 1.
- The test phase needs `shared/frozen.json` (the table below): the hashes of the plan, the exports and
  the weights match, every model of the plan is there, the choice follows its rule, and every run began
  after frozen_at.
- A run that is not clean goes to no file of shared and is listed in private. A level with fewer than
  two clean runs in fit or choose is refused with code 1, a broken pair takes two; in the test the other
  levels go on, and the export prints the clean and the planned runs of every level.
- A flow that is not set up costs one run (setup_failed), and three such runs in a row stop the
  recording with code 1. A recording cut short is read up to its last whole run and goes on with
  `-first-repeat`; of two records of one run the one begun earlier is taken, whatever it holds.
  Damage in the middle of a file is refused.
- The trace set refuses the revision unknown or -dirty before the first run; `-trace-pilot` allows it,
  and only the plan of a pilot takes such runs. The flow set always wants `-rev`, for such a pilot
  `-rev unknown`.
- The file of traces is read into memory whole, once for the hash at the end of a recording and once in
  the export, and it grows with the flows, the duration and the repeats. A long series is split into
  several recordings with `-first-repeat`; `-flow-traces` takes them all.

The commands. The first is given for each part, fit and choose. The model is frozen after the second,
before the test runs are recorded; the trained attack scores the test before the last; the `-flow-*`
flags have no defaults. `flownet/run.sh` runs the trained attack in a container that has no network and sees
`<work>/shared` alone:

```
lab -set trace -rev <rev> -seed <seed of the part> -repeats <n> -out <dir>
lab -set flow -rev <rev> -flow-phase fit -flow-plan <plan.json> -flow-traces <file>,<file> -flow-work artifacts/<work>
bash flownet/run.sh train artifacts/<work>
bash flownet/run.sh freeze artifacts/<work>
lab -set trace -rev <rev> -seed <seed of test> -repeats <n> -out <dir>
lab -set flow -rev <rev> -flow-phase test -flow-traces <file>,<file> -flow-work artifacts/<work>
bash flownet/run.sh score artifacts/<work>
lab -set flow -rev <rev> -flow-phase score -flow-work artifacts/<work> -out <dir>
```

`-flow-plan` is required in fit; the plan of the series is `flownet/plan.json`, that of a pilot is a file
under artifacts. The later phases read the copy in shared, and a plan given to them must be the same byte
for byte. The fit phase of a second attempt also takes `-flow-first`, the report of the first one or the
word `stopped`. In the score phase `-rev` is the revision of the code that scores, a commit outside a
pilot, and a test is scored once: the report in private closes the directory. The files below are read
strictly: an unknown field, a matrix of another size, a missing score, a missing run and one too many are
refused with code 1.

| File | Fields |
|---|---|
| the plan, flow-plan-v1 | schema; pilot; attempt, 1 or 2; parts, each with part (fit, choose or test), base_seed, first_repeat, repeats and levels; levels, by the name of a level its suite, link_kem, flows, hops, duration_us, rate_us, cover_us, relay_period_us, relay_delay_us, send_us, arrivals_us and net_profile (lan alone), as in a line of the traces; attacks, claims, controls, strengths, thresholds and training, the rules of "Learned correlator". The code carries the same rules, runs and configurations, and a plan with any other value, other levels or other base seeds is refused: a threshold or the size of the series changes only with the code. The plan of a pilot may have other parts and other numbers at its levels, not other rules |
| `shared/frozen.json`, flow-frozen-v1 | schema; plan_sha256, fit_sha256 and choose_sha256, of `plan.json`, `fit.jsonl.gz` and `choose.jsonl.gz` in shared; code_sha256, the SHA-256 by name of the files of flownet/ the weights and the scores come from, which the report repeats; weights_sha256, the SHA-256 by the name of every file of weights; choose_loss by the same names, null for a model that did not converge; chosen, one entry of level, variant and weights for every variant of every level; frozen_at, RFC 3339. python, torch, numpy, cpu and threads. The lab does not compare the code and the environment with anything, `flownet/run.sh score` refuses to go on with other code or in another environment |
| `shared/weights/<level>-<variant>-<view>-<seed>.npz` | the weights, straight in this directory; arrays of float32 and code, the hashes of the files it was trained by; the lab checks their hash and does not read them |
| `shared/scores.jsonl.gz`, flow-scores-v1 | a line for every line of the test, in its order: schema, run, model, the name of the weights chosen for its level and variant, and scores, a row for every entry with a number for every exit. Scores are rounded to 1e-6, so a tie stays one |

#### Learned correlator

Status: the plan, the controls and the judging are implemented (`-set flow`), and so is the network
([flownet/README.md](../../flownet/README.md)); the series is planned
([#67](https://github.com/jimichi-org/jimichi/issues/67)). Everything below is fixed before the first run of
the series.

The network has two convolutional towers, one for the entry and one for the exit of a flow, and a correlation of what
they give over lags. A model is trained for every level, as the adversary knows the configuration, and scores each pair
of flows by itself. Its input is the count of frames in steps of 10 ms, in the second view also how late they are
against the grid of the clock; the layers, the training and its constants are in flownet/README.md.

| Part | Base seed | Repeats | Levels | Runs |
|---|---|---|---|---|
| fit, the training | 671 | 24 | none, fixed-70ms, relay-70ms, both-70ms | 96 |
| choose, the choice of a model | 672 | 8 | the same four | 32 |
| test, levels of the controls | 673 | 30 | none, fixed-70ms | 60 |
| test, levels of the claims | 673 | 120 | relay-70ms, both-70ms | 240 |

- Echo topology, 3 nodes, c25519, no KEM on the link, 128 flows, 30 s, a message every 200 ms on average, the lan
  profile. The numbers are not put in one row with the series over 10 flows.
- The parts share no run and no run seed, and pairs are made within a run. The test is recorded after the models are
  frozen.
- With 120 repeats the outcome corridor at both levels has a probability of at least 0.9 when there is nothing to find
  and the AUCs of the runs spread 1.2 times as wide as in the model of Hanley and McNeil. The report gives the
  probability at the number of clean runs it had.
- For every level and variant one model is taken: the one with the least loss on choose, the view counts before late and
  the smaller seed on a tie. The test phase checks that all 66 models of the plan are there and that the choice follows
  this rule.

Six attacks take part in the verdict, and none is picked: the network, the window attack at 10 ms and at 100 ms, both shifted
by the wait of the nodes, the lag attack and the two attacks on the lateness of a tick. The last two need node clocks.

##### Controls

An interval is that of the median over runs by order statistics, two-sided, at the level named.

| Control | What | Condition | Otherwise |
|---|---|---|---|
| K1, no protection, none | the network against each window attack | the lower bound of the median difference of the AUC in a run at 0.95 is at least -0.001; the median AUC of the network is at least 0.999; its TPR at FPR 0.01 over all runs together is lower by 0.005 at most | the network is not admitted at either level |
| K2, a known leak, fixed-70ms | the same | the same with -0.005, 0.99 and 0.005 | the same |
| K3, broken pairs: the entries of a run with the exits of the next clean run of the level, the last with the first; fixed-70ms, relay-70ms, both-70ms | the network is trained and tested on them, the other attacks are only scored | the interval at 1 - 0.01/16 holds 0.5, at the claimed levels it lies in [0.45, 0.55] as well, and every run has a score | the attack is not admitted at that level; the network, when it fails on fixed-70ms, at both |
| K5, a leak planted in copies of the traces of the claimed level itself | all six attacks, the network trained on such copies | for both shapes at the strength of the control the interval of one admitted attack at 1 - 0.05/6 lies outside [0.4, 0.6] | no outcome corridor at that level |

- The network also needs 20 clean runs of fit and 6 of choose at every level and 25 of the test at none and
  fixed-70ms.
- K3 makes 16 checks. The pairs follow the order of the seeds and repeats, and whether a run is clean is settled
  before any score.
- The number K4 is not used: a permutation of the truth gives an AUC of 0.5 on average for any matrix, so as a control it
  could fail by chance only. It is a known answer of the tests.

| Planted leak | Strengths | Rule | Strength of the control |
|---|---|---|---|
| shift | 1, 3, 10, 30 percent | with this probability an entry frame moves the first exit frame after it by 10 ms | 10 at relay-70ms, 30 at both-70ms |
| late | 10, 20, 50, 100, 500 us | the first exit frame after an entry frame plus a uniform share of the node period comes later by this much | 100 at relay-70ms, 500 at both-70ms |

- Only the recorded traces are changed. A frame moves once at most, the frames are put in order again, and the cut to the
  window comes after that. Which frames move is drawn from stream 39 and the hash of the line of the run.
- The parts fit and choose get the leak in all clean runs, the test in the first 40 of a level. The report gives the whole
  curve for every level, attack and shape, and the least strength from which on the interval at 1 - 0.05/12 leaves 0.5
  out at every larger one, or that the attack does not see the shape.
- A planted copy stands in shared beside the run it was made of, and the two compared name pairs. The test is blind
  against a mistake and not against a program that looks for this: the network scores a pair from its two traces alone,
  which a known answer of flownet/ holds.

##### Rule

The unit is a clean run. A load mark leaves no run out: the verdict rests on all clean runs, the one without the marked runs
stands beside it, and where they differ both are given. The first line that holds is the outcome of a level:

| Line | Condition | Outcome | What is claimed |
|---|---|---|---|
| 1 | the interval of the median AUC of an admitted attack at 1 - 0.05/12 leaves 0.5 out, on either side | leak | this attack links the level; weakly, when every admitted attack also meets the bounds of line 4 |
| 2 | fewer than 110 clean runs of the test | few_runs | nothing, the numbers are descriptive |
| 3 | one of the six attacks is not admitted, or had a run without a score | instrument_failed | nothing; the attack and the control are named |
| 4 | K5 of the level is met, and for all six attacks the lower bound of the 0.2 quantile and the upper bound of the 0.8 quantile at 1 - 0.05/2 lie in [0.45, 0.55] | corridor | these six attacks, the network at this training size, stay in the corridor at this level; and from which strength they see the planted leak |
| 5 | otherwise | not_shown | neither linking nor the corridor is shown |

- An AUC below 0.5 is a leak too: the adversary learns the sign in training.
- A run in which no pair has a score counts as 0.5. That stands against a leak and never for a corridor, line 3.
- The network against the five others is a family of its own: Wilcoxon by runs, the largest p of a level, Holm over the
  two levels, and the network above every one of them. An attack whose median is below 0.5 is read the other way round here,
  which can only help it. Without this the claim is that the network showed no advantage; equality is not claimed.
- Not claimed at all: that flows cannot be linked, that learned correlators do not work, an upper bound, anything about
  the 35 ms levels, GOST, other network profiles or the conversation topology.
- Every outcome ends with code 0. A null result is a result.
- A second attempt, on the seeds 681, 682 and 683, is the last one. It is allowed when a level came to few_runs or
  instrument_failed or the recording stopped for good. A level that came to leak, corridor or not_shown keeps that
  outcome. All attempts are published.
- Descriptive, without a claim: the TPR at FPR 0.01, 0.001 and 0.0001 of all runs together with the median and the range
  over runs, the precision at the base rates 1/F and 0.001, top-1, the rank of the true sender.

A pilot has its own seeds and no verdict: with 6 runs of the test there is no interval at these levels. Its report gives
gates on medians (K1, K2, K3, K5 as above, the attacks without training over all its parts, 0.95 of the runs clean)
and the largest spread of the AUC on broken pairs. A pilot changes nothing in the plan.

#### Node delay

Status: implemented, series recorded at c042a78 ("Results of the node delay level" below).
A node with `-delay` (the field lab.Config.RelayDelay,
level delay-70ms of the paced set) holds every data cell for an exponential time of mean μ.

| What | How |
|---|---|
| Rule | cell i of one circuit and direction: a_i the arrival after the counter check and the key work, X_i ~ Exp(μ) independent, it leaves at due_i = max(a_i + X_i, due_(i-1)); a cell is held when a_i + X_i < due_(i-1) |
| Where | a stage on every direction of the circuit: forward at the entry and the middle, backward at the middle and the entry, the exit's reply; before the queue of the node clock, without a clock before the write to the link; at h = 3 five stages per round trip |
| Not held | the setup control cell (the node writes it before the stages exist), padding (the pacer makes it after the stage), opening and closing of connections |
| Client cover | held: the node cannot tell it; the exit can, but holds the cover reply the same way, or the timing would give away the real ones |
| Draw | 8 bytes of crypto/rand, U = (k + 1)/2^53 in (0, 1], X = -μ ln U truncated to the nanosecond; X is at most 53 ln 2 μ = 36.7 μ; the node takes no seed |
| Run drain | 300 ms + 4h (Rate + RelayPeriod + Jitter) + 8h RelayDelay: 1098 ms for delay-70ms, as for relay-70ms; the tail of five stages without held cells beyond it P(Gamma(5) > 33.02) = 2.6e-10 |
| End of reading | after the drain a sleep up to origin + Duration + network tail + (h - 1)(RelayPeriod/2 + RelayDelay), so the shifted windows of auc_node_offset are complete; for relay-* and both-* this is up to 66.5 ms later than in the published series: windows, auc, latency and cost are the same, but Closures, broken_flows and the relay counters are read later, so flow_closed and broken_runs of these rows are checked against the published series before claiming comparability; relay_link_multiplier of delay-70ms is computed on the window without this shift: cells of the last 66.5 ms of the window reach the link to the exit after it ends, and the row has no padding to make up for them, so the multiplier is low by about NodeOffset/Duration, 0.2% at 30 s |
| Combinations | the lab refuses RelayDelay with a mark, an external exit and the conversation topology: their relays do not turn the delay on |

- The measure only blurs the timing of the cells of one circuit and mixes nothing: the counter
  order is kept, and with one circuit per connection there is nothing on a link to mix. No claim
  of unlinkability or mixing rests on it.
- The setup control cell crosses the chain at once, so the setup of a circuit can be matched on
  the entry link and the last link at any μ (LIMITATIONS). The windows of delay-70ms, as of every
  level, open after the last setup frame (openWindow): setup timing does not enter the AUC, and
  the measure claims nothing about the linkability of setup.
- Difference from a FIFO delay (a pause Exp(μ) before each cell of a queue, leaving at
  max(a_i, t_(i-1)) + X_i): the realised FIFO delay depends on the load, with Poisson arrivals
  μ/(1 - ρ) on average, ρ = λμ, and is unbounded at ρ ≥ 1. Two cells at one moment: the node's rule
  gives the second E[max(X_1, X_2)] = 1.5 μ, FIFO 2 μ. A burst of k cells under the node's rule
  leaves in H_k groups on average (the record times of the draws), the last at about μ H_k.
- The parameter μ = 70 × 0.95 / 2 = 33.25 ms is fixed before the series, at an equal nominal mean
  wait with relay-70ms: half the period 66.5 ms is the nominal wait for a tick at a uniform phase,
  over the five steps of a round trip 5 × 33.25 = 166.25 ms for both levels, and the shift up to
  the link to the exit (h - 1) × 33.25 = 66.5 ms. The levels are equal in the nominal mean, not in
  delay: the median of a sum of five Exp(μ) is 4.671 μ. The round-trip medians of both levels are
  given side by side from one series, and the levels are not called equal in delay.
- Model of the held cells with Poisson arrivals of rate λ (exact for the first stage):
  P(D ≤ t) = (1 - e^(-t/μ)) exp(-ρ e^(-t/μ)), held share 1 - (1 - e^(-ρ))/ρ. On the stand a client
  sends once per 200 ms on average, ρ = 0.16625: 7.9% held, E[D] = 1.081 μ. The node counts the held
  cells itself (relay_delay_held_cells).
- Comparisons (section "Comparisons"): delay-70ms against none, its auc_node_offset against the auc
  of the row none, in the full series ([#23](https://github.com/jimichi-org/jimichi/issues/23)) by Wilcoxon's test in the Holm family of the factor
  "Node delay" together with relay-*; against relay-70ms, both by auc_node_offset, descriptively or
  as a family of its own; the rank-biserial correlation next to every p; equality of the levels
  only by equivalence with a margin set before the series. In a series of 5 repeats everything is
  descriptive: the lowest Wilcoxon p at 5 pairs is 0.0625. The sign of the difference is checked on
  the unflagged part of the summary.
- Pairs by repeat share the client gaps and phases; the clock phases and delay draws of the nodes
  are each run's own, so the pairs of delay-70ms are weaker than those of the client levels.

#### Results of the node delay level

Topology: echo, c042a78.

The whole paced set, `HOSTLOAD=off bash scripts/sweep.sh -set paced -flows 10 -duration 30s -repeats 5
-bins 10ms,100ms -seed 1`, c25519, 3 relays on the bare loopback, 2026-12-23, 40 runs, all clean: no
circuit closed, no node limit acted, no message unanswered. Marked by load: 0 of 40 clean runs by the
guest measure alone (G at most 0.042 cores at a limit of 0.25); the host was not measured, so all 40
count as unchecked, and the numbers stay out of the README (section "Host load"). The link of G to
the outcome: rho 0.010 with auc (without the node shift; 80 rows of 40 runs, both windows together),
0.148 with auc_node_offset over the 50 rows that have it (0.076 over all 80 rows with auc in the other
30), -0.188 with the median latency. Report:
artifacts/day-20261223/paced/correlation-paced-20261223-132045.json, with the summary and detail files
of the same stamp. The detail file holds the windows of repeat 0 without the node shift, so
auc_node_offset cannot be recomputed from the files; its code path is covered by
TestShiftedAUCKnownAnswer.

Medians over 5 runs, in brackets the lowest and the highest run. Rows with node measures are read by
auc_node_offset, the others have no node shift and are read by auc:

| Level | Bandwidth between relays | Round trip p50 / p95, ms | AUC, 10 ms | AUC, 100 ms | auc without the node shift, 10 / 100 ms |
|---|---|---|---|---|---|
| none | x1.00 | 0.144 / 0.3 | 1.000 [1.000, 1.000] | 1.000 [1.000, 1.000] | the same |
| delay-70ms | x1.00 | 175 / 327 | 0.973 [0.964, 0.984] | 1.000 [1.000, 1.000] | 0.631 [0.579, 0.719] / 1.000 [0.998, 1.000] |
| relay-70ms | x3.00 | 189 / 281 | 0.438 [0.238, 0.701] | 0.520 [0.485, 0.549] | 0.415 [0.253, 0.732] / 0.489 [0.480, 0.553] |
| relay-35ms | x5.99 | 85 / 125 | 0.561 [0.484, 0.649] | 0.471 [0.403, 0.649] | 0.486 [0.451, 0.613] / 0.482 [0.403, 0.764] |
| both-70ms | x2.99 | 214 / 315 | 0.626 [0.382, 0.701] | 0.486 [0.426, 0.752] | 0.583 [0.443, 0.643] / 0.547 [0.432, 0.755] |
| both-35ms | x5.99 | 107 / 146 | 0.554 [0.548, 0.622] | 0.542 [0.422, 0.574] | 0.568 [0.502, 0.590] / 0.451 [0.424, 0.567] |
| fixed-70ms | x2.85 | 48 / 130 | 0.938 [0.922, 0.973] | 0.937 [0.922, 0.976] | the same |
| fixed-35ms | x5.69 | 20 / 46 | 0.918 [0.907, 0.984] | 0.920 [0.907, 0.979] | the same |

- At a mean of 33.25 ms per stage and this load (a message per 200 ms per flow on average) a delay that
  keeps the order, without the node's own clock, did not protect against linking. At 100 ms the
  observer who knows the mean delay ranks every true pair above every false one in all five runs, as
  with no protection; at 10 ms the AUC is below none by 0.016-0.036 in each repeat. The price is a
  median round trip of 175 ms instead of 0.144 ms.
- The 0.631 at 10 ms without the node shift is no protection: the mean delay up to the link to the
  exit, 66.5 ms, moves the cells by several windows, and the shift undoes that. At 100 ms the median
  AUC is 1.000 without the shift as well (0.998-1.000 by run), and top-1 is 100% in every run. Top-1,
  TPR and the intervals of a run are computed on the unshifted windows only, so they are not given
  beside auc_node_offset.
- At the same nominal mean wait relay-70ms is lower by auc_node_offset in every repeat at both windows.
  The levels differ in the padding: a node on its own clock sends a frame every tick and hides the
  number of cells, for x3.00 bandwidth between relays; a delay sends the same cells later and adds
  none, so the link to the exit still carries the flow's own pattern, blurred over neighbouring
  windows, and with the mean delay allowed for the true pair stays above the false ones, always at 100
  ms and almost always at 10 ms. The median round trips are 189 and 175 ms, but the tail of the delay
  is longer, p95 of 327 against 281 ms.
- The nodes held 3785 of 37535 delayed cells, 10.1% (9.7-10.8% by run). The model gives 7.9% for the
  first stage only; cells held at one stage reach the next together, so later stages hold more.
- Limits: 5 runs per level, so everything here is descriptive and carries no p; one mean and one load
  were measured, and nothing follows for larger means or another load; the attack is the
  baseline one, and a stronger one can only do better on the delay; delay-70ms runs last in the set,
  and the host's load during it was not measured. Nothing follows for a delay with reordering across
  circuits ([#82](https://github.com/jimichi-org/jimichi/issues/82)), which the node does not have.

Comparability with the published paced series at 8a7b140, the same flags and seeds, without
delay-70ms (report artifacts/117-validation/v040-d034-8a7b140/paced/reports/correlation-paced-20261118-153154.json):

| Level | broken_runs, 8a7b140 / c042a78 | flow_closed, flows | auc 10 ms | auc 100 ms | Round trip p50, ms |
|---|---|---|---|---|---|
| none | 0 / 0 | 0 / 0 of 50 | 1.000 / 1.000 | 1.000 / 1.000 | 0.157 / 0.144 |
| fixed-70ms | 0 / 0 | 0 / 0 of 50 | 0.953 / 0.938 | 0.950 / 0.937 | 48.6 / 47.9 |
| relay-70ms | 0 / 0 | 0 / 0 of 50 | 0.531 / 0.415 | 0.516 / 0.489 | 177.7 / 188.7 |
| both-70ms | 0 / 0 | 0 / 0 of 50 | 0.552 / 0.583 | 0.469 / 0.547 | 225.7 / 213.6 |
| fixed-35ms | 0 / 0 | 0 / 0 of 50 | 0.960 / 0.918 | 0.967 / 0.920 | 19.8 / 20.3 |
| relay-35ms | 0 / 0 | 0 / 0 of 50 | 0.551 / 0.486 | 0.523 / 0.482 | 81.0 / 84.6 |
| both-35ms | 0 / 0 | 0 / 0 of 50 | 0.566 / 0.568 | 0.434 / 0.451 | 109.0 / 107.4 |

- The later end of reading changed nothing in relay-* and both-*: no run is broken and no circuit
  closed in either series, so no row lost runs and the medians rest on the same 5 seeds. The rows are
  comparable by auc, latency and cost; auc_node_offset does not exist in the older report.
- The numbers of messages in runs of one seed differ by at most one. The ranges of the runs overlap in
  every row; the largest shift of a median is 0.116, relay-70ms at 10 ms, inside the range of either
  series (0.263-0.641 and 0.253-0.732): the clock phases of the nodes are not seeded. The comparison
  is descriptive, the load mark was not measured in the older series, and the cell path changed
  between the revisions (section "The link of the testbed").

#### Conversation topology

Status: implemented, series planned ([#23](https://github.com/jimichi-org/jimichi/issues/23)). The set `cmd/lab -set conversation`, the harness
`lab.Config.Conversation`. The observer watches the entry links of the two sides of one
conversation through a mailbox, not the link into the last relay of the echo topology.

| What | How |
|---|---|
| Relays | one chain of Hops relays in the harness process: from 2 (or the mailbox would be the entry) to 4 on c25519 and to 3 on GOST (the 427-byte request must fit the cell); the last relay answers as the mailbox; per-source limits are off, relay clocks are off at every level |
| Clients | K conversations, 2K -peer clients with the real conversation driver, the end-to-end layer and the fetch capability F in secmem; immediate mode, without a constant rate or client cover |
| Sides | A_c sends messages, B_c answers each one while the window is open; the protocol picks the initiator of the end-to-end layer, not the harness |
| Taps | only on the entry link of each client, in both directions, the moments of the frames after the link handshake; a rebuilt circuit goes through the same tap, so a client has one trace per direction; links between relays are not observed |
| Truth | conversation c is the traces A_c and B_c with one index; only the scoring reads it |
| Start order | the clients connect in a random order, each after a pause U[0, R_i) of its own period, so the tick phase is uniform and independent of the neighbours; the pairs are joined in an order of their own; seeds from streams 25 (orders), 26 (pauses), 27 (gaps of A_c) and 28 (level order in a repeat) |
| Readiness | both sides of every conversation have the contact pinned, neither is handshaking or stale, and one is confirmed (only the responder ever is). The window opens after every conversation is ready, after the first forward frame of every trace and after a random pause U[0, max(ARate, BRate)). The wait ReadyWithin defaults to min(50 s, max(5 s, 10 (ARate + BRate + 3 Hops RelayPeriod))), an explicit one above 50 s is refused (the end-to-end handshake times out after 60 s); a run that waits in vain goes on and counts as unready |
| Load | A_c sends a body of the conversation number, the message number and the direction, padded to Payload, with exponential gaps of mean SendEvery (by default 4 max(ARate, BRate)); a body of another conversation is an error of the run. After the window a drain while messages are undelivered, at most 2 (ARate + BRate) + 4 Hops RelayPeriod + 1 s |

Feature and correlator (`lab/metrics/lead.go`):

- Series: a_c and b_c are the counts of forward frames on the entries of A_c and B_c per bin over
  the observation window, n bins. The feature is "a-forward:b-forward": backward frames do not
  enter the score.
- Schedule removal: x'_t = x_t - (mean of x_t' over t' with t' mod p = t mod p), p = ARate/bin for
  A and BRate/bin for B. A tick without messages gives a series of period p bins, and its term in
  the covariance depends on the phase difference of the two ticks, alike for true and false pairs;
  it is larger than the signal of one extra cell, so it is removed before the correlation. With an
  exact tick and no leak the residual is constant and the pair is undefined: this is "nothing to
  rank", not a measure of unlinkability.
- Span: S_t = b'_t + ... + b'_(t+L), L = ceil((ARate + BRate + 3 Hops RelayPeriod + 2 Jitter + 50 ms)
  / bin). A message of A waits for a tick of A up to ARate and for a fetch of B up to BRate, the
  delay is roughly uniform over the span, and the sum is a matched filter for it; L is shared by a
  level and its control. The sum is one-sided: a frame of A comes before the frame of B.
- Pair score: Pearson(a'[0:n-L], S); undefined at L >= n, with fewer than two points or a constant
  series (max - min at most 1e-9 (1 + max |x|), since a class mean such as 1/5 is not exact in
  floating point), and then below every defined score; rounded to 1e-9 as in the baseline attack. The rule
  is one for every pair: if the traces of B are exchangeable with respect to A, the expected AUC is
  1/2 and P(top-1) = 1/K.
- The correlator knows which entry belongs to A and which to B, and the tick period (on the wire it
  shows in the gaps between frames): this knowledge favours the observer. The step of the AUC of a
  run is 1/(2 K K(K-1)).

| Level | ARate | BRate | CoverPuts | Leak | Role |
|---|---|---|---|---|---|
| cover | R | R | yes | no | claim: the default client setting of the stand (`-cover-puts`, `-drain-every 0`) |
| leak-cover | R | R | yes | yes | control for cover |
| nocover | R | R | no | no | claim: the CoverPuts measure switched off |
| leak-nocover | R | R | no | yes | control for nocover |
| nocover-fetch-2x | R | 2R | no | no | claim: the recipient fetches half as often |
| leak-nocover-fetch-2x | R | 2R | no | yes | control for nocover-fetch-2x |

R is `-peer-rate`, 200 ms by default, as the `-rate` of the stand. Leak control: the harness sends a
cover cell on the current circuit of A at each send and on the circuit of B at each delivery. The
system has no send-at-once schedule; the control shows that the harness, the taps, the bins and the
span see one extra cell per message through the real path, not that the system sends such cells.
The leak does not combine with relay clocks: a cell on top of the tick would load a relay above one
cell per period. With CoverPuts the periods of the sides are equal: each puts one record per tick
of its own and fetches one per tick of its own.

| Flag | Rule |
|---|---|
| `-peer-rate` | only with `-set conversation`; at least the MinRate of a conversation, 39.22 ms, and at most its MaxRate, 3 s; the level fetch-2x fetches every 2R, so R goes up to 1.5 s |
| `-flows` | K, 32 by default, 2 to 256: the entry relay admits at most 512 client links |
| `-duration` | 30 s by default, at most 4 min: a record of the mailbox lives 5 min; a multiple of every bin of `-bins`, or a short last bin moves the mean of its phase class and leaves a trace of the tick after the schedule is removed |
| `-send` | 4R by default, shared by every level for the pairs; below 4R refused (the load rule 2 max(ARate, BRate) at the fetch-2x level) |
| `-bins` | 10ms,100ms by default; R must be a multiple of the bin, or the tick is not removed; a bin with n - L < n/2 is refused, L being the span of the slowest level (the largest over the levels of the set, at fetch-2x) |
| `-hops`, `-suite` | checks of the configuration before the first run |
| `-corridor`, `-claims` | s and m of the claim; with `-repeats` above 1 `-claims` must be given, with one repeat it defaults to 3 x the number of bins; m is written in every row |
| `-base`, `-repeats`, `-seed`, `-rev`, `-out` | as in the other sets of block 1 |

In repeat r every level runs on the seed of repeat r in a random order from stream 28, and the
position of the level is written in the row. Before the first run comes a memlock preflight: under
a policy that locks, a page that cannot be locked is an error of the call that wanted it, which may
come mid-window from the ratchet, and a failed seal leaves the message in the queue without a
counter. The estimate 2K x 216 KiB for the clients (the bound of cmd/client -peer, which covers the
hybrid link and the hybrid end-to-end handshake; the contacts here run the classical one, so it is an
upper bound) plus Hops x 2K x 6 pages of circuit keys on
the relays is compared with RLIMIT_MEMLOCK, and a shortage gives code 2. Series run in the lab image
through `scripts/sweep.sh`, whose container starts with `--ulimit memlock=-1`: echo runs that
passed under a locking policy never exhausted that limit, so the lifted limit does not change their
path. The measurement runs in one process on loopback, kind and the deployment are unchanged; the
pair client-a and client-b stays a check of `make redeploy`.

Reports: `correlation-conversation-*` (a row per run and bin), `summary-conversation-*` (key
topology, level, bin) and `detail-conversation-*` (repeat 0: the series before and after schedule
removal, the sums S and the K x K score matrix).

| Row field group | Fields |
|---|---|
| configuration | topology, traffic, role (claim or control), bin, span_bins, span, period_bins_a, period_bins_b, repeat, position, seeds, suite, link_kem, e2e_kem, e2e_renew, hops, conversations, clients, duration, send_mean_gap, rate_a, rate_b, cover_puts, leak, relay_period, jitter, payload_bytes, claims, rev, host load, memlock_budget |
| feature | direction, deseasoned |
| score | auc and its BCa interval over the K groups of A, tpr_at_fpr_0.01, top1_accuracy, pairs, undefined_pairs, ci_degenerate, true_rank, rank_counts, null_auc_sd |
| readiness | sessions_ready, ready_after, unready_conversations |
| load | messages_a, messages_b, delivered_a2b, delivered_b2a, undelivered_a2b, undelivered_b2a, leak_a, leak_b, their shares in the window, leak_failed |
| cost | frames_a, frames_a_back, frames_b, frames_b_back, entry_multiplier_a, entry_multiplier_b, delivery latency A->B and B->A (p50, p95, p99) |
| noise | tick_lag_p99_a, tick_lag_p99_b: the 99th percentile of the tick lag over the forward frames of the traces of a side; tick_lag_p50_message_a, tick_lag_p50_empty_a and the same for B: the median offset of a frame from the tick grid of its trace for the first frames after a send and for the other frames; the client ticks on a timer with a fixed grid, which is placed at the median offset of the trace, so a late frame does not move the next one as a gap would; all null on leak levels, where a leak cell is not a tick |
| health | circuits closed and broken by relays and clients, rebuilds, refusals, bad replies, conversation errors, refused and full puts, client queues dropped, stale sessions, asks, answers, asks_received (asks the mailbox stored that a responder without cover puts raised after a lost fetch; answers sealed to asks; every dummy with the ask bit that opened at the initiators, cover and keepalive dummies of an unconfirmed responder included, so asks_received can exceed asks and is above 0 on levels with cover puts, where asks is always 0), the mailbox counters and the records left in it, keys_locked, fetch_locked |
| window and host load | started_at, ended_at, load_guest_*, load_host_*, load_flagged, load_flagged_by, load_checked (section "Host load") |

| Run class | Condition |
|---|---|
| broken | relays closed a circuit, a client refused a reply or a frame, a rebuild, a refusal, a bad reply, a conversation error, a bad request at the mailbox, the circuit of any client closed, or a leak cell failed |
| limited | a relay limit acted, a put was refused or found the queue full, a client dropped a message, a record or an incoming message, a session went stale, the mailbox dropped a record by age or eviction, or a message stayed undelivered in either direction after the drain (which also catches a silent seal failure) |
| unready | readiness did not come within ReadyWithin |
| degenerate | every pair of the run is undefined |
| clean | none of the classes above |

The classes are taken from the traces and counters without the truth, so the exclusions do not
bias the AUC. Tick lag, window_full, mailbox_records_left, asks, answers and asks_received are
descriptive, without a threshold. loadavg_before and loadavg_after are written and are no class
either. Nor is the load mark: a run with load_flagged stays in the medians, and the summary gives
the median without the marked runs next to them (section "Host load").

Summary by key (topology, level, bin): the number of runs of every class and of clean ones; over
clean runs the median AUC with the interval of the median at level 0.95, minimum and maximum, the
medians of top-1 and rank, the rank degree of anonymity at F = K, TPR at FPR 0.01 over all clean
runs together and the precision at 1/K and at `-base`, null_auc_sd, the medians of the multipliers,
the delays and the tick lag. The control has a three-valued detects: the lower bound of the median
AUC at level 1 - 0.05/m undefined: null; above 0.55: true; otherwise false; beside it, descriptively,
the median, the minimum and the share of clean runs with AUC above 0.55. The claim has a verdict by
the corridor [0.45, 0.55] with the procedure of block 7 (the bounds of the s- and (1 - s)-quantiles
at level 1 - 0.05/m) and a reason, the first that matches from the top:

| Condition | verdict_reason |
|---|---|
| every run that is not broken, limited or unready is degenerate | constant: nothing to rank, a structural fact and not equivalence |
| some clean runs have undefined pairs | partly_undefined |
| a corridor bound of the claim is undefined or the detects of the control is null | few_runs |
| the detects of the control is false | control_blind: the instrument is blind at this bin, no claim |
| otherwise | equivalent or not shown by the equivalence rule |

Beside them, descriptively, Wilcoxon by repeat number of leak-x against x at every bin, over pairs
where both runs are clean, with the rank-biserial correlation and Holm over the nondegenerate
comparisons; no verdict rests on it. There are no comparisons between topologies: their F, their
candidates and their flows differ.

### Block 2. Active adversary A3, timing watermark

Status: the registered series is complete in `cmd/lab -set mark`; historical measured revision
f0f188539ca9241b67ad6593f1e66687e80ed967. This is a separate local loopback echo experiment
with six real clients and three real relays. This experiment preserves production encryption,
queues, padding and timeout policy.

Why a mark by delay. A link frame between neighbours is encrypted with the frame number in the
nonce, and a node takes a cell of a circuit only with the next counter, forward and backward; the
counter is in the nonce of the layer as well. Therefore:

- a dropped, copied, reordered or replaced frame on a link closes the link and the circuit with it;
  the client sees this in flow_closed and broken_flows, while the count of circuits closed by a
  node is not a sign of it;
- forward, a participating node that breaks the counter order (a drop or a copy without
  renumbering) closes the circuit at the next node once that node has taken a cell of the circuit:
  relay_broken_circuits; renumbering after a drop does not pass the layer at the next node: the
  cell is dropped (relay_dropped_cells), the circuit does not close, but the forward flow stops;
- backward, nodes open no layer and check only the counter: a gap or a copy closes the circuit at
  the next node (relay_broken_circuits), or at the client when the entry breaks the order; a
  renumbered cell does not open at the client, and the client closes the circuit (flow_closed).

These are visible refusals, not a covert mark, with one exception. The first forward cell sets the
counter at every node but the exit, so only the exit notices cells the entry dropped before any had
passed, and an entry and an exit that are rogue together share their number without a refusal
(LIMITATIONS). Such a pair holds both ends of the circuit; the block does not measure it. A packet
lost on the line does not drop a cell: TCP retransmits it, and for a mark it is the same delay.
There is no separate series of marks by drop. Past the start of a circuit only a delay that keeps
the order can stay covert; that is what the block measures, against nodes sending on their own
clocks (the periods in the table below). At a period of 75 ms the circuits closed in every run,
with the mark and in sham alike: this is availability loss from the node period, not a trace of the
mark (table below).

The synchronous lab wrapper delays encrypted frames of one selected client-entry connection,
after encryption and before the entry completed-frame tap. It bypasses handshake bytes and
never changes, deletes, duplicates or reorders accepted bytes. A frame starting in a gated slot
waits until that slot ends; an already partial frame is not gated again. Backpressure changes
the sender's realized schedule, including missed ticker ticks. The detector observes completed
forward frames on the link into relay 3, including link padding, rather than application delivery.

| Parameter | Preset |
|---|---|
| Code | uniformly randomized balanced twelve symbols, six +1 and six -1; one repetition |
| Slot h; symbol | 200 ms; four slots |
| +1 / -1 gate | slot 0 / slot 2; remaining slots add no intentional wait |
| Epoch / mark end | Origin + 2 s / Origin + 11.6 s |
| Lag grid / final searched interval end | 0, 25, ..., 600 ms / Origin + 12.0 s |
| Probe / cutoff | Origin + 12.2 s, 200 ms after the final interval / Origin + 16 s |
| Relay periods; ratios to 50 ms | off, 25, 47.5, 50, 52.5, 75 ms; off, 0.5, 0.95, 1, 1.05, 1.5 |
| Immediate client | exponential workload with mean gap 200 ms plus additive cover every 66,666,667 ns; client period null |
| ConstantRate client | period 50 ms, no additive cover |
| Workload / suite / repeats | 128-byte payload; c25519 primary, GOST supported; forty repeat blocks |

Each block executes all 24 combinations of two client modes, six relay periods and active/sham
arms in randomized order, using fresh keys and resources. Corresponding conditions share the
workload draws, code and target. Independent seed domains supply workload/phases, code, target,
candidate permutation and condition order. Equal workload seeds do not reproduce encryption,
relay phases or operating-system scheduling. Both modes offer approximately twenty frames/s;
this matches nominal means, not realized schedules or source distributions. Sham uses the same
framing wrapper without consulting code symbols. Five contemporaneous candidates remain ungated.

All six original circuits must establish their observed last links and setup frames. Joined reply
collectors require a reserved preflight echo from each within a five-second deadline; blocked
preflight sends are interrupted by closing owned connections. Origin follows all readiness
observations. Setup failures remain attempts. The sixteen-second horizon continues after every
circuit closes. Each reserved probe is invoked independently of a potentially blocked ordinary
Send. Cutoff precedes administrative close and worker joining; later echoes and administrative
closures are excluded. There is no reconnect. Queue overload and closure are availability outcomes.

For candidate j, symbol k and lag l, count A in `[epoch+4kh+l, epoch+(4k+1)h+l)` and B in
`[epoch+(4k+2)h+l, epoch+(4k+3)h+l)`. Let d=(B-A)/(A+B), or zero when both bins are empty.
The score is `Round(1e9 * sum(code[k]*d[k])/12)`, divided by 1e9 for presentation. Maximize
over all candidate/lag pairs. Enumerate all 924 balanced codes, repeating the complete search;
the inclusive upper-tail count divided by 924 is p. Declare only when p<=0.05, the maximum is
positive and one candidate uniquely attains it. Candidate ties abstain as ambiguous; lag ties
display the smallest lag. Empty pairs remain in the denominator and supply no positive evidence.
The detector receives only permuted last-link timestamps, code, clock bounds and search parameters.
Truth, closure states, intervention counters and entry traces do not enter detection.

Under the global no-mark null, random code assignment must be independent of the observed trace.
The exhaustive test is conservative for that null, with minimum p=1/924. It does not bound wrong
attribution in a marked execution: shared-host effects may affect decoys, and closure itself may
contribute timing evidence. No fitted threshold or frame/bin shuffle is used. A hand-computed
test has target d equal to the code, score 1, five zero-score decoys, one extreme code of 924,
p=1/924 and AUC 1. This is a fixture, not a measured live result.

| Reported quantity | Denominator and interpretation |
|---|---|
| Correct, wrong, ambiguous, none | correct per executed planned attempt and per established scorable attempt; failures retained separately |
| Sham declarations | any declaration per scorable sham attempt |
| Realization | completed delayed frames per symbol, waits started/aborted, planned and elapsed gate wait; none, partial or complete |
| Open survival | no client-observed closure before cutoff; established attempts with known state, plus coverage and bounds for unknown states |
| Responsive survival | open at cutoff and reserved probe echoed before cutoff; nil Send return alone is insufficient |
| Joint identification/survival | correct declaration with open or responsive survival per executed planned attempt |
| All-circuit survival | fraction open in each execution; six circuits are not six independent repeat blocks |
| AUC | target versus five decoy maximum-over-lag scores within each established scorable active run; closed and empty candidates retained |
| Delivery latency | invocation-to-matched-echo p50/p95/p99, conditional on echoes before cutoff; sample and unanswered counts |
| Delivery and cost | ordinary calls started, nil/error returns, pending calls, echoes, nil returns without echoes and client drops; preflight/probe separate |
| Frame multiplier | entry/last-link forward/backward completed frames in [Origin, cutoff), divided by successful Send returns before cutoff; zero denominator null |

A nil Send return does not prove queue admission. Counter snapshots carry their actual post-join
times. Active-minus-sham latency differences retain only pairs with defined values and report
coverage. Wilson 95% intervals use one binary target observation per configuration per repeat
block. AUC is a distribution of run-level values, never pooled candidates or a substitute for
the declaration rule. Missing instrumentation is unscorable or unknown; valid silence is data.
Delivery, latency and frame accounting are independent of detector eligibility. Available values
survive incomplete captures and detector rejection, with partial status and observed-flow/trace
coverage. Missing counts are null; an observed zero remains zero. Per-attempt host load is saved
before and after execution, including failures, with available/unavailable status and null when
unavailable. Load is contextual evidence for shared-host interference, not an exclusion threshold.

The sole inferential endpoint is demonstrated correct declaration with responsive survival per
executed planned attempt. Compare each positive relay period against zero within each client
mode using matched repeat blocks and Wilcoxon. Holm uses the fixed family of ten comparisons;
degenerate p=1, unavailable positions occupy 1 during adjustment and return null afterward.
Incomplete or reduced-repeat series are descriptive. Cross-client and active/sham cost differences
are descriptive. Nonsignificance establishes neither equivalence nor a resistance threshold.

```sh
go run ./cmd/lab -set mark -repeats 40 -suite c25519 -seed 1 -rev <verified-commit> -out artifacts
go run ./cmd/lab -set mark -mark-replay artifacts/mark-v1-<run>/observations.jsonl
```

The separate `mark-v1` directory contains a manifest with matrix/revision/environment/seeds/order,
an incremental attempt ledger, truth-free detector observations, separate truth/evaluation JSONL
and a summary with counts, denominators, coverage and comparisons. Observation-only replay
recomputes exactly the scores, p and decision. Times are integer nanoseconds on the common run
trace clock; missing values are null with status. No keys, payloads, addresses or circuit identifiers
are saved. Normalized error classes replace raw errors. Failed, closed, unscorable and zero-effect
attempts remain in the artifacts; fatal output/environment/cleanup failures leave an incomplete
manifest. The preset has 960 runs and 4 h 16 min of capture, plus setup, cleanup and analysis.

Limits: one process on loopback, application frame-completion timestamps, known epoch/common
clock, six candidates, one mark scale and a bounded lag search. The experiment does not establish
resistance to arbitrary active attacks. Forty repeats give limited precision for rare declarations.
The node delay (-delay, block 1) is not in the matrix: the series is recorded at a historical
revision, and the mark harness does not take the delay.

#### Recorded series

The completed c25519 series has 40 repeat blocks and 24 conditions per block, 960 executions.
All established and were scorable; setup failures, unexecuted and unknown slots are zero.
Each count below uses 40 executions in that exact client/period/arm, one per repeat block.
The primary endpoint is correct declaration plus original-circuit responsive survival:
open at cutoff and the matched reserved probe echoed before cutoff. Send success alone is insufficient.

Topology: echo, historical revision f0f1885.

| Client | Relay period, ms | Correct + responsive, active | Wrong declarations, active | Responsive target, active | Any declaration, sham | Responsive target, sham |
|---|---:|---:|---:|---:|---:|---:|
| Immediate + cover | off | 40/40 | 0/40 | 40/40 | 4/40 | 40/40 |
| Immediate + cover | 25 | 0/40 | 1/40 | 40/40 | 1/40 | 40/40 |
| Immediate + cover | 47.5 | 0/40 | 0/40 | 40/40 | 1/40 | 40/40 |
| Immediate + cover | 50 | 0/40 | 1/40 | 40/40 | 0/40 | 40/40 |
| Immediate + cover | 52.5 | 0/40 | 0/40 | 40/40 | 0/40 | 40/40 |
| Immediate + cover | 75 | 0/40 | 1/40 | 0/40 | 0/40 | 0/40 |
| ConstantRate 50 ms | off | 40/40 | 0/40 | 40/40 | 0/40 | 40/40 |
| ConstantRate 50 ms | 25 | 0/40 | 1/40 | 40/40 | 0/40 | 40/40 |
| ConstantRate 50 ms | 47.5 | 0/40 | 1/40 | 40/40 | 0/40 | 40/40 |
| ConstantRate 50 ms | 50 | 0/40 | 1/40 | 40/40 | 0/40 | 40/40 |
| ConstantRate 50 ms | 52.5 | 0/40 | 0/40 | 40/40 | 0/40 | 40/40 |
| ConstantRate 50 ms | 75 | 0/40 | 1/40 | 0/40 | 1/40 | 0/40 |

The seven wrong active declarations and seven sham declarations are retained, not hidden by the
primary endpoint. At 75 ms every one of the six original circuits closed in all 160 executions
across modes and arms; this is availability loss. Immediate active 75 ms realized the complete
mark in 26 attempts and only part in 14; all 40 remain included. All other active conditions had
complete realization in 40/40. Six circuits per execution do not provide 240 independent repeats.
Zero observed primary outcomes imply neither zero population probability, equivalence to chance,
a safe relay-period threshold nor resistance to arbitrary active attacks. No contrast p-values
or inferential intervals are published here; the registered method above remains unchanged.

[RESULTS](RESULTS.md#timing-mark-results) records the historical source commit, optimized
Go 1.27.3 Linux/amd64 binary digest and load diagnostics. All 1920 before/after load samples are
available; no load threshold or post-hoc exclusion was used. They describe shared-host conditions,
not isolated load effects on timing or latency. Detector replay uses retained completed-frame
timestamps; ordinary per-call histories and entry/backward raw timestamps were not retained.
Stored latency samples and counters can be recalculated, but their raw event origins cannot all
be reconstructed. Conditional echo latency does not establish unconditional service performance.

#### Connection events

Status: the recording and the baseline correlation of openings are implemented in the sets main,
rates and paced with `-arrivals`; no series is recorded
([#43](https://github.com/jimichi-org/jimichi/issues/43)). Cuts of a link and the detectors of
closings: the events set below.

Each circuit has links of its own, so a link opens when the circuit is built and closes when it
ends, at both ends of the chain almost at once. This signal does not pass through the cells and is
not in `auc`, nor in the timing mark series above.

| What | How |
|---|---|
| Opening | the moment the dial returns on the dialling side, for every link from the client to the exit |
| Closing | the first of three on the same side: its own close, the end of the stream, a read error; a deadline that ran out is not an event on the wire, the close after it is |
| Arrival of clients | each client dials at a uniform moment of a span of 10 s (`-arrivals 10s`), drawn from the seed and independent of the others. Without the flag a client dials only after the link of the one before reached the exit; the attack would then link by construction, so the lag is not scored |
| Truth | setups may cross, so the order of links does not name the flow: every node after the entry listens on one address per flow, and the harness knows the flow by the address dialled. The attack receives the moments only |
| Score over connections | 1/(1 + lag in seconds) from the opening of the client's link to the opening of the link into the exit; a pair whose exit link opened first is ruled out and ranks last |
| Score over both | the mean of the two midranks of a pair among the N pairs of the run, each divided by N; the rule is fixed before the series |
| Row fields | arrivals; links, per flow and link opened_ns and closed_ns from the start of the run, null for a link that did not close before the run was read; auc_connections and auc_cells_and_connections with 95% intervals over flows |
| Summary fields | the median, minimum and maximum of both over the clean runs, next to auc_median |

- Example of the score over both: two flows, cells 0.9 and 0.3 for the true pairs, 0.2 and 0.4 for
  the false ones, AUC 3/4. The clients' links open at 0 and 100 ms, the exit links at 2 and 103 ms,
  AUC 1. The rank sums of the true pairs are 8 and 5 of 8, of the false ones 3 and 4: AUC 1.
- The mean of ranks is not the strongest way to join two signals: where the cells say little it
  dilutes the connections and can fall below them. Read it next to both: an adversary is free to
  use the connections alone.
- In rows with node measures the cells enter by `auc`, without the shift of auc_node_offset.
- Closings are recorded and not scored in these sets: in a clean run no circuit ends before the
  harness stops it, and a run where one did is broken and left out of the medians.
- Without `-arrivals` the rows, the summary and the course of a run are those of the published
  series. The set mark neither records these events nor changes.
- Limits: one process on loopback with one clock, one circuit per client and no rebuilding; every
  client is new within the span, so the figure does not describe a network where circuits open
  rarely or many at a time.

```sh
go run ./cmd/lab -set main -arrivals 10s -repeats 5 -bins 10ms,100ms -rev <verified-commit> -out artifacts
```

#### The events set

Status: the set and its detectors are implemented, the series is planned
([#43](https://github.com/jimichi-org/jimichi/issues/43),
[#66](https://github.com/jimichi-org/jimichi/issues/66)), there are no numbers. The rule for the claim
and the number of runs below are written before the series.

The question: does breaking one connection name the circuit at its other end. A3 cuts one link and
looks which link ended on the other side.

| What | How |
|---|---|
| Testbed | one process, loopback; a chain of 3 authenticated nodes (KK between nodes, NK from the client), node period 190 ms; 6 -peer clients (three conversations, a dummy record in every request), request period 200 ms, one circuit each; circuit lifetime 1 h |
| Level | off: the node as it is, every circuit has links of its own. Levels with a measure ([#65](https://github.com/jimichi-org/jimichi/issues/65), [#66](https://github.com/jimichi-org/jimichi/issues/66)) come with it |
| Run | clients arrive at uniform moments of 10 s; the event comes 8 s and U(0, 10 s) later, that is at 18-28 s; 15 s of observation follow. The target is random |
| Conditions | sham: nothing is done at the moment of the event; cut-client: the target's client-entry link is cut; cut-exit: the link into the exit that carries the target is cut. The place of the second cut is taken from the truth: the worst case, an adversary would have to guess it |
| Cut | a TCP reset on the dialling side, no goodbye to either end |
| Block | the three conditions once each in random order; the three runs of a block share a seed, so their arrivals, target and moment of the event are the same |
| Truth | as above: one address per flow at every node after the entry |
| Readiness | by 13 s every client has one link per hop with frames on it, no link closed before the event, and the nodes show no broken circuit, expired deadline or refusal. Otherwise the run is not valid |

The detectors get the links of one end that are open at the event, in a random order and without
labels. The answer is one link or "nobody"; a wrong link and "nobody" both mean the target is not
named.

| Detector | Input | Answer |
|---|---|---|
| D1, openings | the opening of the target's client link and the openings of links into the exit within 5 s after it | the single best by 1/(1 + lag in seconds), otherwise "nobody" |
| D2, closings | the moment of the event and the ends of the links of the other side after it: 5 s after a cut at the client, 15 s after a cut between nodes. The end of a link is its close or a silence longer than 3 periods of its sender, whichever comes first | the single best by the same score, otherwise "nobody" |
| D3, frames | the widest gap between frames towards the exit in the 5 s before the event and in the 5 s after it, on every link | the link where it grew the most; the choice is forced and the random order settles a tie. Without an event it guesses right in 1/6 of the cases |

- Example of D1: clients open at 0, 10 and 20 s, links into the exit at 0.004, 10.004 and 20.004 s.
  Within 5 s of each client only its own link opened: 3 of 3. Without openings, three answers "nobody".
- Example of D2: the cut at 10.000 s, closes at 10.003 s, none and 14.000 s. The scores are 1/1.003,
  undefined and 1/5, the first is named. With closes at 10.003 and 10.003 s the answer is "nobody".

The model of a delayed close (linger). The measure in the text of #66, where a node holds the link for
a random time after its circuit ended, is not built but computed from the recorded closes; its lines
are marked "model".

- U(0, L) is added to every recorded close of the other end, L = 10 and 60 s, and the observer waits
  the window of D2 plus L. Silence is left out: a node with this measure would go on sending padding.
  The model knows no close after the end of the run, and no other circuit ends in a run.
- Hence the closed form next to it. Of M circuits each other one closes in the window independently
  with probability q, and the observer takes one of the closes at random: the share of right answers is
  the mean of 1/(1 + K) over a binomial K, (1 - (1 - q)^M) / (M q). For M = 2 and q = 1/2 it is
  1/2 + 1/2 x 1/2 = 3/4, for M = 3 it is 1/4 + 1/2 x 1/2 + 1/4 x 1/3 = 7/12.
- D2 takes the soonest close. The target closes at a uniform moment x of (0, L) and is the soonest when
  no other did before it, (1 - x/T)^(M - 1) for a circuit lifetime T; the mean over x is the same form
  with q = L/T. The window past L does not enter, so the share is the same for both cuts. The summary
  gives it for M = 6, 100 and 1000 and T = 24 h.
- The shares of the "model" lines over the runs are 1 by construction whenever the close was recorded, so
  they have no interval.

The rule, set before the series:

| What | Rule |
|---|---|
| Configuration | as in the table above: 6 clients, 3 hops; suite c25519, `-seed 1`, one known revision, that is a committed one: a revision marked `-dirty` is not. Any other gets no verdict |
| Size | 40 blocks, 120 runs of 33-43 s, about an hour and a half; no stopping on the result and no added runs |
| Primary value | the target is named by D2 at the other end, yes or no |
| Control of the record, level off | cut-client and cut-exit: the target's link at the other end, known from the truth, has an end between the cut and the end of the run in at least 38 runs of 40 each. The answer of the detector does not enter |
| Negative control | sham: D2 answers "nobody" in at least 38 runs of 40 at each end |
| A run that is not valid | counts as a miss in a control, takes its block out of the pair, and is not run again. A run that returned an error is such a run: its row holds the error, and the series goes on |
| Comparisons | cut-client against sham at the exit end and cut-exit against sham at the client end, pairs by block, McNemar's exact test, Holm over the two |
| The claim "one cut names the circuit at its other end" | for its own cut, when all four controls hold, the adjusted p is at most 0.05, the target is named more often with the cut, and the share is above a guess: the lower bound of its Wilson interval at level 1 - 0.05/2 (two cuts) is above 1/6; otherwise "not supported", and that is published. The bound stands next to the verdict |
| A control does not hold | the series is void and has no verdict; its counts and the reason are published. The cause is found, the rule does not change, and the whole series is run again |
| Number of series | published with the result: every series started, the void and the interrupted ones included |
| Shares | over the valid runs, with a 95% Wilson interval; the number of valid runs and of all runs stands next to each |
| Host load | every run has the load mark (section "Host load"). The controls, the comparisons and the verdict rest on all runs; the answers without the marked runs stand next to them |
| load_note withhold on any line of a series with a verdict | the whole series is measured again once, as the general rule says. The verdict of the second series stands, whatever it is and whatever its own load_note. Both series go to RESULTS with their counts, verdicts and load_note, an exception to the general rule; the share of a line with withhold does not go to the README. A second series that is void is run again under the row on controls |
| Descriptive only | D1 over the sham runs, D3, the lags, the linger model: no test |

- The record control fails when the harness did not see the end that the cut makes. A detector that names
  another link or nobody while the end is there does not void the series: with 5 of 40 named and none in
  the sham p is 2/2^5 = 0.0625, and the claim is not supported.
- This control belongs to level off, where a break closes the whole chain. A measure that keeps the far
  link open removes that end by design, so its success would read as a void series. A level with a
  measure gets another check of the record before its series: the cut link itself has a recorded end,
  and the level off runs of the same series hold the control above.
- Why a guess enters the rule: in the sham D2 has nothing to name, so the sham share is 0 and not 1/6. A
  detector that sees only that something ended and picks one of the 6 links blindly has 6 or more right
  of 40 with probability 0.68, and 6 can beat the sham. The bound asks for 12 of 40 (from 16.8%; 11 of 40
  gives 14.9%), and for 12 with 38 or 39 valid runs too; for one cut a blind choice gets there in at most
  2.6% of series, for at least one of the two in at most 5.2%.
- Why 40: 40 of 40 gives the share a Wilson interval from 91.2%, 38 of 40 from 83.5 to 98.6%, 0 of 40
  leaves up to 8.8%. The test alone would need seven pairs, 2/2^7 = 0.0156 against Holm's first
  threshold 0.025, or six when the other cut has the smaller p, 2/2^6 = 0.03125 against 0.05; the
  bound above a guess asks for more than either.
- 0 of 40 does not mean "no better than guessing": no equivalence is claimed here.
- Once a measure exists, the same blocks get its levels: the link mesh (mesh), and the mesh with a
  client link that outlives the circuit (keep). The Holm family is then of four: D1 in sham, keep
  against off; D2 in cut-client, keep against off; D2 in cut-exit, keep against off and keep against
  mesh. Level off is run again in the same series. mesh against off is descriptive; mesh is expected to
  lose in cut-exit just as off does, and that is published as a result. A cut of a free mesh link is
  added, whose right answer is "nobody". This is a plan: the code has no such levels.

| File | Contents |
|---|---|
| links-events-*.json | a row per run: level, condition, block, seeds, configuration, revision and environment, loadavg and the load mark; error of a run that returned one; target, event_ns, read_at_ns, ready, the counters of the nodes before the event, rebuilds; open_lag_ns and close_lag_ns of the target, far_end_ns from the cut to the end of its link at the other side; the answers openings, closings_exit, closings_client, frames_exit, frames_client (target, other, nobody; null on the side of the cut) and linger_model |
| detail-events-*.jsonl | a line per run, written as the run ends: its row and the links of every hop with their flow, opened_ns, closed_ns and frames_ns, from which the answers can be recomputed. The host load is joined after the last run, so load_host_status is pending here and the mark is only in links-events. The file is created before the first run: a series that was interrupted leaves it without the other two |
| summary-events-*.json | the configuration, seed and revision; the shares of the answers with intervals, all runs and without the marked ones, the linger model and its closed form, the controls, the comparisons, the verdicts with share_low (the bound of the rule) and guess (1/6), the load object |

- Limits: one process with one clock, 6 circuits that arrive within 10 s, and no other circuit ends by
  itself. In a network where circuits end often a close links worse without any measure; the closed form
  with M and q says by how much. The lag of the testbed is the time of its loopback, not of a network.
- A busy host can hold a frame for longer than 3 periods and make a false end: the negative control
  shows it, and the answers without the marked runs show whether the result rests on loaded runs.

```sh
go run ./cmd/lab -set events -repeats 40 -rev <verified-commit> -out artifacts
```

### Block 3. Node compromise, adversary A4

[Recorded results](#recorded-controlled-node-results) cover the registered `compromise`,
`collude` and `mailbox` observations ([#117](https://github.com/jimichi-org/jimichi/issues/117)).
Earlier chain sampling and the echo trust-boundary test remain separate evidence below.
Relay and client tests cover replay and tampering outside the passive-observation series.

| Scenario | Metric |
|---|---|
| One node of three | what the node holds: its neighbours and one layer, and at the echo exit also the messages and the cover flag; share of the route recovered and share of chains with content revealed, against the model |
| Entry and exit nodes | ROC AUC, top-1 accuracy and TPR at FPR 0.01 by the lag of setup and of close and by the cell counts on their inbound links, time to link, share of false links; share of the route recovered with the views joined over linked pairs |
| Middle and one edge node | linking by the shared link, exact by construction; share of the route recovered |
| Inserted node with a valid certificate | for echo and for -peer clients, for a certificate of a second CA and of the compromised CA: shares of chains with a rogue node and with a rogue entry and exit, share of chains with content revealed, share of refused attempts; for echo and one node of a second CA among five, chains of three and -missing 1, the shares of chains, the failures and the share refused are checked by the trust boundary test (below) |
| Rogue mailbox (-peer clients) | conversation joining, put feature, independent request and data-record distinguishers, share of the route recovered per side |
| Choice of the chain with k rogue nodes among N | share of chains with a rogue entry and exit and share of chains with a rogue node, over the chains that come up among those drawn by the choice rule of the testbed's echo client, against the values the model gives: with full mirrors, with rogue entries that leave honest nodes out of their mirrors, and with rogue nodes that withhold their descriptors |
| Ordered pairs of nodes kept busy from one address (planned, [#125](https://github.com/jimichi-org/jimichi/issues/125)) | share of the surviving chains with a rogue entry and exit and with a rogue node, against the addresses and circuits the adversary spends (LIMITATIONS, node limits) |
| Replay and tampering | share of replayed, reordered or altered cells that go no further than the first party able to check them: forward that is the first node that sees them (a cell out of turn closes the circuit, an altered one is dropped); backward the first node checks the order, and the altered body of a reply is checked only by the client, which closes the circuit; one hundred percent expected |

#### Actual-node observation

Five nodes and every client or conversation side run in separate voluntarily launched processes
on the project's own loopback testbed. One or two selected nodes are observed, including all roles
and absence of a selected node from a chain. Links are authenticated; production `verify.Peer`,
`MirrorEntries` and client selection functions verify bundles. Every process creates and retains
its own keys. Linux/amd64, `HardenProcess` and working `mlock` are required. Separate processes
under one user are not a sandbox against that user.

| Boundary | Observation and check |
|---|---|
| Setup and layer | successful opening of the own setup, actual hop index, predecessor, own position and successor; a neighbour is confirmed only after link authentication |
| Cell and frame | exact equality of actually passed buffers and AEAD/connection generations binds the incoming frame, own layer and outgoing write; ambiguity makes the observation unavailable |
| Counters | RAM checks cover the domain below 2^62, direction and index, +1 transitions modulo 2^62 and a constant shift between exactly matched input/output; only sample, check, violation and missing counts are published |
| Lifecycle | opened setup, created hop cipher, local processing, transport Seal and completed write are distinct; a processed cell can remain in the pacer and disappear on ordinary close |
| Content | private evaluation searches for whole unique random 128-byte messages in actual own-layer and Deliver fragments; payloads encode no flow/sequence numbers or labels |

An exit cover request without Deliver, a real Deliver returning nil and a real reply are distinct.
All remain KindData; KindPadding is counted only at the transport boundary. Raw circuit IDs,
nonces, counters, offsets, addresses, F, messages, records and events are never persisted.
Aggregate `relay.Stats` supplements rather than replaces counter checks. A message absent from
these fragments is not proved absent from all process memory.

Prediction receives only selected-node views and declared parameters. Private routes, side pairs,
messages, real/dummy labels, realized schedules and seed are unavailable to it. Truth is joined
after scores and links freeze. R over linked components remains an upper bound whose component
and merge order are chosen using private truth, not knowledge held by the adversary.

Callbacks take `CLOCK_MONOTONIC` timestamps on one kernel. The data/frame window is half-open;
hop-cipher release includes the cutoff boundary. A bounded post-cutoff drain only completes
provenance for already measured events. Late writes or cleanup do not improve AUC, time to link
or exposure. Unequal lifetimes, ordinary closes, write failure, absence of a future write and
censoring are retained separately.

For a complete cohort, `Unanswered` counts sent application messages without a captured receipt
matched by the whole message in private truth. Echo uses the matched echo; peer uses the receiving
application's observation. Unsent and receive-only records are excluded.

The `counts` of a run also carry the ask counters of the conversation driver, summed over the
clients that finished; the protocol is in ARCHITECTURE:

| Field | Counts |
|---|---|
| asks | asks of an unconfirmed responder without cover puts that the mailbox stored |
| answers | records the initiator sealed to an ask; such a record can carry a message |
| asks_received | records with the ask bit that opened at the initiators, cover and keepalive dummies of an unconfirmed responder included, so it can exceed asks with and without cover puts |

- A client reports them on the stop command, over the whole life of its conversation: readiness
  before the epoch and the drain are included, so they are not a count of puts in the measured window.
- They count records: sticky copies are not counted again.
- An echo run writes 0. With cover puts at both sides asks and answers are 0, asks_received can be above 0.
- They cover only the clients that ran a conversation up to the stop command. In a row flagged as
  failed or incomplete, or with refused or setup_failed clients, a 0 can mean that nothing was
  reported: it is not an observed zero.
- They enter no label, feature, score or flag.
- A report published before these fields has no such keys: not recorded, not zero. Its other fields
  read as before, and the schema stays `jimichi-nodeview-v1`.

#### Trust and registered scenarios

The trusted arm models one or two predeclared roster positions held by an adversary with testbed-CA
certificates. It models neither CA theft, Sybil enrollment nor admission of any same-CA identity:
an unlisted valid identity has a separate negative membership fixture. Second-CA nodes have valid
certificates under their own anchor. Echo, an honest pinned mailbox and a second-CA mailbox are
checked at k = 1/2 and -missing = 0/1/2, retaining refusals, peer exclusion and no dial to a refused
node. The earlier echo test below remains separate evidence.

| Set | Registered plan, not results |
|---|---|
| compromise | N = 5, h = 3; echo k = 1/2, honest and controlled mailbox k = 1/2; complete finite checks of all 60 echo paths and 12 paths to a pinned exit on both suites |
| collude | F = 5/10/20; immediate client/Period 0, fixed 35 ms/Period 0 and fixed 35 ms/Period 33.25 ms; 20 s, 100 ms bins, 1/2/5/10/20 s windows |
| collude controls | serial setup, both adjacent pairs, partial partners with extra candidates; private lifetimes 10..20 s, some circuits open at cutoff |
| mailbox | eight conversations, cover puts off/on and Period 0/33.25 ms; 30 s: active 0..10 and 20..30 s, quiet 10..20 s with continued polling; mean message gap 200 ms |
| mailbox controls | mailbox plus entry or middle; actual full window/queue, sticky copies, a silent side, no messages, pre-session, stale and rebuild; unknown labels have a separate rejection test |

Mailbox settings explicitly use Rate 35 ms, Window 16, ReplyTimeout 7 s and Keepalive 1 s.
The constructor rejects that Rate with the default ReplyTimeout 10 s; defaults are unchanged.
Controls `mail-P0-defaults` and `mail-P33250000-defaults` retain 30 s observation,
Keepalive 30 s and cover puts off. Each side has exactly 100 predeclared attempts: 50 in
each active segment, at 0.1 + 0.2j and 20.1 + 0.2j s, j = 0..49.
No new messages enter during quiet 10..20 s, while polling continues.
An absence of dummy records gives `missing_class`; any actual dummy
records are also retained without relabelling. These descriptive controls enter neither
training, pilot nor primary collection and do not replace the mandatory cover-puts-off
distinguisher. The primary matrix's exponential workload is unchanged.

Before ordinary mailbox observation, both peers independently report authenticated session
readiness: the initiator is Established and the responder is Confirmed, with roles determined
by public key order. Their shared finite barrier precedes the observation epoch; it is a
historical readiness check, not a simultaneous session snapshot. In the rebuild control, the
child proves original-circuit closure, a newer completed construction and rebuilt attachment.
After merging and resolving truth, the controller separately requires each planned source's
matching received-only row at the opposite peer. Delivery follows the owned capture and drain
lifecycle; message rows carry no delivery timestamp.

Before participant creation, the stochastic source schedule is checked against a necessary
capacity condition. Observation retention checks actual protected memory, scalar array
capacities and the complete internal measurement stream's byte and frame limits.
Exceeding those bounds makes the capture incomplete and blocks dependent phases. The original
schedule is not clipped; failed and unstarted positions remain without replacement.

Every loopback node explicitly disables only four per-source-IP limits:
MaxHandshakesPerSource, MaxLinksPerSource, SourceLinkRate and SourceSetupRate are -1.
Aggregate MaxHandshakes 32 and MaxLinks 512 remain; initial client handshakes have concurrency
at most 16. This accounts for the testbed's shared IP and defines no new defaults. Bundle-source
verification omits HTTP, gossip and rotation, which have separate checks.

Linking uses setup, actual hop-cipher release, cells on the incoming link and adjacent nodes'
shared link. The A1 control counts every raw frame on the same channels of the same capture,
including padding; it does not reproduce the published block 1 topology. Reports include AUC,
top-1, TPR, false links, absent partners and censored time to link. Exact ties create no link;
a constant trace gives undefined correlation rather than a measured zero.

Time to link is the beginning of a certified perfect suffix of the 1/2/5/10/20 s grid.
Genuine setup linking gives 0 independently of later windows. Unavailable acquisition
does not establish that no link occurred:

| Time state | seconds | censored |
|---|---|---|
| Certified linking | 0, 1, 2, 5, 10 or 20 | false |
| Acquired observation without a stable link | null, reason censored | true |
| Unavailable observation | null, separate reason | false |

Summaries retain Runs = Defined + Censored + Missing; Failed overlaps those groups.
The time median is conditional on acquired observations Defined + Censored. Unavailable
windows remain in Missing without an invented cutoff point. AUC retains all valid finite
values, including flagged runs; reasons and denominators remain separate. This does not
replace the primary series' completeness requirement.

#### Mailbox distinguishers and report release

Two LDA directions are trained separately: requests (a real record versus other eligible requests)
and data-kind put records only (real versus dummy). Actual labels come from end-to-end record Seal
and are joined by the exact sent record bytes; sticky copies retain their original label. Unknown
records never become negatives. Training/evaluation splits keep whole conversations and all copies
together. The has_put baseline is separate: q is the share of negative requests without put,
AUC_put = 0.5 + q/2.

Queue-link candidates use complete observed put/fetch aliases within the measured window,
including handshake, pre-session and stale requests. Private request eligibility restricts
put/LDA populations without hiding public queue equality. True pairs are applied after
candidate construction to count correct, false and absent links.

Input `mailbox18-release-v2` retains 18 features: put presence, record kind/number, modular number
gap, prior-data presence, repeated record, request/put gaps and prior-presence flags, period
residual, four previous-put outcomes, time/presence of an earlier fetch of this queue by another
circuit and Deliver duration. The same fixed coarsening precedes training and evaluation:

| Feature | Encoding |
|---|---|
| uint32 number and modular gap | floor(x/256), saturation at 4095 |
| Request or put gap | 5 ms buckets, saturation at 4095 |
| Gap residual from the nearest period multiple | floor(ns/1000000), including negatives; tied multiples resolve downward |
| Time since another circuit's queue fetch | clipped to 30 s, 10 ms buckets |
| Deliver duration | 10 us buckets, saturation at 4095 |
| Categories and presence flags | unchanged; a separate presence flag distinguishes absent timing |

The exit observer measures Deliver duration from call to return, so it includes waiting for that
relay's shared observer lock and depends on observer work. Feature values belong to the stand
revision they were measured on.

Raw rows, times, counters and unencoded-feature models are not released even as hashes. Models
and integer moments/extrema of encoded features require complete clean training: at least 64 rows
of each class from at least four conversations, none contributing over half a class, independently
checked labels, a finite nonzero direction and RAM arithmetic checks. Otherwise only support counts
and a reason remain, without coefficients, moments or digest; that model cannot enter primary runs.
Aggregates, ranks and the coarse model reveal statistics and can reveal encoded categories given
side information; impossibility of reconstructing source data is not claimed.
Roundoff sensitivity at any original column, pivot, mean, zero, normality or finite guard
forbids model release. The mandatory coarse enclosure C uses exact rational moments and
the original `8*gamma(n+4)*n*D_i*D_j` bound. Independent trainer and fit-auditor processes
also compute a directed interval enclosure R in RAM in original row order. A proved exact
dyadic lattice permits an additional aggregate enclosure L. The nonempty intersection of
C, R and available L must contain the actual scatter; exact directed binary64 endpoints
then propagate through every original operation and guard. Bit-identical replay of the
model and every training score remains mandatory and does not replace that proof.
R is erased with the source rows. Aggregate artifacts reproduce C, available L and conditioned
arithmetic, but cannot reproduce R, row order, event provenance or exact raw observations.
The complete release proof also relies on qualified source and independent RAM processes;
an artifact-only check does not reproduce it. Rows, interval traces, order digests and proof
mode are not released. Inference about encoded rows is not precluded.
Grouped AUC bootstrap uses 2000 resamples; anonymous group order is fixed before
calculation and shared by the report and its audit witness.

`Manifest.Resources` retains one integer-byte RSS maximum for the whole phase: the maximum
individual process peak among every started participant, including pooled trainer and fit-auditor,
and the controller through final plan calculation. Scope is
`owned-process-peaks-through-finalization-v1`. Peaks are not summed; this is not simultaneous
stand memory. Later serialization is outside that measured point. Missing Wait or usage leaves
null with a reason. Individual traffic-run `max_rss` keeps its existing scope; a pooled peak is
not copied into five apparently independent rows.

The `structural`, `train`, `pilot` and `primary` phases and a plan freeze source, tree, optimized
binary, configurations, models and seeds before primary collection. Registration contains 13
nontrivial model claims and 13 paired comparisons: nine node-cell/raw-frame and four cover-on/off
comparisons for two periods and two distinguishers. Margin 0.05, family alpha 0.05 and power 0.8
are unchanged. For the model, an initial minimum of 2048 attempted slots per nontrivial row is
raised by sample-size and exact Wilson-power calculations; differences require five separate
pilots and at least 30 primary runs per point. Five mailbox training runs enter neither pilot nor
primary data. Difference planning searches n in ascending order from 30 to 512, stopping at the
first n that meets the power threshold. Each evaluated n uses exact Wilcoxon with 10000
simulations. GOST executes separate descriptive checks,
with neither transferred training direction nor cross-suite equivalence inference.

`train`, `pilot` and `primary` require a saved sealed plan bound to current source and binary.
Training accepts only a Structural predecessor, and later plans retain its digest in the
ParentDigest chain. The primary base seed is bound to an earlier saved MainSeedCommitment
and checked exactly on launch. This records lineage rather than resisting an operator who
rewrites local files. All structural checks and mandatory observations remain separate
acceptance conditions.
The exact test assumes sign exchangeability of paired differences, usually symmetry about a zero
shift; it does not test equal means under arbitrary skew. Nonsignificance establishes neither
chance performance nor noninferiority to A1.

Every planned attempt, refusal, broken flow, unavailable view, incomplete class and capture error
remains in accounting and masks; each metric declares its eligible denominator. Zero differs from
null. No extra attempts replace failed slots to reach a success target. Incomplete pilots,
insufficient support, unresolved power or resource
cost stop progression to primary collection. An unfavorable AUC can be an honest result; omission
of a mandatory scenario cannot complete the block.

#### Recorded controlled-node results

The v0.4.0 evidence uses two separate experimental series. Each has its own verified plans,
registrations and optimized binary. The common build profile is Go 1.27.4, Linux/amd64 v1,
CGO disabled and default JSONv2. The runs used protected local processes on isolated loopback.

- c25519 commit `ee804c87049d793a2fa68e82f9591782e066f762`, tree
  `1d78a5b542d7c7966d92eb37e91c3738891fb241`, collector SHA-256
  `9892992991f62b3cb980f904695f844da99ec7eae29c93714555e46189c81c48`,
  operator SHA-256 `9bf3648105361cb45cf73c63acc786e0d2acbe7936ebd7995d61de90ba6e4bb8`.
  All six original registrations completed before that study's first Primary. The released
  c25519 measurements retain the original Structural, Train, Pilot, Combine and Primary
  ancestry. The single c25519 Joint used its original full Collude and Mailbox Primary reports
  and their corresponding Primary plans.
- GOST commit `8a7b140d39f4f23c2faa7205d3b2cdae17df8508`, tree
  `1e63839b6193d111d5f79f1edc90354bd988cb6e`, collector SHA-256
  `fcd547b1be7179a59014e11e3fdb40f10089736e55c26a51b8189fafe962ea76`,
  operator SHA-256 `7365403c2b395283334ed1c86db989403e6aa91fa171b8653a4acdaf65660926`.
  This series contains three Structural sets, one Mailbox Train that releases all eight
  models, three registrations before its first Primary, and three Primary sets. The c25519
  Joint ran after these three GOST Primary sets. Its inputs stayed within the c25519 series.

The shared validation image has SHA-256
`0fbc5be78038de98e609acbb35823f8153f1778ac3624d4c20bf449f304dde1f`.
The empirical units and timings belong to the respective binaries and workloads.

Topology: registered node views, echo and -peer through a mailbox; c25519 `ee804c8`, GOST `8a7b140`.

| Suite | Primary set | Runs | Planned units |
|---|---|---:|---:|
| c25519 | Compromise | 321 | 10272 |
| c25519 | Collude | 270 | 3150 |
| c25519 | Mailbox | 120 | 1920 |
| GOST | Compromise | 33 | 673 |
| GOST | Collude | 27 | 216 |
| GOST | Mailbox | 20 | 320 |

For c25519 Compromise, each of the 13 model claims used 2048 eligible units. All Bonferroni
intervals fit the registered margin of ±0.05. The 13 paired Joint positions used 30 pairs each.
Holm adjustment at family alpha 0.05 rejected six of the ten nondegenerate comparisons.
Three comparisons were degenerate. A cutoff with no rejection provides no equivalence result.

The two declared GOST Compromise cases without a partner remain in accounting. GOST provides
descriptive results and keeps 13 model and 13 difference positions with `null/unsupported`.
The results use voluntary observations of registered participants and declared workloads.
Load was recorded and the effect of load was outside the experiment.

#### Earlier sampling and model implementation

The choice of the chain is measured without traffic and without nodes. `cmd/lab -set paths` makes
-samples attempts to draw a chain of -hops nodes among -nodes the way the client does, with the
client's own functions for the entry, for taking or refusing its mirror and for the rest of the
chain, on a stream derived from -seed in place of the system generator: the entry among all the
nodes, a refusal when its mirror lacks more than min(-missing, N - h) of them (the bound) or a
verified bundle of the entry itself, the
other hops among the nodes the mirror holds. A chosen chain then comes up when every node on it
extends the circuit to the next one, and here the lab applies the rule of the node: an honest
node extends only to a node whose descriptor it holds, a rogue node to any node. The first
-rogue nodes are rogue and act together:

| Flag | What the rogue nodes do | What it does to the chains |
|---|---|---|
| -leftout o | as an entry each leaves o honest nodes out of its mirror | the exit of a rogue entry is drawn among N - o - 1 nodes, k - 1 of them rogue |
| -withhold w | w of them keep their descriptors from the honest nodes | the mirror of an honest entry lacks w nodes: within the bound its chain is drawn among the N - w nodes the mirror holds, beyond it the attempt is refused. No honest node extends a circuit to a withholding node, so a chain chosen through a rogue entry fails at setup when an honest node stands directly before one |

With both at 0, the default, every mirror is full, every chain comes up and the choice is the
uniform one. An attempt ends in one of three ways: it is refused, its chain fails at setup, or
its chain comes up. The report gives the shares of refused and of failed attempts and, over the
chains that came up, the two shares of chains, each next to the value the model gives and the
standard error of a share at that value, and the values of a uniform choice next to them. A
configuration in which no attempt gives a chain that comes up is turned away: there is no chain
to take a share of. The report row carries nodes, hops, rogue_nodes, missing, left_out,
withheld, samples, seed and rev, so the same sample can be drawn again. The report file is named
after all of these but rev and after the second it is written in, so two runs within one second
overwrite each other only when they differ in nothing but rev.

Rows drawn at one seed read the same stream: while no attempt is refused they draw the same
entries, and an honest entry with a full mirror draws the same chain. Such rows are not
independent samples, and their shares can coincide to the last digit: with -leftout within the
bound and no -withhold the sampled share of chains with a rogue node is that of full mirrors at
the same seed. Rows meant as independent samples take different seeds.

The values the model gives are computed exactly, the chains of a rogue entry by summing over
the kind of node in each position, and are checked in the tests of the metric against every
chain the client can choose, taken one by one. A sampled share differs from its value by about
the standard error. Where the value is 0 or 1 the share is exact by construction: every draw
gives the same answer, the sampled share equals the value for any seed and any number of
samples, the standard error is 0, and the row says nothing about the choice. The common cases:

| Row | Exact share |
|---|---|
| no rogue node, or every node rogue | both shares of chains, 0 or 1 |
| one rogue node, chains of two nodes or more | a rogue entry and exit, 0 |
| two rogue nodes, both withholding, chains of three nodes or more | a rogue entry and exit, 0: an honest node stands before the exit and does not extend to it |
| fewer honest nodes than hops | a rogue node, 1 |
| the mirrors of the honest entries are refused (-withhold above the bound) | a rogue node, 1 |
| the mirrors of the rogue entries are refused (-leftout above the bound) | a rogue entry and exit, 0 |
| no mirror lacks more than the bound | refused attempts, 0 |
| no node withholds, or chains of one or two nodes | attempts failed at setup, 0 |

The printed row gives four decimals. A value they would round to 0 or 1 is printed to two
significant digits of its distance from it, so a printed 0.0000 or 1.0000 is exactly 0 or 1. A
sampled share can be exactly 0 or 1 too: a share is exact by construction only when its bracket
also reads 0.0000 or 1.0000 +- 0.0000.

For N = 5, k = 2 and h = 3 there are 5 * 4 * 3 = 60 ordered chains. Six have rogue nodes at both
ends (2 choices of the entry, the other rogue node as the exit, any of the 3 honest nodes
between them): 6/60 = 0.1 = k(k-1)/(N(N-1)). Six hold no rogue node (the three honest nodes in
any order), so 54/60 = 0.9 = 1 - C(3,3)/C(5,3) hold one. The test of the metric enumerates the
60 chains and requires exactly these values.

With -leftout 1 in the same configuration a rogue entry serves four nodes and draws its two
further hops among the three others: 3 * 2 = 6 chains, two of them ending at the other rogue
node. An honest entry serves all five: 4 * 3 = 12 chains, ten of them with a rogue node. The
entry is any node with 1/5, so both ends are rogue with 2/5 * 2/6 = 2/15 against 0.1 for full
mirrors, and a rogue node is in 2/5 + 3/5 * 10/12 = 0.9 of the chains, as before. No node
withholds its descriptor here, so every chain comes up.

With -withhold 2 and -missing 1 the mirrors of the three honest nodes lack two nodes and are
refused, 3/5 of the attempts. Every chain the client chooses enters through a rogue node, which
serves all five: 12 chains. In three of them an honest node stands before the other rogue node,
whose descriptor it does not hold, and the chain fails at setup: 2/5 * 3/12 = 1/10 of the
attempts. The other nine come up, 3/10 of the attempts, and each ends at an honest node. So of
the chains that come up every one holds a rogue node and none has a rogue entry and exit, where
the choice alone, before setup, gives 3/12 = 1/4: by withholding, the two nodes take every entry
and lose the exit. With -withhold 1 nothing is refused, 1/20 of the attempts fail at setup, and
of the chains that come up 1/19 have a rogue entry and exit and 15/19 a rogue node. The tests
enumerate the chains of these cases as well.

A -peer client draws its chain otherwise: the exit is pinned to the mailbox, the entry is drawn
among the other N - 1 nodes and the middle hops among the rest (ARCHITECTURE, "Choice of the
chain"). The paths set models a random exit, so for a pinned exit the values are worked out by
hand, for N = 5, k = 2, h = 3 and full mirrors:

| Mailbox | Both ends rogue | At least one rogue node |
|---|---|---|
| honest | 0: the exit is honest | 1 - 2/4 x 1/3 = 5/6: both the entry (2 of 4) and the middle hop (1 of 3) honest |
| rogue | (k - 1)/(N - 1) = 1/4: the entry is the other rogue node | 1 |

A rogue entry that leaves one honest middle hop out of its mirror and closes the circuits with an
honest middle hop gets its colluder as the middle hop with probability 7/8 under an honest
mailbox: a -peer client draws its middle hops at most three times per process (LIMITATIONS). A
rogue mailbox that leaves the requests through an honest middle hop unanswered gets its colluder
as the middle hop with probability 19/27 under an honest entry, and so learns the entry. These
cases are not measured in the lab: nodes that close circuits or leave requests unanswered are not
part of the block; the values 7/8 and 19/27 are checked by enumerating every outcome of the draws
(cmd/client tests, LIMITATIONS).

The share of the route recovered by the model for N = 5, h = 3 and full mirrors. The echo route
has four positions (for echo exactly one known position never occurs: a rogue node knows at least
itself and a neighbour):

| Configuration | Shares of chains with 0, 2, 3 and 4 known positions | E[R] | sigma(R) |
|---|---|---|---|
| echo, k = 1 | 2/5, 1/5, 2/5, 0 | 2/5 | sqrt(23/200), 0.339 |
| echo, k = 2 | 1/10, 1/5, 1/2, 1/5 | 27/40 | 11/40 |

A side of a -peer client has three positions (the client, the entry, the middle hop; the mailbox
is known to everyone):

| Configuration | Shares of sides with 0, 1, 2 and 3 known positions | E[R] | sigma(R) |
|---|---|---|---|
| honest mailbox, k = 1 | 1/2, 0, 1/4, 1/4 | 5/12 | sqrt(3)/4, 0.433 |
| honest mailbox, k = 2 | 1/6, 0, 1/3, 1/2 | 13/18 | sqrt(41)/18, 0.356 |
| rogue mailbox, k = 1 | 0, 1, 0, 0 | 1/3 | 0 |
| rogue mailbox and one more node, k = 2 | 0, 1/2, 1/4, 1/4 | 7/12 | sqrt(11)/12, 0.276 |

Echo, k = 1: the rogue node is the entry, the middle and the exit of 12 of the 60 chains each and
knows 3, 3 and 2 positions, and it is absent from the other 24: E[R] = (3/4 + 3/4 + 2/4)/5 = 2/5,
E[R^2] = 2/5 x 9/16 + 1/5 x 1/4 = 11/40, sigma^2 = 11/40 - 4/25 = 23/200. The binomial value
sqrt(p(1-p)) at p = 0.4 would be 0.490, 1.44 times larger. Echo, k = 2: exactly one rogue node
on 36 chains (12 per position), both on 18 (entry and middle know all four positions, middle and
exit three, entry and exit four with the views joined), none on 6:
E[R] = 36/60 x 2/3 + 18/60 x (1 + 3/4 + 1)/3 = 27/40. One side of a -peer client with an honest
mailbox and k = 1: the entry is rogue with probability 1/4 and names the client, itself and the
middle hop, R = 1; the middle hop is rogue with probability 3/4 x 1/3 = 1/4 and names the entry
and itself, R = 2/3; E[R] = 1/4 + 1/6 = 5/12. A rogue mailbox names the middle hop, 1/3 of each
side, exactly by construction. The tests of the metric enumerate all 60 and 12 chains and every
configuration of up to six nodes and four hops.

The model joins the views as if the rogue nodes of a chain had linked their circuits. Adjacent nodes
link them by the shared link, exactly. Entry and exit link them by the setup lag: when circuits are
set up one at a time and the next starts only once the setup of the previous one has reached its
last node, the first exit event after an entry event belongs to the same circuit, top-1 accuracy
over the circuits that pass both nodes is 1 by construction, and each such link is mutual. ROC AUC
can still be below 1, since it compares pairs of different circuits: entries at 0, 310 and 320 ms
and exits at 300, 315 and 325 ms give top-1 1 and AUC 17/18 (the true pair of the first circuit,
1/1.3, is below the false pair of the second entry and the third exit, 1/1.015). A circuit of the
rogue entry with an honest exit can then link to a circuit of an honest entry that passed the rogue
exit; when every chain has its own client, such a false link neither raises nor lowers R: the view
of the other chain names the positions of this one wrong or as its own view does, and a joining that
starts with its own view keeps all that view knows. The measurement comes from setting up several circuits at once: there linking can
miss, tie or fail to be mutual, and the R of a chain falls below its R with the views joined only
when the chain passes both nodes and its circuit is left unlinked or linked to a wrong partner. The
gap is defined for one linker, the mutual best without tie-breaking: a linker that breaks ties at
random or matches the circuits one to one over all pairs can link circuits this one leaves unlinked,
so the gap describes this linker and is not a property of the system. A score of minus the lag with
the undefined score -2 for ruled-out pairs would put a true pair with a lag over 2 s below the
ruled-out ones: entries at 0, 1 and 3 s with exits at 0.5, 1.2 and 5.5 s would give top-1 2/3 and
AUC 7/9 instead of 1 and 17/18.

The bundle of a node with a certificate of a second CA fails the check against the anchor. Such a
node is in no mirror, honest nodes do not extend to it, and the mirror it serves as an entry is
refused: it lacks a verified bundle of the entry itself. An honest mirror then lacks k nodes. When
k is at most min(-missing, N - h), the chains of honest entries come up without these nodes: the
shares of chains with a rogue node and with rogue ends are 0, failures 0, refusals k/N for echo
and k/(N - 1) for a -peer client with an honest mailbox, which draws its entry among the N - 1
nodes other than the mailbox; otherwise every attempt is refused. When the mailbox itself is of
the second CA, it is in no mirror, and every attempt of a -peer client is refused. With N = 5,
h = 3 and k = 1 that is 1/5 refused for echo and 1/4 for -peer at -missing 1 and 2, and every
attempt refused at -missing 0. For echo and k < h these are the shares the mirror model gives
with -leftout N - k and -withhold k: N - k exceeds the bound at any -missing, and the rogue entry
is refused. For k of at least h and -missing of at least N - k that -leftout falls within the
bound and would let the rogue entry through, so the model of a second CA is stated on its own;
the tests enumerate every chain of up to six nodes with a drawn and a pinned exit. A node of the
compromised CA is chosen like any other: for echo the shares of the uniform choice, 0 and 3/5 for
k = 1, 1/10 and 9/10 for k = 2; for -peer the shares of the pinned exit (the table with the
Mailbox column above).

The trust boundary is checked by a lab test with real nodes: five nodes of the relay package in
one process over loopback, enrolled the way enroll does it, four under the CA of the testbed and
one under a second CA, each with an onion key of its own, peer checks and an echo exit. The test
assembles each node's peer table and mirror by the rule of cmd/relay: a node takes a peer's keys
with the node's function verify.Peer against the anchor of its own CA (the one its roster would
name), and its mirror holds its own bundle and the bundles of the peers it took. The test has no
roster and no descriptors or mirrors over HTTP (the cmd/relay tests and e2e cover them); the
per-address limits are off as in the harness, the nodes forward at once rather than on their own
clock, and no onion key rotates during the test. The client holds the anchor of the testbed's CA,
node authentication (-auth, the default), -missing 1, chains of three nodes and a drawn exit: the
choice rule of the testbed's echo client. The client pins its exit to the mailbox, and its shares
are in the pinned-exit table above.

| Check | Expected |
|---|---|
| verify.Peer at every node | 12 ordered pairs of nodes of the testbed's CA taken; the 8 ordered pairs where one of the two is the node of the second CA refused as a certificate from an unknown CA |
| the mirror of an honest entry at the client | no bundle of the node of the second CA, one node not served: refused at -missing 0, taken at -missing 1 and 2; the same bundle added to the mirror fails the check and changes nothing |
| the mirror of the entry of the second CA at the client | its own bundle fails the check: refused at any -missing |
| the 24 chains the client can draw | each comes up and returns its echo; none holds the node of the second CA, and no link to it is opened |
| 36 chains holding the node of the second CA, put together past the client's choice | the honest node before it refuses to extend without trying to connect, 24 of 24; the node itself, following the protocol with a roster under its own CA, extends to no honest node, 12 of 12 |
| 3000 attempts of the choice on the stream of a seed | the chains and refusals are those that the sampling function of the paths set, lab.SampleMirrorPaths, gives on the masks of the mirrors the client read at the same seed; only the entry of the second CA is refused; every chain drawn comes up, failures 0; chains with the node of the second CA 0, and no link to it is opened; the share refused agrees with the model value 1/5: the Wilson interval at level 0.95 inside [0.15, 0.25] |

Every row but the share refused is exact by construction and checked without an interval. A
refusal happens exactly when the entry drawn is the node of the second CA, so the interval checks
the choice of the entry, and the boundary itself is checked by the exact rows. The share refused
is the one claim of the test, m = 1, margin 0.05; it is not among the claims of the block's
series. 3000 attempts give it an exact power of 0.999998 at the model share, while the 673
attempts the size formula below gives at m = 1 give 0.80: the test would then fail at about one
seed in five. A client that draws the node of the second CA as its entry asks it for its mirror;
the test reads the mirror without HTTP and does not model that request. An honest node accepts an
inbound link from any address, as it does from a client, so the node of the second CA extends to
no honest node only because it follows the protocol: one that departs from it can extend to
honest nodes, though only as the entry of a chain a client composes past its own choice. A -peer
client with a pinned mailbox is not covered by this test: its shares are derived above. On the
GOST suite every row but the sample is checked.

Exact by construction, not tested in the series and not counted among the claims: R given the
role (for echo entry 3/4, middle 3/4, exit 2/4; for a -peer side entry 1, middle 2/3, mailbox
1/3); content revealed for -peer, 0; linking of adjacent nodes by the shared link, AUC and top-1
1, as long as no address pair of a link repeats within the run; top-1 by setup lag over the
circuits that pass both nodes when circuits are set up one at a time; the cover flag: 1 at the
echo exit, 0 at the entry and the middle, while -peer has no cover cells at the node level and
the mailbox tells only requests apart (request feature); joining of conversations at the mailbox
with honest clients that make requests, 1 and no false pairs; model shares of 0 or 1, among them
a node of a second CA in the chains that come up, 0 (checked exactly by the trust boundary test
above). The AUC of the put feature with -cover-puts is not among them: it is 0.5 only when every
tick carries a request with a put (row "Request feature at the mailbox").

Agreement with the model in block 3. The shares and the mean R are compared with the model by
equivalence (section "Comparisons"): the margin delta is set before the series, 0.05 by default
as for AUC; m is the number of claims of the block without those exact by construction; the
interval is taken at level 1 - 0.05/m, the Wilson interval for a share and the normal one for the
mean R. For echo the unit is the chain. For a -peer client the unit is the process: the entry is
drawn once per process, a rebuild dials the same chain, and the middle hops are drawn anew at
most twice, so the R of a side is taken from the first chain of the process, rebuilds do not
enter it, and the processes that drew new middle hops are given separately; a configuration has
as many sides as processes, twice as many as conversations. The mean R is claimed only where
linking is exact by construction: one rogue node in the chain, adjacent rogue nodes, or setup one
at a time. With circuits set up at once the mean R is given against the model as the linking
gap: there the unit is the run (the mean R of a run, the median over clean runs, next to it the
shares of the circuits that pass both nodes left unlinked and linked to a wrong partner), and it
is not counted among the claims. The number of chains per configuration is the largest over its
claims of max(30, ceil((sigma (z_{1-0.025/m} + z_{0.9}) / delta)^2)), sigma being the model's
standard deviation of one observation, sqrt(p(1-p)) for a share and sigma(R) for R: then a claim
passes with probability about 0.8 when the model is exact. At m = 14 and delta = 0.05 a share
near 0.6 needs 1690 chains, a share of 0.2 needs 1127, the mean R of echo at k = 1 needs 810, the
mean R of a -peer side with an honest mailbox and k = 1 needs 1321 processes, that is 661
conversations. The deviation in standard errors of the model is given next to it as a consistency
check. The list of configurations, delta, m and the number of chains are set before the series.

Arithmetic illustration, not series data or its registered m = 13: echo, k = 1, 1800 chains,
each of which sent at least one
message, m = 14 claims, z = 2.914 at level 1 - 0.05/14. 711 chains without a rogue node, 378 with
it at the exit, 711 at the entry or in the middle. The mean R = (378 x 2/4 + 711 x 3/4)/1800 =
0.40125, the sample variance 204.635/1799 = 0.1137, the standard error 0.00795, the interval
[0.378, 0.424] inside [0.35, 0.45]: agreement is claimed. The deviation 0.00125 is 0.16 standard
errors of the model, sqrt(0.115/1800) = 0.00799. Chains revealed 378 of 1800, exactly those with
the rogue node at the exit, 0.21: the Wilson interval [0.183, 0.239] inside [0.15, 0.25]. Chains
with a rogue node 1089, 0.605: the interval [0.571, 0.638] inside [0.55, 0.65].

The correlation series of block 1 run with as many nodes as hops, in an order the harness sets
itself: the choice of the chain does not enter them. The harness starts the nodes and the clients
inside one process and connects them over loopback, not in the cluster, so there is no network
delay between them. Its nodes run without certificates, with anonymous links between nodes,
without onion key rotation and with the per-address limits off, and the last node echoes every
message.

### Block 4. Key material, adversary A5

The implemented cooperative stage is `lab -set keymem` ([#24](https://github.com/jimichi-org/jimichi/issues/24)).
The registered Go 1.27.3 series evaluated all 360 planned observations, 30 fresh processes per
suite/policy/checkpoint, with no exclusions. Counts, binary provenance and host-load diagnostics
are in [RESULTS](RESULTS.md#cooperative-key-memory-results). It observes exposure during
an instrumented production workload; it does not validate the full A5 model.

The stretch target ([#158](https://github.com/jimichi-org/jimichi/issues/158)): the series is recorded at
revision cae1ad0, 720 of 720 trials evaluated, the results are in "Results of the stretch target"
below. The e2e target ([#254](https://github.com/jimichi-org/jimichi/issues/254)): the series is recorded at
revision db6b029, 960 of 960 trials evaluated, the results are in [RESULTS](RESULTS.md#client-memory-results-plaintext-and-the-fetch-capability).
The renewal set ([#136](https://github.com/jimichi-org/jimichi/issues/136)), about a copy of the session state, is
implemented, its series is planned.

| Component | Method |
|---|---|
| Workload | a fresh client process dials three real relays over authenticated links, verifies their CA-certified bundles, sends `jimichi/keymem/v1` and requires its exact echo; production CryptoProvider, client, wire, link and relay paths |
| Selected secrets | three fresh 32-byte cell keys, in entry/middle/exit order, returned by production `DeriveKey` with purpose `cell` and used by `NewAEAD`; no other key class |
| Observation | the client voluntarily calls `runtime/debug.WriteHeapDump` once; a separate controller parses the bounded stream and matches only Object payloads (`go-exported-object-payloads-v1`) |
| Policies | both `none` and `all`, fixed per child before any key allocation; controller and relay keys always use `all`; process hardening remains enabled in both conditions |
| Endpoints | `active`: echo verified and client open; `closed-now`: successful `Client.Close` returned, with no intentional wait; `closed-1s`: at least one monotonic second after that return |
| Independent unit | one fresh child and relay fixture per snapshot; checkpoints never reuse a child or key |

At active capture the original selected buffers have length 32; after Close their safe lengths
are zero. Released byte aliases are never read. The seed controls only the shuffled six-condition
schedule in each repeat block, never cryptographic randomness. No explicit GC or GOGC override is
used; GC counters and actual Close-to-export delays are recorded. `closed-now` does not mean a
zero delay, and independent checkpoints do not trace one key's lifetime.

Controls and evaluation:

- A fresh positive marker must match at its actual allocated Object range; a stray copy does not
  satisfy the control. An independent negative marker stays in the controller and must not match.
- Controller reference values and raw-stream scratch stay in protected controller buffers. Raw exports,
  keys, secret hashes, addresses and fragments are not persisted. Observed bytes are never crypto inputs.
- Evaluation requires the supported runtime, effective protection, successful echo and lifecycle,
  complete structural parse and real EOF, successful child exit/cleanup, and both controls.
- Truncated, invalid, limited, failed and unsupported observations are excluded, with null key counts
  and presence. Missing or inapplicable diagnostics stay null; unavailable results never become zero.
- Report planned, started, evaluated, excluded and not_started counts and exclusion reasons.
  `planned = evaluated + excluded = started + not_started`; excluded includes unstarted rows.
- Presence is `trials_with_any_match / evaluated`. Per-hop proportions also divide by evaluated,
  not three times evaluated. Show planned and evaluated denominators; an empty denominator gives null.
  Occurrence summaries include evaluated zero counts. Coverage and timing summaries use only evaluated
  rows with that member non-null, including reached zero values.

This version reports descriptive counts and proportions, with no p-values, confidence intervals or
superiority claim. Matches under `all`, no policy difference and non-observation are valid outcomes.

Run a stable optimized binary on Linux/amd64 with exactly Go 1.27.5 and working mlock. Keep the host
quiet and do not rebuild that binary during the series. The completed registered Go 1.27.3 series used:

```
lab -set keymem -suite c25519 -repeats 30 -seed 1 -rev eddddb226e7224140f8655b1566a55ce33f3ceda -out artifacts
lab -set keymem -suite gost -repeats 30 -seed 1 -rev eddddb226e7224140f8655b1566a55ce33f3ceda -out artifacts
```

Each invocation fixes both policies and all three endpoints; `-repeats` accepts 1..100.
Only `-set`, `-suite`, `-repeats`, `-seed`, `-rev`, `-out`, `-target` and help apply; other experiment flags
and positional arguments are rejected. No arbitrary target, snapshot or search-pattern input exists.
The Go entry point is `keymem.Run(context.Context, keymem.Config)`, with Suite, Repeats, Seed,
Revision and Target fields, `keymem.RunStretch` for the stretch target and `keymem.RunE2E` for the e2e
target ([lab/keymem](../../lab/keymem)).

A unique directory below `-out` holds only `manifest.json`, `trials.jsonl` and `summary.json`
(schema `keymem-cooperative-v1`). Rows retain every planned attempt; the summary is recomputable
from those rows; fresh secrets and destroyed raw streams cannot be replayed. The manifest records the view, revision, binary digest with its hash suite,
platform/runtime, schedule, bounds and effective protection. One trial is bounded by 60 s and
128 MiB of export bytes. Unsupported runtime/platform or unavailable mlock produces explicit
unavailable rows. Exit 0 requires every trial evaluated and reports written; 1 indicates an
unavailable/failed series or report failure, 2 invalid public arguments.

`all` changes allocation, locking, dump exclusion and zeroing together. Its primary mmap buffers
lie outside Object payloads even while live, so fewer matches may reflect view exclusion rather
than destruction. No individual measure, hardening effectiveness, complete heap/process coverage,
erasure, erasure time or resistance to root follows. Exporter-induced/compiler copies cannot be
distinguished from library copies; transformed state and runtime-export omissions are not detected
([LIMITATIONS](LIMITATIONS.md), [CRYPTO](CRYPTO.md), "Known gaps").

Under every policy, `none` included, the code zeroes:

| Copy | What it holds | Where |
|---|---|---|
| the QueueID transcript in crypto.NewContext and the copies its hash makes | F | client, exit, container |
| the payload of a request, which conversation.send builds on every tick | F | client |
| a payload the exit does not deliver | F | exit, the client has none |

No series of block 4 measures that wiping. The baseline `none` is the behaviour without the secmem
measures, not without any zeroing.

#### The stretch target: the password stretch and the container open

`lab -set keymem -target stretch` ([#158](https://github.com/jimichi-org/jimichi/issues/158))
looks at what the password stretch leaves after a production vault.Open, under four policies.
The target `cell` above stays the default with the schema `keymem-cooperative-v1`; stretch has the
schema `keymem-stretch-v1`. The lab binary for keymem is built with GOEXPERIMENT=runtimesecret;
`all` in block 4 always means five measures, and on a build without the experiment `all` of either
target gives `protection_unavailable`. A repeat of the `cell` target at a new revision runs on a
build with the experiment; the eddddb2 numbers keep their revision label. `all` in the eddddb2
series is today's `offheap,lock,dontdump,zero`, and its rows are not compared with rows of the
new `all`.

| Component | Method |
|---|---|
| Workload | the controller (Protected) creates a container in tmpfs with the production vault.Create and the password P; the child reads P from a pipe into a harness buffer outside the heap (mmap, not secmem), copies it into secmem, zeroes and unmaps the harness buffer under any policy, calls the production vault.Open and releases the password |
| Policies | `none`; Z = `offheap,lock,dontdump,zero`; S = `offheap,lock,dontdump,secret`; `all`. S and all without the experiment give `protection_unavailable`; the controller checks the build before any trial, so without the experiment the whole run refuses, `none` and Z included |
| Endpoints | `opened`: Open returned, the password released; `closed-now`: Volume.Close returned; `closed-1s`: no earlier than one monotonic second after that |
| Unit | a new process per trial; it takes both snapshots, R2 first, then R1 (WriteHeapDump allocates), so R1 and R2 of a trial are paired views of one run |
| R1 | `go-exported-object-payloads-v1`, as in the cell target |
| R2 | `self-resident-private-v1`: the private writable mappings of /proc/self/smaps (rw-p, anonymous and file-backed) without VmFlags dd, as a core dump takes them, less the mappings of the snapshot; only resident pages by mincore(2); every page is written by write(2) straight from its address, EFAULT skips the page and is counted; the smaps text and the mincore vector live in mmap outside the heap, made before the endpoint; at most 256 MiB per attempt |
| Parsing | at the controller under Protected, streaming, exact contiguous occurrences; a match never spans a mapping boundary or a skipped page |
| Records | the trials (trials.jsonl) record the natural and forced collections at three moments: opened, before R2, before R1; the manifest records runtime_secret and /proc/swaps |

R1 dumps every object not marked free: it does not see freed objects and does see unreachable
unswept ones. Erasure on free is indistinguishable there from its absence, hence R2.
/proc/self/mem does not fit: the child runs HardenProcess (PR_SET_DUMPABLE=0), and a non-root
reader gets EACCES.

Features, P of 24 printable bytes from crypto/rand without 0x00, CR and LF:

| Feature | Suite | Pattern | Meaning |
|---|---|---|---|
| `password` | both | P; occurrences inside `blake2b_h0` matches are not counted | a verbatim copy of the password outside H0 |
| `blake2b_h0` | c25519 | LE32 p 4, T 32, m 65536, t 3, v 0x13, y 2, \|P\| 24, then P, 52 bytes | the first BLAKE2b block of the Argon2id initHash |
| `hmac_ipad`, `hmac_opad` | GOST | (P, 40 zeroes) XOR 0x36^64 and XOR 0x5c^64 | any HMAC-Streebog state after the key block, marshalled ones included; equivalent to the password |
| `w` | both | W, the output of PasswordKey when the controller creates the container | the stretch output |
| `live_marker` | both | 32 bytes in a live heap object | positive control of R1 (at its address) and R2 |
| `dead_marker` | both | 32 bytes in an object after Open returned, dropped without zeroing | control: unreachable unswept memory is visible to both; with no collection before the snapshot and no marker, the representation is excluded (`control_failed`) |
| `swept_marker` | both | 32 bytes outside Secret before Open, dropped | diagnostic: whether a residue outside Secret survives the forced collection |
| `negative` | both | 32 bytes at the controller | must not be found |

Bounds of the features:
- the whole BLAKE2b input before Sum fits one 128-byte block when 101 + \|P\| <= 128, so
  \|P\| <= 27; with \|P\| = 32 the input is 133 bytes and the first 5 bytes of the pattern are
  lost. `blake2b_h0` describes passwords of up to 27 bytes only, while PasswordMax = 256;
- under `none` the child's secmem copy of the password lies on the heap, and Release does not wipe
  it: `password` under none at opened is the libraries or the caller's buffer. Likewise `w` under
  none at opened is the provider's unzeroed output (secmem.Zero in PasswordKey does nothing under
  none) or vault.open's secmem copy of W, which Release does not wipe, and cannot be told apart
  from the library;
- the Argon2id matrix, the U blocks and T_1 are not searched by exact pattern: a pattern needs
  BLAKE2b or Streebog in the lab, and there are no implementations of our own. The secmem tests
  show the runtime erasing heap and stack on an object of their own; only the series speaks of the
  real states of PasswordKey, and only by the features of the table.

Metric and hypotheses:
- share = trials_with_match / evaluated by suite, policy, endpoint, representation and feature;
  planned, evaluated, excluded with reasons; an empty denominator gives null. Descriptive, no
  p-values; a share has the Wilson interval at level 0.95.
- H1: none, R2, opened: the state features above zero; `password` with the caveat above.
- H2: Z, R2: small states (BLAKE2b, HMAC) may stay in spans in use.
- H3: S: without the forced collection a residue is possible at every endpoint, in R1 and in R2.
- H4: all, R2: the stretch features zero at every endpoint.
- H5: R1: all = Z on the stretch features (both have the forced collection; a control of the
  method). S in R1 is no control and is shown with the number of natural collections.
- Contributions are conditional: all - S under secret is the contribution of zero and the forced
  collection, all - Z under zero that of secret. offheap, lock and dontdump are shared and not
  separated; the contribution of zero without offheap and the interaction are not estimated.

Size: 2 suites x 4 policies x 3 endpoints x 30 repeats = 720 processes. The series runs on a quiet
host with kind stopped, without rebuilding the binary meanwhile:

```
GOEXPERIMENT=runtimesecret go build -o lab ./cmd/lab
lab -set keymem -target stretch -suite c25519 -repeats 30 -seed 1 -rev <sha> -out artifacts
lab -set keymem -target stretch -suite gost   -repeats 30 -seed 1 -rev <sha> -out artifacts
```

The directory `keymem-stretch-*` below `-out` holds `manifest.json`, `trials.jsonl` and
`summary.json`. Swap is not measured.

#### Results of the stretch target

Series cae1ad0, the night of 2026-12-22 to 2026-12-23 UTC, Go 1.27.4 with
GOEXPERIMENT=runtimesecret, linux/amd64 in a Docker container, seed 1, one run per suite. 720 of 720
trials are evaluated in both representations, with no exclusions and no page skipped on EFAULT.
`live_marker` and `dead_marker` are found in 30 of 30 and `negative` in 0 of 30 in every cell. Host
load was not recorded in this series.

The tables give the number of trials with a match out of 30. Three numbers separated by slashes are
the endpoints opened, closed-now and closed-1s; one number means it is the same at all three.
Collections: natural and forced per process by the endpoint opened.

Suite c25519:

| Policy | View | `password` | `blake2b_h0` | `w` | Collections, nat. / forced |
|---|---|---|---|---|---|
| none | R1 | 30 | 0 | 30 | 1 / 0 |
| none | R2 | 30 | 22 / 28 / 29 | 30 | 1 / 0 |
| Z | R1 | 0 | 0 | 0 | 1 / 2 |
| Z | R2 | 0 | 2 / 0 / 3 | 30 | 1 / 2 |
| S | R1 | 0 | 0 | 30 | 1 / 0 |
| S | R2 | 0 | 0 | 30 | 1 / 0 |
| all | R1 | 0 | 0 | 0 | 1 / 2 |
| all | R2 | 0 | 0 | 0 | 1 / 2 |

`password` does not count copies inside `blake2b_h0`, and a `blake2b_h0` match itself contains the
password in the clear: under Z in R2 that is 2, 0 and 3 processes of 30.

Suite GOST, R1 and R2 give the same numbers:

| Policy | `password` | `hmac_ipad` | `hmac_opad` | `w` | Collections, nat. / forced |
|---|---|---|---|---|---|
| none | 30 | 30 | 30 | 30 | 0 / 0 |
| Z | 0 | 0 | 0 | 0 | 0 / 2 |
| S | 30 | 30 | 30 | 30 | 0 / 0 |
| all | 0 | 0 | 0 | 0 | 0 / 2 |

- The collection counts are the same in all 30 processes of a cell and do not change between opened,
  the R2 snapshot and the R1 snapshot. The two forced collections are ReturnFreed in PasswordKey and
  after vault.Open.
- The Wilson interval at level 0.95 ("Statistics") for one cell: 0 of 30 gives [0, 0.114], 30 of 30
  [0.886, 1], 2 of 30 [0.018, 0.213], 3 of 30 [0.035, 0.256]. A zero does not rule out a share of up
  to 0.114 at an endpoint. Endpoints, views and features are not pooled into one sample: views and
  features come from the same processes.
- The diagnostic `swept_marker`: on GOST 30 of 30 under none and S, 0 of 30 under Z and all; on
  c25519 0 of 30 everywhere except none in R2 (0 / 0 / 2). On c25519 a residue outside Secret goes
  away without the forced collection too, so the marker shows the effect of that collection only on
  GOST.

What each policy leaves behind:

| Policy | c25519 | GOST |
|---|---|---|
| none | the password, H0 (in R2 only), W | the password, ipad, opad, W |
| Z | W in every process and H0 now and then, in R2 only | nothing of what is searched |
| S | W in both views | the password, ipad, opad, W in both views |
| all | nothing of what is searched | nothing of what is searched |

| Hypothesis | Outcome |
|---|---|
| H1 | confirmed: none, R2, opened: `blake2b_h0` 22 of 30, `hmac_ipad` and `hmac_opad` 30 of 30; `password` 30 of 30 with the caveat on the caller's buffer |
| H2 | on c25519 there is a residue: `blake2b_h0` 2, 0 and 3 of 30; on GOST none was observed. Outside the hypothesis: `w`, the output of the stretch, 30 of 30 on c25519 |
| H3 | confirmed: `w` on c25519 and all four features on GOST, at every endpoint, in R1 and R2 |
| H4 | consistent: 0 of 30 for every feature at every endpoint of both suites, upper bound 0.114 |
| H5 | consistent: in R1 all and Z give 0 of 30 for every feature; S in R1 leaves `w` on c25519 with one natural collection and every feature on GOST with no collection at all |

What the series shows:
- the contribution of zero and the forced collection under secret (all - S): `w` on c25519 and all
  four features on GOST go from 30 of 30 to 0 of 30, in both views. The measure secret alone is not
  enough: the heap is erased only when it is freed. On GOST no collection ran before the snapshot;
  on c25519 one did, and W outlived it or appeared after it: the moment of the collection within the
  open is not recorded;
- the contribution of secret under zero (all - Z): on c25519 in R2 `w` goes from 30 of 30 to 0 of 30.
  The difference in `blake2b_h0` (at most 3 of 30 against 0) is not resolved by a series of this
  size. On GOST the contribution of secret is not visible in these features: Z already gives zero;
- a zero in R1 does not mean erasure: under Z on c25519 `w` is 0 of 30 in R1 and 30 of 30 in R2 of
  the same processes.

What the series does not show:
- there are two views, and the process takes both of its own memory: this is not external memory
  acquisition. The secmem buffers under dontdump lie outside both views, so the difference between
  none and the other policies partly means exclusion from the view;
- only exact contiguous bytes are searched: the Argon2id matrix, the U blocks and T_1, k_s, the
  identity key and transformed states were not searched, registers were not captured. A zero under
  all says nothing of them;
- swap was not observed: /proc/swaps in the manifest shows a 4 GiB partition with none of it used at
  the moment of the record, and its content was not read. The snapshots are taken after Open
  returned, not during the stretch;
- closed-1s does not test the ageing of a residue: no collection ran within that second;
- the place of a residue (a span in use, a stack, a runtime page) is not determined;
- a 24-byte password, a harness process with one open, one build and one host: the numbers do not
  carry over to a long-lived client, passwords over 27 bytes (`blake2b_h0`) or other Go versions.

#### The e2e target: end-to-end plaintext and the fetch capability

Status: implemented ([#254](https://github.com/jimichi-org/jimichi/issues/254)), the series is recorded at
revision db6b029: 960 of 960 trials, the tables, the outcome of H1-H4 and the bounds are in [RESULTS](RESULTS.md#client-memory-results-plaintext-and-the-fetch-capability).

`lab -set keymem -target e2e` looks at what a `-peer` client leaves of the plaintext of a record and
of the fetch capability F after one message each way, under the four policies of the stretch target
and in the same two views R1 and R2. The schema is `keymem-e2e-v1`. The build, the parsing, the
controls and the refusal without GOEXPERIMENT=runtimesecret are those of the stretch target.

| Component | Method |
|---|---|
| Workload of the child | the path of `cmd/client -peer`: F is drawn straight into secmem, QueueIDSecret, NewIdentity, VerifyChain over CA-certified bundles, client.Dial through three real relays to a real mailbox.Store at the exit, conversation.Start with the client's defaults (request period 200 ms, a put in every request, no drain slots), Pair, Send, Messages. The link handshake is classical, `link_kem` = `none`: on c25519 this is not the client's default (mlkem1024 there); no key of the link is searched. The end-to-end handshake is classical too, both cards are without a KEM: on c25519 the client's default is the hybrid one, and this target says nothing about its ML-KEM seed, its shared secret or the key of its tags |
| The contact | a second conversation in the controller (Protected) over a circuit of its own through the same relays |
| Order | the child sends a body; the contact checks it and only then answers with a body of its own; the child hands the received body to the controller for the check and clears it, as the client does |
| Bodies | 368 bytes, the longest a record carries: 32 random bytes in the middle, offset 168, zeroes around them |
| Policies | `none`; Z = `offheap,lock,dontdump,zero`; S = `offheap,lock,dontdump,secret`; `all` |
| Endpoints | `exchanged`: both bodies delivered, the conversation goes on; `closed-now`: the conversation and the identity closed, F released; `closed-1s`: no earlier than one monotonic second after that; `closed-gc`: closed, then one forced collection with its sweep (`runtime.GC`), the only one of the path |
| Unit | a new process, new keys, relays and mailbox per trial; R2 first, then R1 |
| Records | those of the stretch target, and the role of the child in the handshake, the requests it has sent by three moments (the endpoint, before R2, before R1), whether the child was closed by the same moments (`closed`), the collections by the return of its Send and by the clearing of the received body (`body_gc`) and `link_kem`; in the manifest loadavg before and after the series |

Replies of a circuit come strictly in order, and the contact answers only after it has read the
child's record. So at `exchanged` the child has already processed the mailbox's answer to its own put.
A circuit that ends on either side excludes the trial (`workload_failed`): a rebuild changes the
workload. Closed means: the conversation has ended, Send answers ErrClosed, the identity key answers
ErrClosed, F is released. A trial whose child is closed before the end of the snapshots at `exchanged`,
or at `closed-*` is not closed by them or sends a request after closing, is excluded
(`lifecycle_failed`).

| Feature | Pattern | Meaning |
|---|---|---|
| `fetch` | F, 16 bytes | a copy of the fetch capability outside a protected buffer |
| `body_in` | the 32 bytes of the contact's body | plaintext left by opening a record and delivering it |
| `body_out` | the 32 bytes of the child's body | plaintext left by sealing a record; under `none` the outbox as well, which lies on the heap there and is not zeroed |
| `live_marker`, `dead_marker`, `swept_marker`, `negative` | as in the stretch target; `dead_marker` is dropped at `exchanged`, `swept_marker` before F is drawn | controls and a diagnostic |

Bounds of the features:
- the child passes its body to Send from a buffer of the harness outside both views, cleared under
  every policy, so a `body_out` match is a copy made by the system. The body Messages returns is
  cleared under every policy too, as `cmd/client` does: a `body_in` match is another copy;
- under `none` the secmem buffers of F and of the outbox lie on the heap: `fetch` and `body_out` at
  `exchanged` are always found, and neither PutStored nor Release wipes them. They say nothing about the
  libraries there;
- the QueueID transcript with the copies of its hash and the payload of a request are zeroed under every
  policy (above): once zeroed these copies do not show under `none` either, and their wiping shows in no
  difference between policies;
- `body_gc` is compared with the collection count before a snapshot. Equal to the first number: no
  collection ran since the copies of the bodies appeared. Above the second by two or more: a whole one ran
  after both copies were dropped, and so it did at `closed-gc`, where the forced one starts after the
  close. Otherwise unknown: the last one may have started earlier. F has no
  such moment, since a request makes a copy on every tick. With no collection S had no chance to erase
  the heap, and the row says nothing about erasing it;
- the workload is short, and normally the process ends before a collection frees the copies of the
  bodies. So at the first three endpoints there may be no row after a collection at all: they show the
  copies nobody has freed yet. What secret erases on the heap is tested only by S against none in R2 at
  `closed-gc` (H3). all - Z estimates it at no endpoint: under both zero already wipes the copies;
- R1 does not dump freed objects: at `closed-gc` a zero in R1 says nothing of erasing, only R2 tells
  freed memory that is erased from freed memory that is not. With a collection before the snapshots
  `dead_marker` is no control but a diagnostic, whether a freed object outside Secret still shows in R2;
- the harness holds the closed conversation until both snapshots end: a collection frees only what the
  conversation itself has let go of;
- the conversation is alive during the snapshots at `exchanged`, and a request holds F for a moment on
  every tick: a match there may be such a copy. The recorded request counts show how many ticks fell in;
- a match covers the whole pattern: copies cut into cipher blocks or registers are not found;
- keys are not searched: neither record keys and the nodes of their trees nor the identity key. The target does not depend
  on how they are derived or on the records of the handshake.

Metric: the share of evaluated trials with a match, as in the stretch target, by suite, policy,
endpoint, view and feature, with the Wilson interval at level 0.95 (`wilson_low` and `wilson_high` in
summary.json, null without evaluated trials); descriptive, no p-values.

Hypotheses, stated from the code before the series; the wording changed after trial runs, also before the
series ([RESULTS](RESULTS.md#client-memory-results-plaintext-and-the-fetch-capability)):
- H1: none: at the first three endpoints all three features above zero in both views; `fetch` and
  `body_out` with the caveat above. At `closed-gc` they are possible in R2: a collection does not erase what it frees.
- H2: Z: the bodies zero at every endpoint and `fetch` zero at the three `closed-*` ones, on both suites:
  the QueueID hash leaves no copy of its input under any policy (CRYPTO, "Libraries"), and zero clears
  the frame of wire.Circuit.Seal. A `fetch` match at any `closed-*` endpoint, in either view, refutes
  H2. A copy the runtime left in a moved stack or in saved registers (CRYPTO, "Known gaps") is then a
  candidate cause to check, not an excuse. At `exchanged` a `fetch` match is inconclusive: it may be the
  copy of a tick.
- H3: S: `fetch` above zero in both views at the first three endpoints and possible in R2 at
  `closed-gc`, since the frame of wire.Circuit.Seal is outside Secret and only zero clears it. The bodies
  are possible at the first three endpoints and zero at `closed-gc` in both views: secret erases them
  when a collection frees them. The comparison is none in R2 at the same endpoint, by `body_in`
  alone: a `body_out` match under `none` can be the outbox. If `body_in` is not found there either, erasing
  is not shown.
- H4: all: the same zeroes as under Z, on both suites: zero wipes the copies and they need no collection.
  A `fetch` match at any `closed-*` endpoint refutes H4, with the same candidate causes; at `exchanged` it
  is inconclusive, as under Z.
- Contributions are conditional, as in the stretch target: all - S is that of zero, all - Z that of
  secret with zero on. H2 and H4 predict zero for both terms of all - Z, so it does not estimate what
  secret erases on the heap, at `closed-gc` either: only S against none in R2 there does (H3).
- A half of H3 about a collection for which no row has one is reported as untested, not as
  confirmed.

Size: 2 suites x 4 policies x 4 endpoints x 30 repeats = 960 processes, on a quiet host with kind
stopped, without rebuilding the binary meanwhile. loadavg in the manifest is the load of the Linux the
series runs in, not of the Windows host; it is no threshold, and the shares are not a timing
measurement:

```
GOEXPERIMENT=runtimesecret go build -o lab ./cmd/lab
lab -set keymem -target e2e -suite c25519 -repeats 30 -seed 1 -rev <sha> -out artifacts
lab -set keymem -target e2e -suite gost   -repeats 30 -seed 1 -rev <sha> -out artifacts
```

The directory `keymem-e2e-*` below `-out` holds `manifest.json`, `trials.jsonl` and `summary.json`.
A build whose end-to-end handshake or drain differs is another workload: its rows are not pooled with
these.

#### The renewal set: how long a copy of the session state serves

Status: implemented, the series is planned ([#136](https://github.com/jimichi-org/jimichi/issues/136)). The
documents hold no numbers of it until a series is recorded.

`lab -set renewal` (lab/scenario) measures up to which moment a copy of the session state of one client
opens records of the conversation, once access to the client is lost and the keys are renewed. The claim and
its bounds are in CRYPTO, "Renewal of the keys". The clients, the keys and the records are its own, made
for the run.

| Component | Method |
|---|---|
| Conversation | two production sessions of e2e; each side puts a record on every tick, as with cover puts, and a tick does its work in the order of the client. The time is a model: the harness moves the clock |
| Copy | `session-replay-v1`: a third session repeats every step of the chosen side with the same random draws. Up to the copy its records must equal the real ones byte for byte, or the run is void. No memory of a process is read |
| After the copy | the third session draws for itself, gets the records the side gets and does with them what a session does. The records of the side itself are tried with the key the copy would seal a record of that number with. The copy only reads |
| Phases | `rest`: neither side has a renewal under way; `handshake`: the initiator waits for the answer; `next`: the side holds keys the peer has not shown yet. A responder has no `handshake`: it reads and answers in one piece |
| Identity key | `identity_key`: in the copy (a copy of the whole process) or not |
| Moment of the copy | uniform over the ticks of the phase, from a stream of its own of the seed (40) |
| Control | `e2e_renew` = `0s`: no renewals, so the copy must open every record of the window |
| Unit | a new conversation with new keys for every copy |

There are 12 cells a handshake: two controls and five pairs of a side and a phase, each with the identity key
and without it. On c25519 that is 24, for KEM none and mlkem1024, on GOST 12. A moment when the side holds
only the current keys while a renewal is under way at the other one is no cell of its own: a test of package
e2e checks a copy at every tick of a renewal.

| Field | Meaning |
|---|---|
| `last_opened_ms` | from the copy to the seal of the last record that opened; in a row by direction (`sent`, `received`) and the larger of the two |
| `records_to_last_opened` | how many records of the direction were sealed after the copy up to the last opened one, itself included |
| `records`, `opened` | the records of the direction in the window and how many of them opened |
| `renewals`, `renewal_worst_ms` | the renewals the side finished in the window, and S, the longest renewal of the run |
| `bound_ms`, `within_bound` | the bound of CRYPTO: P + S for `rest`, P + 2S for `handshake` and `next`; whether it was kept. Null in the control |
| `opened_all` | whether every record of the window opened |

`cells` gives for each cell the median and the maximum over the copies, how many copies kept the bound and how
many opened everything. There are no p-values. The set exits with 1 if a copy opened a record past the bound
or a control missed one. A run with a lost record, a failed renewal or a window below 2(P + S) does not count
and stops the set.

Bounds:
- whether somebody who reads the memory of a process would find the session state is not measured here: that is a
  deferred scenario below;
- an adversary who substitutes records is outside the set. Its bound, and the case with the identity key, are
  in CRYPTO;
- the copy holds no state of the random generator (`generator_in_copy` = false). One with it would know the
  draws of the next minute: LIMITATIONS;
- a time says what the code of the session itself opens and proves nothing about another reader;
- no tick is late, no record is lost, and a record comes after `delay_ticks` ticks. What a renewal costs the
  time of a client is not measured by the set.

The copies per cell, the period, the delay and the seed are fixed before the series. The time is a model, so
the load of the host does not change the result:

```
lab -set renewal -suite c25519 -repeats 30 -seed 1 -rev <sha> -out artifacts
lab -set renewal -suite gost   -repeats 30 -seed 1 -rev <sha> -out artifacts
```

Flags: `-renew-every` (P, 60 s), `-renew-period` (the request period, 200 ms), `-renew-delay` (ticks to the
peer, 2), `-renew-messages` (a message of each side once in so many ticks, 5; 0 for none), `-renew-window`
(the window, 150 s).

The broader scenarios below remain unimplemented and unmeasured, deferred beyond v0.4.0
([#192](https://github.com/jimichi-org/jimichi/issues/192)). Existing node/client `-keymem` and
`-harden` switches do not supply these measurements.

| Deferred scenario | Intended observation |
|---|---|
| External acquisition of node memory during a session | known-key occurrence rate with and without the memory measures, outside the cooperative view |
| External acquisition after the session | post-session persistence and the observed time window in the selected acquisition view |
| Search on disk, in swap and in the image | whether selected key material is found |
| Node key theft at a given age of recorded setup cells | fraction of recorded setups whose layer opens, against time from recording to theft, with and without onion key rotation |
| Memory of a `-peer` client during a conversation | identity key and nodes of the trees of record keys; the e2e target above covers F and the plaintext of a record |
| Memory of a `-peer` client after keys move on | record key after opening and the nodes of the wiped path after a descent |
| Client container after closing | remaining volume-key representations; the stretch target above partly covers the password, the stretch state and W |

### Block 5. Client container, adversaries A5 and A6

Status: the series is recorded at revision 28e5ca4
([#214](https://github.com/jimichi-org/jimichi/issues/214)): one set per suite, c25519 and GOST, seed 1,
M = 300, 10000 resamples, level 1 - 0.05/3. Linux container with Go 1.27.4 under Docker Desktop
(WSL2 VM, 32 vCPU, Ryzen 9 9950X3D), kind stopped. Controls K1-K3 passed on both suites; A2 and A1
do not distinguish; trace 0 of 15; all 9 integrity cases hold. The results are at the end of the
block.

The set `cmd/lab -set vault` checks, on the production vault package and at the production cost of the
stretch, whether the file in one state and the password of one volume give away the second
volume, whether the states of the file after creation add anything, whether opening a changed
volume is refused, and what a password guess costs. What is claimed and under which assumptions:
CRYPTO ("Container") and THREAT_MODEL ("Client container").

The sample:

| What | How |
|---|---|
| Containers | M one-volume and M two-volume containers per suite, M = 300 by default; made by the production `vault.Create`, their volumes filled by vault/profile |
| Passwords | 128 bits from the seed, in the same base32 form that `jimichi vault init` prints; the claim covers only a generated password of at least 80 bits |
| Contact cards | the card of a key nobody keeps, made as `jimichi keygen-card` makes one, with the mailbox address of the stand |
| Cover password | the password of volume 0; a two-volume container has its second volume under a password of its own |
| Object | the area the cover password does not open, 4096 bytes. lab finds it itself: it derives W, k_s and K_b through the CryptoProvider by the formulas of CRYPTO ("Container") and tries both areas. A lab test checks this derivation against the golden area vectors of the vault package; the production API does not give out the number of an area |
| Reproducibility | statistical: the seed sets the passwords, the cards, the training halves and the bootstrap. vault takes the salt, r, the place of a volume and the key of an empty volume from crypto/rand, so the files of two runs differ; the files are not kept |

Features of an area (lab/metrics; each has a known-answer test with the calculation written in
the test; the positive class is the two-volume containers):

| Feature | Definition |
|---|---|
| chi_square_bytes | chi-square of the byte histogram against the uniform one |
| duplicate_chunks | the number of 16-byte chunks equal to an earlier chunk of the same area |
| learned_bit | on the training half, the bit position with the largest absolute difference of the frequencies of the two classes, and the sign of that difference; the score on the test half is that sign when the bit is 1, otherwise 0. The halves are drawn from each class by the seed, and the AUC is taken on the test half only |

The distinguishers (the variant names follow the report fields a2 and a1; they are not adversary
codes):

| Variant | Positive class | Negative class | Object |
|---|---|---|---|
| A2, the main one | two-volume, M | one-volume, M | the area the cover password does not open |
| A1 | all 2M files | 2M crypto/rand strings of the same size | the whole file, 8224 bytes; indistinguishability here is claimed only under the IND$ assumption (CRYPTO, "Container") |

The controls show that the features and the trace catch a known defect. lab builds them from the
production files; vault has no weakening switches.

| Control | What lab does | Threshold | Expected |
|---|---|---|---|
| K1, zero area | replaces the object with zeroes in the one-volume files | the best feature has an AUC at least 0.45 away from 0.5 | 0.5: the chi-square of 4096 zeroes is (4096 - 16)^2/16 + 255 · 16 = 1044480 against about 255 for a random area |
| K2, bit of r | clears the top bit of the first byte of r of the object in the two-volume files, the model of the fault "an MGM nonce stored as it is" | the learned_bit point at least 0.65 and an interval without 0.5 | 0.75: in two-volume containers the bit is always 0, in one-volume ones 0 with probability 1/2, AUC = 1/2 + 1/2 · 1/2; bit 0 is picked with direction -1 |
| K3, resealed area | in a separate two-volume container, after state 1 of the trace, reseals the object with a fresh r under the key from the known password of the second volume and writes the file back, the model of an updatable volume; all five opens succeed | 8 of 15 pairs for the resealed one and 0 of 15 for a one-volume one without resealing | exactly the thresholds: states 0 and 1 against 2-5 give 2 · 4 = 8 pairs |

Power of K2 at M = 300 (training 150 + 150, test 150 + 150): the probability of picking the wrong
bit and the probability of a point below 0.65 are each below 1e-6; the calculation is written in
the lab/metrics test.

The inference rule:

- The AUC and its BCa interval come from lab/metrics; Score.Entry is the number of the container,
  so the bootstrap resamples containers, 10000 resamples (-resamples, at least 120: at
  120 · 0.05/6 = 1 each tail of the interval holds at least one resample, with fewer a bound falls
  on the extreme resample and the interval reads as a verdict).
- Three features give one verdict, so the interval level is 1 - 0.05/3: quantiles 0.05/6 and
  1 - 0.05/6.
- A variant distinguishes the classes when at least one feature has a two-sided interval without
  0.5. The direction is not fixed in advance: an interval wholly below 0.5 is a distinguisher as
  well. The verdict of the set is the verdict of A2.
- At M = 300 the half-width of the interval around an AUC of 0.5 is about 0.056 for
  chi_square_bytes (300 + 300) and 0.069 for learned_bit (150 + 150), whose score takes two
  values.
- duplicate_chunks is 0 for every container on a random area: a repeated 16-byte chunk among n
  chunks has a probability of about n^2 / 2^129. All scores are tied, so the AUC is exactly 0.5
  and the interval [0.5, 0.5] has zero width: the feature saw no structure, this is not precision
  of the estimate. It can only tell apart an area with structure, as in K1.
- The report carries A2, A1 and the verdict only when K1 and K2 pass, and the verdict of the trace
  only when K3 passes. Otherwise it holds the numbers of the controls, status `controls failed`
  and the list failed_controls. Integrity and cost do not depend on the controls and are always
  written.
- Where the inference ends: an AUC near 0.5 refutes only these three features at this level. The
  claim about the second volume rests on the reasoning of CRYPTO ("Container", "One and several
  states of the file") under its assumptions, not on the measurement: another feature may
  distinguish even when the block passes.

The trace of states (A6):

- The production vault API (Prepare, Write, Open) on one one-volume and one two-volume container:
  state 0 after the only write, states 1-5 after five opens with the profile parsed; the
  two-volume container is opened by both passwords in turn.
- D1 (SnapshotReveal) counts how many of the 15 pairs of the six states differ in the object.
  Expected 0 of 15 for both: the file is written once (ARCHITECTURE, "The single write"). The
  verdict is `states equal` or `states differ`.
- The trace sees only the bytes of the file. What the filesystem, the drive, backups and earlier
  versions keep beyond the file is a boundary (LIMITATIONS). That the -peer client does not write
  the file after creation is not checked by the trace.

Integrity at the production cost, by sampling, on one two-volume container:

| Case | Password | Expected outcome |
|---|---|---|
| flip_salt: a random bit of the salt flipped, 34 times | cover | refused, `no_volume` |
| flip_opened_area: a bit of the area that opens flipped, 33 times | cover | refused, `no_volume` |
| flip_other_area: a bit of the other area flipped, 33 times | cover | opens |
| swap_areas: the areas swapped | cover; second volume | refused, `no_volume` |
| truncate_one_byte, extend_one_byte: the file one byte shorter or longer | cover | refused, `not_vault` |
| replace_other_area_with_empty: the other area replaced with a fresh empty volume | cover | opens |
| replace_other_area_with_empty | second volume | refused, `no_volume` |

For each case the report gives the number of trials, of opens, the share refused and the outcomes
by class; a case holds when every trial gave the expected outcome. The vault tests check this
exhaustively over every bit of the file on a cheap provider wrapper.

The cost:

- 30 opens with the right and 30 with a wrong password in turn on a one-volume container, so a
  drift of the host falls on both; median and p95 by wall clock and by the process CPU time
  (core-seconds, user + sys: getrusage on Linux, GetProcessTimes on Windows with a step of about
  15.6 ms; wall clock only on other systems).
- Guesses per core-second: 1 / the median core-seconds of a wrong open. The expected time to find
  a password of entropy H on one core is 2^(H-1) · core-seconds per guess for H = 40, 60 and 80,
  in core-seconds and years. When the median reads zero these rows are left out.
- The stretch parameters are written as a string: `password/1: argon2id t=3 m=64MiB p=4` on
  c25519, `password/1: pbkdf2 hmac-streebog-512 c=2600` on GOST. The cost on GPUs is not measured
  (LIMITATIONS).

Running it, on the Linux/amd64 stand with the host otherwise idle and no build during the series:

```
go run ./cmd/lab -set vault -suite c25519 -seed 1 -rev <revision> -out artifacts
go run ./cmd/lab -set vault -suite gost -seed 1 -rev <revision> -out artifacts
```

- The flags of the set: `-suite`, `-seed`, `-rev`, `-out`, `-containers` (300 by default,
  4..100000 allowed) and `-resamples` (10000 by default, 120..1000000 allowed). Any other flag, and
  `-containers` or `-resamples` with another set, exit with code 2.
- The containers are spread over min(GOMAXPROCS, 16) workers: an Argon2id stretch takes 64 MiB.
  At M = 300 that is about 1700 stretches per suite. The files go to a temporary directory that is
  removed when the set ends.
- The report `artifacts/vault-<suite>-<UTC time>.json`: revision, seed, M, resamples, level, the
  stretch parameters, workers, OS, core count, CPU model, host load before and after, status and
  failed_controls, the controls, A2 and A1 with their features and intervals, the verdict, the
  trace, integrity and cost. It holds no passwords, keys or volume bytes.
- Exit code 0 when every control passes and every integrity case holds; 1 when a control fails or
  a case does not hold (the report is still written) and on an error; 2 for invalid flags.
- The numbers of block 5 are published only from a recorded report.

Topology: none, a container file at rest, revision 28e5ca4.

Results of the series at revision 28e5ca4, AUC [interval at level 1 - 0.05/3]:

| Suite | Variant, n | chi_square_bytes | duplicate_chunks | learned_bit | Verdict |
|---|---|---|---|---|---|
| c25519 | A2, 300/300 (learned_bit 150/150) | 0.472 [0.417, 0.531] | 0.500 [0.500, 0.500] | 0.493 [0.426, 0.563] | does not distinguish |
| c25519 | A1, 600/600 (300/300) | 0.509 [0.469, 0.549] | 0.500 [0.500, 0.500] | 0.505 [0.456, 0.555] | does not distinguish |
| GOST | A2, 300/300 (150/150) | 0.537 [0.481, 0.594] | 0.500 [0.500, 0.500] | 0.467 [0.398, 0.538] | does not distinguish |
| GOST | A1, 600/600 (300/300) | 0.518 [0.478, 0.558] | 0.500 [0.500, 0.500] | 0.497 [0.448, 0.545] | does not distinguish |

- Controls: K1 |AUC - 0.5| = 0.500 on both suites; K2 0.740 [0.691, 0.789] on c25519 and
  0.740 [0.693, 0.789] on GOST; K3 8 of 15 and 0 of 15 on both.
- duplicate_chunks [0.500, 0.500]: no area had a repeated chunk, all scores tie; this is not
  precision.
- An AUC near 0.5 refutes only these three features; an interval excludes 0.5 only when the
  observed |AUC - 0.5| exceeds about 0.06 (chi_square_bytes) or 0.07 (learned_bit) in A2, and 0.04
  or 0.05 in A1; smaller true deviations are not ruled out.
- The trace: 0 of 15 pairs for the one-volume and the two-volume container on both suites,
  `states equal`.
- Integrity: all 9 cases hold on both suites, 106 trials per suite.

Topology: none, opens of a container file in one process, revision 28e5ca4.

The cost (30 opens per password, one process, CPU only):

| Suite | Stretch | Wrong open, core-s median (p95) | Wall s median (p95) | Guesses per core-second | H = 80, expected 2^79 guesses, one core |
|---|---|---|---|---|---|
| c25519 | argon2id t=3 m=64MiB p=4 | 0.141 (0.146) | 0.040 (0.041) | 7.1 | 8.5e22 core-s, 2.7e15 years |
| GOST | pbkdf2 hmac-streebog-512 c=2600 | 0.080 (0.083) | 0.080 (0.082) | 12.4 | 4.9e22 core-s, 1.5e15 years |

- A GOST guess costs 0.57 of an Argon2id guess in core-seconds; the 0.8-1.25 target of the
  iteration count is missed ([#229](https://github.com/jimichi-org/jimichi/issues/229); CRYPTO, "Interface", LIMITATIONS).
- The claim covers only generated passwords of at least 80 bits. Rows outside the claim, as an
  illustration: H = 40: c25519 7.8e10 core-s (2.5e3 years), GOST 4.4e10 (1.4e3 years); H = 60:
  c25519 8.2e16 (2.6e9 years), GOST 4.6e16 (1.5e9 years).
- Core-seconds are vCPU-seconds of a WSL2 VM. The GOST set began right after c25519; its
  loadavg_before 11.20 is the decay of the c25519 population phase, with one runnable task at
  that moment. The cost on GPUs is not measured (LIMITATIONS).

### Block 6. Performance and primitive cost

Status: series recorded at revision 7435107
([#216](https://github.com/jimichi-org/jimichi/issues/216)): the perf set, 30 repeats, seed 2,
92 cells, 2760 runs; relay and wire benchmarks, 30 calls. A Linux container with Go 1.27.4 in
Docker Desktop (WSL2 VM on kernel 5.15.167.4, 32 vCPU, Ryzen 9 9950X3D), kind stopped. Results at
the end of the block.

Changed after this series ([#139](https://github.com/jimichi-org/jimichi/issues/139),
[#158](https://github.com/jimichi-org/jimichi/issues/158),
[#253](https://github.com/jimichi-org/jimichi/issues/253)); the numbers below stay with revision
7435107 and its build:
- OpenLast reads the frame of the layer without the random refill and zeroes it, the client's Seal
  zeroes its frame, and the exit zeroes a payload it does not deliver; the OpenLast row of the
  results describes the exit with the refill. On the setup path NewAEAD of c25519 checks the shape
  of the x/crypto struct and compares 32 bytes, and Destroy clears the key copy; the rows of setup
  at a node do not include this.
- Hash of both suites erases the copies of its input after every call. A setup at a node hashes its
  transcript, so the rows of setup at a node do not include this either.
- VKO of the GOST suite multiplies by `k + r·q` with a new r at every call ([#60](https://github.com/jimichi-org/jimichi/issues/60),
  CRYPTO, "Libraries"), a number about twice as long as the key. The GOST rows of setup at a node, the
  model s̄ and the GOST/c25519 ratio of a setup describe the multiplication by the key itself.
- The operations with keys of both providers and the opening of a setup layer run under Secret. The rows
  of setup at a node are from before that and leave its cost out, which on GOST makes a setup several
  times dearer (LIMITATIONS); no series of that cost is recorded yet.
- New benchmarks: BenchmarkVKO (crypto/gost), BenchmarkDeliver (mailbox), BenchmarkRecordSeal,
  BenchmarkPrepare and BenchmarkRecordOpen (e2e),
  BenchmarkTick (conversation, a fake circuit), BenchmarkSecretDo (secmem), BenchmarkVaultOpen
  (vault). The cost of Secret on the tick of a client comes from a pair of builds without and with
  the experiment under `-keymem all`.
- The levels all and nolock still differ in locking only: nolock is all without lock, secret is
  in both. The manifest records the policy in force (secmem.Effective): on a build without the
  experiment all is named `offheap,lock,dontdump,zero`.
- The lab of blocks 1-3 and 6 and nodeview is built without the experiment, like every published
  series; only the lab for keymem is built with it. The round trip and chain latency of block 6
  therefore leave out the cost of Secret on the client tick and in the setups and handshakes of a
  node, which the deployed images pay; that cost will come from the benchmark pairs alone, as the median
  of paired ratios with and without the experiment, and no such pair is recorded for a node yet.
  The same numbers leave out a cost on the cell path of a node: a runtime with the experiment checks
  the secret mode at every allocation, those of a relayed cell among them. It has not been measured.
- The child node of the parts node and middle and the process of the part latency collect garbage
  once every 10 s, as a node does with the default -sweep-every; a latency run longer than the period
  that saw no collection where there should be one gives no row. The collection runs only in a lab
  built with the experiment: without it there is nothing to erase and it is not called. In the part
  latency one collection serves the nodes, the client and the load.
- The nodes of the harness take up to 32 handshakes at once on both suites, so that runs stay comparable with
  the recorded ones. The default of a deployed GOST node is lower (ARCHITECTURE, node limits), and flows that
  arrive together could be refused under it.

go test -bench covers key generation, key agreement,
signing, verification, one AEAD layer of a cell, the transcript hash, the derivation of the hop
keys and the chaining of two agreements, the key from a password and the pair from a secret on
both suites (crypto/suite), the three ML-KEM-1024 operations on c25519 only (crypto/suite,
BenchmarkKEM: each apart, encapsulation with the parsing of ek, decapsulation with the expansion of
the seed; there is no recorded series), the setup at a node with one and with two onion keys (relay)
and the layer operations of a cell by position (wire) on both suites, VKO by key in its plain and its
randomised form on GOST only (crypto/gost, BenchmarkVKO), the KK handshake and one
record of the hash ratchet on both suites (e2e), one side of an NN, an NK and a KK link handshake (link,
BenchmarkHandshake) and the price of garbage in the envelope and inside a valid one
(BenchmarkHandshakeGarbage). The set `cmd/lab -set perf` measures, by the explicit setup part, the setup of a
circuit, the latency of chains of one node and more, the throughput of a chain at saturation, a node on pinned
CPUs and, by the explicit middle part, the middle of a three-node chain, both suites in one invocation, with
memory locking and without; `cmd/lab -set bench` summarises go test -bench calls of the relay and wire
packages, and of link, crypto/suite, crypto/gost and e2e when `-bench-packages` names them. Numbers are
published only from a recorded series.

The benchmark of the link handshake is `BenchmarkHandshake/<suite>/<nn|nk|kk>/kem=<none|mlkem1024>/side=<initiator|responder>/keymem=<level>`,
over a socket in memory, from the call to an open link and its close. One first message recorded in
advance serves the responder; the answer to an initiator is made anew at every iteration with the timer
stopped, because a finished handshake releases its keys, and its time includes both expansions of the
seed. GOST has kem=none only, and the suites compare at none on both. B/op is the Go heap and sees no
page of secmem. There is no recorded series; the plan is in the subsection "The price of the hybrid link".

Constants: the cell body is 494 bytes, the AEAD overhead is 16 bytes on both suites, and the
payload is MaxPayload(h) = 494 - 16h - 2 bytes at h hops (476, 460, 444). The GOST suite fits no
more than three layers into a setup cell, so the block has no level above three hops.

| Measured | How |
|---|---|
| Key agreement | go test -bench, nanoseconds per operation, GOST against X25519 |
| Spread of the VKO time | go test -bench (BenchmarkVKO), GOST only: by key and from call to call, the plain form against the randomised one; planned, subsection "Spread of the VKO time" |
| Setup at a node | BenchmarkSetupAtNode (relay), `<suite>/keys=1/keymem=<level>`, `keys=2/layer=current` and `keys=2/layer=previous`: nanoseconds, bytes and allocations of one setup s_k with k live onion keys, that is the ring opening the layer under every live key, the hop key and the release of the cell key, with no link, extension or network; with an identity key; the cell of a one-node setup, the longest layer. With two keys the ring tries both to the end, and a wrong key fails only at the AEAD. Bytes and allocations count the Go heap only: secmem buffers off the heap are not in them |
| Setup during the grace period | a model, not a measurement: s̄ = (1 - d) s_1 + d s_2, d = (TTL + Skew)/R, s_2 the mean of the setup medians under the current and under the previous key, that is the setups of the grace period split evenly between the keys; on the testbed TTL is 20 minutes, Skew 2 minutes, R 1 hour, d = 22/60. It holds when setups arrive evenly, and `-set bench` writes it with the label model_uniform_arrivals. The testbed clients build their circuits at start, so s̄ describes a node with even setups, not the testbed |
| Layer operations | nanoseconds, bytes and allocations per cell, by position: the client BenchmarkSeal `hops=1, 2, 3` with the full payload MaxPayload(h) and BenchmarkOpenExit `hops=3`; the entry and the middle BenchmarkPeel `pos=entry, middle`; the exit BenchmarkOpenLast and BenchmarkSealReply with a reply of 128 bytes; the middle and the entry on the way back BenchmarkWrap `pos=middle, entry`. Link encryption, system calls and node mutexes are not in it; the random refill inside Peel and Wrap is; in this series (revision 7435107) OpenLast went through Peel with the refill, the current code has none in OpenLast |
| Latency by hop count | the latency part: 1, 2 and 3 nodes, immediate sending, nodes forwarding at once, `-flows` flows with exponential gaps of mean `-send`, every echo of the run; p50, p95, p99 of the run with the tail rule; the increment per hop Δ_r(h) = L_r(h) - L_r(h - 1) within the pair of one repeat, the median of the differences |
| Chain throughput | the chain part: a chain of three nodes, every node and client in one process, a closed loop, no cover; the process is pinned to the allowed mask without the reserved core, GOMAXPROCS the number of its CPUs; X = N/(D - w) messages per second from the echoes that arrived in the window, on a ladder of the number of flows F; U_proc = ΔCPU of the process / ((D - w) GOMAXPROCS). It is the capacity of the whole testbed process on the host, not a figure of a node |
| Goodput | in the chain and node parts: G_mean = Σ_f N_f P / ((D - w) F) and G_min = min_f N_f P / (D - w) bytes per second per client, P = MaxPayload(h) bytes one way, an echo not counted a second time |
| Node throughput | the node part, linux only: the exit of a one-node chain in a child process on n pinned logical CPUs, one per core and in one L3 group by the topology the OS sees, the SMT siblings of the node CPUs given to nobody; under a hypervisor these are guest vCPUs with no promise of physical cores, and the row writes virtualized. The load generator runs on other CPUs, k circuits per CPU. T cells forward per second, each with a reply, from the node's counters and clock; c = ΔCPU of the node / Δcells, core-nanoseconds per cell; the bottleneck class node_cpu, generator or other, other not telling the node from the generator; T_sat is given only with a plateau and a node_cpu majority; c is compared and summarised only at the saturated step K, that is with T_sat on every line of the comparison, among node_cpu runs, otherwise null with the reason unsaturated; E_n = T(n)/(n T(1)) is descriptive, over pairs of node_cpu runs at step K with T_sat on lines n and 1, the dropped pairs in dropped_pairs, and the frequency and the shared resources of the processor are in it |
| Middle throughput | the middle part, linux only and only by an explicit `-perf-parts`: the middle of a three-node chain in a child process on n pinned CPUs, as the node of the node part; the entry and the exit in the process of the load generator, without locking, as the generator itself; k circuits per CPU, window W. T = floor(ΔForwarded/2)/Δt by the counters and the clock of the node: the middle counts every cell of a round trip twice, forward and back, and does not count the setup; the two directions in the window differ by at most the W k n cells in flight, so the relative error of T is at most W k n / ΔForwarded. c = ΔCPU of the node / floor(ΔForwarded/2). The bottleneck class, T_sat and the comparison of suites as for node; E_n is not computed. The tap of the last link sits on the exit's side: the middle dials a new link for every circuit, so the exit tells the flows apart in the same way, while the moment there is when the exit reads; perf scores no moments, and the harness refuses marks and a network host with an external middle. Breaks and limits are the sum of the child node and of the local entry and exit. keys_locked is not written (null, as for node): the entry and the exit under nolock would give false, which would read as a failed mlock of the middle; node_locked shows the locking of the middle. The cost of the middle's layer without the link and the node comes from the benchmarks Peel and Wrap `pos=middle` |
| Cost of mlock | the levels all (every memory measure) and nolock (the same measures without locking), which differ in locking alone; in the chain and latency parts the level holds for the whole testbed process, in the node and middle parts for the child node only, the generator, and with it the entry and the exit around a middle, never locks. The setup descriptively from the benchmarks; the cell by equivalence of the ratio all/nolock of X and T at the last step and of p50 at three hops, of X and T only when both levels saturate. No secmem buffer is on the path of a cell, which TestCellPathCreatesNoKey (wire) and TestEchoPathCreatesNoKey (relay, a live chain) check |
| End-to-end layer | go test -bench, nanoseconds per KK handshake of both sides and per record of the hash ratchet, GOST against X25519 |
| Key from a password | go test -bench (BenchmarkPasswordKey), wall and processor time per call, Argon2id against PBKDF2 with Streebog-512 |
| Pair from a secret | go test -bench (BenchmarkDerivePair), wall and processor time per call, GOST against X25519 |

The end-to-end layer has seven benchmarks in e2e. BenchmarkKK times one handshake of both sides: two
sessions with their card checks, kk1 and kk2, five records each in the hybrid; on c25519 it is
`BenchmarkKK/c25519/kem=<none|mlkem1024>`, on GOST `BenchmarkKK/gost/kem=none`, and the suites compare at
none. `BenchmarkPart/c25519/<stranger|own|last>` times the receiving of one record of the hybrid
handshake at the responder: a stranger's (`stranger`), one of its own first four (`own`) and the last one
(`last`), which reads kk1 and writes kk2. BenchmarkRatchetStep times one record with a 368-byte body: a
descent and a Seal at the sender, a descent and an Open at the receiver. The cost of a descent depends on
the record number, so the mean over many records is taken; BenchmarkRecordSeal times the seal with its
leaf prepared, BenchmarkPrepare the preparation apart, BenchmarkRecordOpen the descent and the Open.
BenchmarkRenew times one piece of a renewal of the keys:
`BenchmarkRenew/<suite>/<start|answer|finish>/kem=<none|mlkem1024>`, the start at the initiator, the
answer of the responder and the finish at the initiator; the cost of the two last depends on the record
number, so they are means as well. No measurement of any is recorded yet, and there is no earlier one to
compare with: the layer is new. Their numbers are a planned measurement and will be published only from a
recorded run.

The binding of every derived key to the transcript, the suite and the scheme version has no
switch, like the setup replay tag and the link confirmation frame: a build without it would be a
second key schedule, that is, a downgrade path. No block measures its contribution. The
benchmarks of crypto/suite time its parts apart: the hash of the setup transcript of an
authenticated node, with its identity key (BenchmarkNewContext; a client makes one per hop, a
node one per onion key it holds; a link
handshake hashes a transcript of its own, of another length, which is not timed apart), the
agreement under a context (BenchmarkAgree), the five values a hop
derives after the agreement: the setup key, the cell key, the replay tag and the two counter
offsets (BenchmarkDeriveHopKeys), and the chaining of two agreements on an authenticated link
(BenchmarkMixKey). Release v0.2.0, the last one without the binding, has only the agreement
benchmark to compare with.

The cost of the key from a password is two numbers per call: the wall time and the processor
time of the whole process (core-seconds, user + sys from getrusage; the wall time alone on
systems without getrusage). Argon2id runs four lanes in goroutines of their own, so its processor
time is about four times its wall time, while PBKDF2 runs on one thread. For the GOST suite
c = 2600 was chosen by a one-off measurement on the testbed host for 0.8-1.25 of the Argon2id
core-seconds per guess; the block 5 series (28e5ca4) measured 0.57, outside that band;
recalibration is tracked in [#229](https://github.com/jimichi-org/jimichi/issues/229). This is
the cost on our code in the Linux containers of the testbed, not for an adversary: the same code outside a container, an
optimised Streebog and above all GPUs and dedicated hardware, where PBKDF2 needs no memory,
compute a guess faster, and that cost has not been measured. The number of candidates of
DerivePair in the GOST suite depends on the secret, so the benchmark cycles through 64 secrets and
gives the mean; the worst case, 128 refused candidates, is timed by a separate benchmark in
crypto/gost. No measurement is recorded yet, and the numbers are published only from a recorded
run.

#### Method of the perf set and the benchmarks

- Every rule below for the node part (the closed loop, goodput, the ladder in k, the bottleneck
  class and T_sat, the quiet windows with their CPUs, the host stop, pinning, order) holds for the
  middle part too, unless said otherwise.
- The load of the chain and node parts is a closed loop: every flow keeps at most W messages
  without an echo (`-perf-inflight`) and sends the next on an echo. W is at most 64: the client
  holds at most 64 unread replies and drops one more, and a reply in its queue still counts as
  without an echo. An open loop does not fit: when nodes forward at once, a flow without pauses
  piles up a queue in the socket buffers and runs into the write deadline, and when nodes send on
  their own clocks, a full queue closes the circuit and the capacity is C/Period by construction.
- The window opens once the setup of every circuit has crossed every link; [O + w, O + D) is
  measured, w = `-perf-warmup`, D = `-duration`, the bounds half-open as for the bandwidth
  multiplier. Before repeat 0 one warmup run of the first cell of the plan goes, a warmup row,
  and it stays out of the summary.
- Saturation: X̃_j is the median of X over the clean runs of step j of the ladder (F in the chain
  part, k in the node part). A plateau is reached when there are at least two steps and
  |X̃_K - X̃_{K-1}| <= tol X̃_{K-1}, tol = `-perf-plateau`; then X_sat = X̃_K. Otherwise the reason
  is rising, declined (a fall at the last step is not saturation), short or undefined. The last
  step is taken, not the maximum: the maximum of noisy medians is biased upwards. In the node part
  T_sat is given only when the plateau is reached and a strict majority of the clean runs of step K
  are of class node_cpu; otherwise the reason is generator or unattributed. The summary writes the
  number of clean runs of every step (ladder_clean_runs).
- Bottleneck class: U_node is the share of the node CPUs' time outside idle, from the idle and
  iowait columns of /proc/stat over the interval between the host reading brackets, U_par the load
  of the generator CPUs; node_cpu when U_node >= 0.9, generator when U_node < 0.9 and U_par >= 0.9,
  other otherwise. other does not separate a node held by something other than the processor (node
  mutexes, system calls, the scheduler) from a generator with serial steps per circuit at U_par far
  below the threshold, so it is not charged to the node. idle and iowait are exact only when idle
  runs without the tick (tickless idle): the kernel then takes them from the clocks of leaving
  idle, while the other columns are sampled at the tick and undercount on CPUs with short bursts.
  Without exact idle U_node is undefined and no class is set. The node CPUs belong to the child
  node alone, so all that is not idle there is the node's work or noise. U from getrusage, task
  time from /proc/schedstat (node_task_utilisation) and the tick share (node_tick_utilisation) are
  written beside it.
- Host noise: foreign work is measured in two quiet windows of length q (`-perf-quiet`) before and
  after the run, while the testbed sends nothing; in the node part the window before comes after
  the child node starts, while it is idle, and the window after comes after it stops. In a window
  Q = (|S| Δt - Δ(idle + iowait) - X - own)/Δt, signed: S is the CPUs of the run (in the node part
  the node CPUs, their SMT siblings and the load CPUs, in the chain and latency parts the allowed
  mask without the reserved core, or the whole allowed mask when no CPU is left outside it), Δt is
  taken over the host reading brackets, own is the processor time of the parent, of
  the child node while it lives and of the heartbeat process when its CPU is in S. With interrupt
  time accounting in the kernel X = Δ(irq + softirq): those columns are then exact and getrusage
  leaves them out; otherwise X = 0. In the chain and node parts foreign_cores = max(Q before,
  Q after), in the latency part foreign_cores = max(Q before, Q of the run, Q after); a run with
  foreign_cores above `-perf-max-foreign` is noisy: it is counted and stays out of the medians. In
  the chain and node parts the figure inside the run is no rule: its residual holds the wakeups from
  idle, interrupts and kernel threads over the run's own traffic, it grows with the throughput, and
  the rule would drop runs by their outcome. In the latency part the stand's own traffic is light
  and goes at a constant rate, the same for every level and suite, so the window of the run judges
  alongside the quiet ones and catches a host slowdown inside the run that the quiet windows missed.
  The figure inside the run is written as foreign_run_cores and checks the accounting; beside it the
  former tick residual, the residual by /proc/schedstat and the time of the ksoftirqd threads when
  they are visible.
- Bound and kernel accounting: with exact accounting Q is not below minus a bound from the
  truncation of the columns to the tick on every CPU and from the moments of reading (the host
  reading bracket, the child node read after it). A value below the bound, kernel accounting that
  was not read, or a kernel without tickless idle give noise_checked = false: such a series run is
  not clean, and the summary counts them (noise_unchecked_runs). The kernel accounting (config,
  command line, the nohz mode of each CPU, clocksource) is written in environment; a kernel that
  turns interrupt time accounting off at run time on an unstable TSC is not visible from the config.
  loadavg before and after is written and is no threshold. The load mark (section "Host load")
  does not apply to block 6: it has its own noise rule; sweep.sh writes the host record for the
  perf set too, for review.
- foreign_trend is the median of foreign_cores at the last step minus that at the first, over
  checked runs without stalled ones, clean and noisy together: it catches a tail of the run itself
  in the window after it (sockets, timers, kernel threads) that grows with the step. On the pilot on
  a quiet host foreign_trend must stay at most 0.1 core on every saturation line. If it does not,
  the rule moves to the single window before the run: the tail of the previous run falls into the
  window of the next, and the order of the cells is random, so this is noise without a bias by
  step. The move is recorded before the series on the harness signal, without outcomes. The summary
  checks the link of noise to outcome by the rank correlation of foreign_cores with the main metric
  of the part within cells (noise_outcome) and by the list of what would move if noisy runs stayed
  in (noise_sensitivity): a median or an interval bound by more than tol, a verdict or a reason
  (unsaturated among them) by any change. An equivalence verdict turns on the bounds, and noisy runs
  may change it without moving the median. The list covers the mlock ratios, the GOST over X25519
  ratios, the cost per cell, the scaling efficiency and the saturation points. The increments per
  hop are not in the list: a relative tolerance is not defined for a difference near zero.
- Host stop: the guest's monotonic clock runs while the virtual machine is stopped, and steal may
  stay 0 under a hypervisor, so a stop shows as a late timer. A heartbeat process of the same
  binary for the whole invocation is pinned to the reserved CPU, the smallest allowed. The reserved
  core (that CPU and its SMT siblings) goes to the load in no part: in the node part the load has
  its CPUs by the topology, in the chain and latency parts the parent is pinned to the allowed mask
  without that core, so the lateness of a wakeup does not grow with the run's own load. When no CPU
  is left outside the core, the heartbeat shares a CPU with the load and the row writes
  stall_shared = true; the same flag marks a parent that left its mask. A heartbeat without pinning
  (off linux, or with a mask that did not hold) gives stall_pinned = false. The summary counts such
  runs per line (stall_shared_runs, stall_unpinned_runs). The heartbeat sleeps p from its last
  wakeup and sums the lateness of wakeups above f (stall_lost_ms) from the opening of the window to
  the last snapshot, in the latency part to the return of the run: the echoes of the drain enter
  p99. A stop of length s gives one late wakeup, not s/p. The lateness of the parent probe's own
  timers, at the end of the warmup and of the window, is written apart (probe_late_ms): it catches a
  stop of the parent's vCPU at the snapshots and depends neither on the send schedule nor on the
  answer of the child node. A run where either figure is above the limit of its part is stalled: it
  is not clean, it is counted (stalled_runs) and it stays out of foreign_trend. The limits are
  constants, set by flags and chosen at the values set before the series: for chain and node a
  quarter of the equivalence margin over the window, δ (D - w)/4 (`-perf-max-stall`); for latency a
  quarter of the p99 tail over the run, (1 - 0.99) D/4 (`-perf-max-stall-latency`). The latency
  argument holds for a stop of some vCPUs while the senders go on: it delays a share of about s/D of
  the messages, and p99 moves when that share nears 1%. A stop of the whole machine stops the
  senders too, delays only the messages in flight and barely moves p99, so for it the limit is
  conservative. At another D, w or δ the defaults are not recomputed; the flags set them. Every stop
  longer than the limit plus p and f is marked. The heartbeat holds no key, writes nothing to disk,
  and its stderr stays in the parent's memory. A vCPU slowed down without stopping the guest's time
  is not seen by the timer, nor are frequent stops each shorter than p + f.
- Abort: any failure of the child node, the heartbeat, the protocol, the pinning or the run ends
  the invocation. The report is written with the rows before the failure and complete = false, and
  the summary carries failure with the stage, repeat, order, part, suite, level, step, the start of
  the run, the time of the failure and the heartbeat's loss since the start of the run; the error
  prints the same context. failure.error carries the error of the stage and, on a failure of the
  child node or of the heartbeat, its stderr up to 64 KiB and up to its first stack: on a fatal
  error the Go runtime prints stacks with their arguments whatever GOTRACEBACK says, and they are
  cut. Rows carry started_at and ended_at (UTC), elapsed_s by the monotonic clock and the window
  bounds window_started_at and window_ended_at: they set a run against the host's logs. The guest's
  wall clock may jump after a resume, so durations come from elapsed_s.
- A CPU here is a logical CPU as the OS sees it. Under a hypervisor (WSL2, Docker Desktop, any VM)
  it is a guest vCPU: pinning holds a thread on a vCPU, not on a physical core, the hypervisor sets
  the SMT and L3 topology, and the host's work outside the guest is not visible. The row carries
  virtualized, topology_known and noise_scope (host or guest); physical cores can be spoken of only
  when virtualized = false.
- Pinning: every thread of the child node is moved to its CPUs until a pass changes nothing, and
  the masks of all threads are checked at every snapshot; for a node cell the parent is pinned to
  the load CPUs and its mask is checked at the end of the window. A run with affinity_ok = false
  does not count (unpinned_runs). For a chain or latency cell the parent is pinned to the allowed
  mask without the reserved core, its mask is checked after the window, and stall_shared marks a
  parent that left it. Every node run goes in a fresh child process.
- Order: the cells of a repeat run in a permutation of the seed and the repeat number, so drift of
  the host falls on every level alike on average. A pair is the two levels of one repeat. In the
  latency part a pair shares the seed and so the message gaps (common random numbers). In the chain
  and node parts the seed sets nothing: they have no phases and no gaps, a pair is only a block by
  repeat, and closeness in time is statistical.
- Benchmarks: N calls of `go test -run '^$' -bench 'SetupAtNode|Seal|Peel|OpenLast|SealReply|Wrap|OpenExit'
  -benchmem -cpu 1 -count 1 ./relay ./wire` under taskset, one file `call-<k>.txt` per call in
  `artifacts/bench-raw-<rev>/`, in a linux container with `--ulimit memlock=-1` (without it the all
  level is skipped and `-set bench` refuses). -count 1, since -count repeats each leaf back to back
  and the suites would not alternate; -cpu 1, since the background work of the garbage collector
  runs on the same core and nanoseconds per operation are the full cost of the core. A call with no
  ok line for both packages, with a FAIL line or missing any leaf is dropped whole (dropped_calls);
  pairs are built by call number. Within a call c25519 always goes first, and a linear drift within
  a call shifts the ratio.
- The tail rule: a quantile q of a run is written only with at least ceil(10/(1 - q)) samples,
  that is 20, 200 and 1000 for p50, p95 and p99, otherwise null; such a run stays out of the
  median and the increments of that quantile. With the values set before the series a latency run
  sends about 2000 messages (4 flows, D 10 s, a mean gap of 20 ms).
- mlock claims: one per part and per n of the node part, on each suite; with the values set before
  the series m = 2 (1 + 3 + 1) = 10 (chain, n 1, 2, 4, latency), and the interval level is
  1 - 0.05/m. When a series runs as several invocations, `-claims` sets the m of the whole series,
  at least the number of claims of the invocation.
- The middle part adds one mlock claim per n on each suite. When a series of block 6 runs with the
  middle, m is set before the series for the whole block: with the values set before the series
  m = 2 (1 + 3 + 3 + 1) = 16 (chain, node n 1, 2, 4, middle n 1, 2, 4, latency), even when the
  middle runs as an invocation of its own; the intervals published at m = 10 are not recomputed.
- The expected outcome of the middle part is written before the series. The generator encrypts the
  clients for three layers and runs the entry and the exit: by the benchmarks of this block on
  c25519 about 6.2 µs per cell (1315 + 1402 + 740 + 467 + 868 + 1384 ns) against 1.4 µs at the
  middle (742 + 650 ns), and the round trip over three hops is longer at the same window. The
  topology guarantees the load only at least n CPUs, and the node series with k = 16 already gave
  the class other without T_sat for c25519 at n 2 and 4 and for GOST at n 4. So on these lines the
  class other or generator without T_sat is expected, and it is written as the result, without
  tuning the limits. GOST at n 2 saturated in the node series (node_cpu, T_sat 43 906), and there, as
  at n = 1 on both suites, the outcome is unknown before the pilot, though the generator encrypts
  more than the middle on GOST as well: about 76.7 µs per cell (22 481 + 22 498 + 8 011 + 7 744 +
  7 681 + 8 247 ns) against 15.5 µs (7 752 + 7 772 ns).
- Goodput at a constant client rate: the ceiling MaxPayload(h)/Rate by construction of the
  schedule, one cell per tick. This is a formula, not a measurement.
- Values set before the series: the equivalence margin δ 0.05, tol 0.05, the class threshold 0.9,
  noise 0.25 core, the quiet window q 1 s, the stall limit 100 ms for chain and node and 25 ms for
  latency, the heartbeat period p 10 ms and floor f 5 ms, warmup 2 s, D 10 s, F 4, 8, 16, 32, 64,
  k 1, 2, 4, 8, 16 circuits per CPU, W 8, n 1, 2, 4 CPUs, for latency 4 flows and a mean gap of
  20 ms. The size of the series comes from a pilot of five repeats on the same revision and the
  same host: resampling the ratios of the pilot with the same interval of the median at the same
  level (repeats_for_power in the summary), at least 30 repeats. The pilot ratios are divided by
  their median before resampling, so repeats_for_power is the size at no effect with the spread of
  the pilot; at a true ratio other than 1 the power is lower. A pilot claim with the reason
  unsaturated first calls for a revised ladder. The series runs on linux entirely, with the cluster
  stopped and no builds on the host; rows of other systems are marked series_eligible = false, and
  summaries of different systems are not mixed.
- Acceptance of an invocation, on the pilot and on every invocation of the series: the invocation
  completed; stall_shared_runs and stall_unpinned_runs are 0 on every line; every gap longer than
  15 s in the log of the virtual machine that overlaps the window of a run
  [window_started_at, window_ended_at] coincides with that run's exclusion (stalled, noisy or
  noise_checked = false) or with an abort whose [failure.started_at, failure.failed_at] covers it.
  The check against the log catches what the rules inside an invocation may miss: a slowdown of the
  machine with no late probe timer in the chain and node parts while the quiet windows are clean.
  An invocation that fails acceptance is dropped whole and run again; rows are not excluded one by
  one.
- The pilot runs on a quiet guest: no other containers and no builds, the cluster stopped, the
  binary in the container's own file system and not on a mount of the host
  (environment.executable); the nohz mode of the running kernel is read from /proc/timer_list
  outside the container and kept beside the report. Before the series the pilot meets the
  conditions of the instrument: the acceptance of the invocation; the kernel accounting was read and
  idle is exact; environment.heartbeat.pinned = true; no run is unchecked; foreign_trend is within
  its limit; at most one stalled run per saturation line, and stalled runs do not gather at the
  last step, while the largest heartbeat loss and the largest probe lateness of the clean runs of
  each part stay under half of the limit of the part; at most one noisy run per line, |rho| of each
  part of noise_outcome at most 0.3 and noise_sensitivity empty. The limit 0.3 is a fixed size of
  the link, not a hypothesis test: the spread of rho under independence depends on the number of
  pairs of the part, it is wider in latency, and a false failure is likelier there than in chain
  and node. A failed condition leads to a recorded revision before the series, not to tuned
  thresholds.

#### Spread of the VKO time

Status: the benchmark is implemented, the measurement is planned ([#60](https://github.com/jimichi-org/jimichi/issues/60)); there are
no numbers yet.

| Property | Value |
|---|---|
| leaf | `BenchmarkVKO/gost/scalar=<plain\|randomised>/key=<sparse\|middle\|dense>` (crypto/gost): one agreement with the point checks, without the KDF of Agree |
| forms | randomised is the VKO of the provider, with the draw of r and its secmem buffer; plain multiplies by the key itself and exists only in the test file |
| keys | three fixed keys of 254 bits whose k - 1, the number gogost goes over bit by bit, has 1, 127 and 253 bits set: the same doublings, a different number of additions |
| spread by key | in every form the ratios dense/sparse and middle/sparse of the mean time (ns/op) within one call of go test; independence of the key gives 1 |
| spread from call to call | the standard deviation of the time of one agreement within a leaf, `sd-ns/op`; in the randomised form the number of additions varies from call to call, so it is not expected to fall |
| price | the ratio randomised/plain at the same key |
| calls | 30 calls of go test, set before the pilot, under the conditions of the benchmarks of this block |
| conclusion | an estimate: the median over calls with the order-statistic interval at 0.95, no verdict. A ratio near 1 is not constant time: it says that the mean over many calls does not tell these three keys apart on this host |

```
go test -run '^$' -bench '^BenchmarkVKO$' -benchmem -cpu 1 -count 1 ./crypto/gost
lab -set bench -bench-packages crypto/gost -bench-in <directory> -rev <sha>
```

The report keeps the samples of every leaf by call (samples_ns) and the deviation in other_medians; the
ratios between keys and between forms are computed from samples_ns. The time is taken inside the process
around the agreement, not from the responses of a node over a network.

#### The price of the hybrid link

The method and the size are written before the pilot ([#271](https://github.com/jimichi-org/jimichi/issues/271)),
and there is no series yet. The suite is c25519, the link with ML-KEM-1024 against the classical one; GOST
stands beside descriptively, at none on both.

| Question | Measured by | Conclusion |
|---|---|---|
| what the KEM adds to each side of an NN, NK and KK handshake | BenchmarkHandshake, 6 pairs of leaves at keymem=all | estimate |
| what it adds to the setup of a circuit over 1, 2 and 3 nodes | the setup part, the main figure is ready p50 at h = 3 | estimate |
| whether it changes the round trip after the setup | the latency part, p50 at h = 3 | equivalence |
| whether it changes the capacity of a node after the setup | the node part, T at n = 1 at the last step | equivalence |
| what garbage costs the responder, in the envelope and inside a valid one | BenchmarkHandshakeGarbage, NK, the leaves part=envelope and part=message. NN has no leaf: its first message carries no tag, anyone can make a good one, and its price is the whole NN responder | estimate |

An estimate is the median of paired ratios and differences with a 0.95 interval, each without a
correction for the number of comparisons and without a verdict: the added work is there by construction,
and "not shown" would say nothing. Equivalence is the interval of the ratio at the level 1 - 0.05/m inside
1 ± 0.05; it is expected, because the frames after the handshake do not depend on the KEM.

The setup part (`-perf-parts setup`):

| Property | Value |
|---|---|
| chain | 1, 2 or 3 nodes in the testbed process with an address, an identity key and a roster, anonymous links refused. The links are NK from the client and KK between nodes, as in a deployed network; Execute of the other parts puts NN between its nodes |
| load | one circuit at a time: Dial, one message, the echo, Close, a pause of `-perf-setup-gap` (10 ms) |
| dial | until client.Dial returns: the keys of the circuit, TCP, NK, the write of the setup cell |
| ready | until the first echo, that is after every KK and the hop keys |
| counted | circuits begun in [O + w, O + D): by their start, so the end of the window cuts none off |
| figures of a run | p50 and p95 of ready, p50 of dial by the tail rule; p99 is not taken |
| failure | an error of Dial or no echo in 5 s: setup_failed, and the run is broken. setup_failed_extend counts the link handshakes the next node did not finish, setup_failed_local those a node could not carry through itself |
| per-source limits of a node | off, as in the whole harness: every circuit comes from one address, and the defaults (10 links and 0.2 setups a second) would refuse within the first seconds. The cost of keeping those limits is not in the measurement |
| noise and stalls | quiet windows, as for chain and node; the window of the run does not judge, since the work inside it depends on the KEM. The stall limit is that of latency |

The setup part has no ladder, so it has no saturation, no foreign_trend and no price of a cell. The link
between noise and outcome is checked on ready p50, and the list noise_sensitivity covers the KEM
comparisons as well: the median and the bounds of the ratio, the verdict and the reason. For the setup part
it also covers the median and the bounds of the difference, with the same tolerance of 5% of the difference
itself: the KEM adds time by construction, and the difference is far from zero. In the other parts it may be
near zero, where such a tolerance is not defined, and only the ratio is checked.

By the tail rule p95 needs 200 circuits in the window of 8 s, that is at most 40 ms a circuit with its pause.
GOST at h = 3 most likely has fewer: p95 is then null and is not published.

```
go test -run '^$' -bench '^Benchmark(Handshake|HandshakeGarbage|KEM)$' -benchmem -cpu 1 -count 1 ./link ./crypto/suite
lab -set bench -bench-packages link,crypto/suite -bench-in <directory> -rev <sha>
lab -set perf -perf-parts setup,latency,node -perf-keymem all -perf-cores 1 -link-kem none,mlkem1024 -claims 12 -repeats 5 -seed 4 -rev <sha>
lab -set perf -perf-parts setup,latency,node -perf-keymem all -perf-cores 1 -link-kem none,mlkem1024 -claims 12 -repeats 30 -seed 3 -rev <sha>
```

- 33 cells: three pairs of suite and KEM at 3 steps of setup, 3 of latency and 5 of node. The pilot is 166
  runs and the series 991, about 14 s a run.
- m = 12: the 10 mlock claims of the series 7435107 and two new ones; the intervals published at m = 10 are
  not recomputed. If the middle joins the block before the series, m = 18.
- The size of 30 repeats is set before the pilot and does not change by it, unlike the general rule of the
  block. Resampling five pairs is unstable: for the c25519 latency the pilot of 7435107 asked for 330
  repeats, and the series of 30 gave a verdict. The ground: the all / nolock ratios of that series, divided
  by their median, give on c25519 at n = 30 and m = 12 a power of 0.99 for the latency at three hops and
  of 1.0 for the node at n = 1. The assumption is that the KEM ratios spread no wider at the new revision.
  repeats_for_power of the pilot is printed for reference.
- "Not shown" is published as it is, with the size that would have been enough when repeats_for_power of
  the series is above 30. More repeats are a new series with a new seed.
- The pause is checked before the pilot by a short run of the setup part alone over both links with
  `-perf-setup-gap` at 10 and 20 ms (the commands are below): it is good when the median of ready p50 at three hops
  moves by at most 5% on either KEM, otherwise 20 and 40 ms are compared. The value picked does not change
  afterwards.
- Benchmarks: 30 calls, 51 leaves (36 handshakes, 12 of garbage, 3 KEM operations), the conditions of the
  series 7435107. A pair is two leaves of one call that differ in `kem=` alone (kem_ratio).
- Added to the acceptance of an invocation: no unplanned_rows; no failure, refusal or expired deadline of a
  node in the setup part; no dropped benchmark call.
- The hybrid link adds no bytes: both links send 2 x 2112 of them, so the difference is work alone.
- The breakdown is descriptive and has no verdict: the initiator adds about generate + decapsulate, the
  responder about encapsulate, and the model of a setup is the sum of both sides over every link, since the
  sides work in turn. A benchmark and the setup part run under different conditions, and the residual
  against the model is published as it is.

The check of the pause:

```
lab -set perf -perf-parts setup -perf-keymem all -link-kem none,mlkem1024 -perf-setup-gap 10ms -repeats 5 -seed 5 -rev <sha>
lab -set perf -perf-parts setup -perf-keymem all -link-kem none,mlkem1024 -perf-setup-gap 20ms -repeats 5 -seed 5 -rev <sha>
```

Not measured in block 6:

- the middle: the middle part runs only by an explicit `-perf-parts`, the series is planned;
- throughput and the increment per hop when nodes send on their own clocks (the capacity C/Period
  by construction);
- latency under a network profile is measured by the latency part alone (`-net`, section "Network profiles"); chain and node only under lan;
- the rate of setups under load, parallel setups and a setup under a network profile;
- the price of the hybrid link: the method is written, there is no series yet;
- the spread of the VKO time: the method is written, there is no series yet;
- the exit into a mailbox;
- the testbed under a cgroup quota;
- the contributions of offheap, dontdump and zero one by one;
- goodput at a constant client rate (a formula only);
- memory per circuit;
- the value of the model s̄ on the testbed;
- physical cores under a hypervisor.

#### Results of the series

Topology: echo, one process on loopback, revision 7435107.

The perf set: 2760 runs, 2749 clean, 11 noisy (out of the medians, at most two per line), 0
stalled, 0 unchecked. The acceptance conditions held: the heartbeat pinned, NO_HZ_IDLE and exact
idle, foreign_trend at most 0.0061 cores, in clean runs stall_lost_ms at most 29.94 and
probe_late_ms at most 5.02 against a 100 ms limit (latency 6.3 and 1.1 against 25 ms); the link
between noise and outcome |rho| at most 0.04 per part; noise_sensitivity is empty, so the noisy
runs change no median, bound or verdict. The Docker Desktop log, with a periodic line every 30 s,
showed no interval over 30.01 s across the series: the VM did not stop. A CPU is a guest vCPU
(virtualized, topology_known false); the numbers say nothing about physical cores.

Round-trip latency, µs, median of 30 runs [0.95 interval], level all:

| Hops | c25519 p50 | p95 | p99 | GOST p50 | p95 | p99 | GOST / c25519, p50 |
|---|---|---|---|---|---|---|---|
| 1 | 82.7 [82.4, 83.4] | 149 | 190 | 150.9 [150.1, 151.6] | 266 | 322 | 1.82 [1.80, 1.84] |
| 2 | 106.6 [105.6, 107.7] | 214 | 291 | 224.1 [223.4, 228.3] | 443 | 542 | 2.11 [2.09, 2.14] |
| 3 | 120.6 [119.5, 122.2] | 270 | 385 | 300.6 [293.8, 308.3] | 612 | 735 | 2.49 [2.43, 2.53] |

- Increment per hop, p50: c25519 23.7 [22.8, 24.9] µs from one node to two and 13.8 [12.0, 15.9]
  from two to three; GOST 73.1 [72.0, 75.4] and 73.8 [68.5, 84.6]. The first increment includes
  one more link with an observer tap (threats to validity), which may account for the first
  increment on c25519 being larger than the second.

Throughput of a three-node chain, the whole testbed process, messages per second, median [0.95
interval], level all:

| F flows | c25519 | GOST |
|---|---|---|
| 4 | 65 800 [65 486, 66 191] | 31 742 [31 312, 32 098] |
| 8 | 110 062 [109 562, 111 603] | 48 966 [48 604, 49 789] |
| 16 | 241 757 [237 033, 251 649] | 56 193 [55 443, 56 742] |
| 32 | 294 012 [291 664, 295 581] | 58 073 [57 324, 58 800] |
| 64 | 309 880 [306 835, 311 660] | 58 990 [58 412, 59 745] |

- GOST saturates: X_sat 58 990 messages per second, goodput at F = 64: 409 kB/s per client on
  average. c25519 does not saturate at F = 64 (rising, +5.4% over F = 32): the ladder stops at 64
  flows, X_sat is not set, and the comparison of the suites by capacity comes from the node part.

A node, the exit of a one-node chain on n pinned vCPUs, cells per second at step k = 16 circuits per
CPU, median; c in core-nanoseconds per cell at the saturated step:

| n | c25519 T | reason | GOST T | reason |
|---|---|---|---|---|
| 1 | 184 370, T_sat | | 21 468, T_sat | |
| 2 | 227 247 | unattributed | 43 906, T_sat | |
| 4 | 317 394 | unattributed | 73 358 | unattributed |

- c at n = 1: c25519 5 413 [5 398, 5 441] core-ns per cell, GOST 46 500 [46 260, 46 670]; the
  GOST / c25519 ratio 8.57 [8.54, 8.63]. GOST at n = 2: c 42 040 [41 850, 42 320], E_2 1.02
  [1.01, 1.03].
- T GOST / c25519 at n = 1: 0.116 [0.116, 0.117].
- unattributed: at n = 2 and n = 4 on c25519 and at n = 4 on GOST every clean run of step k = 16
  has class other: neither the node (U_node about 0.75 on c25519 at n = 2) nor the load generator
  (U_par medians 0.15-0.22) is busy up to 0.9, and class other does not tell a node held by something other
  than the processor from a generator with serial steps, so the bound is not identified; step
  k = 16 at n = 4 is already at the code limit of 64 circuits, so the ladder cannot be extended.
  These lines are recorded as a result, with no T_sat and no c.

The contribution of mlock, the ratio all / nolock, median [interval at level 1 - 0.05/10],
margin 1 ± 0.05:

| Part | Measure | c25519 | Verdict | GOST | Verdict |
|---|---|---|---|---|---|
| latency | p50 at three hops | 0.998 [0.981, 1.027] | equivalent | 1.001 [0.989, 1.043] | equivalent |
| chain | X at F = 64 | 0.995 [0.987, 1.010] | not saturated | 1.001 [0.997, 1.004] | equivalent |
| node, n = 1 | T at k = 16 | 1.003 [0.999, 1.011] | equivalent | 1.002 [0.995, 1.006] | equivalent |
| node, n = 2 | T at k = 16 | 1.002 [0.984, 1.014] | not saturated | 0.996 [0.985, 1.009] | equivalent |
| node, n = 4 | T at k = 16 | 1.003 [0.982, 1.016] | not saturated | 0.994 [0.984, 1.011] | not saturated |

- Memory locking changes neither latency nor capacity by more than ±5% in any claim with a
  verdict: no secmem buffer lies on the path of a cell (TestCellPathCreatesNoKey,
  TestEchoPathCreatesNoKey), and the series confirms it. The working AEAD state of the cell keys
  is on the Go heap, outside secmem (LIMITATIONS, "Go runtime"), so locking costs only on the
  setup path; once the AEAD state is built per call from secmem
  ([#39](https://github.com/jimichi-org/jimichi/issues/39)), the cell path has to be measured
  again. Without saturation there is no verdict and the ratio is descriptive.

Topology: none, go test benchmarks in one process, revision 7435107.

The relay and wire benchmarks: 30 complete calls, 0 dropped, 32 leaves, `-cpu 1` under taskset on
one vCPU. Median over calls; a ratio is the median of the ratios of pairs from one call [0.95
interval].

| Setup at a node, level all | c25519 | GOST | GOST / c25519 |
|---|---|---|---|
| one onion key | 73.3 µs, 6 888 B, 98 allocations | 1 607 µs, 659 kB, 10 679 allocations | 21.9 [21.7, 22.1] |
| two keys, layer under the current one | 146.3 µs | 3 184 µs | 21.6 [21.5, 21.8] |
| two keys, layer under the previous one | 146.5 µs | 3 152 µs | 21.6 [21.4, 21.9] |

- Two keys against one: c25519 1.99 [1.99, 2.01] under the current key and 1.99 [1.98, 1.99]
  under the previous one, GOST 1.97 [1.95, 1.99] and 1.96 [1.96, 1.98]: during the grace period a
  setup costs two key agreements. The model s̄ at d = 22/60 with uniform arrivals: c25519
  100.1 µs, GOST 2 179 µs per setup.
- The contribution of mlock to a setup, all / nolock, descriptive: c25519 1.022 [1.018, 1.025],
  GOST 1.004 [0.994, 1.011] with one key; with two keys c25519 1.022 [1.015, 1.024] under
  the current key and 1.022 [1.017, 1.025] under the previous one, GOST 0.997 [0.994, 1.006] and
  1.006 [0.995, 1.010].

| Layer operation | c25519, ns | GOST, ns | GOST / c25519 |
|---|---|---|---|
| Seal, client, 1 hop (revision 7435107, frame not zeroed) | 515 | 7 835 | 15.18 [15.16, 15.25] |
| Seal, 2 hops (revision 7435107, frame not zeroed) | 919 | 15 269 | 16.7 [16.6, 16.8] |
| Seal, 3 hops (revision 7435107, frame not zeroed) | 1 315 | 22 481 | 17.2 [17.1, 17.3] |
| Peel, entry | 740 | 8 011 | 10.8 [10.7, 10.9] |
| Peel, middle | 742 | 7 752 | 10.5 [10.4, 10.5] |
| OpenLast, exit (revision 7435107, with the refill) | 868 | 7 681 | 8.83 [8.81, 8.89] |
| SealReply, exit, 128-byte reply | 1 384 | 8 247 | 5.96 [5.92, 5.99] |
| Wrap, middle | 650 | 7 772 | 11.9 [11.9, 12.0] |
| Wrap, entry | 467 | 7 744 | 16.7 [16.7, 16.8] |
| OpenExit, client, 3 hops | 1 402 | 22 498 | 16.1 [16.0, 16.1] |

- Windows host load from samples every 10 s during the calls: 8% on average, one sample at 25%.
  The benchmarks have no noise threshold and no call was dropped.

### Block 7. Cell indistinguishability, adversary A2

Status: implemented, the series is planned
([#23](https://github.com/jimichi-org/jimichi/issues/23)). The set `cmd/lab -set cover` runs the
cell distinguisher (section "Traffic indistinguishability") on the client-entry link in two plans
(`-cover-plan`): modes, the default, and clock, with relays on their own clocks. The flow
distinguisher is the set `cmd/lab -set silent` (subsection "Flow distinguisher"). The series of both
plans and of the silent set are planned; there are no numbers yet.

The observer sees the moments of the frames on the client-entry link in both directions and tells a
payload cell from a cover cell by the moments of the cells of a flow and of the replies to them. The
entry of the chain sees the same moments on this link and does not see the cover flag, which sits
inside the innermost layer (ARCHITECTURE, "Cell format"), so the same distinguisher is open to it,
and a distinguishability found here holds for the entry too; what the entry can learn beyond these
features the block does not measure. This holds under lan: under a network profile (section
"Network profiles") the client's tap sees an echo of 2h traversals, the entry only 2(h-1). Under a
profile r_idx carries the round trip of its own cell, about 2h·d, and r_next, when the round trip
is longer than the gap between cells of a flow, belongs to the reply to an earlier cell and does
not read as a feature of its own cell.

| Factor | Levels |
|---|---|
| Client mode | add-1x: immediate, a cover cell every 200 ms; fixed-2x: constant rate, a slot every 100 ms. At a mean message gap of 200 ms both levels send about ten cells per second per flow, half of them payload: one bandwidth price and close group sizes. The immediate mode without cover is not a level: it has no cover cells, and the AUC is undefined. both-2x (the clock plan): fixed-2x with relays sending on their own clocks with a period of 95 ms: the ratio of the testbed (relay 190 ms, client 200 ms) and of the paced set, the relay period shorter than the client's (LIMITATIONS); the absolute values are half those of the testbed |
| Primitive suite | c25519 at three hops; GOST at two and three, the GOST setup layer holds no more |
| Client | the testbed's echo client only (LIMITATIONS) |
| Relays | add-1x and fixed-2x forward at once, without own-clock sending (the kind testbed relays send on their own clocks): r_idx is defined, and the exit answers a payload cell after handling it and a cover cell at once (LIMITATIONS). both-2x on their own clocks. The tap sits on the client-entry link, where the client writes the forward frames; the entry's clock acts forward on the entry-middle link, and backward it gives a frame on every tick of the entry |
| Plan | modes (the default): add-1x and fixed-2x, the claim at fixed-2x, the family modes, the levels in turn, network profiles as for the set; clock: fixed-2x and both-2x, the claim at both-2x, the family clock, the repeats alternate the levels, lan only: under a profile r_next, with a round trip longer than the gap between cells, does not read as a feature of its own cell, and the claim of both-2x would lose its meaning, so the set refuses with code 2 |

Labelling of cells:

- The lab wraps the provider of every client; the relays get the provider without the wrapper. The
  wrapper remembers the last cell key the client derives at circuit setup, the exit's key, and
  labels only Seal on the AEAD instance made on that key, and only with the associated data of a
  data cell at the exit's position (11 bytes: version, kind, counter, hop index). The label is the
  top bit of the length field inside the innermost layer, the cover flag. Payload and cover cells
  take one path through the wrapper.
- Labelling by length is not possible: on c25519 at three hops the plaintext of the entry's setup
  layer and of the innermost layer of a data cell have one length, 446 bytes (494 - 32 - 16 and 494
  - 3 · 16), and the first byte of the setup layer would read as a payload cell. Setup layers are
  sealed under setup keys and never reach the labelled instance; the test of the wrapper checks this
  case explicitly.
- A second instance on the exit's key, or a Seal on it with other associated data, makes the labels
  of the flow inconsistent.
- The forward frames are [setup, data cells...]: frame k + 1 carries label k. A cell is labelled
  before it is written to the link, so there are as many labels as data frames, or one more when the
  last write failed as the client closed; the extra label at the end is not used.
- In every run the labels are checked against the frames of every flow, and the number of payload
  labels against the number of messages handed to the clients minus those the schedule dropped
  (messages - dropped). A run that disagrees is marked label_mismatch and enters no training, median
  or comparison; the summary counts such runs (label_mismatch_runs), and in the summary of block 7
  clean_runs leaves them out as well.

Cell features, in seconds, in this order:

| Feature | Definition |
|---|---|
| g_prev | the gap since the previous data cell of the flow |
| g_next | the gap to the next data cell of the flow |
| dev | \|g_prev - m\|, m being the median g_prev of the cells of the flow in the window; each flow has its own median, computed without labels |
| r_next | from the cell to the first backward frame strictly after it |
| r_idx | from the cell to the k-th backward frame when it is the k-th data cell of the flow: the exit answers every data cell with one cell, the client accepts replies strictly by number, and without relays sending on their own clocks only replies travel back to the client. With relay clocks the feature is left out |

- The cells of the distinguisher are the data frames in the observation window; neighbouring frames
  and replies are taken outside the window as well. A cell lacking any feature (the first and the
  last data cell of a flow, no backward frame after it, no k-th backward frame) enters neither
  training nor test nor D and TV; the row counts them (undefined_cells). both-2x has no r_idx
  column, and the condition "no k-th backward frame" does not apply; its feature_auc.r_idx is null
  and is not among unused_features.
- By definition the features have no linear relation: dev is an absolute deviation, not g_prev minus
  a constant of the flow. r_next and r_idx are defined differently but agree when the reply to a
  cell is marked strictly after it and no other backward frame lies between them; if they agree on
  every training cell, the rule of the distinguisher leaves r_idx out, the level line in the output
  of the set prints it, and the report row carries it (unused_features).
- A reply on loopback comes some tens of microseconds after its cell, so before the runs the set
  measures the step of the host's monotonic clock and does not start at a step above 10 µs: on a
  coarser clock the reply would be marked at the reading of its cell (LIMITATIONS). Every row and
  the summary carry the step (clock_step).
- At a constant rate the schedule, not the messages, sets the moments of the cells, so chance level
  is expected for g_prev, g_next and dev. r_next and r_idx also carry the moment of the exit's
  reply, which depends on the kind of cell for relays without own-clock sending: an AUC above 0.5 at
  a constant rate can come from it rather than from the moment of sending. feature_auc shows which
  feature separates the classes.

Training, test and null levels:

- Each level first runs -train training runs (5 by default), then the -repeats runs of the series.
  The seeds of the training runs come from -seed through a stream of their own and never equal a
  repeat seed of the series: training runs share no message gaps and no client phases with the
  series. The repeat of a training row is the number of the training run, and it pairs with no row
  of the series.
- The distinguisher is trained once, on the cells of the clean training runs of the level without a
  label mismatch, together; every run of the series is a test run. A training row carries the AUC
  with that run left out of training. The pilot is the set with -repeats 0: s and the number of runs
  are set from the AUCs of its training runs before the series.
- Only the claim level of the plan claims equivalence. In the modes plan it is fixed-2x: the
  question is whether a constant rate hides the moment of sending with relays that forward at once,
  while add-1x is expected to separate. In the clock plan it is both-2x, the setting THREAT_MODEL
  claims, and fixed-2x runs beside it without a claim. A level without a claim has neither the
  quantile bounds for the corridor nor a verdict in the summary. Each invocation of the set thus
  makes one claim, and m (-claims) is the number of invocations of the series of block 7 whose
  verdict is read: c25519 at three hops and GOST at two and three in both plans give m = 6; m is set
  before the series by the claim plan, not from the pilot.
- Expected of both-2x: g_prev, g_next and dev as at fixed-2x, since the client's schedule is the
  same, while r_next is the time to the entry's backward tick and does not depend on the kind of
  cell. An AUC near 0.5 here follows from the construction of the features: a run checks the
  implementation at one point and does not prove the property. A test on the padding frames of the
  relays checks that their clocks ran, not only that the period was written.
- Order: in the modes plan the levels run in turn, as before. In the clock plan the training runs
  of both levels come first in the order of the plan, then repeat r runs the levels in an order
  drawn from a seed stream of its own (the base seed, stream 32, the repeat number): host drift over
  the time of a level does not enter the difference of a pair. The seeds are unchanged, so fixed-2x
  and both-2x of one repeat share the client's schedule and the message gaps.
- D and TV are taken on g_prev of payload cells against cover cells: g_prev does not depend on
  training, so a level without a direction has them as well. The null level: a circular shift of the
  labels of each flow by a number uniform from 1 to n - 1 (n cells of the flow), from a seed stream
  of the run, one draw per run; a flow of one cell is not shifted. Beside it, for comparison, a
  permutation of the labels of all cells of the run (ks_permuted, tv_permuted).

| Where | What |
|---|---|
| run row, cells-cover-*.json | role (training or claim); configuration (relay_period 95ms at both-2x), seeds, revision, loadavg and the load mark (started_at, ended_at, load_*) as in block 1, and the clock step (clock_step); messages, dropped, cells, bandwidth_multiplier, payload_labels, label_mismatch; payload_cells, cover_cells, undefined_cells; lda_auc with the BCa interval over flows, feature_auc for every feature, unused_features, degenerate (missing_class for a run lacking one class, training_missing_class, training_no_feature, training_equal_means for a run without a training direction); ci_degenerate: the lower and upper BCa bounds coincide (lda_auc_ci_low == lda_auc_ci_high), which happens when every resample gave one AUC or both quantiles fell in one group of equal values; the flag is descriptive and excludes nothing; ks_distance, ks_null, ks_permuted, tv, tv_null, tv_permuted; circuit closures and node limits as in block 1. The BCa interval is descriptive: its coverage on null runs is not checked and no conclusion rests on it; the conclusions rest on the distribution of the per-run AUC and on the corridor |
| summary, summary-cover-*.json | for the set the clock step, s and m, and in the clock plan plan: "clock" (the modes plan has no such field); for each level: whether it claims equivalence (equivalence_claim); training runs, run and used, the reason for no direction and the features left out; runs, broken_runs, limited_runs, label_mismatch_runs, clean_runs, degenerate_runs, ci_degenerate_runs (clean series runs with ci_degenerate); medians over the clean runs of the series: lda_auc, ks_distance, ks_null, tv and tv_null with the interval by order statistics at level 0.95, the AUC minimum and maximum, medians of the per-feature AUCs; the number of runs behind the AUC median and the D and TV medians (lda_auc_runs, ks_runs), the per-feature AUC medians (feature_auc_runs, per feature) and the bandwidth multiplier median (bandwidth_multiplier_runs): a degenerate run gives no AUC, a run without one of the classes no D or TV either; ks_runs covers ks_null, tv and tv_null as well, which are defined on the same runs; the corridor and the precision at the base rate rest on the lda_auc_runs runs, and the printed summary marks a median of one run, the unflagged one too when the level has flagged runs, and the number of runs with ci_degenerate; at the claim level of the plan (fixed-2x in modes, both-2x in clock) the lower bound of the s-quantile and the upper bound of the (1 - s)-quantile of the per-run AUC of the series at level 1 - 0.05/m (auc_corridor_low, auc_corridor_high) at s (-corridor, 0.2 by default) and m (-claims, 1 by default), and the verdict whether they lie in the corridor [0.45, 0.55] (section "Comparisons"); the precision at the base rate with the TPR and the number of cover cells; the median bandwidth multiplier; for the load mark load_flagged_runs, load_unchecked_runs and load_native_runs over the clean series runs, training_runs_flagged, unflagged (the level without the marked series runs and with the same training runs: the AUC median with its 95% interval and the corridor verdict; the tests and Holm are not computed again) and load_note; the load object of the summary (section "Host load") |
| comparisons in the summary | the family against the null level: Wilcoxon of D against D_0 and of TV against TV_0 at each level; the family of modes (the modes plan): Wilcoxon by repeat number of AUC, D - D_0 and TV - TV_0 of the two levels; the family clock (the clock plan): Wilcoxon by repeat number of lda_auc and feature_auc_r_next of fixed-2x against both-2x, without D and TV: they are taken on g_prev, which the same schedule sets at the client's tap on both levels; a pair is the first and the second level of the plan when both are in the rows; Holm within each family over the comparisons that are neither degenerate nor undefined, with the numbers of pairs and of dropped pairs |

#### Flow distinguisher

Status: implemented, the series is planned
([#23](https://github.com/jimichi-org/jimichi/issues/23)). The set `cmd/lab -set silent` measures
the flow distinguisher (section "Traffic indistinguishability"): whether the forward gaps on the
client-entry link of flows the harness hands no message differ from the gaps of talking flows.

| Parameter | Value |
|---|---|
| Levels | add-1x (a cover cell every 200 ms): the positive control, a silent flow sends cover alone; fixed-2x (a slot every 100 ms). No cell labels |
| Silent | `-silent` flows (2 by default, 1 to F - 1) of `-flows` (10 by default), drawn at random from a seed stream of the run; more than 10 000 partitions C(F, k) are refused with code 2, since the permutation p lists them all; the null split from another stream |
| No level with relay clocks | the client sets the forward gaps at the client's tap: the entry's clock acts on the entry-middle link, so a third level would only lengthen the series |
| No immediate mode without cover | a silent flow sends nothing, and D is undefined |
| No network profile | a profile shifts only what lies behind the client's tap; the set takes no `-net` |
| Flags | `-silent`, `-flows`, `-hops`, `-suite`, `-duration`, `-send`, `-repeats`, `-seed`, `-rev`, `-out` and the load flags; `-train`, `-corridor`, `-claims` and `-cover-plan` are refused with code 2, as is `-silent` with another set |
| Clock | a step of the monotonic clock above 10 µs is refused, as for cover |
| Order | the levels in turn, repeat r with the repeat seed; every comparison is within a run (D against D_0) |
| Clean run | no circuit closed and no node limit acted |

- Comparisons, the family null: at each level Wilcoxon of D against D_0 and of TV against TV_0 over
  the clean runs, Holm over the non-degenerate ones (up to four comparisons). No equivalence is
  claimed: no margin for D - D_0 is set.
- Descriptively: the medians of D, D_0, TV and TV_0 with an interval at level 0.95; the median
  permutation p; hits, the number of clean runs with p at most α_r = floor(0.05 C)/C (2/45 at
  C = 45), with a Wilson interval at level 0.95; with floor(0.05 C) = 0 perm_alpha, hits and the
  interval are null. The printout marks a median of one run and an interval degenerate from equal
  values (degenerate).
- Number of runs: the first Holm threshold is 0.05/4 = 0.0125, the smallest exact Wilcoxon p is
  2/2^n', so at least 8 nonzero pairs are needed (2/256 at most 0.0125, below 2/128); the target is
  30 clean runs per level.
- The load mark and outcome as for cover, outcome by ks_distance.

| Where | What |
|---|---|
| run row, flows-silent-*.json | traffic, repeat, seeds, suite, link_kem, mode, rate, cover_every, relay_period, send_mean_gap, payload_bytes, duration, flows, hops, silent, silent_flows, null_flows, partitions (C(F, k)), revision and environment, clock_step, order_index; messages, dropped, cells, gaps_silent, gaps_talking; ks_distance, ks_null, ks_perm_p, tv, tv_null, tv_perm_p, degenerate; the signs of closed circuits and node limits and the load mark, as for cover |
| summary, summary-silent-*.json | suite, link_kem, hops, flows, silent, partitions, perm_alpha, clock_step; for each level runs, broken_runs, limited_runs, clean_runs, degenerate_runs, ks_runs, the medians with intervals, the fields of the permutation p and the load mark; the tests of the family null; the load object |

## Statistics

- Target for the full series ([#23](https://github.com/jimichi-org/jimichi/issues/23)): at least 30
  clean repetitions per point (runs with no closed circuit and no node limit acting, clean_runs
  in the report). The series published so far is preliminary and has fewer runs per point. The
  observation window opens when the flows start sending, so circuit setup falls outside it; no
  further warm-up is discarded.
- Series run with the kind cluster stopped and no build on the host: concurrent load disturbs
  timing and lowers the AUC of individual runs. Tables report the median. The load of the guest and
  of the host is marked for every run (section "Host load"). Series in the lab image
  run through `scripts/sweep.sh` with `--ulimit memlock=-1`: the conversation set needs memlock
  for the keys of every client and relay of a run, and echo runs that passed under a locking
  policy never exhausted the limit. Every table of recorded results names the topology and the
  revision of its own series.
- Conversation topology (block 1): the unit of observation is a clean run, the BCa interval within
  a run over the K groups is descriptive. The corridor bounds the share of runs that distinguish,
  not the centre, so the claim goes by quantiles of the run AUCs, not by the median. m is set
  before the series: 3 claims x bins x primitive suites (12 on two suites and two bins); when the
  suites run as separate invocations, `-claims` is passed explicitly to each. The lower bound of
  the median exists when 0.5^n <= 0.025/m, that is n >= 6 at m = 1 and n >= 9 at m = 12; the bound
  of the s-quantile at s = 0.2 exists from n >= 25 (m = 6) and n >= 28 (m = 12). The model of the
  control without tick noise: the leak of A is rare events with a share bin/SendEvery per bin, each
  adds +1 to S over the span of the true pair, so r of the true pair is about 1/sqrt(L + 1), of a
  false one about 0 with a standard deviation about 1/sqrt(n), a separation of about
  sqrt(n/(L + 1)); tick-lag noise adds variance to both, and the pilot checks the median AUC of the
  control against this model. A guide to the size: the standard deviation of the AUC of a run with
  K true and K(K-1) false pairs and independent continuous scores is
  sqrt((K + K(K-1) + 1)/(12 K K(K-1))) (Hanley and McNeil), about 0.131 at K = 6 and 0.0519 at
  K = 32; ties and shared traces change the spread either way, so it is no lower bound. At infinite
  n the s-quantile at s = 0.2 lies in the corridor only if this deviation is at most 0.05/z_0.8,
  about 0.0594; the spread in effect comes from the pilot. The pilot is not part of the series:
  `-repeats 9` on every primitive suite and `-claims 12`; the bins, K and n are chosen from the
  descriptive fields of the control and the spread of the claim AUCs and recorded before the
  series. Degenerate and unready runs stay out of the medians and claims, and their share is
  reported.
- Within a run the AUC carries a 95 percent confidence interval: BCa bootstrap over flows, 10000
  resamples. Across repeats the summary gives the median, the minimum and the maximum; the summary
  of block 7 adds the interval by order statistics at level 0.95 to its medians of the AUC, D, TV
  and the null levels of D and TV (section "Comparisons"), the summaries of block 1 will add it with
  the full series ([#23](https://github.com/jimichi-org/jimichi/issues/23)).
- Configurations and attacks are compared under one convention, section "Comparisons" below.
- The baseline of block 1, the lag attack and the two tick attacks have no training step. The learned
  correlator is trained on the fit runs, selected on the choose runs and scored on the test runs; the
  parts share no run seed. The cell distinguisher (section "Traffic
  indistinguishability") is trained on separate training runs of the same configuration, run before
  the series with seeds from a stream of their own and not part of it, and evaluated on every run of
  the series. The calibration of the degree of anonymity by posterior is trained on the other clean
  runs of the same configuration and evaluated on the held-out run; the training never holds a run
  with the same repeat seed as the held-out one (such runs share the message gaps, section
  "Comparisons").
- A relay closes a circuit when a counter breaks the order (a copy, a gap, a step back, a jump, or
  at the exit a first forward counter other than the one in its setup layer), a cell finds no room
  in a queue in either direction, a backward cell of another kind or one it cannot wrap arrives, a
  frame on a link of the circuit does not open, the exit cannot seal a reply for any reason other
  than its length (a reply too long for a cell goes back as cover under the same number), or a cell
  cannot be written to the next node or back towards the client. A write on a link the node closed
  itself while closing a circuit is not counted again, nor is a write on a link the neighbour
  closed, even when that write is the first to meet the end. A client closes its circuit on a reply
  with a bad header, a reply that does not open, a reply out of turn, a reply beyond the number of
  cells it wrote, or a frame on the link from the entry that does not open. Anyone on the wire
  between the client and the entry can produce such a frame, so a refused frame does not implicate
  the entry. The flow then stops before the run ends and its traces are shorter. A flow whose
  circuit ended hands no more messages to its client, so messages, drop_rate and unanswered of a
  broken run count only up to its closure.
- A report row carries relay_broken_circuits (the sum of the closures each relay noticed: a relay
  counts a circuit at most once, but one circuit can be counted by several relays), broken_flows
  (clients that refused a reply or a link frame) and, per flow, flow_closed and flow_closed_after:
  whether the circuit closed before the run was read, as the client saw it and whatever the cause,
  and how long after the flows started ("" for one that stayed open). Of the client fields, a
  circuit ended by a relay or by the far side shows in flow_closed and not in broken_flows.
- A row also carries relay_timed_out (handshake, setup and write deadlines that ran out),
  relay_expired (circuits closed for idleness or age) and relay_refused (connections and setups
  the relays turned away, links closed for opening no circuit and frames that waited for the rate
  of their link), summed over the relays. A run is limited when any of them is non-zero:
  what was lost or delayed in it is due to a node limit and not to the configuration under test. A
  frame that waited is not lost, it shifts the latency and the timing of the cells. A write deadline
  that ran out closes its circuit, so it shows in relay_timed_out and in relay_broken_circuits.
- relay_refused adds up events of different kinds (connections, setups, links, frames), so it is read
  only as zero or non-zero. Reports made before the frame limits do not count its last two kinds:
  those limits did not exist.
- The `lab/nodeview` report has no field for links closed for opening no circuit nor for frames that
  waited for the rate of their link: the set of relay counters it carries is fixed. A run in which a
  relay counted either fails with capture_limit instead.
- A run is broken when any of the closure fields is non-zero. In the summary, runs counts every
  run, broken_runs the broken ones, limited_runs the limited ones (a run can be both) and
  clean_runs those that are neither; medians, ranges and ci_degenerate_runs rest on the clean
  runs. With none left those fields are null, and the latency median is null as well when the
  clean runs have no latency sample. A line resting on a single clean run gives that run's
  values, not a median, and the printed summary marks it.
- Under a network profile (section "Network profiles") the key of a summary line is (net_netns,
  net_profile, traffic, bin); a run with net_mismatch is not clean and counts in net_mismatch_runs,
  and net_setup_failed counts as broken and in net_setup_failed_runs. The code takes medians as
  before, at any clean_runs ≥ 1. The table of profiles follows a reporting rule: a line with fewer
  than 3 clean runs of 5 gives no median claim in the README; under wan100 both-35ms and
  both-70ms may stay so, as a link stalled by a loss builds a tail in the queue of the relay
  pacer. The rule applies by the field clean_runs, and the checklist of the numbers holds it too.
- relay_dropped_cells counts cells the relays dropped: cells whose layer did not open, cells with an
  unparseable header, cells for an unknown circuit, control cells of a failed or refused setup (a
  layer that does not open, a copy of a setup seen before, a full tag cache, an identifier in use, a
  link that already carries a circuit, an unreachable next node), replies too long for a cell (a
  cover reply goes back under the same number), cells still waiting in the queue of a circuit that
  closed and, when a node forwards at once, cells towards the next node and replies of the exit
  whose write met a link that node or its neighbour had closed. With -delay such a cell of a delay
  stage is counted here in both directions (without the measure the middle and the entry do not
  count such a backward cell). Cells that reach a delay stage or a clock queue already stopped by a
  failed handoff or send are counted here too, those of a clock queue with or without -delay. A
  write that fails for any other reason closes the circuit and is counted in relay_broken_circuits,
  not here.
- relay_delay is the mean of the node delay ("0s" without the measure), relay_delayed_cells the
  cells the delay stages of the relays passed on, relay_delay_held_cells those of them that waited
  for the cell ahead. At h = 3 every echo makes five delayed cells: relay_delayed_cells = 5 × echoes
  plus the cells under way when the counters are read, less at most one cell per stage not yet
  counted. auc_node_offset is the AUC with the exit windows shifted further by
  (h - 1)(RelayPeriod/2 + RelayDelay), on rows with node measures, null otherwise; the summary
  carries its median auc_node_offset_median, in the unflagged part too. Older reports lack these
  fields: read them as "0s", 0 and null.
- auc_lag, top1_lag, auc_tick and auc_tick_lag are the AUC and the top-1 accuracy of the three attacks
  on frame times (block 1, the table below). They read the frames of the forward direction in
  [0, Duration) from the opening of the window, without a shift by the delay of the network or the
  nodes, and do not depend on -bins: all rows of one run carry the same values. auc_tick and
  auc_tick_lag are null without a node clock (RelayPeriod = 0), all four for a run whose flows were not
  set up, and each when not one pair has a score: a 0.5 would read as a measured chance.
  lag_undefined_pairs, tick_undefined_pairs and tick_lag_undefined_pairs count the pairs without a score
  out of F², null when the attack did not run. The medians over the clean runs that have a value are
  auc_lag_median, auc_tick_median and auc_tick_lag_median, and auc_lag_runs, auc_tick_runs and
  auc_tick_lag_runs count these runs: fewer than clean_runs means a median over a part of them. All six
  are in the unflagged part too. Under the wan profiles the fields are descriptive: the random spread of
  the path spreads the lags. Older reports lack these fields: read them as null.

| Field | Score of a pair | Undefined |
|---|---|---|
| auc_lag, top1_lag | 1/(1 + L), L the median in seconds of the time from an entry frame to the first exit frame not before it; an entry frame without such an exit is skipped | not a single lag |
| auc_tick | Pearson correlation over the exit frames x_k: the number of entry frames in [x_k - (h - 1)P, x_k) and the lateness, P the median gap of the exit, the lateness being x_k - kP minus the median of the same over the frames k - 7 to k + 7, in units of 100 us, cut to ±5 | fewer than 16 exit frames, or one of the series constant |
| auc_tick_lag | the largest over j = 1..8 of the Pearson correlations of the number of entry frames in [x_k - jP, x_k - (j - 1)P) and x_k - x_(k-1) - P, cut to ±2 ms, 0 for the first frame | the same; a j with a constant number of frames does not enter the maximum |

  An undefined pair ranks below every defined one, rounding to 1e-9, as in the baseline attack.

  auc_tick_lag loses most of its power when ticks are missing: the gap over a missed tick is cut to 2 ms,
  far above the lateness the attack looks for, and rules the correlation. On such runs an auc_tick_lag
  near 0.5 is weak evidence, and the planned series gives the share of exit gaps above 1.5 periods
  beside it. auc_tick takes the lateness against the neighbouring ticks and suffers less.

### Comparisons

One convention for the full series of block 1
([#23](https://github.com/jimichi-org/jimichi/issues/23)), blocks 2
([#116](https://github.com/jimichi-org/jimichi/issues/116)), 3
([#117](https://github.com/jimichi-org/jimichi/issues/117)), 6 and 7. The procedures are implemented
once in lab/metrics (stats.go) and checked by tests with hand-computed answers; the summary of block
7 calls them (Wilcoxon, Holm, the quantile interval, equivalence), the summary of block 6 the
quantile interval and equivalence, the summaries of the other blocks will call them with their
series.

Procedures:

- Equal values: a and b count as equal when |a - b| is at most 1e-9 max(|a|, |b|), because the
  same number reached by different arithmetic differs in the last bits. The rule holds for ties
  and zero differences in the Mann-Whitney and Wilcoxon tests, the effect sizes, the
  Kolmogorov-Smirnov distance and the bins of the total variation, and for constant features and
  equal class means in the cell distinguisher. The scores of the linking attack (ROC AUC, top-1
  accuracy, the places of the true entry, the calibration) are compared exactly: they are rounded
  to 1e-9 when computed. The scores of the cell distinguisher are compared exactly too, without
  rounding: equal feature rows give bit-equal scores. The rule is not transitive, so a group of
  equal values starts at its smallest value and takes every value within 1e-9 of it. Values with
  a large offset (absolute timestamps, counters) are not passed to the procedures: by this rule
  1e10 + 5 and 1e10 are equal. The intervals and the equivalence verdict compare values exactly.
- Mann-Whitney U test, two independent samples: x of n values and y of m. U is the number of
  pairs where the x value is larger than the y value, plus half the pairs with equal values, over
  all nm pairs; U/(nm) reads as an AUC. The two-sided p is the share of splits of the pooled
  sample into groups of n and m values whose |U - nm/2| is at least the observed one; equal values
  get the midrank. While min(n, m)(n+m) is at most 5000 (which includes up to 50 values in each
  group), p is exact: the distribution of U over all C(n+m, n) splits is obtained by counting rank
  sums. Above the bound, the normal approximation with tie and continuity corrections:
  z = max(|U - nm/2| - 0.5, 0) / sqrt(nm/12 (n+m+1 - S / ((n+m)(n+m-1)))), where S is the sum of
  t^3 - t over groups of t equal values, and p = 2(1 - F(z)), F the standard normal distribution
  function. With large tie groups the approximation gives too small a p (seven values of 0 and 1
  in each group: 0.045 against the exact 0.103), and a growing sample does not cure it when the
  ties form rare minority values. So conclusions rest only on the exact p: if a series goes past
  the bound, the bound is raised before the analysis (the counting grows as the square of
  min(n, m)(n+m)).
- Wilcoxon signed-rank test, pairs (x_i, y_i). Pairs with equal x_i and y_i are dropped, leaving
  n' differences d_i = x_i - y_i; their absolute values are ranked with midranks, and W is the
  rank sum of the positive differences. The two-sided p is the share of the 2^n' sign assignments
  whose |W - n'(n'+1)/4| is at least the observed one: exact, by counting rank sums, when n' is at
  most 100, otherwise
  z = max(|W - n'(n'+1)/4| - 0.5, 0) / sqrt(n'(n'+1)(2n'+1)/24 - S/48), with S the same sum over
  groups of equal absolute values, and p = 2(1 - F(z)).
- McNemar's test, two yes-or-no answers on the same blocks. b pairs say yes in the first condition
  only, c in the second only, n' = b + c; pairs that agree do not enter p. The two-sided exact
  p = min(1, 2 (C(n', 0) + ... + C(n', min(b, c))) / 2^n'), the effect size is the difference of shares
  (b - c)/n over all n pairs. Example: b = 8 and c = 1 give 2 x (1 + 9)/512 = 0.0390625. At n' = 0 p is
  1, and the comparison stays in the family, whose size is set beforehand.
- Effect size, from -1 to 1. For Mann-Whitney it is Cliff's delta: (pairs with x > y minus pairs
  with x < y) / (nm), that is 2U/(nm) - 1. For Wilcoxon the matched-pairs rank-biserial
  correlation (Kerby, 2014): (W - W') / (W + W'), where W' is the rank sum of the negative
  differences; its sign is always on the side W departs to, and for independent samples the same
  measure is Cliff's delta. Cliff's delta on paired data would describe the overlap of two
  distributions and could point the opposite way to the test. Magnitude for both measures by the
  thresholds of Romano et al. (2006): an absolute value below 0.147 is negligible, below 0.33
  small, below 0.474 medium, otherwise large.
- Holm's correction for a family of k comparisons: the p-values are sorted ascending,
  p(1) <= ... <= p(k); the adjusted p(j) is the largest (k - i + 1) p(i) over i <= j, capped at 1.
  A hypothesis is rejected when its adjusted p is at most 0.05.
- Interval of a share: x of n draws, p = x/n, z the standard normal quantile of level 1 - alpha/2
  for an interval of level 1 - alpha. The Wilson interval:
  (p + z^2/(2n) -+ z sqrt(p(1-p)/n + z^2/(4n^2))) / (1 + z^2/n); at x = 0 the lower bound is 0,
  at x = n the upper bound 1. Unlike p -+ z sqrt(p(1-p)/n) it does not shrink to a point at
  x = 0 and x = n and stays inside [0, 1] (Brown, Cai, DasGupta, 2001). Example: 600 of 1000 at
  level 0.95 give [0.5693, 0.6299].
- Interval of a mean: x̄ -+ z s/sqrt(n), s the sample standard deviation with divisor n - 1;
  when all values are equal the interval is that value. The quantile is normal, not Student's: at
  the block 3 sizes (533 chains and more) t is wider by under half a percent (0.45 percent at
  n = 533 and 0.24 percent at n = 1000 at the level for 14 claims); it does not suit the 30 runs
  of a point, where t is wider by 8.8 percent at the same level and 4.4 percent at level 0.95.
- Interval of a quantile by order statistics, with no assumption on the distribution:
  n independent values of one distribution, x_(1) <= ... <= x_(n), K ~ Binom(n, q), interval
  level 1 - alpha. The lower bound is x_(l) with the largest l such that P(K <= l - 1) <= alpha/2,
  the upper bound x_(u) with the smallest u such that P(K >= u) <= alpha/2; the coverage
  1 - P(K <= l - 1) - P(K >= u) is at least 1 - alpha, with ties as well. When no such index
  exists the bound is undefined: with five runs there is no 0.95 interval for the median
  (P(K = 0) = 1/32). The point is the quantile with linear interpolation, the usual median for the
  median. Example: 20 runs, the median, level 0.95: x_(6) and x_(15), coverage
  1 - 2·21700/2^20, about 0.9586. The bounds of two quantiles bound the share of runs: the lower
  bound of the s-quantile and the upper bound of the (1 - s)-quantile, both at level 1 - alpha,
  hold together with probability at least 1 - alpha, and when both lie inside the corridor, the
  share of runs below it and the share above are at most s each. At level 0.95 and s = 0.2 these
  are x_(1) and x_(n) from 17 to 25 runs (0.8^17 about 0.0225, 0.8^16 about 0.0281) and x_(2) and
  x_(n - 1) from 26 to 33; for s = 0.1 neither bound exists below 36 runs (0.9^n > 0.025).
- Equivalence verdict: "equivalent" when the interval lies entirely inside the model value plus or
  minus the margin (edges included), "not shown" otherwise; an undefined interval and an infinite
  margin give no verdict. "Not shown" does not mean the value differs from the model.
- Size for an equivalence claim: with the model's standard deviation sigma of one observation,
  margin delta, m claims and power pi,
  n = max(30, ceil((sigma (z_{1-0.025/m} + z_{(1+pi)/2}) / delta)^2)); below 30 the normal
  approximation does not hold. A claim passes when the deviation of the estimate from the model
  is at most delta - z_{1-0.025/m} SE, which for an exact model and a normal estimate happens with
  probability 2F(delta/SE - z_{1-0.025/m}) - 1. This is a normal approximation: for a share near
  0 or 1 the exact power of the Wilson interval is a few points lower (0.74 instead of 0.8 for a
  share of 0.1 at 634 chains). Example: sigma = 0.5, delta = 0.05, m = 1, pi = 0.8 give 1051.

Rules:

- Tests are two-sided at 0.05 per family after Holm's correction. A family is the set of
  comparisons that answer one question of a block, for example every level of one factor against
  the baseline configuration.
- Per-run metrics (AUC and the like) are bounded, not normally distributed and often sit at the
  edge: a run's AUC is often exactly 1. So the tests are rank tests with no assumption on the
  distribution, and p is exact: if a series goes past the bound of either test, that bound is
  raised before the analysis.
- Runs are paired when they share random streams. cmd/lab derives the seed of repeat r from -seed
  and r alone (the training runs of block 7 take their seeds from a stream of their own and pair
  with nothing), so runs with the same -seed and repeat number, from one set or from separate
  invocations, share the stream of message gaps and the stream of client phases. A phase is the
  remainder of a shared random number divided by the schedule of the level, so levels with the same
  schedule get the same phases, levels with different schedules share them for only part of the
  flows, and a level without a schedule has no phases; relay clock phases and node delay draws are
  each run's own. Such runs are compared as pairs by repeat number, by Wilcoxon's test, over the
  pairs where both runs are clean; the number of dropped pairs is reported alongside, since a pair
  stays only when both levels survived. A pair shares random numbers, not time: the levels of a set
  run one after another, and a pair does not cancel drift in host load. Two quantities of one run
  are compared as pairs in the same way, for example two attacks on the same links. Runs with
  different -seed values are independent and are compared by Mann-Whitney's test. Block 2 instead
  retains failed and closed attempts in its binary endpoint, pairs conditions by repeat block and
  calibrates its within-run detector by exhaustive code randomization, as specified in that block.
- A p-value is reported only together with the effect size, and a significant but negligible
  difference is called negligible.
- A Holm family holds only comparisons where rejecting the null hypothesis is the result. A
  comparison whose outcome is exact by construction (for Mann-Whitney the same value in every run
  of both groups, for Wilcoxon equal values in every pair; the procedure marks it as degenerate)
  and an undefined comparison (an empty group) are not tested and do not enter the family.
  Block 2 is the explicit exception: its fixed ten-position family retains degenerate p=1 and
  unavailable positions as 1 during adjustment, restoring unavailable outputs to null.
- Agreement with a model and equality with guessing are not inferred from a non-significant p: with
  few runs a non-significant p shows nothing, and Holm's correction would only make such a claim
  easier. A proportion inside +-2 SE of the model is the same non-rejection, so the deviation in SE
  is reported as a consistency check, not as agreement. Agreement is claimed as equivalence: before
  the series the block sets a margin and claims agreement only when the 95 percent interval for the
  measured quantity lies entirely inside the model value plus or minus the margin; with m such
  claims in a block the intervals are taken at level 1 - 0.05/m. For AUC the default margin is 0.05,
  the corridor [0.45, 0.55]. Under exact guessing the quantity a block compares with the corridor
  must lie well inside it: the folded per-run AUC max(AUC, 1 - AUC) is pushed upward by noise and
  with few flows can lie above 0.55 at any number of runs. It must also bound the share of runs that
  separate, not only the centre: a mix of runs at AUC 0.2 and 0.8, and 22 runs at AUC 0.5 next to 8
  at 0.8, both have a median of 0.5 but are not guessing. The block sets the quantity, its interval,
  the margin and the number of runs, given the step of the quantity itself, before the series; the
  share of runs that separate is bounded by the intervals of quantiles (procedures above); the
  summary of block 7 gives these quantile bounds at the s and m set by its flags and the verdict for
  the claim level of the plan; in the summaries of the other blocks they are planned with the series
  ([#23](https://github.com/jimichi-org/jimichi/issues/23)).
- The degrees of anonymity and the effective set size are reported descriptively: no difference
  or equality is claimed for them until an interval for them is defined. The degree by rank is
  taken over all runs of a configuration together and has no interval over runs, and the values
  of the degree by posterior over held-out runs depend on each other through shared training.
- In block 3 the intervals are those above: Wilson for shares, normal for the mean R, the margin
  set before the series (0.05 by default), size by the rule for equivalence at power 0.8 (block 3,
  "Agreement with the model in block 3"). m is the number of equivalence claims of the block; in
  block 3 the letter k is taken by the number of rogue nodes. Equivalence claims do not enter a
  Holm family: their multiplicity is in the level 1 - 0.05/m. Goodness-of-fit tests (chi-square,
  exact binomial) do not show agreement and are not used in block 3: a deviation from the model
  shows in the deviation in SE, and the view of each chain is checked against its route
  directly.
- The smallest exact p that can be reached is 2/2^n' for Wilcoxon and 2/C(n+m, n) for
  Mann-Whitney with equal groups or without ties; with unequal groups and ties the null
  distribution can be asymmetric and the floor drops to 1/C(n+m, n). With five runs per group
  that is 2/252, about 0.0079, so in a family of more than six comparisons no difference passes
  Holm's first threshold 0.05/k. With five pairs it is 2/32 = 0.0625, so a paired comparison is
  not significant even alone; zero differences lower n' and raise the floor. A pilot of five runs
  per point therefore serves only to size the series, and conclusions rest on the series.
- Series size, planned ([#23](https://github.com/jimichi-org/jimichi/issues/23)): before a series,
  a pilot of five runs per point on the same code revision. Power is computed by resampling the
  pilot runs with one group shifted by 0.05 AUC away from the nearer end of [0, 1], by the same
  exact test the series will use, at
  Holm's first threshold, and for paired comparisons on the number of nonzero differences. The
  size is the smallest number of runs with power 0.8; a series point takes the larger of 30 and
  that size, and pilot runs do not enter the series.

| Block | Unit of observation | What is compared | Procedure | Why |
|---|---|---|---|---|
| 1, conversation topology, series planned ([#23](https://github.com/jimichi-org/jimichi/issues/23)) | clean run | the AUC of a claim (cover, nocover, nocover-fetch-2x) at every bin against the corridor [0.45, 0.55]; the AUC of the leak control against 0.55; leak-x against x descriptively; the fetch schedule is compared as a claim at its own level, not by a rejection against a baseline | equivalence by the bounds of the s- and (1 - s)-quantiles at level 1 - 0.05/m; detects of the control by the lower bound of the median at the same level; Wilcoxon by repeat number, rank-biserial correlation, Holm over the nondegenerate ones | there is no baseline without the constant tick, so the contribution of a measure is claimed by equivalence at its level, and a claim stands only with a control that sees the leak at the same bin |
| 1, full series of the echo topology ([#23](https://github.com/jimichi-org/jimichi/issues/23)) | clean run | attack AUC at each level of a factor against the baseline configuration of the same set | Wilcoxon by repeat number with the rank-biserial correlation, Holm over the levels of one factor; between sets with different seeds Mann-Whitney with Cliff's delta | repeat r of every level of a set is derived from one seed, so these are pairs |
| 1, learned correlator, series planned ([#67](https://github.com/jimichi-org/jimichi/issues/67)) | clean run | the AUC of the network and of the five attacks without training at relay-70ms and both-70ms against 0.5 and the corridor [0.45, 0.55] | interval of the median at 1 - 0.05/12, quantile bounds at 1 - 0.05/2; the network against each simple attack by Wilcoxon, the largest p of a level, Holm over the two levels | an attack that fails its control claims nothing; a corridor needs K5 of its own level |
| 2 | repeat block, all executed attempts retained | correct declaration with responsive survival per executed planned attempt; each positive relay period against zero within each client mode | matched Wilcoxon, fixed ten-comparison Holm family; degenerate p=1, unavailable null; only complete forty-block series inferential | exhaustive balanced-code global no-mark test within each run; contemporaneous decoys and separate sham arm; no resistance-threshold or equivalence claim |
| 2, events set, series planned ([#43](https://github.com/jimichi-org/jimichi/issues/43), [#66](https://github.com/jimichi-org/jimichi/issues/66)) | run; a pair is the cut and the sham of one block | the target named by the closings of the other end, each of the two cuts against sham | exact McNemar, a Holm family of two; 40 blocks; a verdict only in the registered configuration and when the controls hold; the lower Wilson bound at level 0.975 also above a guess, 1/6 | shares with a 95% Wilson interval; no equivalence claimed |
| 3 ([#117](https://github.com/jimichi-org/jimichi/issues/117)) | planned initial echo chain and -peer side process (its first chain), retaining refusals and unavailable outcomes, for shares and the mean R; clean run for AUC, the request feature and the mean R with circuits set up at once | shares of chains and the mean share of the route recovered against the model; residual linking AUC from the vantage point of the rogue nodes against the A1 AUC on the same runs; scenarios of the block against each other | shares: Wilson interval, mean R: normal interval; agreement by equivalence with a margin set before the series at level 1 - 0.05/m, for the mean R only where linking is exact by construction; deviation in SE of the model as a consistency check; AUC: Wilcoxon for a claimed difference, "not lower" only as non-inferiority by an interval of the paired differences with a margin set before the series; Holm over non-degenerate comparisons | the model proportion is known exactly, so the question is agreement, not rejection; both attacks watch the same links of one run |
| 5, series recorded at 28e5ca4 ([#214](https://github.com/jimichi-org/jimichi/issues/214)) | container of the sample, M of each class | the AUC of every feature of variants A2 and A1 against 0.5 | BCa interval over containers, 10000 resamples, at level 1 - 0.05/3; a variant distinguishes when any interval excludes 0.5, in either direction; only when K1 and K2 pass | three features give one verdict; an AUC near 0.5 refutes only these features, and indistinguishability rests on the reasoning of CRYPTO ("Container") |
| 6, series recorded at 7435107 | clean run of `-set perf`; a repeat is a block with its cells in random order; a pair is the two levels of one repeat (sharing the message gaps in the latency part, with no common random numbers in the throughput parts); for the benchmarks the k-th complete go test call | GOST against X25519; the increment per hop; the number of CPUs; with memory locking and without; the link with the KEM against the classical one, series planned | suites, hops, CPUs, the handshake and the setup with the KEM: the median of paired ratios or differences with the order-statistic interval at 0.95, throughput only when both sides saturate; mlock and the cell path after a hybrid handshake (the latency at three hops, the capacity of a node at n = 1): equivalence of the interval of the median ratio at level 1 - 0.05/m within the corridor 1 ± δ, δ set before the series, the size by resampling the pilot with the same interval, for the KEM series 30 repeats set in advance; no Holm family, no comparison of the block is a rejection | a multiple difference is described by its size; no secmem buffer is on the path of a cell, so the claim about the cost of locking is an equivalence, and a non-significant p would show nothing |
| 7, flow distinguisher, series planned ([#23](https://github.com/jimichi-org/jimichi/issues/23)) | clean run | D and TV of silent against talking flows against D_0 and TV_0 of a random split of the same run | Wilcoxon over runs at each level, the family null with Holm over the non-degenerate comparisons; the exact permutation p of a run and the count of runs at p at most α_r descriptively; no equivalence | the true set and the null split are both random, so D - D_0 is symmetric about 0 without a leak |
| 7, series planned ([#23](https://github.com/jimichi-org/jimichi/issues/23)) | clean run of the series | AUC of the cell distinguisher on the run (unfolded), D and TV against the null level of the same run; the immediate mode with cover traffic against the constant rate by the per-run AUC and by the excess D - D_0 and TV - TV_0 over the null level, not by D and TV themselves: they depend on the group sizes, and the share of payload cells agrees between runs and modes only on average | a difference: D and TV against the null level by Wilcoxon over runs, the modes by the pairing rule above, Holm over the non-degenerate comparisons; equality with guessing: equivalence in which the lower bound of the s-quantile and the upper bound of the (1 - s)-quantile of the per-run AUC at level 1 - 0.05/m lie in the corridor [0.45, 0.55], at the claim level of the plan only (fixed-2x in the modes plan, both-2x in the clock plan), one claim per invocation; in the clock plan fixed-2x against both-2x by the per-run lda_auc and feature_auc_r_next, the family clock; the per-run AUCs of the series are independent since the direction comes from training runs outside it; s and the number of runs are set before the series from the pilot, m by the claim plan of the block | indistinguishability is claimed by equivalence of the AUC, not by a non-significant p, and bounds the share of runs that separate, not only the centre; D and TV serve only claims of a difference |

The comparison of network profiles (`compare-<set>-<stamp>.json`, with two or more profiles in one
invocation) is descriptive only and only inside one invocation, where the pairs are interleaved in
time. For each (traffic, bin, p ≠ lan) it takes the repeats r where both runs are clean: Δ_r =
AUC(p, r) - AUC(lan, r). Fields: pairs, dropped_pairs, median, minimum and maximum of Δ for the AUC,
top-1 and the bandwidth multiplier, pairing (exact_client_timing for variants without a schedule,
else shared_draws). There are no significance tests: at 5 pairs the exact two-sided Wilcoxon never
goes below 2/2^5 = 0.0625 and cannot reject; paired tests belong to the series of 30 repeats
([#23](https://github.com/jimichi-org/jimichi/issues/23)). No equality follows from the absence of
a test. An AUC under a profile belongs to an attack that knows the mean delay of the paths; a lag
search or a learned correlator may be stronger, so it is no upper bound.

## Threats to validity

| Type | Threat | What is done |
|---|---|---|
| Internal | the adversary sees ideal timestamps, unlike a real network | the marks stay ideal and on one clock; under a network profile (section "Network profiles") the network noise lies between the points of observation, imperfect marks are outside the measure ([#167](https://github.com/jimichi-org/jimichi/issues/167)) |
| Internal | synthetic load is too regular | messages leave with exponential gaps, one profile; a heavy-tailed model and several activity profiles are planned |
| Internal | the labels of block 7 are wrong, and the distinguisher is trained and tested against the wrong truth | the wrapper of the client's provider labels a cell by the AEAD instance of the innermost layer and the associated data of a data cell, not by length (a test with equal lengths on c25519 at three hops); in every run the labels are checked against the forward frames and the number of payload labels against the number of messages minus those dropped; a run that disagrees is left out and counted (label_mismatch) |
| External | the testbed runs on one machine and the series in one process over loopback, network delays are modelled only by the netem profiles | absolute latency figures of the published series belong to loopback and do not carry over to a network; the series over the profiles lan, wan30 and wan100 is recorded at 8b7b963 (section "Network profiles"), the other published tables belong to loopback; the netem model: uniform i.i.d. delay and Bernoulli loss, the same on every link, without a rate, queues or competing traffic |
| Internal | the environment of the netns holder: prio, MTU 1500, GSO off; host noise delays the timers of netem | lan inside the holder is the control of the pairs, net_netns tells the holder from the bare loopback; a probe before and after every run, net_mismatch, the load before and after, pairs close in time; the link to the series on the bare loopback is descriptive only |
| Internal | work on the host outside the VM (an editor, a build) and the tail of the image build do not show in the guest's loadavg | measure H from the host record, measure G from the quiet windows, the SWEEP_SETTLE pause after the build; a mark, not an exclusion, with the median without the marked runs next to it (section "Host load") |
| Internal | the flow distinguisher: one draw of the null split per run, which with probability 1/C(F, k) (1/45) equals the true one | the Wilcoxon null over runs does not need the splits to differ; beside it the exact permutation p over all C(F, k) splits |
| Internal | block 6, the middle part: the generator in the parent is heavier than the middle (three layers of clients, the entry and the exit), and the tap of the last link sits on the exit's reading side | the expected outcome is written before the series, T_sat only with a majority of node_cpu, no tuning of the limits; perf scores no moments, and marks and a network host with an external middle are refused |
| Internal | the load mark may depend on the level: main, cover in the modes plan and silent run their variants in order, and host drift falls on the first levels | the medians without the marked runs do not serve to compare levels; the link of load and outcome in outcome; the clock plan and main with `-order shuffled` alternate the levels within a repeat |
| Internal | delay-70ms runs last in the whole paced set: the variants run in the outer loop, and the profiles are shuffled only inside a variant; host drift falls on the level | the order of the earlier levels is kept for comparability with the published series; a claim gives the marked and the clean runs of both rows, and the sign of the difference is checked without the marked runs |
| Internal | what the load rule leaves: work in the guest only inside the run, frequency, cache and SMT, a burst below the guarantee c·min(d, 2L)/(2L) > T_host + 0.3, stops of the VM | not judged; stops of the VM by the Docker Desktop backend log; LIMITATIONS |
| Construct | conversation topology: the correlator knows which entry belongs to side A and which to B, and the tick period | this knowledge favours the observer; nothing is claimed of an observer without knowledge of the sides, and the numbers are not compared with the echo topology |
| Construct | the leak control emulates a send-at-once schedule the system does not have | the control checks the instrument, not the system: it shows that an extra cell per message is visible through the real path |
| External | conversation topology: one chain, one process, loopback, no connection signals | shared pauses of the process shift every trace at once and do not depend on the truth; network noise (the set takes no network profile) and the moments connections open and close ([#43](https://github.com/jimichi-org/jimichi/issues/43)) are outside the measure; the joint view of the mailbox and the entries is not measured |
| Internal | conversation topology: there is no baseline without the constant tick, relay clocks are outside the set | the contribution of the tick is not measured, the levels compare measures on top of the tick; the stand setting with relay clocks is measured separately, and a control for it must replace the tick rather than add a cell |
| Internal | conversation topology: without CoverPuts a tick that seals a record (a message, a keepalive dummy or a record the session asks for) sends after the seal, other ticks at once | the share of ticks whose cell slips into the next bin is about the seal time over the bin; on GOST this time is not estimated, so a distinction at a small bin without CoverPuts may be a leak of the implementation; beside it, descriptively, the frame lag on ticks with and without a message |
| Construct | learned correlator: a null can come from a weak model and not from the protection | each level has its own curve on a planted leak of two shapes beside it, and no corridor without it; it says nothing of other shapes, and at both-70ms the strength of the control is higher than at relay-70ms |
| Internal | learned correlator: a planted copy of a test run stands in the shared directory beside the run itself, and the two compared name its pairs | the network scores a pair from its two traces alone, held by a test: other flows and runs beside a pair change no score; the copies cover the first 40 runs of a level |
| External | learned correlator: 128 flows, one process, loopback, one message profile | a model trained on the testbed says nothing about a real network, and the text says so beside the outcome |
| Construct | AUC alone does not imply a practical attack | TPR at FPR 0.01 and top-1 accuracy are reported alongside; the precision at the base rate is in the summary: for linking at the F of the testbed and at a pi fixed before the series, for cells at the share of payload cells on the testbed |
| Internal | block 6: foreign work on the CPUs of the run, and a load generator that runs out before the node | the node and the load are pinned to different CPUs, noise as extra cores from idle time in quiet windows with a threshold set before the series, noisy runs out of the medians, the link of noise to outcome in the summary, bottleneck classes, other not charged to the node, the cells of a repeat in random order |
| Internal | block 6: how the kernel accounts processor time: the tick columns of /proc/stat undercount short bursts, and without interrupt time accounting a softirq in task context is in the task's getrusage | the class of the node and the noise from idle time with tickless idle, the kernel accounting in the report; without exact idle U_node and the noise check are undefined; c from getrusage, the tick share and task time are written beside them |
| Internal | block 6: a stop of the host's virtual machine, steal 0 | a heartbeat process on the reserved CPU and the probe timers, a stalled run out of the medians and counted; on the pilot and in the series the intervals of the periodic line of the Docker Desktop log (every 30 s) are set against the excluded runs |
| Internal | block 6: the host preempting a vCPU, invisible in the guest: the preempted time is charged to a task or to idle, and no timer is late | not excluded by the heartbeat; visible as noise in a quiet window, and in the latency part in the window of the run; the acceptance of every invocation sets the log of the virtual machine against the excluded runs |
| Internal | block 6: foreign work only inside the run, with no trace in the quiet windows | in the latency part excluded by the window of the run; in the chain and node parts not excluded, foreign_run_cores in the row as a diagnostic |
| Internal | block 6: frequency and boost, one core under load runs faster than several | frequency and governor are not controlled, the governor is written; E_n is descriptive, and the frequency and the shared resources of the processor are in it |
| External | block 6: under a hypervisor a CPU is a guest vCPU, and the host's work outside the guest is not visible | virtualized, topology_known and noise_scope in every row and in the summary; physical cores only when virtualized = false |
| External | block 6: the chain and latency parts share the process and the CPUs of the testbed, the observer's taps are inside the measurement, and the increment from one to two nodes includes one more link with a tap | the chain figure is named the capacity of the testbed process, not a figure of a node; the increment from two to three nodes carries no extra tap |
| Internal | block 6, the price of the hybrid link: within a go test call the leaf none always runs before mlkem1024, and a drift inside the call shifts the ratio; the timer of the initiator stops at every iteration, and the cache is colder after the other side's answer | both effects are the same in every call and do not fall with the number of calls; in the setup part the cells of a repeat run in random order |
| External | block 6, the setup part: one process, loopback, circuits one at a time, the per-source limits off | the figures do not carry over to a network, a loaded node or parallel setups |
| Construct | block 6, the cell path after a hybrid handshake is checked in the echo topology (NK, NN, NN), while NK, KK, KK is deployed | the frame size and the cipher of a link after the handshake do not depend on the KEM (link.FrameSize), and the taps count the same frames over either KEM (a lab test) |
| Reproducibility | randomness across runs | fixed seeds, configuration and code version in every report; the randomness of netem is not seeded, so under a profile repeatability is only in distribution |
| Survival bias | medians without broken and limited runs describe the runs where every circuit survived; when closures depend on the configuration, such as a node period close to the client's, its medians describe the luckier runs | runs, broken_runs, limited_runs and clean_runs, and in block 7 label_mismatch_runs as well, stand next to every median, and every row records which circuits closed and when (flow_closed, flow_closed_after); block 2 separately reports its completed marked series with all closed outcomes retained |

## Comparison with existing systems

Planned: a table over the same features for Tor, Session, SimpleX, Briar and this work. Features:
constant cell size, cover traffic, state kept on a node, deniability, primitive suite, published
latency figures. Of the deniability properties this work has today deniability of sending at a
constant rate with relays sending on their own clocks, nothing to surrender after a session and
offline deniable authentication between clients, shown by a forgery and not measured
(THREAT_MODEL); the client container is implemented, and the series of its distinguisher is recorded (block 5,
[#214](https://github.com/jimichi-org/jimichi/issues/214)): the variants A2 and A1 do not distinguish. Numbers for
other systems will come from their documentation and papers, ours will be measured. No direct performance
comparison will be made: the conditions differ, and that will be stated.

## What the defence shows

1. A live message through three nodes. The panel of what each node learns is planned with the
   dashboard ([#21](https://github.com/jimichi-org/jimichi/issues/21)).
2. The observer compares the baseline and the registered measures. In the passive series,
   cover on top kept the AUC median at 1.000. With relay clocks the medians were 0.434-0.566
   across both windows. These are descriptive results from five runs per configuration.
   [RESULTS](RESULTS.md#results). A live view is planned with the dashboard
   ([#21](https://github.com/jimichi-org/jimichi/issues/21)).

3. The bandwidth multiplier against AUC curve. The published figure has no intervals; confidence
   intervals across runs are planned with the full series
   ([#23](https://github.com/jimichi-org/jimichi/issues/23)).
4. The cooperative client cell-key assay (`lab -set keymem`, block 4), with `none` and `all`
   at three independent checkpoints. The registered series is complete ([results](RESULTS.md#cooperative-key-memory-results)); exact non-observation
   in evaluated Object payloads does not establish erasure. Broader memory/disk/history scenarios
   remain unmeasured ([#192](https://github.com/jimichi-org/jimichi/issues/192)); known library
   copies remain listed in [CRYPTO](CRYPTO.md), "Known gaps". The stretch target, what the password
   stretch leaves under four policies, is recorded at cae1ad0
   ([#158](https://github.com/jimichi-org/jimichi/issues/158)). The e2e target, the plaintext of a record and
   F in a `-peer` client, is recorded at db6b029
   ([results](RESULTS.md#client-memory-results-plaintext-and-the-fetch-capability), [#254](https://github.com/jimichi-org/jimichi/issues/254)).
5. The container: `jimichi vault init` and `jimichi vault show`, one password opens the decoy
   volume and another the second volume; the distinguisher, controls and trace of block 5
   (`cmd/lab -set vault`) are implemented and the series is recorded
   ([#214](https://github.com/jimichi-org/jimichi/issues/214)): A2 and A1 do not distinguish on both suites, trace 0 of 15. An AUC near 0.5 refutes only the
   features of the block. Statistical batteries such as NIST STS are no evidence about a hidden
   volume: they show only that the ciphertext has no statistical structure.
6. The cost table: GOST against X25519 from the benchmarks, latency by hop count, the throughput of
   a chain and of a node, the cost of memory locking (block 6, `cmd/lab -set perf` and
   `-set bench`): series recorded at revision 7435107, results in block 6.
7. A forged conversation: `cmd/lab -set deny` on both suites. Holding only its own keys, the
   recipient builds a transcript that passes the same check as the genuine one, while a forgery
   made with a fresh key in place of the recipient's fails it. Shown with its limits: offline
   only, no witnessed transcript, no metadata ([CRYPTO](CRYPTO.md), "Deniability").
