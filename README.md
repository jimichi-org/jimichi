<p align="center"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/img/mark-dark.gif"><img src="docs/img/mark-light.gif" width="360" alt="The jimichi shield, a fractal drifting slowly in its two slits"></picture></p>

<h1 align="center">jimichi</h1>

<p align="center">
  Confidential messaging that hides who talks to whom, and the measurements of what that
  protection is worth.
  <br>
  <a href="https://jimichi.org">jimichi.org</a> · <a href="#results">Results</a> · <a href="#documentation">Docs</a> · English | <a href="README.ru.md">Русский</a>
</p>

<p align="center">
  <a href="https://github.com/jimichi-org/jimichi/actions/workflows/ci.yml"><img src="https://github.com/jimichi-org/jimichi/actions/workflows/ci.yml/badge.svg" alt="ci"></a>
  <a href="https://github.com/jimichi-org/jimichi/releases/latest"><img src="https://img.shields.io/github/v/release/jimichi-org/jimichi" alt="release"></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/jimichi-org/jimichi"><img src="https://api.scorecard.dev/projects/github.com/jimichi-org/jimichi/badge" alt="OpenSSF Scorecard"></a>
  <a href="https://doi.org/10.5281/zenodo.23001699"><img src="https://zenodo.org/badge/DOI/10.5281/zenodo.23001699.svg" alt="DOI"></a>
</p>

- **A chain of three relays.** Messages travel under nested encryption through a chain the client draws at random from the nodes it lists; every hop strips exactly one layer and sees only its neighbours on the wire.
- **A conversation through a mailbox.** Two clients in `-peer` mode talk through a mailbox on the last node of their chains, under an end-to-end layer (a KK handshake and a hash ratchet over the same CryptoProvider); the mailbox holds only records of a constant size that it cannot read.
- **The question.** Protecting content is the easy part. What this work measures is the harder question: how much an observer who sees only timings and volumes can still learn, and what it costs to take that away. The repository therefore contains both the system and the attack against it.

## Status

| Part | Today | Planned |
|---|---|---|
| Keys | session keys are ephemeral, held in mlocked buffers outside the Go heap and zeroed after use; only these buffers are locked against swap; a node writes nothing to disk itself; copies the crypto libraries keep on the heap are not covered ([LIMITATIONS](docs/en/LIMITATIONS.md)) | locking all process memory ([#36](https://github.com/jimichi-org/jimichi/issues/36)) |
| Cells | every cell is the same size: a message that fits in one cell does not show its length on the wire, a longer one is refused with an error and not sent | fragmentation and size classes ([#68](https://github.com/jimichi-org/jimichi/issues/68)) |
| Nodes | a CA that exists only for the run certifies every relay; the client takes node keys only from bundles verified against the trust anchor; a relay extends circuits only to the certified nodes of its roster, over authenticated links (with `-auth`, the default); nodes cross-check each other's mirrors and refuse a node whose signed descriptors contradict each other (`-consistency`); two mirrors may still differ for up to 201 s after a rotation reaches them ([LIMITATIONS](docs/en/LIMITATIONS.md)) | authenticating the initiator on links between nodes ([#56](https://github.com/jimichi-org/jimichi/issues/56)), hiding the suite and role in the first handshake flight ([#57](https://github.com/jimichi-org/jimichi/issues/57)) |
| Conversation | two `-peer` clients through a mailbox on the last relay; offline deniable authentication, shown by forging a conversation with `cmd/lab -set deny`; the mailbox links the two circuits of a pair through their queues ([THREAT_MODEL](docs/en/THREAT_MODEL.md)); the observation of the entry links of a conversation is implemented (`cmd/lab -set conversation`) | its series ([#23](https://github.com/jimichi-org/jimichi/issues/23)), queues without a lasting identifier and circuits per contact ([#84](https://github.com/jimichi-org/jimichi/issues/84), [#96](https://github.com/jimichi-org/jimichi/issues/96)) |
| Client container | `vault`: a file of a constant size with one or two volumes under passwords of their own; `jimichi vault init`, `jimichi vault show`; `cmd/client -peer -vault` takes its identity and contact from a volume and comes back locked after a restart; the file and one password hide a second volume only when its password was generated, and under coercion that volume is a cover story, not immunity ([THREAT_MODEL](docs/en/THREAT_MODEL.md)) | the cost of a guess on GPUs ([#161](https://github.com/jimichi-org/jimichi/issues/161)) |

## Results

Every series below that has a link was recorded over the classical one (a 528-byte handshake). On c25519 the link is now hybrid, and its cost has not been measured ([EXPERIMENT](docs/en/EXPERIMENT.md#the-link-of-the-testbed)).

A passive observer sees only when frames cross the entry link and the last link between relays. It
counts frames per time window for every flow and correlates every entry flow with every exit flow.
The window is the observer's choice, so both 10 ms and 100 ms are scored and the figure takes the
better one for the observer. Chance is AUC 0.5 and top-1 10%.

| Set | What varies | Topology | Revision | Flows | Relays | Runs per point | Windows |
|---|---|---|---|---|---|---|---|
| main | `none`, cover on top (`add-*`), a constant rate at the client (`fixed-*`) | echo | 8a7b140 | 10 | 3 | 5 x 30 s | 10 ms, 100 ms |
| rates | `none`, a constant rate at the client by period (`fixed-*`) | echo | 8a7b140 | 10 | 3 | 5 x 30 s | 10 ms, 100 ms |
| paced | `none`, relays on their own clocks (`relay-*`), both (`both-*`), the client alone (`fixed-*`) | echo | 8a7b140 | 10 | 3 | 5 x 30 s | 10 ms, 100 ms |
| paths | the choice of a chain of 3 among 5 nodes, 1 or 2 of them rogue | none, no traffic | 2078098 | - | 3 | 100000 draws each | - |

Suite c25519, base seed 1. The 2026-11-18 series on `8a7b140` records 110 loopback runs,
with both windows scored on each run. Each client starts at a random phase. Values in the table
are medians within each configuration. The repeated client-only rates in `paced` give 10 ms
AUCs of 0.953 at 70 ms and 0.960 at 35 ms. The corresponding run ranges in `rates` are
0.890-0.963 and 0.914-0.973.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/tradeoff-en-dark.png">
  <img alt="Attack AUC against bandwidth between relays and against round-trip latency, for cover on top, a constant rate at the client and relays on their own clocks" src="docs/img/tradeoff-en-light.png">
</picture>

Topology: echo, 8a7b140.

| Set | Protection | Bandwidth between relays | Median round trip | AUC, 10 ms | AUC, 100 ms | Top-1, 10 ms |
|---|---|---|---|---|---|---|
| main | none | x1.00 | 0.131 ms | 1.000 | 1.000 | 100% |
| main | cover on top, +2x | x2.99 | 0.115 ms | 1.000 | 1.000 | 100% |
| rates | constant rate at the client, 70 ms | x2.85 | 48 ms | 0.943 | 0.943 | 60% |
| rates | constant rate at the client, 35 ms | x5.69 | 20 ms | 0.947 | 0.947 | 70% |
| paced | relays on their own clocks, 66.5 ms | x3.00 | 178 ms | 0.531 | 0.516 | 2.5% |
| paced | relays on their own clocks, 33.25 ms | x5.99 | 81 ms | 0.551 | 0.523 | 10% |
| paced | both, client 70 ms, relays 66.5 ms | x2.99 | 226 ms | 0.552 | 0.469 | 5% |
| paced | both, client 35 ms, relays 33.25 ms | x5.99 | 109 ms | 0.566 | 0.434 | 10% |

- Cover on top of real messages kept AUC at 1.000 and top-1 at 100% at the five-run medians
  across both windows and the three tested cover rates. The +2x rate used x2.99 bandwidth between relays.
- At a constant client rate, the 10 ms AUC medians were 0.932-0.987 across the tested periods.
  With 100 ms windows, the median was 0.500 at client periods of 25, 50 and 100 ms, where the
  observation window contains whole periods and scores tie. The other medians were 0.767-0.947.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/window-en-dark.png">
  <img alt="Attack AUC against the client's cell period for a 10 ms and a 100 ms window" src="docs/img/window-en-light.png">
</picture>

- With relay clocks, AUC medians for `relay-*` and `both-*` were 0.434-0.566 across both windows.
  Four of eight medians lay outside 0.45-0.55. These five-run configurations remain descriptive.
  In 36 of 40 recorded windows the single-run 95% interval included 0.5. One interval was above
  0.5 and three were below it.
  - Relay-only median round trips were 178 ms at a 66.5 ms relay period and 81 ms at a 33.25 ms
    period, about 2.4-2.7 relay periods. Relay clocks send on each link at a constant rate.
    In `both-*` the relay period is 5% shorter than the client period.

- The choice of the chain (paths, 3 of 5 nodes, 100000 draws each): for a client without `-peer` drawing one chain from full mirrors, with one rogue node 0.599 of the chains include it (0.600 by the model); with two, 0.900 include at least one (0.900) and 0.100 have both entry and exit rogue (0.100), each within one standard error of the model value. A rogue entry that leaves out a node, the pinned exit of a `-peer` client and its rebuilds change these shares ([EXPERIMENT](docs/en/EXPERIMENT.md), block 3; [LIMITATIONS](docs/en/LIMITATIONS.md)).

### Bounds of these numbers

- One process on loopback, not the kind testbed below: no network delay, no certificates, onion key rotation or per-address limits, and anonymous links between relays; the network profiles lan, wan30 and wan100 now exist (netem in a netns holder, `NET_PROFILES=... bash scripts/sweep.sh`, [EXPERIMENT](docs/en/EXPERIMENT.md), "Network profiles"), these tables stay series on the bare loopback; the series over the profiles is a table of its own ([network profile results](#network-profile-results)).
- Echo topology: the last relay echoes every message, so the conversation of two clients through a mailbox is not in these numbers; the conversation topology is implemented in `cmd/lab -set conversation` ([EXPERIMENT](docs/en/EXPERIMENT.md), block 1), and its series is planned ([#23](https://github.com/jimichi-org/jimichi/issues/23)).
- 5 runs per point: no difference is claimed as significant; the full series of thirty runs per point is still to come ([#23](https://github.com/jimichi-org/jimichi/issues/23)).
- The attack is the baseline one: it counts cells only and ranks pairs of flows by Pearson correlation of the counts per window, on the forward direction only and with no time shift; the moments the connections of a circuit open and close match along the chain and are not part of it yet ([#43](https://github.com/jimichi-org/jimichi/issues/43)); a learned correlator remains planned ([#67](https://github.com/jimichi-org/jimichi/issues/67)); a separate timing-mark series is measured ([#116](https://github.com/jimichi-org/jimichi/issues/116), [results](#timing-mark-results)).
- The observer watches two links and does not model the entry node, which sees the client's cells directly; whether a constant client rate hides from it the moments the client sends is not measured yet: the cell distinguisher is in place ([EXPERIMENT](docs/en/EXPERIMENT.md), block 7) and its series is planned ([#23](https://github.com/jimichi-org/jimichi/issues/23)).
- No-protection median round trips across the three sets ranged from 0.130 to 0.157 ms.
  The submillisecond differences reflect this fixture and host.
- The series retained all 110 captures, including 169 unanswered messages across ten 200 ms
  constant-rate captures. There were no circuit closures, resource-limited captures or drops.
  The kind cluster was stopped. Reports record VM load, seeds and revision. Load mark not measured (series before the rule). Earlier runs
  on the same configuration showed run-to-run variation. [LIMITATIONS](docs/en/LIMITATIONS.md).

## Network profile results

Topology: echo, one process in a netns holder, `8b7b963`.

The same sets under three network profiles: `lan` (no delay, inside the holder), `wan30` (30 ms ±
5 per traversal, a link round trip of 60 ms) and `wan100` (100 ms ± 20 and 0.5% loss per
traversal, a link round trip of 200 ms). Measured at
[`8b7b963`](https://github.com/jimichi-org/jimichi/commit/8b7b96330a28f90737c231c0a12a3a05dbc56f92):
`main`, `rates` and `paced`, 10 flows, 5 x 30 s per point, seed 1, c25519, 330 runs; 328 clean, 2
left out because the profile was not confirmed (wan100), no circuit closed and no setup failed.
All three holder verdicts were ok (wan30 dropped 0; wan100 dropped 0.500-0.504% of its packets in each). Medians of
the clean runs:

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

- The observer's windows are shifted by the nominal delay of the path, so the attack knows the
  mean delay; a drop of AUC under a profile comes from the netem network model, not from a protection of the system.
- Under wan100 the jitter of the path blurs a constant client rate at 35 ms: the 10 ms AUC fell
  from 0.942 to 0.664. At 70 ms it stayed at 0.920.
- With relay clocks, alone or with a client rate, the median AUC stayed within 0.426-0.608 under
  every profile (relay clocks alone 0.426-0.573); single clean runs ranged 0.229-0.787.
- The `paced` set repeats the constant client rate: under wan100 it gives 10 ms / 100 ms AUC of
  0.629 / 0.584 at 35 ms and 0.876 / 0.777 at 70 ms, the same direction with a different size.
- Every line has at least 4 clean runs of 5. Five runs per point stay descriptive, and `lan` in the
  holder (MTU 1500, GSO off) is not the bare loopback of the tables above; the two are compared
  only in words. Load mark not measured (series before the rule). [EXPERIMENT](docs/en/EXPERIMENT.md#network-profiles),
  [LIMITATIONS](docs/en/LIMITATIONS.md).

## Reproduce

The numbers above come from these runs:

```
bash scripts/sweep.sh -set main -flows 10 -duration 30s -repeats 5 -bins 10ms,100ms
bash scripts/sweep.sh -set rates -flows 10 -duration 30s -repeats 5 -bins 10ms,100ms
bash scripts/sweep.sh -set paced -flows 10 -duration 30s -repeats 5 -bins 10ms,100ms
bash scripts/sweep.sh -set paths -rogue 1
bash scripts/sweep.sh -set paths -rogue 2
make sweep-profiles
```

- `scripts/sweep.sh` builds the lab image, runs `cmd/lab` in it and records the revision in every row, marked `-dirty` when the tree differs from the commit.
- Run from Git Bash on Windows, `scripts/sweep.sh` keeps a host load record `hostload-<stamp>.log` and its clock verdict `hostload-<stamp>.clock` next to the reports, and waits `SWEEP_SETTLE` seconds (60) after the image build before the first set; `HOSTLOAD=off` runs without the record. The main, rates, paced, cover, conversation and silent sets mark runs with foreign load and print medians with and without them ([EXPERIMENT](docs/en/EXPERIMENT.md#host-load), "Host load").
- Reports are JSON files in `artifacts/`, which is not part of the repository: rows with the configuration, seeds and revision (`correlation-*`, `paths-*`), medians (`summary-*`), window counts (`detail-*`) and verdicts (`deny-*`). The figures above are drawn from the `summary-*` reports. Stop the kind cluster and run no build on the host while a series runs.

## Timing-mark results

Historical c25519 series: 40 repeat blocks, 24 conditions per block, 960 completed executions.
Each client mode, relay period and arm has its own denominator of 40. The primary endpoint is a
correct declaration with the original circuit still open and its reserved probe echoed before cutoff.

Topology: echo, historical series `f0f1885`.

| Tested relay periods, ms | Correct + responsive, active | Responsive target, active and sham |
|---|---:|---:|
| off | 40/40 | 40/40 in each arm |
| 25, 47.5, 50, 52.5 | 0/40 at each period | 40/40 in each arm at each period |
| 75 | 0/40 | 0/40 in each arm |

These counts held separately for both client modes: Immediate with additive cover and
ConstantRate at 50 ms. They are not pooled across modes or periods. All attempts established
and were scorable; all outcomes remain included. At 75 ms all six original circuits closed in
every one of 160 active/sham executions across the two modes: availability loss, not protection.
Seven wrong active declarations and seven sham declarations remain in the full condition table;
Immediate with unpaced relays had 4/40 sham declarations. A Send return alone does not prove
responsiveness. The independent comparison unit is the repeat block, not its six circuits.

Measured 2026-11-09 at clean commit
[`f0f188539ca9241b67ad6593f1e66687e80ed967`](https://github.com/jimichi-org/jimichi/commit/f0f188539ca9241b67ad6593f1e66687e80ed967),
optimized Go 1.27.3, Linux/amd64, base seed 1. Binary SHA256:
`404796bd0feb555b2f04629169e979f4531303dc5188ab71eaba9746be521ae1`.
One-minute Linux load across all 1920 before/after samples: min/median/max 0.34/0.69/1.32 on a
reported 32-CPU environment. These are load averages, not percentages or independent trials;
no load threshold or post-hoc exclusion was applied. Timing/load effects were not isolated.
Load mark not measured (series before the rule).

This is one-process loopback echo: one delayed client-entry flow, five ungated candidates,
completed forward frames into relay 3 including padding, a known epoch, common clock and fixed
code/lag search. Zero observed primary outcomes establish neither zero population probability,
a pacing threshold nor resistance to arbitrary active attacks. The detector's global no-mark
calibration does not bound wrong attribution when a mark is present. The full condition table
and method are in [EXPERIMENT](docs/en/EXPERIMENT.md), block 2. These numbers retain their
historical revision; the passive series and cooperative key-memory series keep theirs.

## Cooperative key-memory results

Exact contiguous 32-byte occurrences per selected client cell key in parsed Object payloads
(`go-exported-object-payloads-v1`), after an authenticated three-relay echo:

Topology: echo of three relays, `eddddb2`.

| Suite | Policy | active | closed-now | closed-1s |
|---|---|---:|---:|---:|
| c25519 | none | 3 | 3 | 3 |
| c25519 | all | 2 | 2 | 2 |
| gost | none | 3 | 3 | 3 |
| gost | all | 1 | 0 | 0 |

Each condition planned and evaluated 30 fresh processes; all 360 evaluated, with no exclusions.
Every selected key in every process had the displayed count. Any-key presence was 30/30 except
GOST `all` at the two post-Close points, 0/30. Each hop uses 30 processes, not 90 independent
observations. Checkpoints use different keys and processes; these are descriptive counts,
without p-values, confidence intervals or a superiority claim.

Measured 2026-11-09 from clean commit
[`eddddb226e7224140f8655b1566a55ce33f3ceda`](https://github.com/jimichi-org/jimichi/commit/eddddb226e7224140f8655b1566a55ce33f3ceda),
optimized Go 1.27.3, Linux/amd64, seed 1. Binary SHA256:
`a715234e5347d3ade2689dd585cf7c5cc36c82c1e9ec26c2cd29ffedc7067dc7`.
The aggregate rows and summaries were independently recomputed; commands and the method are in
[EXPERIMENT](docs/en/EXPERIMENT.md), block 4.

The exact c25519 representation remained observable under `all` after Close. GOST zeros mean
only non-observation in this view: transformed states and export omissions are not searched.
Protected primary mmap buffers are outside it even while live. `none`/`all` changes several
measures together; `all` in this series is offheap, lock, dontdump and zero, the measure secret
came later. Additional exact matches cannot distinguish library remnants from possible
compiler/runtime copies induced by instrumentation.
These counts establish neither full-memory coverage, erasure, an erasure deadline, hardening
efficacy nor resistance to privileged acquisition. Natural GC and actual export delays belong to this observation schedule.

Acquisition ran with kind stopped and no concurrent builds or source writes. Whole-host CPU
monitoring had 30 samples during the series: 3-33%, median 11.5%, mean 12.4%. They include assay
work and cannot isolate unrelated load. No row was discarded for load; no performance or
load-robustness conclusion is drawn.

## Controlled node observations

Block 3 uses registered cooperative views on the project's loopback testbed. The c25519 series
uses `ee804c8` and the GOST series uses `8a7b140`, with separate binaries and registration
histories. [Protocol and provenance](docs/en/EXPERIMENT.md#recorded-controlled-node-results).

Topology: registered node views, echo and `-peer` through a mailbox; c25519 `ee804c8`, GOST `8a7b140`.

| Suite | Primary runs, compromise / collude / mailbox | Planned units |
|---|---|---|
| c25519 | 321 / 270 / 120 | 10272 / 3150 / 1920 |
| GOST | 33 / 27 / 20 | 673 / 216 / 320 |

On c25519, all 13 Compromise intervals fit the registered model tolerance of ±0.05. Joint used the
original two c25519 Primary reports. Holm adjustment at family alpha 0.05 rejected six of ten
nondegenerate comparisons. Three comparisons were degenerate. GOST reports the descriptive
series, including two declared Compromise cases without a partner. Its model and difference
families each retain 13 `null/unsupported` positions. The results apply to the declared views,
features and workloads. [LIMITATIONS](docs/en/LIMITATIONS.md).

## Client container results

Topology: none, a container file at rest, `28e5ca4`.

Block 5 checks whether a container file in one state and the password of one volume show a second
volume. Measured at [`28e5ca4`](https://github.com/jimichi-org/jimichi/commit/28e5ca41c3466d05143164e7527e65823489ee23), one set per suite, seed 1, M = 300 containers of each kind,
10000 resamples, in a Linux container with Go 1.27.4 under Docker Desktop (WSL2 VM, 32 vCPU), kind
stopped. AUC [interval at level 1 - 0.05/3]:

| Suite | Variant, n | chi_square_bytes | duplicate_chunks | learned_bit | Verdict |
|---|---|---|---|---|---|
| c25519 | A2, 300/300 (learned_bit 150/150) | 0.472 [0.417, 0.531] | 0.500 [0.500, 0.500] | 0.493 [0.426, 0.563] | does not distinguish |
| c25519 | A1, 600/600 (300/300) | 0.509 [0.469, 0.549] | 0.500 [0.500, 0.500] | 0.505 [0.456, 0.555] | does not distinguish |
| GOST | A2, 300/300 (150/150) | 0.537 [0.481, 0.594] | 0.500 [0.500, 0.500] | 0.467 [0.398, 0.538] | does not distinguish |
| GOST | A1, 600/600 (300/300) | 0.518 [0.478, 0.558] | 0.500 [0.500, 0.500] | 0.497 [0.448, 0.545] | does not distinguish |

A2 compares the area the cover password does not open in two-volume and one-volume files, A1 the
whole file against random bytes. Controls K1-K3 passed on both suites; the trace of six file states
gave 0 of 15 changed pairs; all 9 integrity cases held. duplicate_chunks [0.500, 0.500]: no area
had a repeated chunk, all scores tie; this is not precision. An AUC near 0.5 refutes only these
three features; an interval excludes 0.5 only when the observed |AUC - 0.5| exceeds about
0.06 (chi_square_bytes) or 0.07 (learned_bit) in A2, and 0.04 or 0.05 in A1; smaller true deviations
are not ruled out. The claim about the second volume rests on the reasoning in
[CRYPTO](docs/en/CRYPTO.md), "Container", and covers only generated passwords of at least 80 bits.

Topology: none, opens of a container file in one process, `28e5ca4`.

The cost of a password guess (30 opens per password, one process, CPU only):

| Suite | Stretch | Wrong open, core-s median (p95) | Wall s median (p95) | Guesses per core-second | H = 80, expected 2^79 guesses, one core |
|---|---|---|---|---|---|
| c25519 | argon2id t=3 m=64MiB p=4 | 0.141 (0.146) | 0.040 (0.041) | 7.1 | 8.5e22 core-s, 2.7e15 years |
| GOST | pbkdf2 hmac-streebog-512 c=2600 | 0.080 (0.083) | 0.080 (0.082) | 12.4 | 4.9e22 core-s, 1.5e15 years |

A GOST guess costs 0.57 of an Argon2id guess, outside the 0.8-1.25 target of its iteration count
([#229](https://github.com/jimichi-org/jimichi/issues/229)). Core-seconds are vCPU-seconds of a WSL2 VM. The cost
on GPUs is not measured ([LIMITATIONS](docs/en/LIMITATIONS.md)). Method and conditions:
[EXPERIMENT](docs/en/EXPERIMENT.md#block-5-client-container-adversaries-a5-and-a6), block 5.

## Performance results

Topology: echo, one process on loopback, and go test benchmarks, `7435107`.

Block 6 measures what the protection costs on both suites. Measured at
[`7435107`](https://github.com/jimichi-org/jimichi/commit/743510791289422bc2b1f07d28785e99287bf656):
`cmd/lab -set perf`, 30 repeats, seed 2, 2760 runs (2749 clean, 11 noisy out of the medians, 0
stalled); the relay and wire benchmarks, 30 calls of `go test -bench -cpu 1`, none dropped. A Linux
container with Go 1.27.4 under Docker Desktop (WSL2 VM, 32 vCPU), kind stopped. Load mark not measured (series before the rule).
Sealing is measured as at `7435107`: the current code also zeroes the frame of the client's seal.
Medians [0.95 interval]:

| Measure | c25519 | GOST | GOST / c25519 |
|---|---|---|---|
| Round trip through 1 / 2 / 3 relays, p50 | 82.7 / 106.6 / 120.6 µs | 150.9 / 224.1 / 300.6 µs | 2.49 [2.43, 2.53] at 3 |
| A node on 1 vCPU, cells per second at saturation | 184 370 | 21 468 | 0.116 [0.116, 0.117] |
| Node CPU per cell, 1 vCPU | 5.41 µs | 46.5 µs | 8.57 [8.54, 8.63] |
| Setup at a node, one onion key | 73.3 µs | 1 607 µs | 21.9 [21.7, 22.1] |
| Setup at a node, two keys (grace period) | 146.3 µs | 3 184 µs | 21.6 [21.5, 21.8] |
| Sealing a cell for 3 hops | 1.31 µs | 22.5 µs | 17.2 [17.1, 17.3] |
| A 3-relay chain in one process, messages per second | 309 880 at 64 flows, not saturated | 58 990, saturated | - |

- Memory locking (`all` against `nolock`; `all` here is offheap, lock, dontdump and zero, the
  measure secret came later) stayed within ±5% in every claim with a verdict: latency at three hops
  and the node at one vCPU on both suites, the chain and the node at two vCPUs on GOST. A setup
  costs 2.2% more with it on c25519. No secmem buffer lies on the path of a cell: the working AEAD
  state of the cell keys is on the Go heap ([LIMITATIONS](docs/en/LIMITATIONS.md),
  [#39](https://github.com/jimichi-org/jimichi/issues/39)), so this measures locking on the setup
  path only.
- With two live onion keys a setup costs 1.99 times one key on c25519 and 1.97 on GOST.
- A CPU here is a guest vCPU; the numbers say nothing about physical cores, a network or a
  cluster. At two and four vCPUs on c25519 neither the node nor the load generator was busy up to
  0.9, so the bound is not identified and those lines have no saturation value.

Full tables, the layer operations by position and the method:
[EXPERIMENT](docs/en/EXPERIMENT.md#block-6-performance-and-primitive-cost), block 6.

## What is measured

| Block | Today | Planned |
|---|---|---|
| Metadata | a traffic correlation attack links flows on the entry link to flows on the last link between relays from cell timings and counts alone; AUC and top-1 accuracy ([Results](#results)), and TPR at FPR 0.01 in the reports, against cover traffic rate, a constant client rate and relays sending on their own clocks, in the echo topology; one level of exponential delay at relays is implemented in `-set paced`, its series is planned ([#249](https://github.com/jimichi-org/jimichi/issues/249)); the conversation topology, two entry links of one conversation through a mailbox, is implemented in `cmd/lab -set conversation` ([EXPERIMENT](docs/en/EXPERIMENT.md), block 1), its series is planned ([#23](https://github.com/jimichi-org/jimichi/issues/23)) | the series of the node delay level ([#249](https://github.com/jimichi-org/jimichi/issues/249)), message size classes ([#68](https://github.com/jimichi-org/jimichi/issues/68)), the series of the conversation topology ([#23](https://github.com/jimichi-org/jimichi/issues/23)) |
| Partial compromise | how often a randomly drawn chain meets rogue nodes, computed and sampled with the client's own choice, that of a client without `-peer` (`cmd/lab -set paths`); what one node knows of the route by its position, derived from the protocol; a lab test with real nodes that a node certified by another CA joins no chain; [cooperative views](#controlled-node-observations) from both suites ([#117](https://github.com/jimichi-org/jimichi/issues/117)) | keeping pairs of honest nodes busy and effects on surviving chains ([#125](https://github.com/jimichi-org/jimichi/issues/125)) |
| Key material | `lab -set keymem`: cooperative exact-byte matching of three client circuit cell keys in exported Go Object payloads, `none` versus `all`, active and after Close; registered series measured ([results](#cooperative-key-memory-results), [EXPERIMENT](docs/en/EXPERIMENT.md), block 4); `-target stretch`: what the password stretch leaves after a container is opened, under four policies, series recorded; its `all` includes runtime/secret, which the `all` of the registered series did not have ([#158](https://github.com/jimichi-org/jimichi/issues/158), EXPERIMENT, block 4) | external memory acquisition, disk/swap searches and other secrets, deferred beyond v0.4.0 ([#192](https://github.com/jimichi-org/jimichi/issues/192)) |
| Client container | `lab -set vault`: whether the area the cover password does not open, or the whole file, tells a two-volume container from a one-volume one or from random bytes, with controls, a trace of file states and integrity cases; series measured on both suites ([results](#client-container-results), [EXPERIMENT](docs/en/EXPERIMENT.md), block 5) | the cost of a guess on GPUs ([#161](https://github.com/jimichi-org/jimichi/issues/161)), filesystem traces ([#162](https://github.com/jimichi-org/jimichi/issues/162)) |
| Forward secrecy | unit tests: a setup cell stops opening once the node releases the onion key it was built for | setup cells recorded by a neighbour attacked with keys taken from node memory, by the age of the recording, unmeasured and deferred beyond v0.4.0 ([#192](https://github.com/jimichi-org/jimichi/issues/192)) |
| Cost | round-trip latency through the chain, the bandwidth multiplier of cover and padding; `lab -set perf` and `-set bench`: latency by hop count from one node, chain and node throughput at saturation, goodput per client, a setup at a node with one and two onion keys, layer operations by position, the cost of memory locking, GOST versus X25519; series measured ([results](#performance-results), [EXPERIMENT](docs/en/EXPERIMENT.md), block 6) | the latency part of block 6 under a network profile ([EXPERIMENT](docs/en/EXPERIMENT.md), "Network profiles") |

Threat modelling follows the FSTEC methodology of 2021-02-05; scenarios are named in plain words.

## System

<p align="center"><a href="docs/en/ARCHITECTURE.md#choice-of-the-chain"><img src="docs/img/chain.gif" width="800" alt="Five relays; a path from the client lights up through three of them, then through other triples, each one a chain of three drawn at random"></a><br><sub>Five relays and chains of three drawn among them, as a client without <code>-peer</code> chooses; a <code>-peer</code> client pins its exit to the mailbox and draws the rest. The lab harness behind the correlation numbers above uses one fixed chain. See <a href="docs/en/ARCHITECTURE.md#choice-of-the-chain">ARCHITECTURE</a>.</sub></p>

## Cryptography

| Suite | Primitives | Checked against |
|---|---|---|
| `c25519`, the default | X25519, XChaCha20-Poly1305, Ed25519; ML-KEM-1024 as well in the link handshake | the conformance tests; signing against RFC 8032; ML-KEM against the Wycheproof vectors |
| `gost`, `-suite gost` | VKO GOST R 34.10-2012, Kuznyechik-MGM, Streebog | the conformance tests; the known-answer examples of its standards |

On `c25519` the link handshake between neighbours is hybrid (X25519 and ML-KEM-1024, the Noise HFS extension): a recorded link does not open while at least one of the two halves holds, under the assumptions of [CRYPTO](docs/en/CRYPTO.md) ("Hybrid link handshake"); there is no ready proof of these exact patterns. `-link-kem none` turns the measure off, and every node and client of a network must be set alike. GOST, circuit setup, the end-to-end layer and the signatures stay classical ([LIMITATIONS](docs/en/LIMITATIONS.md)).

All primitives sit behind a single `CryptoProvider` interface. The default suite keeps results comparable with international work; a difference between the two points at the suite, not at the harness. See [docs/en/CRYPTO.md](docs/en/CRYPTO.md).

## Documentation

- [docs/en/ARCHITECTURE.md](docs/en/ARCHITECTURE.md) - components, message flow, cell format.
- [docs/en/THREAT_MODEL.md](docs/en/THREAT_MODEL.md) - assets, adversaries, threats, deniability.
- [docs/en/CRYPTO.md](docs/en/CRYPTO.md) - the CryptoProvider contract.
- [docs/en/EXPERIMENT.md](docs/en/EXPERIMENT.md) - adversary models, metrics, experiment blocks.
- [docs/en/LIMITATIONS.md](docs/en/LIMITATIONS.md) - what the results do and do not cover.
- [docs/en/GLOSSARY.md](docs/en/GLOSSARY.md) - terms.

## Running the testbed

```
kind create cluster --config deploy/kind/cluster.yaml
make images
kind load docker-image jimichi/relay:dev jimichi/client:dev --name jimichi
kubectl apply -f deploy/base/relay.yaml -f deploy/base/network.yaml
kubectl -n jimichi wait --for=condition=Available deployment -l app=relay --timeout=180s
bash scripts/enroll.sh
kubectl apply -f deploy/base/client.yaml
bash scripts/introduce.sh
```

`make deploy` runs the last five steps. Five relays and two clients appear in the `jimichi` namespace.

<details><summary>Enrollment, chain choice and introduction</summary>

A relay creates its signing key in memory at start and waits for enrollment: `scripts/enroll.sh` builds `cmd/jimichi` and runs `jimichi enroll` on the host, which certifies every relay through a port-forward under a CA that exists only for that run, gives each relay the roster of the certified nodes and stores the CA public key, the anchor, in ConfigMap `jimichi-ca`. The relay then publishes a signed descriptor on port 9100, keeps the verified descriptors of the other roster nodes and extends circuits only to them over authenticated links. After a relay restarts, every relay has to be restarted and enrolled again, since a process takes one certificate and one roster: `kubectl -n jimichi rollout restart deployment -l app=relay`, then `make enroll`.

The clients `client-a` and `client-b` run with `-peer` and keep their queues on the mailbox of `relay-5`: `client-a` sends a message every 2 s, `client-b` answers each. A client lists all five relays and builds a chain of three (`-hops`) that ends on the mailbox. At start it draws its entry at random among the other four, asks that entry for the signed bundles of every listed node, verifies each bundle it gets against the anchor and only then draws the middle hop among the verified nodes. The entry may leave out one listed node, and a bundle that does not verify counts as left out (`-missing`, 1 by default; the bundles of the entry and of the mailbox must verify), which lets a rogue entry narrow the choice ([LIMITATIONS](docs/en/LIMITATIONS.md)). The client does not log the chain. When a circuit ends it dials the same chain again through the same entry, and draws new middle hops only when that chain cannot be dialled, at most twice per process. A client without `-peer` exits after any failure and draws a new chain at its next start; `-fixed-chain` keeps the listed order for measurements that need a known path.

Each client prints only the hash of its contact card at start; the card itself is served on a loopback admin port. `scripts/introduce.sh` restarts both clients, takes each card through a port-forward, checks it against the hash in the log of the same container and hands it to the other client, which pins it for the life of the process. A restarted client is a new identity, so `make enroll`, `make deploy` and `make start` introduce the clients again; `make introduce` does it alone. A client that is offered another card after pinning answers 409 and stops until the operator restarts it.

`make vault-demo` runs the clients with `-vault` for the time of a demonstration (on the development testbed only, not in CI): it checks the locked start, the restart with the same identity and the cover volume, then returns to `deploy/base` ([docs/en/ARCHITECTURE.md](docs/en/ARCHITECTURE.md), "Deployment").

</details>

Aggregated counters go to stdout once a minute and to port 9101 on loopback only, read through a
port-forward:

```
kubectl -n jimichi port-forward deployment/relay-3 9101:9101
curl -s localhost:9101/stats
```

## Layout

<details><summary>Package tree</summary>

```
cmd/          entry points: relay, client, jimichi (testbed CLI), lab
crypto/       CryptoProvider interface
  gost/       GOST suite
  c25519/     X25519 / XChaCha20-Poly1305 / Ed25519 suite
  suite/      picks a suite by name
  secmem/     mlocked, non-dumpable, self-zeroing key buffers
  providertest/ conformance suite both suites must pass
wire/         fixed-size cells, nested layers, counter order
link/         link encryption between neighbours, frames of one size
pki/          node certificates, descriptors and requests, issuing and checking
relay/        relay node
client/       choice of the chain, sending, replies from the exit, cover traffic
noise/        Noise-shaped handshake machine over CryptoProvider
e2e/          end-to-end layer: contact card, KK handshake, hash ratchet
mailbox/      queues of end-to-end records at the exit, in memory only
conversation/ a client's conversation with its contact: requests, window of puts, rebuild
vault/        client container of a constant size with one or two volumes, profile/ for -peer
lab/          run harness and observer, metrics/, scenario/ (a recipient forging a
              conversation); report/ is a placeholder
web/          testbed dashboard, planned (#21), a placeholder package today
deploy/       kind/ cluster configurations and base/ manifests of the testbed
docs/         documentation, en/ and ru/
```

</details>

## Requirements

Go 1.27.5. Memory locking and dump prevention are Linux-only; other platforms build against stubs
that report memory as unlocked, so a node refuses to start there. The cooperative `keymem` assay
requires Linux/amd64, exactly Go 1.27.5 and working mlock; unsupported or unavailable observations
are explicit failures, not zero-match results ([EXPERIMENT](docs/en/EXPERIMENT.md), block 4).
Docker and kind for the testbed; a Compose setup for development is planned
([#22](https://github.com/jimichi-org/jimichi/issues/22)).

## Cite

Cite with [CITATION.cff](CITATION.cff), which GitHub offers as "Cite this repository", or with DOI [10.5281/zenodo.23001699](https://doi.org/10.5281/zenodo.23001699).

## License

AGPL-3.0-or-later. See [LICENSE](LICENSE).
