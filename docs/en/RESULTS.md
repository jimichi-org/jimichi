# Measurement results

English | [Русский](../ru/RESULTS.md)

Every number belongs to the revision named next to it; none of them is a result of the current release.
The method is in [EXPERIMENT](EXPERIMENT.md), the limits in [LIMITATIONS](LIMITATIONS.md).

| Series | Revision | Topology |
|---|---|---|
| [Correlation attack](#results), its [bounds](#bounds-of-these-numbers) | `8a7b140`, paths `2078098` | echo |
| [Network profiles](#network-profile-results) | `8b7b963` | echo |
| [Timing mark](#timing-mark-results) | `f0f1885` | echo |
| [Key memory](#cooperative-key-memory-results) | `eddddb2` | echo of three relays |
| [Password stretch](#password-stretch-results) | `cae1ad0` | none |
| [Client memory, the e2e target](#client-memory-results-plaintext-and-the-fetch-capability) | `db6b029` | `-peer` conversation through the mailbox |
| [Node observations](#controlled-node-observations) | c25519 `ee804c8`, GOST `8a7b140` | node views, echo and `-peer` |
| [Client container](#client-container-results) | `28e5ca4` | none |
| [Performance](#performance-results) | `7435107` | echo, benchmarks |

Commands: [Reproduce](#reproduce). What is measured today and what is planned: [What is measured](#what-is-measured).

## Results

Every series below that has a link was recorded over the classical one; all but the client memory series (`db6b029`) with handshake messages of 528 bytes, that one with the sealed messages of 2112 bytes. On c25519 the link is now hybrid, and on both suites the messages take 2112 bytes with the first one sealed; the cost of either has not been measured ([EXPERIMENT](EXPERIMENT.md#the-link-of-the-testbed)).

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
  <source media="(prefers-color-scheme: dark)" srcset="../img/tradeoff-en-dark.png">
  <img alt="Attack AUC against bandwidth between relays and against round-trip latency, for cover on top, a constant rate at the client and relays on their own clocks" src="../img/tradeoff-en-light.png">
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
- At a constant client rate, the 10 ms AUC medians were 0.932-0.987 across the tested periods of
  `rates` and 0.922-0.988 over the three sets, the lowest in `main` at 50 ms.
  With 100 ms windows, the median was 0.500 at client periods of 25, 50 and 100 ms, where the
  observation window contains whole periods and scores tie. The other medians were 0.767-0.947 in
  `rates` and 0.767-0.967 over the three sets, the highest in `paced` at 35 ms.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../img/window-en-dark.png">
  <img alt="Attack AUC against the client's cell period for a 10 ms and a 100 ms window" src="../img/window-en-light.png">
</picture>

- With relay clocks, AUC medians for `relay-*` and `both-*` were 0.434-0.566 across both windows.
  Four of eight medians lay outside 0.45-0.55. These five-run configurations remain descriptive.
  In 36 of 40 recorded windows the single-run 95% interval included 0.5. One interval was above
  0.5 and three were below it.
  - Relay-only median round trips were 178 ms at a 66.5 ms relay period and 81 ms at a 33.25 ms
    period, about 2.4-2.7 relay periods. Relay clocks send on each link at a constant rate.
    In `both-*` the relay period is 5% shorter than the client period.

- The choice of the chain (paths, 3 of 5 nodes, 100000 draws each): by the choice rule of the testbed's echo client, one chain from full mirrors, with one rogue node 0.599 of the chains include it (0.600 by the model); with two, 0.900 include at least one (0.900) and 0.100 have both entry and exit rogue (0.100), each within one standard error of the model value. The client pins its exit to the mailbox, and its shares are in the pinned-exit table of block 3. A rogue entry that leaves out a node and the rebuilds of the client change the shares as well ([EXPERIMENT](EXPERIMENT.md), block 3; [LIMITATIONS](LIMITATIONS.md)).

### Bounds of these numbers

- One process on loopback, not the kind testbed: no network delay, no certificates, onion key rotation or per-address limits, and anonymous links between relays; the network profiles lan, wan30 and wan100 now exist (netem in a netns holder, `NET_PROFILES=... bash scripts/sweep.sh`, [EXPERIMENT](EXPERIMENT.md), "Network profiles"), these tables stay series on the bare loopback; the series over the profiles is a table of its own ([network profile results](#network-profile-results)).
- Echo topology: the last relay echoes every message, so the conversation of two clients through a mailbox is not in these numbers; the conversation topology is implemented in `cmd/lab -set conversation` ([EXPERIMENT](EXPERIMENT.md), block 1), and its series is planned ([#23](https://github.com/jimichi-org/jimichi/issues/23)).
- 5 runs per point: no difference is claimed as significant; the full series of thirty runs per point is still to come ([#23](https://github.com/jimichi-org/jimichi/issues/23)).
- The attack is the baseline one: it counts cells only and ranks pairs of flows by Pearson correlation of the counts per window, on the forward direction only and with no time shift; on `fixed-*` the nodes forward at once and a window blurs the constant lag between an entry frame and an exit frame, so these rows read as a lower bound of linking ([LIMITATIONS](LIMITATIONS.md)); the moments the connections of a circuit open and close match along the chain and are not part of it yet ([#43](https://github.com/jimichi-org/jimichi/issues/43)); a learned correlator is implemented, its series is planned ([#67](https://github.com/jimichi-org/jimichi/issues/67)); a separate timing-mark series is measured ([#116](https://github.com/jimichi-org/jimichi/issues/116), [results](#timing-mark-results)).
- The observer watches two links and does not model the entry node, which sees the client's cells directly; whether a constant client rate hides from it the moments the client sends is not measured yet: the cell distinguisher is in place ([EXPERIMENT](EXPERIMENT.md), block 7) and its series is planned ([#23](https://github.com/jimichi-org/jimichi/issues/23)).
- No-protection median round trips across the three sets ranged from 0.130 to 0.157 ms.
  The submillisecond differences reflect this fixture and host.
- The series retained all 110 captures, including 169 unanswered messages across ten 200 ms
  constant-rate captures. There were no circuit closures, resource-limited captures or drops.
  The kind cluster was stopped. Reports record VM load, seeds and revision. Load mark not measured (series before the rule). Earlier runs
  on the same configuration showed run-to-run variation. [LIMITATIONS](LIMITATIONS.md).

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
  only in words. Load mark not measured (series before the rule). [EXPERIMENT](EXPERIMENT.md#network-profiles),
  [LIMITATIONS](LIMITATIONS.md).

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
- Run from Git Bash on Windows, `scripts/sweep.sh` keeps a host load record `hostload-<stamp>.log` and its clock verdict `hostload-<stamp>.clock` next to the reports, and waits `SWEEP_SETTLE` seconds (60) after the image build before the first set; `HOSTLOAD=off` runs without the record, and a series on this host runs with it until the measure H is accepted: the host limit is provisional till then, and host marks are not to be used ([EXPERIMENT](EXPERIMENT.md#accepting-the-measure-h), "Accepting the measure H"). The main, rates, paced, cover, conversation and silent sets mark runs with foreign load and print medians with and without them; the events set marks them too and prints how many runs named the target, with and without the marked ones ([EXPERIMENT](EXPERIMENT.md#host-load), "Host load").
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
and method are in [EXPERIMENT](EXPERIMENT.md), block 2. These numbers retain their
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
[EXPERIMENT](EXPERIMENT.md), block 4.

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

## Password-stretch results

Topology: none, a container opened in a process of its own, `cae1ad0`.

What is left of a container password after the container is opened: exact contiguous bytes of the
password, of the state of its stretch and of the stretched key W in the memory of the process
itself. Go 1.27.4 with GOEXPERIMENT=runtimesecret, linux/amd64 in a Docker container, seed 1, one
run per suite, 720 of 720 trials evaluated. Processes with a match out of 30 in the wider of the two
views (R2), at the points opened / closed-now / closed-1s, one number where the three agree:

| Suite | Policy | password | stretch state | W |
|---|---|---|---|---|
| c25519 | none | 30 | 22 / 28 / 29 | 30 |
| c25519 | all | 0 | 0 | 0 |
| GOST | none | 30 | 30 | 30 |
| GOST | all | 0 | 0 | 0 |

- Zero of 30 does not rule out a share up to 0.114 (Wilson interval at 0.95).
- The secmem buffers lie outside both views, so a part of the difference is exclusion from the view.
  The Argon2id matrix, swap and transformed states were not searched. This is not external acquisition.
- The host load was not recorded in this series.

The policies in between, the second view and the bounds:
[EXPERIMENT](EXPERIMENT.md#results-of-the-stretch-target), block 4.

## Client memory results: plaintext and the fetch capability

Topology: a conversation of two clients through three relays and the mailbox, one host, `db6b029`.

What is left in the memory of a `-peer` client after one message each way: exact contiguous bytes of the
fetch capability F (`fetch`), of the received body (`body_in`) and of the sent body (`body_out`).
Plan: 2 suites x 4 policies x 4 endpoints x 30 repeats = 960 fresh processes, the conditions shuffled
within every repeat; 960 of 960 evaluated, no exclusions. Measured 2026-12-29 from clean commit
[`db6b0298b33de4ff7fe128eac1fd964633eda8d8`](https://github.com/jimichi-org/jimichi/commit/db6b0298b33de4ff7fe128eac1fd964633eda8d8),
Go 1.27.5 with GOEXPERIMENT=runtimesecret, linux/amd64 in a Docker container, seed 1, one run per suite:

```
lab -set keymem -target e2e -suite c25519 -repeats 30 -seed 1 -rev <sha> -out artifacts
lab -set keymem -target e2e -suite gost   -repeats 30 -seed 1 -rev <sha> -out artifacts
```

Policies: `none` is no measure, Z = `offheap,lock,dontdump,zero`, S = `offheap,lock,dontdump,secret`, `all`
is the five measures together. Views: R1 is the export of the Go heap, R2 the resident private pages of the
process. The method: [EXPERIMENT](EXPERIMENT.md#the-e2e-target-end-to-end-plaintext-and-the-fetch-capability),
block 4.

| Endpoint | State of the client at the snapshots |
|---|---|
| `exchanged` | both bodies delivered, the conversation goes on |
| `closed-now` | the conversation and the identity closed, F released |
| `closed-1s` | the same, at least one second later |
| `closed-gc` | closed, then one forced garbage collection |

Under Z and `all` none of the three features was observed: 0 of 30 processes at every endpoint, in both
views and on both suites. The tables give the rest: processes with a match out of 30,
`fetch / body_in / body_out`.

Suite c25519, no natural garbage collection in any process:

| Policy | View | exchanged | closed-now | closed-1s | closed-gc |
|---|---|---|---|---|---|
| none | R1 | 30 / 30 / 30 | 30 / 30 / 30 | 30 / 30 / 30 | 0 / 0 / 0 |
| none | R2 | 30 / 30 / 30 | 30 / 30 / 30 | 30 / 30 / 30 | 30 / 30 / 30 |
| S | R1 | 30 / 30 / 30 | 30 / 30 / 30 | 30 / 30 / 30 | 0 / 0 / 0 |
| S | R2 | 30 / 30 / 30 | 30 / 30 / 30 | 30 / 30 / 30 | 30 / 0 / 0 |

Suite GOST, 8 or 9 natural collections per process:

| Policy | View | exchanged | closed-now | closed-1s | closed-gc |
|---|---|---|---|---|---|
| none | R1 | 30 / 30 / 30 | 30 / 30 / 30 | 30 / 30 / 30 | 0 / 0 / 0 |
| none | R2 | 30 / 30 / 30 | 30 / 30 / 30 | 30 / 30 / 30 | 30 / 16 / 21 |
| S | R1 | 30 / 30 / 25 | 30 / 30 / 29 | 28 / 30 / 27 | 0 / 0 / 0 |
| S | R2 | 30 / 30 / 25 | 30 / 30 / 29 | 30 / 30 / 27 | 22 / 0 / 0 |

The Wilson interval at level 0.95 for one cell: 0 of 30 [0, 0.114], 16 [0.361, 0.698], 21 [0.521, 0.833],
22 [0.556, 0.858], 25 [0.664, 0.927], 27 [0.744, 0.965], 28 [0.787, 0.982], 29 [0.833, 0.994],
30 [0.886, 1]. Controls in every cell: `live_marker`, a marker held in memory that must be found, 30 of 30;
`negative`, a pattern never placed in the memory of the process, 0 of 30.

| Hypothesis ([EXPERIMENT](EXPERIMENT.md#the-e2e-target-end-to-end-plaintext-and-the-fetch-capability)) | Outcome on both suites |
|---|---|
| H1, none | holds: all three features 30 of 30 at the first three endpoints, in both views. Of library copies only `body_in` says anything: under none the secmem buffers of F and of the outbox lie on the heap and are not zeroed on close, so a match of `fetch` and `body_out` at `exchanged` is given in advance and at `closed-now` and `closed-1s` can be the same buffer |
| H2, Z | not refuted: the bodies 0 of 30 at every endpoint, `fetch` 0 of 30 at the `closed-*` ones; upper bound 0.114 per cell |
| H3, S | holds: `fetch` above zero at the first three endpoints; the bodies 0 of 30 at `closed-gc`, while `body_in` under none in R2 at the same endpoint is 30 on c25519 and 16 on GOST |
| H4, all | not refuted: the same zeroes as under Z, the same upper bound |

What H1 and H3 call possible cannot be refuted, so it does not count as a confirmation. Trial runs of
16 to 60 processes per suite came before the series, on 2026-12-23 and 2026-12-28. The earliest had no
`closed-gc` endpoint. In every trial run whose report is kept, none of the three features shows under Z or
`all`. The wording
changed before the series, but after the earliest trial runs:
- on 2026-12-23 `closed-gc` was added with its part of H1-H4, and `fetch` under Z and `all` went from possible
  (under `all` only on GOST) to zero, since the QueueID hash no longer keeps a copy of its input;
- H2 and H4 were narrowed on 2026-12-23: `fetch` at `exchanged` stopped being decisive. It is 0 of 30 there too;
- H1 and H3 were made more precise on 2026-12-24, when the outbox moved to secmem, which under none lies on the
  heap: the caveat of H1 covers `body_out` too, and H3 compares with none by `body_in` alone. Under none in R2 at
  `closed-gc` both bodies are found.

So the earlier wordings have the same outcome. The trial runs of 2026-12-28 changed no hypothesis.

What follows:
- the measure secret alone is not enough for F: copies stay after the close and after a forced collection
  (30 and 22 of 30 in R2). With zero on they were not observed;
- under S both bodies fell to 0 of 30 only after the forced collection; this agrees with secret erasing
  what a collection frees. On c25519, with no collection, they show in 30 of 30 processes one second after the
  close as well;
- the conclusion on erasing under S rests on `body_in` in R2 alone: under none `body_out` and `fetch`
  include secmem buffers on the heap that are not zeroed, so 22 instead of 30 for `fetch` on GOST cannot
  be attributed to secret;
- on GOST the comparison is weaker: under none in R2 at `closed-gc` `body_in` does not show in 14 of 30
  processes without secret too. A diagnostic of the same cell under S speaks for erasing: an object freed
  outside Secret (`dead_marker`) still shows in 20 of 30 processes, `body_in` in 0 of 30;
- what secret adds with zero on (all - Z) the series does not show: both terms are zero everywhere.

Bounds:
- a zero means "not observed", it does not prove erasure. Endpoints, views and features are not pooled into
  one sample. A zero in R1 at `closed-gc` says nothing of erasing: it is there under none too, where R2 of
  the same processes finds copies;
- the suites are not compared as ciphers: their processes had different numbers of collections, and the
  series ran one after the other;
- `closed-1s` does not test ageing: a collection ran within that second in 3 of 240 processes, all on GOST;
- on GOST at the first three endpoints it is unknown whether a whole collection ran after both copies of
  the bodies appeared, so the cause of the missing `body_out` under S is not determined;
- only exact contiguous copies are searched, no keys, registers or swap. The process takes the snapshot
  itself, this is not external acquisition. The buffers under dontdump lie outside both views, so the
  difference between none and the other policies partly means exclusion from the view. At `exchanged` the live F
  is in such a buffer, and a zero there does not mean that F is absent from the memory of the client;
- one message each way, 6 or 7 requests, one host, one build, classical link and end-to-end handshakes, no
  renewal of the keys. On c25519 neither handshake is the client's default. The contributions of offheap,
  lock and dontdump are not separated.

The binary digests in the manifests differ because each suite hashes with its own function, which the manifest
does not name; the binary is the same. SHA-256 (c25519)
`9849f45de3e9ac0e2d90f21289ec6a0e0c161e23748a44ce873e16c41c58402d`, Streebog (GOST)
`7b538b2fad2a8dc30963ab47d5ac4c02966ad3703d59d96842f3f839fc59715a`. Host CPU load during the series: median
2% on both suites, maximum 11% (c25519) and 13% (GOST).

## Controlled node observations

Block 3 uses registered cooperative views on the project's loopback testbed. The c25519 series
uses `ee804c8` and the GOST series uses `8a7b140`, with separate binaries and registration
histories. [Protocol and provenance](EXPERIMENT.md#recorded-controlled-node-results).

Topology: registered node views, echo and `-peer` through a mailbox; c25519 `ee804c8`, GOST `8a7b140`.

The `-peer` runs used the classical end-to-end handshake and the record layer of their revisions. On
c25519 a client now defaults to the hybrid handshake, and its cost has not been measured. New `-peer`
rows are not compared with these without a new series
([EXPERIMENT](EXPERIMENT.md#the-end-to-end-layer-of-the-testbed)).

| Suite | Primary runs, compromise / collude / mailbox | Planned units |
|---|---|---|
| c25519 | 321 / 270 / 120 | 10272 / 3150 / 1920 |
| GOST | 33 / 27 / 20 | 673 / 216 / 320 |

On c25519, all 13 Compromise intervals fit the registered model tolerance of ±0.05. Joint used the
original two c25519 Primary reports. Holm adjustment at family alpha 0.05 rejected six of ten
nondegenerate comparisons. Three comparisons were degenerate. GOST reports the descriptive
series, including two declared Compromise cases without a partner. Its model and difference
families each retain 13 `null/unsupported` positions. The results apply to the declared views,
features and workloads. [LIMITATIONS](LIMITATIONS.md).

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
[CRYPTO](CRYPTO.md), "Container", and covers only generated passwords of at least 80 bits.

Topology: none, opens of a container file in one process, `28e5ca4`.

The cost of a password guess (30 opens per password, one process, CPU only):

| Suite | Stretch | Wrong open, core-s median (p95) | Wall s median (p95) | Guesses per core-second | H = 80, expected 2^79 guesses, one core |
|---|---|---|---|---|---|
| c25519 | argon2id t=3 m=64MiB p=4 | 0.141 (0.146) | 0.040 (0.041) | 7.1 | 8.5e22 core-s, 2.7e15 years |
| GOST | pbkdf2 hmac-streebog-512 c=2600 | 0.080 (0.083) | 0.080 (0.082) | 12.4 | 4.9e22 core-s, 1.5e15 years |

A GOST guess costs 0.57 of an Argon2id guess, outside the 0.8-1.25 target of its iteration count
([#229](https://github.com/jimichi-org/jimichi/issues/229)). Core-seconds are vCPU-seconds of a WSL2 VM. The cost
on GPUs is not measured ([LIMITATIONS](LIMITATIONS.md)). Method and conditions:
[EXPERIMENT](EXPERIMENT.md#block-5-client-container-adversaries-a5-and-a6), block 5.

## Performance results

Topology: echo, one process on loopback, and go test benchmarks, `7435107`.

Block 6 measures what the protection costs on both suites. Measured at
[`7435107`](https://github.com/jimichi-org/jimichi/commit/743510791289422bc2b1f07d28785e99287bf656):
`cmd/lab -set perf`, 30 repeats, seed 2, 2760 runs (2749 clean, 11 noisy out of the medians, 0
stalled); the relay and wire benchmarks, 30 calls of `go test -bench -cpu 1`, none dropped. A Linux
container with Go 1.27.4 under Docker Desktop (WSL2 VM, 32 vCPU), kind stopped. Load mark not measured (series before the rule).
Sealing is measured as at `7435107`: the current code also zeroes the frame of the client's seal.
So is the GOST setup: its key agreement now multiplies by a longer number, new at every call.
The rows of setup at a node leave out the measure secret, under which a node now opens a setup.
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
  state of the cell keys is on the Go heap ([LIMITATIONS](LIMITATIONS.md),
  [#39](https://github.com/jimichi-org/jimichi/issues/39)), so this measures locking on the setup
  path only.
- With two live onion keys a setup costs 1.99 times one key on c25519 and 1.97 on GOST.
- A CPU here is a guest vCPU; the numbers say nothing about physical cores, a network or a
  cluster. At two and four vCPUs on c25519 neither the node nor the load generator was busy up to
  0.9, so the bound is not identified and those lines have no saturation value.

Full tables, the layer operations by position and the method:
[EXPERIMENT](EXPERIMENT.md#block-6-performance-and-primitive-cost), block 6.

## What is measured

| Block | Today | Planned |
|---|---|---|
| Metadata | a traffic correlation attack links flows on the entry link to flows on the last link between relays from cell timings and counts alone; AUC and top-1 accuracy ([Results](#results)), and TPR at FPR 0.01 in the reports, against cover traffic rate, a constant client rate and relays sending on their own clocks, in the echo topology; one level of exponential delay at relays in `-set paced`, series recorded; its numbers are only in [EXPERIMENT](EXPERIMENT.md#results-of-the-node-delay-level), because the host load was not measured; the conversation topology, two entry links of one conversation through a mailbox, is implemented in `cmd/lab -set conversation` ([EXPERIMENT](EXPERIMENT.md), block 1), its series is planned ([#23](https://github.com/jimichi-org/jimichi/issues/23)) | message size classes ([#68](https://github.com/jimichi-org/jimichi/issues/68)), the series of the conversation topology ([#23](https://github.com/jimichi-org/jimichi/issues/23)) |
| Partial compromise | how often a randomly drawn chain meets rogue nodes, computed and sampled by the choice rule of the testbed's echo client (`cmd/lab -set paths`); the client pins its exit to the mailbox, and its shares are in the pinned-exit table of block 3 ([EXPERIMENT](EXPERIMENT.md)); what one node knows of the route by its position, derived from the protocol; a lab test with real nodes that a node certified by another CA joins no chain; [cooperative views](#controlled-node-observations) from both suites ([#117](https://github.com/jimichi-org/jimichi/issues/117)) | keeping pairs of honest nodes busy and effects on surviving chains ([#125](https://github.com/jimichi-org/jimichi/issues/125)) |
| Key material | `lab -set keymem`: cooperative exact-byte matching of three client circuit cell keys in exported Go Object payloads, `none` versus `all`, active and after Close; registered series measured ([results](#cooperative-key-memory-results), [EXPERIMENT](EXPERIMENT.md), block 4); `-target stretch`: what the password stretch leaves after a container is opened, under four policies, series recorded; its `all` includes runtime/secret, which the `all` of the registered series did not have ([#158](https://github.com/jimichi-org/jimichi/issues/158), EXPERIMENT, block 4); `-target e2e`: the plaintext of a record and the fetch capability in a `-peer` client, series measured ([results](#client-memory-results-plaintext-and-the-fetch-capability), [#254](https://github.com/jimichi-org/jimichi/issues/254)) | external memory acquisition, disk/swap searches and other secrets, deferred beyond v0.4.0 ([#192](https://github.com/jimichi-org/jimichi/issues/192)) |
| Client container | `lab -set vault`: whether the area the cover password does not open, or the whole file, tells a two-volume container from a one-volume one or from random bytes, with controls, a trace of file states and integrity cases; series measured on both suites ([results](#client-container-results), [EXPERIMENT](EXPERIMENT.md), block 5) | the cost of a guess on GPUs ([#161](https://github.com/jimichi-org/jimichi/issues/161)), filesystem traces ([#162](https://github.com/jimichi-org/jimichi/issues/162)) |
| Forward secrecy | unit tests: a setup cell stops opening once the node releases the onion key it was built for | setup cells recorded by a neighbour attacked with keys taken from node memory, by the age of the recording, unmeasured and deferred beyond v0.4.0 ([#192](https://github.com/jimichi-org/jimichi/issues/192)) |
| Cost | round-trip latency through the chain, the bandwidth multiplier of cover and padding; `lab -set perf` and `-set bench`: latency by hop count from one node, chain and node throughput at saturation, goodput per client, a setup at a node with one and two onion keys, layer operations by position, the cost of memory locking, GOST versus X25519; series measured ([results](#performance-results), [EXPERIMENT](EXPERIMENT.md), block 6) | the latency part of block 6 under a network profile ([EXPERIMENT](EXPERIMENT.md), "Network profiles") |

Threat modelling follows the FSTEC methodology of 2021-02-05; scenarios are named in plain words.
