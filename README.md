<p align="center"><picture>
  <source media="(prefers-color-scheme: dark) and (min-width: 768px) and (prefers-reduced-motion: no-preference)" srcset="docs/img/readme/banner-en-dark.svg">
  <source media="(prefers-color-scheme: dark) and (min-width: 768px)" srcset="docs/img/readme/banner-en-dark.svg#still">
  <source media="(prefers-color-scheme: dark) and (prefers-reduced-motion: no-preference)" srcset="docs/img/readme/banner-en-dark-narrow.svg">
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/readme/banner-en-dark-narrow.svg#still">
  <source media="(max-width: 767px) and (prefers-reduced-motion: no-preference)" srcset="docs/img/readme/banner-en-light-narrow.svg">
  <source media="(max-width: 767px)" srcset="docs/img/readme/banner-en-light-narrow.svg#still">
  <source media="(prefers-reduced-motion: reduce)" srcset="docs/img/readme/banner-en-light.svg#still">
  <img src="docs/img/readme/banner-en-light.svg" width="100%" alt="jimichi: messages that don't say who talks to whom, the goal of a research prototype on a local testbed. A shield: bursts go in, an even beat comes out">
</picture></p>

<p align="center">
  <a href="https://jimichi.org">jimichi.org</a> · <a href="#what-the-measurements-show">Results</a> · <a href="#documentation">Docs</a> · English | <a href="README.ru.md">Русский</a>
</p>

<p align="center">
  <a href="https://github.com/jimichi-org/jimichi/actions/workflows/ci.yml"><img src="https://github.com/jimichi-org/jimichi/actions/workflows/ci.yml/badge.svg" alt="ci"></a>
  <a href="https://github.com/jimichi-org/jimichi/releases/latest"><img src="https://img.shields.io/github/v/release/jimichi-org/jimichi" alt="release"></a>
  <a href="https://doi.org/10.5281/zenodo.23001699"><img src="https://zenodo.org/badge/DOI/10.5281/zenodo.23001699.svg" alt="DOI"></a>
</p>

Encryption covers what you say. jimichi works on what is left, who talks to whom and when, and ships the attack that measures how much of it still shows.

> A research prototype on a local testbed. It has no public network, do not trust it with real conversations.

<a id="timing-mark-results"></a><a id="cooperative-key-memory-results"></a><a id="performance-results"></a>

<p align="center"><picture>
  <source media="(prefers-color-scheme: dark) and (min-width: 768px)" srcset="docs/img/readme/facts-en-dark.svg">
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/readme/facts-en-dark-narrow.svg">
  <source media="(max-width: 767px)" srcset="docs/img/readme/facts-en-light-narrow.svg">
  <img src="docs/img/readme/facts-en-light.svg" width="100%" alt="Three cards. Timing marks traced to the right flow: 40 of 40 without relay clocks, 0 of 40 with them. Processes where a memory search still found the password: 30 of 30 without the measures, 0 of 30 with all of them. Median round trip through three relays without delays: 120.6 microseconds">
</picture></p>

<sub>One host, a Linux container, no real network. The round trip is to an echo service, its revision is not the one of the table below. Each number belongs to [its own revision](docs/en/RESULTS.md), none is a result of the current release. First card: at 75 ms the circuits closed, and the 66.5 ms of the table below was not tested against marks. Second card: the search does not look into the locked buffers, so part of the drop is what it cannot see; it is about the password only, copies of cell keys [were still found](docs/en/RESULTS.md#cooperative-key-memory-results). Tables: [timing mark](docs/en/RESULTS.md#timing-mark-results), [password](docs/en/RESULTS.md#password-stretch-results), [round trip](docs/en/RESULTS.md#performance-results). The attack of the first card looks at cells only. Connections opening and closing also link the ends of a circuit, see [LIMITATIONS](docs/en/LIMITATIONS.md).</sub>

<a id="system"></a>

## How it works

Pink marks what an observer can use, here and in every picture.

<p align="center"><picture>
  <source media="(prefers-color-scheme: dark) and (min-width: 768px) and (prefers-reduced-motion: no-preference)" srcset="docs/img/readme/path-en-dark.svg">
  <source media="(prefers-color-scheme: dark) and (min-width: 768px)" srcset="docs/img/readme/path-en-dark.svg#still">
  <source media="(prefers-color-scheme: dark) and (prefers-reduced-motion: no-preference)" srcset="docs/img/readme/path-en-dark-narrow.svg">
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/readme/path-en-dark-narrow.svg#still">
  <source media="(max-width: 767px) and (prefers-reduced-motion: no-preference)" srcset="docs/img/readme/path-en-light-narrow.svg">
  <source media="(max-width: 767px)" srcset="docs/img/readme/path-en-light-narrow.svg#still">
  <source media="(prefers-reduced-motion: reduce)" srcset="docs/img/readme/path-en-light.svg#still">
  <img src="docs/img/readme/path-en-light.svg" width="100%" alt="A message goes from you through three relays to your contact. It starts with three layers and each relay takes one off. Relay 1 sees you and relay 2, relay 2 sees relays 1 and 3, relay 3 keeps the mailbox and sees relay 2 and two linked queues. None of them sees the text">
</picture></p>

- **Three relays, drawn at random.** The client draws the chain from the nodes it lists; in a conversation the last one is fixed, it holds the mailbox. Each relay takes off one layer and sees only its neighbours.
- **One size.** Real and cover cells have the same size and header on the way to the exit. A message has to fit in one cell, a longer one is refused.
- **Keys in memory only.** Session keys are ephemeral and kept in locked buffers that are wiped after use. The copies that the crypto libraries keep on the ordinary heap are not covered: only locking the whole process, the default of a relay and a flag of the client, keeps them out of swap ([LIMITATIONS](docs/en/LIMITATIONS.md)). A relay writes nothing to disk itself, and once it runs the kernel enforces that.
- **A mailbox that cannot read.** Two clients talk through queues on the last relay, under an end-to-end layer of their own. The mailbox can tell that the two queues belong together.

<a id="results"></a><a id="network-profile-results"></a><a id="bounds-of-these-numbers"></a>

## What the measurements show

An observer counts frames where a flow enters the chain and on the last link between relays, then looks for pairs that move together.

<p align="center"><picture>
  <source media="(prefers-color-scheme: dark) and (min-width: 768px)" srcset="docs/img/readme/trace-en-dark.svg">
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/readme/trace-en-dark-narrow.svg">
  <source media="(max-width: 767px)" srcset="docs/img/readme/trace-en-light-narrow.svg">
  <img src="docs/img/readme/trace-en-light.svg" width="100%" alt="Frames per 100 ms of the same flow in two recorded runs, at the entry and at the exit. Without protection the exit repeats the entry, AUC 1.000. With relays on their own clocks the exit is even, AUC 0.531, where 0.5 is guessing">
</picture></p>

**Extra traffic did not stop this attack. Relays that send on their own clocks brought it close to guessing, for about three times the bandwidth or more and a slower round trip.**

<p align="center"><picture>
  <source media="(prefers-color-scheme: dark) and (min-width: 768px)" srcset="docs/img/readme/price-en-dark.svg">
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/readme/price-en-dark-narrow.svg">
  <source media="(max-width: 767px)" srcset="docs/img/readme/price-en-light-narrow.svg">
  <img src="docs/img/readme/price-en-light.svg" width="100%" alt="Attack AUC against bandwidth between relays, with the median round trips beside the points. Cover on top stays at 1.0, a constant rate at the client at 0.93 to 0.96, relay clocks at 0.53 to 0.57 for three to six times the bandwidth and 81 to 226 ms">
</picture></p>

| Protection | AUC | Bandwidth | Round trip, ms |
|---|---|---|---|
| none | 1.000 | x1.00 | 0.131 |
| cover on top of messages, +2x | 1.000 | x2.99 | 0.115 |
| constant rate at the client, 70 ms | 0.943 | x2.85 | 48 |
| relay clocks, 66.5 ms | 0.531 | x3.00 | 178 |

These attacks look at cells only. Connections opening and closing also link the ends of a circuit, see [LIMITATIONS](docs/en/LIMITATIONS.md).

<sub>Medians of five 30 s runs, 10 ms window, loopback, classical link, revision 8a7b140. Load mark not measured (series before the rule). Echo topology: a conversation through the mailbox is not in these numbers. Descriptive: single runs with relay clocks at 66.5 ms ranged 0.263-0.641. The attack is a baseline, without a time shift or a learned model. The client-rate points come from one set, over all three sets the medians were 0.922-0.988; the chart leaves out the 200 ms rate, AUC 0.987 and a 914 ms round trip. Under [emulated delay and loss](docs/en/RESULTS.md#network-profile-results), a separate series: 1.000 without protection, 0.426-0.573 with relay clocks alone, both windows. Tables and bounds: [RESULTS](docs/en/RESULTS.md#results).</sub>

<a id="cryptography"></a>

## Two locks on every link

<p align="center"><picture>
  <source media="(prefers-color-scheme: dark) and (min-width: 768px) and (prefers-reduced-motion: no-preference)" srcset="docs/img/readme/locks-en-dark.svg">
  <source media="(prefers-color-scheme: dark) and (min-width: 768px)" srcset="docs/img/readme/locks-en-dark.svg#still">
  <source media="(prefers-color-scheme: dark) and (prefers-reduced-motion: no-preference)" srcset="docs/img/readme/locks-en-dark-narrow.svg">
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/readme/locks-en-dark-narrow.svg#still">
  <source media="(max-width: 767px) and (prefers-reduced-motion: no-preference)" srcset="docs/img/readme/locks-en-light-narrow.svg">
  <source media="(max-width: 767px)" srcset="docs/img/readme/locks-en-light-narrow.svg#still">
  <source media="(prefers-reduced-motion: reduce)" srcset="docs/img/readme/locks-en-light.svg#still">
  <img src="docs/img/readme/locks-en-light.svg" width="100%" alt="Two padlocks on one recorded link, X25519 and ML-KEM-1024. If only one of them falls the recording stays closed, if both fall it opens">
</picture></p>

Neighbours agree on a link key with X25519 and ML-KEM-1024 together. Whoever records the link today has to break both to open it later, under the assumptions of [CRYPTO](docs/en/CRYPTO.md). This is about the recording alone: a memory image of a node taken soon after can open it, and there is no ready proof of these exact patterns.

The end-to-end handshake of two `-peer` clients is hybrid in the same way: it covers the content of a recorded conversation, not the fact of it. All this is the default suite only. Circuit setup, signatures and the GOST suite are still classical, and the cost of the hybrid handshakes is not measured.

<a id="running-the-testbed"></a><a id="requirements"></a>

## Try it

You need Docker with a linux/amd64 engine, kind, kubectl, make, bash, curl and Go 1.27.5.

```
git clone https://github.com/jimichi-org/jimichi && cd jimichi
make up      # kind cluster, five relays, two clients
make stats   # aggregated counters of the relays
make down    # remove the cluster
```

The attack needs no cluster and writes its reports to `artifacts/`:

```
# without relay clocks, about 12 minutes
make sweep
# with relay clocks
bash scripts/sweep.sh -set paced -flows 10 -duration 30s -repeats 3 -bins 10ms,100ms
```

`make up` ends with checks: a round trip through the mailbox, and a client with a foreign trust anchor that refuses the chain. Memory locking is Linux only: with the default settings a relay refuses to start elsewhere. Deployment in detail: [ARCHITECTURE](docs/en/ARCHITECTURE.md#deployment).

A relay by default lets no page of its process reach swap (`-keymem all,lockall`), and for that it needs an unlimited `RLIMIT_MEMLOCK`: `--ulimit memlock=-1` in Docker, `LimitMEMLOCK=infinity` in systemd. Without such a limit `-keymem all` remains, and then swap is better off:

- Linux: `sudo swapoff -a`, check with `swapon --show`, which should print nothing; the same on a CI runner
- WSL2: `swap=0` in the `[wsl2]` section of `.wslconfig`; this does not cover the page file of Windows itself

`bash scripts/swapcheck.sh` shows the difference on one relay; that check needs swap on.

Outside the container build a relay or a client with `CGO_ENABLED=0 GOEXPERIMENT=runtimesecret`: without the first the sandbox (`-sandbox strict`) refuses to let it start, without the second `-keymem all` does.

<a id="status"></a>

## What it protects and what it does not

| It aims to protect | It does not |
|---|---|
| the text, from relays and from the mailbox | a device that is already taken over |
| the length of a message within one cell | the fact that you use jimichi |
| who talks to whom, from any single relay on the path but the mailbox | who talks to whom, from the mailbox together with an observer of the entry links |
| the timings of a flow, with relay clocks on, from the baseline attack above | against every timing attack: only the two above were tested |
| a recorded link, by two key agreements | a recorded circuit setup, if the elliptic curve falls |
| the existence of a second volume in the client container, one state of the file, generated password | under coercion: the second volume is a cover story, not immunity |

Relay clocks are a setting, so that their price can be measured. The full list is in [LIMITATIONS](docs/en/LIMITATIONS.md), the adversaries in [THREAT_MODEL](docs/en/THREAT_MODEL.md).

<a id="client-container-results"></a><a id="controlled-node-observations"></a><a id="reproduce"></a><a id="what-is-measured"></a><a id="layout"></a>

## Documentation

| Read | To learn |
|---|---|
| [RESULTS](docs/en/RESULTS.md) | every series with its bounds: [the attack](docs/en/RESULTS.md#results), [network profiles](docs/en/RESULTS.md#network-profile-results), [timing mark](docs/en/RESULTS.md#timing-mark-results), [key memory](docs/en/RESULTS.md#cooperative-key-memory-results), [password stretch](docs/en/RESULTS.md#password-stretch-results), [client memory](docs/en/RESULTS.md#client-memory-results-plaintext-and-the-fetch-capability), [node observations](docs/en/RESULTS.md#controlled-node-observations), [client container](docs/en/RESULTS.md#client-container-results), [performance](docs/en/RESULTS.md#performance-results); [how to reproduce](docs/en/RESULTS.md#reproduce) |
| [ARCHITECTURE](docs/en/ARCHITECTURE.md) | components, cell format, how a chain is built, [package layout](docs/en/ARCHITECTURE.md#package-layout) |
| [PROTOCOL](docs/en/PROTOCOL.md) | the wire formats byte by byte, states, refusals, test vectors |
| [THREAT_MODEL](docs/en/THREAT_MODEL.md) | assets, adversaries, deniability |
| [CRYPTO](docs/en/CRYPTO.md) | the two suites, c25519 by default and GOST, and the handshakes |
| [EXPERIMENT](docs/en/EXPERIMENT.md) | the attack, metrics, method of every block |
| [LIMITATIONS](docs/en/LIMITATIONS.md) | where the claims end |
| [GLOSSARY](docs/en/GLOSSARY.md) | terms |

## Cite

[CITATION.cff](CITATION.cff), or DOI [10.5281/zenodo.23001699](https://doi.org/10.5281/zenodo.23001699).

## License

AGPL-3.0-or-later, see [LICENSE](LICENSE). The copy of gogost in crypto/gost/gogost is GPL-3.0-only,
see [COPYING](crypto/gost/gogost/COPYING); a binary that contains it stays under version 3.
