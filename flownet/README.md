# Learned correlator

English | [Русский](README.ru.md)

The network of block 1, trained and run in a container of its own. It gets the exports of
`lab -set flow` and gives back one number for every pair of an entry and an exit. The truth of the test,
the metrics and the verdict stay in Go. The parts, the controls and the rule are in
[EXPERIMENT](../docs/en/EXPERIMENT.md), "Learned correlator".

Status: implemented, no series yet.

| File | What it holds |
|---|---|
| plan.json | the plan of the series; every constant below is read from it |
| data.py | strict reading of the shared directory, the input of the network, whole files |
| model.py | the network, its loss and its scores |
| train.py | the training of every model of the plan and the freeze |
| score.py | the scores of the test by the frozen models |
| test_known.py | known answers, two trainings on the same data, refusals |
| run.sh | the only way in: builds the image and runs one step |
| Dockerfile, requirements.txt | the base image by digest, every wheel by version and SHA-256, linux/amd64 |

## Run

```sh
make flownet                          # known answers, then the whole path on 4 flows of a live chain
bash flownet/run.sh train <work>      # JOBS models at once, by default as many as 7 threads each leave room for
bash flownet/run.sh freeze <work>
bash flownet/run.sh score <work>
```

`<work>` is the directory of `-flow-work`. The test runs are recorded between freeze and score.

| Step | Reads in shared | Writes |
|---|---|---|
| train | plan, fit, choose | `weights/<level>-<variant>-<view>-<seed>.npz`, 66 for the series; models that are there already are kept, so a training that was stopped goes on |
| freeze | the same and all weights | `frozen.json`: hashes, of the code too, the loss of every model on choose, the choice, the environment, the time |
| score | the same, `frozen.json` and test | `scores.jsonl.gz` |

- A file appears under its name only when it is whole, and none is overwritten. A file with no place in
  shared before a step is named and refused, a temporary `.tmp-*` of a killed step among them: remove it
  by hand.
- score wants the plan, the exports, the weights, the code, Python, torch, numpy, the CPU model and the number of
  threads of the freeze, and refuses otherwise. The code is the SHA-256 of every file here in Python but the known
  answers, of requirements.txt and of the Dockerfile, as they are in the image. The report of the lab repeats them.
- The weights name the code that trained them. A training that goes on, freeze and score refuse those of other code.
- freeze refuses when the clock of the container stands apart from that of the host: the test runs are told
  from earlier ones by it.
- Exit codes: 2 when run.sh refused before anything ran, 1 when a step failed.

## Container

- No network, a read-only root, no capabilities, an ordinary user. The network is needed once, for the build.
- The only directory of the host in it is `<work>/shared`. `<work>/private` with the truth of the test is not
  mounted. run.sh refuses a link in shared and any file but those of the steps, `truth.json` first of all.

## Input

The frames of both traces inside the window [0, T), in steps of 10 ms. Nothing else goes in: no index, no name of a
run, no time, no frames outside the window.

| View | Channels of a trace |
|---|---|
| counts | the frames in a step |
| late | the same, and the sum of the lateness of these frames against the grid of their 7 neighbours on each side, in 100 us, cut at 5, as in the tick attack; 0 for a trace of fewer than 16 frames |

## Network

| Layer | Parameters |
|---|---|
| a tower for the entry and one for the exit, weights apart | Conv1d(C, 32, 21), ReLU, Conv1d(32, 16, 21), padded with zeros to the same length |
| normalisation | each channel less its mean, over its norm + 1e-6 |
| correlation | 16 channels at lags from -5 to 39 steps |
| head | Conv1d(16, 8, 5) over the correlation x 10, ReLU, Conv1d(8, 1, 1), logsumexp over lags |

- 23601 parameters for counts, 24945 for late. The score of a pair comes from its two traces alone.
- Loss: cross-entropy of the right exit among those of a block and of the right entry among them, the mean of the two.
- An epoch takes every run once, its flows split at random into blocks of 16, each over a random segment of 20 s.
  AdamW at 2e-3, weight decay 1e-3, gradient norm cut at 1.0, 20 epochs.
- The loss on choose is that over whole runs with all their flows, the mean over runs. The epoch with the least one is
  kept, and freeze takes the least among the models of a level and variant, the first in the order of the plan on a tie.
  A model that never had a finite loss has null and is not chosen.
- Losses on choose and scores are computed in double precision, the scores rounded to 1e-6.

## Reproducibility

| What | Promise |
|---|---|
| weights | the same bytes in the same image on the same CPU with the same number of threads |
| scores of the same weights | the same bytes under the same conditions |

## Limits

- One family of models at the training size of the testbed. A null says nothing about another one and is no upper
  bound (LIMITATIONS).
- shared holds copies of test runs with a planted leak beside the runs themselves. The code compares no two runs, and
  a known answer holds that other flows and other runs change no score; nothing stops other code from comparing them.
- The image is checked by hashes and not by reading what is in the wheels.
- A training that goes on after a stop checks that the models it keeps are of the same code, not that they are of the
  same CPU.
- No update of the packages is merged between the plan of a series and its last score.
