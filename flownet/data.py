"""the directory the attacker is given: strict reading, the input of the network, whole files"""

import contextlib
import gzip
import hashlib
import json
import os
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

import numpy as np

PLAN, FROZEN, SCORES, WEIGHTS = "plan.json", "frozen.json", "scores.jsonl.gz", "weights"
PARTS = {"fit": "flow-fit-v1", "choose": "flow-fit-v1", "test": "flow-blind-v1"}

# lateness as lab/metrics/lag.go has it
MIN_TICKS = 16
GRID_SPAN = 7
LATE_UNIT_US = 100
LATE_LIMIT = 5


class Refused(Exception):
    pass


def main(step):
    try:
        step()
    except Refused as e:
        sys.exit(f"flownet: {e}")


def _pairs(pairs):
    out = dict(pairs)
    if len(out) != len(pairs):
        raise ValueError("a field stands twice")
    return out


def _constant(name):
    raise ValueError(f"{name} is no number")


def strict(text, fields, where):
    try:
        out = json.loads(text, object_pairs_hook=_pairs, parse_constant=_constant)
    except ValueError as e:
        raise Refused(f"{where}: {e}") from e
    if not isinstance(out, dict) or out.keys() != set(fields):
        got = sorted(out) if isinstance(out, dict) else type(out).__name__
        raise Refused(f"{where}: fields {got}, want {sorted(fields)}")
    return out


def sha256(path):
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def code():
    """SHA-256 of every file the weights and the scores come from, as they are in the image"""
    here = Path(__file__).parent
    names = {p.name for p in here.glob("*.py")} - {"test_known.py"} | {"requirements.txt", "Dockerfile"}
    return {name: sha256(here / name) for name in sorted(names)}


def same_code(was, whose):
    if not isinstance(was, dict):
        raise Refused(f"the code of {whose} is no list of files")
    now = code()
    if was != now:
        other = sorted(name for name in was.keys() | now.keys() if was.get(name) != now.get(name))
        raise Refused(f"{', '.join(other)}: not the code of {whose}")


def part(shared, name):
    return Path(shared) / f"{name}.jsonl.gz"


class Plan:
    FIELDS = ("schema", "pilot", "attempt", "parts", "levels", "attacks", "claims", "controls", "strengths", "thresholds", "training")

    def __init__(self, text):
        p = strict(text, self.FIELDS, PLAN)
        if p["schema"] != "flow-plan-v1":
            raise Refused(f"{PLAN}: schema {p['schema']!r}")
        self.levels = p["levels"]
        self.training = p["training"]
        self._claims = p["claims"]
        self._broken = p["controls"]["broken"]
        self._strengths = p["strengths"]
        for level, c in self.levels.items():
            if c["duration_us"] % self.training["bin_us"]:
                raise Refused(f"{PLAN}: {level} lasts {c['duration_us']} us, no whole number of steps")

    @classmethod
    def read(cls, shared):
        return cls((Path(shared) / PLAN).read_text(encoding="utf-8"))

    def variants(self, level):
        out = ["real"]
        if level in self._broken:
            out.append("broken")
        if level in self._claims:
            out += [f"shift-{s}" for s in self._strengths["shift_percent"]]
            out += [f"late-{s}" for s in self._strengths["late_us"]]
        return out

    def cells(self):
        return [(level, variant) for level in sorted(self.levels) for variant in self.variants(level)]

    # view and seed by the name of the weights, in the order a tie is settled
    def models(self, level, variant):
        seeds = self.training["seeds" if variant == "real" else "control_seeds"]
        return {f"{level}-{variant}-{view}-{seed}.npz": (view, seed) for view in self.training["views"] for seed in seeds}

    def all_models(self):
        return {name: (*cell, *how) for cell in self.cells() for name, how in self.models(*cell).items()}


@dataclass
class Run:
    name: str
    level: str
    variant: str
    entry: list
    exit: list


def _whole(values):
    return isinstance(values, list) and all(type(x) is int for x in values)


def _traces(lists, flows, where):
    if not isinstance(lists, list) or len(lists) != flows:
        raise Refused(f"{where}: want {flows} traces")
    out = []
    for frames in lists:
        if not _whole(frames):
            raise Refused(f"{where}: a trace is a list of whole microseconds")
        frames = np.array(frames, np.int64)
        if (np.diff(frames) < 0).any():
            raise Refused(f"{where}: a trace goes back in time")
        out.append(frames)
    return out


def runs(shared, name, plan):
    """the runs of a part one by one; with a truth in it, exit i is that of entry i"""
    path, schema = part(shared, name), PARTS[name]
    fields = ["schema", "run", "level", "variant", "entry", "exit"] + ["truth"] * (name != "test")
    seen, cells = set(), plan.cells()
    try:
        with gzip.open(path, "rb") as f:
            for n, line in enumerate(f, 1):
                where = f"{path.name}, line {n}"
                row = strict(line, fields, where)
                cell = row["level"], row["variant"]
                if row["schema"] != schema or cell not in cells:
                    raise Refused(f"{where}: {row['schema']!r} of {cell}")
                if not isinstance(row["run"], str) or row["run"] in seen:
                    raise Refused(f"{where}: run {row['run']!r} is no name or stands twice")
                seen.add(row["run"])
                flows = plan.levels[cell[0]]["flows"]
                entry, exit = _traces(row["entry"], flows, where), _traces(row["exit"], flows, where)
                if name != "test":
                    truth = row["truth"]
                    if not _whole(truth) or sorted(truth) != list(range(flows)):
                        raise Refused(f"{where}: the truth is no permutation")
                    exit = [exit[j] for j in truth]
                yield Run(row["run"], *cell, entry, exit)
    except (OSError, EOFError) as e:
        raise Refused(f"{path.name}: {e}") from e


def lateness(frames, least=MIN_TICKS):
    n = len(frames)
    if n < least:
        return np.zeros(n)
    drift = frames - np.arange(n) * np.median(np.diff(frames))
    side = GRID_SPAN
    grid = np.empty(n)
    if n > 2 * side:
        grid[side : n - side] = np.median(np.lib.stride_tricks.sliding_window_view(drift, 2 * side + 1), axis=1)
    for k in range(n):
        if k < side or k >= n - side:
            grid[k] = np.median(drift[max(0, k - side) : k + side + 1])
    return np.clip((drift - grid) / LATE_UNIT_US, -LATE_LIMIT, LATE_LIMIT)


def inputs(traces, plan, level, view):
    """flows x channels x steps, from nothing but the frames inside the window"""
    window, step = plan.levels[level]["duration_us"], plan.training["bin_us"]
    out = np.zeros((len(traces), 1 + (view == "late"), window // step), np.float32)
    for i, frames in enumerate(traces):
        frames = frames[(frames >= 0) & (frames < window)]
        out[i, 0] = np.bincount(frames // step, minlength=window // step)
        if view == "late":
            out[i, 1] = np.bincount(frames // step, lateness(frames), window // step)
    return out


def holds(shared, *names):
    """shared has these files, the weights it may have, and nothing else"""
    shared = Path(shared)
    have = {e.name for e in os.scandir(shared)}
    for name in names:
        if name not in have:
            raise Refused(f"{name} is missing: a step before this one has not been taken")
    for e in os.scandir(shared):
        whole = e.is_dir(follow_symlinks=False) if e.name == WEIGHTS else e.is_file(follow_symlinks=False)
        if e.name not in (*names, WEIGHTS) or not whole:
            raise Refused(f"{e.name} has no place in shared before this step")


def weight_files(shared, plan):
    """the names in weights, each of a model of the plan"""
    folder = Path(shared) / WEIGHTS
    if not folder.exists():
        return set()
    known = plan.all_models()
    for e in os.scandir(folder):
        if e.name not in known or not e.is_file(follow_symlinks=False):
            raise Refused(f"{WEIGHTS}/{e.name} is of no model of the plan")
    return {e.name for e in os.scandir(folder)}


def write_whole(path, fill):
    """under its name only once it is whole; a file that is there stays"""
    path = Path(path)
    if path.exists():
        raise Refused(f"{path.name} is there already")
    fd, tmp = tempfile.mkstemp(prefix=".tmp-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as f:
            fill(f)
            f.flush()
            os.fsync(f.fileno())
        with contextlib.suppress(PermissionError):  # a mount without modes
            os.chmod(tmp, 0o644)
        os.rename(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise
