"""scores every run of the test by the model frozen for its level and variant"""

import gzip
import json
import sys
from pathlib import Path

import numpy as np

import data
import model
from data import Refused
from train import environment

FIELDS = (
    "schema plan_sha256 fit_sha256 choose_sha256 code_sha256 weights_sha256 choose_loss chosen python torch numpy cpu threads frozen_at"
).split()


def frozen(shared, plan):
    """the record of the freeze, all it names being still what it was"""
    z = data.strict((shared / data.FROZEN).read_bytes(), FIELDS, data.FROZEN)
    if z["schema"] != "flow-frozen-v1":
        raise Refused(f"{data.FROZEN}: schema {z['schema']!r}")
    data.same_code(z["code_sha256"], f"the freeze in {data.FROZEN}")
    sums = {data.PLAN: z["plan_sha256"], "fit.jsonl.gz": z["fit_sha256"], "choose.jsonl.gz": z["choose_sha256"]}
    sums |= {f"{data.WEIGHTS}/{name}": s for name, s in z["weights_sha256"].items()}
    if z["weights_sha256"].keys() != data.weight_files(shared, plan):
        raise Refused(f"{data.WEIGHTS} are not those that were frozen")
    for name, s in sums.items():
        if data.sha256(shared / name) != s:
            raise Refused(f"{name} has changed since the freeze")
    now = environment(plan)
    if was := {k: z[k] for k in now if z[k] != now[k]}:
        raise Refused(f"frozen with {was}, this is { {k: now[k] for k in was} }")
    return z


def score(shared):
    data.holds(shared, data.PLAN, "fit.jsonl.gz", "choose.jsonl.gz", data.FROZEN, "test.jsonl.gz")
    plan = data.Plan.read(shared)
    model.setup(plan.training)
    models = plan.all_models()
    nets = {}
    for c in frozen(shared, plan)["chosen"]:
        view = models[c["weights"]][2]
        nets[c["level"], c["variant"]] = c["weights"], view, model.load(shared / data.WEIGHTS / c["weights"], view, plan.training)

    def fill(f):
        with gzip.GzipFile("", "wb", fileobj=f, mtime=0) as z:
            for run in data.runs(shared, "test", plan):
                name, view, net = nets[run.level, run.variant]
                entry, exit = (data.inputs(x, plan, run.level, view) for x in (run.entry, run.exit))
                scores = np.round(model.score(net, entry, exit).numpy(), 6)
                if not np.isfinite(scores).all():
                    raise Refused(f"{run.name}: a pair without a score")
                row = {"schema": "flow-scores-v1", "run": run.name, "model": name, "scores": scores.tolist()}
                z.write(json.dumps(row, separators=(",", ":"), allow_nan=False).encode() + b"\n")

    data.write_whole(shared / data.SCORES, fill)


if __name__ == "__main__":
    data.main(lambda: score(Path(sys.argv[1])))
