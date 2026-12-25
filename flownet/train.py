"""trains every model of the plan, then freezes the choice among them"""

import argparse
import copy
import json
import math
import os
import platform
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import torch

import data
import model
from data import Refused


def choose_loss(net, chosen):
    """over whole runs, all their flows at once"""
    return float(np.mean([model.pair_loss(model.score(net, *run)).item() for run in chosen]))


def blocks(flows, size, rng):
    order = rng.permutation(flows)
    return [b for b in (order[i : i + size] for i in range(0, flows, size)) if len(b) > 1]


def fit(fitted, chosen, view, seed, t):
    """the epoch with the least loss on choose, the first of equals; the last one when none has a loss"""
    model.setup(t)
    torch.manual_seed(seed)
    rng = np.random.default_rng(seed)
    net = model.Network(view, t)
    opt = torch.optim.AdamW(net.parameters(), lr=t["learning_rate"], weight_decay=t["weight_decay"])
    best, best_loss = None, math.inf
    for _ in range(t["epochs"]):
        for i in rng.permutation(len(fitted)):
            entry, exit = fitted[i]
            steps = entry.shape[-1]
            segment = min(steps, t["segment_us"] // t["bin_us"])
            for flows in blocks(len(entry), t["block_flows"], rng):
                at = rng.integers(steps - segment + 1)
                a, b = (torch.from_numpy(x[flows, :, at : at + segment]) for x in (entry, exit))
                opt.zero_grad()
                model.pair_loss(net(a, b)).backward()
                torch.nn.utils.clip_grad_norm_(net.parameters(), t["gradient_clip"])
                opt.step()
        loss = choose_loss(net, chosen)
        if loss < best_loss:
            best, best_loss = copy.deepcopy(net), loss
    return (best or net), best_loss


def tensors(shared, name, plan, level, variant, view):
    return [
        tuple(data.inputs(x, plan, level, view) for x in (run.entry, run.exit))
        for run in data.runs(shared, name, plan)
        if (run.level, run.variant) == (level, variant)
    ]


def train_one(shared, name):
    plan = data.Plan.read(shared)
    level, variant, view, seed = plan.all_models()[name]
    began = time.monotonic()
    fitted, chosen = (tensors(shared, p, plan, level, variant, view) for p in ("fit", "choose"))
    if not fitted or not chosen:
        raise Refused(f"no runs of {level}, {variant} to train on or to choose by")
    net, loss = fit(fitted, chosen, view, seed, plan.training)
    data.write_whole(shared / data.WEIGHTS / name, lambda f: model.save(net, f))
    print(f"{name}: loss on choose {loss:.6f}, {time.monotonic() - began:.0f} s")


def train(shared, jobs):
    """each model in a process of its own, so what runs beside it changes nothing in it"""
    data.holds(shared, data.PLAN, "fit.jsonl.gz", "choose.jsonl.gz")
    plan = data.Plan.read(shared)
    done = data.weight_files(shared, plan)
    for name in sorted(done):
        model.load(shared / data.WEIGHTS / name, plan.all_models()[name][2], plan.training)
    for name in ("fit", "choose"):
        for _ in data.runs(shared, name, plan):
            pass
    (shared / data.WEIGHTS).mkdir(exist_ok=True)
    jobs = jobs or max(1, (os.process_cpu_count() or 1) // plan.training["threads"])
    left = [name for name in plan.all_models() if name not in done]
    print(f"{len(done)} models trained before, {len(left)} to train, {jobs} at once")
    with ThreadPoolExecutor(jobs) as pool:
        steps = {pool.submit(subprocess.run, [sys.executable, __file__, "one", str(shared), "--model", n]): n for n in left}
        for step in as_completed(steps):
            if step.result().returncode:
                pool.shutdown(cancel_futures=True)
                raise Refused(f"{steps[step]} was not trained")


def environment(plan):
    with open("/proc/cpuinfo", encoding="utf-8") as f:
        cpu = next((line.split(":", 1)[1].strip() for line in f if line.startswith("model name")), platform.machine())
    return {
        "python": platform.python_version(),
        "torch": str(torch.__version__),
        "numpy": np.__version__,
        "cpu": cpu,
        "threads": plan.training["threads"],
    }


def least(names, losses):
    """the first of the models with the least loss"""
    with_loss = [name for name in names if losses[name] is not None]
    if not with_loss:
        raise Refused(f"none of {', '.join(names)} has a loss")
    return min(with_loss, key=lambda name: losses[name])


# the test runs are told from earlier ones by the clock of the host, and the one
# of a container in a virtual machine can stand apart from it
def check_clock(host):
    apart = time.time() - float(host)
    if not -1 < apart < 60:
        raise Refused(f"the clock of the container is {apart:.0f} s from that of the host")


def freeze(shared):
    if host := os.environ.get("HOST_CLOCK"):
        check_clock(host)
    data.holds(shared, data.PLAN, "fit.jsonl.gz", "choose.jsonl.gz")
    plan = data.Plan.read(shared)
    model.setup(plan.training)
    models = plan.all_models()
    if missing := models.keys() - data.weight_files(shared, plan):
        raise Refused(f"{len(missing)} models are not trained, {min(missing)} among them")
    kept = {}
    for run in data.runs(shared, "choose", plan):
        kept.setdefault((run.level, run.variant), []).append(run)
    losses, weights = {}, {}
    for name, (level, variant, view, _) in models.items():
        path = shared / data.WEIGHTS / name
        weights[name] = data.sha256(path)
        net = model.load(path, view, plan.training)
        chosen = [tuple(data.inputs(x, plan, level, view) for x in (run.entry, run.exit)) for run in kept[level, variant]]
        loss = choose_loss(net, chosen)
        losses[name] = loss if math.isfinite(loss) else None
    out = {
        "schema": "flow-frozen-v1",
        "plan_sha256": data.sha256(shared / data.PLAN),
        "fit_sha256": data.sha256(data.part(shared, "fit")),
        "choose_sha256": data.sha256(data.part(shared, "choose")),
        "code_sha256": data.code(),
        "weights_sha256": weights,
        "choose_loss": losses,
        "chosen": [{"level": l, "variant": v, "weights": least(plan.models(l, v), losses)} for l, v in plan.cells()],
        **environment(plan),
        "frozen_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
    }
    data.write_whole(shared / data.FROZEN, lambda f: f.write(json.dumps(out, indent=2, allow_nan=False).encode() + b"\n"))
    print(f"{len(models)} models frozen at {out['frozen_at']}")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("step", choices=["train", "one", "freeze"])
    p.add_argument("shared", type=Path)
    p.add_argument("--jobs", type=int, default=0)
    p.add_argument("--model")
    a = p.parse_args()
    if a.step == "one":
        train_one(a.shared, a.model)
    elif a.step == "freeze":
        freeze(a.shared)
    else:
        train(a.shared, a.jobs)


if __name__ == "__main__":
    data.main(main)
