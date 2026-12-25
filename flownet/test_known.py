"""known answers of the network, its input and its files; runs in the container alone"""

import copy
import errno
import gzip
import json
import math
import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

import numpy as np
import torch

import data
import model
import score
import train
from data import Refused

SERIES = Path(__file__).with_name("plan.json").read_text(encoding="utf-8")


def small_plan(flows=6, seconds=2, epochs=2):
    """the plan of the series with fewer flows, controls and epochs"""
    p = json.loads(SERIES)
    for c in p["levels"].values():
        c["flows"], c["duration_us"] = flows, seconds * 1_000_000
    p["strengths"] = {"shift_percent": [10], "late_us": []}
    p["controls"]["broken"] = ["relay-70ms"]
    p["claims"] = ["relay-70ms"]
    p["training"] |= {"seeds": [1, 2], "epochs": epochs}
    return data.Plan(json.dumps(p)), json.dumps(p)


def forwarded(rng, flows, seconds, lag=5000):
    """entries at random moments, and exits that follow each frame by the lag"""
    entry = [np.sort(rng.integers(0, seconds * 1_000_000 - lag, 5 * seconds)) for _ in range(flows)]
    return entry, [e + lag for e in entry]


def lines(path, rows):
    with gzip.open(path, "wt", encoding="utf-8") as f:
        f.writelines(json.dumps(r) + "\n" for r in rows)


def row(schema, name, level, variant, entry, exit, **more):
    return {
        "schema": schema,
        "run": name,
        "level": level,
        "variant": variant,
        "entry": [x.tolist() for x in entry],
        "exit": [x.tolist() for x in exit],
        **more,
    }


def shared_with(folder, plan, text, runs=2, seconds=2):
    """an export of made runs, exits out of order as lab writes them"""
    shared = Path(folder)
    (shared / data.PLAN).write_text(text, encoding="utf-8")
    rng = np.random.default_rng(67)
    for part in ("fit", "choose", "test"):
        rows = []
        for level, variant in plan.cells():
            for _ in range(runs):
                entry, exit = forwarded(rng, plan.levels[level]["flows"], seconds)
                place = rng.permutation(len(exit))
                more = {} if part == "test" else {"truth": np.argsort(place).tolist()}
                rows.append(row(data.PARTS[part], f"{part}-{len(rows):04d}", level, variant, entry, [exit[i] for i in place], **more))
        lines(data.part(shared, part), rows)
    return shared


class Folders(unittest.TestCase):
    def folder(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        return Path(d.name)


class Container(unittest.TestCase):
    def test_nothing_to_reach(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s, self.assertRaises(OSError) as e:
            s.connect(("192.0.2.1", 9))
        self.assertEqual(e.exception.errno, errno.ENETUNREACH)
        self.assertNotEqual(os.getuid(), 0)
        status = dict(line.split(":", 1) for line in Path("/proc/self/status").read_text(encoding="utf-8").splitlines())
        self.assertEqual((int(status["CapEff"], 16), int(status["NoNewPrivs"])), (0, 1))
        with self.assertRaises(OSError) as e:
            Path(__file__).with_name("x").touch()
        self.assertEqual(e.exception.errno, errno.EROFS)


class Input(unittest.TestCase):
    def test_lateness(self):
        # ticks of 100 ms, the third 50 us late: half of the unit of 100 us
        frames = np.array([0, 100_000, 200_050, 300_000, 400_000])
        np.testing.assert_array_equal(data.lateness(frames, least=5), [0, 0, 0.5, 0, 0])
        np.testing.assert_array_equal(data.lateness(frames), np.zeros(5))

    def test_lateness_of_a_long_trace(self):
        # tick 20 of 40 is 30 us late, tick 25 by 2 ms, which the limit cuts to 5;
        # the median of the 15 around each other tick stays on the grid
        frames = np.arange(40) * 66_500
        frames[20] += 30
        frames[25] += 2000
        want = np.zeros(40)
        want[20], want[25] = 0.3, 5
        np.testing.assert_allclose(data.lateness(frames), want, atol=1e-12)

    def test_steps(self):
        plan, _ = small_plan()
        frames = np.concatenate([np.arange(20) * 66_500, [1_999_999]])
        x = data.inputs([frames, frames[:0]], plan, "relay-70ms", "late")
        self.assertEqual(x.shape, (2, 2, 200))
        self.assertEqual([x[0, 0, 0], x[0, 0, 1], x[0, 0, 6], x[0, 0, 199]], [1, 0, 1, 1])
        self.assertEqual(x[0, 0].sum(), 21)
        self.assertEqual(np.abs(x[1]).sum(), 0)
        np.testing.assert_array_equal(data.inputs([frames], plan, "relay-70ms", "counts")[0, 0], x[0, 0])

    def test_frames_outside_the_window(self):
        plan, _ = small_plan()
        frames = np.arange(1, 30) * 66_500
        more = np.concatenate([[-7000, -1], frames, [2_000_000, 2_040_000]])
        for view in ("counts", "late"):
            a, b = (data.inputs([x], plan, "relay-70ms", view) for x in (frames, more))
            np.testing.assert_array_equal(a, b)


class Net(unittest.TestCase):
    def setUp(self):
        self.plan, _ = small_plan()
        self.t = self.plan.training
        model.setup(self.t)

    def test_correlation(self):
        a, b = (model.normalize(torch.tensor([[x]], dtype=torch.float64)) for x in ([1.0, 0, 0, 0], [0, 1.0, 0, 0]))
        r = model.correlate(a, b, -1, 1)
        self.assertEqual(r.shape, (1, 1, 1, 3))
        # the mean is 1/4 and the squares add to 3/4. The sums of products are
        # 1/16 - 3/16 + 1/16 at lag -1, -4/16 at 0 and 9/16 + 1/16 + 1/16 at 1
        for got, want in zip(r.flatten().tolist(), [-1 / 12, -1 / 3, 11 / 12]):
            self.assertAlmostEqual(got, want, 5)

    def test_loss_of_equal_scores(self):
        for flows, want in ((3, 1.098612), (128, 4.852030)):
            self.assertAlmostEqual(model.pair_loss(torch.zeros(flows, flows)).item(), want, 5)

    def test_loss_takes_both_directions(self):
        # by rows -ln(e/(e+1)) and ln 2, by columns the same two the other way round
        s = torch.tensor([[1.0, 0], [0, 0]])
        self.assertAlmostEqual(model.pair_loss(s).item(), (math.log(1 + math.exp(-1)) + math.log(2)) / 2, 6)

    def test_size(self):
        # towers 2(32(21C + 1) + 16(32*21 + 1)), head 8(16*5 + 1) + 9
        for view, want in (("counts", 23601), ("late", 24945)):
            self.assertEqual(sum(p.numel() for p in model.Network(view, self.t).parameters()), want)

    def test_linear_network(self):
        # unit filters and lag 0 alone leave the correlation of the counts
        net = model.Network("counts", self.t | {"lags": [0, 0]})
        with torch.no_grad():
            for p in net.parameters():
                p.zero_()
            for tower in (net.entry, net.exit):
                tower[0].weight[0, 0, 10] = tower[2].weight[0, 0, 10] = 1
            net.head[0].weight[0, 0, 2] = net.head[2].weight[0, 0, 0] = 1
            net.head[0].bias[0] = 100
        entry, exit = forwarded(np.random.default_rng(1), 6, 2, lag=4000)
        x, y = (data.inputs(z, self.plan, "none", "counts") for z in (entry, exit))
        got = model.score(net, x, y).numpy() / 10 - 10
        np.testing.assert_allclose(got, np.corrcoef(x[:, 0], y[:, 0])[:6, 6:], atol=1e-6)

    def test_pair_alone(self):
        # other flows beside a pair, copies with a planted leak among them, and
        # another order of the flows leave the score of the pair what it was
        torch.manual_seed(3)
        entry, exit = forwarded(np.random.default_rng(2), 6, 2)
        late = [np.sort(np.where(np.arange(len(x)) % 3 == 0, x + 10_000, x)) for x in exit]
        for view in ("counts", "late"):
            net = model.Network(view, self.t)

            def scores(a, b):
                x, y = (data.inputs(z, self.plan, "none", view) for z in (a, b))
                return np.round(model.score(net, x, y).numpy(), 6)

            whole = scores(entry, exit)
            self.assertGreater(np.unique(whole).size, 30)
            np.testing.assert_array_equal(scores(entry + late, late + exit)[:6, 6:], whole)
            np.testing.assert_array_equal(scores(entry[::-1], exit[::-1])[::-1, ::-1], whole)
            for i in range(6):
                self.assertEqual(scores(entry[i : i + 1], exit[i : i + 1])[0, 0], whole[i, i])

    def test_trace_without_frames(self):
        torch.manual_seed(3)
        entry, exit = forwarded(np.random.default_rng(2), 6, 2)
        exit[2] = exit[2][:0]
        for view in ("counts", "late"):
            x, y = (data.inputs(z, self.plan, "none", view) for z in (entry, exit))
            s = model.score(model.Network(view, self.t), x, y).numpy()
            self.assertTrue(np.isfinite(s).all())


class Learning(unittest.TestCase):
    def runs(self, seed, count, broken=False):
        rng = np.random.default_rng(seed)
        out = []
        for _ in range(count):
            entry, exit = forwarded(rng, 16, 10)
            if broken:
                _, exit = forwarded(rng, 16, 10)
            out.append(tuple(data.inputs(x, self.plan, "none", "counts") for x in (entry, exit)))
        return out

    def test_known_leak_and_broken_pairs(self):
        # an exit is its entry 5 ms later: a trained network puts the true exit
        # first for every entry of runs it has not seen. With the exits of other
        # runs nothing is to be learned, and no loss is far below that of a guess
        self.plan, _ = small_plan(flows=16, seconds=10, epochs=6)
        net, loss = train.fit(self.runs(1, 6), self.runs(2, 2), "counts", 1, self.plan.training)
        self.assertLess(loss, 0.1)
        for x, y in self.runs(3, 3):
            s = model.score(net, x, y)
            self.assertEqual(s.argmax(1).tolist(), list(range(16)))
        _, loss = train.fit(self.runs(1, 6, True), self.runs(2, 2, True), "counts", 1, self.plan.training)
        self.assertGreater(loss, math.log(16) - 0.2)

    def test_blocks(self):
        rng = np.random.default_rng(1)
        got = train.blocks(33, 16, rng)
        self.assertEqual([len(b) for b in got], [16, 16])
        self.assertEqual(len(set(np.concatenate(got))), 32)
        self.assertEqual([len(b) for b in train.blocks(4, 16, rng)], [4])

    def test_least_loss(self):
        self.assertEqual(train.least(["a", "b", "c"], {"a": None, "b": 0.5, "c": 0.5}), "b")
        self.assertEqual(train.least(["a", "b"], {"a": 0.5, "b": 0.4}), "b")
        with self.assertRaisesRegex(Refused, "none of a, b has a loss"):
            train.least(["a", "b"], {"a": None, "b": None})

    def test_clock(self):
        train.check_clock(str(int(time.time())))
        for apart in (-3600, 3600):
            with self.assertRaisesRegex(Refused, "clock of the container"):
                train.check_clock(str(int(time.time()) + apart))


class Models(unittest.TestCase):
    def test_models_of_the_series(self):
        plan = data.Plan(SERIES)
        models = plan.all_models()
        self.assertEqual(len(models), 66)
        by = {}
        for level, variant, _, _ in models.values():
            kind = variant if variant in ("real", "broken") else "planted"
            by[kind] = by.get(kind, 0) + 1
        self.assertEqual(by, {"real": 24, "broken": 6, "planted": 36})
        self.assertEqual(
            list(plan.models("none", "real")),
            [f"none-real-{view}-{seed}.npz" for view in ("counts", "late") for seed in (1, 2, 3)],
        )
        self.assertEqual(list(plan.models("both-70ms", "late-500")), ["both-70ms-late-500-counts-1.npz", "both-70ms-late-500-late-1.npz"])


class Reading(Folders):
    def test_refusals(self):
        plan, text = small_plan()
        entry, exit = forwarded(np.random.default_rng(1), 6, 2)
        good = row("flow-blind-v1", "a", "none", "real", entry, exit)
        self.assertEqual(self.read(plan, [good]), 1)
        back = copy.deepcopy(good)
        back["exit"][3] = [5, 4]
        part = copy.deepcopy(good)
        part["entry"][0] = [1.5]
        for rows, want in (
            ([good | {"truth": [0, 1, 2, 3, 4, 5]}], "fields"),
            ([good | {"repeat": 1}], "fields"),
            ([{k: v for k, v in good.items() if k != "run"}], "fields"),
            ([good | {"schema": "flow-fit-v1"}], "flow-fit-v1"),
            ([good | {"level": "fixed-35ms"}], "fixed-35ms"),
            ([good | {"variant": "late-10"}], "late-10"),
            ([good, good], "stands twice"),
            ([good | {"entry": good["entry"][1:]}], "want 6 traces"),
            ([back], "back in time"),
            ([part], "whole microseconds"),
            ([good | {"entry": math.nan}], "NaN is no number"),
            ([good | {"entry": math.inf}], "Infinity is no number"),
        ):
            with self.subTest(want), self.assertRaisesRegex(Refused, want):
                self.read(plan, rows)

    def test_damaged_files(self):
        plan, _ = small_plan()
        folder = self.folder()
        entry, exit = forwarded(np.random.default_rng(1), 6, 2)
        lines(data.part(folder, "test"), [row("flow-blind-v1", "a", "none", "real", entry, exit)])
        whole = data.part(folder, "test").read_bytes()
        for damaged in (whole[:-20], whole + b"more", b"{}"):
            data.part(folder, "test").write_bytes(damaged)
            with self.assertRaises(Refused):
                list(data.runs(folder, "test", plan))
        for text in ('{"schema":1,"schema":1}', "[]", "{} {}"):
            with self.assertRaises(Refused):
                data.strict(text, ["schema"], "x")

    def test_truth(self):
        # exit i of a run that was read is the one of entry i
        plan, text = small_plan()
        shared = shared_with(self.folder(), plan, text)
        for run in data.runs(shared, "fit", plan):
            for e, x in zip(run.entry, run.exit):
                np.testing.assert_array_equal(x, e + 5000)
        entry, exit = forwarded(np.random.default_rng(1), 6, 2)
        for truth in ([0, 1, 2, 3, 4, 4], [1, 2, 3, 4, 5, 6], [0, 1], "012345", [0, 1, 2, 3, 4, None]):
            lines(data.part(shared, "fit"), [row("flow-fit-v1", "a", "none", "real", entry, exit, truth=truth)])
            with self.assertRaisesRegex(Refused, "no permutation"):
                list(data.runs(shared, "fit", plan))

    def read(self, plan, rows):
        folder = self.folder()
        lines(data.part(folder, "test"), rows)
        return len(list(data.runs(folder, "test", plan)))


class Steps(Folders):
    """the steps over a directory, each in a process of its own as run.sh takes them"""

    @classmethod
    def setUpClass(cls):
        cls.plan, cls.text = small_plan()
        cls.keep = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.keep.cleanup)
        cls.made = Path(cls.keep.name) / "shared"
        cls.made.mkdir()
        shared_with(cls.made, cls.plan, cls.text)
        (cls.made / "test.jsonl.gz").rename(cls.made.parent / "later.gz")
        cls.step("train", cls.made, "--jobs", "4")

    @staticmethod
    def step(name, shared, *more, want=0, code=Path(__file__).parent):
        script = ["score.py"] if name == "score" else ["train.py", name]
        out = subprocess.run([sys.executable, *script, str(shared), *more], cwd=code, capture_output=True, text=True)
        if out.returncode != want:
            raise AssertionError(f"{name}: code {out.returncode}\n{out.stdout}{out.stderr}")
        return out.stdout + out.stderr

    def copy(self):
        to = self.folder() / "shared"
        subprocess.run(["cp", "-r", self.made, to], check=True)
        return to

    def frozen(self):
        shared = self.copy()
        self.step("freeze", shared)
        subprocess.run(["cp", self.made.parent / "later.gz", shared / "test.jsonl.gz"], check=True)
        return shared

    def test_same_weights_twice(self):
        again = self.copy()
        subprocess.run(["rm", "-r", again / data.WEIGHTS], check=True)
        self.step("train", again, "--jobs", "1")
        names = self.plan.all_models()
        self.assertEqual({p.name for p in (again / data.WEIGHTS).iterdir()}, set(names))
        for name in names:
            self.assertEqual((again / data.WEIGHTS / name).read_bytes(), (self.made / data.WEIGHTS / name).read_bytes(), name)
        one, two = (self.made / data.WEIGHTS / f"none-real-counts-{seed}.npz" for seed in (1, 2))
        self.assertNotEqual(one.read_bytes(), two.read_bytes())

    def test_training_goes_on_after_a_fall(self):
        shared = self.copy()
        lost = shared / data.WEIGHTS / "none-real-late-2.npz"
        was = lost.read_bytes()
        lost.unlink()
        self.assertIn("1 models are not trained, none-real-late-2.npz", self.step("freeze", shared, want=1))
        self.assertIn("1 to train", self.step("train", shared))
        self.assertEqual(lost.read_bytes(), was)

    def test_freeze(self):
        shared = self.copy()
        with np.load(self.made / data.WEIGHTS / "none-real-counts-1.npz") as z:
            broken = {k: z[k] if k == "code" else np.full_like(z[k], np.nan) for k in z.files}
        np.savez(shared / data.WEIGHTS / "none-real-counts-1.npz", **broken)
        self.step("freeze", shared)
        z = json.loads((shared / data.FROZEN).read_text())
        self.assertEqual(set(z), set(score.FIELDS))
        self.assertEqual(z["code_sha256"], data.code())
        self.assertIsNone(z["choose_loss"]["none-real-counts-1.npz"])
        self.assertEqual(len(z["chosen"]), len(self.plan.cells()))
        for c in z["chosen"]:
            loss = {n: z["choose_loss"][n] for n in self.plan.models(c["level"], c["variant"])}
            self.assertEqual(loss[c["weights"]], min(x for x in loss.values() if x is not None))
        # the loss of the freeze is the one the epoch was taken by
        said = self.step("one", self.without("none-real-late-1.npz"), "--model", "none-real-late-1.npz")
        self.assertIn(f"loss on choose {z['choose_loss']['none-real-late-1.npz']:.6f}", said)
        self.assertIn("frozen.json has no place", self.step("freeze", shared, want=1))
        self.assertIn("frozen.json has no place", self.step("train", shared, want=1))

    def without(self, name):
        other = self.copy()
        (other / data.WEIGHTS / name).unlink()
        return other

    def test_score(self):
        shared = self.frozen()
        self.step("score", shared)
        chosen = {(c["level"], c["variant"]): c["weights"] for c in json.loads((shared / data.FROZEN).read_text())["chosen"]}
        with gzip.open(shared / data.SCORES, "rt") as f:
            rows = [json.loads(x) for x in f]
        runs = list(data.runs(shared, "test", self.plan))
        self.assertEqual([r["run"] for r in rows], [r.name for r in runs])
        for r, run in zip(rows, runs):
            self.assertEqual((r["schema"], r["model"]), ("flow-scores-v1", chosen[run.level, run.variant]))
            self.assertEqual(np.array(r["scores"]).shape, (6, 6))
        was = (shared / data.SCORES).read_bytes()
        self.assertIn("scores.jsonl.gz has no place", self.step("score", shared, want=1))
        self.assertEqual((shared / data.SCORES).read_bytes(), was)
        (shared / data.SCORES).unlink()
        # the same bytes again, and the same matrix of a run with the others gone
        self.step("score", shared)
        self.assertEqual((shared / data.SCORES).read_bytes(), was)
        (shared / data.SCORES).unlink()
        with gzip.open(shared / "test.jsonl.gz", "rt") as f:
            alone = [json.loads(x) for x in f][5]
        lines(shared / "test.jsonl.gz", [alone])
        self.step("score", shared)
        with gzip.open(shared / data.SCORES, "rt") as f:
            self.assertEqual([json.loads(x) for x in f], [rows[5]])

    def test_score_that_fell_leaves_nothing(self):
        shared = self.frozen()
        with gzip.open(shared / "test.jsonl.gz", "rt") as f:
            rows = [json.loads(x) for x in f]
        lines(shared / "test.jsonl.gz", rows[:3] + [rows[3] | {"truth": [0, 1, 2, 3, 4, 5]}])
        self.assertIn("line 4: fields", self.step("score", shared, want=1))
        self.assertEqual(sorted(os.listdir(shared)), ["choose.jsonl.gz", "fit.jsonl.gz", "frozen.json", "plan.json", "test.jsonl.gz", "weights"])

    def test_score_refuses_what_was_not_frozen(self):
        shared = self.frozen()
        z = json.loads((shared / data.FROZEN).read_text())
        weights = shared / data.WEIGHTS / "none-real-counts-1.npz"

        def record(**changed):
            (shared / data.FROZEN).write_text(json.dumps(z | changed))

        for change, undo, want in (
            (lambda: record(torch="1.0"), record, "frozen with {'torch': '1.0'}"),
            (lambda: record(cpu="another"), record, "frozen with {'cpu': 'another'}"),
            (lambda: record(plan_sha256="0"), record, "plan.json has changed"),
            (lambda: record(more=1), record, "fields"),
            (lambda: record(code_sha256="x"), record, "the code of the freeze in frozen.json is no list of files"),
            (lambda: record(code_sha256=[1]), record, "the code of the freeze in frozen.json is no list of files"),
            (lambda: weights.rename(shared / "x"), lambda: (shared / "x").rename(weights), "x has no place"),
            (lambda: (shared / "truth.json").touch(), (shared / "truth.json").unlink, "truth.json has no place"),
            (lambda: (weights.parent / ".tmp-1").touch(), (weights.parent / ".tmp-1").unlink, "of no model of the plan"),
            (lambda: weights.write_bytes(b"other"), lambda: None, "none-real-counts-1.npz has changed"),
        ):
            with self.subTest(want):
                change()
                self.assertIn(want, self.step("score", shared, want=1))
                undo()
        self.assertFalse((shared / data.SCORES).exists())

    def test_other_code(self):
        # a comment more in a file is another code: it neither scores with the
        # models of this one, nor freezes them, nor trains the rest of them
        self.assertEqual(set(data.code()), {"data.py", "model.py", "score.py", "train.py", "requirements.txt", "Dockerfile"})
        frozen, whole, left = self.frozen(), self.copy(), self.without("none-real-late-2.npz")
        for name in ("data.py", "Dockerfile"):
            other = self.folder() / "flownet"
            subprocess.run(["cp", "-r", Path(__file__).parent, other], check=True)
            with open(other / name, "a", encoding="utf-8") as f:
                f.write("# more\n")
            for step, shared, what in (("score", frozen, "the freeze"), ("freeze", whole, "the training of"), ("train", left, "the training of")):
                with self.subTest(f"{name}, {step}"):
                    self.assertIn(f"{name}: not the code of {what}", self.step(step, shared, want=1, code=other))
        self.assertFalse((frozen / data.SCORES).exists())
        self.assertFalse((whole / data.FROZEN).exists())
        self.assertFalse((left / data.WEIGHTS / "none-real-late-2.npz").exists())

    def test_weights_that_name_no_code(self):
        shared = self.copy()
        name = "none-real-counts-1.npz"
        path = shared / data.WEIGHTS / name
        whole = path.read_bytes()
        with np.load(path) as z:
            arrays = {k: z[k] for k in z.files if k != "code"}

        def code(text):
            np.savez(path, code=np.array(text), **arrays)

        for damage, want in (
            (lambda: np.savez(path, **arrays), f"{name}: the code it was trained by is not named"),
            (lambda: code('"x"'), f"the code of the training of {name} is no list of files"),
            (lambda: code("[1]"), f"the code of the training of {name} is no list of files"),
            (lambda: code(5), f"flownet: {name}: "),
            (lambda: path.write_bytes(whole[:-100]), f"flownet: {name}: "),
            (lambda: path.write_bytes(b""), f"flownet: {name}: "),
        ):
            damage()
            for step in ("train", "freeze"):
                with self.subTest(want, step=step):
                    self.assertIn(want, self.step(step, shared, want=1))

    def test_links_and_missing_files(self):
        shared = self.copy()
        (shared / data.PLAN).rename(shared.parent / "plan.json")
        self.assertIn("plan.json is missing", self.step("train", shared, want=1))
        (shared / data.PLAN).symlink_to(shared.parent / "plan.json")
        self.assertIn("plan.json has no place", self.step("train", shared, want=1))
        self.assertIn("frozen.json is missing", self.step("score", self.copy(), want=1))


if __name__ == "__main__":
    unittest.main(verbosity=2)
