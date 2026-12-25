"""two towers and a correlation over lags; a pair is scored from its two traces alone"""

import copy
import json

import numpy as np
import torch
import torch.nn.functional as F
from torch import nn

import data
from data import Refused


def setup(training):
    torch.set_num_threads(training["threads"])
    torch.use_deterministic_algorithms(True)


def normalize(x):
    x = x - x.mean(-1, keepdim=True)
    return x / (x.norm(dim=-1, keepdim=True) + 1e-6)


def correlate(entry, exit, first, last):
    """entries x exits x channels x lags; at a lag above zero the exit comes later"""
    steps = entry.shape[-1]
    out = []
    for lag in range(first, last + 1):
        a = entry[..., max(0, -lag) : steps - max(0, lag)]
        b = exit[..., max(0, lag) : steps - max(0, -lag)]
        out.append(torch.einsum("ict,jct->ijc", a, b))
    return torch.stack(out, -1)


class Network(nn.Module):
    def __init__(self, view, t):
        super().__init__()
        wide, narrow = t["tower_channels"]
        k = t["tower_kernel"]

        def tower():
            return nn.Sequential(
                nn.Conv1d(1 + (view == "late"), wide, k, padding=k // 2), nn.ReLU(), nn.Conv1d(wide, narrow, k, padding=k // 2)
            )

        self.entry, self.exit = tower(), tower()
        k = t["head_kernel"]
        self.head = nn.Sequential(nn.Conv1d(narrow, t["head_channels"], k, padding=k // 2), nn.ReLU(), nn.Conv1d(t["head_channels"], 1, 1))
        self.lags, self.scale = t["lags"], t["correlation_scale"]

    def forward(self, entry, exit):
        r = correlate(normalize(self.entry(entry)), normalize(self.exit(exit)), *self.lags)
        out = self.head(r.flatten(0, 1) * self.scale)
        return torch.logsumexp(out.squeeze(1), -1).unflatten(0, r.shape[:2])


def pair_loss(scores):
    """the right exit among those of the block and the right entry among them, exit i being that of entry i"""
    truth = torch.arange(len(scores))
    return (F.cross_entropy(scores, truth) + F.cross_entropy(scores.T, truth)) / 2


# in double precision the order of the sums, which changes with the flows beside
# a pair, stays far below the 1e-6 the scores are rounded to
def score(net, entry, exit):
    net = copy.deepcopy(net).double()
    with torch.no_grad():
        return net(torch.from_numpy(entry).double(), torch.from_numpy(exit).double())


# the code goes with the weights, so that no other code goes on with them
def save(net, f):
    np.savez(f, code=np.array(json.dumps(data.code())), **{name: value.numpy() for name, value in net.state_dict().items()})


def load(path, view, t):
    net = Network(view, t)
    want = net.state_dict()
    try:
        with np.load(path, allow_pickle=False) as z:
            got = {name: z[name] for name in z.files}
        code = json.loads(got.pop("code").item()) if "code" in got else None
    except Exception as e:  # numpy, zipfile and json each fail on damage in ways of their own
        raise Refused(f"{path.name}: {e}") from e
    if code is None:
        raise Refused(f"{path.name}: the code it was trained by is not named")
    data.same_code(code, f"the training of {path.name}")
    if got.keys() != want.keys() or any(got[n].dtype != np.float32 or got[n].shape != tuple(want[n].shape) for n in want):
        raise Refused(f"{path.name}: not the weights of this network")
    net.load_state_dict({name: torch.from_numpy(value) for name, value in got.items()})
    return net
