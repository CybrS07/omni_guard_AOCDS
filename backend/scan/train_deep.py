"""Train (or fine-tune) the three deep networks on YOUR PC. Uses a dedicated GPU if there is one, else an integrated GPU, else the CPU.

    python train_deep.py reg     --benign a.csv [b.csv ...] --malicious c.csv [d.csv ...]
    python train_deep.py header  --clean DIR --bad DIR            (or:  --clean DIR --synthesize 3000)
    python train_deep.py flow    --cic DIR_WITH_CIC_CSVS
    python train_deep.py <model> --finetune                       adjust the existing weights with the feedback collected on this PC
    python train_deep.py devices                                   show which device would be used

Needs the training extras:  pip install torch pandas scikit-learn     (see requirements-train.txt). The app itself does not need them.
Result: <data>/models/<model>.h5 with trained = 1 and a report (accuracy, precision, recall, AUC, label-shuffle control, device, dataset sizes).
The running app picks the new file up on its next start (or POST /api/ai/deep/reload) and the agent turns from "idle" to "active".
Data sets (none is bundled): see TRAINING_DATA.md.
"""
from __future__ import annotations

import argparse
import json
import random
import sys
import time
from pathlib import Path

import numpy as np

import ai_common
import deepnets
import deep_data
import gpu


MIN_PER_CLASS = {"reg": 300, "header": 300, "flow": 200, "cve": 200}  # examples per class below which a network is not trained


def build_torch(name: str, torch):
    """The same layer sizes as the .h5 file, as a torch network."""
    s = deepnets.SPECS[name]
    sizes = [s["in"], *s["hidden"], 1 if len(s["classes"]) == 2 else len(s["classes"])]
    layers = []
    for i, (a, b) in enumerate(zip(sizes[:-1], sizes[1:])):
        layers.append(torch.nn.Linear(a, b))
        if i < len(sizes) - 2:
            layers += [torch.nn.ReLU(), torch.nn.Dropout(0.2)]
    return torch.nn.Sequential(*layers)


def set_weights(net, layers, torch, device):
    """Copy numpy weights (from an existing .h5) into the torch network (fine-tuning)."""
    lin = [m for m in net if isinstance(m, torch.nn.Linear)]
    for m, (w, b) in zip(lin, layers):
        m.weight.data = torch.tensor(w.T.copy(), dtype=torch.float32, device=device)
        m.bias.data = torch.tensor(b.copy(), dtype=torch.float32, device=device)


def get_weights(net, torch):
    """Torch network -> numpy layers in the layout the .h5 file uses (in x out)."""
    return [(m.weight.data.cpu().numpy().T.copy(), m.bias.data.cpu().numpy().copy()) for m in net if isinstance(m, torch.nn.Linear)]


def fit(name, Xtr, ytr, Xva, yva, mean, std, dev, epochs, lr, torch, init_layers=None, quiet=False):
    """Train one network. Early stopping on the validation loss. Returns numpy layers."""
    s = deepnets.SPECS[name]
    binary = len(s["classes"]) == 2
    device = dev["device"]
    net = build_torch(name, torch).to(device)
    if init_layers:
        set_weights(net, init_layers, torch, device)
    sc = lambda X: torch.tensor(np.clip((X - mean) / np.where(std < 1e-6, 1.0, std), -6, 6), dtype=torch.float32, device=device)
    xt, xv = sc(Xtr), sc(Xva)
    if binary:
        pos = max(1.0, (ytr == 0).sum() / max(1, (ytr == 1).sum()))  # balance the two classes
        loss_fn = torch.nn.BCEWithLogitsLoss(pos_weight=torch.tensor([pos], dtype=torch.float32, device=device))
        yt = torch.tensor(ytr, dtype=torch.float32, device=device).unsqueeze(1)
        yv = torch.tensor(yva, dtype=torch.float32, device=device).unsqueeze(1)
    else:
        counts = np.bincount(ytr, minlength=len(s["classes"])).astype(np.float64)
        wts = counts.sum() / np.maximum(counts, 1) / len(counts)
        loss_fn = torch.nn.CrossEntropyLoss(weight=torch.tensor(wts, dtype=torch.float32, device=device))
        yt, yv = torch.tensor(ytr, dtype=torch.long, device=device), torch.tensor(yva, dtype=torch.long, device=device)
    opt = torch.optim.AdamW(net.parameters(), lr=lr, weight_decay=1e-3)
    best, best_state, bad = 1e9, None, 0
    n = len(xt)
    for ep in range(epochs):
        net.train()
        perm = torch.randperm(n, device=device)
        for i in range(0, n, 256):  # mini-batches of 256
            idx = perm[i:i + 256]
            opt.zero_grad()
            loss_fn(net(xt[idx]), yt[idx]).backward()
            opt.step()
        net.eval()
        with torch.no_grad():
            vl = float(loss_fn(net(xv), yv))
        if not quiet:
            print(f"  epoch {ep + 1:3d}  validation loss {vl:.4f}")
        if vl < best - 1e-4:
            best, best_state, bad = vl, {k: v.clone() for k, v in net.state_dict().items()}, 0
        else:
            bad += 1
            if bad >= 6:  # no improvement for 6 epochs: stop
                break
    if best_state:
        net.load_state_dict(best_state)
    return get_weights(net, torch), ep + 1


def evaluate(name, layers, X, y, mean, std, thr=0.5):
    """Accuracy, precision, recall, F1 (+ AUC for two classes) on data the network never saw."""
    from sklearn import metrics

    m = {"layers": layers, "mean": mean, "std": std}
    p = deepnets.forward(m, X)
    out = {"n": int(len(y))}
    if len(deepnets.SPECS[name]["classes"]) == 2:
        pred = (p >= thr).astype(int)
        out.update(threshold=round(float(thr), 3), accuracy=round(float(metrics.accuracy_score(y, pred)), 4), precision=round(float(metrics.precision_score(y, pred, zero_division=0)), 4),
                   recall=round(float(metrics.recall_score(y, pred, zero_division=0)), 4), f1=round(float(metrics.f1_score(y, pred, zero_division=0)), 4),
                   false_alarm_rate=round(float(((pred == 1) & (y == 0)).sum() / max(1, (y == 0).sum())), 4),
                   auc=round(float(metrics.roc_auc_score(y, p)), 4) if len(set(y)) > 1 else None, confusion=metrics.confusion_matrix(y, pred, labels=[0, 1]).tolist())
    else:
        pred = p.argmax(axis=1)
        k = len(deepnets.SPECS[name]["classes"])
        out.update(accuracy=round(float(metrics.accuracy_score(y, pred)), 4), macro_f1=round(float(metrics.f1_score(y, pred, average="macro", zero_division=0)), 4),
                   recall_per_class={c: round(float(((pred == i) & (y == i)).sum() / max(1, (y == i).sum())), 4) for i, c in enumerate(deepnets.SPECS[name]["classes"])},
                   confusion=metrics.confusion_matrix(y, pred, labels=list(range(k))).tolist())
    return out


def split(X, y, groups, seed):
    """70 / 15 / 15 split, done separately for every class so each class is on every side.
    Rows of one group (same registry key, same folder, same hour of traffic) stay together, but only when the groups are many and small;
    one dominant group (e.g. every malicious Run-key change shares a parent key) would put a whole class on one side, so that class is split at random."""
    rng = np.random.default_rng(seed)
    parts = ([], [], [])
    modes = {}
    for c in np.unique(y):
        idx = np.where(y == c)[0]
        grouped = False
        if groups is not None:
            ug, inv, cnt = np.unique(groups[idx], return_inverse=True, return_counts=True)
            grouped = len(ug) >= 20 and cnt.max() / len(idx) <= 0.3
        if grouped:
            order = rng.permutation(len(ug))
            rank = order[inv]  # shuffled group number of every row
            idx = idx[np.argsort(rank, kind="stable")]
        else:
            idx = rng.permutation(idx)
        n = len(idx)
        a, b = int(n * 0.7), int(n * 0.85)
        for part, chunk in zip(parts, (idx[:a], idx[a:b], idx[b:])):
            part.extend(chunk.tolist())
        modes[int(c)] = "grouped" if grouped else "random"
    split.modes = modes  # reported next to the results
    return tuple(np.array(rng.permutation(p)) for p in parts)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("model", choices=["reg", "header", "flow", "cve", "devices"])
    ap.add_argument("--benign", nargs="*", default=[], help="reg: csv/jsonl files of normal registry changes")
    ap.add_argument("--malicious", nargs="*", default=[], help="reg: csv/jsonl files of malicious registry changes")
    ap.add_argument("--clean", help="header: folder of normal files (pictures, documents ...)")
    ap.add_argument("--bad", help="header: folder of files that really hide code (your own collection)")
    ap.add_argument("--synthesize", type=int, default=0, help="header: make N positives by hiding harmless test scripts in your clean files (labelled synthetic in the report)")
    ap.add_argument("--cve", help="cve: folder with CVE JSON 5 records (and optionally kev.json)")
    ap.add_argument("--nsl", help="flow: folder with KDDTrain+.txt / KDDTest+.txt (NSL-KDD)")
    ap.add_argument("--cic", help="flow: folder with CIC-IDS2017 / CIC-DDoS2019 csv files (the versions that have IPs and timestamps)")
    ap.add_argument("--finetune", action="store_true", help="adjust the existing weights with the feedback collected on this PC")
    ap.add_argument("--epochs", type=int, default=60)
    ap.add_argument("--lr", type=float, default=1e-3)
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--allow-small", action="store_true", help="train even with fewer examples than the minimum (test runs only; the report is marked)")
    ap.add_argument("--device", choices=["auto", "cpu", "gpu"], default="auto")
    ap.add_argument("--max-rows", type=int, default=400000, help="cap on rows read (memory)")
    ap.add_argument("--out", help="folder for the result (default: <data>/models)")
    a = ap.parse_args()
    import torch

    dev = gpu.pick(a.device)
    print(f"device: {dev['name']}  ({dev['kind']}, {dev['backend']})")
    if a.model == "devices":
        return
    name = {"reg": "reg_net", "header": "header_net", "flow": "flow_net", "cve": "cve_net"}[a.model]
    random.seed(a.seed)
    np.random.seed(a.seed)
    torch.manual_seed(a.seed)
    out_dir = Path(a.out) if a.out else ai_common.SYNCED_DIR
    t0 = time.time()
    cur = deepnets.load(name)
    sources: dict = {}

    if a.finetune:  # ------------------------------------------------ adjust the existing weights with the user's own feedback
        if not cur or not cur["trained"]:
            sys.exit("Fine-tuning needs a trained network first. Train from a data set, then fine-tune.")
        X, y = deepnets.feedback_load(name)
        if len(y) < 20 or len(set(y.tolist())) < 2:
            sys.exit(f"Only {len(y)} feedback samples ({sorted(set(y.tolist()))} classes): collect at least 20 with both classes first.")
        groups, sources = None, {"feedback_samples": int(len(y))}
        mean, std, init, lr, epochs = cur["mean"], cur["std"], cur["layers"], min(a.lr, 3e-4), min(a.epochs, 12)  # small steps: keep what was learned
    else:  # ---------------------------------------------------------- train from a data set
        if a.model == "reg":
            X, y, groups, sources = deep_data.load_reg(a.benign, a.malicious, a.max_rows)
        elif a.model == "cve":
            X, y, groups, sources = deep_data.load_cve(a.cve, a.max_rows)
        elif a.model == "header":
            X, y, groups, sources = deep_data.load_header(a.clean, a.bad, a.synthesize, a.max_rows)
        else:
            X, y, groups, sources = deep_data.load_nsl(a.nsl, a.max_rows) if a.nsl else deep_data.load_cic(a.cic, a.max_rows)
        mean, std, init, lr, epochs = None, None, None, a.lr, a.epochs
    classes = deepnets.SPECS[name]["classes"]
    print(f"rows: {len(y)}  per class: " + ", ".join(f"{c}={int((y == i).sum())}" for i, c in enumerate(classes)))
    if not a.finetune:  # refuse to call a network "trained" on a handful of examples
        need = MIN_PER_CLASS[a.model]
        small = [f"{c} ({int((y == i).sum())})" for i, c in enumerate(classes) if int((y == i).sum()) < need and (y == i).any()]
        if small and not a.allow_small:
            sys.exit(f"Too few examples for {', '.join(small)}: at least {need} per class are needed (or pass --allow-small for a test run; the report will say so). "
                     "Get more data: see datasets/fetch_datasets.py and TRAINING_DATA.md.")
    tr, va, te = split(X, y, groups, a.seed)
    if mean is None:  # the scaler comes from the training rows only
        mean, std = X[tr].mean(axis=0), X[tr].std(axis=0)
    layers, ep = fit(name, X[tr], y[tr], X[va], y[va], mean, std, dev, epochs, lr, torch, init)
    thr = deepnets.SPECS[name]["threshold"]
    if len(deepnets.SPECS[name]["classes"]) == 2:  # the alarm line is chosen on the VALIDATION rows (best F1), never on the test rows
        from sklearn import metrics as _m
        pv = deepnets.forward({"layers": layers, "mean": mean, "std": std}, X[va])
        best = (-1.0, thr)
        for t in np.linspace(0.05, 0.99, 95):
            f1 = _m.f1_score(y[va], (pv >= t).astype(int), zero_division=0)
            if f1 > best[0]:
                best = (f1, float(t))
        thr = best[1]
    rep = {"trained_at": time.strftime("%Y-%m-%d %H:%M:%S"), "seconds": round(time.time() - t0, 1), "epochs": ep, "params": deepnets.param_count(name), "device": {k: v for k, v in dev.items() if k != "device"},
           "sources": sources, "split": {deepnets.SPECS[name]["classes"][k]: v for k, v in split.modes.items()}, "rows": {"train": int(len(tr)), "validation": int(len(va)), "test": int(len(te))},
           "train": evaluate(name, layers, X[tr], y[tr], mean, std, thr), "validation": evaluate(name, layers, X[va], y[va], mean, std, thr), "test": evaluate(name, layers, X[te], y[te], mean, std, thr),
           "threshold": thr, "finetuned": bool(a.finetune), "small_data_run": bool(a.allow_small and not a.finetune and any(int((y == i).sum()) < MIN_PER_CLASS[a.model] for i in range(len(classes))))}
    if not a.finetune:  # label-shuffle control: with random labels the score must fall to chance, otherwise the data leaks the answer
        sh = y[tr].copy()
        np.random.shuffle(sh)
        l2, _ = fit(name, X[tr], sh, X[va], np.random.permutation(y[va]), mean, std, dev, 8, lr, torch, quiet=True)
        rep["label_shuffle_control_accuracy"] = evaluate(name, l2, X[te], y[te], mean, std, thr)["accuracy"]
    path = out_dir / deepnets.SPECS[name]["file"]
    deepnets.save(path, name, layers, mean, std, True, rep)
    deepnets.reload()
    print(json.dumps({k: rep[k] for k in ("train", "validation", "test") if k in rep}, indent=1))
    print(f"saved {path}  ({rep['params']:,} parameters, trained on {dev['name']})")
    if rep["test"]["accuracy"] < 0.8:
        print("WARNING: test accuracy is below 80 %: do not rely on this network until you have better data.")


if __name__ == "__main__":
    import admin

    admin.require_admin()
    main()
