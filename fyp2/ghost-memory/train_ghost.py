"""Train the Ghost module: a small CNN that reads the memory-forensics numbers of one memory dump as a 2D "image" and says
benign / malicious.  Data: CIC-MalMem-2022 (Canadian Institute for Cybersecurity), a CSV of 58,596 memory dumps (29,298 benign and
29,298 malicious, 55 numbers each, made with Volatility 3 + VolMemLyzer).

    python train_ghost.py --csv Obfuscated-MalMem2022.csv

Honest points (they are written into the report that ships with the model):
  * The "image" is the 55 numbers laid out on an 8x8 grid (padded with zeros); it is NOT a picture of raw RAM bytes.
  * The dumps come from virtual machines. Test = whole malware FAMILIES the network never saw (leave-family-out).
  * The numbers come from Volatility on a memory DUMP, so the model is used on a dump's VolMemLyzer row (POST /api/ghost/csv), not on
    the live PC: live Windows readings differ a lot from these lab VMs and would be mis-judged.
Needs the training extras (torch, onnx):  pip install torch onnx onnxruntime
"""
from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

import numpy as np

import ai_common

GRID = 8
MODEL_FILE = "ghost_cnn_int8.onnx"
SCALER_FILE = "ghost_scaler.json"


def load(csv_path: str):
    import pandas as pd

    d = pd.read_csv(csv_path)
    feat = [c for c in d.columns if c not in ("Category", "Class")]
    y = (d["Class"].astype(str).str.lower() != "benign").astype(np.int64).to_numpy()
    mal = d["Category"].astype(str) != "Benign"
    fam = d["Category"].astype(str).str.split("-").str[:2].str.join("-").where(mal, "benign-" + pd.Series(np.arange(len(d)) % 40, index=d.index).astype(str))
    X = np.log1p(np.clip(d[feat].to_numpy(dtype=np.float64), 0, None))
    return X.astype(np.float32), y, fam.to_numpy(), feat


def to_grid(X: np.ndarray) -> np.ndarray:
    g = np.zeros((len(X), 1, GRID, GRID), dtype=np.float32)
    g.reshape(len(X), -1)[:, : X.shape[1]] = X
    return g


def make_net():
    import torch.nn as nn

    return nn.Sequential(
        nn.Conv2d(1, 16, 3, padding=1), nn.ReLU(),
        nn.Conv2d(16, 32, 3, padding=1), nn.ReLU(), nn.MaxPool2d(2),
        nn.Conv2d(32, 32, 3, padding=1), nn.ReLU(), nn.AdaptiveAvgPool2d(2),
        nn.Flatten(), nn.Dropout(0.3), nn.Linear(128, 32), nn.ReLU(), nn.Linear(32, 1),
    )


def main() -> None:
    import torch
    from sklearn import metrics

    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--csv", required=True)
    ap.add_argument("--epochs", type=int, default=30)
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--out", default=str(ai_common.BUNDLED_DIR))
    a = ap.parse_args()
    torch.manual_seed(a.seed)
    rng = np.random.default_rng(a.seed)
    X, y, fam, feat = load(a.csv)
    mean, std = X.mean(0), X.std(0)
    std[std < 1e-6] = 1.0

    fams = sorted(set(f for f in fam if not f.startswith("benign-")))
    hold = set(rng.choice(fams, max(3, len(fams) // 4), replace=False))  # malware families never seen in training
    benign_groups = sorted(set(f for f in fam if f.startswith("benign-")))
    bhold = set(rng.choice(benign_groups, len(benign_groups) // 4, replace=False))
    test = np.array([(f in hold) or (f in bhold) for f in fam])
    tr_idx, te_idx = np.where(~test)[0], np.where(test)[0]
    val = rng.random(len(tr_idx)) < 0.12
    tr, va = tr_idx[~val], tr_idx[val]

    def tensor(idx):
        return torch.tensor(to_grid((X[idx] - mean) / std)), torch.tensor(y[idx], dtype=torch.float32)

    net = make_net()
    params = sum(p.numel() for p in net.parameters())
    opt = torch.optim.AdamW(net.parameters(), lr=2e-3, weight_decay=1e-3)
    Xt, yt = tensor(tr)
    Xv, yv = tensor(va)
    best, best_state = 1e9, None
    for ep in range(a.epochs):
        net.train()
        perm = torch.randperm(len(Xt))
        for i in range(0, len(perm), 256):
            b = perm[i:i + 256]
            opt.zero_grad()
            loss = torch.nn.functional.binary_cross_entropy_with_logits(net(Xt[b]).squeeze(1), yt[b])
            loss.backward()
            opt.step()
        net.eval()
        with torch.no_grad():
            vl = float(torch.nn.functional.binary_cross_entropy_with_logits(net(Xv).squeeze(1), yv))
        if vl < best:
            best, best_state = vl, {k: v.clone() for k, v in net.state_dict().items()}
        if ep % 5 == 0:
            print(f"epoch {ep + 1:2d}  validation loss {vl:.4f}")
    net.load_state_dict(best_state)
    net.eval()

    def score(idx):
        with torch.no_grad():
            return torch.sigmoid(net(torch.tensor(to_grid((X[idx] - mean) / std))).squeeze(1)).numpy()

    pv = score(va)
    thr = max(np.linspace(0.05, 0.95, 91), key=lambda t: metrics.f1_score(y[va], pv >= t))
    pt = score(te_idx)
    pred = (pt >= thr).astype(int)
    rep = {"accuracy": round(float(metrics.accuracy_score(y[te_idx], pred)), 4), "precision": round(float(metrics.precision_score(y[te_idx], pred, zero_division=0)), 4),
           "recall": round(float(metrics.recall_score(y[te_idx], pred, zero_division=0)), 4), "false_alarm_rate": round(float(((pred == 1) & (y[te_idx] == 0)).sum() / max(1, (y[te_idx] == 0).sum())), 4),
           "auc": round(float(metrics.roc_auc_score(y[te_idx], pt)), 4), "n": int(len(te_idx))}
    # control: the same network with shuffled labels must fall to chance
    sh = yt[torch.randperm(len(yt))]
    n2 = make_net()
    o2 = torch.optim.AdamW(n2.parameters(), lr=2e-3)
    for _ in range(8):
        for i in range(0, len(Xt), 256):
            o2.zero_grad()
            torch.nn.functional.binary_cross_entropy_with_logits(n2(Xt[i:i + 256]).squeeze(1), sh[i:i + 256]).backward()
            o2.step()
    n2.eval()
    with torch.no_grad():
        ctl = float(((torch.sigmoid(n2(torch.tensor(to_grid((X[te_idx] - mean) / std)))).squeeze(1).numpy() >= 0.5).astype(int) == y[te_idx]).mean())

    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    fp32 = out / "ghost_cnn_fp32.onnx"
    torch.onnx.export(net, torch.zeros(1, 1, GRID, GRID), str(fp32), input_names=["image"], output_names=["logit"], dynamic_axes={"image": {0: "n"}, "logit": {0: "n"}}, opset_version=17, dynamo=False)
    from onnxruntime.quantization import QuantType, quantize_dynamic

    int8 = out / MODEL_FILE
    quant = "int8"
    try:
        quantize_dynamic(str(fp32), str(int8), weight_type=QuantType.QInt8)
        import onnxruntime as ort

        s32, s8 = ort.InferenceSession(str(fp32)), ort.InferenceSession(str(int8))
        probe = to_grid((X[te_idx[:300]] - mean) / std)
        agree = float((((s32.run(None, {"image": probe})[0] >= 0) == (s8.run(None, {"image": probe})[0] >= 0)).mean()))
        if agree < 0.97:
            raise RuntimeError(f"int8 agrees with fp32 on only {agree:.3f}")
    except Exception as e:  # keep a working model: ship the fp32 file under the same name
        print("INT8 not used:", e)
        fp32.replace(int8)
        quant, agree = "fp32 (int8 lost accuracy or is not supported here)", 1.0
    fp32.unlink(missing_ok=True)
    (out / SCALER_FILE).write_text(json.dumps({"mean": mean.tolist(), "std": std.tolist(), "threshold": float(thr), "features": feat, "grid": GRID}), encoding="utf-8")
    report = {"trained_at": time.time(), "dataset": "CIC-MalMem-2022 (58,596 memory dumps, 55 Volatility/VolMemLyzer numbers each)", "parameters": params, "quantisation": quant,
              "int8_fp32_agreement": round(agree, 4), "test_malware_families_never_seen": sorted(hold), "test": rep, "label_shuffle_control_accuracy": round(ctl, 4),
              "threshold": float(thr), "size_kb": round(int8.stat().st_size / 1024, 1), "sha256": ai_common.sha256_of(int8),
              "note": "55 numbers laid on an 8x8 grid (not raw RAM pixels); lab virtual machines; use on VolMemLyzer rows of memory dumps, not on the live PC"}
    ai_common.write_manifest({MODEL_FILE: report}, out)
    print(json.dumps(report, indent=1))


if __name__ == "__main__":
    main()
