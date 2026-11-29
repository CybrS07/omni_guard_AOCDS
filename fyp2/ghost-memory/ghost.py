"""Ghost: a small CNN that judges the memory-forensics numbers of one memory DUMP (CIC-MalMem-2022 format, 55 numbers made by Volatility 3 + VolMemLyzer).

An incident responder dumps the RAM of a suspect machine, runs VolMemLyzer on it and sends the CSV row here (POST /api/ai/ghost/csv).
It is NOT run on the live PC: the model was trained on lab virtual machines, and the numbers of a live Windows PC look very different.
The model and its scaler are shipped: ghost_cnn_int8.onnx + ghost_scaler.json (train_ghost.py made them). No ONNX Runtime or no file: it stays idle.
"""
from __future__ import annotations

import csv
import io
import json
from typing import Optional

import numpy as np

import ai_common

MODEL = ai_common.OnnxModel("ghost_cnn_int8.onnx")
SCALER_FILE = "ghost_scaler.json"
_scaler: Optional[dict] = None


def _load_scaler() -> Optional[dict]:
    global _scaler
    if _scaler is None:
        for folder in (ai_common.SYNCED_DIR, ai_common.BUNDLED_DIR):
            p = folder / SCALER_FILE
            if p.exists():
                try:
                    _scaler = json.loads(p.read_text(encoding="utf-8"))
                    break
                except (OSError, ValueError):
                    pass
    return _scaler


def feature_names() -> list[str]:
    s = _load_scaler()
    return list(s["features"]) if s else []


def status() -> dict:
    s = _load_scaler()
    st = MODEL.status() if ai_common.available() else {"state": "off: ONNX Runtime missing"}
    return {**st, "ready": bool(s) and MODEL.path().exists() and ai_common.available(), "features": len(s["features"]) if s else 0, "uses": "VolMemLyzer rows of memory dumps (not the live PC)"}


def judge(rows: list[dict]) -> Optional[list[dict]]:
    """rows: dicts with the 55 VolMemLyzer column names. -> [{label, prob, missing}] or None when the model cannot run."""
    s = _load_scaler()
    if not s or not ai_common.available() or not MODEL.path().exists():
        return None
    names, mean, std, n = s["features"], np.asarray(s["mean"], np.float32), np.asarray(s["std"], np.float32), s["grid"]
    X = np.zeros((len(rows), len(names)), np.float32)
    miss = []
    for i, r in enumerate(rows):
        absent = 0
        for j, k in enumerate(names):
            try:
                X[i, j] = max(0.0, float(r[k]))
            except (KeyError, TypeError, ValueError):
                absent += 1
        miss.append(absent)
    g = np.zeros((len(rows), 1, n, n), np.float32)
    g.reshape(len(rows), -1)[:, : len(names)] = (np.log1p(X) - mean) / std
    try:
        logit = MODEL.run({"image": g})[0].reshape(-1)
    except Exception:
        return None
    p = 1.0 / (1.0 + np.exp(-logit))
    thr = float(s.get("threshold", 0.5))
    return [{"label": "malicious" if x >= thr else "benign", "prob": round(float(x), 4), "missing_columns": m} for x, m in zip(p, miss)]


def judge_csv(text: str, limit: int = 2000) -> Optional[list[dict]]:
    rows = []
    for rec in csv.DictReader(io.StringIO(text)):
        rows.append(rec)
        if len(rows) >= limit:
            break
    return judge(rows)
