"""TEST HELPER ONLY: writes random, untrained .h5 files into a folder (tests/test_deepnets.py uses it).

Nothing from here is shipped: the app has no dummy models. The real files are made by datasets/train_all.py (npm run dev starts it).
"""
from __future__ import annotations

import sys
from pathlib import Path

import numpy as np

import deepnets

OUT = Path(__file__).parent / "models"


def init_layers(name: str, seed: int) -> list:
    """Random weights with the right shapes for a network."""
    s = deepnets.SPECS[name]
    sizes = [s["in"], *s["hidden"], 1 if len(s["classes"]) == 2 else len(s["classes"])]
    rng = np.random.default_rng(seed)
    return [(rng.normal(0, math_sqrt(2.0 / a), (a, b)).astype(np.float32), np.zeros(b, np.float32)) for a, b in zip(sizes[:-1], sizes[1:])]


def math_sqrt(x: float) -> float:
    return float(np.sqrt(x))


def main(out: Path = OUT) -> None:
    for seed, name in enumerate(deepnets.SPECS, start=7):
        s = deepnets.SPECS[name]
        layers = init_layers(name, seed)
        report = {"note": "UNTRAINED random starting weights. Run train_deep.py on your PC to train.", "threshold": s["threshold"], "params": deepnets.param_count(name)}
        deepnets.save(out / s["file"], name, layers, np.zeros(s["in"], np.float32), np.ones(s["in"], np.float32), False, report)
        print(f"{s['file']}: {deepnets.param_count(name):,} parameters, untrained")


if __name__ == "__main__":
    import admin

    admin.require_admin()
    main(Path(sys.argv[1]) if len(sys.argv) > 1 else OUT)
