"""One command: download the public data, train the three agents on THIS PC (dedicated GPU > integrated GPU > CPU),
write the three .h5 files into backend/scan/models/ (the folder that is shipped), print what each one learned.

    pip install -r ../backend/scan/requirements-train.txt
    python train_all.py                  # fetch (if needed) + train reg, header, flow
    python train_all.py --only flow      # just one agent
    python train_all.py --skip-fetch     # data is already here
    python train_all.py --delete-data    # afterwards remove the downloaded data: only the small .h5 files stay

The data (100-300 MB) is NEVER shipped. The learned numbers live in the .h5 files (about 0.6 MB in total).
Numbers printed at the end come from a test split the agent never trained on, plus a label-shuffle control. Quote those and nothing else.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCAN = HERE.parent / "backend" / "scan"
MODELS = SCAN / "models"


STATUS = Path(os.environ.get("SOC_SCAN_DATA") or SCAN.parent / "data" / "scan") / "train_status.json"  # read by the AI Shield page


def say_status(state: str, message: str, **more) -> None:
    """Tell the app what the automatic training is doing (shown on the AI Shield page)."""
    try:
        import time
        STATUS.parent.mkdir(parents=True, exist_ok=True)
        STATUS.write_text(json.dumps({"state": state, "message": message, "at": time.strftime("%Y-%m-%d %H:%M:%S"), **more}), encoding="utf-8")
    except OSError:
        pass


def all_trained() -> bool:
    try:
        import h5py
        for n in ("reg_net", "header_net", "flow_net"):
            with h5py.File(MODELS / f"{n}.h5", "r") as f:
                if not int(f.attrs.get("trained", 0)):
                    return False
        return True
    except Exception:
        return False


def run(cmd: list[str], cwd: Path) -> int:
    print("\n$", " ".join(cmd), flush=True)
    return subprocess.call(cmd, cwd=cwd)


def have(pattern_dir: Path, pattern: str, minimum: int = 1) -> bool:
    return pattern_dir.is_dir() and len(list(pattern_dir.rglob(pattern))) >= minimum


def report(h5: Path) -> None:
    try:
        import h5py
        with h5py.File(h5, "r") as f:
            trained = int(f.attrs.get("trained", 0))
            params = int(f.attrs.get("params", 0))
            rep = f.attrs.get("report", "")
        rep = rep.decode() if isinstance(rep, bytes) else str(rep)
        print(f"\n== {h5.name}: {'TRAINED' if trained else 'still untrained'} | {params:,} parameters | {h5.stat().st_size / 1024:.0f} KB")
        if rep:
            print(rep[:1500])
    except Exception as e:
        print(f"{h5.name}: could not read ({e})")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--only", choices=["reg", "header", "flow"], action="append", help="train only this agent (repeatable)")
    ap.add_argument("--skip-fetch", action="store_true")
    ap.add_argument("--delete-data", action="store_true", help="remove datasets/registry, datasets/cic, datasets/files after training")
    ap.add_argument("--epochs", type=int, default=60)
    ap.add_argument("--device", choices=["auto", "cpu", "gpu"], default="auto")
    ap.add_argument("--synthesize", type=int, default=3000, help="header: hidden-text positives made from your clean files (marked synthetic in the report)")
    ap.add_argument("--auto", action="store_true", help="used by `npm run dev`: only trains what is missing, writes progress for the AI Shield page, removes the downloaded data afterwards")
    ap.add_argument("--check", action="store_true", help="exit code 0 when all three agents are already trained")
    ap.add_argument("--clean-from", action="append", default=[], help="header: extra folder with normal pictures / documents")
    a = ap.parse_args()
    if a.check:
        return 0 if all_trained() else 1
    todo = a.only or ["reg", "header", "flow"]
    py = sys.executable
    if a.auto:
        def trained(n: str) -> bool:
            try:
                import h5py
                with h5py.File(MODELS / f"{n}_net.h5", "r") as f:
                    return bool(int(f.attrs.get("trained", 0)))
            except Exception:
                return False
        todo = [m for m in todo if not trained({"reg": "reg", "header": "header", "flow": "flow"}[m])]
        a.delete_data = True
        if not todo:
            say_status("done", "all three agents are trained")
            return 0
        say_status("running", "downloading the public data and training: " + ", ".join(todo) + " (the app works meanwhile; these agents switch on by themselves when finished)")

    run([py, "train_deep.py", "devices"], SCAN)  # shows which GPU will be used

    if not a.skip_fetch:
        if "reg" in todo and not have(HERE / "registry", "malicious.csv"):
            run([py, "fetch_datasets.py", "registry"], HERE)
        if "flow" in todo and not have(HERE / "cic", "*.csv") and not have(HERE / "nsl", "KDD*.txt"):
            run([py, "fetch_datasets.py", "network"], HERE)
        if "header" in todo and not have(HERE / "files" / "clean", "*", 300):
            run([py, "fetch_datasets.py", "headers", *sum((["--from", f] for f in a.clean_from), [])], HERE)

    common = ["--epochs", str(a.epochs), "--device", a.device, "--out", str(MODELS)]
    failed = []
    if "reg" in todo:
        if have(HERE / "registry", "malicious.csv"):
            failed.append("reg") if run([py, "train_deep.py", "reg", "--benign", str(HERE / "registry" / "benign.csv"), "--malicious", str(HERE / "registry" / "malicious.csv"), *common], SCAN) else None
        else:
            print("reg: no data (datasets/registry/malicious.csv). Skipped.")
            failed.append("reg")
    if "header" in todo:
        if have(HERE / "files" / "clean", "*", 50):
            failed.append("header") if run([py, "train_deep.py", "header", "--clean", str(HERE / "files" / "clean"), "--synthesize", str(a.synthesize), *common], SCAN) else None
        else:
            print("header: no clean files (datasets/files/clean). Skipped.")
            failed.append("header")
    if "flow" in todo:
        if have(HERE / "cic", "*.csv"):
            failed.append("flow") if run([py, "train_deep.py", "flow", "--cic", str(HERE / "cic"), *common], SCAN) else None
        elif have(HERE / "nsl", "KDD*.txt"):
            failed.append("flow") if run([py, "train_deep.py", "flow", "--nsl", str(HERE / "nsl"), *common], SCAN) else None
        else:
            print("flow: no data (datasets/cic/*.csv). Skipped.")
            failed.append("flow")

    for name in ("reg_net", "header_net", "flow_net"):
        if (MODELS / f"{name}.h5").exists():
            report(MODELS / f"{name}.h5")

    if a.delete_data and not failed:
        for d in ("registry", "cic", "nsl", "files"):
            shutil.rmtree(HERE / d, ignore_errors=True)
        print("\nDownloaded data removed. Ship backend/scan/models/*.h5 only.")
    if a.auto:
        say_status("failed" if failed else "done", ("not trained: " + ", ".join(failed) + " (see data/logs/train.txt; the other agents are active)") if failed else "all agents are trained and active", failed=failed)
    if failed:
        print("\nNot trained:", ", ".join(failed), "(see the messages above). The other agents are finished.")
    print("\nNext: restart the scan service (or POST /api/ai/deep/reload). The agents become active as soon as their .h5 says TRAINED.")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
