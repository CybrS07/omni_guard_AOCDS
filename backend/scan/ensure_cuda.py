"""Windows/Linux with an NVIDIA card: the default PyPI torch is CPU-only. Swap in the CUDA build once so training uses the card.

Called by scripts/dev.cjs before the automatic training. Never fails the start: any problem just means training runs on the CPU
(or the integrated GPU through torch-directml, see gpu.py). Not tested on a machine with an NVIDIA card (the sandbox has none).
"""
import shutil
import subprocess
import sys

CUDA_INDEX = "https://download.pytorch.org/whl/cu126"


def main() -> int:
    if not shutil.which("nvidia-smi"):
        print("[cuda] no NVIDIA card found: training uses the integrated GPU or the CPU")
        return 0
    try:
        import torch
        if torch.cuda.is_available():
            print("[cuda] torch already sees the NVIDIA card")
            return 0
    except ImportError:
        pass
    uv = shutil.which("uv")
    if not uv:
        return 0
    print("[cuda] NVIDIA card found but torch is the CPU build: installing the CUDA build (about 2.5 GB, once) ...")
    r = subprocess.call([uv, "pip", "install", "--python", sys.executable, "--reinstall-package", "torch", "torch", "--index-url", CUDA_INDEX])
    print("[cuda] done" if r == 0 else "[cuda] could not install the CUDA build: training will use the CPU")
    return 0


if __name__ == "__main__":
    import admin

    admin.require_admin()
    sys.exit(main())
