"""Pick the best compute device for TRAINING the deep models (used by train_deep.py, never by the running app).

Order of preference, as asked:
    1. a dedicated GPU      NVIDIA (CUDA) or AMD (ROCm build of PyTorch), or an Intel Arc / AMD / NVIDIA card through DirectML
    2. an integrated GPU    Intel / AMD graphics through DirectML (Windows) or Intel XPU
    3. the CPU              always works

Running the models (inference) is tiny numpy maths and stays on the CPU: moving a 30 000-number network to a GPU would be slower.
Nothing here is imported when the app runs, so a PC without torch loses nothing.
"""
from __future__ import annotations

DEDICATED_HINTS = ("nvidia", "geforce", "rtx", "gtx", "quadro", "tesla", "radeon rx", "radeon pro", "arc a", "arc b", "instinct")  # names of cards that are not integrated


def _dml_devices(torch_directml) -> list[tuple[int, str]]:
    out = []
    try:
        for i in range(torch_directml.device_count()):
            out.append((i, str(torch_directml.device_name(i))))
    except Exception:  # driver trouble: ignore DirectML
        return []
    return out


def pick(prefer: str = "auto") -> dict:
    """-> {"device": torch.device, "kind": "dedicated|integrated|cpu", "name": str, "backend": str}.  prefer = auto | cpu | gpu"""
    import torch  # imported here so the rest of the app never needs torch

    if prefer != "cpu":
        if torch.cuda.is_available():  # NVIDIA CUDA, or AMD with the ROCm build (also reports as cuda)
            return {"device": torch.device("cuda"), "kind": "dedicated", "name": torch.cuda.get_device_name(0), "backend": "cuda"}
        try:  # Intel GPUs through PyTorch's own XPU backend
            if hasattr(torch, "xpu") and torch.xpu.is_available():
                name = torch.xpu.get_device_name(0)
                return {"device": torch.device("xpu"), "kind": "dedicated" if any(h in name.lower() for h in DEDICATED_HINTS) else "integrated", "name": name, "backend": "xpu"}
        except Exception:
            pass
        try:  # DirectML: any DirectX 12 GPU on Windows (AMD, Intel, NVIDIA)
            import torch_directml  # pip install torch-directml

            devs = _dml_devices(torch_directml)
            if devs:
                dedicated = [d for d in devs if any(h in d[1].lower() for h in DEDICATED_HINTS)]
                i, name = (dedicated or devs)[0]  # a dedicated card first, else the integrated one
                return {"device": torch_directml.device(i), "kind": "dedicated" if dedicated else "integrated", "name": name, "backend": "directml"}
        except Exception:
            pass
    return {"device": torch.device("cpu"), "kind": "cpu", "name": "CPU", "backend": "cpu"}
