"""Three deep networks whose weights live in .h5 files, run with plain numpy (no torch, no TensorFlow).

    reg_net     is this registry change (key + value + data) a malicious persistence / tampering change?      2 classes
    header_net  does the start or the end of this file hide code or a script (stego-malware, polyglot files)?  2 classes
    flow_net    what is this 5-second window of network traffic: normal, DoS surge, scan or data exfiltration? 4 classes

IMPORTANT: the files shipped with the app are UNTRAINED (random starting weights, attribute trained = 0). An untrained
network gives meaningless numbers, so `predict` returns None for it and the agent stays idle ("not trained") until
you run train_deep.py, which writes a trained file into <data>/models/ that wins over the shipped one.
The file format is shared with the PE model: layer{i}/W, layer{i}/b, scaler/mean, scaler/std, attrs (trained, classes, report ...).
"""
from __future__ import annotations

import json  # reports are stored as json text inside the file
import math  # logs and entropy
import re  # patterns in registry data
import threading  # a lock keeps the cache safe
import zlib  # crc32 = a fast, stable hash for the n-gram buckets
from pathlib import Path

import numpy as np

import ai_common  # where models are looked up (synced folder first, shipped folder second)
from aimodel import DATA  # the application data folder

try:
    import h5py
except ImportError:  # without it the deep models are simply off
    h5py = None

# ---------------------------------------------------------------- architecture: ONE place that both inference and training read
REG_BUCKETS, REG_HAND = 2048, 16  # hashed character trigrams + hand-made features
HDR_HIST, HDR_BIG, HDR_STATS = 512, 1024, 12  # byte histograms of head and tail, hashed byte pairs, summary numbers
FLOW_N = 18  # numbers describing one window of traffic
CVE_BUCKETS, CVE_HAND = 1536, 4  # hashed words + word pairs of a CVE description, plus a few numbers

SPECS = {
    "reg_net": {"file": "reg_net.h5", "in": REG_BUCKETS + REG_HAND, "hidden": [160, 64], "classes": ["benign", "malicious"], "threshold": 0.5,
                "title": "Registry change judge", "needs": "registry key + value + data"},
    "header_net": {"file": "header_net.h5", "in": HDR_HIST + HDR_BIG + HDR_STATS, "hidden": [128, 64], "classes": ["clean", "hidden_code"], "threshold": 0.5,
                   "title": "Hidden code in file header/trailer", "needs": "the first and last 2 KB of a file"},
    "cve_net": {"file": "cve_net.h5", "in": CVE_BUCKETS + CVE_HAND, "hidden": [128, 64], "classes": ["not_known_exploited", "known_exploited"], "threshold": 0.5,
                "title": "CVE: likely to be exploited in real attacks", "needs": "CVE description (+ vendor / product, CVSS score)"},
    "flow_net": {"file": "flow_net.h5", "in": FLOW_N, "hidden": [128, 128, 64], "classes": ["normal", "dos_surge", "scan", "exfiltration"], "threshold": 0.85,
                 "title": "Traffic window: DoS surge / scan / exfiltration", "needs": "5-second traffic window statistics"},
}


def param_count(name: str) -> int:
    """Number of weights + biases of a network (every one is above 10 000)."""
    s = SPECS[name]
    sizes = [s["in"], *s["hidden"], 1 if len(s["classes"]) == 2 else len(s["classes"])]
    return sum(a * b + b for a, b in zip(sizes[:-1], sizes[1:]))


# ---------------------------------------------------------------- features
def _h(s: bytes, n: int) -> int:
    return zlib.crc32(s) % n  # stable bucket number


def entropy(b: bytes) -> float:
    """Shannon entropy in bits per byte (0 = all the same, 8 = random)."""
    if not b:
        return 0.0
    c = np.bincount(np.frombuffer(b, dtype=np.uint8), minlength=256).astype(np.float64)
    p = c[c > 0] / len(b)
    return float(-(p * np.log2(p)).sum())


AUTORUN = re.compile(r"\\(run|runonce|runservices|winlogon|image file execution options|appinit_dlls|active setup|policies\\explorer\\run|session manager|shell folders|services)\\|\\run$", re.I)
USERDIR = re.compile(r"\\(temp|appdata|programdata|users\\public|downloads)\\", re.I)
LOLBIN = re.compile(r"(powershell|pwsh|cmd(\.exe)?\s*/c|mshta|wscript|cscript|rundll32|regsvr32|certutil|bitsadmin|msiexec|installutil|curl|wmic)", re.I)
SCRIPTEXT = re.compile(r"\.(vbs|vbe|js|jse|ps1|bat|cmd|hta|wsf|scr|pif)\b", re.I)
B64RUN = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")


def reg_features(key: str, value: str = "", data: str = "") -> np.ndarray:
    """One registry change -> 2048 hashed trigram counts + 16 hand-made numbers."""
    text = f"{key}\x00{value}\x00{data}".lower()[:4000]  # all three parts, lower case, capped
    v = np.zeros(REG_BUCKETS + REG_HAND, dtype=np.float32)
    raw = text.encode("utf-8", "ignore")
    for i in range(len(raw) - 2):  # every character trigram
        v[_h(raw[i:i + 3], REG_BUCKETS)] += 1.0
    v[:REG_BUCKETS] = np.log1p(v[:REG_BUCKETS])  # damp very frequent trigrams
    d = data or ""
    hand = [
        1.0 if AUTORUN.search(key + "\\") else 0.0,  # it is an auto-start place
        1.0 if USERDIR.search(d) else 0.0,  # it runs something from a user-writable folder
        math.log1p(len(d)) / 8,  # how long the data is
        entropy(d.encode("utf-8", "ignore")) / 8,  # how random the data looks
        1.0 if LOLBIN.search(d) else 0.0,  # it starts a built-in tool often abused
        1.0 if (B64RUN.search(d) or re.search(r"\s-e(nc|ncodedcommand)?\s", d, re.I)) else 0.0,  # encoded command
        1.0 if re.search(r"https?://|ftp://", d, re.I) else 0.0,  # it contains an address
        1.0 if "%" in d else 0.0,  # environment variables
        1.0 if SCRIPTEXT.search(d) else 0.0,  # it points to a script file
        sum(ch.isdigit() for ch in d) / max(1, len(d)),  # digit ratio
        sum(ch.isupper() for ch in d) / max(1, len(d)),  # upper case ratio
        sum(ord(ch) > 127 for ch in d) / max(1, len(d)),  # non-ascii ratio
        min(key.count("\\"), 12) / 12,  # how deep the key is
        entropy((value or "").encode("utf-8", "ignore")) / 8,  # random-looking value name (malware often uses random names)
        1.0 if re.search(r"\.(exe|dll)\b.*\.(exe|dll)\b", d, re.I) else 0.0,  # two programs in one value
        1.0 if re.search(r"(\\\\|\.\.\\|\\\.\\)", d) else 0.0,  # odd path tricks
    ]
    v[REG_BUCKETS:] = np.array(hand, dtype=np.float32)
    return v


SCRIPT_WORDS = [b"powershell", b"<script", b"eval(", b"cmd.exe", b"/bin/sh", b"wscript", b"frombase64", b"invoke-", b"curl ", b"wget ", b"tvqq", b"<?php", b"createobject", b"#!/"]
PRINT = np.zeros(256, dtype=bool)
PRINT[32:127] = True
PRINT[[9, 10, 13]] = True


def _longest_run(b: bytes) -> int:
    """Longest run of printable ASCII bytes."""
    if not b:
        return 0
    a = PRINT[np.frombuffer(b, dtype=np.uint8)]
    best = cur = 0
    for x in a:
        cur = cur + 1 if x else 0
        best = max(best, cur)
    return best


def header_features(data: bytes, size: int | None = None) -> np.ndarray:
    """The first and last 2 KB of a file -> byte histograms, hashed byte pairs and 12 summary numbers."""
    head, tail = data[:2048], data[-2048:] if len(data) > 2048 else data[:0]  # file start and file end
    v = np.zeros(HDR_HIST + HDR_BIG + HDR_STATS, dtype=np.float32)
    for off, part in ((0, head), (256, tail)):  # normalised byte histogram of each part
        if part:
            v[off:off + 256] = np.bincount(np.frombuffer(part, dtype=np.uint8), minlength=256) / len(part)
    pairs = np.zeros(HDR_BIG, dtype=np.float32)
    text = (head + tail).lower()  # start and end together, lower case
    for i in range(len(text) - 1):  # hashed pairs of READABLE bytes only: this finds script text hidden in a file and ignores compressed picture data (which is random noise)
        if PRINT[text[i]] and PRINT[text[i + 1]]:
            pairs[_h(text[i:i + 2], HDR_BIG)] += 1.0
    v[HDR_HIST:HDR_HIST + HDR_BIG] = np.log1p(pairs)
    low = (head + tail).lower()
    words = sum(low.count(w) for w in SCRIPT_WORDS)  # how many script / shell words
    b64 = max((len(m.group(0)) for m in B64RUN.finditer((head + tail).decode("latin1"))), default=0)  # longest base64-looking run
    stats = [
        entropy(head) / 8, entropy(tail) / 8,  # randomness of start and end
        float(PRINT[np.frombuffer(head, dtype=np.uint8)].mean()) if head else 0.0,  # printable ratio of the head
        float(PRINT[np.frombuffer(tail, dtype=np.uint8)].mean()) if tail else 0.0,  # printable ratio of the tail
        math.log1p(_longest_run(head)) / 8, math.log1p(_longest_run(tail)) / 8,  # longest readable text run
        1.0 if b"MZ" in head[2:] or b"MZ" in tail else 0.0,  # a Windows program signature that is not at byte 0
        min(words, 10) / 10,  # script words found
        math.log1p(b64) / 8,  # longest base64-looking block
        math.log1p(size if size is not None else len(data)) / 20,  # file size
        1.0 if head[:4] in (b"\x89PNG", b"\xff\xd8\xff\xe0", b"\xff\xd8\xff\xe1", b"GIF8", b"BM\x00\x00") or head[:2] == b"BM" else 0.0,  # it claims to be a picture
        1.0 if tail.rstrip(b"\x00")[-8:] not in (b"IEND\xaeB`\x82",) and head[:4] == b"\x89PNG" else 0.0,  # a PNG that does not end with its end marker
    ]
    v[HDR_HIST + HDR_BIG:] = np.array(stats, dtype=np.float32)
    return v


# The network reads only the numbers that exist in BOTH its training data (NSL-KDD connection records) and live traffic: byte counts, connection count,
# half-open share, distinct services/ports, error share. Packet counts, source addresses and "share of the busiest remote" do not exist in NSL-KDD
# (they would have to be guessed), so those inputs are held at 0 in training and in the running agent. The rules in flowwatch.py use them instead.
FLOW_KEEP = np.array([1, 1, 0, 0, 1, 0, 0, 1, 1, 0, 1, 0, 0, 1, 0, 0, 1, 1], dtype=np.float32)


_WORD = re.compile(r"[a-z0-9_\\-\\.]{2,}")


def cve_features(text: str, vendor: str = "", product: str = "", cvss: float | None = None) -> np.ndarray:
    """A CVE (description, vendor, product, CVSS base score) -> hashed word and word-pair counts + 4 numbers."""
    words = _WORD.findall(f"{vendor} {product} {text}".lower()[:3000])
    v = np.zeros(CVE_BUCKETS + CVE_HAND, dtype=np.float32)
    for i, w in enumerate(words):
        v[_h(w.encode(), CVE_BUCKETS)] += 1.0
        if i:
            v[_h((words[i - 1] + " " + w).encode(), CVE_BUCKETS)] += 1.0
    v[:CVE_BUCKETS] = np.log1p(v[:CVE_BUCKETS])
    v[CVE_BUCKETS:] = [(cvss or 0.0) / 10.0, 1.0 if cvss else 0.0, math.log1p(len(words)) / 6.0, 1.0 if vendor else 0.0]
    return v


def cve_scores(items: list[dict]) -> list[float] | None:
    """Probability that each CVE ({summary, vendor, product, score}) is exploited in real attacks. None when cve_net is not trained."""
    if not ready("cve_net") or not items:
        return None if not ready("cve_net") else []
    X = np.stack([cve_features(i.get("summary", ""), i.get("vendor", ""), i.get("product", ""), i.get("score")) for i in items])
    return [round(float(p), 3) for p in predict("cve_net", X)]


def flow_features(w: dict) -> np.ndarray:
    """One window of traffic (from this PC's point of view) -> 18 numbers.  w holds per-second rates and counts (see flowwatch.py)."""
    inb, outb = float(w.get("in_bytes_s", 0)), float(w.get("out_bytes_s", 0))
    inp, outp = float(w.get("in_pkts_s", 0)), float(w.get("out_pkts_s", 0))
    conns = max(1.0, float(w.get("conns", 0)))
    ips = max(1.0, float(w.get("remote_ips", 0)))
    return np.array([
        math.log1p(inb), math.log1p(outb), math.log1p(inp), math.log1p(outp),  # the four rates, on a log scale
        inb / (inb + outb) if inb + outb > 0 else 0.5,  # share of the bytes that came in
        min(inb / inp, 1500) / 1500 if inp > 0 else 0.0, min(outb / outp, 1500) / 1500 if outp > 0 else 0.0,  # mean packet sizes
        math.log1p(conns),  # connections / flows
        float(w.get("half_open", 0)) / conns,  # half-open ratio (SYN seen, no answer)
        math.log1p(ips), math.log1p(float(w.get("ports", 0))),  # distinct remote addresses, distinct ports
        float(w.get("top_share", 0)),  # share of the traffic of the busiest remote
        float(w.get("new_ratio", 0)),  # share of brand-new connections
        float(w.get("drop_ratio", 0)),  # packets dropped or in error
        math.log1p(conns / ips), math.log1p(inp / conns), math.log1p(outb / conns), math.log1p(inb / conns),  # per-connection averages
    ], dtype=np.float32) * FLOW_KEEP


# ---------------------------------------------------------------- loading and running
_lock = threading.Lock()
_cache: dict = {}


def find(name: str) -> Path | None:
    """The file to use: a trained copy in <data>/models/ wins over the shipped one."""
    fn = SPECS[name]["file"]
    for folder in (ai_common.SYNCED_DIR, ai_common.BUNDLED_DIR):
        if (folder / fn).exists():
            return folder / fn
    return None


def save(path: Path, name: str, layers: list, mean: np.ndarray, std: np.ndarray, trained: bool, report: dict) -> None:
    """Write a network to .h5 (used by make_init_weights.py and train_deep.py)."""
    s = SPECS[name]
    path.parent.mkdir(parents=True, exist_ok=True)
    with h5py.File(path, "w") as f:
        f.attrs["format"] = "omni-mlp-2"
        f.attrs["name"] = name
        f.attrs["trained"] = int(trained)  # 0 = random starting weights, the agent stays idle
        f.attrs["classes"] = json.dumps(s["classes"])
        f.attrs["threshold"] = float(report.get("threshold", s["threshold"]))
        f.attrs["layers"] = len(layers)
        f.attrs["params"] = int(sum(w.size + b.size for w, b in layers))
        f.attrs["report"] = json.dumps(report)
        f.create_dataset("scaler/mean", data=mean.astype(np.float32))
        f.create_dataset("scaler/std", data=std.astype(np.float32))
        for i, (w, b) in enumerate(layers):
            f.create_dataset(f"layer{i}/W", data=w.astype(np.float32), compression="gzip")
            f.create_dataset(f"layer{i}/b", data=b.astype(np.float32))


def load(name: str) -> dict | None:
    """Load a network once and keep it. None = no file / broken file (the reason is in status())."""
    path = find(name)
    try:
        key = f"{path}:{path.stat().st_mtime_ns}" if path else "None"  # a newly trained file has a new stamp: it is picked up without a restart
    except OSError:
        key = str(path)
    with _lock:
        if key in _cache:
            return _cache[key]
        if h5py is None or path is None:
            return None
        try:
            with h5py.File(path, "r") as f:
                m = {"name": name, "path": key, "trained": bool(f.attrs["trained"]), "classes": json.loads(f.attrs["classes"]),
                     "threshold": float(f.attrs["threshold"]), "report": json.loads(f.attrs["report"]), "params": int(f.attrs["params"]),
                     "layers": [(f[f"layer{i}/W"][()], f[f"layer{i}/b"][()]) for i in range(int(f.attrs["layers"]))],
                     "mean": f["scaler/mean"][()], "std": f["scaler/std"][()]}
            if m["layers"][0][0].shape[0] != SPECS[name]["in"]:  # the feature layout changed since this file was made
                raise ValueError("file was made for another feature layout")
            _cache[key] = m
        except Exception as e:
            _cache[key] = None
            _cache[key + ":error"] = str(e)
        return _cache[key]


def _key(path) -> str:
    try:
        return f"{path}:{path.stat().st_mtime_ns}" if path else "None"
    except OSError:
        return str(path)


def training_state() -> dict | None:
    """What the automatic training (npm run dev -> datasets/train_all.py --auto) is doing, or None."""
    try:
        return json.loads((DATA / "train_status.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def reload() -> None:
    """Forget the cache (after training or feedback) so the next call reads the new file."""
    with _lock:
        _cache.clear()


def forward(m: dict, X: np.ndarray) -> np.ndarray:
    """Probabilities: shape (n,) for two classes (malicious probability) or (n, classes) for more."""
    h = np.clip((X - m["mean"]) / np.where(m["std"] < 1e-6, 1.0, m["std"]), -6, 6)
    for i, (w, b) in enumerate(m["layers"]):
        h = h @ w + b
        if i < len(m["layers"]) - 1:
            h = np.maximum(h, 0)
    if h.shape[1] == 1:
        return 1.0 / (1.0 + np.exp(-h[:, 0]))
    e = np.exp(h - h.max(axis=1, keepdims=True))
    return e / e.sum(axis=1, keepdims=True)


def ready(name: str) -> bool:
    m = load(name)
    return bool(m and m["trained"])


def predict(name: str, X: np.ndarray):
    """None when the network is missing or untrained (the agent then stays idle), else the probabilities."""
    m = load(name)
    if m is None or not m["trained"]:
        return None
    return forward(m, X)


def reg_verdicts(items: list[dict]) -> list[dict] | None:
    """Judge registry changes. -> [{label, prob}] or None when the network is not trained."""
    if not ready("reg_net"):
        return None
    X = np.stack([reg_features(i.get("key", ""), i.get("value", ""), i.get("data", "")) for i in items]) if items else np.zeros((0, SPECS["reg_net"]["in"]), np.float32)
    p = predict("reg_net", X)
    thr = load("reg_net")["threshold"]
    return [{"label": "malicious" if x >= thr else "benign", "prob": round(float(x), 3)} for x in p]


def header_verdict(data: bytes, size: int | None = None) -> dict | None:
    """Judge the start and end of a file. -> {label, prob} or None when the network is not trained."""
    if not ready("header_net"):
        return None
    p = float(predict("header_net", header_features(data, size)[None, :])[0])
    return {"label": "hidden_code" if p >= load("header_net")["threshold"] else "clean", "prob": round(p, 3)}


def flow_verdict(window: dict) -> dict | None:
    """Judge a traffic window. -> {label, prob, probs} or None when the network is not trained."""
    if not ready("flow_net"):
        return None
    m = load("flow_net")
    p = predict("flow_net", flow_features(window)[None, :])[0]
    k = int(np.argmax(p))
    return {"label": m["classes"][k] if p[k] >= m["threshold"] or k == 0 else "normal", "prob": round(float(p[k]), 3), "probs": {c: round(float(x), 3) for c, x in zip(m["classes"], p)}}


def _missing_text() -> str:
    t = training_state()
    if t and t.get("state") == "running":
        return "training now: " + str(t.get("message", ""))
    return "off: not trained yet (npm run dev trains it automatically; or python datasets/train_all.py)"


def status() -> dict:
    """What the AI Shield page shows for every deep network."""
    out = {}
    for name, s in SPECS.items():
        path = find(name)
        m = load(name)
        out[name] = {"title": s["title"], "file": s["file"], "present": path is not None, "loaded": m is not None, "trained": bool(m and m["trained"]),
                     "params": param_count(name), "classes": s["classes"], "needs": s["needs"], "source": ("trained on this PC" if path and path.parent == ai_common.SYNCED_DIR else "shipped") if path else "missing",
                     "report": (m or {}).get("report"), "error": _cache.get(_key(path) + ":error"), "training": training_state(),
                     "state": ("idle: not trained yet" if m and not m["trained"] else "active" if m else _missing_text())}
    return out


# ---------------------------------------------------------------- feedback: the user's own decisions, used to fine-tune later
def _fb_path(name: str) -> Path:
    return DATA / "deep_feedback" / f"{name}.jsonl"


def feedback_add(name: str, features: np.ndarray, label: int) -> int:
    """Remember one decision (the feature numbers, not the file or the registry text) with its label: 0 = fine, 1 = bad (or the class number for flow_net)."""
    p = _fb_path(name)
    p.parent.mkdir(parents=True, exist_ok=True)
    with open(p, "a", encoding="utf-8") as f:
        f.write(json.dumps({"x": [round(float(v), 5) for v in features], "y": int(label)}) + "\n")
    return sum(1 for _ in open(p, encoding="utf-8"))


def feedback_load(name: str) -> tuple[np.ndarray, np.ndarray]:
    """All remembered decisions -> (X, y)."""
    p = _fb_path(name)
    xs, ys = [], []
    if p.exists():
        for line in open(p, encoding="utf-8"):
            try:
                r = json.loads(line)
                if len(r["x"]) == SPECS[name]["in"]:
                    xs.append(r["x"])
                    ys.append(r["y"])
            except (ValueError, KeyError):
                continue
    return (np.array(xs, dtype=np.float32).reshape(-1, SPECS[name]["in"]), np.array(ys, dtype=np.int64))


def feedback_count(name: str) -> int:
    return len(feedback_load(name)[1])
