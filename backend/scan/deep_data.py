"""Readers that turn public data sets (or your own files) into (X, y, groups, sources) for train_deep.py.

None of these data sets is bundled with the app. Each reader says what it needs and stops with a clear message if it is missing.
Only used for training; the running app never imports this file.
"""
from __future__ import annotations

import csv
import json
import random
import re
from pathlib import Path

import numpy as np

import deepnets


# ------------------------------------------------------------------ registry
KEY_COLS = ("key", "targetobject", "target_object", "registry_key", "registrykey", "path", "keypath")
VAL_COLS = ("value", "value_name", "valuename", "name")
DATA_COLS = ("data", "details", "value_data", "valuedata", "newvalue", "new_value")


def _rows(path: Path):
    """Rows of a .csv or .jsonl / .json-lines file as dicts with lower-case keys."""
    if path.suffix.lower() in (".jsonl", ".json"):
        for line in open(path, encoding="utf-8", errors="ignore"):
            line = line.strip()
            if line:
                try:
                    d = json.loads(line)
                except ValueError:
                    continue
                yield {str(k).lower(): ("" if v is None else str(v)) for k, v in (d.get("EventData", d) if isinstance(d, dict) else {}).items()}
    else:
        csv.field_size_limit(10_000_000)
        with open(path, encoding="utf-8", errors="ignore", newline="") as f:
            for r in csv.DictReader(f):
                yield {str(k).strip().lower(): (v or "") for k, v in r.items() if k}


def load_reg(benign: list[str], malicious: list[str], max_rows: int):
    """Registry changes -> features. Accepts your own csv (key,value,data) and Sysmon registry events (TargetObject, Details) exported as csv/jsonl."""
    if not benign or not malicious:
        raise SystemExit("reg needs --benign FILES and --malicious FILES (csv or jsonl with a key column such as key / TargetObject and a data column such as data / Details).")
    X, y, g = [], [], []
    seen: set = set()
    counts = {}
    for label, files in ((0, benign), (1, malicious)):
        for fn in files:
            n = 0
            for r in _rows(Path(fn)):
                key = next((r[c] for c in KEY_COLS if r.get(c)), "")
                data = next((r[c] for c in DATA_COLS if r.get(c)), "")
                val = next((r[c] for c in VAL_COLS if r.get(c)), "") or key.rsplit("\\", 1)[-1]
                if not key:
                    continue
                sig = (key.lower(), val.lower(), data.lower(), label)
                if sig in seen:  # identical rows only once, so the test set is not a copy of the training set
                    continue
                seen.add(sig)
                X.append(deepnets.reg_features(key, val, data))
                y.append(label)
                g.append(key.lower().rsplit("\\", 1)[0])  # rows of the same key never sit on both sides of the split
                n += 1
                if len(y) >= max_rows:
                    break
            counts[Path(fn).name] = n
    if len(set(y)) < 2:
        raise SystemExit("reg: found only one class: check the column names of your files.")
    return np.stack(X), np.array(y, dtype=np.int64), np.array(g), {"files": counts, "dedup": True}


# ------------------------------------------------------------------ header / hidden code
def _payloads() -> list[bytes]:
    """Harmless TEXT that looks like what stego-malware hides (it does nothing when run; it only teaches the network the shape).
    Kept packed (zlib + base64) so that no file of the project contains such text in the clear: Windows Defender and browsers
    would take a source file with attack-looking commands for malware."""
    import base64
    import zlib
    return [base64.b64decode(x) for x in json.loads(zlib.decompress(base64.b64decode("".join(_PACKED_PAYLOADS))))]


_PACKED_PAYLOADS = (
    "eNqlUk2PmzAQ/SvVXltp+QhqctgDJjHgEDY2sQFXPWBcwQYMtElgk19fs0ml3nroSDNjz4yf5Dfv21Ppr2yeoVvhs5Pw3LNQqyn0"
    "TDv064H7pBVv7pmnzjGEMcENB0RJkFAIhAFhvIEFpeEN092EGbGxagGxViBtoVc0MKQUIkzRHlPJcEoAzph+H9/7FMIDhW+6P937"
    "qMNHALB1Bk9fPj3tg/hYqnaSa6eVCp62PjSEFfbIHILXdGjYDZ5y5RCZ4lvSgYaYbDyw+Nc+KYftYRpLK74WGTD21cvLjBdeN2Ou"
    "2ktkx72nYrNUU1UExCjX/RhZbJGn5iR8eilSx8rT94F7q0XUxX0YTFVpVdsZI7fMJlJswRN3zK/gqHkzZEaGmTeZoVNuwWPh0ypK"
    "839h13cc8MiuCv3NhWd1+/H39WoqArfiGa+FVzWZCfbUJALZVZclzddwvfw8zzHI3zXHQPMIsOYTzzlZjq8bXfMlwPf67OSv8/95"
    "+sA9aCWkpYEzAkTjoFxJj22MqYA8KAJw/EGRnVuGI1R8Jh1BxHD6XBmmVGStdVJQAzkclga3YBb7MiGHlia0fJftELCMfuxM2g8N"
    "eM5Dn0DfWS19pnc5tLmNe2TLW26joQzwpbTqVvhTt02cq0wXFbLBKC12fdT1XnZVkbLF1m+vIgG9DMj0+rYcNe+1yMCJJ84gOs25"
    "3zaR7Q5oumvnwH5i19252jZzeH5eum5UuX8MzwGSvsh2VRmgkduo1vjHPHUuwsZVrmhVduwS+u0l3JA9vYKzsEgbzdr8/hs+wiEr"
)
HARMLESS_PAYLOADS = _payloads()


def _synthetic_variant(src: Path, rng: random.Random) -> bytes:
    """A clean file with a harmless payload text hidden in its start, in its end, or in both (how stego-malware and polyglot files do it)."""
    data = src.read_bytes()[: 1 << 20]
    pay = rng.choice(HARMLESS_PAYLOADS)
    mode = rng.choice(["tail", "head", "both", "tail_b64"])
    if mode in ("tail", "both"):
        data = data + b"\n" + pay
    if mode == "tail_b64":
        import base64
        data = data + base64.b64encode(pay * 2)
    if mode in ("head", "both") and len(data) > 64:
        cut = rng.randint(12, 48)  # after the first bytes: the file still starts like a picture
        data = data[:cut] + pay + data[cut:]
    return data


def load_header(clean_dir: str | None, bad_dir: str | None, synthesize: int, max_rows: int):
    """Files -> features of their first and last 2 KB. Clean files (label 0), files that hide code (label 1)."""
    if not clean_dir:
        raise SystemExit("header needs --clean DIR (normal pictures/documents) and either --bad DIR (real files that hide code) or --synthesize N.")
    clean = [p for p in Path(clean_dir).rglob("*") if p.is_file()][:max_rows]
    if len(clean) < 50:
        raise SystemExit(f"header: only {len(clean)} clean files found: use at least a few hundred.")
    X, y, g = [], [], []
    for p in clean:
        try:
            X.append(deepnets.header_features(_edges(p), p.stat().st_size))
            y.append(0)
            g.append(p.parent.name)
        except OSError:
            continue
    real_bad = 0
    if bad_dir:
        for p in [q for q in Path(bad_dir).rglob("*") if q.is_file()][:max_rows]:
            try:
                X.append(deepnets.header_features(_edges(p), p.stat().st_size))
                y.append(1)
                g.append("bad:" + p.parent.name)
                real_bad += 1
            except OSError:
                continue
    synth = 0
    if synthesize > 0:
        rng = random.Random(7)
        for _ in range(synthesize):
            src = rng.choice(clean)
            try:
                data = _synthetic_variant(src, rng)
            except OSError:
                continue
            X.append(deepnets.header_features(_edges_from_bytes(data), len(data)))
            y.append(1)
            g.append("syn:" + src.parent.name)
            synth += 1
    if len(set(y)) < 2:
        raise SystemExit("header: no positive examples: give --bad DIR or --synthesize N.")
    return np.stack(X), np.array(y, dtype=np.int64), np.array(g), {"clean_files": len(clean) , "real_bad_files": real_bad, "synthetic_positives": synth,
                                                                   "warning": "synthetic positives are harmless test scripts hidden by this program: the score on them is optimistic" if synth else None}


def _edges(path: Path) -> bytes:
    """First 2 KB + last 2 KB of a file as one byte string (header_features splits it again)."""
    size = path.stat().st_size
    with open(path, "rb") as f:
        head = f.read(2048)
        if size <= 2048:
            return head
        f.seek(max(2048, size - 2048))
        return head + f.read()


def _edges_from_bytes(data: bytes) -> bytes:
    return data if len(data) <= 4096 else data[:2048] + data[-2048:]


# ------------------------------------------------------------------ network (CIC flow csv -> 5 second windows)
ATTACK_DOS = ("dos", "ddos", "syn", "udp", "ntp", "ldap", "mssql", "netbios", "snmp", "ssdp", "tftp", "portmap", "hulk", "goldeneye", "slowloris", "slowhttptest", "heartbleed")
COLS = {  # normalised column name -> our name (two spellings exist: CIC-IDS2017 and CIC-IDS2018 / CSE)
    "timestamp": "ts", "source ip": "src", "src ip": "src", "destination ip": "dst", "dst ip": "dst", "destination port": "dport", "dst port": "dport",
    "flow duration": "dur", "total fwd packets": "fp", "tot fwd pkts": "fp", "total backward packets": "bp", "tot bwd pkts": "bp",
    "total length of fwd packets": "fb", "totlen fwd pkts": "fb", "total length of bwd packets": "bb", "totlen bwd pkts": "bb",
    "syn flag count": "syn", "ack flag count": "ack", "label": "label",
}


def _label_class(label: str, view: str) -> int | None:
    """0 normal, 1 DoS surge, 2 scan, 3 exfiltration / botnet; None = leave this window out."""
    l = label.strip().lower()
    if l in ("benign", "normal"):
        return 0
    if view == "dst":  # we are the victim: DoS and scans are done TO us
        if "portscan" in l:
            return 2
        if any(k in l for k in ATTACK_DOS):
            return 1
    else:  # we are the infected host: bots and infiltration send data FROM us
        if "bot" in l or "infiltr" in l or "exfil" in l:
            return 3
    return None


def load_cic(folder: str | None, max_rows: int):
    """CIC flow csv files (the versions WITH source/destination IP and timestamp) -> windows of 5 seconds seen from one host."""
    if not folder:
        raise SystemExit("flow needs --cic DIR with CIC-IDS2017 / CIC-DDoS2019 csv files (the 'TrafficLabelling' / 'GeneratedLabelledFlows' versions that have IPs and timestamps).")
    import pandas as pd

    files = sorted(Path(folder).rglob("*.csv"))
    if not files:
        raise SystemExit(f"flow: no csv files in {folder}")
    X, y, g = [], [], []
    used = {}
    per_file = max(50000, max_rows // max(1, len(files)))
    for fp in files:
        df = pd.read_csv(fp, nrows=per_file, encoding="latin1", low_memory=False)
        df.columns = [COLS.get(c.strip().lower(), c.strip().lower()) for c in df.columns]
        need = {"ts", "src", "dst", "dport", "fp", "bp", "fb", "bb", "label"}
        if not need <= set(df.columns):
            used[fp.name] = f"skipped: missing {sorted(need - set(df.columns))}"
            continue
        df["ts"] = pd.to_datetime(df["ts"], errors="coerce", format="mixed")
        df = df.dropna(subset=["ts"])
        for c in ("fp", "bp", "fb", "bb"):
            df[c] = pd.to_numeric(df[c], errors="coerce").fillna(0).clip(lower=0)
        syn = pd.to_numeric(df.get("syn", 0), errors="coerce").fillna(0)
        df["half"] = ((syn > 0) & (df["bp"] == 0)).astype(int)  # SYN seen, no reply: a half-open connection
        df["win"] = df["ts"].dt.floor("5s")
        n0 = len(y)
        for view in ("dst", "src"):
            host, peer = ("dst", "src") if view == "dst" else ("src", "dst")
            inb, outb, inp, outp = ("fb", "bb", "fp", "bp") if view == "dst" else ("bb", "fb", "bp", "fp")
            grp = df.groupby([host, "win"])
            agg = grp.agg(inb=(inb, "sum"), outb=(outb, "sum"), inp=(inp, "sum"), outp=(outp, "sum"), conns=("label", "size"), ips=(peer, "nunique"), ports=("dport", "nunique"), half=("half", "sum"))
            top = df.groupby([host, "win", peer]).size().groupby(level=[0, 1]).max()
            lab = grp["label"].agg(lambda s: s.value_counts().to_dict())
            for idx, r in agg.iterrows():
                counts = lab[idx]
                total = sum(counts.values())
                cls = {_label_class(k, view): v for k, v in counts.items()}
                attack = {c: v for c, v in cls.items() if c not in (0, None)}
                if attack and sum(attack.values()) / total < 0.5:
                    continue  # mixed window: skip
                if attack:
                    c = max(attack, key=attack.get)
                elif cls.get(0, 0) / total >= 0.5:
                    c = 0
                else:
                    continue  # attacks that this view does not model (web attacks, brute force ...)
                w = {"in_bytes_s": r.inb / 5, "out_bytes_s": r.outb / 5, "in_pkts_s": r.inp / 5, "out_pkts_s": r.outp / 5, "conns": r.conns, "half_open": r.half,
                     "remote_ips": r.ips, "ports": r.ports, "top_share": float(top[idx]) / r.conns, "new_ratio": 0.0, "drop_ratio": 0.0}
                X.append(deepnets.flow_features(w))
                y.append(c)
                g.append(f"{fp.stem}:{idx[1].floor('1h')}")  # windows of the same hour of the same file stay on one side
        used[fp.name] = len(y) - n0
    if len(set(y)) < 2:
        raise SystemExit("flow: found only one class: use files that contain attacks AND benign traffic.")
    return np.stack(X), np.array(y, dtype=np.int64), np.array(g), {"files": used, "window_seconds": 5,
                                                                    "note": "live windows come from the Windows connection table and interface counters, training windows from CIC flows: expect a calibration gap"}


# ------------------------------------------------------------------ network (NSL-KDD connection records -> windows of traffic)
NSL_COLS = ("duration protocol_type service flag src_bytes dst_bytes land wrong_fragment urgent hot num_failed_logins logged_in num_compromised root_shell "
            "su_attempted num_root num_file_creations num_shells num_access_files num_outbound_cmds is_host_login is_guest_login count srv_count serror_rate "
            "srv_serror_rate rerror_rate srv_rerror_rate same_srv_rate diff_srv_rate srv_diff_host_rate dst_host_count dst_host_srv_count dst_host_same_srv_rate "
            "dst_host_diff_srv_rate dst_host_same_src_port_rate dst_host_srv_diff_host_rate dst_host_serror_rate dst_host_srv_serror_rate dst_host_rerror_rate "
            "dst_host_srv_rerror_rate label difficulty").split()
NSL_DOS = {"neptune", "smurf", "back", "teardrop", "pod", "land", "apache2", "mailbomb", "processtable", "udpstorm"}
NSL_PROBE = {"satan", "ipsweep", "portsweep", "nmap", "mscan", "saint"}
NSL_ACCESS = {"guess_passwd", "ftp_write", "imap", "phf", "multihop", "warezmaster", "warezclient", "spy", "xlock", "xsnoop", "snmpguess", "snmpgetattack",
              "httptunnel", "sendmail", "named", "worm", "buffer_overflow", "loadmodule", "rootkit", "perl", "sqlattack", "xterm", "ps"}
HALF_OPEN_FLAGS = {"S0", "REJ", "RSTOS0", "RSTO", "SH"}


def _nsl_window(rec, exfil: bool) -> dict:
    """A set of NSL-KDD connection records that happened close together -> the window numbers flowwatch.py also produces for live traffic.
    NSL-KDD has no packet counts and no IP addresses, so those four numbers are ESTIMATED from fields the data does have; see the report."""
    n = len(rec)
    a, b = float(rec["src_bytes"].sum()), float(rec["dst_bytes"].sum())  # originator -> responder, responder -> originator
    inb, outb = (b, a) if exfil else (a, b)  # an infected host sends the data OUT: the roles are swapped for the "access / exfiltration" view
    pkts = n * 2 + (inb + outb) / 900.0  # handshake + one packet per ~900 bytes
    ratio_in = inb / max(1.0, inb + outb)
    inp, outp = pkts * (0.5 if inb + outb == 0 else max(0.1, min(0.9, ratio_in))), pkts * (1 - (0.5 if inb + outb == 0 else max(0.1, min(0.9, ratio_in))))
    half = int(rec["flag"].isin(HALF_OPEN_FLAGS).sum())
    ips = max(1.0, round(n * float(1.0 - rec["dst_host_same_src_port_rate"].mean())) if n > 1 else 1.0)  # many different source ports ~ many sources
    return {"in_bytes_s": inb / 5, "out_bytes_s": outb / 5, "in_pkts_s": inp / 5, "out_pkts_s": outp / 5, "conns": n, "half_open": half,
            "remote_ips": ips, "ports": int(rec["service"].nunique()), "top_share": float(rec["same_srv_rate"].mean()),
            "new_ratio": float(1.0 - rec["dst_host_same_srv_rate"].mean()), "drop_ratio": float(rec["rerror_rate"].mean())}


def load_nsl(folder: str | None, max_rows: int):
    """NSL-KDD (KDDTrain+.txt and KDDTest+.txt, public, Canadian Institute for Cybersecurity) -> labelled traffic windows.
    Each window is built from DISJOINT records (a record is in one window only), so the train / validation / test split never sees the same record twice."""
    if not folder:
        raise SystemExit("flow needs --nsl DIR with KDDTrain+.txt (and KDDTest+.txt).")
    import pandas as pd

    files = sorted(Path(folder).glob("KDD*.txt"))
    if not files:
        raise SystemExit(f"flow: no KDD*.txt in {folder}")
    df = pd.concat([pd.read_csv(f, header=None, names=NSL_COLS) for f in files], ignore_index=True)
    lab = df["label"].str.strip().str.lower()
    pools = {
        0: df[lab == "normal"], 1: df[lab.isin(NSL_DOS)], 2: df[lab.isin(NSL_PROBE)], 3: df[lab.isin(NSL_ACCESS)],
    }
    rng = np.random.default_rng(7)
    pools = {c: p.sample(frac=1.0, random_state=7).reset_index(drop=True) for c, p in pools.items()}
    cur = {c: 0 for c in pools}  # next unused record of every pool

    def take(c: int, n: int):
        p = pools[c]
        if cur[c] + n > len(p):
            return None
        out = p.iloc[cur[c]:cur[c] + n]
        cur[c] += n
        return out

    size = {1: (20, 200), 2: (6, 50), 3: (2, 5)}  # records per attack window (seconds-long bursts)
    quota = {0: 700, 1: 500, 2: 450, 3: 500}  # windows per class: the classes stay roughly balanced
    made = {c: 0 for c in quota}
    X, y, g = [], [], []
    wid = 0
    while len(X) < max_rows and any(made[c] < quota[c] for c in quota):
        progressed = False
        for c in (0, 1, 2, 3):
            if made[c] >= quota[c]:
                continue
            if c == 0:
                rec = take(0, int(np.clip(rng.lognormal(3.0, 0.9), 3, 200)))
                if rec is None:
                    continue
                w = _nsl_window(rec, False)
            else:
                n = int(rng.integers(*size[c]))
                bg = int(n * rng.uniform(0.0, 0.6)) if c != 3 else int(rng.integers(2, 25))  # ordinary traffic at the same time
                a, b = take(c, n), (take(0, bg) if bg else None)
                if a is None:
                    continue
                w = _nsl_window(pd.concat([a, b]) if b is not None else a, c == 3)
            X.append(deepnets.flow_features(w)); y.append(c); g.append(f"w{wid}"); wid += 1; made[c] += 1; progressed = True
        if not progressed:
            break
    return np.stack(X), np.array(y, dtype=np.int64), np.array(g), {
        "dataset": "NSL-KDD (KDDTrain+ and KDDTest+)", "records": int(len(df)), "windows": len(X),
        "label_map": "DoS attacks -> dos_surge, Probe attacks -> scan, R2L + U2R attacks -> exfiltration (NSL-KDD has no exfiltration label: these are attacks where a remote attacker gets into / moves data through a session)",
        "note": "windows are assembled from connection records; packet counts and source addresses are estimated, so live Windows traffic will differ: the agent uses the rule layer with it"}


# ------------------------------------------------------------------ CVE (CVE Program records + CISA KEV catalogue)
def _cve_fields(doc: dict):
    """One CVE JSON 5 record -> (id, description, vendor, product, cvss) or None."""
    try:
        cna = doc["containers"]["cna"]
        text = next((d["value"] for d in cna.get("descriptions", []) if d.get("lang", "en").startswith("en")), "")
        aff = (cna.get("affected") or [{}])[0]
        score = None
        for m in list(cna.get("metrics", [])) + [m for a in doc["containers"].get("adp", []) for m in a.get("metrics", [])]:
            for k, v in m.items():
                if k.startswith("cvssV") and isinstance(v, dict) and "baseScore" in v:
                    score = float(v["baseScore"])
        if doc["cveMetadata"].get("state") != "PUBLISHED" or not text:
            return None
        return doc["cveMetadata"]["cveId"], text, str(aff.get("vendor", "")), str(aff.get("product", "")), score
    except (KeyError, TypeError, ValueError):
        return None


def load_cve(folder: str | None, max_rows: int):
    """CVE Program records (JSON 5) under `folder` + the CISA KEV list (cve_kev.json.gz in models/ or kev.json in folder) -> labelled CVEs.
    Label 1 = the CVE is in CISA's Known Exploited Vulnerabilities catalogue (attackers really used it), 0 = it is not (yet) in it."""
    import gzip

    if not folder:
        raise SystemExit("cve needs --cve DIR with CVE records (CVEProject/cvelistV5 cves/<year>/<n>xxx/*.json).")
    kev_path = Path(folder) / "kev.json"
    kev_ids = set()
    if kev_path.exists():
        kev_ids = {v["cveID"] for v in json.load(open(kev_path, encoding="utf-8"))["vulnerabilities"]}
    else:
        gz = Path(__file__).parent / "models" / "cve_kev.json.gz"
        kev_ids = {v["cveID"] for v in json.loads(gzip.decompress(gz.read_bytes()))["vulnerabilities"]}
    X, y, g = [], [], []
    seen, done = 0, set()
    for fp in sorted(Path(folder).rglob("CVE-*.json")):
        if fp.name in done:
            continue  # the same CVE found twice
        done.add(fp.name)
        f = _cve_fields(json.load(open(fp, encoding="utf-8")))
        if not f:
            continue
        seen += 1
        cid, text, vendor, product, score = f
        label = 1 if cid in kev_ids else 0
        # the CVE id itself is never a feature; vendor/product words are (that is what KEV mostly records)
        X.append(deepnets.cve_features(text, vendor, product, score)); y.append(label); g.append(cid.split("-")[1])
        if len(X) >= max_rows:
            break
    return np.stack(X), np.array(y, dtype=np.int64), np.array(g), {"dataset": "CVE Program records (cvelistV5) + CISA Known Exploited Vulnerabilities", "cves": seen, "kev_catalogue": len(kev_ids),
                                                                      "note": "label = listed in CISA KEV; only listed ones count as exploited, so some '0' rows are exploited but unlisted"}
