"""Known-malware hash lookups that need NO VirusTotal key.

Three layers, cheapest first
  1. LOCAL LIST   rules/known-bad-hashes.txt (shipped) + DATA/hashes/*.txt (downloaded by `update`). Works offline.
  2. TEAM CYMRU   Malware Hash Registry over DNS: asks "<hash>.hash.cymru.com". Free, no key, only the MD5 of the file leaves the PC.
                  (Cymru allows non-commercial use.) An answer of 127.0.0.2 means "known malware".
  3. VIRUSTOTAL   only when the user added a key (intel.py).

`update()` downloads fresh hash lists into DATA/hashes/ so layer 1 grows. abuse.ch (MalwareBazaar, ThreatFox) asks for a FREE
Auth-Key (https://auth.abuse.ch), set ABUSE_CH_KEY in the .env file or the environment. Nothing is downloaded without a key.
"""
from __future__ import annotations

import os
import re
import socket
import threading
import time
import urllib.request
from pathlib import Path

import yara_engine

HASH_DIR = yara_engine.DATA / "hashes"  # downloaded lists
BUNDLED = yara_engine.BUNDLED_DIR / "known-bad-hashes.txt"
SYNCED = yara_engine.SYNCED_DIR / "known-bad-hashes.txt"
CYMRU_ZONE = "hash.cymru.com"
HEX = re.compile(r"^[0-9a-f]{32}$|^[0-9a-f]{40}$|^[0-9a-f]{64}$")

_lock = threading.Lock()
_cache: dict = {"stamp": None, "bad": {}}  # the parsed lists and the file stamps they came from


def _files() -> list[Path]:
    out = [BUNDLED, SYNCED]
    if HASH_DIR.is_dir():
        out += sorted(HASH_DIR.glob("*.txt"))
    return out


def load() -> dict[str, str]:
    """{hash: name} from every list. Re-read only when a file changed (the lists can have 100 000+ lines)."""
    files = _files()
    stamp = tuple((str(f), f.stat().st_mtime_ns, f.stat().st_size) for f in files if f.exists())
    with _lock:
        if _cache["stamp"] == stamp:
            return _cache["bad"]
    bad: dict[str, str] = {}
    for f in files:
        try:
            with open(f, "r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    parts = line.split("#")[0].split(None, 1)
                    if parts and HEX.match(parts[0].lower()):
                        bad[parts[0].lower()] = parts[1].strip() if len(parts) > 1 else "known malware"
        except OSError:
            continue
    with _lock:
        _cache.update(stamp=stamp, bad=bad)
    return bad


def local_match(*hashes: str) -> str:
    bad = load()
    for h in hashes:
        if h and h.lower() in bad:
            return bad[h.lower()]
    return ""


def stats() -> dict:
    bad = load()
    return {"hashes": len(bad), "files": [f.name for f in _files() if f.exists()],
            "updated": max((f.stat().st_mtime for f in _files() if f.exists()), default=0.0),
            "abuse_ch_key": bool(os.environ.get("ABUSE_CH_KEY"))}


# ---------------------------------------------------------------- Team Cymru over DNS
def cymru(hash_hex: str, timeout: float = 4.0) -> dict:
    """{"checked": bool, "malware": bool, "error": str}. A normal 'not found' is checked=True, malware=False."""
    h = hash_hex.strip().lower()
    out = {"checked": False, "malware": False, "error": ""}
    if not HEX.match(h):
        return out
    if len(h) > 40:  # a DNS name part is 63 characters at most, so the DNS door takes MD5 or SHA-1 only
        out["error"] = "the online registry takes MD5 or SHA-1 over DNS (a SHA-256 does not fit in a DNS name)"
        return out
    result: dict = {}

    def ask():
        try:
            result["ip"] = socket.gethostbyname(f"{h}.{CYMRU_ZONE}")
        except socket.gaierror as e:
            result["err"] = e.errno  # NXDOMAIN / no data = not in the registry; a failure to resolve at all looks the same, see below
        except (OSError, UnicodeError) as e:
            result["err"] = getattr(e, "errno", -1)

    t = threading.Thread(target=ask, daemon=True)
    t.start()
    t.join(timeout)
    if t.is_alive():
        out["error"] = "the malware registry (Team Cymru) did not answer in time"
        return out
    if result.get("ip") == "127.0.0.2":
        return {"checked": True, "malware": True, "error": ""}
    if "ip" in result:
        return {"checked": True, "malware": False, "error": ""}
    # not found: make sure DNS works at all (a known-malware-free name must resolve) so "no network" is not read as "clean"
    try:
        socket.gethostbyname("www.cloudflare.com")
    except OSError:
        out["error"] = "no internet / DNS, so the online malware registry could not be asked"
        return out
    out["checked"] = True
    return out


# ---------------------------------------------------------------- downloading lists
def _get(url: str, headers: dict | None = None, timeout: int = 60) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "OmniGuard/1.0", **(headers or {})})
    with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 (fixed https URLs)
        return r.read(300 * 1024 * 1024).decode("utf-8", "replace")


def _merge(name: str, rows: dict[str, str]) -> int:
    """Add rows to HASH_DIR/name (never shrinks: old hashes stay). Returns the new total."""
    HASH_DIR.mkdir(parents=True, exist_ok=True)
    target = HASH_DIR / name
    old: dict[str, str] = {}
    if target.exists():
        for line in target.read_text(encoding="utf-8", errors="replace").splitlines():
            p = line.split(None, 1)
            if p and HEX.match(p[0]):
                old[p[0]] = p[1] if len(p) > 1 else ""
    old.update(rows)
    tmp = target.with_suffix(".tmp")
    tmp.write_text("\n".join(f"{h} {n}".strip() for h, n in old.items()) + "\n", encoding="utf-8")
    tmp.replace(target)
    return len(old)


def parse_csv_rows(text: str, hash_col: str = "sha256", name_col: str = "signature") -> dict[str, str]:
    """Rows of an abuse.ch CSV export: lines starting with # are comments, the first comment-free line is not a header in some files."""
    import csv
    import io

    lines = [ln for ln in text.splitlines() if ln.strip() and not ln.startswith("#")]
    if not lines:
        return {}
    reader = csv.reader(io.StringIO("\n".join(lines)), skipinitialspace=True)
    rows = list(reader)
    head = [c.strip().lower().strip('"') for c in rows[0]]
    body = rows[1:] if any(c in head for c in (hash_col, "sha256_hash", "md5_hash", "ioc_value")) else rows
    idx_h = next((head.index(c) for c in (hash_col, "sha256_hash", "ioc_value") if c in head), None)
    idx_n = next((head.index(c) for c in (name_col, "malware_printable", "malware") if c in head), None)
    out: dict[str, str] = {}
    for r in body:
        cells = [c.strip().strip('"') for c in r]
        h = cells[idx_h] if idx_h is not None and idx_h < len(cells) else next((c for c in cells if HEX.match(c.lower())), "")
        if h and HEX.match(h.lower()):
            n = cells[idx_n] if idx_n is not None and idx_n < len(cells) else "malware"
            out[h.lower()] = (n or "malware")[:60].replace(" ", "_")
    return out


def update(auth_key: str | None = None) -> dict:
    """Download the newest malware hashes. Returns what happened per source (never raises)."""
    key = auth_key or os.environ.get("ABUSE_CH_KEY", "")
    report: dict = {"sources": {}, "total": 0, "note": ""}
    if not key:
        report["note"] = "No abuse.ch Auth-Key. Get a free one at https://auth.abuse.ch and put ABUSE_CH_KEY=... in the .env file, then update again."
        report["total"] = len(load())
        return report
    jobs = {
        "malwarebazaar.txt": ("https://mb-api.abuse.ch/v2/files/exports/%s/recent.csv" % key, None),
        "threatfox.txt": ("https://threatfox-api.abuse.ch/export/csv/sha256/recent/", {"Auth-Key": key}),
    }
    for fname, (url, hdr) in jobs.items():
        try:
            rows = parse_csv_rows(_get(url, hdr))
            report["sources"][fname] = {"downloaded": len(rows), "total": _merge(fname, rows) if rows else 0}
        except Exception as e:  # network, key, format
            report["sources"][fname] = {"error": f"{type(e).__name__}: {str(e)[:120]}"}
    report["total"] = len(load())
    report["updated_at"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    return report


if __name__ == "__main__":  # python hashdb.py [update|stats|check <hash>]
    import admin

    admin.require_admin()
    import sys
    cmd = sys.argv[1] if len(sys.argv) > 1 else "stats"
    if cmd == "update":
        print(update())
    elif cmd == "check" and len(sys.argv) > 2:
        print({"local": local_match(sys.argv[2]), "cymru": cymru(sys.argv[2])})
    else:
        print(stats())
