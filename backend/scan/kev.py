"""Offline CVE knowledge: CISA's Known Exploited Vulnerabilities catalogue, shipped as models/cve_kev.json.gz (refresh: datasets/cve/fetch_kev.py).
`lookup(product, vendor)` -> the exploited CVEs of that product. Nothing is sent anywhere; it works without the NVD or any key."""
from __future__ import annotations

import gzip
import json
import re
import threading

import ai_common

_lock = threading.Lock()
_db: dict | None = None
_STOP = {"inc", "corp", "corporation", "ltd", "llc", "the", "software", "systems", "foundation", "co", "company", "gmbh", "project"}


def _words(text: str) -> set[str]:
    return {w for w in re.findall(r"[a-z0-9]+", (text or "").lower()) if len(w) > 1 and w not in _STOP}


def load() -> dict:
    global _db
    with _lock:
        if _db is None:
            _db = {"vulnerabilities": [], "catalogVersion": None, "count": 0}
            for folder in (ai_common.SYNCED_DIR, ai_common.BUNDLED_DIR):
                p = folder / "cve_kev.json.gz"
                if p.exists():
                    try:
                        _db = json.loads(gzip.decompress(p.read_bytes()))
                        for v in _db["vulnerabilities"]:
                            v["_p"], v["_v"] = _words(v.get("product", "")), _words(v.get("vendorProject", ""))
                        break
                    except (OSError, ValueError):
                        continue
        return _db


def lookup(product: str, vendor: str = "", limit: int = 10) -> list[dict]:
    """Exploited CVEs whose product name is contained in the given product name (and the vendor agrees when both are known)."""
    pw, vw = _words(product), _words(vendor)
    if not pw:
        return []
    hits = []
    for v in load()["vulnerabilities"]:
        if v["_p"] and v["_p"] <= pw and (not vw or not v["_v"] or (v["_v"] & (vw | pw))):
            hits.append({k: v.get(k) for k in ("cveID", "vendorProject", "product", "vulnerabilityName", "dateAdded", "shortDescription", "knownRansomwareCampaignUse")})
    hits.sort(key=lambda h: h["dateAdded"] or "", reverse=True)
    return hits[:limit]


def stats() -> dict:
    d = load()
    return {"source": "CISA KEV", "version": d.get("catalogVersion"), "count": len(d["vulnerabilities"])}
