"""Download the CVE list from the NVD (API 2.0) into datasets/cve/ as JSON-lines, outside the app (it is NOT packed into the exe).

    python fetch_nvd.py                      everything (about 300 000 CVEs, several hours without a key, ~1 hour with one)
    python fetch_nvd.py --since 2024-01-01   only CVEs published since a date
    python fetch_nvd.py --key YOUR_NVD_KEY   a free key from https://nvd.nist.gov/developers/request-an-api-key raises the rate limit

It resumes where it stopped (cve.jsonl.progress). Each line: id, published, description, CVSS score/severity, affected CPE strings, references.
Rate limit used: 6 s between requests without a key, 0.7 s with one (NVD asks for this). Only needs the Python standard library.
"""
from __future__ import annotations

import argparse
import json
import time
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
OUT = Path(__file__).with_name("cve.jsonl")
PROG = OUT.with_suffix(".jsonl.progress")


def slim(v: dict) -> dict:
    c = v["cve"]
    m = c.get("metrics", {})
    cv = (m.get("cvssMetricV31") or m.get("cvssMetricV40") or m.get("cvssMetricV30") or m.get("cvssMetricV2") or [{}])[0].get("cvssData", {})
    cpes = [x["criteria"] for cfg in c.get("configurations", []) for n in cfg.get("nodes", []) for x in n.get("cpeMatch", []) if x.get("vulnerable")]
    return {"id": c["id"], "published": c.get("published"), "description": next((d["value"] for d in c.get("descriptions", []) if d["lang"] == "en"), ""),
            "score": cv.get("baseScore"), "severity": cv.get("baseSeverity"), "cpe": cpes[:50], "refs": [r["url"] for r in c.get("references", [])[:5]]}


def get(url: str, key: str | None) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": "omni-guard-cve-fetch", **({"apiKey": key} if key else {})})
    for attempt in range(6):
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                return json.load(r)
        except Exception as e:  # 403/503 happen when the limit is hit: wait and retry
            wait = 10 * (attempt + 1)
            print(f"  retry in {wait}s ({e})")
            time.sleep(wait)
    raise SystemExit("NVD did not answer: try again later")


def windows(since: str | None):
    """NVD allows a publication-date window of at most 120 days: step through them. Without --since there is one open window."""
    if not since:
        yield {}
        return
    t = datetime.fromisoformat(since)
    now = datetime.now()
    while t < now:
        end = min(t + timedelta(days=119), now)
        yield {"pubStartDate": t.strftime("%Y-%m-%dT00:00:00.000"), "pubEndDate": end.strftime("%Y-%m-%dT23:59:59.000")}
        t = end + timedelta(days=1)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--key")
    ap.add_argument("--since", help="YYYY-MM-DD")
    a = ap.parse_args()
    delay = 0.7 if a.key else 6.0
    done = json.loads(PROG.read_text()) if PROG.exists() else {"window": 0, "start": 0}  # resume point
    n_new = 0
    with open(OUT, "a", encoding="utf-8") as out:
        for wi, win in enumerate(windows(a.since)):
            if wi < done["window"]:
                continue
            start = done["start"] if wi == done["window"] else 0
            while True:
                data = get(f"{API}?{urllib.parse.urlencode({'resultsPerPage': 2000, 'startIndex': start, **win})}", a.key)
                for v in data.get("vulnerabilities", []):
                    out.write(json.dumps(slim(v)) + "\n")
                    n_new += 1
                out.flush()
                start += data.get("resultsPerPage", 0)
                PROG.write_text(json.dumps({"window": wi, "start": start}))
                print(f"window {wi}: {start}/{data.get('totalResults', '?')} CVEs")
                if start >= data.get("totalResults", 0) or not data.get("resultsPerPage"):
                    break
                time.sleep(delay)
            PROG.write_text(json.dumps({"window": wi + 1, "start": 0}))
            time.sleep(delay)
    print(f"done: {n_new} new CVEs in {OUT}")


if __name__ == "__main__":
    main()
