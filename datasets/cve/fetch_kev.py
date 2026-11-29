"""Download the CISA Known Exploited Vulnerabilities catalogue (public domain, ~1,800 CVEs that are being exploited in real attacks) and
write it as a small compressed file into backend/scan/models/cve_kev.json.gz. That file is SHIPPED: the app can then tell, offline,
that a program has vulnerabilities attackers are using, without the NVD (which is slow and often blocked).

    python fetch_kev.py            # needs the internet, once
"""
import gzip
import json
import urllib.request
from pathlib import Path

URL = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"
OUT = Path(__file__).resolve().parents[2] / "backend" / "scan" / "models" / "cve_kev.json.gz"
KEEP = ("cveID", "vendorProject", "product", "vulnerabilityName", "dateAdded", "shortDescription", "knownRansomwareCampaignUse", "cwes")

with urllib.request.urlopen(urllib.request.Request(URL, headers={"User-Agent": "OmniGuard-datasets/1.0"}), timeout=120) as r:  # noqa: S310
    d = json.load(r)
slim = {"source": "CISA KEV", "catalogVersion": d.get("catalogVersion"), "dateReleased": d.get("dateReleased"), "count": d.get("count"),
        "vulnerabilities": [{k: v.get(k) for k in KEEP} for v in d["vulnerabilities"]]}
OUT.write_bytes(gzip.compress(json.dumps(slim, separators=(",", ":")).encode(), 9))
print(f"{slim['count']} CVEs -> {OUT} ({OUT.stat().st_size // 1024} KB)")
