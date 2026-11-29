"""Download the public data sets the three .h5 agents are trained on. Run it ON YOUR PC (it needs the internet).

    python fetch_datasets.py registry     # Windows registry events (OTRF Security-Datasets, real Sysmon logs of real attack simulations)
    python fetch_datasets.py network      # CIC-IDS2017 labelled flows (DoS, port scan, botnet, benign)
    python fetch_datasets.py headers      # collect clean pictures / documents from your own PC for the header agent
    python fetch_datasets.py all

What is downloaded (all public, none is bundled with the app, and none has to be shipped: only the trained .h5 files are):
  registry  OTRF/Security-Datasets (MIT licence), https://github.com/OTRF/Security-Datasets - Sysmon / Security logs recorded while
            real techniques ran in a lab (persistence, defence evasion, privilege escalation, credential access).
  network   CIC-IDS2017, Canadian Institute for Cybersecurity, https://www.unb.ca/cic/datasets/ids-2017.html
            (the GeneratedLabelledFlows version: it has IPs and timestamps, which the flow agent needs).
  headers   no public "code hidden in a picture header" data set exists. The script gathers clean files from your own PC and the
            trainer hides harmless test scripts in copies of them (`--synthesize`); read TRAINING_DATA.md for what that means.

Everything lands in this folder (datasets/registry, datasets/cic, datasets/files/clean). Afterwards run `python train_all.py`.
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import os
import re
import shutil
import sys
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
UA = {"User-Agent": "OmniGuard-datasets/1.0"}

# ------------------------------------------------------------------------------------------------ helpers
def get(url: str, timeout: int = 60) -> bytes:
    with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=timeout) as r:  # noqa: S310 (https URLs written in this file)
        return r.read()


def download(url: str, dest: Path, timeout: int = 600) -> bool:
    """Stream a big file to disk. True when it is a readable zip (or any file for non-zip names)."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=timeout) as r, open(dest, "wb") as out:  # noqa: S310
            total = int(r.headers.get("Content-Length") or 0)
            done = 0
            while True:
                block = r.read(1 << 20)
                if not block:
                    break
                out.write(block)
                done += len(block)
                if total:
                    print(f"\r  {dest.name}: {done >> 20} / {total >> 20} MB", end="", flush=True)
        print()
        if dest.suffix == ".zip" and not zipfile.is_zipfile(dest):
            dest.unlink(missing_ok=True)
            return False
        return True
    except Exception as e:  # network, 404 ...
        print(f"  failed: {type(e).__name__}: {str(e)[:100]}")
        dest.unlink(missing_ok=True)
        return False


# ------------------------------------------------------------------------------------------------ registry (OTRF Security-Datasets)
TREE_API = "https://api.github.com/repos/OTRF/Security-Datasets/git/trees/master?recursive=1"
RAW = "https://raw.githubusercontent.com/OTRF/Security-Datasets/master/"
ATTACK_TACTICS = ("persistence", "defense_evasion", "privilege_escalation", "credential_access", "lateral_movement", "execution")  # runs that change the registry on purpose
BACKGROUND_TACTICS = ("discovery", "collection")  # runs where registry changes are ordinary Windows noise

WINDOWS_OWN_WRITERS = re.compile(r"(MsMpEng|MpCmdRun|NisSrv|svchost|services|TrustedInstaller|TiWorker|wuauclt|MoUsoCoreWorker|SecurityHealth|lsass|System)\.exe$|^System$", re.I)

# Programs an attacker's script drives to write the registry (the simulated attacks run through these), or anything running from a user-writable folder
ATTACKER_WRITERS = re.compile(r"(\\|^)(reg|powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32|wmic|msbuild|installutil|regasm|odbcconf|cmstp|schtasks|sc)\.exe$|\\(Temp|AppData|Users\\Public|ProgramData)\\", re.I)

# Registry places that ATT&CK persistence / evasion techniques write to (T1547.001 Run keys, T1546.012 IFEO, T1547.004 Winlogon,
# T1543.003 services, T1562.001 Defender, T1546.010 AppInit, T1037.001 logon script, T1546.015 COM hijack, T1548.002 UAC bypass ...)
ATTACK_KEYS = re.compile(
    r"(\\CurrentVersion\\Run(Once|Services|ServicesOnce)?(\\|$)"
    r"|\\Winlogon\\(Shell|Userinit|Notify|Taskman)"
    r"|\\Image File Execution Options\\[^\\]+\\(Debugger|GlobalFlag|VerifierDlls)"
    r"|\\SilentProcessExit\\"
    r"|\\Services\\[^\\]+\\(ImagePath|Start|FailureCommand|ServiceDll)"
    r"|\\Windows Defender\\(Exclusions|Real-Time Protection|Features)|\\Policies\\Microsoft\\Windows Defender\\(Real-Time Protection|Exclusions)?\\?(DisableAntiSpyware|DisableRealtimeMonitoring|DisableBehaviorMonitoring|Exclusions)"
    r"|\\Windows NT\\CurrentVersion\\Windows\\(AppInit_DLLs|LoadAppInit_DLLs)"
    r"|\\Environment\\UserInitMprLogonScript"
    r"|\\Classes\\(CLSID\\[^\\]+\\(InprocServer32|LocalServer32)|ms-settings\\shell\\open\\command|mscfile\\shell\\open\\command|exefile\\shell\\open\\command)"
    r"|\\Control\\Session Manager\\(BootExecute|PendingFileRenameOperations)"
    r"|\\Control\\Lsa\\(Security Packages|Notification Packages|RunAsPPL|DisableRestrictedAdmin)"
    r"|\\Control\\SecurityProviders\\WDigest"
    r"|\\Policies\\System\\(EnableLUA|ConsentPromptBehaviorAdmin|LocalAccountTokenFilterPolicy)"
    r"|\\Explorer\\(Shell Folders|User Shell Folders)\\Startup"
    r"|\\Services\\EventLog"
    r"|\\Terminal Server\\fDenyTSConnections"
    r"|\\Time Providers\\|\\NetSh\\|\\Print\\Monitors\\|\\Control\\Print\\Monitors"
    r")", re.I)
SYSMON_REG = {12, 13, 14}


def _events(path: Path):
    """Registry events of an OTRF json-lines file as (key, value, data, image, source_event)."""
    with open(path, encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            if '"EventID"' not in line:
                continue
            try:
                d = json.loads(line)
            except ValueError:
                continue
            eid = d.get("EventID")
            if d.get("Channel") == "Microsoft-Windows-Sysmon/Operational" and eid in SYSMON_REG:
                key = d.get("TargetObject") or ""
                if not key:
                    continue
                if eid == 14 and d.get("NewName"):
                    data = "renamed to " + str(d["NewName"])
                else:
                    data = str(d.get("Details") or "")
                yield key, key.rsplit("\\", 1)[-1], data, str(d.get("Image") or ""), f"sysmon{eid}"
            elif d.get("Channel") == "Security" and eid == 4657 and d.get("ObjectName"):
                key = str(d["ObjectName"]).replace("\\REGISTRY\\MACHINE", "HKLM").replace("\\REGISTRY\\USER", "HKU")
                name = str(d.get("ObjectValueName") or "")
                yield key + "\\" + name, name, str(d.get("NewValue") or ""), str(d.get("ProcessName") or ""), "security4657"


def fetch_registry(limit: int, keep_zips: bool) -> None:
    out = HERE / "registry"
    cache = out / "_zips"
    cache.mkdir(parents=True, exist_ok=True)
    print("Listing OTRF/Security-Datasets (one GitHub API call) ...")
    try:
        if os.environ.get("OTRF_LIST"):  # a plain list of repository paths (from `git ls-tree`), for networks that block api.github.com
            tree = [{"path": p.strip()} for p in open(os.environ["OTRF_LIST"], encoding="utf-8") if p.strip()]
        else:
            tree = json.loads(get(TREE_API, 60))["tree"]
    except Exception as e:
        raise SystemExit(f"Could not list the repository ({e}). GitHub allows 60 anonymous calls per hour: wait, or open {TREE_API.split('/git/')[0]} in a browser.")
    zips = [t["path"] for t in tree if t["path"].startswith("datasets/atomic/windows/") and t["path"].endswith(".zip") and "/host/" in t["path"]]
    by_tactic: dict[str, list[str]] = {}
    for p in zips:
        by_tactic.setdefault(p.split("/")[3], []).append(p)
    print("  datasets per tactic:", {k: len(v) for k, v in sorted(by_tactic.items())})
    chosen: list[tuple[str, str]] = []  # (path, 'attack' | 'background')
    for tactic in ATTACK_TACTICS:
        chosen += [(p, "attack") for p in by_tactic.get(tactic, [])[:limit]]
    for tactic in BACKGROUND_TACTICS:
        chosen += [(p, "background") for p in by_tactic.get(tactic, [])[: max(2, limit // 2)]]
    rows = {"malicious": [], "benign": []}
    seen: set = set()
    for i, (path, kind) in enumerate(chosen, 1):
        name = Path(path).name
        z = cache / name
        print(f"[{i}/{len(chosen)}] {path}")
        if not z.exists() and not download(RAW + path, z, 300):
            continue
        try:
            with zipfile.ZipFile(z) as zf:
                member = next((m for m in zf.namelist() if m.endswith(".json") and "__MACOSX" not in m), None)
                if not member:
                    continue
                tmp = out / "_tmp.json"
                with zf.open(member) as src, open(tmp, "wb") as dst:
                    shutil.copyfileobj(src, dst)
            for key, val, data, image, src_ev in _events(tmp):
                sig = (key.lower(), data.lower())
                if sig in seen:
                    continue
                seen.add(sig)
                # label: an attack-tactic run AND a key location that ATT&CK techniques write to = malicious; everything else = benign
                bad = kind == "attack" and not WINDOWS_OWN_WRITERS.search(image) and bool(ATTACK_KEYS.search(key) or ATTACKER_WRITERS.search(image))  # Windows' own services writing are normal
                rows["malicious" if bad else "benign"].append({"key": key, "value": val, "data": data, "image": image, "source": f"{name}:{src_ev}"})
            tmp.unlink(missing_ok=True)
        except (zipfile.BadZipFile, OSError) as e:
            print("  skipped:", e)
        if not keep_zips:
            z.unlink(missing_ok=True)
    fetch_splunk(rows, seen)  # more real attack runs (Sysmon XML)
    for label, items in rows.items():
        with open(out / f"{label}.csv", "w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=["key", "value", "data", "image", "source"])
            w.writeheader()
            w.writerows(items)
    if not keep_zips:
        shutil.rmtree(cache, ignore_errors=True)
    print(f"\nregistry: {len(rows['malicious'])} malicious and {len(rows['benign'])} benign events -> {out}")
    print("Label rule (weak, say so in your report): malicious = a registry write during an attack run, by a script / LOLBin / user-folder program (not a Windows service) or to an ATT&CK persistence/evasion location;"
          " benign = every other registry event (ordinary Windows activity and discovery/execution runs).")
    if min(len(rows["malicious"]), len(rows["benign"])) < 500:
        print("WARNING: fewer than 500 rows in one class. Raise --limit.")


# ------------------------------------------------------------------------------------------------ Splunk attack_data (Sysmon XML of real attack simulations)
SPLUNK_TREE = "https://api.github.com/repos/splunk/attack_data/git/trees/master?recursive=1"
SPLUNK_MEDIA = "https://media.githubusercontent.com/media/splunk/attack_data/master/"  # the files are stored with Git LFS: this host serves the real content
SPLUNK_TECH = re.compile(r"^datasets/attack_techniques/T1(547|546|112|562|543|574|037|548|136|059|053|055|218|204|003)[^/]*/.*sysmon[^/]*\.log$", re.I)
SPLUNK_REG_TECH = ("T1547", "T1546", "T1112", "T1562", "T1543", "T1574", "T1037", "T1548")  # runs whose point is a registry change
_XML_FIELD = re.compile(r"<Data Name='(TargetObject|Details|Image)'>(.*?)</Data>", re.S)


def _xml_unescape(t: str) -> str:
    return t.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", '"').replace("&apos;", "'").replace("&amp;", "&")


def fetch_splunk(rows: dict, seen: set, per_file_mb: int = 60, max_files: int = 70) -> None:
    """Registry events (Sysmon 12 / 13) from Splunk's attack_data: runs of real techniques (Run keys, IFEO, Defender tampering, services...)."""
    try:
        if os.environ.get("SPLUNK_LIST"):
            paths = [p.strip() for p in open(os.environ["SPLUNK_LIST"], encoding="utf-8") if p.strip()]
        else:
            paths = [t["path"] for t in json.loads(get(SPLUNK_TREE, 60))["tree"]]
    except Exception as e:
        print(f"Splunk attack_data: could not list the repository ({e}); skipped.")
        return
    paths = [p for p in paths if SPLUNK_TECH.match(p) and "linux" not in p.lower()]
    # registry-technique runs first, then the others (their registry events are mostly ordinary noise = benign examples)
    paths.sort(key=lambda p: (0 if p.split("/")[2].startswith(SPLUNK_REG_TECH) else 1, p))
    reg_runs = [p for p in paths if p.split("/")[2].startswith(SPLUNK_REG_TECH)][:max_files]
    other = [p for p in paths if not p.split("/")[2].startswith(SPLUNK_REG_TECH)][: max_files // 3]
    for i, path in enumerate(reg_runs + other, 1):
        kind = "attack" if path in reg_runs else "background"
        name = path.split("/")[2] + "/" + path.split("/")[3]
        print(f"[splunk {i}/{len(reg_runs) + len(other)}] {name}")
        try:
            req = urllib.request.Request(SPLUNK_MEDIA + urllib.parse.quote(path), headers=UA)
            got = 0
            with urllib.request.urlopen(req, timeout=120) as r:  # noqa: S310
                for raw in r:
                    got += len(raw)
                    if got > per_file_mb << 20:
                        break
                    line = raw.decode("utf-8", "replace")
                    if "<EventID>13<" not in line and "<EventID>12<" not in line:
                        continue
                    f = {k: _xml_unescape(v) for k, v in _XML_FIELD.findall(line)}
                    key = f.get("TargetObject", "")
                    if not key:
                        continue
                    key = key.replace("HKLM\\", "HKLM\\")
                    data, image = f.get("Details", ""), f.get("Image", "")
                    sig = (key.lower(), data.lower())
                    if sig in seen:
                        continue
                    seen.add(sig)
                    bad = kind == "attack" and not WINDOWS_OWN_WRITERS.search(image) and bool(ATTACK_KEYS.search(key) or ATTACKER_WRITERS.search(image))
                    rows["malicious" if bad else "benign"].append({"key": key, "value": key.rsplit("\\", 1)[-1], "data": data, "image": image, "source": f"splunk:{name}"})
        except Exception as e:  # noqa: BLE001 (a missing file must not stop the run)
            print("  skipped:", e)


# ------------------------------------------------------------------------------------------------ network (CIC-IDS2017)
CIC_URLS = [  # tried in this order; the first that gives a readable zip wins
    "http://205.174.165.80/CICDataset/CIC-IDS-2017/Dataset/CIC-IDS-2017/CSVs/GeneratedLabelledFlows.zip",
    "https://huggingface.co/datasets/bencorn/CICIDS2017/resolve/main/GeneratedLabelledFlows.zip",
    "https://huggingface.co/datasets/c01dsnap/CIC-IDS2017/resolve/main/GeneratedLabelledFlows.zip",
]


NSL_URLS = [  # NSL-KDD: public copies on GitHub, the raw files (about 19 MB + 3 MB)
    "https://raw.githubusercontent.com/Jehuty4949/NSL_KDD/master/{name}",
    "https://raw.githubusercontent.com/jmnwong/NSL-KDD-Dataset/master/{name}",
    "https://raw.githubusercontent.com/defcom17/NSL_KDD/master/{name}",
]


def fetch_nsl() -> bool:
    """NSL-KDD connection records (DoS / probe / remote-access attacks + normal). Smaller than CIC-IDS2017 and hosted on GitHub."""
    out = HERE / "nsl"
    out.mkdir(exist_ok=True)
    for name in ("KDDTrain%2B.txt", "KDDTest%2B.txt"):
        dest = out / name.replace("%2B", "+")
        if dest.exists() and dest.stat().st_size > 1_000_000:
            continue
        for tpl in NSL_URLS:
            if download(tpl.format(name=name), dest) and dest.stat().st_size > 1_000_000:
                break
        else:
            return False
    print("network: NSL-KDD ->", out)
    return True


MALMEM_URLS = [  # CIC-MalMem-2022 as one CSV (19 MB), public copies on GitHub
    "https://raw.githubusercontent.com/Coldwave96/MemoryAnalyzer/master/Datasets/Obfuscated-MalMem2022.csv",
    "https://raw.githubusercontent.com/rsingh0616/Malware-Memory-Analysis/main/data.csv",
]


def fetch_memory() -> None:
    """CIC-MalMem-2022 (memory-dump numbers from Volatility 3 + VolMemLyzer). FYP 2 only (fyp2/ghost-memory), not part of "all"."""
    out = HERE / "memory"
    out.mkdir(exist_ok=True)
    dest = out / "Obfuscated-MalMem2022.csv"
    if dest.exists() and dest.stat().st_size > 5_000_000:
        print(dest, "is already here.")
        return
    for u in MALMEM_URLS:
        if download(u, dest) and dest.stat().st_size > 5_000_000:
            print("memory: CIC-MalMem-2022 ->", dest)
            return
    raise SystemExit("Could not download CIC-MalMem-2022. Get it from https://www.unb.ca/cic/datasets/malmem-2022.html and save it as " + str(dest))


def fetch_network(url: str | None) -> None:
    if not url and fetch_nsl():  # try the GitHub copy first: small and reliable
        return
    out = HERE / "cic"
    out.mkdir(exist_ok=True)
    if list(out.rglob("*.csv")):
        print(f"{out} already has csv files: nothing to download.")
        return
    z = out / "GeneratedLabelledFlows.zip"
    ok = False
    for u in ([url] if url else CIC_URLS):
        print("Trying", u)
        if download(u, z):
            ok = True
            break
    if not ok:
        print("\nCould not download CIC-IDS2017 automatically (the host may be down or ask for a form).\n"
              "Do it by hand:\n"
              "  1. Open https://www.unb.ca/cic/datasets/ids-2017.html and press the download link.\n"
              "  2. Get 'GeneratedLabelledFlows.zip' (about 280 MB; NOT 'MachineLearningCSV.zip', that one has no IP addresses).\n"
              f"  3. Unzip it so that the *.csv files are inside {out}\n"
              "Then run: python train_all.py")
        raise SystemExit(1)
    with zipfile.ZipFile(z) as zf:
        for m in zf.namelist():
            if m.lower().endswith(".csv"):
                with zf.open(m) as src, open(out / Path(m).name, "wb") as dst:
                    shutil.copyfileobj(src, dst)
    z.unlink(missing_ok=True)
    print("network:", len(list(out.glob("*.csv"))), "csv files ->", out)


# ------------------------------------------------------------------------------------------------ headers (clean files from this PC)
CLEAN_SOURCES = [
    r"C:\Windows\Web", r"C:\Windows\Resources", r"C:\Windows\SystemApps", r"C:\Program Files\Common Files",
    str(Path.home() / "Pictures"), str(Path.home() / "Documents"), str(Path.home() / "Downloads"),
    "/usr/share/backgrounds", "/usr/share/icons", "/usr/share/doc", "/Library/Desktop Pictures",
]
CLEAN_EXT = {".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp", ".ico", ".pdf", ".docx", ".xlsx", ".pptx", ".mp3", ".mp4", ".zip"}


def fetch_headers(extra: list[str], limit: int) -> None:
    out = HERE / "files" / "clean"
    out.mkdir(parents=True, exist_ok=True)
    n = len(list(out.iterdir()))
    for folder in [*extra, *CLEAN_SOURCES]:
        if n >= limit:
            break
        if not os.path.isdir(folder):
            continue
        for dp, _dn, fn in os.walk(folder):
            for f in fn:
                if n >= limit:
                    break
                src = Path(dp) / f
                if src.suffix.lower() in CLEAN_EXT:
                    try:
                        if 200 < src.stat().st_size < 30 * 1024 * 1024:
                            # only the first and last 64 KB are needed (the agent reads 2 KB at each end): copy a short version
                            with open(src, "rb") as a:
                                head = a.read(65536)
                                a.seek(max(65536, src.stat().st_size - 65536))
                                tail = a.read() if src.stat().st_size > 65536 else b""
                            (out / f"{n:05d}{src.suffix.lower()}").write_bytes(head + tail)
                            n += 1
                    except OSError:
                        continue
    print(f"headers: {n} clean sample files in {out}")
    if n < 300:
        print("WARNING: fewer than 300 files. Add folders with pictures / documents:  python fetch_datasets.py headers --from D:\\Photos")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("what", choices=["registry", "network", "headers", "memory", "all"])
    ap.add_argument("--limit", type=int, default=40, help="registry: data sets per tactic (default 40); headers: max files (default 4000)")
    ap.add_argument("--keep-zips", action="store_true", help="registry: keep the downloaded zips (default: delete them after reading)")
    ap.add_argument("--url", help="network: your own link to GeneratedLabelledFlows.zip")
    ap.add_argument("--from", dest="src", action="append", default=[], help="headers: extra folder with pictures/documents (repeatable)")
    a = ap.parse_args()
    if a.what in ("registry", "all"):
        fetch_registry(a.limit, a.keep_zips)
    if a.what in ("network", "all"):
        fetch_network(a.url)
    if a.what == "memory":  # FYP 2, not part of "all"
        fetch_memory()
    if a.what in ("headers", "all"):
        fetch_headers(a.src, 4000 if a.limit == 40 else a.limit)


if __name__ == "__main__":
    sys.exit(main())
