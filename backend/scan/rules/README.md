# YARA rules

Starter rules shipped with the app. Every `*.yar` / `*.yara` file here is compiled when the scan service starts.

Rules pulled by Git sync (Settings -> Updates) are stored in the data folder, NOT here, and are loaded in addition to
these. A synced file with the same name as a bundled file replaces the bundled one.

Each rule should carry this `meta:` block, which the dashboard shows:

    meta:
        description = "one sentence a normal person can read"
        severity    = "high"      // critical | high | medium | low
        author      = "you"

`omni_linux.yar` has 7 Linux rules (reverse shells, curl | sh, persistence, miners, Python shells, packed ELF, package install scripts).

`omni_extra.yar` adds 22 more rules (AMSI bypass, in-memory .NET load, LOLBin remote execution, VBS downloader, UAC bypass, WMI persistence, log clearing, AV killing, Mimikatz / Cobalt Strike / Meterpreter markers, keylogger, ransomware imports, browser / Discord / wallet stealers, miners, DDE, RTF exploit, PDF auto-launch, LNK launcher, JSP/ASPX web shells, Python stealers, UPX, shellcode loaders, Linux one-line reverse shells). Each needs several clues.

**Config and rule files are not scanned as malware.** `.ini .cfg .conf .yar .yara .md .log .csv .toml .yaml ...` and any file that is itself a YARA/Sigma rule file can only match rules marked `inert_ok = "yes"` in `meta:` (the EICAR test string and autorun.inf launchers). They cannot start by themselves, and a rule file quotes bad words on purpose.

Hash lookups (no VirusTotal key needed): `known-bad-hashes.txt` here + `<data>/hashes/*.txt` (download with `python hashdb.py update`, needs a free abuse.ch Auth-Key in `ABUSE_CH_KEY`) + the free Team Cymru registry over DNS (MD5/SHA-1).
