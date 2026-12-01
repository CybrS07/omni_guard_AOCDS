# Training the three .h5 agents (reg_net, header_net, flow_net)

The files in `backend/scan/models/` are **untrained** (random starting weights, 340,769 / 206,593 / 27,460 parameters). An untrained agent is idle and decides nothing. Train them on your PC, then claim only the numbers the training report prints (`<data>/models/<name>.h5` > report, also shown on the AI Shield page).

**The short way** (downloads the public data, trains on your GPU or CPU, writes the three .h5 files into `backend/scan/models/`):

```
cd backend/scan
pip install -r requirements-train.txt
cd ..\..\datasets
python train_all.py                  # fetch + train all three; add --delete-data to keep only the .h5 files
```
Only the three `.h5` files are shipped (about 0.6 MB). The 100-300 MB of data is not. The app loads the `.h5` and judges what happens on the user's PC with it; the user's own decisions (Downloads Allow, Registry "I trust this" / delete of a flagged entry) are saved as feedback numbers, and `python train_deep.py reg --finetune` adjusts the weights with them later.

One agent at a time:
```
cd backend/scan
python train_deep.py devices                 # which GPU will be used (dedicated > integrated > CPU)
python train_deep.py reg    --benign ..\..\datasets\registry\benign.csv --malicious ..\..\datasets\registry\malicious.csv
python train_deep.py header --clean ..\..\datasets\files\clean --synthesize 3000
python train_deep.py flow   --cic ..\..\datasets\cic
python train_deep.py reg --finetune          # later: adjust with the feedback saved on this PC
```
The trainer refuses to call a network trained with fewer than 300 (reg, header) or 200 (flow) examples in a class unless you pass `--allow-small` (the report is then marked). A trained file written to `<data>/models/` wins over the shipped one; POST `/api/ai/deep/reload` (or restart) turns an agent from idle to active. "Go back" returns to the untrained shipped file.

## Which public data fits which agent (checked on the web, not downloaded here)

| Agent | Public data that fits | What to know |
|---|---|---|
| flow_net (DoS surge, scan, exfiltration) | **CIC-IDS2017** https://www.unb.ca/cic/datasets/ids-2017.html (DoS, PortScan, Botnet, Infiltration, benign) and **CIC-DDoS2019** https://www.unb.ca/cic/datasets/ddos-2019.html (many DDoS types + benign). | Use the csv versions WITH Source IP, Destination IP and Timestamp (TrafficLabelling / GeneratedLabelledFlows). The `MachineLearningCVE` csv has no IPs or times and is refused. `deep_data.load_cic` turns flows into 5-second windows seen from one host. |
| flow_net (more exfiltration) | **CIC-Bell-DNS-EXF-2021** https://unb.ca/cic/datasets/dns-exf-2021.html (DNS exfiltration), UNSW-NB15 https://research.unsw.edu.au/projects/unsw-nb15-dataset | Different formats: they need a small extra reader (not written). Without them the exfiltration class comes only from CIC "Bot"/"Infiltration" labels. |
| reg_net (registry changes) | **OTRF Security-Datasets** https://github.com/OTRF/Security-Datasets (real Sysmon/Security logs of simulated attacks) is what `fetch_datasets.py registry` downloads. Its logs are not labelled event by event, so the label is: a registry write to an ATT&CK persistence/evasion location during an attack-tactic run = malicious, every other registry event = benign (weak labels; say so). NIST CFReDS Windows Registry data set https://cfreds-archive.nist.gov/winreg/cfreds-2017-winreg/ is reference registry data for forensic tools (a benign baseline, not malicious). | For stronger labels: in a clean VM record Sysmon registry events (event 12/13) = benign; run persistence tests (for example Atomic Red Team T1547.001, from memory: check it) in a snapshot VM and record the events = malicious. Export both as csv/jsonl with `TargetObject` and `Details` columns; `deep_data.load_reg` reads them. |
| header_net (hidden code in file start/end) | **No public labelled data set of "code hidden in a file header/trailer" was found.** Clean files: any pictures/documents. | Real positives: collect image-based loader samples yourself (MalwareBazaar, in a VM, never opened on the host) into `datasets/files/bad`. Fallback: `--synthesize N` hides harmless test scripts in your clean files; the report marks the score as optimistic. |
| (PE malware model, existing) | **EMBER2024** (features + labels for files first seen on VirusTotal Sep 2023 to Dec 2024; HuggingFace `joyce8/EMBER2024`). | Only features, not files: using it needs the EMBER feature format instead of this project's 99 features. Not wired. |

## Honest limits

- Live traffic windows come from the Windows connection table and interface counters; training windows come from CIC flows. The features are matched as closely as possible but not identical (no TCP flags, no per-connection byte counts live). Expect a calibration gap; the readable surge rules in `flowwatch.py` work today without any training and stay on next to the network.
- Split: each class is split 70/15/15; rows of one registry key / folder / hour stay together when the groups are many and small, otherwise that class is split at random (reported as `split` in the report). A label-shuffle control is run and reported.
- Synthetic positives (header_net) teach the shape of hidden text, not what real stego-malware does.
- GPU: used for training only. DirectML (`pip install torch-directml`) covers integrated Intel/AMD graphics on Windows; NVIDIA uses CUDA. Running the networks is tiny numpy maths on the CPU.
- Feedback: `POST /api/ai/deep/feedback` (header `x-soc-token`) stores the feature numbers of a decision (not the file or registry text): `{model, label, key/value/data | path | window}`. The Downloads "Allow" button (header_net, clean) and the Registry "I trust this" (reg_net, benign) and "Delete" of an entry flagged malware (reg_net, malicious) send it. Nothing is sent for "Remove" (removing a file does not prove it was malicious).


## Isolation at 96% and one alert per source

* Every scanned file and registry entry gets a **confidence**. A fingerprint match on a malware list = 99%, a critical YARA rule = 97%, a high YARA rule plus the AI score agreeing = 96%. The AI score alone is capped at 90%, so it never isolates anything by itself.
* At 96% or more the agent **isolates** the file (Downloads list, "waiting for you") or, for the registry, backs up and removes the startup / Winlogon value after taking a restore point (Registry page, "Isolated and waiting for you"). Allow puts it back (registry values come back as plain REG_SZ text) and trusts it; Remove keeps it gone.
* Alerts are grouped by **source** (the app or folder, for example `Acme` for `C:\Program Files\Acme\...`): one alert "Acme: 3 malicious, 5 suspicious" per source, no matter how many files. On the Scan page one Allow / Remove decision covers the whole source; allowed sources are remembered in `filescan_trusted.json`.


## v10: the models now ship TRAINED

`backend/scan/models/reg_net.h5`, `header_net.h5` and `flow_net.h5` are trained and included (about 2.2 MB in total, see `models/MODEL_CARD.md` for data, numbers and honest limits). The user installs and the agents are active at once: no download, no training. `npm run dev` only trains an agent whose file is missing or untrained.

How they were trained (reproducible with `datasets/fetch_datasets.py` and `datasets/train_all.py`):
* registry: OTRF Security-Datasets (Sysmon JSON) + Splunk attack_data (Sysmon XML, through `media.githubusercontent.com`, the Git-LFS host). On a network that blocks api.github.com, give a path list with `OTRF_LIST=file` / `SPLUNK_LIST=file`.
* flow: NSL-KDD (public GitHub copies), windows assembled from disjoint connection records. CIC-IDS2017 is used instead when `datasets/cic/*.csv` exists.
* header: real clean files + harmless hidden test scripts.

Adapting to the user's PC (no retraining needed): the traffic baseline is learned from this PC's own quiet traffic and kept in `flow_baseline.json`; the alarm floors are scaled to the network card's speed; every Allow / Remove the user clicks is stored as a labelled example and can fine-tune the agents on that PC (`train_deep.py ... --finetune`).

## v11 additions
* `cve_net.h5`: CVE exploitation likelihood, trained on CVE Program records + the CISA KEV list (`datasets/cve/fetch_kev.py`; records from CVEProject/cvelistV5, fetched with a sparse git clone). Train: `python train_deep.py cve --cve DIR`.
* Sentinel (RF + XGBoost) is retrained with real registry rows: `python train_sentinel.py --extra-csv real_registry.csv` (columns label,key,data,source); the report now includes a score on real sources held out from training.
* Still generated, no real data reachable yet: Net-Shield (worm graphs) and the script classifier. Memory/fileless analysis is postponed to FYP 2 (see fyp2/README.md).

## LLNL DMBD (tried in v24, NOT shipped)
Downloaded gdo168.llnl.gov/data/dmbd (65k detonations, 40k train / 24.7k test, years 2017-23 vs 2024). Registry names in it are anonymised (R123), so only
registry *activity* could be learned: counts of create-key / write / delete-key / delete-value, distinct keys, distinct processes, busiest process.
Result on the 2024 test set: ROC AUC 0.79, only 44% of malware found at 2% false alarms; with 1% of real processes malicious, only ~18% of alerts would be right.
That would break the "alert only when suspicious" rule, so no model was added. The registry watcher keeps its rule-based filter. The data was deleted after the experiment.
