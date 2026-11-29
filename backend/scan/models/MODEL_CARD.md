# Shipped models (trained, nothing to download or train on the user's PC)

These three `.h5` files hold the learned weights, the input scaler, the alarm threshold and the full training report (read it with `h5py`, attribute `report`).
They were trained once, here, from public data. The data itself is not shipped.

## reg_net - Registry change judge
- parameters: 340,769
- trained: 2026-11-29 02:47:05 (CPU)
- rows train/validation/test: 41901/8979/8980
- alarm threshold (chosen on validation rows): 0.99
- test accuracy: 0.9853, precision 0.5682, recall 0.7716, false-alarm rate 0.0108, AUC 0.9781
- label-shuffle control accuracy (must be near chance): 0.982
- data: {"files": {"benign.csv": 58782, "malicious.csv": 1078}, "dedup": true}

## header_net - Hidden code in file header/trailer
- parameters: 206,593
- trained: 2026-11-29 02:47:46 (CPU)
- rows train/validation/test: 2204/472/473
- alarm threshold (chosen on validation rows): 0.39
- test accuracy: 0.9619, precision 0.9683, recall 0.9511, false-alarm rate 0.0282, AUC 0.9947
- label-shuffle control accuracy (must be near chance): 0.4905
- data: {"clean_files": 1649, "real_bad_files": 0, "synthetic_positives": 1500, "warning": "synthetic positives are harmless test scripts hidden by this program: the score on them is optimistic"}

## flow_net - Traffic window: DoS surge / scan / exfiltration
- parameters: 27,460
- trained: 2026-11-29 02:49:05 (CPU)
- rows train/validation/test: 1490/320/320
- alarm threshold (chosen on validation rows): 0.85
- test accuracy: 0.9531, macro-F1 0.9574, recall per class {'normal': 0.9143, 'dos_surge': 1.0, 'scan': 1.0, 'exfiltration': 0.92}
- label-shuffle control accuracy (must be near chance): 0.1594
- data: {"dataset": "NSL-KDD (KDDTrain+ and KDDTest+)", "records": 148517, "windows": 2130, "label_map": "DoS attacks -> dos_surge, Probe attacks -> scan, R2L + U2R attacks -> exfiltration (NSL-KDD has no exfiltration label: these are attacks where a remote attacker gets into / moves data through a session)", "note": "windows are assembled from connection records; packet counts and source addresses are estimated, so live Windows traffic will differ: the agent uses the rule layer with it"}

## cve_net - CVE: likely to be exploited in real attacks
- parameters: 205,569; 14,039 CVEs (2021-2025) from the CVE Program (CVEProject/cvelistV5) labelled with CISA's Known Exploited Vulnerabilities list (873 exploited, 13,166 not listed)
- test (2,106 CVEs never seen): AUC 0.944, precision 0.53, recall 0.62, false-alarm rate 0.037 at the validation-chosen threshold 0.78
- shown in the Downloads CVE table as "Likely exploited" next to the exact CISA KEV list (`cve_kev.json.gz`, 1,808 CVEs, shipped). It learns mostly from vendor / product words and wording; "0" rows can still be exploited but not yet listed.

## Sentinel (Random Forest + XGBoost, ONNX)
- trained on generated families PLUS 1,047 real registry rows from OTRF / Splunk attack runs (250 malicious). On real rows from attack runs never seen in training (173 rows): recall 0.43, false-alarm rate 0.024. The previous generated-only model caught none of the real held-out attack rows, which is why real data was added. On generated families it never saw: recall 0.96, false-alarm rate 0.14.

## Honest limits
- The label-shuffle control of reg_net (0.98) is NOT a sign of leakage: 98% of the rows are benign, so a model that guesses 'benign' always scores that. Use precision / recall / AUC for reg_net.
- reg_net: labels are WEAK. "Malicious" = a registry write during a recorded attack run by a script / LOLBin / user-folder program (not a Windows service) or to an ATT&CK persistence/evasion key (OTRF Security-Datasets + Splunk attack_data, Sysmon events 12/13). Precision is modest; it is a second opinion next to the rules, never the only reason to isolate.
- header_net: there is no public "code hidden in a picture header" dataset. Clean files are real files; the positives are harmless test scripts hidden by `deep_data.py`, so the scores are optimistic.
- flow_net: windows are assembled from NSL-KDD connection records (public). NSL-KDD has no exfiltration label (R2L + U2R attacks stand in for it), no packet counts and no addresses, so the network reads only fields that exist in both NSL-KDD and live traffic (see `FLOW_KEEP` in deepnets.py). The rule layer in flowwatch.py does the rest, and the network alone never raises an alarm.
- Nothing here has been tested on real Windows traffic or a real Windows registry.


# The other models (ONNX / int8)

## sentinel_rf.onnx + sentinel_xgb.onnx - Sentinel, Random Forest + XGBoost (registry)
- data: 19,658 rows = generated families + 11,078 REAL registry events (OTRF Security-Datasets and Splunk attack_data, CSV; 1,078 malicious)
- on real attack runs the model never saw: recall 0.3829, false-alarm rate 0.0124, accuracy 0.8801 (984 rows)
- on generated families it never saw: recall 0.9385, false-alarm rate 0.1385
- a real-data-only version was tried: it misjudged ordinary Run-key entries (the real logs use another key naming than the app), so it was not shipped.

## netshield_gnn_int8.onnx - Net-Shield GNN
- data: 5,000 GENERATED traffic graphs. A real graph needs source and destination addresses per flow; the public CSVs found (CTU-13 CSV, NSL-KDD) carry none, so no real data was used. Add real captures with `train_netshield.py --extra-json`.
