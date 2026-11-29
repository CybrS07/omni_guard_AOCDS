# datasets/ (outside the app: nothing here is shipped in the exe)

You ship the small trained `.h5` files (`backend/scan/models/`, about 0.6 MB). You do NOT ship the 100-300 MB of training data.

```
pip install -r ../backend/scan/requirements-train.txt
python train_all.py                 # downloads the public data, trains the 3 agents on your GPU (or CPU), writes the 3 .h5 files
python train_all.py --delete-data   # same, then deletes the downloaded data (only the .h5 files stay)
```

| Script | What it does |
|---|---|
| `fetch_datasets.py registry` | OTRF Security-Datasets (GitHub, MIT): real Sysmon/Security logs of real attack simulations -> `registry/benign.csv`, `registry/malicious.csv` |
| `fetch_datasets.py network` | CIC-IDS2017 `GeneratedLabelledFlows.zip` -> `cic/*.csv` (tries 3 links, otherwise prints the manual steps) |
| `fetch_datasets.py headers` | copies clean pictures / documents from your own PC -> `files/clean` (the trainer hides harmless test scripts in copies of them) |
| `train_all.py` | fetch (if missing) + train + print each agent's report |
| `cve/fetch_nvd.py` | NVD CVE list -> `cve/cve.jsonl` (kept outside the exe) |
| `synthetic/` | the old generators of made-up data. Only for smoke tests; never quote numbers trained on them |

Read `../TRAINING_DATA.md` for what each label means and the honest limits.
