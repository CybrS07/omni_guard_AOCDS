# FYP 2 - parked work (not part of the shipped app)

Fileless malware and worm-in-RAM analysis is planned for FYP 2. The first experiment is kept here so it is not lost,
but nothing in the app loads it: no endpoint, no model in `backend/scan/models`, not packed by `build.py`.

`ghost-memory/`: CNN on 55 VolMemLyzer numbers per memory dump (CIC-MalMem-2022), `train_ghost.py`, `ghost.py`, the int8 ONNX model,
its scaler, and its metrics (`manifest_entry.json`). It judges rows exported from memory dumps; it does not read live RAM.
To bring it back: copy the files into `backend/scan` and `backend/scan/models`, re-add the `ghost` import and `/ghost/csv` route in `ai_api.py`.
