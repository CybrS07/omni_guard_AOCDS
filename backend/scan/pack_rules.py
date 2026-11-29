"""Pack / unpack the shipped YARA rules.

The rule files quote bad words on purpose (that is how rules find them). Windows Defender and browsers scan downloaded text files
and may mistake such a file for malware, so the zip ships them PACKED (rules/*.yar.enc: zlib + xor + base64, not a secret).
The scan service reads packed and plain files alike.

    python pack_rules.py unpack     # rules/*.yar.enc -> rules-src/*.yar   (edit these; rules-src/ is not shipped)
    python pack_rules.py pack       # rules-src/*.yar  -> rules/*.yar.enc  (run before you zip or build)
"""
import sys
from pathlib import Path

import yara_engine

HERE = Path(__file__).resolve().parent
RULES, SRC = HERE / "rules", HERE / "rules-src"


def main(cmd: str) -> int:
    if cmd == "unpack":
        SRC.mkdir(exist_ok=True)
        for p in RULES.glob("*.yar.enc"):
            (SRC / p.name[:-4]).write_text(yara_engine.read_source(p), encoding="utf-8")
            print("unpacked", p.name)
        return 0
    if cmd == "pack":
        for p in SRC.glob("*.yar"):
            (RULES / (p.name + ".enc")).write_bytes(yara_engine.pack_source(p.read_text(encoding="utf-8")))
            print("packed", p.name)
        return 0
    print(__doc__)
    return 1


if __name__ == "__main__":
    import admin

    admin.require_admin()
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else ""))
