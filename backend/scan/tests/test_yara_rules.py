"""YARA rules: the new pack catches what it should, and config / rule files are not flagged."""
import pytest

from samples import eicar
import filescan
import yara_engine

INI = "[Settings]\nRun=CurrentVersion\\Run\ncmd=copy a b\nshell=cmd.exe /create\nopts=-nop -w hidden\n[.ShellClassInfo]\nIconResource=%SystemRoot%\\system32\\shell32.dll,4\n"


def _hits(tmp_path, name, data):
    p = tmp_path / name
    p.write_bytes(data if isinstance(data, bytes) else data.encode())
    return {m["rule"] for m in yara_engine.scan_file(str(p))}


def test_ini_and_rule_files_are_not_flagged(tmp_path):
    assert _hits(tmp_path, "desktop.ini", INI) == set()
    rules = (yara_engine.read_source(yara_engine.BUNDLED_DIR / "omni_starter.yar.enc") + yara_engine.read_source(yara_engine.BUNDLED_DIR / "omni_extra.yar.enc")).encode()
    assert _hits(tmp_path, "my_rules.yar", rules) == set()
    assert _hits(tmp_path, "my_rules.txt", rules) == set()          # a rule file with a different extension
    assert _hits(tmp_path, "settings.cfg", INI) == set()


def test_eicar_still_fires_inside_an_ini(tmp_path):
    assert "Test_File_EICAR" in _hits(tmp_path, "x.ini", eicar())


def test_autorun_inf_that_starts_a_program_is_flagged_even_as_ini(tmp_path):
    assert "Autorun_Inf_Launches_Program" in _hits(tmp_path, "autorun.inf", "[autorun]\nopen=setup.exe\n")
    assert "Autorun_Inf_Launches_Program" in _hits(tmp_path, "autorun.ini", "[autorun]\nopen=setup.exe\n")


def test_persistence_needs_a_real_command_not_a_word(tmp_path):
    assert "Persistence_Autostart_Commands" not in _hits(tmp_path, "notes.txt", "The Run key is at CurrentVersion\\Run, please copy the file.")
    assert "Persistence_Autostart_Commands" in _hits(tmp_path, "a.bat", r'reg add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v x /d c:\a.exe')


# Sample files for each rule, kept packed so this test file itself holds no attack text (scanners read source files too).
_PACKED = (
    "eNpdVH9v2joU/SpWhAbVA7O20/6g2iQK7Ws1GFVD2yc1lWWSC7j4R2Q7ATTtu79rh2xSgxScm3uPzz33OL+S8Ty9T0bkNeG0dOdJ"
    "nySvj7B+o2PnQK3kkf4LfnksoddNj86DonOu+QYUaE/HlTeKe2E0HSsnnryQrnsWKm4FyKLX5Ri918LfciGh6Pa7P41+qFZS5P3U"
    "Y2GO2Sn4Zy4r6HV0JWW/420FZ4HHg9mDdVuQkgWS7PpYcueSN3xlYS0h96KGSH3VUu+svr1OjK7B+rfR6NYadc0dfP2Seiv0ptdx"
    "Z1evpzYeTxCB+6lVLJkZXvQ6qzN6o709PhiBXd7r2uz+0Av3j/TuNZuDMvbIWigWgCJVaeRK6EgzpyvuQ6lyW8/J1vtyNBxCLSSF"
    "A1elhCGn+CakzBaza6HZI8J6YBNTALs5QF4FwhG3XrkIWtCwwgDqSA7fJha4h8XqHXvrZck8/W8+u6B4u1suH7LkLNMhz33MG08X"
    "02uKMgFXMcvRlNewNLc4OJKhOeAAWZLpD3UvaW5F6WkadMBC+ljpv+mB1vN1yqZmryUKwsa6YJgRG6h4HhsAamFD/SEqc/dj8pRl"
    "qVn7PbeQZROJIweXZcoNHHiPU8SHqHqWmRJ0luVGKa4LMgUJG+TWyARkbQpMK8EGLgH7aTw5eQhl3QiHA2Z34p3nu8hnr0Tks27N"
    "hEINXhT613mucyCM3dToelTEg70ik2bfmdAQ4+g7V6nwhrEmZ2naGI6yQOoB9WV+3+CwB7QPsgDEPjll04x00/pkD7XHiUuSS5Ji"
    "V1b4Y4g39TOzYRMJPFg7AuyElBFg2wJ47nYhSoZrMhSKzN28vNGbVpEWky2NkY79wMwWCxfVwTZ8BHXbkL7ibksGgnz/RIYF1EOf"
    "l8Pzz/Q8/IZf8CKfv3+K0s1CNaqMB9EBi+ZgCw0IioGIXxTN0X2nByVDyXR6M35aLkg+yvDao2Bm78LSxfN6eRHWuSoCd3TYcEdy"
    "LvO/Plus1yIHhjDsNJm4jwpbxp129N3h2cHYryypLLp1lCVoAu4r9Q+2gkexRBnaozi6xCtL+mhmuTEx2SKoUYcYLIxGr8XwYNA8"
    "DCT2i7C/45ibBtjEHktv2DzSCISidyMhScs4TaFKYz3JPX5lHQ2dS0l3YFGvywvCHdldkR19FtZXXI6lNHl4bg7icot/xVVbrEAp"
    "UzezDfvk4bsRPkVgWXNSk7ff/wPXNQCc"
)
CASES = {k: tuple(v) for k, v in __import__("json").loads(__import__("zlib").decompress(__import__("base64").b64decode(_PACKED))).items()}


@pytest.mark.parametrize("key", CASES)
def test_new_rules_catch_their_target(tmp_path, key):
    name, data, rule = CASES[key]
    assert rule in _hits(tmp_path, name, data)


def test_ordinary_files_are_quiet(tmp_path):
    for name, data in {"readme.txt": "Run the installer, then copy the folder. Use PowerShell to check the version.", "a.py": "import subprocess\nprint('hi')\n", "a.json": '{"run": "x"}'}.items():
        assert _hits(tmp_path, name, data) == set(), name


def test_rule_count_and_no_compile_errors():
    st = yara_engine.reload()
    assert st["rules"] >= 40 and not st["errors"], st


def test_confidence_isolation_line():
    import filescan
    f = lambda i, s: {"id": i, "severity": s, "title": "t", "detail": ""}
    assert filescan.confidence_of([f("known-bad-hash", "critical")])[0] >= filescan.ISOLATE_AT
    assert filescan.confidence_of([f("yara-X", "critical")])[0] >= filescan.ISOLATE_AT
    assert filescan.confidence_of([], {"probability": 0.99})[0] < filescan.ISOLATE_AT   # AI alone never isolates
    assert filescan.confidence_of([f("yara-X", "high")])[0] < filescan.ISOLATE_AT
