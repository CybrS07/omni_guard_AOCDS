import subprocess
import winaccount


def test_names_checked():
    assert winaccount.name_problem("ali_1") == ""
    assert winaccount.name_problem("administrator")
    assert winaccount.name_problem("a" * 21)
    assert winaccount.name_problem("bad name")


def test_skipped_off_windows(monkeypatch):
    monkeypatch.setattr(winaccount.sys, "platform", "linux")
    assert winaccount.create("ali", "secret1")["ok"] is False


def test_password_never_on_command_line(monkeypatch):
    seen = {}

    def fake_run(cmd, **kw):
        seen["cmd"], seen["env"] = cmd, kw["env"]
        return subprocess.CompletedProcess(cmd, 0, stdout="local\n", stderr="")

    monkeypatch.setattr(winaccount, "enabled", lambda: True)
    monkeypatch.setattr(winaccount.subprocess, "run", fake_run)
    monkeypatch.setattr(winaccount.subprocess, "CompletedProcess", subprocess.CompletedProcess)
    r = winaccount.create("ali", "Sup3rSecret!")
    assert r["ok"] and r["where"] == "local"
    assert "Sup3rSecret!" not in " ".join(seen["cmd"]) and seen["env"]["OG_PW"] == "Sup3rSecret!"
