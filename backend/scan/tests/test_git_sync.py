"""Git sync end to end against a local repository: good update installs, repeat is a no-op, bad updates are rejected."""
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import git  # noqa: E402
import pytest  # noqa: E402

import gitsync  # noqa: E402

GOOD_RULE = 'rule demo_test_rule { strings: $a = "OMNIGUARD-TEST-STRING" condition: $a }\n'


@pytest.fixture
def origin(tmp_path, monkeypatch):
    work = tmp_path / "origin"
    (work / "rules").mkdir(parents=True)
    (work / "rules" / "demo.yar").write_text(GOOD_RULE)
    repo = git.Repo.init(work, initial_branch="main")
    repo.git.add(A=True)
    repo.git.commit("-m", "rules", "--author", "t <t@t>", env={"GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t"})
    state = {}
    installed = []
    monkeypatch.setattr(gitsync, "REPO_DIR", tmp_path / "clone")
    monkeypatch.setattr(gitsync, "source", lambda: {"repo": str(work), "branch": "main"})
    monkeypatch.setattr(gitsync, "load_state", lambda: {"last_commit": "", "last_check": 0.0, "every": 0, **state})
    monkeypatch.setattr(gitsync, "save_state", lambda s: state.update(s))
    monkeypatch.setattr(gitsync, "install", lambda root: installed.append(root) or (1, False, 0))
    monkeypatch.setattr(gitsync.yara_engine, "reload", lambda: None)
    return work, repo, installed


def commit(repo, work, msg):
    repo.git.add(A=True)
    repo.git.commit("-m", msg, "--author", "t <t@t>", env={"GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t"})


def test_good_update_installs_then_is_a_noop(origin):
    work, repo, installed = origin
    r = gitsync.run_sync()
    assert r["ok"] is True and len(installed) == 1, r["message"]
    again = gitsync.run_sync()
    assert "up to date" in again["message"].lower() and len(installed) == 1


def test_rules_that_do_not_compile_are_rejected(origin):
    work, repo, installed = origin
    gitsync.run_sync()
    (work / "rules" / "bad.yar").write_text("rule broken { condition: nonsense_identifier }\n")
    commit(repo, work, "bad rule")
    r = gitsync.run_sync()
    assert r["ok"] is False and "compile" in r["message"].lower()
    assert len(installed) == 1, "the old rules keep running"


def test_manifest_hash_mismatch_is_rejected(origin):
    work, repo, installed = origin
    (work / "manifest.json").write_text(json.dumps({"rules/demo.yar": hashlib.sha256(b"something else").hexdigest()}))
    commit(repo, work, "tampered")
    r = gitsync.run_sync()
    assert r["ok"] is False and not installed
