"""The three .h5 agents: untrained = idle, trained = active, features are stable, the traffic watcher gives honest advice, feedback is kept."""
from types import SimpleNamespace as N

import numpy as np
import pytest

import deepnets
import flowwatch
import make_init_weights


@pytest.fixture()
def models(tmp_path, monkeypatch):
    """A private models folder with fresh UNTRAINED files."""
    make_init_weights.main(tmp_path)
    monkeypatch.setattr(deepnets.ai_common, "SYNCED_DIR", tmp_path / "synced")
    monkeypatch.setattr(deepnets.ai_common, "BUNDLED_DIR", tmp_path)
    monkeypatch.setattr(deepnets, "DATA", tmp_path / "data")
    deepnets.reload()
    yield tmp_path
    deepnets.reload()


def test_every_network_has_more_than_10000_parameters():
    assert all(deepnets.param_count(n) > 10_000 for n in deepnets.SPECS)


def test_untrained_agents_stay_idle(models):
    st = deepnets.status()
    assert all(not v["trained"] and v["loaded"] and v["state"].startswith("idle") for v in st.values())
    assert deepnets.reg_verdicts([{"key": "HKCU\\Run", "value": "x", "data": "powershell -enc AAAA"}]) is None
    assert deepnets.header_verdict(b"\x89PNG" + b"a" * 5000) is None
    assert deepnets.flow_verdict({"in_bytes_s": 1e9}) is None


def test_a_trained_file_makes_the_agent_active(models):
    spec = deepnets.SPECS["reg_net"]
    layers = make_init_weights.init_layers("reg_net", 1)
    deepnets.save(models / "synced" / spec["file"], "reg_net", layers, np.zeros(spec["in"], np.float32), np.ones(spec["in"], np.float32), True, {"test": {"accuracy": 0.9}})
    deepnets.reload()
    assert deepnets.status()["reg_net"]["trained"] and deepnets.status()["reg_net"]["source"] == "trained on this PC"
    res = deepnets.reg_verdicts([{"key": "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", "value": "a", "data": "calc.exe"}])
    assert res and res[0]["label"] in ("benign", "malicious") and 0 <= res[0]["prob"] <= 1


def test_features_are_stable_and_have_the_right_size():
    a = deepnets.reg_features("HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", "x", "powershell -w hidden -enc " + "A" * 60)
    assert a.shape == (deepnets.SPECS["reg_net"]["in"],) and np.array_equal(a, deepnets.reg_features("HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", "x", "powershell -w hidden -enc " + "A" * 60))
    assert a[deepnets.REG_BUCKETS] == 1.0 and a[deepnets.REG_BUCKETS + 4] == 1.0 and a[deepnets.REG_BUCKETS + 5] == 1.0  # autorun key, built-in tool, encoded command
    clean = b"\x89PNG\r\n\x1a\n" + bytes(range(256)) * 20 + b"IEND\xaeB`\x82"
    hidden = clean + b"\npowershell -nop -w hidden -enc SQBFAFgA"
    hc, hh = deepnets.header_features(clean), deepnets.header_features(hidden)
    assert hc.shape == (deepnets.SPECS["header_net"]["in"],) and hh[-5] > hc[-5]  # script words are counted


def test_surge_needs_two_readings_and_advice_is_honest():
    seq, t, r = [], 1000.0, [0, 0, 0, 0]
    io = lambda br, bs, pr, ps: N(bytes_recv=br, bytes_sent=bs, packets_recv=pr, packets_sent=ps, errin=0, errout=0, dropin=0, dropout=0)
    flowwatch.psutil = N(net_io_counters=lambda: seq[-1])
    flowwatch._state.update(t=0.0, io=None, base={"in_pkts": None, "in_bytes": None, "out_bytes": None}, hits=flowwatch.Counter(), last=None)
    few = [{"remote": f"93.184.216.{i % 3}:{4000 + i}", "local": "10.0.0.2:80", "state": "ESTABLISHED", "new": True} for i in range(60)]
    many = [{"remote": f"{20 + i % 100}.{i % 250}.{i % 200}.7:{4000 + i}", "local": "10.0.0.2:80", "state": "ESTABLISHED", "new": True} for i in range(300)]
    for _ in range(12):  # quiet: builds the baseline
        r = [r[0] + 1e5, r[1] + 2.5e4, r[2] + 300, r[3] + 200]
        seq.append(io(*r))
        out = flowwatch.analyze(few[:3], t)
        t += 5
    assert out["verdict"] == "ok"
    r = [r[0] + 1.5e8, r[1] + 1e5, r[2] + 45000, r[3] + 100]  # first spike reading: not enough on its own
    seq.append(io(*r))
    assert flowwatch.analyze(few, t)["verdict"] == "ok"
    t += 5
    r = [r[0] + 1.5e8, r[1] + 1e5, r[2] + 45000, r[3] + 100]
    seq.append(io(*r))
    out = flowwatch.analyze(few, t)  # second spike: a few public sources, blocking is proposed
    assert out["verdict"] == "surge" and out["actions"] and all(a["kind"] == "block_ip" for a in out["actions"])
    t += 5
    r = [r[0] + 1.5e8, r[1] + 1e5, r[2] + 45000, r[3] + 100]
    seq.append(io(*r))
    out = flowwatch.analyze(many, t)  # many sources: no useless blocking, the advice says to filter upstream
    assert out["verdict"] == "surge" and not out["actions"] and any("provider" in a for a in out["advice"])


def test_feedback_is_kept_and_read_back(models):
    n = deepnets.feedback_add("reg_net", deepnets.reg_features("HKCU\\Run", "a", "calc.exe"), 0)
    deepnets.feedback_add("reg_net", deepnets.reg_features("HKCU\\Run", "b", "powershell -enc AAAA"), 1)
    X, y = deepnets.feedback_load("reg_net")
    assert n == 1 and X.shape == (2, deepnets.SPECS["reg_net"]["in"]) and y.tolist() == [0, 1]
