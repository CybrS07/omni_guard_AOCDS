"""Traffic-window watcher: sudden surge of INCOMING traffic (DoS), scans, and silent upload (exfiltration), with advice on what to do.

Two layers, so it is useful from day one:
    1. READABLE RULES (always on): compare the current rate with this PC's own recent baseline. A surge needs to be both far above the baseline
       and above a floor, and to last for two readings in a row, so a big download or a Windows update does not raise it.
    2. flow_net (the trained network): when you have trained it (train_deep.py flow) it classifies the same window as normal / dos_surge / scan /
       exfiltration and its answer is shown next to the rules. Untrained, it stays idle and says so.

The window comes from the connection table the agent already sends plus the operating system's interface counters (psutil).
What a host can really do about a DoS is limited and the advice says so honestly.
"""
from __future__ import annotations

import ipaddress
import json
import time
from collections import Counter

import ai_common
import deepnets

try:
    import psutil  # interface counters
except Exception:  # pragma: no cover
    psutil = None

FLOOR_IN_PKTS = 3000.0  # incoming packets per second below which a surge is never called (a home PC is far below)
FLOOR_IN_BYTES = 15e6  # incoming bytes per second below which a surge is never called
FLOOR_OUT_BYTES = 4e6  # outgoing bytes per second below which exfiltration is never suspected
SURGE_FACTOR = 8.0  # how many times the baseline counts as a surge
HALF_OPEN_FLOOD = 150  # half-open connections (SYN_RECV) that mean a SYN flood
SCAN_PEERS = 60  # distinct remote addresses touching distinct local ports at once

BASE_FILE = ai_common.DATA / "flow_baseline.json"  # what is normal on THIS PC, kept between runs
_quiet = {"n": 0}


def _link_bytes_per_s() -> float:
    """Speed of the fastest network card that is up (bytes per second); 12.5 MB/s (100 Mbit) when unknown."""
    try:
        sp = [s.speed for s in psutil.net_if_stats().values() if s.isup and s.speed > 0]
        return max(sp) * 125000.0 if sp else 12.5e6
    except Exception:
        return 12.5e6


def tune_to_pc() -> dict:
    """Scale the 'never call it below this' floors to this PC's network card, so a gigabit PC and a Wi-Fi laptop both get sensible lines."""
    global FLOOR_IN_BYTES, FLOOR_OUT_BYTES, FLOOR_IN_PKTS
    link = _link_bytes_per_s()
    FLOOR_IN_BYTES = min(60e6, max(3e6, link * 0.12))
    FLOOR_OUT_BYTES = min(30e6, max(1e6, link * 0.03))
    FLOOR_IN_PKTS = min(20000.0, max(1000.0, FLOOR_IN_BYTES / 1000.0 * 0.2))
    return {"link_mbit": round(link / 125000.0), "floor_in_mb_s": round(FLOOR_IN_BYTES / 1e6, 1), "floor_out_mb_s": round(FLOOR_OUT_BYTES / 1e6, 1), "floor_in_pkts_s": round(FLOOR_IN_PKTS)}


def _load_base() -> dict:
    try:
        b = json.loads(BASE_FILE.read_text(encoding="utf-8"))
        return {k: float(b[k]) if b.get(k) is not None else None for k in ("in_pkts", "in_bytes", "out_bytes")}
    except Exception:
        return {"in_pkts": None, "in_bytes": None, "out_bytes": None}


def _save_base(b: dict) -> None:
    try:
        BASE_FILE.parent.mkdir(parents=True, exist_ok=True)
        BASE_FILE.write_text(json.dumps(b), encoding="utf-8")
    except OSError:
        pass


_state = {"t": 0.0, "io": None, "base": _load_base(), "hits": Counter(), "last": None, "seen": {}}


def _public(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
        return not (a.is_private or a.is_loopback or a.is_link_local or a.is_multicast or a.is_unspecified or a.is_reserved)
    except ValueError:
        return False


def _split(addr: str) -> tuple[str, str]:
    """'1.2.3.4:80' or '[::1]:80' -> (ip, port)"""
    if addr.startswith("["):
        ip, _, port = addr[1:].partition("]:")
        return ip, port
    ip, _, port = addr.rpartition(":")
    return ip, port


tune_to_pc()


def window(conns: list[dict], now: float | None = None) -> dict | None:
    """Numbers describing the traffic since the last call. None on the very first call (no baseline yet) or without psutil."""
    now = now or time.time()
    if psutil is None:
        return None
    io = psutil.net_io_counters()
    prev, t0 = _state["io"], _state["t"]
    _state["io"], _state["t"] = io, now
    if prev is None or now - t0 < 1.0:
        return None
    dt = now - t0
    remotes = Counter()
    ports = set()
    half = 0
    new = 0
    for c in conns:
        ip, port = _split(c.get("remote", ""))
        if ip and ip not in ("0.0.0.0", "*", "::"):
            remotes[ip] += 1
        lip, lport = _split(c.get("local", ""))
        if lport:
            ports.add(lport)
        if c.get("state", "").upper() in ("SYN_RECV", "SYN_RECEIVED", "SYN_SENT"):
            half += 1
        if c.get("new"):
            new += 1
    n = max(1, len(conns))
    pk_in, pk_out = io.packets_recv - prev.packets_recv, io.packets_sent - prev.packets_sent
    bad = (io.errin - prev.errin) + (io.errout - prev.errout) + (io.dropin - prev.dropin) + (io.dropout - prev.dropout)
    return {"seconds": round(dt, 1), "in_bytes_s": max(0, io.bytes_recv - prev.bytes_recv) / dt, "out_bytes_s": max(0, io.bytes_sent - prev.bytes_sent) / dt,
            "in_pkts_s": max(0, pk_in) / dt, "out_pkts_s": max(0, pk_out) / dt, "conns": len(conns), "half_open": half, "remote_ips": len(remotes), "ports": len(ports),
            "top_share": (remotes.most_common(1)[0][1] / n) if remotes else 0.0, "new_ratio": new / n, "drop_ratio": bad / max(1, pk_in + pk_out),
            "_top": remotes.most_common(8)}


def _ewma(old, new, a=0.08):
    return new if old is None else (1 - a) * old + a * new


def analyze(conns: list[dict], now: float | None = None) -> dict:
    """-> {"verdict": ok|surge|scan|exfiltration, "reading", "rules", "model", "advice": [...], "actions": [...]}"""
    out = {"verdict": "ok", "reading": None, "rules": {"fired": []}, "model": {"state": deepnets.status()["flow_net"]["state"], "result": None}, "advice": [], "actions": []}
    w = window(conns, now)
    if w is None:
        out["rules"]["note"] = "collecting a baseline"
        return out
    top = w.pop("_top")
    out["reading"] = {k: round(v, 1) if isinstance(v, float) else v for k, v in w.items()}
    b = _state["base"]
    fired = []
    # --- readable rules, each compared with the PC's own baseline (the baseline follows slowly, and a surge is not folded into it at once)
    if b["in_pkts"] is not None:
        if w["in_pkts_s"] > FLOOR_IN_PKTS and w["in_pkts_s"] > SURGE_FACTOR * max(b["in_pkts"], 50):
            fired.append(("surge", f"Incoming packets jumped to {w['in_pkts_s']:.0f}/s (normal here: about {b['in_pkts']:.0f}/s)."))
        if w["in_bytes_s"] > FLOOR_IN_BYTES and w["in_bytes_s"] > SURGE_FACTOR * max(b["in_bytes"], 1e5) and w["out_bytes_s"] < w["in_bytes_s"] * 0.3 and w["remote_ips"] >= 3:
            fired.append(("surge", f"Incoming data jumped to {w['in_bytes_s'] / 1e6:.1f} MB/s from {w['remote_ips']} addresses (normal here: about {b['in_bytes'] / 1e6:.2f} MB/s)."))
        if w["out_bytes_s"] > FLOOR_OUT_BYTES and w["out_bytes_s"] > SURGE_FACTOR * max(b["out_bytes"], 1e5) and w["out_bytes_s"] > 3 * w["in_bytes_s"]:
            fired.append(("exfiltration", f"This PC is sending {w['out_bytes_s'] / 1e6:.1f} MB/s and receiving little (normal here: about {b['out_bytes'] / 1e6:.2f} MB/s)."))
    if w["half_open"] >= HALF_OPEN_FLOOD:
        fired.append(("surge", f"{w['half_open']} half-open connections: this looks like a SYN flood."))
    if w["remote_ips"] >= SCAN_PEERS and w["new_ratio"] > 0.6 and w["in_bytes_s"] < 2e6:
        fired.append(("scan", f"{w['remote_ips']} different addresses are touching this PC at once, almost all of them new."))
    out["rules"]["fired"] = [f[1] for f in fired]
    kinds = {f[0] for f in fired}
    for k in ("surge", "scan", "exfiltration"):  # a rule must fire twice in a row before it counts
        _state["hits"][k] = _state["hits"][k] + 1 if k in kinds else 0
    if not fired:  # only quiet readings update the baseline
        b["in_pkts"], b["in_bytes"], b["out_bytes"] = _ewma(b["in_pkts"], w["in_pkts_s"]), _ewma(b["in_bytes"], w["in_bytes_s"]), _ewma(b["out_bytes"], w["out_bytes_s"])
        _quiet["n"] += 1
        if _quiet["n"] % 30 == 0:
            _save_base(b)  # the PC's own normal survives a restart
    elif b["in_pkts"] is None:
        b["in_pkts"], b["in_bytes"], b["out_bytes"] = w["in_pkts_s"], w["in_bytes_s"], w["out_bytes_s"]
    if b["in_pkts"] is None:
        b["in_pkts"], b["in_bytes"], b["out_bytes"] = w["in_pkts_s"], w["in_bytes_s"], w["out_bytes_s"]
    # --- the trained network, when there is one
    m = deepnets.flow_verdict(w)
    out["model"]["result"] = m
    model_kind = {"dos_surge": "surge", "scan": "scan", "exfiltration": "exfiltration"}.get(m["label"]) if m else None
    verdict = next((k for k in ("surge", "exfiltration", "scan") if _state["hits"][k] >= 2), None)
    if model_kind and (verdict is None) and m["prob"] >= 0.85 and _state["hits"][model_kind] >= 1:  # the network may back a rule that fired once, but never raises an alarm alone
        verdict = model_kind
    if verdict:
        out["verdict"] = verdict
        out["advice"], out["actions"] = _advice(verdict, w, top)
    _state["last"] = out
    return out


def _advice(verdict: str, w: dict, top: list[tuple[str, int]]) -> tuple[list[str], list[dict]]:
    """What to do, honestly. Blocking addresses helps against a few sources, not against a distributed flood."""
    actions, advice = [], []
    pub = [(ip, n) for ip, n in top if _public(ip)]
    if verdict == "surge":
        many = w["remote_ips"] >= 25
        if pub and not many:  # a few sources: blocking them works
            for ip, n in pub[:5]:
                actions.append({"kind": "block_ip", "ip": ip, "reason": f"Traffic surge: {n} connections from this address"})
            advice.append(f"The surge comes from few addresses. Block them in the firewall ({', '.join(ip for ip, _ in pub[:5])}). The response engine proposes this for you.")
        elif not many:  # few sources but none public: the flood starts inside your own network
            advice.append("The busy addresses are on your own network (private). Find the device that floods (router admin page > connected devices) and unplug or reset it; blocking will not help.")
        else:  # a flood from many addresses: the host cannot stop it
            advice.append(f"The surge comes from {w['remote_ips']} addresses. Blocking one by one will not help: a flood like this has to be filtered before it reaches you.")
            advice.append("Ask your internet provider or router/CDN to filter it; as quick relief unplug the cable or switch Wi-Fi off until it stops, or disable port forwarding on the router. On the Firewall page you can also Stop a port that is being flooded.")
        if w["half_open"] >= HALF_OPEN_FLOOD:
            advice.append("Half-open connections pile up (SYN flood): enable SYN-attack protection on the router, and stop ports that are not needed (Firewall page).")
        advice.append("Check that no program of yours is the target: Port watch shows which program owns the busy connections.")
    elif verdict == "scan":
        for ip, n in pub[:3]:
            actions.append({"kind": "block_ip", "ip": ip, "reason": f"Scanning this PC ({n} connections)"})
        advice.append("Someone is probing many ports. Stop ports you do not use (Firewall page) and block the scanning addresses if they are few.")
    elif verdict == "exfiltration":
        advice.append("This PC is uploading a lot of data. Open Port watch: it names the program if one stayed connected during the upload.")
        advice.append("If you did not start an upload or backup, unplug the cable or switch Wi-Fi off, then check the Downloads and Registry pages for a new program.")
    return advice, actions[:5]


def last() -> dict | None:
    return _state["last"]
