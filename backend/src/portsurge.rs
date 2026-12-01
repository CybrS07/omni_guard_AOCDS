//! Port surge watch: is a port of this PC suddenly getting far more new connections than it usually does?
//!
//! Every sweep of the connection table gives the new connections to each LISTENING port (including half-open ones, which is
//! what a flood looks like). A port keeps its own usual rate (new connections per 10 seconds, learned while it was calm).
//!
//!   A person can set a CUSTOM limit for a port (also after pressing Allow): then SURGE starts at that number, and DOS at twice that number.
//!   SURGE  >= 25 new connections in 10 s and >= 5 times its usual   -> alert, the person decides: Allow or Block sources
//!   DOS    >= 100 in 10 s and >= 8 times its usual, from 1 to 9 addresses     -> the public sources are blocked at once
//!   DDOS   the same from 10 or more addresses                                 -> the public sources are blocked at once
//!
//! Blocking uses the firewall and the same safety rails as the AI Shield (never loopback, this PC's own addresses, the allow-list);
//! each blocked address is a normal firewall rule the person can delete on the Firewall page. Private addresses are never blocked.

use crate::state::AppState;
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

const WINDOW: Duration = Duration::from_secs(10);
const SURGE_MIN: usize = 25;
const SURGE_X: f64 = 5.0;
const DOS_MIN: usize = 100;
const DOS_X: f64 = 8.0;
const DDOS_SOURCES: usize = 10;
const MAX_BLOCK: usize = 150; // addresses blocked per episode (each is a firewall rule)
const CALM_AFTER: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, PartialEq, Debug, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Normal,
    Surge,
    Dos,
    Ddos,
}

pub struct Obs<'a> {
    pub ip: &'a str,
    pub remote_port: u16,
    pub local_port: u16,
    pub process: &'a str,
    pub public: bool,
}

#[derive(Default)]
struct Port {
    process: String,
    known: HashMap<(String, u16), Instant>, // connections seen recently (a new key = a new connection)
    events: VecDeque<(Instant, String, bool)>, // (when, source address, public)
    base: f64,              // usual new connections per 10 s
    samples: u32,
    last_sample: Option<Instant>,
    level: Option<Level>,
    calm_since: Option<Instant>,
    since: String,
    peak: usize,
    allowed: bool,          // the person pressed Allow for this episode
    blocked: Vec<String>,   // addresses blocked for this port
}

static CUSTOM: Mutex<Option<HashMap<u16, usize>>> = Mutex::new(None); // limits the person set, saved in <data_dir>/portsurge.json
static FILE: OnceLock<std::path::PathBuf> = OnceLock::new();
static APP: OnceLock<Arc<AppState>> = OnceLock::new(); // the blocking thread needs the shared state

/// Remember the shared state (called once at start-up).
pub fn init(st: Arc<AppState>) {
    let f = std::path::Path::new(&st.cfg.data_dir).join("portsurge.json");
    let m: HashMap<u16, usize> = std::fs::read_to_string(&f).ok().and_then(|t| serde_json::from_str::<HashMap<String, usize>>(&t).ok()).map(|m| m.into_iter().filter_map(|(k, v)| k.parse().ok().map(|k| (k, v))).collect()).unwrap_or_default();
    *CUSTOM.lock().unwrap_or_else(|e| e.into_inner()) = Some(m);
    let _ = FILE.set(f);
    let _ = APP.set(st);
}

fn custom_of(port: u16) -> Option<usize> {
    CUSTOM.lock().unwrap_or_else(|e| e.into_inner()).as_ref().and_then(|m| m.get(&port).copied())
}

fn set_custom(port: u16, v: usize) {
    let mut g = CUSTOM.lock().unwrap_or_else(|e| e.into_inner());
    let m = g.get_or_insert_with(HashMap::new);
    if v == 0 { m.remove(&port); } else { m.insert(port, v); }
    if let Some(f) = FILE.get() {
        let out: HashMap<String, usize> = m.iter().map(|(k, v)| (k.to_string(), *v)).collect();
        let _ = std::fs::write(f, serde_json::to_string(&out).unwrap_or_default());
    }
}

static PORTS: Mutex<Option<HashMap<u16, Port>>> = Mutex::new(None);

/// Pure judgement from the number of new connections in the window, the distinct sources and the port's usual rate.
pub fn judge(count: usize, sources: usize, base: f64, custom: Option<usize>) -> Level {
    let usual = base.max(2.0);
    let dos_min = custom.map(|c| DOS_MIN.max(c * 2)).unwrap_or(DOS_MIN);
    if count >= dos_min && count as f64 >= DOS_X * usual {
        if sources >= DDOS_SOURCES { Level::Ddos } else { Level::Dos }
    } else if let Some(c) = custom {
        if count >= c { Level::Surge } else { Level::Normal }
    } else if count >= SURGE_MIN && count as f64 >= SURGE_X * usual {
        Level::Surge
    } else {
        Level::Normal
    }
}

/// Called by the collector with every connection (established or half-open) to a listening port.
pub fn observe(st: &AppState, rows: &[Obs]) {
    if !crate::settings::enabled("portwatch") {
        return;
    }
    let now = Instant::now();
    let mut act: Vec<(u16, Level, Vec<String>, usize, usize, f64)> = vec![];
    {
        let mut g = PORTS.lock().unwrap_or_else(|e| e.into_inner());
        let map = g.get_or_insert_with(HashMap::new);
        for r in rows {
            let p = map.entry(r.local_port).or_default();
            if p.process.is_empty() {
                p.process = r.process.to_string();
            }
            if p.known.insert((r.ip.to_string(), r.remote_port), now).is_none() {
                p.events.push_back((now, r.ip.to_string(), r.public));
            }
        }
        for (port, p) in map.iter_mut() {
            p.known.retain(|_, t| now.duration_since(*t) < Duration::from_secs(60));
            while p.events.front().map(|e| now.duration_since(e.0) > WINDOW).unwrap_or(false) {
                p.events.pop_front();
            }
            let count = p.events.len();
            let srcs: HashSet<&String> = p.events.iter().map(|e| &e.1).collect();
            let level = judge(count, srcs.len(), p.base, custom_of(*port));
            p.peak = p.peak.max(count);
            if level == Level::Normal {
                // learn the usual rate only while calm, once every window
                if p.last_sample.map(|t| now.duration_since(t) >= WINDOW).unwrap_or(true) {
                    p.base = if p.samples == 0 { count as f64 } else { 0.9 * p.base + 0.1 * count as f64 };
                    p.samples += 1;
                    p.last_sample = Some(now);
                }
                if p.level.is_some() {
                    let since = *p.calm_since.get_or_insert(now);
                    if now.duration_since(since) >= CALM_AFTER {
                        p.level = None; // the episode is over
                        p.allowed = false;
                        p.peak = 0;
                        p.calm_since = None;
                    }
                }
                continue;
            }
            p.calm_since = None;
            let worse = match (p.level, level) {
                (None, _) => true,
                (Some(Level::Surge), Level::Dos | Level::Ddos) => true,
                (Some(Level::Dos), Level::Ddos) => true,
                _ => false,
            };
            if worse {
                p.level = Some(level);
                p.since = crate::util::now_iso();
                let ips: Vec<String> = p.events.iter().filter(|e| e.2).map(|e| e.1.clone()).collect::<HashSet<_>>().into_iter().collect();
                act.push((*port, level, ips, count, srcs.len(), p.base));
            }
        }
    }
    for (port, level, ips, count, sources, base) in act {
        let usual = format!("usually about {:.0}", base.max(0.0));
        match level {
            Level::Surge => {
                let allowed = PORTS.lock().unwrap_or_else(|e| e.into_inner()).as_ref().and_then(|m| m.get(&port)).map(|p| p.allowed).unwrap_or(false);
                if !allowed {
                    st.log("network", "ALERT", format!("PORT_SURGE port={port} new_connections_10s={count} sources={sources}"));
                    st.alert("network", "medium", format!("Unusual activity on port {port}"), format!("{count} new connections in 10 seconds from {sources} address(es), {usual}.\nOpen Port watch: Allow it if you expect this, or Block the sources."), None, &format!("psurge:{port}"), 600);
                }
            }
            Level::Dos | Level::Ddos => {
                let name = if level == Level::Ddos { "DDoS" } else { "DoS" };
                st.log("network", "ALERT", format!("PORT_{} port={port} new_connections_10s={count} sources={sources}", name.to_uppercase()));
                st.alert("network", "high", format!("Possible {name} on port {port}: blocking {} source address(es)", ips.len().min(MAX_BLOCK)), format!("{count} new connections in 10 seconds from {sources} address(es), {usual}. Public sources are being blocked in the firewall; remove any rule you do not want on the Firewall page."), None, &format!("pdos:{port}"), 600);
                block_sources(port, ips);
            }
            Level::Normal => {}
        }
    }
}

/// Block the given public addresses (in a thread: each one is a firewall command). The safety rails of the AI Shield still apply.
fn block_sources(port: u16, ips: Vec<String>) {
    let Some(st) = APP.get().cloned() else { return };
    std::thread::Builder::new().name("portsurge-block".into()).spawn(move || {
        for ip in ips.into_iter().take(MAX_BLOCK) {
            let a = json!({ "kind": "block_ip", "ip": ip, "reason": format!("flood on port {port}") });
            if let Some(rec) = crate::aiguard::handle(&st, &a, "Port surge", true, "auto-block") {
                if rec.status == "done" || rec.status == "dry_run" {
                    if let Some(p) = PORTS.lock().unwrap_or_else(|e| e.into_inner()).as_mut().and_then(|m| m.get_mut(&port)) {
                        p.blocked.push(a["ip"].as_str().unwrap_or("").to_string());
                    }
                }
            }
        }
    }).ok();
}

/// The person's choice for a surge on one port: "allow" (stop alerting for this episode) or "block" (block the current sources).
pub fn decide(port: u16, action: &str, value: usize) -> Result<(), String> {
    if action == "custom" {
        set_custom(port, value);
        if let Some(p) = PORTS.lock().unwrap_or_else(|e| e.into_inner()).as_mut().and_then(|m| m.get_mut(&port)) {
            p.allowed = false; // the new limit decides from now on
            p.level = None;
        }
        return Ok(());
    }
    let ips: Vec<String> = {
        let mut g = PORTS.lock().unwrap_or_else(|e| e.into_inner());
        let p = g.as_mut().and_then(|m| m.get_mut(&port)).ok_or("this port has no surge to decide on")?;
        match action {
            "allow" => {
                p.allowed = true;
                return Ok(());
            }
            "block" => p.events.iter().filter(|e| e.2).map(|e| e.1.clone()).collect::<HashSet<_>>().into_iter().collect(),
            _ => return Err("unknown action".into()),
        }
    };
    if ips.is_empty() {
        return Err("no public source address to block right now".into());
    }
    block_sources(port, ips);
    Ok(())
}

/// For the Port watch page: every port that has been busy or is in a surge, plus how its usual rate looks.
pub fn view() -> Value {
    let g = PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let Some(map) = g.as_ref() else { return json!([]) };
    let mut v: Vec<Value> = map
        .iter()
        .filter(|(_, p)| p.level.is_some() || p.samples > 0)
        .map(|(port, p)| {
            let srcs: HashSet<&String> = p.events.iter().map(|e| &e.1).collect();
            let state = match (p.level, p.allowed, p.blocked.is_empty()) {
                (None, ..) => "normal",
                (Some(Level::Dos | Level::Ddos), ..) => "blocked",
                (Some(_), true, _) => "allowed",
                (Some(_), false, _) => "surge",
            };
            json!({
                "port": port, "process": p.process, "state": state, "level": p.level.map(|l| format!("{l:?}").to_lowercase()).unwrap_or_else(|| "normal".into()),
                "now_10s": p.events.len(), "usual_10s": (p.base * 10.0).round() / 10.0, "sources": srcs.len(), "peak": p.peak,
                "custom": custom_of(*port), "since": p.since, "blocked": p.blocked.len(), "blocked_ips": p.blocked.iter().take(20).collect::<Vec<_>>(),
            })
        })
        .collect();
    let rank = |s: &str| match s { "blocked" => 0, "surge" => 1, "allowed" => 2, _ => 3 };
    v.sort_by(|a, b| rank(a["state"].as_str().unwrap_or("")).cmp(&rank(b["state"].as_str().unwrap_or(""))).then(b["now_10s"].as_u64().cmp(&a["now_10s"].as_u64())));
    v.truncate(60);
    json!(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quiet_port_is_normal() {
        assert_eq!(judge(3, 2, 2.0, None), Level::Normal);
        assert_eq!(judge(24, 5, 1.0, None), Level::Normal, "below the minimum");
    }

    #[test]
    fn unusual_burst_is_a_surge() {
        assert_eq!(judge(40, 3, 2.0, None), Level::Surge);
        assert_eq!(judge(40, 3, 20.0, None), Level::Normal, "a busy port is allowed to be busy");
    }

    #[test]
    fn custom_limit_replaces_the_automatic_rule() {
        assert_eq!(judge(60, 3, 20.0, Some(50)), Level::Surge, "a busy port, but the person wants an alert from 50");
        assert_eq!(judge(40, 3, 2.0, Some(500)), Level::Normal, "the person allows up to 500");
        assert_eq!(judge(1200, 3, 2.0, Some(500)), Level::Dos, "twice the custom limit is still a flood");
    }

    #[test]
    fn flood_is_dos_or_ddos_by_source_count() {
        assert_eq!(judge(300, 2, 3.0, None), Level::Dos);
        assert_eq!(judge(300, 40, 3.0, None), Level::Ddos);
        assert_eq!(judge(100, 50, 20.0, None), Level::Surge, "100 is not 8x a usual of 20");
    }
}
