//! One risky file -> everything on this PC that starts it, and one button to remove all of it.
//!
//! Linked to a file (matched by its full path, case and slash style ignored; a ".held" isolated copy counts as the original):
//!   * registry entries: startup (Run) values, Windows services, App Paths, IFEO debuggers  (registry.rs)
//!   * scheduled tasks whose action runs the file                                          (schedules.rs)
//!   * running programs started from the file                                              (Windows process list)
//! Nothing is removed until the person presses "Remove all linked" on the Scan / Downloads page and picks the items.
//! Order: stop programs -> stop services -> delete tasks -> delete registry entries (one restore point taken first, so it can be undone).
//! Files under the Windows folder are never treated as a threat target here.

use crate::registry::{norm, Entry};
use crate::schedules::Task;
use crate::state::AppState;
use crate::util::{powershell, run};
use serde::Serialize;
use serde_json::{json, Value};

#[derive(Serialize, Clone, Debug, Default, PartialEq)]
pub struct Proc {
    pub pid: u32,
    pub name: String,
    pub path: String,
}

/// The file as Windows knows it: without the ".held" ending and in the normal comparison form.
pub fn real_path(p: &str) -> String {
    let n = norm(p);
    n.strip_suffix(".held").map(str::to_string).unwrap_or(n)
}

/// True when `text` (a command line, a target) starts or names the file.
pub fn mentions(file: &str, text: &str) -> bool {
    let f = real_path(file);
    !f.is_empty() && f.contains('\\') && norm(text).contains(&f)
}

/// Windows' own folders are never a target.
pub fn protected(file: &str) -> bool {
    let f = real_path(file);
    let win = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into()).to_lowercase().replace('/', "\\");
    f.is_empty() || f.starts_with(&format!("{win}\\")) || f.starts_with("c:\\windows\\")
}

pub fn linked_entries(file: &str, all: &[Entry]) -> Vec<Entry> {
    all.iter().filter(|e| e.kind != "software" && (mentions(file, &e.target) || mentions(file, &e.command))).cloned().collect()
}

pub fn linked_tasks(file: &str, all: &[Task]) -> Vec<Task> {
    all.iter().filter(|t| mentions(file, &t.target) || t.commands.iter().any(|c| mentions(file, c))).cloned().collect()
}

fn processes() -> Vec<Proc> {
    if !cfg!(windows) {
        return vec![];
    }
    let s = "Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath } | Select-Object ProcessId,Name,ExecutablePath | ConvertTo-Json -Compress";
    let Some(o) = powershell(s, &[], 30) else { return vec![] };
    let v: Value = serde_json::from_str(o.stdout.trim()).unwrap_or(Value::Null);
    let list = if v.is_array() { v.as_array().cloned().unwrap_or_default() } else if v.is_object() { vec![v] } else { vec![] };
    list.iter()
        .map(|p| Proc { pid: p["ProcessId"].as_u64().unwrap_or(0) as u32, name: p["Name"].as_str().unwrap_or("").into(), path: p["ExecutablePath"].as_str().unwrap_or("").into() })
        .collect()
}

pub fn linked_processes(file: &str, all: &[Proc]) -> Vec<Proc> {
    let own = std::process::id();
    all.iter().filter(|p| p.pid != 0 && p.pid != own && mentions(file, &p.path)).cloned().collect()
}

/// Everything linked to the file, for the Scan / Downloads page.
pub fn links(st: &AppState, file: &str) -> Value {
    if protected(file) {
        return json!({ "file": file, "protected": true, "entries": [], "tasks": [], "processes": [] });
    }
    let e = linked_entries(file, &st.registry.all_entries());
    let t = linked_tasks(file, &st.schedules.all());
    let p = linked_processes(file, &processes());
    json!({ "file": file, "protected": false, "entries": e, "tasks": t, "processes": p })
}

/// Remove the chosen items. Each id / name / pid must still be linked to the file (the page cannot ask for anything else).
pub fn remove(st: &AppState, file: &str, entry_ids: &[String], task_keys: &[String], pids: &[u32]) -> Value {
    if protected(file) {
        return json!({ "ok": false, "done": [], "failed": ["That file is inside the Windows folder; nothing is removed automatically."] });
    }
    let (mut done, mut failed) = (Vec::<String>::new(), Vec::<String>::new());
    let ents: Vec<Entry> = linked_entries(file, &st.registry.all_entries()).into_iter().filter(|e| entry_ids.contains(&e.id)).collect();
    let tasks: Vec<Task> = linked_tasks(file, &st.schedules.all()).into_iter().filter(|t| task_keys.contains(&format!("{}{}", t.path, t.name))).collect();
    let procs: Vec<Proc> = linked_processes(file, &processes()).into_iter().filter(|p| pids.contains(&p.pid)).collect();

    for p in &procs {
        match run("taskkill", &["/PID", &p.pid.to_string(), "/F", "/T"], 20) {
            Some(o) if o.ok => done.push(format!("Stopped program {} (PID {})", p.name, p.pid)),
            _ => failed.push(format!("Could not stop {} (PID {})", p.name, p.pid)),
        }
    }
    for e in ents.iter().filter(|e| e.kind == "service") {
        let _ = run("sc.exe", &["stop", &e.name], 20); // best effort: the key is removed below either way
        done.push(format!("Asked Windows to stop service {}", e.name));
    }
    for t in &tasks {
        let tn = format!("{}{}", if t.path.starts_with('\\') { "" } else { "\\" }, format!("{}{}", t.path, t.name));
        match run("schtasks", &["/Delete", "/TN", &tn, "/F"], 20) {
            Some(o) if o.ok => done.push(format!("Deleted scheduled task {}", t.name)),
            _ => failed.push(format!("Could not delete scheduled task {}", t.name)),
        }
    }
    for (id, r) in st.registry.remove_linked(&ents) {
        match r {
            Ok(m) => done.push(m),
            Err(e) => failed.push(format!("{id}: {e}")),
        }
    }
    st.log("access", "WARN", format!("THREAT_REMOVE_LINKED file={file} removed={} failed={} by the user", done.len(), failed.len()));
    st.registry.rescan.store(true, std::sync::atomic::Ordering::SeqCst);
    json!({ "ok": failed.is_empty(), "done": done, "failed": failed })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ent(kind: &str, target: &str, command: &str) -> Entry {
        Entry { id: format!("{kind}{target}"), kind: kind.into(), target: target.into(), command: command.into(), ..Default::default() }
    }

    #[test]
    fn held_copy_matches_the_original() {
        assert_eq!(real_path("C:\\Users\\a\\Downloads\\x.exe.held"), "c:\\users\\a\\downloads\\x.exe");
        assert!(mentions("C:\\Users\\a\\Downloads\\x.exe.held", "\"C:\\Users\\A\\Downloads\\X.exe\" /silent"));
    }

    #[test]
    fn only_linked_entries_are_returned() {
        let all = vec![
            ent("autorun", "C:\\Users\\a\\Downloads\\x.exe", ""),
            ent("service", "", "\"C:\\Users\\a\\Downloads\\x.exe\" -svc"),
            ent("autorun", "C:\\Program Files\\Good\\good.exe", ""),
            ent("software", "C:\\Users\\a\\Downloads\\x.exe", ""),
        ];
        let l = linked_entries("C:\\Users\\a\\Downloads\\x.exe.held", &all);
        assert_eq!(l.len(), 2);
    }

    #[test]
    fn a_bare_name_never_matches_everything() {
        assert!(!mentions("x.exe", "C:\\a\\x.exe"));
        assert!(!mentions("", "anything"));
    }

    #[test]
    fn windows_files_are_protected() {
        assert!(protected("C:\\Windows\\System32\\cmd.exe"));
        assert!(!protected("C:\\Users\\a\\Downloads\\x.exe"));
    }

    #[test]
    fn own_process_is_never_listed() {
        let me = std::process::id();
        let all = vec![Proc { pid: me, name: "me".into(), path: "C:\\a\\x.exe".into() }, Proc { pid: me + 1, name: "x".into(), path: "C:\\a\\x.exe".into() }];
        assert_eq!(linked_processes("C:\\a\\x.exe", &all).len(), 1);
    }
}
