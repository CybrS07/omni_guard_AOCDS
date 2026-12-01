//! What is normal on THIS PC (the "heuristic baseline" of the synopsis).
//! Every registry change found by the full registry check is counted per value and the counts are kept in
//! <data_dir>/registry_baseline.json, so they survive restarts. A value that keeps changing here (a service refreshing its
//! status, a driver updating a counter) becomes "normal for this PC" and is only listed. A value that has never changed
//! before, or has changed only a few times, is new behaviour and still alerts. Startup keys are never learned: they always alert.
use std::collections::HashMap;
use std::path::PathBuf;

/// Changes of one value after which it counts as normal for this PC.
pub const NORMAL_AFTER: u32 = 5;
/// Never keep more entries than this (the file stays small).
const MAX_ENTRIES: usize = 20_000;

#[derive(Default)]
pub struct Baseline {
    counts: HashMap<String, u32>,
    file: Option<PathBuf>,
    dirty: bool,
}

impl Baseline {
    pub fn load(data_dir: &str) -> Baseline {
        let file = PathBuf::from(data_dir).join("registry_baseline.json");
        let counts = std::fs::read_to_string(&file).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default();
        Baseline { counts, file: Some(file), dirty: false }
    }

    /// Count one more change of this value; returns how many times it changed before (0 = first time on this PC).
    pub fn seen(&mut self, key: &str, value: &str) -> u32 {
        if self.counts.len() >= MAX_ENTRIES && !self.counts.contains_key(&id(key, value)) {
            return 0; // table full: treat as new, do not learn more
        }
        let n = self.counts.entry(id(key, value)).or_insert(0);
        let before = *n;
        *n = n.saturating_add(1);
        self.dirty = true;
        before
    }

    pub fn is_normal(before: u32) -> bool {
        before >= NORMAL_AFTER
    }

    pub fn save(&mut self) {
        if let (true, Some(f)) = (self.dirty, &self.file) {
            if let Ok(t) = serde_json::to_string(&self.counts) {
                let _ = std::fs::write(f, t);
            }
            self.dirty = false;
        }
    }
}

fn id(key: &str, value: &str) -> String {
    format!("{}|{}", key.to_lowercase(), value.to_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_value_that_keeps_changing_becomes_normal() {
        let mut b = Baseline::default();
        let k = "HKLM\\SOFTWARE\\Vendor\\Agent";
        assert_eq!(b.seen(k, "LastSeen"), 0, "first time is new");
        for _ in 0..4 {
            b.seen(k, "LastSeen");
        }
        assert!(Baseline::is_normal(b.seen(k, "lastseen")), "case does not matter");
        assert!(!Baseline::is_normal(b.seen(k, "OtherValue")), "another value is still new");
    }

    #[test]
    fn the_baseline_survives_a_restart() {
        let dir = std::env::temp_dir().join(format!("regbase-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut b = Baseline::load(dir.to_str().unwrap());
        for _ in 0..6 {
            b.seen("HKLM\\X", "v");
        }
        b.save();
        let mut again = Baseline::load(dir.to_str().unwrap());
        assert!(Baseline::is_normal(again.seen("HKLM\\X", "v")));
        let _ = std::fs::remove_dir_all(dir);
    }
}
