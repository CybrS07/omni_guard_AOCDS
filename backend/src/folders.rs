//! Sorted folder list with binary search: "which folder (and so which program) owns this file?"
//! The folders are sorted once; a lookup then tries the file's own parent folders, longest first, each with a binary search,
//! so the cost is (folder depth x log of the list size) instead of one comparison per folder.

use crate::registry::norm;

pub struct FolderIndex {
    dirs: Vec<(String, String)>, // (normalised folder, owner), sorted by folder
}

impl FolderIndex {
    pub fn new(items: impl IntoIterator<Item = (String, String)>) -> Self {
        let mut dirs: Vec<(String, String)> = items.into_iter().map(|(d, o)| (norm(&d), o)).filter(|(d, _)| !d.is_empty()).collect();
        dirs.sort();
        dirs.dedup_by(|a, b| a.0 == b.0);
        FolderIndex { dirs }
    }

    fn find(&self, dir: &str) -> Option<&str> {
        self.dirs.binary_search_by(|(d, _)| d.as_str().cmp(dir)).ok().map(|i| self.dirs[i].1.as_str())
    }

    /// The owner of the deepest listed folder that contains `path` (or equals it).
    pub fn owner(&self, path: &str) -> Option<&str> {
        let p = norm(path);
        let mut end = p.len();
        loop {
            if let Some(o) = self.find(&p[..end]) {
                return Some(o);
            }
            end = p[..end].rfind('\\')?;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn idx() -> FolderIndex {
        FolderIndex::new([
            ("C:\\Program Files\\Zeta".to_string(), "Zeta".to_string()),
            ("C:\\Program Files\\Alpha".to_string(), "Alpha".to_string()),
            ("C:\\Program Files\\Alpha\\Plugins".to_string(), "Alpha plugins".to_string()),
        ])
    }

    #[test]
    fn deepest_folder_wins() {
        let i = idx();
        assert_eq!(i.owner("c:/program files/alpha/plugins/p.dll"), Some("Alpha plugins"));
        assert_eq!(i.owner("C:\\Program Files\\Alpha\\a.exe"), Some("Alpha"));
    }

    #[test]
    fn similar_names_do_not_match() {
        assert_eq!(idx().owner("C:\\Program Files\\AlphaBeta\\a.exe"), None);
        assert_eq!(idx().owner("D:\\x.exe"), None);
    }
}
