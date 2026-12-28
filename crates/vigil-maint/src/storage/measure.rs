//! What a clean would remove right now: the files of each target, never entering a link.

use std::path::{Path, PathBuf};
use vigil_i18n::tr;

use windows::Win32::UI::Shell::{SHQUERYRBINFO, SHQueryRecycleBinW};
use windows::core::PCWSTR;

use super::targets::{CleanupTarget, TargetKind, has_link};
use super::{Cancel, now_seconds};
use crate::walk::listings;
use crate::win::{ATTR_DIRECTORY, ATTR_NOT_LOCAL, ATTR_REPARSE_POINT, Entry, StatError, lstat};

/// `fnmatch` for the simple patterns used here: `*` and `?`, case already folded.
pub(super) fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti, mut star, mut mark) = (0usize, 0usize, None::<usize>, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ti;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Eligible files under one cleanup root, never entering a link.
pub struct Walk<'a> {
    root: &'a Path,
    patterns: Vec<String>,
    min_age: f64,
    now: f64,
    cancel: &'a dyn Cancel,
    /// (depth, path, old enough to remove once empty).
    pub dirs: Vec<(usize, PathBuf, bool)>,
    denied: usize,
    pub cancelled: bool,
}

impl<'a> Walk<'a> {
    pub fn new(root: &'a Path, target: &CleanupTarget, now: f64, cancel: &'a dyn Cancel) -> Self {
        Self {
            root,
            patterns: target.patterns.iter().map(|p| p.to_lowercase()).collect(),
            min_age: f64::from(target.min_age_hours) * 3600.0,
            now,
            cancel,
            dirs: Vec::new(),
            denied: 0,
            cancelled: false,
        }
    }

    /// A file copied or extracted keeps its old modification time but gets a new creation time;
    /// an installer that has just unpacked it may still need it.
    fn old(now: f64, min_age: f64, entry: &Entry) -> bool {
        now - entry.modified.max(entry.created) >= min_age
    }

    fn eligible(patterns: &[String], now: f64, min_age: f64, name: &str, entry: &Entry) -> bool {
        if entry.attributes & (ATTR_DIRECTORY | ATTR_REPARSE_POINT | ATTR_NOT_LOCAL) != 0 {
            return false;
        }
        let lower = name.to_lowercase();
        if !patterns.is_empty() && !patterns.iter().any(|p| glob_match(p, &lower)) {
            return false;
        }
        Self::old(now, min_age, entry)
    }

    /// Calls `found(path, size)` for every eligible file; `found` returns false to stop.
    pub fn files(&mut self, found: &mut dyn FnMut(&Path, u64) -> bool) {
        let root = match lstat(self.root) {
            Ok(entry) => entry,
            Err(StatError::Denied) => {
                self.denied += 1;
                return;
            }
            Err(_) => return,
        };
        if root.is_reparse() {
            return;
        }
        let (now, min_age, cancel) = (self.now, self.min_age, self.cancel);
        let patterns = self.patterns.clone();
        if !root.is_dir() {
            // A single-file root such as MEMORY.DMP.
            let name = self
                .root
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            if Self::eligible(&patterns, now, min_age, &name, &root) {
                found(self.root, root.size);
            }
            return;
        }
        let mut seen = 0usize;
        let mut dirs = Vec::new();
        let mut denied = 0usize;
        let mut cancelled = false;
        listings(self.root, &|entry: &Entry| !entry.is_reparse(), &mut |listing| {
            if listing.error == Some(StatError::Denied) {
                denied += 1;
            }
            for entry in &listing.entries {
                seen += 1;
                if seen.is_multiple_of(64) && cancel.cancelled() {
                    cancelled = true;
                    return false;
                }
                if entry.is_reparse() {
                    continue;
                }
                if entry.is_dir() {
                    dirs.push((listing.depth + 1, entry.path.clone(), Self::old(now, min_age, entry)));
                } else if Self::eligible(&patterns, now, min_age, &entry.name_lossy(), entry)
                    && !found(&entry.path, entry.size)
                {
                    return false;
                }
            }
            true
        });
        self.dirs = dirs;
        self.denied += denied;
        self.cancelled = cancelled;
    }
}

/// Fills in `size` and `files` of each target: what a clean would remove right now.
pub fn measure(targets: &mut [CleanupTarget], progress: &dyn Fn(&str), cancel: &dyn Cancel) {
    measure_at(targets, now_seconds(), progress, cancel);
}

/// [`measure`] at a given time (tests move the clock).
pub fn measure_at(targets: &mut [CleanupTarget], now: f64, progress: &dyn Fn(&str), cancel: &dyn Cancel) {
    for target in targets.iter_mut() {
        if cancel.cancelled() {
            return;
        }
        progress(&tr!("Measuring {0}", target.label));
        if target.kind == TargetKind::RecycleBin {
            (target.size, target.files) = recycle_bin_size();
            continue;
        }
        let (mut size, mut count) = (0u64, 0u64);
        for root in target.roots.clone() {
            let root = PathBuf::from(root);
            if has_link(&root) {
                continue;
            }
            let mut walk = Walk::new(&root, target, now, cancel);
            walk.files(&mut |_path, file_size| {
                size += file_size;
                count += 1;
                true
            });
            if walk.cancelled {
                break;
            }
        }
        target.size = size;
        target.files = count;
    }
}

/// (bytes, items) in the Recycle Bins of every drive; (0, 0) if Windows cannot tell.
pub fn recycle_bin_size() -> (u64, u64) {
    let mut info = SHQUERYRBINFO {
        cbSize: size_of::<SHQUERYRBINFO>() as u32,
        ..Default::default()
    };
    // SAFETY: `info` is writable and its cbSize is set; a null root means every drive.
    match unsafe { SHQueryRecycleBinW(PCWSTR::null(), &mut info) } {
        Ok(()) => (info.i64Size.max(0) as u64, info.i64NumItems.max(0) as u64),
        Err(_) => (0, 0),
    }
}
