//! Duplicate files (the Storage page): the search, the request that sends chosen copies to the
//! Recycle Bin (`storage.recycle_duplicates` of vigil-actions, which checks every file again).
//!
//! The page only names copies; the plan accepts a path only when the last search found it, keeps
//! at least one copy of every group, and hands the action the group's size and SHA-256.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::Ordering;

use serde_json::json;
use vigil_i18n::tr;
use vigil_maint::storage::{self, DupGroup, DupOptions, DupScan};

use crate::planner::{SpecExt, spec};
use crate::requests::{Plan, size_text};
use crate::state::AppState;
use vigil_sys::size::thousands;

/// The most copies one request may name.
pub const MAX_PATHS: usize = 1_000;
const MIB: u64 = 1 << 20;

/// Where a search starts when the page has not chosen a folder: the user's profile.
pub fn default_folder() -> String {
    vigil_sys::paths::profile()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// This user's own Vigil folder (`AppData\Local\Vigil`), from Windows, not the environment.
fn local_vigil() -> Option<PathBuf> {
    vigil_sys::paths::local_app_data().map(|local| local.join("Vigil"))
}

/// Folders a search never enters: Vigil's own data folders.
fn own_folders(st: &AppState) -> Vec<PathBuf> {
    let mut out = vec![st.root.clone()];
    out.extend(local_vigil());
    out
}

/// Searches `root` for duplicates of at least `min_mb` MB (the groups are remembered: a request is
/// checked against them).
pub fn find(st: &AppState, root: &str, min_mb: u64, progress: &(dyn Fn(&str) + Sync)) -> Result<DupScan, String> {
    let path = PathBuf::from(root.trim());
    if !path.is_absolute() || !path.is_dir() {
        return Err(tr!("Choose a folder that exists."));
    }
    if storage::in_system_folder(&path) {
        return Err(tr!(
            "Windows' folder, the program folders and ProgramData are not searched: removing a copy there can break Windows or a program."
        ));
    }
    let cancel = st.dupes_cancel.clone();
    cancel.store(false, Ordering::Relaxed);
    let options = DupOptions {
        // 0 MB compares every file; the minimum stays at one byte (empty files are all alike).
        min_size: (min_mb.min(100_000) * MIB).max(1),
        skip: own_folders(st),
        ..Default::default()
    };
    let scan = storage::find_duplicates(&path, &options, progress, &*cancel).map_err(|e| e.to_string())?;
    st.lock().duplicates = scan.groups.clone();
    Ok(scan)
}

pub fn cancel(st: &AppState) {
    st.dupes_cancel.store(true, Ordering::Relaxed);
}

fn base_name(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

/// Rebuilds "send these copies to the Recycle Bin" from the last search: every path must be a
/// copy it found, and every group keeps at least one copy.
pub fn plan(paths: &[String], groups: &[DupGroup]) -> Result<Plan, String> {
    if paths.is_empty() || paths.len() > MAX_PATHS {
        return Err(tr!("Choose the copies to remove."));
    }
    let mut chosen: BTreeMap<usize, Vec<String>> = BTreeMap::new();
    for path in paths {
        let (index, file) = groups
            .iter()
            .enumerate()
            .find_map(|(i, g)| {
                g.files
                    .iter()
                    .find(|f| f.path.eq_ignore_ascii_case(path))
                    .map(|f| (i, f))
            })
            .ok_or(tr!("Only copies found by the last search can be removed from here."))?;
        let list = chosen.entry(index).or_default();
        if !list.iter().any(|p| p.eq_ignore_ascii_case(&file.path)) {
            list.push(file.path.clone());
        }
    }
    let mut params = Vec::new();
    let (mut count, mut total) = (0u64, 0u64);
    for (index, remove) in &chosen {
        let group = &groups[*index];
        let keep: Vec<String> = group
            .files
            .iter()
            .filter(|f| !remove.iter().any(|r| r.eq_ignore_ascii_case(&f.path)))
            .map(|f| f.path.clone())
            .collect();
        if keep.is_empty() {
            return Err(tr!(
                "Keep at least one copy of {0}: every copy of it was chosen.",
                base_name(&group.files[0].path)
            ));
        }
        count += remove.len() as u64;
        total += group.size * remove.len() as u64;
        params.push(json!({
            "size": group.size,
            "sha256": group.sha256,
            "keep": keep,
            "remove": remove,
        }));
    }
    let target = if count == 1 {
        let one = chosen
            .values()
            .next()
            .and_then(|l| l.first())
            .cloned()
            .unwrap_or_default();
        format!("{one} ({})", size_text(total))
    } else {
        tr!("{0} copies ({1})", thousands(count), size_text(total))
    };
    let spec = spec(
        "storage.recycle_duplicates",
        tr!("Send duplicate copies to the Recycle Bin"),
        target,
        tr!(
            "Each copy is read again and moved only if it is still identical to a copy that stays. The copies go to the Recycle Bin: the space is freed when the bin is emptied, and until then you can restore them from it."
        ),
    )
    .params(json!({"groups": params}))
    .group("remove")
    .destructive()
    .irreversible()
    .no_admin()
    .warning(&tr!(
        "Some programs expect their own copy of a file in their own folder (game data, projects, libraries): remove copies there only if you know the program does not need them."
    ));
    Ok(Plan::Run { spec, item: None })
}

#[cfg(test)]
mod tests {
    use vigil_maint::storage::DupFile;

    use super::*;

    fn group_of(paths: &[&str], size: u64, sha: &str) -> DupGroup {
        DupGroup {
            size,
            sha256: sha.into(),
            files: paths
                .iter()
                .map(|p| DupFile {
                    path: (*p).into(),
                    modified_ms: 0,
                    created_ms: 0,
                })
                .collect(),
            wasted: size * (paths.len() as u64 - 1),
        }
    }

    #[test]
    fn the_plan_takes_only_found_copies_and_keeps_one_of_each() {
        let sha = "a".repeat(64);
        let groups = [group_of(&[r"C:\Users\jdoe\a.bin", r"C:\Users\jdoe\b.bin"], 2048, &sha)];
        let Plan::Run { spec, .. } = plan(&[r"c:\users\jdoe\B.BIN".into()], &groups).unwrap() else {
            panic!("a run plan")
        };
        assert_eq!(spec.op, "storage.recycle_duplicates");
        assert!(spec.destructive && !spec.reversible && !spec.admin);
        let group = &spec.params["groups"][0];
        assert_eq!(group["keep"], json!([r"C:\Users\jdoe\a.bin"]));
        assert_eq!(
            group["remove"],
            json!([r"C:\Users\jdoe\b.bin"]),
            "the path the search found"
        );
        assert_eq!(group["sha256"], json!(sha));

        let every = [r"C:\Users\jdoe\a.bin".to_string(), r"C:\Users\jdoe\b.bin".to_string()];
        assert!(plan(&every, &groups).is_err(), "the last copy is never removed");
        assert!(plan(&[r"C:\Users\jdoe\other.bin".into()], &groups).is_err());
        assert!(plan(&[], &groups).is_err());
    }
}
