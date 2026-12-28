//! `storage.recycle_duplicates`: sends chosen copies of a file to the Recycle Bin.
//!
//! The request names, for every group, the copies that stay and the ones to remove, with the size and
//! SHA-256 the search measured. Every file is read again through one handle opened without following
//! a link, and the real path Windows resolves it to must be the path itself: a folder swapped for a
//! link (a junction to Program Files, say) changes it, and the copy is refused. It must not be
//! Windows', a program's, Vigil's or another account's. A copy moves only when it is still
//! byte-identical to a different file that stays (not another hard link of it). Nothing is deleted
//! permanently.

use std::path::{Path, PathBuf};

use serde_json::Value;
use vigil_i18n::tr;
use vigil_maint::storage;
use vigil_sys::size::{format_size, thousands};

use super::{unlinked, vigil_folders};
use crate::cmdline::{basename, in_dir, normpath};
use crate::engine::Outcome;
use crate::error::{ActionError, Result, fail};
use crate::params::Params;
use crate::store::Store;

/// Reads `path` again for the action: its real path must be `path` itself (no link in its
/// folders) and not Windows', a program's, Vigil's, a drive root or another account's.
fn verified(path: &str, store: &Store) -> Result<storage::CheckedFile> {
    let file = storage::check_file(Path::new(path))
        .map_err(|e| ActionError::new(tr!("{0} changed since the search or cannot be read: {1}", path, e)))?;
    let real = unlinked(path, &file.real_path)?;
    let real_path = Path::new(&real);
    if real.len() <= 3
        || storage::in_system_folder(real_path)
        || storage::in_other_profile(real_path)
        || vigil_folders(store).iter().any(|folder| in_dir(&real, folder))
    {
        return fail(tr!(
            "{0} belongs to Windows, a program, Vigil or another account and is not deleted from here",
            real
        ));
    }
    Ok(file)
}

/// Checks one path the action may touch: absolute, local, not Windows' or Vigil's.
fn checked(path: &str, store: &Store) -> Result<String> {
    let path = normpath(path);
    let file = Path::new(&path);
    if !file.is_absolute() || path.starts_with(r"\\") || file.parent().is_none() || path.len() <= 3 {
        return fail(tr!("not a full local path: {0}", path));
    }
    if storage::in_system_folder(file) || vigil_folders(store).iter().any(|folder| in_dir(&path, folder)) {
        return fail(tr!(
            "{0} belongs to Windows, a program or Vigil and is not deleted from here",
            path
        ));
    }
    Ok(path)
}

/// `storage.recycle_duplicates`: every group is checked first (a kept copy still identical, every
/// chosen copy still identical to it); only then are the copies moved to the Recycle Bin, all
/// together.
pub(super) fn op_recycle_duplicates(params: Params<'_>, store: &Store, _id: &str) -> Result<Outcome> {
    recycle_copies(params, store, &super::recycle_checked)
}

/// The action with its way to move the files (tests use a fake Recycle Bin).
pub(super) fn recycle_copies(
    params: Params<'_>,
    store: &Store,
    recycle: &dyn Fn(&[PathBuf]) -> Result<()>,
) -> Result<Outcome> {
    let mut moves: Vec<PathBuf> = Vec::new();
    let mut total = 0u64;
    for group in params.list("groups") {
        let size = group.get("size").and_then(Value::as_u64).unwrap_or(0);
        let texts = |key: &str| -> Vec<String> {
            let list = Params::new(group).list(key);
            list.into_iter().filter_map(Value::as_str).map(str::to_string).collect()
        };
        let sha = group
            .get("sha256")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_ascii_lowercase();
        let remove = texts("remove");
        let keep = texts("keep");
        if remove.is_empty() {
            continue;
        }
        if sha.len() != 64 || size == 0 {
            return fail(tr!("the copies to compare are not described"));
        }
        let keep: Vec<String> = keep.iter().map(|p| checked(p, store)).collect::<Result<_>>()?;
        let remove: Vec<String> = remove.iter().map(|p| checked(p, store)).collect::<Result<_>>()?;
        if remove.iter().any(|r| keep.iter().any(|k| k.eq_ignore_ascii_case(r))) {
            return fail(tr!("a copy cannot be both kept and removed"));
        }
        let same = |file: &storage::CheckedFile| file.size == size && file.sha256 == sha;
        // A copy that stays must still be there, identical, and reached without a link: otherwise
        // removing the others would lose the content.
        let kept: Vec<storage::CheckedFile> = keep
            .iter()
            .filter_map(|k| verified(k, store).ok())
            .filter(|file| same(file))
            .collect();
        if kept.is_empty() {
            return fail(tr!(
                "no identical copy of {0} remains; nothing was removed",
                basename(&remove[0])
            ));
        }
        for path in &remove {
            let file = verified(path, store)?;
            if !same(&file) {
                return fail(tr!(
                    "{0} changed since the search or cannot be read; nothing was removed",
                    path
                ));
            }
            // Another name of a kept file is the same file: removing it frees nothing, and the
            // content must stay in a different file.
            if kept.iter().all(|k| k.file_id == file.file_id) {
                return fail(tr!(
                    "{0} is the same file as the copy that stays (a hard link); nothing was removed",
                    path
                ));
            }
            total += size;
            moves.push(PathBuf::from(path));
        }
    }
    if moves.is_empty() {
        return fail(tr!("no copies were chosen"));
    }
    recycle(&moves)?;
    Ok(Outcome::done(tr!(
        "moved {0} duplicate copies ({1}) to the Recycle Bin; restore them from there if needed",
        thousands(moves.len() as u64),
        format_size(total as f64)
    )))
}
