//! The disk actions: cleaning caches and temporary files, and the Recycle Bin. What can be cleaned,
//! measured and searched is read by `vigil_maint::storage`; only what is here deletes.

mod clean;
mod duplicates;
mod recycle;
#[cfg(test)]
mod tests;

use std::path::{Path, PathBuf};

use serde_json::Value;
use vigil_i18n::{tl, tr};
use vigil_maint::storage::{self, NeverCancel, no_progress, recycle_bin_size};
use vigil_sys::size::{format_size, thousands};

use crate::cmdline::{basename, in_dir, normpath};
use crate::engine::{OpDef, Outcome};
use crate::error::{Result, fail};
use crate::params::Params;
use crate::runner::windir;
use crate::store::Store;

pub(crate) const OPS: &[OpDef] = &[
    OpDef::new("storage.clean", tl!("Clean up junk"), op_clean),
    OpDef::new("storage.empty_bin", tl!("Empty Recycle Bin"), op_empty_bin),
    OpDef::new("storage.recycle", tl!("Send to Recycle Bin"), op_recycle),
    OpDef::new(
        "storage.recycle_duplicates",
        tl!("Send duplicate copies to Recycle Bin"),
        duplicates::op_recycle_duplicates,
    ),
];

fn op_clean(params: Params<'_>, _store: &Store, _id: &str) -> Result<Outcome> {
    let keys: Vec<&str> = params.list("keys").into_iter().filter_map(Value::as_str).collect();
    // The targets are rebuilt here: only keys Vigil itself defines can be cleaned.
    let mut targets: Vec<_> = storage::cleanup_targets(None)
        .into_iter()
        .filter(|t| keys.contains(&t.key.as_str()))
        .collect();
    if targets.is_empty() {
        return Ok(Outcome::done(tr!("nothing to clean")));
    }
    for target in &mut targets {
        target.selected = true;
    }
    let result = clean::clean(&targets, &no_progress, &NeverCancel);
    let mut message = tr!(
        "freed {0} ({1} files)",
        format_size(result.freed as f64),
        thousands(result.deleted)
    );
    if result.skipped > 0 {
        message.push_str(&tr!("; {0} files in use were left", thousands(result.skipped)));
    }
    if !result.errors.is_empty() {
        let first: Vec<&str> = result.errors.iter().take(3).map(String::as_str).collect();
        message.push_str(&tr!(". Problems: {0}", first.join("; ")));
    }
    Ok(Outcome::done(message))
}

fn op_empty_bin(_params: Params<'_>, _store: &Store, _id: &str) -> Result<Outcome> {
    let (size, items) = recycle_bin_size();
    recycle::empty_recycle_bin()?;
    Ok(Outcome::done(tr!(
        "emptied the Recycle Bin ({0} items, {1})",
        thousands(items),
        format_size(size as f64)
    )))
}

const NEVER_RECYCLE: [&str; 4] = ["pagefile.sys", "hiberfil.sys", "swapfile.sys", "dumpstack.log.tmp"];

/// Vigil's data folders (the administrators' one and this user's), as written and as their real
/// paths.
fn vigil_folders(store: &Store) -> Vec<String> {
    let mut out = vec![store.root().to_path_buf()];
    out.extend(vigil_sys::paths::local_app_data().map(|local| local.join(crate::datadir::APP_FOLDER)));
    let real: Vec<PathBuf> = out.iter().filter_map(|f| storage::resolved_path(f)).collect();
    out.extend(real);
    out.iter().map(|f| f.to_string_lossy().into_owned()).collect()
}

/// The real path of `path`, resolved through a handle opened without following a link at its last
/// part. A folder on the way swapped for a link (to the Windows folder, say) changes it: refused.
fn unlinked(path: &str, real: &str) -> Result<String> {
    let real = normpath(real);
    // Short (8.3) names are expanded first; a junction keeps its name, so a link still shows.
    let expected = normpath(&storage::long_path(Path::new(path)).to_string_lossy());
    if !real.eq_ignore_ascii_case(&expected) {
        return fail(tr!(
            "{0} is now reached through a link ({1}); nothing was removed",
            path,
            real
        ));
    }
    Ok(real)
}

fn op_recycle(params: Params<'_>, store: &Store, _id: &str) -> Result<Outcome> {
    let paths: Vec<String> = params
        .list("paths")
        .into_iter()
        .filter_map(Value::as_str)
        .map(normpath)
        .collect();
    if paths.is_empty() {
        return fail(tr!("no files were chosen"));
    }
    let mut protected = vigil_folders(store);
    protected.push(windir().to_string_lossy().into_owned());
    let refuse = |path: &str| {
        let is_root = Path::new(path).parent().is_none() || path.len() <= 3;
        if is_root
            || NEVER_RECYCLE.contains(&basename(&path.to_lowercase()))
            || protected.iter().any(|folder| in_dir(path, folder))
        {
            return fail(tr!(
                "{0} belongs to Windows or to Vigil and is not deleted from here",
                path
            ));
        }
        Ok(())
    };
    for path in &paths {
        let file = Path::new(path);
        if !file.is_absolute() || !file.exists() {
            return fail(tr!("{0} no longer exists", path));
        }
        refuse(path)?;
        let Some(real) = storage::resolved_path(file) else {
            return fail(tr!("{0} no longer exists", path));
        };
        refuse(&unlinked(path, &real.to_string_lossy())?)?;
    }
    let total: u64 = paths
        .iter()
        .filter_map(|p| std::fs::metadata(p).ok())
        .filter(|m| m.is_file())
        .map(|m| m.len())
        .sum();
    let list: Vec<PathBuf> = paths.iter().map(PathBuf::from).collect();
    recycle_checked(&list)?;
    let what = if paths.len() == 1 {
        basename(&paths[0]).to_string()
    } else {
        tr!("{0} items", paths.len())
    };
    Ok(Outcome::done(tr!(
        "moved {0} ({1}) to the Recycle Bin; restore it from there if needed",
        what,
        format_size(total as f64)
    )))
}

fn recycle_checked(paths: &[PathBuf]) -> Result<()> {
    recycle::send_to_recycle_bin(paths).or_else(|e| fail(tr!("the Recycle Bin refused it: {0}", e)))
}
