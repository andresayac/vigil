//! Cleaning and the Recycle Bin.

use crate::planner::{SpecExt, spec};
use serde_json::{Value, json};
use vigil_i18n::tr;

use super::{Context, Plan, base_name, size_text};

pub(super) fn cleanup_plan(keys: &[String], ctx: &Context<'_>) -> Result<Plan, String> {
    let chosen: Vec<&Value> = ctx
        .cleanup
        .iter()
        .filter(|t| keys.iter().any(|k| t.get("key").and_then(Value::as_str) == Some(k)))
        .collect();
    if chosen.is_empty() {
        return Err(tr!("Measure the locations first, then choose what to clean."));
    }
    let total: u64 = chosen
        .iter()
        .filter_map(|t| t.get("size").and_then(Value::as_u64))
        .sum();
    let labels: Vec<&str> = chosen
        .iter()
        .filter_map(|t| t.get("label").and_then(Value::as_str))
        .collect();
    let mut names = labels.iter().take(6).copied().collect::<Vec<_>>().join(", ");
    if labels.len() > 6 {
        names.push('…');
    }
    let admin = chosen
        .iter()
        .any(|t| t.get("admin").and_then(Value::as_bool).unwrap_or(false));
    let keys: Vec<&str> = chosen
        .iter()
        .filter_map(|t| t.get("key").and_then(Value::as_str))
        .collect();
    let mut spec = spec(
        "storage.clean",
        tr!("Clean selected"),
        format!("{} places, about {}", chosen.len(), size_text(total)),
        tr!(
            "Deletes temporary and cache files from: {0}. Files in use are skipped; programs recreate their \
             caches when they need them.",
            names
        ),
    )
    .params(json!({"keys": keys}))
    .group("remove")
    .destructive()
    .irreversible();
    // The real folders the action will work in (rebuilt the same way the action rebuilds them),
    // so the confirmation shows where files are deleted, not only the names of the places.
    let targets: Vec<_> = vigil_maint::storage::cleanup_targets(None)
        .into_iter()
        .filter(|t| keys.contains(&t.key.as_str()))
        .collect();
    let roots = vigil_maint::storage::cleanup_roots(&targets);
    if !roots.is_empty() {
        let mut shown: Vec<String> = roots.iter().take(12).map(|r| crate::display::shown_line(r)).collect();
        if roots.len() > 12 {
            shown.push(tr!("and {0} more", roots.len() - 12));
        }
        spec = spec.warning(&tr!("Folders: {0}", shown.join("\n")));
    }
    spec.admin = admin;
    Ok(Plan::Run { spec, item: None })
}

pub(super) fn recycle_plan(paths: &[String], ctx: &Context<'_>) -> Result<Plan, String> {
    if paths.is_empty() || paths.len() > 500 {
        return Err(tr!("Choose the files to remove."));
    }
    let mut total = 0u64;
    for path in paths {
        let (_, size) = ctx
            .space_files
            .iter()
            .find(|(p, _)| p.eq_ignore_ascii_case(path))
            .ok_or(tr!(
                "Only files listed by the last space analysis can be removed from here."
            ))?;
        total += size;
    }
    let what = if paths.len() == 1 {
        base_name(&paths[0]).to_string()
    } else {
        format!("{} files", paths.len())
    };
    let spec = spec(
        "storage.recycle",
        tr!("Send to Recycle Bin"),
        format!("{what} ({})", size_text(total)),
        tr!("Moves the files to the Recycle Bin. The space is freed when the bin is emptied; until then you can restore \
         them from it."),
    )
    .params(json!({"paths": paths}))
    .group("remove")
    .destructive()
    .irreversible()
    .no_admin()
    .warning(
        &tr!("Check that these files are not needed by a program (game data, virtual disks, databases) before removing \
         them."),
    );
    Ok(Plan::Run { spec, item: None })
}
