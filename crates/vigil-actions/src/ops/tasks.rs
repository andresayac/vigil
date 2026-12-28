//! Scheduled tasks: disable, enable, run and delete.

use crate::engine::Outcome;
use crate::error::{ActionError, Result, fail};
use crate::params::Params;
use crate::quarantine::new_id;
use crate::runner::{first_line, run, tool};
use crate::store::Store;
use regex::Regex;
use serde_json::json;
use std::path::Path;
use std::sync::LazyLock;
use vigil_i18n::tr;

pub(super) fn task_full(p: Params<'_>) -> Result<String> {
    let path = {
        let path = p.str_or_empty("path");
        if path.is_empty() { "\\".to_string() } else { path }
    };
    let name = p.str_or_empty("name");
    if name.is_empty() {
        return fail(tr!("the task has no name"));
    }
    let mut full = if path.ends_with('\\') {
        format!("{path}{name}")
    } else {
        format!("{path}\\{name}")
    };
    if !full.starts_with('\\') {
        full.insert(0, '\\');
    }
    if full.to_lowercase().starts_with("\\microsoft\\") {
        return fail(tr!("tasks under \\Microsoft\\ belong to Windows and are not changed"));
    }
    Ok(full)
}

fn schtasks(args: &[&str]) -> Vec<String> {
    std::iter::once(tool("schtasks.exe"))
        .chain(args.iter().map(|a| (*a).to_string()))
        .collect()
}

/// The task's definition as Task Scheduler stores it. Read through its COM API: `schtasks /XML`
/// prints through the console code page, which would turn characters outside it (in a path or a
/// name) into `?` and make the saved copy recreate a different task.
fn task_xml(full: &str) -> Result<String> {
    if !crate::runner::faked() {
        return vigil_sys::tasks::definition(full).map_err(|e| {
            ActionError::new(tr!(
                "the task \"{0}\" was not found (run a new scan): {1}",
                full,
                e.to_string()
            ))
        });
    }
    let result = run(schtasks(&["/Query", "/TN", full, "/XML"]), 60)?;
    if result.code != 0 {
        return fail(tr!(
            "the task \"{0}\" was not found (run a new scan): {1}",
            full,
            first_line(&result.text())
        ));
    }
    Ok(result.out)
}

static SETTINGS_RE: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"(?is)<Settings>(.*?)</Settings>").ok());

static ENABLED_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?i)<Enabled>\s*(true|false)\s*</Enabled>").ok());

static ENCODING_RE: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r#"(?i)encoding="[^"]+""#).ok());

/// Whether a task definition is enabled (no `<Enabled>` in its settings means enabled).
pub fn task_enabled(xml: &str) -> bool {
    let settings = SETTINGS_RE
        .as_ref()
        .and_then(|re| re.captures(xml))
        .and_then(|c| c.get(1))
        .map_or("", |m| m.as_str());
    match ENABLED_RE.as_ref().and_then(|re| re.captures(settings)) {
        None => true,
        Some(caps) => caps.get(1).is_some_and(|m| m.as_str().eq_ignore_ascii_case("true")),
    }
}

pub(super) fn op_task_disable(p: Params<'_>, _store: &Store, _id: &str) -> Result<Outcome> {
    let full = task_full(p)?;
    if !task_enabled(&task_xml(&full)?) {
        return Ok(Outcome::done(tr!("\"{0}\" was already disabled", full)));
    }
    let result = run(schtasks(&["/Change", "/TN", &full, "/DISABLE"]), 60)?;
    if result.code != 0 {
        return fail(tr!("could not disable the task: {0}", first_line(&result.text())));
    }
    Ok(Outcome::new(
        tr!("disabled the scheduled task \"{0}\"", full),
        Some(json!({ "full": full })),
    ))
}

pub(super) fn undo_task_disable(u: Params<'_>, _store: &Store) -> Result<String> {
    let full = u.req_str("full")?;
    let result = run(schtasks(&["/Change", "/TN", &full, "/ENABLE"]), 60)?;
    if result.code != 0 {
        return fail(tr!("could not enable the task: {0}", first_line(&result.text())));
    }
    Ok(tr!("enabled the scheduled task \"{0}\" again", full))
}

pub(super) fn op_task_enable(p: Params<'_>, _store: &Store, _id: &str) -> Result<Outcome> {
    let full = task_full(p)?;
    if task_enabled(&task_xml(&full)?) {
        return Ok(Outcome::done(tr!("\"{0}\" was already enabled", full)));
    }
    let result = run(schtasks(&["/Change", "/TN", &full, "/ENABLE"]), 60)?;
    if result.code != 0 {
        return fail(tr!("could not enable the task: {0}", first_line(&result.text())));
    }
    Ok(Outcome::new(
        tr!("enabled the scheduled task \"{0}\"", full),
        Some(json!({ "full": full })),
    ))
}

pub(super) fn undo_task_enable(u: Params<'_>, _store: &Store) -> Result<String> {
    let full = u.req_str("full")?;
    let result = run(schtasks(&["/Change", "/TN", &full, "/DISABLE"]), 60)?;
    if result.code != 0 {
        return fail(tr!("could not disable the task: {0}", first_line(&result.text())));
    }
    Ok(tr!("disabled the scheduled task \"{0}\" again", full))
}

/// Runs a task now, as Task Scheduler's "Run" does (its own account and run level). Not undoable.
pub(super) fn op_task_run(p: Params<'_>, _store: &Store, _id: &str) -> Result<Outcome> {
    let full = task_full(p)?;
    if !task_enabled(&task_xml(&full)?) {
        return fail(tr!("\"{0}\" is disabled; enable it first", full));
    }
    let result = run(schtasks(&["/Run", "/TN", &full]), 60)?;
    if result.code != 0 {
        return fail(tr!("could not run the task: {0}", first_line(&result.text())));
    }
    Ok(Outcome::done(tr!("started the scheduled task \"{0}\"", full)))
}

/// UTF-16 with a byte order mark and Windows line ends, as Task Scheduler exports task definitions.
fn utf16_file(text: &str) -> Vec<u8> {
    let text = text.replace("\r\n", "\n").replace('\n', "\r\n");
    [0xFF, 0xFE]
        .into_iter()
        .chain(text.encode_utf16().flat_map(u16::to_le_bytes))
        .collect()
}

pub(super) fn op_task_delete(p: Params<'_>, store: &Store, record_id: &str) -> Result<Outcome> {
    let full = task_full(p)?;
    let xml = task_xml(&full)?;
    let id = if record_id.is_empty() {
        new_id()
    } else {
        record_id.to_string()
    };
    let backup = store.backup_dir().join(format!("{id}.xml"));
    let xml = match ENCODING_RE.as_ref() {
        Some(re) => re.replacen(&xml, 1, r#"encoding="UTF-16""#).into_owned(),
        None => xml,
    };
    std::fs::write(&backup, utf16_file(&xml)).map_err(|e| {
        ActionError::new(tr!(
            "could not save the task definition: {0}",
            crate::error::io_text(&e)
        ))
    })?;
    // A task that stores a password cannot be recreated from its definition (the password is
    // not in it): the copy is kept for reference, but the deletion is not offered as undoable.
    let stores_password = task_stores_password(&xml);
    let result = run(schtasks(&["/Delete", "/TN", &full, "/F"]), 60)?;
    if result.code != 0 {
        return fail(tr!("could not delete the task: {0}", first_line(&result.text())));
    }
    if stores_password {
        return Ok(Outcome::done(tr!(
            "deleted the scheduled task \"{0}\"; it stored a password, so it cannot be recreated automatically (its definition was saved to {1})",
            full,
            backup.display()
        )));
    }
    Ok(Outcome::new(
        tr!("deleted the scheduled task \"{0}\" (its definition was saved)", full),
        Some(json!({ "full": full, "backup": backup.to_string_lossy() })),
    ))
}

/// Whether a task definition runs with a stored password (logon type Password, or
/// InteractiveTokenOrPassword).
pub fn task_stores_password(xml: &str) -> bool {
    vigil_sys::tasks::from_xml(r"\task", xml).logon_type == "password"
}

pub(super) fn undo_task_delete(u: Params<'_>, _store: &Store) -> Result<String> {
    let backup = u.str_or_empty("backup");
    if backup.is_empty() || !Path::new(&backup).is_file() {
        return fail(tr!("the saved task definition is missing"));
    }
    let full = u.req_str("full")?;
    let result = run(schtasks(&["/Create", "/TN", &full, "/XML", &backup]), 60)?;
    if result.code != 0 {
        return fail(tr!(
            "could not recreate the task: {0} (tasks that store a password must be recreated by hand)",
            first_line(&result.text())
        ));
    }
    Ok(tr!("recreated the scheduled task \"{0}\"", full))
}
