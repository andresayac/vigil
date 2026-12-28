//! Uninstalling programs.

use crate::cmdline::{expand_env, is_abs, split_command, unknown_variables};
use crate::engine::Outcome;
use crate::error::{Result, fail};
use crate::params::{Params, text_of, truthy};
use crate::registry::reg_read;
use crate::runner::{self, tool};
use crate::store::Store;
use regex::Regex;
use std::path::Path;
use std::sync::LazyLock;
use vigil_i18n::tr;

static MSI_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)^"?(?:[a-z]:\\windows\\(?:system32|syswow64)\\)?msiexec(?:\.exe)?"?\s+/[ix]\s*(\{[0-9a-f-]{36}\})"#,
    )
    .ok()
});

/// Whether a registry key belongs to a user's own hive (`HKCU`, `HKEY_USERS\<SID>`), which that
/// user's programs can change.
pub(crate) fn per_user_key(key: &str) -> bool {
    let low = key.trim().to_ascii_lowercase();
    [
        "hkcu\\",
        "hkey_current_user\\",
        "hku\\",
        "hkey_users\\",
        "registry::hkey_current_user\\",
        "registry::hkey_users\\",
    ]
    .iter()
    .any(|prefix| low.starts_with(prefix))
}

pub(super) fn op_program_uninstall(p: Params<'_>, _store: &Store, _id: &str) -> Result<Outcome> {
    let key = p.str_or_empty("registry_key");
    let mut command = String::new();
    if !key.is_empty() {
        let snapshot = reg_read(&key, "UninstallString")?;
        let data = snapshot.as_ref().and_then(|s| s.get("data")).filter(|d| truthy(d));
        command = data.map(text_of).unwrap_or_default().trim().to_string();
    }
    if command.is_empty() {
        return fail(tr!(
            "the program no longer lists an uninstaller (it may already be uninstalled)"
        ));
    }
    // The confirmation showed this command: it must still be the one that runs.
    // (Both sides expanded: the list shows REG_EXPAND_SZ values expanded.)
    let shown = p.str_or_empty("command");
    if !shown.trim().is_empty() && expand_env(shown.trim()) != expand_env(&command) {
        return fail(tr!(
            "the program's uninstall command changed after you confirmed it; nothing was started"
        ));
    }
    // A per-user entry is written by the user's own programs: it runs with the user's normal
    // rights, never with Vigil's administrator rights.
    let as_user = per_user_key(&key) && crate::is_admin();
    let name = text_of(p.get("name"));
    if let Some(guid) = MSI_RE
        .as_ref()
        .and_then(|re| re.captures(&command))
        .and_then(|c| c.get(1))
    {
        let msiexec = tool("msiexec.exe");
        if as_user {
            crate::desktop::launch_as_user(&msiexec, &format!("/x {}", guid.as_str()), "")?;
        } else {
            runner::launch(&msiexec, &["/x", guid.as_str()])?;
        }
        return Ok(Outcome::done(tr!(
            "started the Windows Installer uninstall of \"{0}\"",
            name
        )));
    }
    // With administrator rights, a variable Vigil does not take from Windows' own folders would
    // get its value from the user's environment: nothing is started.
    if !as_user && crate::is_admin() {
        let unknown = unknown_variables(&command);
        if !unknown.is_empty() {
            return fail(tr!(
                "the uninstall command uses %{0}%, which Vigil does not expand while it runs as administrator; nothing was started",
                unknown.join("%, %")
            ));
        }
    }
    let (program, args, _certain) = split_command(&command);
    let program = program.unwrap_or_default();
    if program.is_empty() || !is_abs(&program) || !Path::new(&program).is_file() {
        let shown: String = command.chars().take(200).collect();
        return fail(tr!("the uninstaller was not found: {0}", shown));
    }
    if as_user {
        let folder = Path::new(&program)
            .parent()
            .map(|d| d.to_string_lossy().into_owned())
            .unwrap_or_default();
        crate::desktop::launch_as_user(&program, &args, &folder)?;
    } else {
        runner::launch_raw(&program, &args)?;
    }
    Ok(Outcome::done(tr!(
        "started the uninstaller of \"{0}\"; follow its window to finish",
        name
    )))
}
