//! Startup entries, logon hooks and WMI subscriptions.

use crate::cmdline::{basename, in_dir};
use crate::engine::Outcome;
use crate::error::{Result, fail};
use crate::params::{Params, text_of};
use crate::registry::{self, reg_delete, reg_read, reg_write, restore_value, split_key};
use crate::runner::{self, ps_ok};
use crate::store::Store;
use regex::Regex;
use serde_json::{Value, json};
use std::path::Path;
use std::sync::LazyLock;
use vigil_i18n::tr;

const APPROVED: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved";

static RUN_KEY_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^software\\(wow6432node\\)?microsoft\\windows\\currentversion\\run$").ok());

/// The StartupApproved key Task Manager uses for a Run key (`None` if the key has no switch).
pub fn approved_location(reg_key: &str) -> Result<Option<String>> {
    if let Some(map) = crate::testing::approved() {
        return Ok(map(reg_key));
    }
    let (hive, sub) = split_key(reg_key)?;
    let low = sub.to_lowercase();
    if RUN_KEY_RE.as_ref().is_some_and(|re| re.is_match(&low)) {
        let leaf = if low.contains("wow6432node") { "Run32" } else { "Run" };
        return Ok(Some(format!("{}\\{APPROVED}\\{leaf}", hive.short())));
    }
    Ok(None)
}

/// The StartupApproved key of a file in a Startup folder.
pub fn startup_folder_approved(file_path: &str) -> String {
    let appdata = vigil_sys::paths::roaming_app_data()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let hive = if !appdata.is_empty() && in_dir(file_path, &appdata) {
        "HKCU"
    } else {
        "HKLM"
    };
    format!("{hive}\\{APPROVED}\\StartupFolder")
}

fn disabled_blob() -> Vec<u8> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let filetime = (now.as_secs_f64() + 11_644_473_600.0) * 10_000_000.0;
    let mut out = vec![3, 0, 0, 0];
    out.extend((filetime as u64).to_le_bytes());
    out
}

/// The switch of a startup entry: (StartupApproved key, value name, label for messages). The same
/// checks guard turning it off and on.
fn startup_switch(p: &Params<'_>) -> Result<(String, String, String)> {
    Ok(if p.flag("file") {
        let file_path = p.req_str("file")?;
        if !Path::new(&file_path).exists() {
            return fail(tr!("the file is no longer in the Startup folder"));
        }
        let value = basename(&file_path).to_string();
        let label = tr!("\"{0}\" in the Startup folder", value);
        (startup_folder_approved(&file_path), value, label)
    } else {
        let key = p.req_str("key")?;
        let value = p.req_str("value")?;
        registry::check_editable(&key, &value)?;
        if reg_read(&key, &value)?.is_none() {
            return fail(tr!(
                "the startup entry \"{0}\" no longer exists (run a new scan)",
                value
            ));
        }
        let Some(approved) = approved_location(&key)? else {
            return fail(tr!(
                "this kind of startup entry has no on/off switch; delete it instead"
            ));
        };
        let label = format!("\"{value}\"");
        (approved, value, label)
    })
}

/// Whether a StartupApproved value (as `reg_read` returns it) turns the entry off: an odd first
/// byte. No value means on.
fn switch_is_off(previous: Option<&Value>) -> bool {
    previous
        .and_then(|s| s.get("data"))
        .and_then(|d| d.get("hex"))
        .and_then(Value::as_str)
        .and_then(|hex| hex.get(..2))
        .and_then(|byte| u8::from_str_radix(byte, 16).ok())
        .is_some_and(|byte| byte % 2 == 1)
}

pub(super) fn op_startup_enable(p: Params<'_>, _store: &Store, _id: &str) -> Result<Outcome> {
    let (approved, value, label) = startup_switch(&p)?;
    let previous = reg_read(&approved, &value)?;
    if !switch_is_off(previous.as_ref()) {
        return Ok(Outcome::done(tr!("{0} was already enabled", label)));
    }
    // What Task Manager writes when an entry is turned back on.
    let enabled = [2u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    reg_write(
        &approved,
        &value,
        &json!({ "type": "REG_BINARY", "data": { "hex": registry::hex(&enabled) } }),
    )?;
    Ok(Outcome::new(
        tr!("enabled the startup entry {0} (same switch as Task Manager)", label),
        Some(json!({ "key": approved, "value": value, "previous": previous })),
    ))
}

pub(super) fn op_startup_disable(p: Params<'_>, _store: &Store, _id: &str) -> Result<Outcome> {
    let (approved, value, label) = startup_switch(&p)?;
    let previous = reg_read(&approved, &value)?;
    if switch_is_off(previous.as_ref()) {
        return Ok(Outcome::done(tr!("{0} was already disabled", label)));
    }
    reg_write(
        &approved,
        &value,
        &json!({ "type": "REG_BINARY", "data": { "hex": registry::hex(&disabled_blob()) } }),
    )?;
    Ok(Outcome::new(
        tr!("disabled the startup entry {0} (same switch as Task Manager)", label),
        Some(json!({ "key": approved, "value": value, "previous": previous })),
    ))
}

pub(super) fn undo_registry_value(u: Params<'_>, _store: &Store) -> Result<String> {
    let key = u.req_str("key")?;
    let value = u.req_str("value")?;
    restore_value(&key, &value, u.0.get("previous"))?;
    Ok(tr!("restored {0}\\{1}", key, value))
}

pub(super) fn op_registry_delete(p: Params<'_>, _store: &Store, _id: &str) -> Result<Outcome> {
    let key = p.req_str("key")?;
    let value = p.req_str("value")?;
    registry::check_editable(&key, &value)?;
    let Some(previous) = reg_read(&key, &value)? else {
        return Ok(Outcome::done(tr!("\"{0}\" no longer exists in {1}", value, key)));
    };
    reg_delete(&key, &value)?;
    Ok(Outcome::new(
        tr!("deleted \"{0}\" from {1} (its data was saved)", value, key),
        Some(json!({ "key": key, "value": value, "previous": previous })),
    ))
}

fn winlogon_default(value: &str) -> Option<String> {
    match value.to_lowercase().as_str() {
        "shell" => Some("explorer.exe".to_string()),
        "userinit" => Some(format!(
            "{},",
            runner::system32().join("userinit.exe").to_string_lossy()
        )),
        _ => None,
    }
}

pub(super) fn op_winlogon_restore(p: Params<'_>, _store: &Store, _id: &str) -> Result<Outcome> {
    let key = p.req_str("key")?;
    let value = p.req_str("value")?;
    registry::check_editable(&key, &value)?;
    let previous = reg_read(&key, &value)?;
    let default = winlogon_default(&value);
    let message = match default {
        Some(default) if key.to_uppercase().starts_with("HKLM") => {
            let current = previous
                .as_ref()
                .map(|s| text_of(s.get("data").unwrap_or(&Value::Null)));
            if current.is_some_and(|c| c.trim().to_lowercase() == default.to_lowercase()) {
                return Ok(Outcome::done(tr!("Winlogon {0} already has its default value", value)));
            }
            reg_write(&key, &value, &json!({ "type": "REG_SZ", "data": default }))?;
            tr!("set Winlogon {0} back to its default ({1})", value, default)
        }
        _ => {
            if previous.is_none() {
                return Ok(Outcome::done(tr!("Winlogon {0} is not set", value)));
            }
            reg_delete(&key, &value)?;
            tr!("removed the Winlogon {0} value", value)
        }
    };
    Ok(Outcome::new(
        tr!("{0} (previous value saved)", message),
        Some(json!({ "key": key, "value": value, "previous": previous })),
    ))
}

static APPINIT_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"(?i)^HKLM\\SOFTWARE\\(WOW6432Node\\)?Microsoft\\Windows NT\\CurrentVersion\\Windows$").ok()
});

pub(super) fn op_appinit_off(p: Params<'_>, _store: &Store, _id: &str) -> Result<Outcome> {
    let key = p.req_str("key")?;
    if !APPINIT_RE.as_ref().is_some_and(|re| re.is_match(&key)) {
        return fail(tr!("unexpected AppInit key"));
    }
    let previous = reg_read(&key, "LoadAppInit_DLLs")?;
    reg_write(&key, "LoadAppInit_DLLs", &json!({ "type": "REG_DWORD", "data": 0 }))?;
    Ok(Outcome::new(
        tr!("turned off AppInit DLL loading"),
        Some(json!({ "key": key, "value": "LoadAppInit_DLLs", "previous": previous })),
    ))
}

const WMI_REMOVE: &str = r#"
$n = $env:PC_NAME
$consumers = @(Get-CimInstance -Namespace root/subscription -ClassName __EventConsumer | Where-Object { $_.Name -eq $n })
if ($consumers.Count -eq 0) { throw "the WMI subscription no longer exists" }
$bindings = @(Get-CimInstance -Namespace root/subscription -ClassName __FilterToConsumerBinding |
    Where-Object { $_.Consumer.Name -eq $n })
$filters = @($bindings | ForEach-Object { $_.Filter.Name })
$bindings | Remove-CimInstance
foreach ($f in $filters) {
    $still = @(Get-CimInstance -Namespace root/subscription -ClassName __FilterToConsumerBinding |
        Where-Object { $_.Filter.Name -eq $f })
    if ($still.Count -eq 0) {
        Get-CimInstance -Namespace root/subscription -ClassName __EventFilter | Where-Object { $_.Name -eq $f } |
            Remove-CimInstance
    }
}
$consumers | Remove-CimInstance
"removed $($consumers.Count) consumer(s), $($bindings.Count) binding(s)"
"#;

pub(super) fn op_wmi_remove(p: Params<'_>, _store: &Store, _id: &str) -> Result<Outcome> {
    let name = p.req_str("name")?;
    let out = ps_ok(
        WMI_REMOVE,
        &tr!("removing the WMI subscription"),
        180,
        &[("name", &name)],
    )?;
    let last = out.lines().last().filter(|_| !out.is_empty()).unwrap_or("removed");
    Ok(Outcome::done(tr!("WMI subscription \"{0}\": {1}", name, last)))
}
