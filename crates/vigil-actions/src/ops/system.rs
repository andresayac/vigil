//! Remote desktop, local accounts and restore points.

use crate::engine::Outcome;
use crate::error::{Result, fail};
use crate::params::Params;
use crate::registry::{reg_read, reg_write};
use crate::runner::ps_ok;
use crate::store::Store;
use serde_json::{Value, json};
use vigil_i18n::tr;

const TS_KEY: &str = r"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server";

pub(super) fn op_rdp_disable(_p: Params<'_>, _store: &Store, _id: &str) -> Result<Outcome> {
    let previous = reg_read(TS_KEY, "fDenyTSConnections")?;
    if previous.as_ref().and_then(|s| s.get("data")).and_then(Value::as_i64) == Some(1) {
        return Ok(Outcome::done(tr!("Remote Desktop was already off")));
    }
    reg_write(TS_KEY, "fDenyTSConnections", &json!({ "type": "REG_DWORD", "data": 1 }))?;
    Ok(Outcome::new(
        tr!("turned Remote Desktop off"),
        Some(json!({ "values": { "fDenyTSConnections": previous }, "key": TS_KEY })),
    ))
}

const GUEST_DISABLE: &str = "$u = Get-LocalUser | Where-Object { $_.SID.Value -like '*-501' }; if (-not $u.Enabled) { \
                             'already' } else { Disable-LocalUser -SID $u.SID; $u.Name }";

pub(super) fn op_account_disable(p: Params<'_>, _store: &Store, _id: &str) -> Result<Outcome> {
    if p.flag("guest") {
        let out = ps_ok(GUEST_DISABLE, &tr!("disabling the Guest account"), 180, &[])?;
        if out == "already" {
            return Ok(Outcome::done(tr!("the Guest account was already disabled")));
        }
        return Ok(Outcome::new(
            tr!("disabled the Guest account \"{0}\"", out),
            Some(json!({ "sid_suffix": "-501", "name": out })),
        ));
    }
    // The Accounts page names the account by its SID: read again, guarded, changed through NetApi32.
    if !p.str_or_empty("sid").is_empty() {
        return crate::accounts::disable_by_sid(&p);
    }
    let name = p.req_str("name")?;
    let current = std::env::var("USERNAME").unwrap_or_default();
    if name.to_lowercase() == current.to_lowercase() {
        return fail(tr!("you cannot disable the account you are using"));
    }
    crate::accounts::guard_disable_by_name(&name)?;
    ps_ok(
        "Disable-LocalUser -Name $env:PC_NAME",
        &tr!("disabling the account"),
        180,
        &[("name", &name)],
    )?;
    Ok(Outcome::new(
        tr!("disabled the local account \"{0}\"", name),
        Some(json!({ "name": name })),
    ))
}

pub(super) fn undo_account_disable(u: Params<'_>, _store: &Store) -> Result<String> {
    // Recorded with its SID (the Accounts page): enabled again by SID, whatever its name is now.
    if !u.str_or_empty("sid").is_empty() {
        return crate::accounts::enable_by_sid(&u);
    }
    let name = u.req_str("name")?;
    ps_ok(
        "Enable-LocalUser -Name $env:PC_NAME",
        &tr!("enabling the account"),
        180,
        &[("name", &name)],
    )?;
    Ok(tr!("enabled the account \"{0}\" again", name))
}

// A new point is told by a higher sequence number, not by the count: when the space is full,
// Windows deletes the oldest point while it creates the new one.
const RESTORE_POINT: &str = r#"
$before = (@(Get-ComputerRestorePoint -ErrorAction SilentlyContinue) | Measure-Object -Property SequenceNumber -Maximum).Maximum
Checkpoint-Computer -Description $env:PC_DESC -RestorePointType MODIFY_SETTINGS -WarningAction SilentlyContinue
$after = (@(Get-ComputerRestorePoint -ErrorAction SilentlyContinue) | Measure-Object -Property SequenceNumber -Maximum).Maximum
if ($null -ne $after -and ($null -eq $before -or [uint32]$after -gt [uint32]$before)) { 'created' } else { 'skipped' }
"#;

/// Creates a system restore point (Windows allows one every 24 hours).
pub fn create_restore_point(description: &str) -> Result<String> {
    let out = ps_ok(
        RESTORE_POINT,
        &tr!("creating a restore point"),
        600,
        &[("desc", description)],
    )?;
    if out.ends_with("created") {
        return Ok(tr!("created a system restore point"));
    }
    Ok(
        tr!(
            "Windows did not create a new restore point (it allows one every 24 hours, so a recent one already exists)"
        )
        .to_string(),
    )
}

pub(super) fn op_restore_point(p: Params<'_>, _store: &Store, _id: &str) -> Result<Outcome> {
    let description = {
        let d = p.str_or_empty("description");
        if d.is_empty() { "Vigil".to_string() } else { d }
    };
    Ok(Outcome::done(create_restore_point(&description)?))
}
