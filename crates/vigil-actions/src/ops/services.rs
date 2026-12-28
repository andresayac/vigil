//! Services and drivers: stop, start, disable, restart, start type and delete.

use crate::engine::Outcome;
use crate::error::{ActionError, Result, fail};
use crate::guards::guard_service;
use crate::params::{Params, as_int, truthy};
use crate::quarantine::new_id;
use crate::registry::{Hive, read_values, win32_text};
use crate::runner::{self, first_line, run, tool};
use crate::store::Store;
use serde_json::{Map, Value, json};
use std::path::Path;
use std::time::{Duration, Instant};
use vigil_i18n::tr;
use windows::Win32::System::Services::{
    CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatus, SC_HANDLE, SC_MANAGER_CONNECT,
    SERVICE_QUERY_STATUS, SERVICE_STATUS,
};
use windows::core::{HSTRING, PCWSTR};

const SERVICES_KEY: &str = r"SYSTEM\CurrentControlSet\Services";

/// The values of a service's registry key (plus `ServiceDll` from its Parameters subkey).
pub(crate) fn service_reg(name: &str) -> Result<Map<String, Value>> {
    if let Some(read) = crate::testing::service_reg() {
        return read(name);
    }
    if name.is_empty() || name.contains(['\\', '/']) {
        return fail(tr!("invalid service name"));
    }
    let sub = format!("{SERVICES_KEY}\\{name}");
    let mut values = match read_values(Hive::LocalMachine, &sub) {
        Ok(Some(values)) => values,
        Ok(None) => return fail(tr!("the service \"{0}\" no longer exists (run a new scan)", name)),
        Err(status) => return fail(tr!("cannot read the service \"{0}\": {1}", name, win32_text(status))),
    };
    if let Ok(Some(parameters)) = read_values(Hive::LocalMachine, &format!("{sub}\\Parameters"))
        && let Some(dll) = parameters.get("ServiceDll")
    {
        values.insert("ServiceDll".into(), dll.clone());
    }
    Ok(values)
}

/// A Service Control Manager handle, closed when dropped.
struct ScHandle(SC_HANDLE);

impl Drop for ScHandle {
    fn drop(&mut self) {
        // SAFETY: the handle came from OpenSCManagerW/OpenServiceW and is closed only here.
        let _ = unsafe { CloseServiceHandle(self.0) };
    }
}

/// "running", "stopped", "start_pending"... or `None` when the service does not exist.
pub fn service_status(name: &str) -> Option<String> {
    if let Some(query) = crate::testing::service_status() {
        return query(name);
    }
    // SAFETY: plain call; the handle is owned by `ScHandle`.
    let manager = ScHandle(unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) }.ok()?);
    let wide = HSTRING::from(name);
    // SAFETY: `wide` outlives the call; the handle is owned by `ScHandle`.
    let service = ScHandle(unsafe { OpenServiceW(manager.0, &wide, SERVICE_QUERY_STATUS) }.ok()?);
    let mut status = SERVICE_STATUS::default();
    // SAFETY: valid service handle and out pointer.
    unsafe { QueryServiceStatus(service.0, &mut status) }.ok()?;
    let state = match status.dwCurrentState.0 {
        1 => "stopped",
        2 => "start_pending",
        3 => "stop_pending",
        4 => "running",
        5 => "continue_pending",
        6 => "pause_pending",
        7 => "paused",
        _ => return None,
    };
    Some(state.to_string())
}

fn wait_status(name: &str, wanted: &str, timeout: Duration) -> bool {
    let end = Instant::now() + timeout;
    let mut checks = 0u32;
    while Instant::now() < end {
        let status = service_status(name);
        if status.as_deref() == Some(wanted) || (wanted == "stopped" && status.is_none()) {
            return true;
        }
        if crate::testing::no_sleep() {
            checks += 1;
            if checks > 1000 {
                return false;
            }
        } else {
            std::thread::sleep(Duration::from_millis(500));
        }
    }
    false
}

fn sc_args(args: &[&str]) -> Vec<String> {
    std::iter::once(tool("sc.exe"))
        .chain(args.iter().map(|a| (*a).to_string()))
        .collect()
}

pub(crate) fn sc(args: &[&str], what: &str) -> Result<runner::ToolResult> {
    let result = run(sc_args(args), 60)?;
    if result.code != 0 {
        let text = if result.out.is_empty() {
            &result.err
        } else {
            &result.out
        };
        let line = first_line(text);
        let detail = if line.is_empty() {
            tr!("error {0}", result.code)
        } else {
            line
        };
        return fail(tr!("{0} failed: {1}", what, detail));
    }
    Ok(result)
}

/// Stops the service if it is running. True if it was running.
pub(crate) fn stop_service(name: &str) -> Result<bool> {
    if matches!(service_status(name).as_deref(), None | Some("stopped")) {
        return Ok(false);
    }
    let result = run(sc_args(&["stop", name]), 60)?;
    if result.code != 0 && result.code != 1062 {
        let text = if result.out.is_empty() {
            &result.err
        } else {
            &result.out
        };
        return fail(tr!("could not stop \"{0}\": {1}", name, first_line(text)));
    }
    if !wait_status(name, "stopped", Duration::from_secs(30)) {
        return fail(tr!("\"{0}\" did not stop within 30 seconds", name));
    }
    Ok(true)
}

pub(super) fn op_service_stop(p: Params<'_>, _store: &Store, _id: &str) -> Result<Outcome> {
    let name = p.req_str("name")?;
    let values = service_reg(&name)?;
    guard_service(&name, &values)?;
    if !stop_service(&name)? {
        return Ok(Outcome::done(tr!("\"{0}\" was not running", name)));
    }
    Ok(Outcome::new(
        tr!("stopped \"{0}\"", name),
        Some(json!({ "name": name })),
    ))
}

pub(super) fn undo_service_stop(u: Params<'_>, _store: &Store) -> Result<String> {
    let name = u.req_str("name")?;
    sc(&["start", &name], &tr!("starting \"{0}\"", name))?;
    Ok(tr!("started \"{0}\" again", name))
}

pub(crate) fn start_arg(start: i64, delayed: bool) -> &'static str {
    match start {
        2 if delayed => "delayed-auto",
        0 => "boot",
        1 => "system",
        2 => "auto",
        3 => "demand",
        4 => "disabled",
        _ => "demand",
    }
}

pub(crate) fn service_start(values: &Map<String, Value>) -> Result<(i64, bool)> {
    let start = match values.get("Start") {
        None => 3,
        Some(value) => as_int(value).ok_or_else(|| ActionError::new(tr!("the service has an invalid start type")))?,
    };
    let delayed = values.get("DelayedAutostart").is_some_and(truthy);
    Ok((start, delayed))
}

fn service_disable(p: Params<'_>, stop: bool) -> Result<Outcome> {
    let name = p.req_str("name")?;
    let values = service_reg(&name)?;
    guard_service(&name, &values)?;
    let (start, delayed) = service_start(&values)?;
    let was_running = if stop { stop_service(&name)? } else { false };
    if start == 4 {
        let suffix = if was_running {
            tr!(" (stopped it)")
        } else {
            String::new()
        };
        let undo = was_running.then(|| json!({ "name": name, "start": 4, "delayed": false, "was_running": true }));
        return Ok(Outcome::new(tr!("\"{0}\" was already disabled{1}", name, suffix), undo));
    }
    sc(
        &["config", &name, "start=", "disabled"],
        &tr!("disabling \"{0}\"", name),
    )?;
    let mut message = tr!(
        "disabled \"{0}\" (it was set to {1} start)",
        name,
        start_arg(start, delayed)
    );
    if was_running {
        message.push_str(&tr!(" and stopped it"));
    }
    Ok(Outcome::new(
        message,
        Some(json!({ "name": name, "start": start, "delayed": delayed, "was_running": was_running })),
    ))
}

pub(super) fn op_service_disable(p: Params<'_>, _store: &Store, _id: &str) -> Result<Outcome> {
    service_disable(p, p.flag_or("stop", true))
}

pub(super) fn op_driver_disable(p: Params<'_>, _store: &Store, _id: &str) -> Result<Outcome> {
    service_disable(p, false)
}

pub(crate) fn undo_service_disable(u: Params<'_>, _store: &Store) -> Result<String> {
    let name = u.req_str("name")?;
    service_reg(&name)?;
    let start = u.int_or("start", 3)?;
    let delayed = u.flag("delayed");
    if start != 4 {
        sc(
            &["config", &name, "start=", start_arg(start, delayed)],
            &tr!("restoring the start type of \"{0}\"", name),
        )?;
    }
    if u.flag("was_running") {
        let result = run(sc_args(&["start", &name]), 60)?;
        if result.code != 0 && result.code != 1056 {
            return Ok(tr!(
                "restored the start type of \"{0}\", but it did not start: {1}",
                name,
                first_line(&result.out)
            ));
        }
    }
    Ok(tr!("restored the start type of \"{0}\"", name))
}

pub(crate) fn export_key(key: &str, store: &Store, record_id: &str) -> Result<String> {
    let target = store.backup_dir().join(format!("{record_id}.reg"));
    let target_text = target.to_string_lossy().into_owned();
    let result = run(
        vec![
            tool("reg.exe"),
            "export".into(),
            key.into(),
            target_text.clone(),
            "/y".into(),
        ],
        60,
    )?;
    if result.code != 0 || !target.is_file() {
        return fail(tr!("could not back up {0}: {1}", key, first_line(&result.text())));
    }
    Ok(target_text)
}

pub(super) fn op_service_delete(p: Params<'_>, store: &Store, record_id: &str) -> Result<Outcome> {
    let name = p.req_str("name")?;
    let values = service_reg(&name)?;
    guard_service(&name, &values)?;
    let id = if record_id.is_empty() {
        new_id()
    } else {
        record_id.to_string()
    };
    let backup = export_key(&format!("HKLM\\{SERVICES_KEY}\\{name}"), store, &id)?;
    // Deleting still works when it does not stop: the service is removed when it stops or at restart.
    let _ = stop_service(&name);
    sc(&["delete", &name], &tr!("deleting \"{0}\"", name))?;
    Ok(Outcome::new(
        tr!("deleted the service \"{0}\" (backup of its registry key saved)", name),
        Some(json!({ "name": name, "backup": backup })),
    ))
}

pub(super) fn undo_service_delete(u: Params<'_>, _store: &Store) -> Result<String> {
    let backup = u.str_or_empty("backup");
    if backup.is_empty() || !Path::new(&backup).is_file() {
        return fail(tr!("the registry backup of this service is missing"));
    }
    let result = run(vec![tool("reg.exe"), "import".into(), backup], 60)?;
    if result.code != 0 {
        return fail(tr!("could not import the backup: {0}", first_line(&result.text())));
    }
    Ok(tr!(
        "restored the registry key of \"{0}\"; restart Windows for the service to be available again",
        u.req_str("name")?
    ))
}

/// Starts a stopped service and waits until it runs (30 s).
fn start_service(name: &str) -> Result<()> {
    let result = run(sc_args(&["start", name]), 60)?;
    // 1056: the service is already running.
    if result.code != 0 && result.code != 1056 {
        let text = if result.out.is_empty() {
            &result.err
        } else {
            &result.out
        };
        return fail(tr!("could not start \"{0}\": {1}", name, first_line(text)));
    }
    if !wait_status(name, "running", Duration::from_secs(30)) {
        return fail(tr!("\"{0}\" did not start within 30 seconds", name));
    }
    Ok(())
}

/// The live service, re-read and checked against the guards before any change.
fn guarded_service(p: Params<'_>) -> Result<(String, Map<String, Value>)> {
    let name = p.req_str("name")?;
    let values = service_reg(&name)?;
    guard_service(&name, &values)?;
    Ok((name, values))
}

pub(super) fn op_service_start(p: Params<'_>, _store: &Store, _id: &str) -> Result<Outcome> {
    let (name, values) = guarded_service(p)?;
    if service_start(&values)?.0 == 4 {
        return fail(tr!("\"{0}\" is disabled; change its startup type first", name));
    }
    if service_status(&name).as_deref() == Some("running") {
        return Ok(Outcome::done(tr!("\"{0}\" was already running", name)));
    }
    start_service(&name)?;
    Ok(Outcome::done(tr!("started \"{0}\"", name)))
}

pub(super) fn op_service_restart(p: Params<'_>, _store: &Store, _id: &str) -> Result<Outcome> {
    let (name, values) = guarded_service(p)?;
    if service_start(&values)?.0 == 4 {
        return fail(tr!("\"{0}\" is disabled; change its startup type first", name));
    }
    let was_running = stop_service(&name)?;
    start_service(&name)?;
    Ok(Outcome::done(if was_running {
        tr!("restarted \"{0}\"", name)
    } else {
        tr!("\"{0}\" was not running; started it", name)
    }))
}

/// The `sc config start=` value for a startup type the app offers.
fn start_type_arg(value: &str) -> Option<&'static str> {
    match value {
        "auto" => Some("auto"),
        "delayed-auto" => Some("delayed-auto"),
        "demand" => Some("demand"),
        "disabled" => Some("disabled"),
        _ => None,
    }
}

pub(super) fn op_service_start_type(p: Params<'_>, _store: &Store, _id: &str) -> Result<Outcome> {
    let (name, values) = guarded_service(p)?;
    let wanted = p.req_str("start_type")?;
    let arg = start_type_arg(&wanted).ok_or_else(|| ActionError::new(tr!("unknown startup type \"{0}\"", wanted)))?;
    let (start, delayed) = service_start(&values)?;
    if start == 0 || start == 1 {
        return fail(tr!("drivers that load during boot are not changed"));
    }
    if start_arg(start, delayed) == arg {
        return Ok(Outcome::done(tr!("\"{0}\" already has that startup type", name)));
    }
    sc(
        &["config", &name, "start=", arg],
        &tr!("changing the start type of \"{0}\"", name),
    )?;
    Ok(Outcome::new(
        tr!(
            "\"{0}\" now has {1} start (it was set to {2} start)",
            name,
            arg,
            start_arg(start, delayed)
        ),
        Some(json!({ "name": name, "start": start, "delayed": delayed, "was_running": false })),
    ))
}
