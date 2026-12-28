//! Inventory collection. Everything here is READ-ONLY: nothing in this module changes the system.
//!
//! The PowerShell collectors are embedded in the binary and handed to PowerShell through its
//! standard input, their results read back from its standard output: nothing they run or produce
//! ever sits in a folder the user can write (the scan usually runs elevated). The rest is read by
//! Vigil itself: processes, services, tasks, network and signatures with the readers of `vigil-sys`
//! (`live.rs`), startup entries, programs, browser extensions and configuration from the registry
//! and the disk.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Mutex, mpsc};
use std::time::Instant;

use chrono::Local;
use serde_json::{Map, Value, json};

use crate::lenient::{Get, list, lower, round_to, truthy};
use vigil_i18n::{tl, tr};

// --------------------------------------------------------------------------- signatures

/// Signature and version information for each path. Result key: the lower-cased path. Whatever is
/// left when `cancel` is set is not checked.
pub(crate) fn collect_signatures(paths: &[String], cancel: &AtomicBool) -> Map<String, Value> {
    vigil_sys::signature::read_many(paths, cancel)
        .into_iter()
        .flatten()
        .map(|info| (lower(&info.path), signature_record(&info)))
        .collect()
}

/// One file as the inventory keeps it: only what was found out about it.
fn signature_record(info: &vigil_sys::signature::SignatureInfo) -> Value {
    let mut out = Map::new();
    out.insert("path".into(), json!(info.path));
    out.insert("exists".into(), json!(info.exists));
    if info.is_dir {
        out.insert("is_dir".into(), json!(true));
    }
    if let Some(size) = info.size {
        out.insert("size".into(), json!(size));
    }
    if info.sig_status.is_some() {
        out.insert("os_binary".into(), json!(info.os_binary));
    }
    for (key, value) in [
        ("created", &info.created),
        ("modified", &info.modified),
        ("company", &info.company),
        ("description", &info.description),
        ("product", &info.product),
        ("version", &info.version),
        ("original", &info.original),
        ("sig_status", &info.sig_status),
        ("sig_type", &info.sig_type),
        ("signer", &info.signer),
        ("signer_subject", &info.signer_subject),
        ("issuer", &info.issuer),
        ("cert_not_after", &info.cert_not_after),
        ("error", &info.error),
    ] {
        if let Some(value) = value {
            out.insert(key.into(), json!(value));
        }
    }
    Value::Object(out)
}

mod autoruns;
mod live;
mod powershell;
mod sysconfig;
#[cfg(test)]
mod tests;

pub(crate) use autoruns::{collect_autoruns, list_startup_files};
pub(crate) use powershell::{ChildError, Finished, powershell_path, read_text, run_child};
use powershell::{EARLIER_COLLECTORS_BEFORE, own_command_tail, own_script_hashes, run_collector};
pub(crate) use sysconfig::collect_sysconfig;

/// Vigil runs with administrator rights.
pub(crate) fn is_admin() -> bool {
    vigil_sys::elevation::is_elevated()
}

// --------------------------------------------------------------------------- orchestration

/// What a job may need besides the days: the shortcuts of the Startup folders (system.ps1 reads
/// their targets).
pub(crate) struct JobInput {
    pub(crate) shortcuts: String,
}

type Job = fn(&JobInput, u32, &AtomicBool) -> Result<Value, String>;

fn job_label(name: &str) -> &'static str {
    match name {
        "processes" => tl!("processes"),
        "services" => tl!("services and drivers"),
        "tasks" => tl!("scheduled tasks"),
        "network" => tl!("network"),
        "system" => tl!("security state"),
        "events" => tl!("event logs"),
        "autoruns" => tl!("startup entries"),
        "programs" => tl!("installed programs"),
        "extensions" => tl!("browser extensions"),
        "vulnerable_drivers" => tl!("vulnerable drivers"),
        _ => tl!("configuration"),
    }
}

fn jobs() -> Vec<(&'static str, Job)> {
    vec![
        ("processes", |_, _, _| live::collect_processes()),
        ("services", |_, _, _| live::collect_services()),
        ("tasks", |_, _, _| live::collect_tasks()),
        ("network", |_, _, _| live::collect_network()),
        ("system", |input, _, cancel| {
            run_collector("system", &[], Some(&input.shortcuts), 300, cancel)
        }),
        ("events", |_, days, cancel| {
            // The collectors' own PowerShell activity is left out only when it is exactly
            // Vigil's: its exact command line, the exact text of its scripts (by hash), and
            // earlier versions' file-based runs from before this version existed.
            let params = [
                ("Days", days.to_string()),
                ("SelfPowerShell", powershell_path().display().to_string()),
                ("SelfTail", own_command_tail()),
                ("SelfHashes", own_script_hashes().join(",")),
                ("EarlierBefore", EARLIER_COLLECTORS_BEFORE.to_string()),
            ];
            run_collector("events", &params, None, 600, cancel)
        }),
        ("autoruns", |_, _, _| Ok(Value::Array(collect_autoruns()))),
        ("programs", |_, _, _| Ok(Value::Array(live::collect_programs()))),
        ("extensions", |_, _, _| {
            Ok(Value::Array(crate::browsers::inventory(is_admin())))
        }),
        ("sysconfig", |_, _, _| Ok(collect_sysconfig())),
        // Hashes every driver file: its own job, so it runs next to the others.
        ("vulnerable_drivers", |_, days, _| Ok(crate::vulndrv::collect(days))),
    ]
}

/// Runs every collector in parallel and returns the raw inventory.
pub(crate) fn collect_all(days: u32, progress: &dyn Fn(&str), cancel: &AtomicBool) -> Value {
    let days = days.max(1);
    let started = Local::now();
    let lnk: Vec<String> = list_startup_files()
        .into_iter()
        .filter(|f| lower(f).ends_with(".lnk"))
        .collect();
    let input = JobInput {
        shortcuts: lnk.join("\n"),
    };
    let input = &input;

    let jobs = jobs();
    let next = AtomicUsize::new(0);
    type Slot = Option<(Result<Value, String>, f64)>;
    let results: Mutex<Vec<Slot>> = Mutex::new((0..jobs.len()).map(|_| None).collect());
    let (tx, rx) = mpsc::channel::<String>();
    std::thread::scope(|scope| {
        for _ in 0..6.min(jobs.len()) {
            let tx = tx.clone();
            let (jobs, next, results) = (&jobs, &next, &results);
            scope.spawn(move || {
                loop {
                    let index = next.fetch_add(1, Ordering::Relaxed);
                    let Some((name, job)) = jobs.get(index) else { break };
                    let t0 = Instant::now();
                    let outcome = if cancel.load(Ordering::Relaxed) {
                        Err("cancelled".to_string())
                    } else {
                        job(input, days, cancel)
                    };
                    let seconds = t0.elapsed().as_secs_f64();
                    let message = match &outcome {
                        Ok(_) => tr!("  ok {0} ({1}s)", tr!(job_label(name)), format!("{seconds:.1}")),
                        Err(error) => format!("  ! {}: {error}", tr!(job_label(name))),
                    };
                    if let Ok(mut slots) = results.lock() {
                        slots[index] = Some((outcome, seconds));
                    }
                    let _ = tx.send(message);
                }
            });
        }
        drop(tx);
        for message in rx {
            progress(&message);
        }
    });

    let mut notes: Vec<Value> = Vec::new();
    let mut timings = Map::new();
    let mut data: Map<String, Value> = Map::new();
    let slots = results.into_inner().unwrap_or_default();
    for ((name, _), slot) in jobs.iter().zip(slots) {
        let Some((outcome, seconds)) = slot else { continue };
        timings.insert(name.to_string(), json!(round_to(seconds, 1)));
        match outcome {
            Ok(value) => {
                data.insert(name.to_string(), value);
            }
            Err(error) => {
                notes.push(json!({"area": tr!(job_label(name)), "message": tr!("could not be collected: {0}", error)}));
            }
        }
    }

    for name in ["processes", "services", "tasks", "network", "system", "events"] {
        if let Some(Value::Object(section)) = data.get(name) {
            notes.extend(list(section.at("notes")).iter().cloned());
        }
    }
    if let Some(config) = data.get("sysconfig") {
        notes.extend(list(config.at(crate::svcsec::SECTION).at("notes")).iter().cloned());
        notes.extend(list(config.at(crate::secrets::SECTION).at("notes")).iter().cloned());
        notes.extend(list(config.at(crate::certs::SECTION).at("notes")).iter().cloned());
        notes.extend(list(config.at(crate::bits::SECTION).at("notes")).iter().cloned());
    }
    if let Some(section) = data.get("vulnerable_drivers") {
        notes.extend(list(section.at("notes")).iter().cloned());
    }
    if let Some(config) = data.get("sysconfig") {
        if truthy(config.at(crate::shellext::SECTION).at("capped")) {
            notes.push(json!({
                "area": tr!("Explorer extensions"),
                "message": tr!("only the first {0} Explorer extensions were checked", crate::shellext::MAX_ENTRIES),
            }));
        }
        if truthy(config.at("com_classes").at("capped")) {
            notes.push(json!({
                "area": tr!("COM classes"),
                "message": tr!("only the first {0} per-user COM classes were checked", crate::com::MAX_KEYS),
            }));
        }
    }
    let section = |name: &str, key: &str| -> Value {
        match data.get(name) {
            Some(Value::Object(map)) if truthy(map.at(key)) => map.at(key).clone(),
            _ => json!([]),
        }
    };
    let whole = |name: &str, empty: Value| -> Value {
        match data.get(name) {
            Some(value) if truthy(value) => value.clone(),
            _ => empty,
        }
    };

    // The vulnerable driver check runs as its own job but belongs with the configuration.
    let mut sysconfig = whole("sysconfig", json!({}));
    if let (Some(map), Some(section)) = (sysconfig.as_object_mut(), data.get("vulnerable_drivers")) {
        map.insert(crate::vulndrv::SECTION.into(), section.clone());
    }
    let system = whole("system", json!({}));
    let is_admin_value = match system.get("is_admin") {
        Some(value) => truthy(value),
        None => is_admin(),
    };

    json!({
        "meta": {
            "tool_version": env!("CARGO_PKG_VERSION"),
            "started": started.format("%Y-%m-%dT%H:%M:%S").to_string(),
            "is_admin": is_admin_value,
            "user": crate::ntpath::known("USERNAME"),
            "computer": crate::ntpath::known("COMPUTERNAME"),
            "userprofile": crate::ntpath::known("USERPROFILE"),
            "days": days,
            "timings": timings,
            "self_pid": std::process::id(),
            "language": vigil_i18n::language(),
        },
        "processes": section("processes", "processes"),
        "services": section("services", "services"),
        "drivers": section("services", "drivers"),
        "tasks": section("tasks", "tasks"),
        "network": whole("network", json!({})),
        "system": system,
        "events": whole("events", json!({})),
        "autoruns": whole("autoruns", json!([])),
        "programs": whole("programs", json!([])),
        "extensions": whole("extensions", json!([])),
        "sysconfig": sysconfig,
        "files": {},
        "notes": notes,
    })
}
