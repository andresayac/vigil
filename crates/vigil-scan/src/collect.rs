//! Inventory collection. Everything here is READ-ONLY: nothing in this module changes the system.
//!
//! The PowerShell collectors are embedded in the binary and handed to PowerShell through its
//! standard input, their results read back from its standard output: nothing they run or produce
//! ever sits in a folder the user can write (the scan usually runs elevated). The rest (startup
//! entries, programs, browser extensions, configuration) is read directly from the registry and
//! the file system.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Mutex, mpsc};
use std::time::Instant;

use chrono::Local;
use serde_json::{Map, Value, json};

use crate::lenient::{Get, list, lower, round_to, truthy};
use vigil_i18n::{tl, tr};

// --------------------------------------------------------------------------- signatures

/// Signature and version information for each path. Result key: the lower-cased path.
pub(crate) fn collect_signatures(paths: &[String], cancel: &AtomicBool) -> Result<Map<String, Value>, String> {
    let unique: Vec<&String> = paths
        .iter()
        .filter(|p| !p.is_empty())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    if unique.is_empty() {
        return Ok(Map::new());
    }
    // One PowerShell per 40 files, at most 4: measured on a 16-thread machine, 8 instances were
    // slower than 4 (catalog lookups contend), so the cache, not more instances, is what helps.
    let workers = (unique.len() / 40 + 1).clamp(1, 4);
    let chunks: Vec<Vec<&String>> = (0..workers)
        .map(|i| unique.iter().skip(i).step_by(workers).copied().collect())
        .collect();
    let outcomes: Vec<Result<Value, String>> = std::thread::scope(|scope| {
        let handles: Vec<_> = chunks
            .iter()
            .map(|chunk| {
                scope.spawn(move || {
                    // The paths go with the script, never through a file a user could change.
                    let text = chunk.iter().map(|s| s.as_str()).collect::<Vec<_>>().join("\n");
                    run_collector("signatures", &[], Some(&text), 900, cancel)
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| {
                h.join()
                    .unwrap_or_else(|_| Err(tr!("signatures: the collector failed")))
            })
            .collect()
    });
    let mut results = Map::new();
    for outcome in outcomes {
        let data = outcome?;
        for info in list(data.at("files")) {
            let key = lower(&info.get("path").map(crate::lenient::str_of).unwrap_or_default());
            results.insert(key, info.clone());
        }
    }
    Ok(results)
}

// --------------------------------------------------------------------------- process paths and privileges

#[cfg(windows)]
mod native {
    use windows::Wdk::System::SystemInformation::{NtQuerySystemInformation, SYSTEM_INFORMATION_CLASS};
    use windows::Win32::Storage::FileSystem::{GetLogicalDriveStringsW, QueryDosDeviceW};
    use windows::Win32::UI::Shell::IsUserAnAdmin;
    use windows::core::PCWSTR;

    const SYSTEM_PROCESS_ID_INFORMATION: i32 = 0x58;

    #[repr(C)]
    struct RawUnicodeString {
        length: u16,
        maximum_length: u16,
        buffer: usize,
    }

    #[repr(C)]
    struct ProcessIdInformation {
        process_id: usize,
        image_name: RawUnicodeString,
    }

    pub(crate) fn is_admin() -> bool {
        // SAFETY: no arguments; returns a BOOL.
        unsafe { IsUserAnAdmin() }.as_bool()
    }

    /// Gets the image path of any process by PID without opening it. Win32_Process does not give a
    /// non-privileged user the path of SYSTEM or elevated processes; this kernel query does.
    pub(crate) struct PathResolver {
        devices: Vec<(String, String)>,
    }

    impl PathResolver {
        pub(crate) fn new() -> Self {
            let mut drives = vec![0u16; 1024];
            // SAFETY: the buffer is writable for its whole length.
            let length = unsafe { GetLogicalDriveStringsW(Some(&mut drives)) } as usize;
            let mut devices = Vec::new();
            for drive in drives[..length.min(drives.len())].split(|&u| u == 0) {
                let drive = String::from_utf16_lossy(drive);
                let letter = drive.trim_end_matches('\\');
                if letter.is_empty() {
                    continue;
                }
                let name: Vec<u16> = letter.encode_utf16().chain(std::iter::once(0)).collect();
                let mut target = vec![0u16; 1024];
                // SAFETY: `name` is NUL-terminated; `target` is writable for its whole length.
                let written = unsafe { QueryDosDeviceW(PCWSTR(name.as_ptr()), Some(&mut target)) };
                if written > 0 {
                    let end = target.iter().position(|&u| u == 0).unwrap_or(target.len());
                    devices.push((
                        format!("{}\\", String::from_utf16_lossy(&target[..end]).to_lowercase()),
                        format!("{letter}\\"),
                    ));
                }
            }
            Self { devices }
        }

        pub(crate) fn path_for(&self, pid: i64) -> Option<String> {
            if pid <= 4 {
                return None;
            }
            let mut units = vec![0u16; 0x7FFF];
            let mut info = ProcessIdInformation {
                process_id: usize::try_from(pid).ok()?,
                image_name: RawUnicodeString {
                    length: 0,
                    maximum_length: 0xFFFE,
                    buffer: units.as_mut_ptr() as usize,
                },
            };
            // SAFETY: `info` is a valid SYSTEM_PROCESS_ID_INFORMATION whose name buffer (`units`,
            // 0xFFFE bytes) stays alive and writable for the duration of the call.
            let status = unsafe {
                NtQuerySystemInformation(
                    SYSTEM_INFORMATION_CLASS(SYSTEM_PROCESS_ID_INFORMATION),
                    (&mut info as *mut ProcessIdInformation).cast(),
                    size_of::<ProcessIdInformation>() as u32,
                    std::ptr::null_mut(),
                )
            };
            let length = (info.image_name.length as usize / 2).min(units.len());
            if status.0 < 0 || length == 0 {
                return None;
            }
            let nt_path = String::from_utf16_lossy(&units[..length]);
            let low = nt_path.to_lowercase();
            for (device, letter) in &self.devices {
                if low.starts_with(device.as_str()) {
                    return Some(format!(
                        "{letter}{}",
                        crate::lenient::skip(&nt_path, device.chars().count())
                    ));
                }
            }
            // Processes without a file (Registry, Memory Compression...) or volumes without a drive letter.
            nt_path.starts_with('\\').then_some(nt_path)
        }
    }
}

#[cfg(not(windows))]
mod native {
    pub(crate) fn is_admin() -> bool {
        false
    }
    pub(crate) struct PathResolver;
    impl PathResolver {
        pub(crate) fn new() -> Self {
            Self
        }
        pub(crate) fn path_for(&self, _pid: i64) -> Option<String> {
            None
        }
    }
}

pub(crate) use native::is_admin;

mod autoruns;
mod extensions;
mod powershell;
mod programs;
mod sysconfig;
#[cfg(test)]
mod tests;

pub(crate) use autoruns::{collect_autoruns, list_startup_files};
pub(crate) use extensions::{collect_extensions, localized, read_json};
pub(crate) use powershell::{ChildError, Finished, powershell_path, read_text, run_child};
use powershell::{LEGACY_COLLECTORS_BEFORE, own_command_tail, own_script_hashes, run_collector};
pub(crate) use programs::collect_programs;
pub(crate) use sysconfig::collect_sysconfig;

/// Fills in the path of processes that WMI hides from a non-privileged user.
fn fill_process_paths(processes: &mut [Value]) -> usize {
    let resolver = native::PathResolver::new();
    let mut filled = 0;
    for proc in processes.iter_mut() {
        if truthy(proc.at("path")) {
            continue;
        }
        let pid = crate::lenient::int_of(proc.at("pid"));
        if let Some(path) = resolver.path_for(pid).filter(|p| !p.starts_with('\\'))
            && let Some(map) = proc.as_object_mut()
        {
            map.insert("path".into(), json!(path));
            map.insert("path_source".into(), json!("kernel"));
            filled += 1;
        }
    }
    filled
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
        ("processes", |_, _, cancel| {
            run_collector("processes", &[], None, 300, cancel)
        }),
        ("services", |_, _, cancel| {
            run_collector("services", &[], None, 300, cancel)
        }),
        ("tasks", |_, _, cancel| run_collector("tasks", &[], None, 300, cancel)),
        ("network", |_, _, cancel| {
            run_collector("network", &[], None, 300, cancel)
        }),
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
                ("LegacyBefore", LEGACY_COLLECTORS_BEFORE.to_string()),
            ];
            run_collector("events", &params, None, 600, cancel)
        }),
        ("autoruns", |_, _, _| Ok(Value::Array(collect_autoruns()))),
        ("programs", |_, _, _| Ok(Value::Array(collect_programs()))),
        ("extensions", |_, _, _| Ok(Value::Array(collect_extensions()))),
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
    let mut processes = section("processes", "processes");
    let filled = processes.as_array_mut().map_or(0, |list| fill_process_paths(list));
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
            "paths_filled_from_kernel": filled,
            "self_pid": std::process::id(),
            "language": vigil_i18n::language(),
        },
        "processes": processes,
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
