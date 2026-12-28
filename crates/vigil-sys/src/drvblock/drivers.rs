//! The drivers on this computer, compared with the blocklist.

use serde::Serialize;
use std::collections::{BTreeMap, HashSet};
use std::sync::{Mutex, PoisonError};

use crate::reliability::{LogReader, Record};
use crate::util::from_wide;
use windows::Win32::System::ProcessStatus::{EnumDeviceDrivers, GetDeviceDriverFileNameW};

use super::hashes::{AuthHashes, file_hashes, original_name};
use super::policy::{Hit, PolicyInfo, Rules, read_policy, windows_dir};
use super::{MAX_DRIVERS, MAX_EVENTS};

/// The files of the drivers loaded now, as full paths; `None` when Windows does not tell (recent
/// Windows versions keep this from processes that are not elevated).
pub fn loaded_drivers() -> Option<Vec<String>> {
    let mut bases = vec![std::ptr::null_mut(); 1024];
    let mut needed = 0u32;
    for _ in 0..3 {
        let bytes = (bases.len() * std::mem::size_of::<*mut core::ffi::c_void>()) as u32;
        // SAFETY: `bases` is writable for `bytes` bytes; `needed` receives the size required.
        unsafe { EnumDeviceDrivers(bases.as_mut_ptr(), bytes, &mut needed) }.ok()?;
        let count = needed as usize / std::mem::size_of::<*mut core::ffi::c_void>();
        if count <= bases.len() {
            bases.truncate(count);
            break;
        }
        bases.resize(count.min(16_384), std::ptr::null_mut());
    }
    let windows = windows_dir();
    let mut out = Vec::new();
    for base in bases.iter().filter(|b| !b.is_null()) {
        let mut name = [0u16; 1024];
        // SAFETY: `base` came from EnumDeviceDrivers; `name` is writable for its length.
        let len = unsafe { GetDeviceDriverFileNameW(*base, &mut name) } as usize;
        if len == 0 {
            continue;
        }
        out.push(crate::netcfg::driver_file(
            &from_wide(&name[..len.min(name.len())]),
            &windows,
        ));
    }
    (!out.is_empty()).then_some(out)
}

/// A driver the blocklist names.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Match {
    /// Full path of the file.
    pub path: String,
    /// The driver service that loads it ("" when only seen loaded).
    pub service: String,
    /// The service's start type ("boot", "system", "auto", "demand", "disabled" or "").
    pub start: String,
    /// Loaded now (`None`: unknown).
    pub loaded: Option<bool>,
    /// "hash" or "name".
    pub rule: String,
    /// Authenticode SHA-256 (hex).
    pub sha256: String,
}

/// A driver Windows refused to load (or would have, in audit mode), from the code integrity log.
#[derive(Debug, Clone, Default, Serialize)]
pub struct BlockedEvent {
    pub time_ms: i64,
    pub event_id: u32,
    pub file: String,
    pub process: String,
    pub policy: String,
    /// The event was written in audit mode: the driver loaded, but would have been blocked.
    pub audit: bool,
}

/// The blocklist check of the drivers on this computer.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Report {
    /// The installed policy (`None`: there is none, or it could not be read; see `policy_error`).
    pub policy: Option<PolicyInfo>,
    pub policy_error: String,
    /// Driver files hashed.
    pub checked: usize,
    /// Driver files that could not be read.
    pub unreadable: usize,
    /// Whether the list of loaded drivers was readable.
    pub loaded_known: bool,
    pub matches: Vec<Match>,
    pub events: Vec<BlockedEvent>,
    /// Whether the code integrity log was readable.
    pub events_readable: bool,
}

pub(super) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Every driver file the service database names, plus the loaded ones, with their services.
fn driver_files(loaded: Option<&[String]>) -> BTreeMap<String, (String, String, String)> {
    let windows = windows_dir();
    let mut files: BTreeMap<String, (String, String, String)> = BTreeMap::new();
    for driver in crate::hooks::drivers().unwrap_or_default() {
        let path = if driver.path.trim().is_empty() {
            format!(r"{windows}\System32\drivers\{}.sys", driver.name)
        } else {
            crate::netcfg::driver_file(&driver.path, &windows)
        };
        files
            .entry(path.to_lowercase())
            .or_insert((path, driver.name.clone(), driver.start.clone()));
    }
    for path in loaded.unwrap_or_default() {
        files
            .entry(path.to_lowercase())
            .or_insert((path.clone(), String::new(), String::new()));
    }
    files
}

/// One hashed driver file: its index in the list, and its hashes and verdict (`None`: unreadable).
type Checked = (usize, Option<(AuthHashes, Option<Hit>)>);

/// Hashes every driver file in parallel (bounded) and checks it against the rules.
pub fn check_drivers(rules: &Rules) -> Report {
    let loaded = loaded_drivers();
    let loaded_set: Option<HashSet<String>> = loaded
        .as_ref()
        .map(|list| list.iter().map(|p| p.to_lowercase()).collect());
    let files: Vec<(String, (String, String, String))> =
        driver_files(loaded.as_deref()).into_iter().take(MAX_DRIVERS).collect();
    let next = std::sync::atomic::AtomicUsize::new(0);
    let results: Mutex<Vec<Checked>> = Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                loop {
                    let index = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Some((_, (path, _, _))) = files.get(index) else {
                        break;
                    };
                    let outcome = file_hashes(path).map(|hashes| {
                        let name = if rules.has_name_rules() {
                            original_name(path)
                        } else {
                            None
                        };
                        (hashes, rules.check(&hashes, name.as_deref()))
                    });
                    results
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .push((index, outcome));
                }
            });
        }
    });
    let mut results = results.into_inner().unwrap_or_else(PoisonError::into_inner);
    results.sort_by_key(|(index, _)| *index);
    let mut report = Report {
        loaded_known: loaded_set.is_some(),
        ..Report::default()
    };
    for (index, outcome) in results {
        let Some((key, (path, service, start))) = files.get(index) else {
            continue;
        };
        match outcome {
            None => report.unreadable += 1,
            Some((hashes, hit)) => {
                report.checked += 1;
                if let Some(hit) = hit {
                    report.matches.push(Match {
                        path: path.clone(),
                        service: service.clone(),
                        start: start.clone(),
                        loaded: loaded_set.as_ref().map(|set| set.contains(key)),
                        rule: match hit {
                            Hit::Hash => "hash".into(),
                            Hit::Name => "name".into(),
                        },
                        sha256: hex(&hashes.sha256),
                    });
                }
            }
        }
    }
    report
}

/// The code integrity events of the last `days` days about drivers blocked by a policy (3023: a
/// revoked or listed driver; 3077 enforced, 3076 audit). `None` when the log cannot be read.
pub fn blocked_events(days: u32) -> Option<Vec<BlockedEvent>> {
    let ms = u64::from(days.max(1)) * 86_400_000;
    let query = format!(
        "*[System[(EventID=3023 or EventID=3076 or EventID=3077) and TimeCreated[timediff(@SystemTime) <= {ms}]]]"
    );
    let mut reader = LogReader::default();
    let (events, _) = reader
        .query("Microsoft-Windows-CodeIntegrity/Operational", &query, false)
        .ok()?;
    Some(
        events
            .iter()
            .filter_map(|(xml, _)| blocked_event(xml))
            .take(MAX_EVENTS)
            .collect(),
    )
}

/// One code integrity event about a driver; `None` for events about other files.
pub fn blocked_event(xml: &str) -> Option<BlockedEvent> {
    let record = Record::parse(xml)?;
    let field = |names: &[&str]| {
        names
            .iter()
            .map(|n| record.get(n, usize::MAX))
            .find(|v| !v.is_empty())
            .unwrap_or("")
            .to_string()
    };
    let file = field(&["File Name", "FileNameBuffer", "FileName"]);
    let event_id = record.event_id;
    // 3076/3077 are written for any file a policy checks; keep the drivers.
    if event_id != 3023 && !file.to_lowercase().ends_with(".sys") {
        return None;
    }
    Some(BlockedEvent {
        time_ms: record.time_ms,
        event_id,
        file,
        process: field(&["Process Name", "ProcessNameBuffer", "ProcessName"]),
        policy: field(&["PolicyName", "Policy Name"]),
        audit: event_id == 3076,
    })
}

/// The whole check for a scan: the policy, the drivers and the log.
pub fn scan(days: u32) -> Report {
    let policy = read_policy();
    let mut report = match &policy {
        // Only a list signed by Microsoft accuses drivers; any other one is described, not used.
        Ok(Some(policy)) => {
            let mut report = match policy.trusted_rules() {
                Some(rules) => check_drivers(rules),
                None => Report::default(),
            };
            report.policy = Some(policy.info.clone());
            report
        }
        Ok(None) => Report {
            policy_error: "missing".into(),
            ..Report::default()
        },
        Err(e) => Report {
            policy_error: e.clone(),
            ..Report::default()
        },
    };
    match blocked_events(days) {
        Some(events) => {
            report.events = events;
            report.events_readable = true;
        }
        None => report.events_readable = false,
    }
    report
}
