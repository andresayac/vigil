//! Reads the fingerprint of this computer: the light reads, with nothing that starts a process.

use std::collections::BTreeMap;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use super::compare::microsoft_task;
use super::drivers::{driver_print, vulnerable_print};
use super::fingerprint::{BitsPrint, FINGERPRINT_VERSION, Fingerprint, ServicePrint, StartupPrint, TaskPrint};
use super::hosts::{hosts_path, read_hosts};
use super::logs::{WindowsLogs, read_events};
use super::network::network_print;
use super::now_ms;

/// The most scheduled task files read per check (a bound, not an expected size).
const MAX_TASKS: usize = 5000;

/// BITS jobs are read at most this often, and only while the BITS service already runs.
pub const BITS_EVERY_MS: i64 = 5 * 60 * 1000;

/// Ports of remote-access services, with the name shown in alerts.
pub const REMOTE_PORTS: [(u16, &str); 7] = [
    (22, "SSH"),
    (23, "Telnet"),
    (3389, "Remote Desktop"),
    (5900, "VNC"),
    (5938, "TeamViewer"),
    (5985, "WinRM"),
    (5986, "WinRM (HTTPS)"),
];

/// Reads the fingerprint now (a fraction of a second; no PowerShell, no external tool). Task files
/// that did not change since `previous` are not read again.
pub fn read_fingerprint(elevated: bool, previous: &Fingerprint) -> Fingerprint {
    let (tasks, task_files) = if elevated {
        match read_tasks(&tasks_root(), previous.task_files.as_ref()) {
            Some((names, files)) => (Some(names), Some(files)),
            None => (None, None),
        }
    } else {
        (None, None)
    };
    let (events, event_hits, logs_hidden) = read_events(&WindowsLogs, &previous.events, now_ms());
    let (bits, bits_read, bits_all_users) = read_bits(elevated, previous.bits_read, now_ms());
    let drivers = vigil_sys::hooks::drivers();
    Fingerprint {
        startup: startup_print(),
        services: vigil_sys::services::list_light().ok().map(|list| service_print(&list)),
        tasks,
        task_files,
        security: Some(security_print()),
        ports: vigil_sys::net::listening_tcp().ok().map(|c| port_print(&c)),
        ports_absent: BTreeMap::new(),
        version: FINGERPRINT_VERSION,
        hooks: vigil_sys::hooks::read(&vigil_sys::hooks::default_sources()),
        vulnerable_drivers: drivers.as_deref().and_then(vulnerable_print),
        drivers: drivers.as_deref().map(driver_print),
        hosts: read_hosts(&hosts_path(), previous.hosts.as_ref()),
        network: network_print(),
        events,
        wmi_seen: Vec::new(),
        event_hits,
        logs_hidden,
        absent: BTreeMap::new(),
        bits,
        bits_read,
        bits_all_users,
    }
}

/// The BITS jobs that run a program, every [`BITS_EVERY_MS`] and only while the BITS service
/// already runs (creating the BITS object would start it). `None` when not read this time.
fn read_bits(elevated: bool, last: i64, now: i64) -> (Option<BTreeMap<String, BitsPrint>>, i64, bool) {
    if (0..BITS_EVERY_MS).contains(&(now - last)) || vigil_sys::bits::service_running() != Some(true) {
        return (None, last, false);
    }
    match vigil_sys::bits::list(elevated) {
        Ok(found) => (Some(bits_print(&found.jobs)), now, found.all_users),
        Err(_) => (None, last, false),
    }
}

pub fn bits_print(jobs: &[vigil_sys::bits::BitsJob]) -> BTreeMap<String, BitsPrint> {
    jobs.iter()
        .filter(|job| !job.notify_program.is_empty())
        .map(|job| {
            (
                job.id.clone(),
                BitsPrint {
                    name: job.name.clone(),
                    program: job.notify_program.clone(),
                    parameters: job.notify_parameters.clone(),
                    owner: job.owner.clone(),
                },
            )
        })
        .collect()
}

/// The startup entries; `None` when a key or folder could not be read completely.
fn startup_print() -> Option<BTreeMap<String, StartupPrint>> {
    let (entries, complete) = vigil_sys::startup::list_checked(true);
    complete.then(|| {
        entries
            .into_iter()
            // Vigil's own sign-in entry (Settings > Start with Windows) is not news.
            .filter(|e| !e.own)
            .map(|e| {
                (
                    e.id,
                    StartupPrint {
                        name: e.name,
                        command: e.command,
                        location: e.location,
                        enabled: e.enabled,
                    },
                )
            })
            .collect()
    })
}

/// The services, without the per-sign-in copies of per-user services.
pub fn service_print(list: &[vigil_sys::services::ServiceConfig]) -> BTreeMap<String, ServicePrint> {
    list.iter()
        .filter(|s| !s.user_instance)
        .map(|s| {
            (
                s.name.to_lowercase(),
                ServicePrint {
                    display: s.display_name.clone(),
                    start: s.start_type.clone(),
                    path: s.path.clone(),
                    dll: s.dll.clone(),
                },
            )
        })
        .collect()
}

/// Listening remote-access ports bound to every interface (`0.0.0.0` or `[::]`).
pub fn port_print(connections: &[vigil_sys::net::Connection]) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for c in connections {
        if c.state != "LISTEN" || !c.protocol.starts_with("TCP") {
            continue;
        }
        let Some((address, port)) = c.local.rsplit_once(':') else {
            continue;
        };
        let Ok(port) = port.parse::<u16>() else { continue };
        if !matches!(address, "0.0.0.0" | "[::]") || !REMOTE_PORTS.iter().any(|(p, _)| *p == port) {
            continue;
        }
        let slot = out.entry(format!("tcp:{port}")).or_insert_with(String::new);
        if slot.is_empty() {
            *slot = c.process.clone();
        }
    }
    out
}

/// The Windows folder. From Windows (`GetSystemWindowsDirectoryW`), not `%SystemRoot%`, which a user's environment can override.
pub(super) fn windows_folder() -> PathBuf {
    vigil_sys::paths::windows_dir()
}

fn tasks_root() -> PathBuf {
    windows_folder().join(r"System32\Tasks")
}

/// The scheduled task names outside `\Microsoft\` (lower-case path -> `\Folder\Name`).
/// `None` when the folder cannot be read.
#[cfg(test)]
pub(super) fn task_files(root: &Path) -> Option<BTreeMap<String, String>> {
    read_tasks(root, None).map(|(names, _)| names)
}

pub(super) fn modified_ms(meta: &std::fs::Metadata) -> i64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// Every task file under `root`: the names outside `\Microsoft\`, and each file's print. A file
/// whose size and time match `previous` keeps its print without being read.
pub(super) fn read_tasks(
    root: &Path,
    previous: Option<&BTreeMap<String, TaskPrint>>,
) -> Option<(BTreeMap<String, String>, BTreeMap<String, TaskPrint>)> {
    const REPARSE_POINT: u32 = 0x400;
    let windows = format!("{}\\", windows_folder().display()).to_lowercase();
    let mut names = BTreeMap::new();
    let mut files = BTreeMap::new();
    // Freshly read task files outside \Microsoft\ that run only Windows programs: key -> programs.
    let mut candidates: Vec<(String, Vec<String>)> = Vec::new();
    std::fs::read_dir(root).ok()?;
    let mut pending = vec![(root.to_path_buf(), String::new())];
    while let Some((folder, prefix)) = pending.pop() {
        let Ok(entries) = std::fs::read_dir(&folder) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let Ok(meta) = entry.metadata() else { continue };
            if meta.file_attributes() & REPARSE_POINT != 0 {
                continue;
            }
            let path = format!("{prefix}\\{name}");
            if meta.is_dir() {
                pending.push((entry.path(), path));
                continue;
            }
            if files.len() >= MAX_TASKS {
                continue;
            }
            let key = path.to_lowercase();
            if !microsoft_task(&key) {
                names.insert(key.clone(), path.clone());
            }
            let (size, modified) = (meta.len(), modified_ms(&meta));
            let print = match previous.and_then(|p| p.get(&key)) {
                Some(before) if before.size == size && before.modified == modified => before.clone(),
                _ => {
                    let text = std::fs::read(entry.path())
                        .map(|bytes| vigil_sys::tasks::decode_task_file(&bytes))
                        .unwrap_or_default();
                    let actions = vigil_sys::tasks::file_actions(&path, &text);
                    let outside = actions
                        .programs
                        .iter()
                        .find(|p| !p.to_lowercase().starts_with(&windows))
                        .cloned()
                        .unwrap_or_default();
                    if !microsoft_task(&key)
                        && outside.is_empty()
                        && !actions.programs.is_empty()
                        && actions.programs.len() == actions.summary.lines().count()
                        && !actions.programs.iter().any(|p| vigil_sys::startup::is_host(p))
                    {
                        candidates.push((key.clone(), actions.programs.clone()));
                    }
                    TaskPrint {
                        path: path.clone(),
                        size,
                        modified,
                        actions: actions.summary,
                        outside,
                        windows_own: false,
                    }
                }
            };
            files.insert(key, print);
        }
    }
    mark_windows_own(&mut files, &candidates);
    Some((names, files))
}

/// Sets `windows_own` on the candidates whose programs are all Microsoft-signed.
fn mark_windows_own(files: &mut BTreeMap<String, TaskPrint>, candidates: &[(String, Vec<String>)]) {
    let mut programs: Vec<String> = candidates.iter().flat_map(|(_, p)| p.iter().cloned()).collect();
    programs.sort_by_key(|p| p.to_lowercase());
    programs.dedup_by(|a, b| a.eq_ignore_ascii_case(b));
    if programs.is_empty() {
        return;
    }
    let checked = vigil_actions::verify_signatures(&programs);
    let signed = |program: &String| {
        programs
            .iter()
            .position(|p| p.eq_ignore_ascii_case(program))
            .and_then(|i| checked.get(i))
            .is_some_and(|info| vigil_actions::is_microsoft_signed(info.as_ref()))
    };
    for (key, list) in candidates {
        if list.iter().all(signed)
            && let Some(print) = files.get_mut(key)
        {
            print.windows_own = true;
        }
    }
}

const POLICY_FIREWALL: &str = r"HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall";

const FIREWALL: &str = r"HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy";

fn dword(key: &str, value: &str) -> Option<i64> {
    vigil_actions::reg_read(key, value)
        .ok()
        .flatten()
        .and_then(|v| v.get("data").and_then(serde_json::Value::as_i64))
}

/// The security switches from the registry (readable by standard users; group policy wins).
fn security_print() -> BTreeMap<String, bool> {
    let mut out = BTreeMap::new();
    let defender_off = [
        r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection",
        r"HKLM\SOFTWARE\Microsoft\Windows Defender\Real-Time Protection",
    ]
    .iter()
    .find_map(|key| dword(key, "DisableRealtimeMonitoring"))
    .unwrap_or(0);
    out.insert("defender".to_string(), defender_off == 0);
    for (switch, policy, profile) in [
        ("firewall.domain", "DomainProfile", "DomainProfile"),
        ("firewall.private", "PrivateProfile", "StandardProfile"),
        ("firewall.public", "PublicProfile", "PublicProfile"),
    ] {
        let on = dword(&format!(r"{POLICY_FIREWALL}\{policy}"), "EnableFirewall")
            .or_else(|| dword(&format!(r"{FIREWALL}\{profile}"), "EnableFirewall"));
        if let Some(on) = on {
            out.insert(switch.to_string(), on != 0);
        }
    }
    if let Some(lua) = dword(
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
        "EnableLUA",
    ) {
        out.insert("uac".to_string(), lua != 0);
    }
    let deny = dword(
        r"HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services",
        "fDenyTSConnections",
    )
    .or_else(|| {
        dword(
            r"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server",
            "fDenyTSConnections",
        )
    });
    if let Some(deny) = deny {
        out.insert("rdp".to_string(), deny != 0);
    }
    // Tamper protection: 1 or 5 on, 0 or 4 off; the value exists once Defender has set it.
    if let Some(tamper) = dword(r"HKLM\SOFTWARE\Microsoft\Windows Defender\Features", "TamperProtection") {
        out.insert("defender.tamper".to_string(), tamper & 1 == 1);
    }
    let policy = r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender";
    if let Some(off) = dword_or(policy, "DisableAntiSpyware", 0) {
        out.insert("defender.policy".to_string(), off != 1);
    }
    let wdigest = r"HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest";
    if let Some(keep) = dword_or(wdigest, "UseLogonCredential", 0) {
        out.insert("wdigest".to_string(), keep != 1);
    }
    if let Some(ppl) = dword_or(r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa", "RunAsPPL", 0) {
        out.insert("lsa".to_string(), matches!(ppl, 1 | 2));
    }
    out
}

/// A DWORD, `default` when the value does not exist, `None` when it cannot be read.
fn dword_or(key: &str, value: &str, default: i64) -> Option<i64> {
    match vigil_actions::reg_read(key, value) {
        Ok(Some(v)) => v.get("data").and_then(serde_json::Value::as_i64),
        Ok(None) => Some(default),
        Err(_) => None,
    }
}
