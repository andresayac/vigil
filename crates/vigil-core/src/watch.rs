//! Background watch: Vigil keeps an eye on the places malware uses to stay on a computer.
//!
//! Once a minute a background thread reads a small fingerprint of the computer and compares it
//! with the last one:
//!
//! - startup entries (the Run keys, the Run keys set by policy and the Startup folders, as the
//!   Startup apps page lists them);
//! - services: new ones, a start type changed to automatic, a changed program or svchost DLL. The
//!   per-sign-in copies of per-user services (`CDPUserSvc_4a5b2`) are left out: their names change
//!   at every sign-in, and their template is watched;
//! - scheduled tasks (only when elevated, because standard users cannot read `System32\Tasks`):
//!   new tasks outside `\Microsoft\`, and tasks whose actions changed. Under `\Microsoft\` only a new
//!   task or a changed action that runs a program outside the Windows folder is news (Windows
//!   updates rewrite those tasks all the time);
//! - the security switches: Defender real-time protection, the three firewall profiles, UAC and
//!   Remote Desktop (registry reads, no PowerShell);
//! - remote-access ports (SSH, Telnet, Remote Desktop, VNC, TeamViewer, WinRM) listening on every
//!   network interface, and the program listening. A port counts as closed only after it has been
//!   gone for several checks, so a listener that restarts is not reported again;
//! - the registry places Windows reads to load or run something (`vigil_sys::hooks`): image
//!   hijacks, Winlogon, AppInit and AppCert DLLs, BootExecute, the LSA packages, per-user class
//!   handlers used to bypass UAC, the .NET profiler variables, NetSh helpers, print monitors, time
//!   providers and Microsoft Defender exclusions (those only when readable: standard users cannot
//!   read the non-policy exclusion keys);
//! - kernel and file system drivers: a new one, or a driver file that moved outside the Windows
//!   driver folders (driver updates inside them are not news);
//! - the hosts file: its size and time each check, its contents only when they changed;
//! - each connected adapter's DNS servers and the WinHTTP and user proxies (`vigil_sys::netcfg`):
//!   servers the network hands out changing is information, servers set by hand or a new proxy
//!   is worth a look, and an adapter appearing or going away is a network change, not news;
//! - a few Windows log events (`vigil_sys::watchlog`), read from where the last check stopped:
//!   a service installed, a log cleared, a new account or administrator, a scheduled task created,
//!   Microsoft Defender detections and changes, and new permanent WMI subscriptions. They catch
//!   changes undone within the minute; an event that a fingerprint section already reports is not
//!   reported twice. Logs this copy cannot read (the Security log without administrator rights)
//!   are skipped and named in the status.
//!
//! Each difference becomes an alert. The fingerprint is saved, so changes made while Vigil was
//! closed are reported at the next start. The watch only reads: nothing is ever changed. Every
//! read is the light one (no version resources, signatures, descriptions or process paths), and a
//! section that could not be read completely is skipped, never taken as "everything was removed".
//!
//! The state lives in `%LOCALAPPDATA%\Vigil\watch\watch.json` for elevated and standard runs
//! alike, so the copy started in the tray at sign-in (standard rights) and an elevated window show
//! the same alerts. Only one copy runs the checks and owns the tray icon (a named mutex decides);
//! the other refreshes its window when the file changes. The folder is the user's, so it is opened
//! by handle and never through a link (see `userdir`), every change takes a lock shared by both
//! copies, and the file is replaced by a flushed temporary file and a rename.

use std::collections::BTreeMap;
use std::io;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use vigil_i18n::tr;

use vigil_sys::watchlog::LogEvent;

use crate::userdir::Dir;

/// How often the fingerprint is compared.
pub const INTERVAL: Duration = Duration::from_secs(60);
/// How often a window looks whether the other copy of Vigil changed the saved state.
pub const REFRESH: Duration = Duration::from_secs(3);
/// The most alerts kept (the oldest are dropped first).
pub const MAX_ALERTS: usize = 200;
/// Unread critical alerts are never dropped to make room, up to this many alerts in all.
pub const MAX_KEPT: usize = 400;
/// Notifications closer together than this are grouped into one.
pub const TOAST_GAP_MS: u64 = 2 * 60 * 1000;
/// "Pause notifications for 1 hour".
pub const PAUSE_MS: i64 = 60 * 60 * 1000;
/// The most scheduled task files read per check (a bound, not an expected size).
const MAX_TASKS: usize = 5000;
/// A listening port counts as closed after this many checks in a row without it.
pub const PORT_GRACE: u32 = 5;
/// How long an item that disappeared from a section read by the watch is still remembered: one
/// that comes back within this time is not news (a service its own permissions hide from the
/// listing now and then, a driver or task briefly unreadable). After it, the item is forgotten
/// and a return is reported as new.
pub const ABSENT_GRACE_MS: i64 = 7 * 24 * 60 * 60 * 1000;
/// An item missing for at least this long that comes back is reported ("came back"): only a quick
/// flap stays quiet. Services are left out (some hide from the list now and then; see
/// [`came_back`]).
pub const COMEBACK_MS: i64 = 5 * 60 * 1000;
/// BITS jobs are read at most this often, and only while the BITS service already runs.
pub const BITS_EVERY_MS: i64 = 5 * 60 * 1000;
/// The fingerprint's format. 2: Run keys set by policy are read (entries found there by the first
/// check of a newer Vigil are not news). 3: hook values, drivers, the hosts file and log marks
/// (new sections: the first check that reads them only records them).
pub const FINGERPRINT_VERSION: u32 = 3;
/// The most events read from one log per check (the next check goes on from there).
const MAX_EVENTS: usize = 50;
/// The most alerts made from log events per check; the rest are counted in one alert.
const MAX_EVENT_ALERTS: usize = 25;
/// The most WMI subscription hashes remembered.
const MAX_WMI_SEEN: usize = 200;
/// The hosts file is read up to this size.
const MAX_HOSTS: u64 = 4 * 1024 * 1024;
/// How long a change waits for the other copy of Vigil to finish its own. Generous: a save may
/// retry its rename for a few seconds while an antivirus has the file open, and a change must not
/// be lost because the other copy was slow.
const LOCK_WAIT: Duration = Duration::from_secs(30);
const FILE: &str = "watch.json";
const DAMAGED: &str = "watch.json.bad";
const LOCK: &str = "watch.lock";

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

// ------------------------------------------------------------------------------------ settings

/// The watch settings (Settings > Background watch).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, rename_all = "camelCase")]
pub struct WatchSettings {
    /// The checks run (the tray's Pause / Resume watching).
    pub watching: bool,
    /// Closing the window keeps Vigil watching in the tray; off: closing quits.
    pub close_to_tray: bool,
    pub notify_startup: bool,
    pub notify_services: bool,
    pub notify_tasks: bool,
    pub notify_security: bool,
    pub notify_ports: bool,
    /// Hook values, drivers, the hosts file, DNS servers and proxies.
    pub notify_hooks: bool,
    /// Events read from the Windows logs.
    pub notify_events: bool,
    /// The "Vigil keeps watching in the tray" notice was shown once.
    pub tray_notice_shown: bool,
    /// Automatic scans (`crate::autoscan`): "off", "daily" or "weekly".
    pub scan_schedule: String,
    /// The day of a weekly scan: 1 = Monday … 7 = Sunday.
    pub scan_day: u8,
    /// The time of the scan, "HH:MM" in local time.
    pub scan_time: String,
    /// Check GitHub for a newer Vigil once a day (`crate::version_check`); off by default.
    pub update_check: bool,
    /// The first-run welcome was shown (in any copy of Vigil).
    pub welcome_shown: bool,
}

impl Default for WatchSettings {
    fn default() -> Self {
        Self {
            watching: true,
            close_to_tray: true,
            notify_startup: true,
            notify_services: true,
            notify_tasks: true,
            notify_security: true,
            notify_ports: true,
            notify_hooks: true,
            notify_events: true,
            tray_notice_shown: false,
            scan_schedule: "off".into(),
            scan_day: 1,
            scan_time: "12:30".into(),
            update_check: false,
            welcome_shown: false,
        }
    }
}

impl WatchSettings {
    /// Whether alerts of this kind raise a notification.
    pub fn notifies(&self, kind: &str) -> bool {
        match kind {
            "startup" => self.notify_startup,
            "service" => self.notify_services,
            "task" => self.notify_tasks,
            "security" => self.notify_security,
            "port" => self.notify_ports,
            "hook" | "driver" | "hosts" | "network" | "bits" => self.notify_hooks,
            "event" => self.notify_events,
            // A newer Vigil is a quiet alert: the window shows it, no notification pops up.
            "update" => false,
            _ => true,
        }
    }
}

// ------------------------------------------------------------------------------------ alerts

/// One change Vigil noticed. Texts are written in the language of the moment they were found.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Alert {
    pub id: u64,
    /// When it was noticed (ms since 1970).
    pub time: i64,
    /// "startup", "service", "task", "security", "port", "hook", "driver", "hosts", "event", "scan"
    /// (an automatic scan found something), "update" (a newer Vigil; `target` is its release page)
    /// or "watch" (about the watch itself).
    pub kind: String,
    pub title: String,
    pub detail: String,
    /// "info", "warning" or "critical".
    pub severity: String,
    /// The page that shows it: "startup", "services", "tasks", "network", "protection", "posture",
    /// "firewall", "accounts", "findings" (the report of an automatic scan) or "alerts".
    pub target: String,
    #[serde(default)]
    pub read: bool,
    /// It quotes what only administrators can read (scheduled tasks, Defender exclusions, the
    /// Security log): an elevated copy keeps it in its administrators-only state, never in the
    /// user's `watch.json` (see [`split_private`]).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub private: bool,
    /// A copy, kept by an elevated copy in its administrators-only state, of an alert it also wrote
    /// to the user's `watch.json`. The window shows this copy instead of the user's, so a program
    /// running as the user cannot hide an alert about itself by editing that file.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub mirror: bool,
}

pub(crate) fn alert(kind: &str, severity: &str, target: &str, title: String, detail: String) -> Alert {
    Alert {
        id: 0,
        time: 0,
        kind: kind.into(),
        title,
        detail,
        severity: severity.into(),
        target: target.into(),
        read: false,
        private: false,
        mirror: false,
    }
}

/// 2 for critical, 1 for warning, 0 for the rest.
pub fn severity_rank(severity: &str) -> u8 {
    match severity {
        "critical" => 2,
        "warning" => 1,
        _ => 0,
    }
}

// ------------------------------------------------------------------------------------ fingerprint

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct StartupPrint {
    pub name: String,
    pub command: String,
    pub location: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ServicePrint {
    pub display: String,
    /// "auto", "delayed-auto", "demand", "disabled", "boot", "system"; "" when it could not be read.
    pub start: String,
    /// "" when it could not be read (standard users cannot query every service).
    pub path: String,
    /// The DLL svchost loads for it ("" for other services, or when it could not be read).
    #[serde(default)]
    pub dll: String,
}

/// One task file of `System32\Tasks`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, rename_all = "camelCase")]
pub struct TaskPrint {
    /// `\Folder\Name` as Windows shows it.
    pub path: String,
    pub size: u64,
    /// Last write (ms since 1970): the file is read again only when it or the size changed.
    pub modified: i64,
    /// What its actions run (see `vigil_sys::tasks::file_actions`).
    pub actions: String,
    /// The first program or DLL it runs outside the Windows folder ("" when there is none).
    pub outside: String,
    /// A task outside `\Microsoft\` whose every action runs a Microsoft-signed program or COM DLL in
    /// the Windows folder, none of them a host that runs whatever its command line names (rundll32,
    /// PowerShell...): Windows' own (like the `\SoftLanding\` tips tasks). It is shown quietly.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub windows_own: bool,
}

/// What the watch compares. A section is `None` when it was not read (no rights, or an error):
/// then it is neither compared nor replaced.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, rename_all = "camelCase")]
pub struct Fingerprint {
    /// Startup entry id -> entry.
    pub startup: Option<BTreeMap<String, StartupPrint>>,
    /// Service name (lower case) -> service.
    pub services: Option<BTreeMap<String, ServicePrint>>,
    /// Task path (lower case) -> task path as Windows shows it (`\Folder\Name`), outside `\Microsoft\`.
    pub tasks: Option<BTreeMap<String, String>>,
    /// Task path (lower case) -> task file, every folder.
    pub task_files: Option<BTreeMap<String, TaskPrint>>,
    /// Security switch -> it protects (true) or not.
    pub security: Option<BTreeMap<String, bool>>,
    /// "tcp:3389" -> the program listening.
    pub ports: Option<BTreeMap<String, String>>,
    /// Ports of `ports` not seen by the last checks -> how many checks in a row.
    pub ports_absent: BTreeMap<String, u32>,
    /// [`FINGERPRINT_VERSION`] of the Vigil that saved it (0: before versions were recorded).
    pub version: u32,
    /// Hook source id (see `vigil_sys::hooks`) -> value name -> value. A source this copy could not
    /// read is missing, and only sources read on both sides are compared.
    pub hooks: BTreeMap<String, BTreeMap<String, String>>,
    /// Driver service name (lower case) -> driver.
    pub drivers: Option<BTreeMap<String, DriverPrint>>,
    /// Drivers on Microsoft's vulnerable driver blocklist: driver service name (lower case) -> its
    /// file. `None` when the blocklist or the drivers could not be read.
    pub vulnerable_drivers: Option<BTreeMap<String, String>>,
    pub hosts: Option<HostsPrint>,
    /// DNS servers per adapter and the proxies (`None` when they could not be read).
    pub network: Option<NetPrint>,
    /// Log name -> where the last check stopped reading it.
    pub events: BTreeMap<String, LogMark>,
    /// Permanent WMI subscriptions already reported (a short hash of each), so the same one logged
    /// again is not news.
    pub wmi_seen: Vec<String>,
    /// The events read by this check (not saved: only `events` says where reading stopped).
    #[serde(skip)]
    pub event_hits: Vec<LogEvent>,
    /// Logs this check could not read (not saved).
    #[serde(skip)]
    pub logs_hidden: Vec<String>,
    /// Items missing from a section since that moment (ms), by `section|key` (`hook:<source>|<name>`
    /// for hook values). They stay in the baseline for [`ABSENT_GRACE_MS`], so one that comes back
    /// is not reported as new; after that they are dropped from both.
    pub absent: BTreeMap<String, i64>,
    /// BITS jobs that run a program when they finish (job id -> job); `None` when not read.
    pub bits: Option<BTreeMap<String, BitsPrint>>,
    /// When the BITS jobs were last read (ms), so they are read at most every [`BITS_EVERY_MS`].
    pub bits_read: i64,
    /// `bits` holds every account's jobs (read by an elevated copy). A later read of one account's
    /// jobs only does not count as having read the others (see [`merged_at`]).
    #[serde(default)]
    pub bits_all_users: bool,
}

/// A BITS job with a notify command line: the program BITS runs when the job finishes or fails.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, rename_all = "camelCase")]
pub struct BitsPrint {
    pub name: String,
    pub program: String,
    pub parameters: String,
    pub owner: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, rename_all = "camelCase")]
pub struct DriverPrint {
    /// ImagePath as written; "" means the default `System32\drivers\<name>.sys`.
    pub path: String,
    pub start: String,
}

/// Where name lookups and web traffic go: each connected adapter's DNS servers and the proxies.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, rename_all = "camelCase")]
pub struct NetPrint {
    /// Adapter `{GUID}` (lower case) -> its DNS servers.
    pub dns: BTreeMap<String, DnsPrint>,
    /// WinHTTP's proxy ("" when it goes direct).
    pub winhttp: String,
    /// The user's proxy server and proxy script ("" when none).
    pub proxy: String,
    pub pac: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, rename_all = "camelCase")]
pub struct DnsPrint {
    pub name: String,
    pub servers: Vec<String>,
    /// Set by hand or by a program (`NameServer`), not handed out by the network.
    pub manual: bool,
}

/// The hosts file: its size and time (read each check) and, read only when they changed, a hash
/// of its contents and the names it redirects.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, rename_all = "camelCase")]
pub struct HostsPrint {
    pub size: u64,
    pub modified: i64,
    pub hash: String,
    /// Host name (lower case) -> the address it now leads to.
    pub redirects: BTreeMap<String, String>,
}

/// Where reading a log stopped: its record number then (each log numbers records in order) and that
/// record's time (used when the log was cleared and the numbers started again).
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, rename_all = "camelCase")]
pub struct LogMark {
    pub record: u64,
    pub time: i64,
}

fn auto_start(start: &str) -> bool {
    matches!(start, "auto" | "delayed-auto")
}

fn policy_location(location: &str) -> bool {
    location.to_lowercase().ends_with(r"\policies\explorer\run")
}

fn microsoft_task(key: &str) -> bool {
    key.starts_with(r"\microsoft\")
}

/// An alert the window lists without a notification: a new task Windows itself created.
fn quiet(alert: &Alert) -> bool {
    alert.kind == "task" && alert.severity == "info"
}

fn last_part(path: &str) -> &str {
    path.rsplit('\\').next().unwrap_or(path)
}

/// The alerts for what changed between two fingerprints (sections missing on either side are skipped).
pub fn diff(old: &Fingerprint, new: &Fingerprint) -> Vec<Alert> {
    let mut out = diff_items(old, new);
    out.extend(came_back(old, new, now_ms()));
    out
}

/// Items that were missing for at least [`COMEBACK_MS`] and are there again (they stayed in the
/// baseline for the grace period, so [`diff_items`] does not call them new). Persistence that is
/// removed, then put back by what installed it, is news. Services are not reported: some hide from
/// the service list now and then and would come back at every check.
pub fn came_back(old: &Fingerprint, new: &Fingerprint, now: i64) -> Vec<Alert> {
    let mut out = Vec::new();
    for (id, since) in &old.absent {
        // 0: Vigil removed it (see [`forget`]); it is there again.
        let removed_by_vigil = *since == REMOVED_BY_VIGIL;
        if !removed_by_vigil && now - since < COMEBACK_MS {
            continue;
        }
        let Some((section, key)) = id.split_once('|') else {
            continue;
        };
        // Services are left out even after Vigil deleted one: a deleted service can stay in the
        // list until the next restart. It leaves the baseline once gone, so a new one is reported.
        let found = match section {
            "startup" => new
                .startup
                .as_ref()
                .and_then(|m| m.get(key))
                .map(|e| ("startup", "startup", e.name.clone(), e.command.clone())),
            "task" => new
                .tasks
                .as_ref()
                .and_then(|m| m.get(key))
                .map(|path| ("task", "tasks", path.clone(), path.clone())),
            "driver" => new
                .drivers
                .as_ref()
                .and_then(|m| m.get(key))
                .map(|d| ("driver", "alerts", key.to_string(), d.path.clone())),
            "bits" => new.bits.as_ref().and_then(|m| m.get(key)).map(|job| {
                let name = if job.name.is_empty() {
                    key.to_string()
                } else {
                    job.name.clone()
                };
                ("bits", "alerts", name, job.program.clone())
            }),
            hook if hook.starts_with("hook:") => new
                .hooks
                .get(&hook["hook:".len()..])
                .and_then(|values| values.get(key))
                .map(|value| ("hook", "alerts", key.to_string(), value.clone())),
            _ => None,
        };
        if let Some((kind, target, name, detail)) = found {
            out.push(if removed_by_vigil {
                alert(
                    kind,
                    "warning",
                    target,
                    tr!("Back after Vigil removed it: {0}", name),
                    detail,
                )
            } else {
                alert(kind, "info", target, tr!("Came back: {0}", name), detail)
            });
        }
    }
    out
}

/// The `absent` time of an item Vigil itself removed: older than any grace period, so a removed
/// item leaves the baseline at the next check, and one that is there again is reported.
pub const REMOVED_BY_VIGIL: i64 = 0;

/// True for an operation that makes an item disappear. After one succeeds, the items it names leave
/// the baseline at once ([`forget`]): if what installed them puts them back, that is reported, never
/// hidden by the grace period.
fn removes(op: &str) -> bool {
    vigil_actions::op(op).is_some_and(|op| op.removes)
}

/// The names (lower case) a successful removing action recorded: its target and every text of its
/// parameters (key, value name, service, task path…).
pub fn removed_names(records: &[vigil_actions::Record]) -> Vec<String> {
    fn texts(value: &serde_json::Value, out: &mut Vec<String>) {
        match value {
            serde_json::Value::String(text) => {
                let text = text.trim().to_lowercase();
                if text.chars().count() >= 3 {
                    out.push(text);
                }
            }
            serde_json::Value::Array(list) => list.iter().for_each(|v| texts(v, out)),
            serde_json::Value::Object(map) => map.values().for_each(|v| texts(v, out)),
            _ => {}
        }
    }
    let mut out = Vec::new();
    for record in records.iter().filter(|r| r.ok() && removes(r.op())) {
        record.0.get("target").into_iter().for_each(|v| texts(v, &mut out));
        record.0.get("params").into_iter().for_each(|v| texts(v, &mut out));
    }
    out.sort();
    out.dedup();
    out
}

/// Marks the baseline items `names` designate as removed by Vigil (see [`REMOVED_BY_VIGIL`]):
/// startup entries by name or id, services, drivers and BITS jobs by name, tasks by path or name,
/// registry hook values by value name. Returns how many were marked.
pub fn forget(baseline: &mut Fingerprint, names: &[String]) -> usize {
    let named = |candidates: &[&str]| {
        candidates
            .iter()
            .any(|c| !c.is_empty() && names.iter().any(|n| n.eq_ignore_ascii_case(c)))
    };
    let mut marked: Vec<String> = Vec::new();
    for (id, entry) in baseline.startup.iter().flatten() {
        if named(&[id, &entry.name]) {
            marked.push(format!("startup|{id}"));
        }
    }
    for (name, service) in baseline.services.iter().flatten() {
        if named(&[name, &service.display]) {
            marked.push(format!("service|{name}"));
        }
    }
    for (key, path) in baseline.tasks.iter().flatten() {
        if named(&[key, path, last_part(path)]) {
            marked.push(format!("task|{key}"));
        }
    }
    for (key, task) in baseline.task_files.iter().flatten() {
        if named(&[key, &task.path, last_part(&task.path)]) {
            marked.push(format!("taskfile|{key}"));
        }
    }
    for name in baseline.drivers.iter().flatten().map(|(name, _)| name) {
        if named(&[name]) {
            marked.push(format!("driver|{name}"));
        }
    }
    for (id, job) in baseline.bits.iter().flatten() {
        if named(&[id, &job.name]) {
            marked.push(format!("bits|{id}"));
        }
    }
    for (source, values) in &baseline.hooks {
        for name in values.keys() {
            if named(&[name]) {
                marked.push(format!("hook:{source}|{name}"));
            }
        }
    }
    for id in &marked {
        baseline.absent.insert(id.clone(), REMOVED_BY_VIGIL);
    }
    marked.len()
}

/// [`forget`] in the saved state of this account (the watch reads it at its next check), and in an
/// elevated copy's own state in `private` (its data folder's `watch`).
pub fn forget_removed(records: &[vigil_actions::Record], private: Option<&Path>) {
    let names = removed_names(records);
    if names.is_empty() {
        return;
    }
    if let Some(store) = Store::in_profile() {
        let _ = store.update(|file| forget(&mut file.baseline, &names));
    }
    if let Some(dir) = private {
        let _ = Store::new(dir.to_path_buf()).update(|file| forget(&mut file.baseline, &names));
    }
}

/// The alerts saved on this computer that this copy may read, newest first, for readers without a
/// [`Watcher`] (the AI tools); `None` when the watch has not run yet. An elevated copy adds the ones
/// kept for administrators only, as the window does.
pub fn saved_alerts(elevated: bool) -> Option<Vec<Alert>> {
    let private = elevated.then(|| Store::new(vigil_sys::paths::program_data().join("Vigil").join("watch")));
    alerts_of(Store::in_profile().as_ref(), private.as_ref())
}

/// The alerts of the user's state and of the administrators' one, those that exist.
fn alerts_of(shared: Option<&Store>, private: Option<&Store>) -> Option<Vec<Alert>> {
    let read = |store: Option<&Store>| store.filter(|s| s.path().exists()).map(|s| s.load().alerts);
    match (read(shared), read(private)) {
        (None, None) => None,
        (shared, private) => Some(merge_alerts(shared.unwrap_or_default(), private.unwrap_or_default())),
    }
}

/// [`diff`] without the items that came back.
fn diff_items(old: &Fingerprint, new: &Fingerprint) -> Vec<Alert> {
    let mut out = Vec::new();
    let migrating = old.version < 2;
    if let (Some(old), Some(new)) = (&old.startup, &new.startup) {
        for (id, entry) in new {
            let (severity, title) = match old.get(id) {
                // An older Vigil did not read the policy Run keys: what is there now is not news.
                None if migrating && policy_location(&entry.location) => continue,
                None => ("warning", tr!("New startup entry: {0}", entry.name)),
                Some(before) if !before.command.eq_ignore_ascii_case(&entry.command) => {
                    ("warning", tr!("Startup entry changed: {0}", entry.name))
                }
                Some(before) if !before.enabled && entry.enabled => {
                    ("info", tr!("Startup entry turned on: {0}", entry.name))
                }
                Some(_) => continue,
            };
            let shown = tr!("{0} (in {1})", entry.command, entry.location);
            out.push(alert("startup", severity, "startup", title, shown));
        }
    }
    if let (Some(old), Some(new)) = (&old.services, &new.services) {
        for (name, service) in new {
            let display = if service.display.is_empty() {
                name
            } else {
                &service.display
            };
            let shown = || {
                if service.path.is_empty() {
                    name.clone()
                } else {
                    service.path.clone()
                }
            };
            let Some(before) = old.get(name) else {
                out.push(alert(
                    "service",
                    "warning",
                    "services",
                    tr!("New service: {0}", display),
                    shown(),
                ));
                continue;
            };
            if !before.path.is_empty() && !service.path.is_empty() && !before.path.eq_ignore_ascii_case(&service.path) {
                out.push(alert(
                    "service",
                    "warning",
                    "services",
                    tr!("Service program changed: {0}", display),
                    tr!("{0} (was {1})", service.path, before.path),
                ));
            }
            if !before.dll.is_empty() && !service.dll.is_empty() && !before.dll.eq_ignore_ascii_case(&service.dll) {
                out.push(alert(
                    "service",
                    "warning",
                    "services",
                    tr!("Service DLL changed: {0}", display),
                    tr!("{0} (was {1})", service.dll, before.dll),
                ));
            }
            if !before.start.is_empty() && !auto_start(&before.start) && auto_start(&service.start) {
                out.push(alert(
                    "service",
                    "warning",
                    "services",
                    tr!("Service now starts automatically: {0}", display),
                    shown(),
                ));
            }
        }
    }
    if let (Some(old_tasks), Some(new_tasks)) = (&old.tasks, &new.tasks) {
        for (key, path) in new_tasks {
            if old_tasks.contains_key(key) {
                continue;
            }
            let windows_own = new
                .task_files
                .as_ref()
                .and_then(|files| files.get(key))
                .is_some_and(|task| task.windows_own);
            if windows_own {
                out.push(alert(
                    "task",
                    "info",
                    "tasks",
                    tr!("New Windows scheduled task: {0}", last_part(path)),
                    tr!("{0} runs only Microsoft-signed programs from the Windows folder", path),
                ));
            } else {
                out.push(alert(
                    "task",
                    "warning",
                    "tasks",
                    tr!("New scheduled task: {0}", last_part(path)),
                    path.clone(),
                ));
            }
        }
    }
    if let (Some(old), Some(new)) = (&old.task_files, &new.task_files) {
        for (key, task) in new {
            let name = last_part(&task.path);
            match old.get(key) {
                // New tasks outside \Microsoft\ are reported from `tasks` above.
                None if microsoft_task(key) && !task.outside.is_empty() => out.push(alert(
                    "task",
                    "warning",
                    "tasks",
                    tr!("New scheduled task in a Windows folder: {0}", name),
                    tr!("{0} runs {1}", task.path, task.outside),
                )),
                None => {}
                Some(before) => {
                    let changed =
                        !before.actions.is_empty() && !task.actions.is_empty() && before.actions != task.actions;
                    if changed && (!microsoft_task(key) || !task.outside.is_empty()) {
                        let runs = if task.outside.is_empty() {
                            task.actions.lines().next().unwrap_or_default().to_string()
                        } else {
                            task.outside.clone()
                        };
                        out.push(alert(
                            "task",
                            "warning",
                            "tasks",
                            tr!("Scheduled task changed: {0}", name),
                            tr!("{0} now runs {1}", task.path, runs),
                        ));
                    }
                }
            }
        }
    }
    if let (Some(old), Some(new)) = (&old.security, &new.security) {
        for (switch, protects) in new {
            if *protects || old.get(switch) != Some(&true) {
                continue;
            }
            if let Some((severity, title, detail)) = security_text(switch) {
                out.push(alert("security", severity, security_target(switch), title, detail));
            }
        }
    }
    if let (Some(old), Some(new)) = (&old.ports, &new.ports) {
        for (key, program) in new {
            let port: u16 = key.rsplit(':').next().and_then(|p| p.parse().ok()).unwrap_or(0);
            let service = REMOTE_PORTS.iter().find(|(p, _)| *p == port).map_or("", |(_, n)| *n);
            let shown = if program.is_empty() {
                tr!("an unknown program")
            } else {
                program.clone()
            };
            match old.get(key) {
                None => out.push(alert(
                    "port",
                    "warning",
                    "network",
                    tr!("Port {0} ({1}) is open to the network", port, service),
                    tr!("{0} accepts connections on every network interface.", shown),
                )),
                Some(before) if !before.is_empty() && !program.is_empty() && !before.eq_ignore_ascii_case(program) => {
                    out.push(alert(
                        "port",
                        "warning",
                        "network",
                        tr!("Another program now listens on port {0} ({1})", port, service),
                        tr!("{0} (was {1})", program, before),
                    ));
                }
                Some(_) => {}
            }
        }
    }
    out.extend(hook_alerts(&old.hooks, &new.hooks));
    if let (Some(old_list), Some(new_list)) = (&old.vulnerable_drivers, &new.vulnerable_drivers) {
        out.extend(vulnerable_alerts(old_list, new_list, new.drivers.as_ref()));
    }
    if let (Some(old), Some(new)) = (&old.drivers, &new.drivers) {
        out.extend(driver_alerts(old, new));
    }
    if let (Some(old), Some(new)) = (&old.hosts, &new.hosts) {
        out.extend(hosts_alert(old, new));
    }
    if let (Some(old), Some(new)) = (&old.network, &new.network) {
        out.extend(network_alerts(old, new));
    }
    if let (Some(old), Some(new)) = (&old.bits, &new.bits) {
        out.extend(bits_alerts(old, new));
    }
    out.extend(event_alerts(&new.event_hits, old, new));
    out
}

/// A new BITS job that runs a program, or a job that now runs another one. Critical when the
/// program sits in a folder any program can change (the full scan also checks its signature).
pub fn bits_alerts(old: &BTreeMap<String, BitsPrint>, new: &BTreeMap<String, BitsPrint>) -> Vec<Alert> {
    let mut out = Vec::new();
    for (id, job) in new {
        let severity = if user_writable(&job.program) {
            "critical"
        } else {
            "warning"
        };
        let name = if job.name.is_empty() {
            id.as_str()
        } else {
            job.name.as_str()
        };
        let runs = if job.parameters.is_empty() {
            job.program.clone()
        } else {
            format!("{} {}", job.program, job.parameters)
        };
        match old.get(id) {
            None => out.push(alert(
                "bits",
                severity,
                "alerts",
                tr!("New background transfer job runs a program: {0}", name),
                tr!("BITS runs {0} when job {1} finishes or fails.", runs, id),
            )),
            Some(before) if !before.program.eq_ignore_ascii_case(&job.program) => out.push(alert(
                "bits",
                severity,
                "alerts",
                tr!("Background transfer job now runs another program: {0}", name),
                tr!("{0} (was {1})", runs, before.program),
            )),
            Some(_) => {}
        }
    }
    out
}

/// The page a security switch belongs to.
fn security_target(switch: &str) -> &'static str {
    if switch.starts_with("defender") {
        "protection"
    } else if switch.starts_with("firewall") {
        "firewall"
    } else {
        "posture"
    }
}

fn security_text(switch: &str) -> Option<(&'static str, String, String)> {
    let firewall = || tr!("Programs on this computer can be reached from the network without the firewall's rules.");
    Some(match switch {
        "defender" => (
            "critical",
            tr!("Microsoft Defender real-time protection is off"),
            tr!(
                "Files are no longer scanned when they are opened. If you installed another antivirus, it may have taken over."
            ),
        ),
        "firewall.domain" => ("critical", tr!("The firewall is off for domain networks"), firewall()),
        "firewall.private" => ("critical", tr!("The firewall is off for private networks"), firewall()),
        "firewall.public" => ("critical", tr!("The firewall is off for public networks"), firewall()),
        "uac" => (
            "critical",
            tr!("User Account Control is off"),
            tr!("Programs can get administrator rights without asking you."),
        ),
        "rdp" => (
            "warning",
            tr!("Remote Desktop connections are now allowed"),
            tr!("Other computers can sign in to this one over the network (port 3389)."),
        ),
        "defender.tamper" => (
            "critical",
            tr!("Microsoft Defender tamper protection is off"),
            tr!("Programs can now change Microsoft Defender's settings, including turning it off."),
        ),
        "defender.policy" => (
            "critical",
            tr!("A policy turns Microsoft Defender off"),
            tr!(
                "The DisableAntiSpyware policy is set. Malware sets it to switch Defender off; companies rarely do, and only when another antivirus protects the computer."
            ),
        ),
        "wdigest" => (
            "critical",
            tr!("Windows now keeps sign-in passwords in memory (WDigest)"),
            tr!(
                "Password-stealing tools can read them from memory. Malware turns this on before it steals credentials."
            ),
        ),
        "lsa" => (
            "warning",
            tr!("LSA protection is off"),
            tr!("Other programs can again read passwords and tokens from the process that signs you in."),
        ),
        _ => return None,
    })
}

/// The next baseline: each section read now replaces the old one; a section not read keeps it.
/// A security switch that could not be read keeps its last value; a port that disappeared stays
/// for [`PORT_GRACE`] checks, so a listener that comes back is not news; any other item that
/// disappeared stays for [`ABSENT_GRACE_MS`] (see [`kept`]).
pub fn merged(old: &Fingerprint, new: Fingerprint) -> Fingerprint {
    merged_at(old, new, now_ms())
}

/// `new` plus the items of `old` missing from it for less than [`ABSENT_GRACE_MS`] (`section`
/// names them in `absent`). Only called for a section read now: `absent` loses that section's
/// old entries and gets the ones still within the grace period.
fn kept<V: Clone>(
    section: &str,
    old: Option<&BTreeMap<String, V>>,
    mut new: BTreeMap<String, V>,
    before: &BTreeMap<String, i64>,
    absent: &mut BTreeMap<String, i64>,
    now: i64,
) -> BTreeMap<String, V> {
    let prefix = format!("{section}|");
    absent.retain(|key, _| !key.starts_with(&prefix));
    for (key, value) in old.into_iter().flatten() {
        if new.contains_key(key) {
            continue;
        }
        let id = format!("{prefix}{key}");
        // A time in the future (the clock was set back) counts from now.
        let since = before.get(&id).copied().filter(|since| *since <= now).unwrap_or(now);
        if now - since < ABSENT_GRACE_MS {
            new.insert(key.clone(), value.clone());
            absent.insert(id, since);
        }
    }
    new
}

/// [`merged`] at a given time (ms since 1970).
pub fn merged_at(old: &Fingerprint, new: Fingerprint, now: i64) -> Fingerprint {
    let security = match (&old.security, new.security) {
        (Some(before), Some(now)) => {
            let mut all = before.clone();
            all.extend(now);
            Some(all)
        }
        (before, now) => now.or_else(|| before.clone()),
    };
    let (ports, ports_absent) = match new.ports {
        Some(now) => {
            let mut kept = now.clone();
            let mut absent = BTreeMap::new();
            for (key, program) in old.ports.iter().flatten() {
                if now.contains_key(key) {
                    continue;
                }
                let count = old.ports_absent.get(key).copied().unwrap_or(0) + 1;
                if count < PORT_GRACE {
                    kept.insert(key.clone(), program.clone());
                    absent.insert(key.clone(), count);
                }
            }
            (Some(kept), absent)
        }
        None => (old.ports.clone(), old.ports_absent.clone()),
    };
    let mut absent = old.absent.clone();
    let startup = kept_or(
        "startup",
        old.startup.as_ref(),
        new.startup,
        &old.absent,
        &mut absent,
        now,
    );
    let services = kept_or(
        "service",
        old.services.as_ref(),
        new.services,
        &old.absent,
        &mut absent,
        now,
    );
    let tasks = kept_or("task", old.tasks.as_ref(), new.tasks, &old.absent, &mut absent, now);
    let task_files = kept_or(
        "taskfile",
        old.task_files.as_ref(),
        new.task_files,
        &old.absent,
        &mut absent,
        now,
    );
    let drivers = kept_or(
        "driver",
        old.drivers.as_ref(),
        new.drivers,
        &old.absent,
        &mut absent,
        now,
    );
    // A read of one account's jobs after a read of every account's: the other accounts' jobs were
    // not read, so they stay as they were (and are neither dropped nor reported later as new).
    let narrower = new.bits.is_some() && !new.bits_all_users && old.bits_all_users;
    let bits_all_users = if new.bits.is_some() {
        new.bits_all_users || old.bits_all_users
    } else {
        old.bits_all_users
    };
    let bits = if narrower {
        let mut jobs = new.bits.unwrap_or_default();
        for (id, job) in old.bits.iter().flatten() {
            jobs.entry(id.clone()).or_insert_with(|| job.clone());
        }
        Some(jobs)
    } else {
        kept_or("bits", old.bits.as_ref(), new.bits, &old.absent, &mut absent, now)
    };
    // A hook source read now replaces the old one (keeping values missing for less than the grace
    // period); one not read keeps it.
    let mut hooks = old.hooks.clone();
    for (source, values) in new.hooks {
        let section = format!("hook:{source}");
        let values = kept(&section, old.hooks.get(&source), values, &old.absent, &mut absent, now);
        hooks.insert(source, values);
    }
    let mut events = old.events.clone();
    events.extend(new.events);
    let mut wmi_seen = old.wmi_seen.clone();
    for hit in new.event_hits.iter().filter(|e| e.event_id == 5861) {
        let key = wmi_key(hit);
        if !wmi_seen.contains(&key) {
            wmi_seen.push(key);
        }
    }
    let excess = wmi_seen.len().saturating_sub(MAX_WMI_SEEN);
    wmi_seen.drain(..excess);
    Fingerprint {
        startup,
        services,
        tasks,
        task_files,
        security,
        ports,
        ports_absent,
        version: FINGERPRINT_VERSION,
        hooks,
        drivers,
        // A file's hash does not flap: what was read now replaces what was there.
        vulnerable_drivers: new.vulnerable_drivers.or_else(|| old.vulnerable_drivers.clone()),
        hosts: new.hosts.or_else(|| old.hosts.clone()),
        network: new.network.or_else(|| old.network.clone()),
        events,
        wmi_seen,
        event_hits: Vec::new(),
        logs_hidden: Vec::new(),
        absent,
        bits,
        bits_read: old.bits_read.max(new.bits_read),
        bits_all_users,
    }
}

/// [`kept`] for a section read now (`Some`), the old section otherwise.
fn kept_or<V: Clone>(
    section: &str,
    old: Option<&BTreeMap<String, V>>,
    new: Option<BTreeMap<String, V>>,
    before: &BTreeMap<String, i64>,
    absent: &mut BTreeMap<String, i64>,
    now: i64,
) -> Option<BTreeMap<String, V>> {
    match new {
        Some(map) => Some(kept(section, old, map, before, absent, now)),
        None => old.cloned(),
    }
}

// ------------------------------------------------------------------------------------ reading the computer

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
fn windows_folder() -> PathBuf {
    vigil_sys::paths::windows_dir()
}

fn tasks_root() -> PathBuf {
    windows_folder().join(r"System32\Tasks")
}

/// The scheduled task names outside `\Microsoft\` (lower-case path -> `\Folder\Name`).
/// `None` when the folder cannot be read.
#[cfg(test)]
fn task_files(root: &Path) -> Option<BTreeMap<String, String>> {
    read_tasks(root, None).map(|(names, _)| names)
}

fn modified_ms(meta: &std::fs::Metadata) -> i64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// Every task file under `root`: the names outside `\Microsoft\`, and each file's print. A file
/// whose size and time match `previous` keeps its print without being read.
fn read_tasks(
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

// ------------------------------------------------------------------------------------ hooks

/// The places Vigil reads, by source id: (kind, location as shown).
fn hook_sources() -> BTreeMap<String, (&'static str, String)> {
    vigil_sys::hooks::default_sources()
        .into_iter()
        .map(|s| {
            let location = s.location();
            (s.id, (s.kind, location))
        })
        .collect()
}

/// Programs Windows starts at the sign-in screen with full rights (Ease of Access and friends): an
/// image hijack on them gives a command prompt to anyone at the keyboard.
const ACCESSIBILITY: [&str; 7] = [
    "sethc.exe",
    "utilman.exe",
    "osk.exe",
    "magnify.exe",
    "narrator.exe",
    "displayswitch.exe",
    "atbroker.exe",
];

/// Whether a hook value points into the Windows folder (or is a bare DLL name Windows loads from
/// System32).
fn windows_hook_value(value: &str) -> bool {
    let lower = value.to_lowercase();
    let windows = format!("{}\\", windows_folder().display()).to_lowercase();
    !lower.contains('\\') || lower.starts_with(&windows) || lower.starts_with(r"%systemroot%\")
}

fn hook_label(kind: &str) -> String {
    match kind {
        "winlogon" => tr!("Winlogon (the programs Windows starts at sign-in)"),
        "appinit" => tr!("AppInit DLLs (loaded into every program)"),
        "appcert" => tr!("AppCert DLLs (loaded with every new program)"),
        "boot_execute" => tr!("BootExecute (programs run while Windows starts)"),
        "lsa" => tr!("LSA packages (loaded into the process that signs you in)"),
        "class" => tr!("A per-user handler for the Settings app or consoles"),
        "profiler" => tr!(".NET profiler (loaded into .NET programs)"),
        "netsh" => tr!("NetSh helpers"),
        "print_monitor" => tr!("Print monitors (loaded by the print spooler)"),
        "time_provider" => tr!("Time providers (loaded by the time service)"),
        "amsi" => tr!("AMSI providers (they see every script before it runs)"),
        other => other.to_string(),
    }
}

/// Alerts for hook values that are new or changed, in sources read on both sides.
pub fn hook_alerts(
    old: &BTreeMap<String, BTreeMap<String, String>>,
    new: &BTreeMap<String, BTreeMap<String, String>>,
) -> Vec<Alert> {
    let sources = hook_sources();
    let mut out = Vec::new();
    // Microsoft's root program, read once and only when a root appeared.
    let mut program: Option<Option<std::collections::BTreeSet<String>>> = None;
    for (id, values) in new {
        let Some(before) = old.get(id) else { continue };
        let (kind, location) = sources.get(id).cloned().unwrap_or(("", String::new()));
        for (name, value) in values {
            let changed = match before.get(name) {
                Some(was) if was.eq_ignore_ascii_case(value) => continue,
                Some(_) => true,
                None => false,
            };
            if kind == "root_cert" {
                let scope = root_scope(id);
                let subject = vigil_sys::certs::root_subject(scope, name).unwrap_or_default();
                let known = program
                    .get_or_insert_with(vigil_sys::certs::root_program)
                    .as_ref()
                    .is_some_and(|p| p.contains(&name.to_uppercase()));
                out.push(root_alert(scope, &location, name, &subject, known));
                continue;
            }
            let value = if kind == "amsi" {
                vigil_sys::hooks::amsi_provider_dll(name)
            } else {
                value.clone()
            };
            if let Some(found) = hook_alert(kind, &location, name, &value, changed) {
                out.push(found);
            }
        }
    }
    out
}

/// Which store a root certificate source reads.
fn root_scope(id: &str) -> vigil_sys::certs::Scope {
    use vigil_sys::certs::Scope;
    match id {
        "root_user" => Scope::User,
        "root_policy" => Scope::Policy,
        "root_enterprise" => Scope::Enterprise,
        _ => Scope::Machine,
    }
}

/// A root certificate that appeared. In your account's store any program can add one without
/// administrator rights; one in Microsoft's root program (Windows downloads these by itself) is
/// information only, as are roots set by Group Policy or an enterprise.
pub fn root_alert(
    scope: vigil_sys::certs::Scope,
    location: &str,
    sha1: &str,
    subject: &str,
    in_program: bool,
) -> Alert {
    use vigil_sys::certs::Scope;
    let name = if subject.is_empty() { sha1 } else { subject };
    let severity = match scope {
        _ if in_program => "info",
        Scope::Policy | Scope::Enterprise => "info",
        _ => "warning",
    };
    let detail = if in_program {
        tr!(
            "It is in Microsoft's list of trusted root authorities (in {0}); Windows adds these by itself.",
            location
        )
    } else if matches!(scope, Scope::Policy | Scope::Enterprise) {
        tr!(
            "It was set by your organization (in {0}). Companies and schools add their own roots this way.",
            location
        )
    } else {
        tr!(
            "It is not in Microsoft's list of trusted root authorities (in {0}). With its key, websites and programs can be made to look genuine on this computer. Debugging proxies, antivirus web shields and local development tools add one; if you did not install such a tool, remove it with certmgr.msc or certlm.msc.",
            location
        )
    };
    alert(
        "hook",
        severity,
        "alerts",
        tr!("New trusted root certificate: {0}", name),
        detail,
    )
}

fn hook_alert(kind: &str, location: &str, name: &str, value: &str, changed: bool) -> Option<Alert> {
    let (image, value_name) = name.split_once('\\').unwrap_or((name, ""));
    let accessibility = ACCESSIBILITY.iter().any(|a| a.eq_ignore_ascii_case(image));
    Some(match kind {
        "ifeo" if value_name.eq_ignore_ascii_case("Debugger") => alert(
            "hook",
            if accessibility { "critical" } else { "warning" },
            "alerts",
            tr!("A program now starts instead of {0}", image),
            tr!(
                "Windows runs {0} whenever {1} is started (in {2}).",
                value,
                image,
                location
            ),
        ),
        "ifeo" => alert(
            "hook",
            if accessibility { "critical" } else { "warning" },
            "alerts",
            tr!("A DLL is now loaded into {0}", image),
            tr!("{0} (in {1})", value, location),
        ),
        "silent_exit" => alert(
            "hook",
            "warning",
            "alerts",
            tr!("A program now runs when {0} closes", image),
            tr!("{0} (in {1})", value, location),
        ),
        // A changed exclusion value means nothing; a new name is a new exclusion.
        "exclusion" if changed => return None,
        "exclusion" => alert(
            "security",
            "critical",
            "protection",
            tr!("New Microsoft Defender exclusion: {0}", name),
            tr!(
                "Microsoft Defender no longer scans it. Malware adds exclusions to hide; if you did not add it, remove it on the Protection page."
            ),
        ),
        "appinit" if name.eq_ignore_ascii_case("LoadAppInit_DLLs") && value == "0" => return None,
        // AmsiEnable back to 1 (or another value) is not news; 0 turns scanning off.
        "amsi_enable" if value.trim() != "0" => return None,
        "amsi_enable" => alert(
            "security",
            "critical",
            "alerts",
            tr!("Script scanning turned off for Windows Script Host"),
            tr!(
                "AmsiEnable is now 0 (in {0}): .vbs and .js scripts run without being shown to the antivirus. Malware sets it before running its scripts.",
                location
            ),
        ),
        "amsi" if changed => return None,
        "amsi" => alert(
            "hook",
            if value.is_empty() {
                "warning"
            } else if windows_hook_value(value) || value.to_lowercase().contains(r"\microsoft\windows defender\") {
                "info"
            } else {
                "warning"
            },
            "alerts",
            tr!("New AMSI provider: {0}", name),
            tr!(
                "{0} now sees every script before it runs (PowerShell, Office macros, Windows Script Host), in {1}. Antivirus programs add one; if you did not install a security program, look at it.",
                if value.is_empty() { name } else { value },
                location
            ),
        ),
        "appinit" | "appcert" | "winlogon" | "lsa" | "class" => alert(
            "hook",
            if name.eq_ignore_ascii_case("LoadAppInit_DLLs") {
                "warning"
            } else {
                "critical"
            },
            "alerts",
            tr!("Change in {0}", hook_label(kind)),
            tr!("{0} is now {1} (in {2})", name, value, location),
        ),
        "netsh" | "print_monitor" | "time_provider" => alert(
            "hook",
            if windows_hook_value(value) { "info" } else { "warning" },
            "alerts",
            tr!("Change in {0}", hook_label(kind)),
            tr!("{0} is now {1} (in {2})", name, value, location),
        ),
        _ => alert(
            "hook",
            "warning",
            "alerts",
            tr!("Change in {0}", hook_label(kind)),
            tr!("{0} is now {1} (in {2})", name, value, location),
        ),
    })
}

// ------------------------------------------------------------------------------------ drivers

pub fn driver_print(list: &[vigil_sys::hooks::Driver]) -> BTreeMap<String, DriverPrint> {
    list.iter()
        .map(|d| {
            (
                d.name.to_lowercase(),
                DriverPrint {
                    path: d.path.clone(),
                    start: d.start.clone(),
                },
            )
        })
        .collect()
}

/// Whether a path is in a folder standard users can write to.
fn user_writable(path: &str) -> bool {
    let lower = path.to_lowercase();
    [r"\users\", r"\programdata\", r"\temp\", r"\appdata\"]
        .iter()
        .any(|part| lower.contains(part))
}

pub fn driver_alerts(old: &BTreeMap<String, DriverPrint>, new: &BTreeMap<String, DriverPrint>) -> Vec<Alert> {
    use vigil_sys::hooks::standard_driver_path;
    let mut out = Vec::new();
    for (name, driver) in new {
        let shown = if driver.path.is_empty() {
            tr!("{0}.sys in the Windows driver folder", name)
        } else {
            driver.path.clone()
        };
        let outside = if user_writable(&driver.path) {
            "critical"
        } else {
            "warning"
        };
        match old.get(name) {
            None if standard_driver_path(&driver.path) => {
                out.push(alert("driver", "info", "alerts", tr!("New driver: {0}", name), shown))
            }
            None => out.push(alert(
                "driver",
                outside,
                "alerts",
                tr!("New driver outside the Windows driver folders: {0}", name),
                shown,
            )),
            Some(before) if !before.path.eq_ignore_ascii_case(&driver.path) => {
                // A driver update moves the file within the driver store: not news.
                if standard_driver_path(&before.path) && standard_driver_path(&driver.path) {
                    continue;
                }
                out.push(alert(
                    "driver",
                    if standard_driver_path(&driver.path) {
                        "info"
                    } else {
                        outside
                    },
                    "alerts",
                    tr!("Driver file changed: {0}", name),
                    tr!("{0} (was {1})", shown, before.path),
                ));
            }
            Some(_) => {}
        }
    }
    out
}

/// The drivers whose file is on Microsoft's vulnerable driver blocklist. Each file is hashed once
/// and again only when its size or time changes, so a check costs a file status per driver.
/// `None` when there is no readable blocklist.
pub fn vulnerable_print(list: &[vigil_sys::hooks::Driver]) -> Option<BTreeMap<String, String>> {
    let policy = vigil_sys::drvblock::installed_policy()?;
    // Only a list signed by Microsoft accuses a driver; any other one leaves the section unread.
    let rules = policy.trusted_rules()?;
    let windows = vigil_sys::drvblock::windows_dir();
    let paths: Vec<String> = list
        .iter()
        .map(|driver| {
            if driver.path.trim().is_empty() {
                format!(r"{windows}\System32\drivers\{}.sys", driver.name)
            } else {
                vigil_sys::netcfg::driver_file(&driver.path, &windows)
            }
        })
        .collect();
    // `None` while new or changed driver files are still being hashed in the background: the
    // section counts as not read this round, so nothing is reported from a partial list.
    let hits = vigil_sys::drvblock::watch_hits(rules, &paths)?;
    Some(
        list.iter()
            .zip(paths)
            .zip(hits)
            .filter(|(_, hit)| hit.is_some())
            .map(|((driver, path), _)| (driver.name.to_lowercase(), path))
            .collect(),
    )
}

/// A driver newly on the blocklist list of this computer: critical when it starts with Windows.
pub fn vulnerable_alerts(
    old: &BTreeMap<String, String>,
    new: &BTreeMap<String, String>,
    drivers: Option<&BTreeMap<String, DriverPrint>>,
) -> Vec<Alert> {
    let mut out = Vec::new();
    for (name, path) in new {
        if old.contains_key(name) {
            continue;
        }
        let start = drivers
            .and_then(|d| d.get(name))
            .map(|d| d.start.as_str())
            .unwrap_or("");
        let severity = if matches!(start, "boot" | "system" | "auto") {
            "critical"
        } else {
            "warning"
        };
        out.push(alert(
            "driver",
            severity,
            "alerts",
            tr!("Vulnerable driver installed: {0}", name),
            tr!(
                "{0} is on Microsoft's list of drivers that attackers load to switch off security software. Uninstall or update the program that added it, and turn on the vulnerable driver blocklist in Windows Security.",
                path
            ),
        ));
    }
    out
}

// ------------------------------------------------------------------------------------ network settings

/// Each connected adapter's DNS servers and the proxies; `None` when one of them cannot be read.
fn network_print() -> Option<NetPrint> {
    let adapters = vigil_sys::netcfg::adapters_light()?;
    let winhttp = vigil_sys::netcfg::winhttp_proxy()?;
    let user = vigil_sys::netcfg::user_proxy()?;
    let dns = adapters
        .into_iter()
        .filter(|a| a.up && !a.dns.is_empty())
        .map(|a| {
            (
                a.guid.to_lowercase(),
                DnsPrint {
                    name: a.name,
                    servers: a.dns,
                    manual: !a.static_dns.is_empty(),
                },
            )
        })
        .collect();
    Some(NetPrint {
        dns,
        winhttp: winhttp.server,
        proxy: user.server,
        pac: user.pac_url,
    })
}

/// Changes of the DNS servers and proxies. A server list the network handed out (DHCP) changes
/// with the network, so it is information; one set by hand or by a program is worth a look, as
/// is any new proxy. An adapter that appears or goes away is a network change, not news.
pub fn network_alerts(old: &NetPrint, new: &NetPrint) -> Vec<Alert> {
    let mut out = Vec::new();
    for (guid, now) in &new.dns {
        let Some(before) = old.dns.get(guid) else {
            continue;
        };
        if before.servers == now.servers {
            continue;
        }
        let servers = now.servers.join(", ");
        let (severity, detail) = if now.manual {
            (
                "warning",
                tr!(
                    "Now: {0}. They were set by hand or by a program, not by the network.",
                    servers
                ),
            )
        } else {
            ("info", tr!("Now: {0}, as the network handed them out.", servers))
        };
        out.push(alert(
            "network",
            severity,
            "network",
            tr!("DNS servers changed on {0}", now.name),
            detail,
        ));
    }
    // (before, now, the title when it is set, the title when it is removed)
    type Proxy<'a> = (&'a String, &'a String, fn(&str) -> String, fn() -> String);
    let proxies: [Proxy; 3] = [
        (
            &old.winhttp,
            &new.winhttp,
            |now| tr!("Proxy for Windows services set: {0}", now),
            || tr!("Proxy for Windows services removed"),
        ),
        (
            &old.proxy,
            &new.proxy,
            |now| tr!("Proxy set: {0}", now),
            || tr!("Proxy removed"),
        ),
        (
            &old.pac,
            &new.pac,
            |now| tr!("Proxy script set: {0}", now),
            || tr!("Proxy script removed"),
        ),
    ];
    for (before, now, set, removed) in proxies {
        if before.eq_ignore_ascii_case(now) {
            continue;
        }
        if now.is_empty() {
            out.push(alert(
                "network",
                "info",
                "network",
                removed(),
                tr!("Web traffic no longer goes through {0}.", before),
            ));
        } else {
            out.push(alert(
                "network",
                "warning",
                "network",
                set(now),
                tr!(
                    "Web traffic now goes through {0}; whoever runs it sees and can change it.",
                    now
                ),
            ));
        }
    }
    out
}

// ------------------------------------------------------------------------------------ hosts file

fn hosts_path() -> PathBuf {
    windows_folder().join(r"System32\drivers\etc\hosts")
}

/// FNV-1a, as hex: enough to see that the file's contents changed.
fn short_hash(bytes: &[u8]) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    format!("{hash:016x}")
}

/// The names a hosts file redirects (lower case) -> the address; `localhost` names are left out.
pub fn hosts_redirects(text: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or_default();
        let mut parts = line.split_whitespace();
        let Some(address) = parts.next() else { continue };
        if address.parse::<std::net::IpAddr>().is_err() {
            continue;
        }
        for name in parts {
            let name = name.to_lowercase();
            if matches!(
                name.as_str(),
                "localhost" | "localhost.localdomain" | "ip6-localhost" | "ip6-loopback" | "broadcasthost"
            ) {
                continue;
            }
            out.entry(name).or_insert_with(|| address.to_string());
        }
    }
    out
}

/// The hosts file's print; `None` when it cannot be read. When its size and time match `previous`,
/// the file is not read again.
fn read_hosts(path: &Path, previous: Option<&HostsPrint>) -> Option<HostsPrint> {
    let meta = match std::fs::metadata(path) {
        Ok(meta) => meta,
        // No hosts file at all: nothing is redirected.
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Some(HostsPrint::default()),
        Err(_) => return None,
    };
    let (size, modified) = (meta.len(), modified_ms(&meta));
    if let Some(before) = previous
        && before.size == size
        && before.modified == modified
    {
        return Some(before.clone());
    }
    let mut bytes = Vec::new();
    {
        use std::io::Read;
        let file = std::fs::File::open(path).ok()?;
        file.take(MAX_HOSTS).read_to_end(&mut bytes).ok()?;
    }
    Some(HostsPrint {
        size,
        modified,
        hash: short_hash(&bytes),
        redirects: hosts_redirects(&String::from_utf8_lossy(&bytes)),
    })
}

/// Security, update and banking names malware redirects (to block updates or show fake sites).
const SENSITIVE_HOSTS: [&str; 18] = [
    "microsoft.com",
    "windowsupdate",
    "windows.com",
    "live.com",
    "defender",
    "virustotal",
    "malwarebytes",
    "kaspersky",
    "eset.com",
    "avast",
    "avg.com",
    "bitdefender",
    "norton",
    "mcafee",
    "sophos",
    "trendmicro",
    "paypal",
    "bank",
];

fn blocking_address(address: &str) -> bool {
    matches!(address, "0.0.0.0" | "127.0.0.1" | "::" | "::1" | "::0")
}

pub fn hosts_alert(old: &HostsPrint, new: &HostsPrint) -> Option<Alert> {
    if old.hash == new.hash && !old.hash.is_empty() {
        return None;
    }
    let added: Vec<(&String, &String)> = new
        .redirects
        .iter()
        .filter(|(name, address)| old.redirects.get(*name) != Some(*address))
        .collect();
    if added.is_empty() {
        return None;
    }
    let sensitive = added
        .iter()
        .any(|(name, _)| SENSITIVE_HOSTS.iter().any(|s| name.contains(s)));
    let blocking_only = added.iter().all(|(_, address)| blocking_address(address));
    let severity = if sensitive {
        "critical"
    } else if blocking_only {
        "info"
    } else {
        "warning"
    };
    let mut names: Vec<&str> = added.iter().take(3).map(|(name, _)| name.as_str()).collect();
    let more = added.len().saturating_sub(names.len());
    let shown_more = tr!("and {0} more", more);
    if more > 0 {
        names.push(&shown_more);
    }
    let mut addresses: Vec<&str> = added.iter().map(|(_, address)| address.as_str()).collect();
    addresses.sort_unstable();
    addresses.dedup();
    Some(alert(
        "hosts",
        severity,
        "alerts",
        tr!("The hosts file now redirects {0}", names.join(", ")),
        tr!(
            "These names now lead to {0} instead of their real servers. Malware does this to block security updates or to send you to fake sites; ad blockers do it too.",
            addresses.join(", ")
        ),
    ))
}

// ------------------------------------------------------------------------------------ Windows logs

/// Where the watch reads log events from (Windows, or a fake in tests). `Err(())` only says "could
/// not be read": the watch skips that log for this check, it has nothing more to report.
#[allow(clippy::result_unit_err)]
pub trait LogSource {
    /// The newest record of a log: `Ok(None)` when it is empty, `Err` when it cannot be read.
    fn newest(&self, log: &str) -> Result<Option<(u64, i64)>, ()>;
    /// The events with one of `ids` after record `after`, oldest first, at most `max`.
    fn read_after(&self, log: &str, ids: &[u32], after: u64, max: usize) -> Result<Vec<LogEvent>, ()>;
}

struct WindowsLogs;

impl LogSource for WindowsLogs {
    fn newest(&self, log: &str) -> Result<Option<(u64, i64)>, ()> {
        vigil_sys::watchlog::newest(log).map_err(|_| ())
    }

    fn read_after(&self, log: &str, ids: &[u32], after: u64, max: usize) -> Result<Vec<LogEvent>, ()> {
        vigil_sys::watchlog::read_after(log, ids, after, max).map_err(|_| ())
    }
}

pub const SYSTEM_LOG: &str = "System";
pub const SECURITY_LOG: &str = "Security";
pub const DEFENDER_LOG: &str = "Microsoft-Windows-Windows Defender/Operational";
pub const WMI_LOG: &str = "Microsoft-Windows-WMI-Activity/Operational";

/// The logs and event ids the watch reads.
pub const WATCHED_LOGS: [(&str, &[u32]); 4] = [
    // A service installed; a log cleared.
    (SYSTEM_LOG, &[7045, 104]),
    // The Security log cleared; account created; member added to a group; scheduled task created.
    (SECURITY_LOG, &[1102, 4720, 4732, 4698]),
    // Threat found; action taken; real-time protection off; configuration changed.
    (DEFENDER_LOG, &[1116, 1117, 5001, 5007]),
    // A permanent WMI event subscription.
    (WMI_LOG, &[5861]),
];

/// Reads each watched log from where `previous` stopped: the new marks (logs that could not be
/// read are left out, so the old mark stays), the events found, and the logs that could not be
/// read. A log seen for the first time is only marked: what it already holds is not news.
pub fn read_events(
    source: &dyn LogSource,
    previous: &BTreeMap<String, LogMark>,
    now: i64,
) -> (BTreeMap<String, LogMark>, Vec<LogEvent>, Vec<String>) {
    let mut marks = BTreeMap::new();
    let mut hits = Vec::new();
    let mut hidden = Vec::new();
    for (log, ids) in WATCHED_LOGS {
        let newest = match source.newest(log) {
            Ok(newest) => newest.map_or(LogMark { record: 0, time: now }, |(record, time)| LogMark {
                record,
                time,
            }),
            Err(()) => {
                hidden.push(log.to_string());
                continue;
            }
        };
        let Some(before) = previous.get(log) else {
            marks.insert(log.to_string(), newest);
            continue;
        };
        if newest.record == before.record {
            marks.insert(log.to_string(), *before);
            continue;
        }
        // The numbers went back: the log was cleared (or recreated). Read it all, keep what is
        // newer than the last check's mark.
        let reset = newest.record < before.record;
        let after = if reset { 0 } else { before.record };
        let Ok(found) = source.read_after(log, ids, after, MAX_EVENTS) else {
            hidden.push(log.to_string());
            continue;
        };
        // Capped: go on from the last event read next time, so nothing is skipped.
        let mark = match found.last() {
            Some(last) if found.len() >= MAX_EVENTS && !reset => LogMark {
                record: last.record_id,
                time: last.time_ms,
            },
            // An event written between reading the newest record and reading the events has been
            // read (and reported) already: the mark never stays behind it, or it would come back.
            Some(last) if last.record_id > newest.record => LogMark {
                record: last.record_id,
                time: last.time_ms,
            },
            _ => newest,
        };
        hits.extend(found.into_iter().filter(|e| !reset || e.time_ms > before.time));
        marks.insert(log.to_string(), mark);
    }
    (marks, hits, hidden)
}

/// The hash a WMI subscription is remembered by.
fn wmi_key(event: &LogEvent) -> String {
    let text = format!("{}|{}", event.get("Namespace"), event.get("CONSUMER")).to_lowercase();
    short_hash(text.as_bytes())
}

/// A path from an event, without Defender's `file:_` style prefix.
fn event_path(text: &str) -> String {
    text.split_once(":_").map_or(text, |(_, rest)| rest).to_string()
}

fn shorten(text: &str, max: usize) -> String {
    if text.chars().count() > max {
        format!("{}…", text.chars().take(max).collect::<String>())
    } else {
        text.to_string()
    }
}

/// An account name from an event; "" for the "-" Windows writes when there is none.
fn account(event: &LogEvent, name: &str, sid: &str) -> String {
    let value = event.get(name);
    if value.is_empty() || value == "-" {
        event.get(sid).to_string()
    } else {
        value.to_string()
    }
}

/// Alerts for the events read by this check. An event that a fingerprint section already reports
/// (a new service, a new task, Defender turned off, a new exclusion) is left out, as is a WMI
/// subscription reported before.
pub fn event_alerts(hits: &[LogEvent], old: &Fingerprint, new: &Fingerprint) -> Vec<Alert> {
    let mut out: Vec<Alert> = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for event in hits {
        let Some(found) = event_alert(event, old, new) else {
            continue;
        };
        // The same event logged several times in one minute (a threat found again) is one alert.
        if !seen.insert((found.title.clone(), found.detail.clone())) {
            continue;
        }
        out.push(found);
    }
    if out.len() > MAX_EVENT_ALERTS {
        let more = out.len() - MAX_EVENT_ALERTS;
        out.truncate(MAX_EVENT_ALERTS);
        out.push(alert(
            "event",
            "info",
            "alerts",
            tr!("{0} more events from the Windows logs", more),
            tr!("Open Event Viewer to see them all."),
        ));
    }
    out
}

fn event_alert(event: &LogEvent, old: &Fingerprint, new: &Fingerprint) -> Option<Alert> {
    let by = || {
        let who = account(event, "SubjectUserName", "SubjectUserSid");
        if who.is_empty() { tr!("an unknown account") } else { who }
    };
    Some(match (event.log.as_str(), event.event_id) {
        (SYSTEM_LOG, 7045) => {
            let name = event.get("ServiceName");
            // The services section reports a service that is still there.
            if let Some(services) = &new.services
                && (services.contains_key(&name.to_lowercase())
                    || services.values().any(|s| s.display.eq_ignore_ascii_case(name)))
            {
                return None;
            }
            alert(
                "event",
                "warning",
                "services",
                tr!("Service installed: {0}", name),
                event.get("ImagePath").to_string(),
            )
        }
        (SYSTEM_LOG, 104) | (SECURITY_LOG, 1102) => {
            let channel = match event.get("Channel") {
                "" => SECURITY_LOG,
                channel => channel,
            };
            alert(
                "event",
                "critical",
                "alerts",
                tr!("The {0} log was cleared", channel),
                tr!(
                    "Cleared by {0}. Clearing a log erases the record of what happened; intruders do it to hide their tracks.",
                    by()
                ),
            )
        }
        (SECURITY_LOG, 4720) => alert(
            "event",
            "warning",
            "accounts",
            tr!("New account: {0}", account(event, "TargetUserName", "TargetSid")),
            tr!("Created by {0}.", by()),
        ),
        (SECURITY_LOG, 4732) => {
            // Only Administrators (S-1-5-32-544): other groups are routine.
            if !event.get("TargetSid").eq_ignore_ascii_case("S-1-5-32-544") {
                return None;
            }
            alert(
                "event",
                "critical",
                "accounts",
                tr!(
                    "Added to Administrators: {0}",
                    account(event, "MemberName", "MemberSid")
                ),
                tr!("Added by {0}.", by()),
            )
        }
        (SECURITY_LOG, 4698) => {
            let task = event.get("TaskName");
            let key = task.to_lowercase();
            if new.task_files.as_ref().is_some_and(|files| files.contains_key(&key)) {
                return None;
            }
            alert(
                "event",
                "warning",
                "tasks",
                tr!("Scheduled task created: {0}", last_part(task)),
                tr!("{0}, created by {1}.", task, by()),
            )
        }
        (DEFENDER_LOG, 1116) => alert(
            "event",
            "critical",
            "protection",
            tr!("Microsoft Defender found a threat: {0}", event.get("Threat Name")),
            event_path(event.get("Path")),
        ),
        (DEFENDER_LOG, 1117) => alert(
            "event",
            "info",
            "protection",
            tr!("Microsoft Defender acted on a threat: {0}", event.get("Threat Name")),
            tr!("{0}: {1}", event.get("Action Name"), event_path(event.get("Path"))),
        ),
        (DEFENDER_LOG, 5001) => {
            // Still off: the security switch reports it.
            if new.security.as_ref().and_then(|s| s.get("defender")) == Some(&false) {
                return None;
            }
            alert(
                "event",
                "critical",
                "protection",
                tr!("Microsoft Defender real-time protection was turned off"),
                tr!("It is on again now, but files were not scanned for a while."),
            )
        }
        (DEFENDER_LOG, 5007) => {
            let value = event.get("New Value");
            let lower = value.to_lowercase();
            let marker = r"\exclusions\";
            let at = lower.find(marker)?;
            // `...\Exclusions\Paths\C:\Temp = 0x0`: the list, then the excluded name.
            let rest = &value[at + marker.len()..];
            let name = rest.split_once('\\').map_or(rest, |(_, name)| name);
            let name = name.split(" = ").next().unwrap_or(name).trim();
            if name.is_empty() {
                return None;
            }
            // The exclusion keys are readable here: the hook section reports it.
            if new
                .hooks
                .keys()
                .any(|id| id.starts_with("exclusions_") && !id.starts_with("exclusions_policy"))
            {
                return None;
            }
            alert(
                "security",
                "critical",
                "protection",
                tr!("New Microsoft Defender exclusion: {0}", name),
                tr!(
                    "Microsoft Defender no longer scans it. Malware adds exclusions to hide; if you did not add it, remove it on the Protection page."
                ),
            )
        }
        (WMI_LOG, 5861) => {
            if old.wmi_seen.contains(&wmi_key(event)) {
                return None;
            }
            alert(
                "event",
                "critical",
                "alerts",
                tr!("New permanent WMI event subscription"),
                tr!(
                    "{0} (in {1}). Permanent subscriptions run a command when something happens; malware uses them to start again.",
                    shorten(event.get("CONSUMER"), 300),
                    event.get("Namespace")
                ),
            )
        }
        _ => return None,
    })
}

// ------------------------------------------------------------------------------------ the saved state

/// `watch.json`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default, rename_all = "camelCase")]
pub struct WatchFile {
    pub settings: WatchSettings,
    pub baseline: Fingerprint,
    /// Newest first, at most [`MAX_ALERTS`] (plus unread critical ones, up to [`MAX_KEPT`]).
    pub alerts: Vec<Alert>,
    pub next_id: u64,
    /// Notifications are paused until then (ms since 1970).
    pub notify_paused_until: Option<i64>,
    /// The language the user chose last, in any copy of Vigil ("es"); "" before one was chosen.
    /// Alerts, notifications and the tray menu use it.
    pub language: String,
    /// Automatic scans: the schedule's arming time, the last run and its result.
    pub auto_scan: crate::autoscan::AutoScanState,
    /// The check for a newer Vigil: when it last ran and what it found.
    pub update: crate::version_check::UpdateState,
}

/// Drops the oldest alerts beyond [`MAX_ALERTS`], never an unread critical one (up to [`MAX_KEPT`]).
fn keep_alerts(alerts: &mut Vec<Alert>) {
    let mut excess = alerts.len().saturating_sub(MAX_ALERTS);
    let mut index = alerts.len();
    while excess > 0 && index > 0 {
        index -= 1;
        if alerts[index].severity == "critical" && !alerts[index].read {
            continue;
        }
        alerts.remove(index);
        excess -= 1;
    }
    alerts.truncate(MAX_KEPT);
}

impl WatchFile {
    /// Stores new alerts and returns them with their ids and time, most severe first. The list
    /// stays newest first, and within one check the most severe alert comes first.
    pub fn add_alerts(&mut self, mut alerts: Vec<Alert>, now: i64) -> Vec<Alert> {
        // Most severe first, in the order they were found within one severity; the ids count
        // down along that order, so the list (newest, i.e. highest id, first) shows it too.
        alerts.sort_by_key(|a| std::cmp::Reverse(severity_rank(&a.severity)));
        let count = alerts.len() as u64;
        for (index, alert) in alerts.iter_mut().enumerate() {
            alert.id = self.next_id + count - index as u64;
            alert.time = now;
        }
        self.next_id += count;
        let mut all = alerts.clone();
        all.append(&mut self.alerts);
        keep_alerts(&mut all);
        self.alerts = all;
        alerts
    }

    /// Notifications are paused now. A pause that ends further away than [`PAUSE_MS`] (the clock
    /// was set back) has ended.
    pub fn notifications_paused(&self, now: i64) -> bool {
        self.notify_paused_until
            .is_some_and(|until| until > now && until - now <= PAUSE_MS)
    }
}

/// Where `watch.json` lives.
#[derive(Debug, Clone)]
struct Location {
    /// A folder opened by path: `%LOCALAPPDATA%`.
    base: PathBuf,
    /// The folders below it, opened by handle: `Vigil\watch`.
    parts: Vec<String>,
    /// The folder the base must be in once links are resolved: the user's profile.
    inside: Option<PathBuf>,
}

/// Reads and writes `watch.json`. Every change is load-modify-save under a lock that both copies
/// of Vigil take (elevated and not), so neither undoes the other's "mark as read".
pub struct Store {
    location: Location,
    lock: Mutex<()>,
    /// The state as last read, until this copy changes it or sees that the other one did: the
    /// window asks for it on every frame, which must not read the disk.
    cache: Mutex<Option<Arc<WatchFile>>>,
}

/// The state as read, and whether it had to be rebuilt.
struct Loaded {
    file: WatchFile,
    /// The file did not exist yet.
    missing: bool,
    /// The file was damaged: its bytes, to keep aside when the new state is saved (the state
    /// starts again, and an alert says so).
    damaged: Option<Vec<u8>>,
}

impl Store {
    /// `watch.json` in `dir` (tests, and the data folder when the profile cannot be found).
    pub fn new(dir: PathBuf) -> Self {
        let name = dir.file_name().map(|n| n.to_string_lossy().into_owned());
        let (base, parts) = match (dir.parent(), name) {
            (Some(parent), Some(name)) => (parent.to_path_buf(), vec![name]),
            _ => (dir, Vec::new()),
        };
        Self {
            location: Location {
                base,
                parts,
                inside: None,
            },
            lock: Mutex::new(()),
            cache: Mutex::new(None),
        }
    }

    /// `%LOCALAPPDATA%\Vigil\watch`, shared by elevated and standard runs; `None` without a profile.
    pub fn in_profile() -> Option<Self> {
        // From Windows, not the environment (which the user controls).
        let base = vigil_sys::paths::local_app_data()?;
        let profile = vigil_sys::paths::profile()?;
        Some(Self {
            location: Location {
                base,
                parts: vec!["Vigil".into(), "watch".into()],
                inside: Some(profile),
            },
            lock: Mutex::new(()),
            cache: Mutex::new(None),
        })
    }

    fn guard(&self) -> MutexGuard<'_, ()> {
        self.lock.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn folder(&self) -> PathBuf {
        let mut path = self.location.base.clone();
        path.extend(&self.location.parts);
        path
    }

    /// The file's path (only to see whether it changed; it is never opened by this path).
    pub fn path(&self) -> PathBuf {
        self.folder().join(FILE)
    }

    fn open(&self) -> io::Result<Dir> {
        let parts: Vec<&str> = self.location.parts.iter().map(String::as_str).collect();
        Dir::open(&self.location.base, &parts, self.location.inside.as_deref())
    }

    fn read(dir: &Dir) -> Result<Loaded, String> {
        match dir.read(FILE) {
            Ok(bytes) => match serde_json::from_slice::<WatchFile>(&bytes) {
                Ok(mut file) => {
                    keep_alerts(&mut file.alerts);
                    Ok(Loaded {
                        file,
                        missing: false,
                        damaged: None,
                    })
                }
                Err(_) => {
                    // Damaged (a crash or power loss while it was written, or edited by hand):
                    // start again, saying so; `update` keeps the damaged file for a look.
                    let mut file = WatchFile::default();
                    file.add_alerts(
                        vec![alert(
                            "watch",
                            "info",
                            "alerts",
                            tr!("The background watch started again"),
                            tr!(
                                "Its saved state was damaged and was set aside as {0}. Changes made before this moment may not be reported.",
                                DAMAGED
                            ),
                        )],
                        now_ms(),
                    );
                    Ok(Loaded {
                        file,
                        missing: false,
                        damaged: Some(bytes),
                    })
                }
            },
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Loaded {
                file: WatchFile::default(),
                missing: true,
                damaged: None,
            }),
            Err(error) => Err(error.to_string()),
        }
    }

    fn try_load(&self) -> Result<WatchFile, String> {
        let _guard = self.guard();
        let dir = self.open().map_err(|e| e.to_string())?;
        Ok(Self::read(&dir)?.file)
    }

    /// The saved state, read now (defaults when it cannot be read; nothing is written).
    pub fn load(&self) -> WatchFile {
        self.try_load().unwrap_or_default()
    }

    /// The saved state as last read (see [`Store::forget`]); one that could not be read is not kept.
    pub fn current(&self) -> Arc<WatchFile> {
        // Held while reading, so a change made meanwhile is forgotten after this, never before.
        let mut cache = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(file) = &*cache {
            return Arc::clone(file);
        }
        match self.try_load() {
            Ok(file) => Arc::clone(cache.insert(Arc::new(file))),
            Err(_) => Arc::default(),
        }
    }

    /// The next [`Store::current`] reads the file again: the other copy of Vigil changed it.
    pub fn forget(&self) {
        *self.cache.lock().unwrap_or_else(PoisonError::into_inner) = None;
    }

    /// Changes the saved state; it is written only when something changed. A state that cannot
    /// be read (other than missing or damaged) is not overwritten.
    pub fn update<T>(&self, change: impl FnOnce(&mut WatchFile) -> T) -> Result<T, String> {
        let result = self.update_file(change);
        self.forget();
        result
    }

    fn update_file<T>(&self, change: impl FnOnce(&mut WatchFile) -> T) -> Result<T, String> {
        let _guard = self.guard();
        let dir = self.open().map_err(|e| e.to_string())?;
        let _lock = dir.lock(LOCK, LOCK_WAIT).map_err(|e| e.to_string())?;
        let Loaded {
            mut file,
            missing,
            damaged,
        } = Self::read(&dir)?;
        if let Some(bytes) = &damaged {
            dir.write(DAMAGED, bytes).map_err(|e| e.to_string())?;
        }
        let before = file.clone();
        let result = change(&mut file);
        if missing || damaged.is_some() || file != before {
            let text = serde_json::to_vec(&file).map_err(|e| e.to_string())?;
            dir.write(FILE, &text).map_err(|e| e.to_string())?;
        }
        Ok(result)
    }
}

// ------------------------------------------------------------------------------------ notifications

/// Milliseconds on a clock that never goes back (unlike the wall clock).
pub fn monotonic_ms() -> u64 {
    static START: OnceLock<Instant> = OnceLock::new();
    let start = START.get_or_init(Instant::now);
    u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// Groups bursts: the first alert is shown at once; alerts that come within [`TOAST_GAP_MS`] of the
/// last notification wait and are shown together. Times are [`monotonic_ms`].
#[derive(Debug, Default)]
pub struct RateLimit {
    gap_ms: u64,
    last: Option<u64>,
    pending: Vec<Alert>,
}

impl RateLimit {
    pub fn new(gap_ms: u64) -> Self {
        Self {
            gap_ms,
            last: None,
            pending: Vec::new(),
        }
    }

    /// Queues alerts and returns the batch to show now as one notification (empty: nothing yet).
    pub fn offer(&mut self, alerts: Vec<Alert>, now: u64) -> Vec<Alert> {
        self.pending.extend(alerts);
        if self.pending.len() > MAX_ALERTS {
            let extra = self.pending.len() - MAX_ALERTS;
            self.pending.drain(..extra);
        }
        if self.pending.is_empty() || self.last.is_some_and(|last| now.saturating_sub(last) < self.gap_ms) {
            return Vec::new();
        }
        self.last = Some(now);
        std::mem::take(&mut self.pending)
    }

    /// Drops what is waiting (notifications were paused or turned off).
    pub fn clear(&mut self) {
        self.pending.clear();
    }
}

/// The notification for a batch: (title, body, page to open). The most severe alerts are named.
pub fn toast_text(batch: &[Alert]) -> (String, String, String) {
    match batch {
        [] => (String::new(), String::new(), String::new()),
        [one] => (one.title.clone(), one.detail.clone(), one.target.clone()),
        many => {
            let mut sorted: Vec<&Alert> = many.iter().collect();
            sorted.sort_by_key(|a| std::cmp::Reverse(severity_rank(&a.severity)));
            let mut lines: Vec<String> = sorted.iter().take(3).map(|a| a.title.clone()).collect();
            if many.len() > 3 {
                lines.push(tr!("and {0} more", many.len() - 3));
            }
            let first = &many[0].target;
            let target = if many.iter().all(|a| &a.target == first) {
                first.clone()
            } else {
                "alerts".into()
            };
            (tr!("Vigil noticed {0} changes", many.len()), lines.join("\n"), target)
        }
    }
}

/// Runs `f` in the language saved in the state ("" keeps this copy's own language).
pub fn in_language<R>(language: &str, f: impl FnOnce() -> R) -> R {
    if language.is_empty() {
        f()
    } else {
        vigil_i18n::with_language(language, f)
    }
}

// ------------------------------------------------------------------------------- elevated-only state

/// Hook sources only administrators can read: Microsoft Defender's exclusions.
fn private_hook(source: &str) -> bool {
    source.starts_with("exclusions")
}

/// Logs only administrators can read.
fn private_log(log: &str) -> bool {
    log.eq_ignore_ascii_case(SECURITY_LOG)
}

/// `section|key` entries of [`Fingerprint::absent`] that belong to the elevated-only part.
fn private_absent(key: &str) -> bool {
    key.starts_with("task|") || key.starts_with("taskfile|") || key.starts_with("hook:exclusions")
}

/// Splits a fingerprint into what a copy of Vigil without administrator rights reads too (kept in
/// the user's `watch.json`, which any program of the user can read and change) and what only an
/// elevated copy reads: scheduled tasks and their files, Defender's exclusions and the Security
/// log. The second part never leaves the administrators-only data folder.
pub fn split_private(fingerprint: &Fingerprint) -> (Fingerprint, Fingerprint) {
    let mut shared = fingerprint.clone();
    let mut private = Fingerprint {
        version: fingerprint.version,
        tasks: shared.tasks.take(),
        task_files: shared.task_files.take(),
        ..Default::default()
    };
    let hooks = std::mem::take(&mut shared.hooks);
    for (source, values) in hooks {
        if private_hook(&source) {
            private.hooks.insert(source, values);
        } else {
            shared.hooks.insert(source, values);
        }
    }
    let events = std::mem::take(&mut shared.events);
    for (log, mark) in events {
        if private_log(&log) {
            private.events.insert(log, mark);
        } else {
            shared.events.insert(log, mark);
        }
    }
    let (secret, open): (Vec<LogEvent>, Vec<LogEvent>) = std::mem::take(&mut shared.event_hits)
        .into_iter()
        .partition(|hit| private_log(&hit.log));
    shared.event_hits = open;
    private.event_hits = secret;
    let absent = std::mem::take(&mut shared.absent);
    for (key, since) in absent {
        if private_absent(&key) {
            private.absent.insert(key, since);
        } else {
            shared.absent.insert(key, since);
        }
    }
    (shared, private)
}

/// Alerts of older `watch.json` files (before [`Alert::private`]) that quote what only
/// administrators can read: tasks, Defender exclusions, and the Security log's accounts and tasks.
fn quotes_private(alert: &Alert) -> bool {
    alert.private
        || alert.kind == "task"
        || (alert.kind == "hook" && alert.target == "protection")
        || (alert.kind == "event" && matches!(alert.target.as_str(), "accounts" | "tasks"))
}

/// Ids of the administrators-only alerts start here, so they never meet the shared file's ids.
const PRIVATE_IDS: u64 = 1 << 40;

/// Newest first (time, then id), the order both files keep.
fn newest_first(alerts: &mut [Alert]) {
    alerts.sort_by(|a, b| b.time.cmp(&a.time).then(b.id.cmp(&a.id)));
}

/// What an elevated window shows: its administrators-only alerts and its own copies of the alerts
/// it wrote to the user's file (`mirror`), plus the user's file's other alerts (those the copy
/// without rights raised). A user's-file alert that has a copy here is dropped in favour of the
/// copy, so editing, deleting or marking read the user's file never hides what the elevated copy
/// recorded.
pub fn merge_alerts(shared: Vec<Alert>, private: Vec<Alert>) -> Vec<Alert> {
    let copies: std::collections::HashSet<(u64, i64)> =
        private.iter().filter(|a| a.mirror).map(|a| (a.id, a.time)).collect();
    let mut all: Vec<Alert> = shared
        .into_iter()
        .filter(|a| !copies.contains(&(a.id, a.time)))
        .collect();
    all.extend(private);
    newest_first(&mut all);
    all
}

/// What an elevated check saves (see `Watcher::check_elevated`): `previous` is its own baseline
/// from the administrators-only `private` state, `current` what it read now. Returns the new alerts
/// (most severe first) and the problem to show, if a state could not be saved.
pub(crate) fn record_elevated(
    shared: &Store,
    private: &Store,
    previous: Fingerprint,
    current: Fingerprint,
    now: i64,
) -> (Vec<Alert>, Option<String>) {
    let (old_shared, old_private) = split_private(&previous);
    let (new_shared, new_private) = split_private(&current);
    let shared_alerts = diff(&old_shared, &new_shared);
    let mut private_alerts = diff(&old_private, &new_private);
    for alert in &mut private_alerts {
        alert.private = true;
    }
    let next = merged(&previous, current);
    let (next_shared, _) = split_private(&next);
    let saved = shared.update(|file| {
        file.baseline = next_shared;
        // Alerts an older Vigil left in the user's file that quote secrets move to the data folder.
        let (moved, kept): (Vec<Alert>, Vec<Alert>) =
            std::mem::take(&mut file.alerts).into_iter().partition(quotes_private);
        file.alerts = kept;
        (file.add_alerts(shared_alerts.clone(), now), moved)
    });
    let (mut out, moved, mut problem) = match saved {
        Ok((added, moved)) => (added, moved, None),
        Err(problem) => (Vec::new(), Vec::new(), Some(problem)),
    };
    let unsaved = if problem.is_some() { shared_alerts } else { Vec::new() };
    // Every alert written to the user's file is also kept here: that file can be edited by any
    // program the user runs, this one cannot.
    let mirrors: Vec<Alert> = out
        .iter()
        .map(|alert| Alert {
            mirror: true,
            ..alert.clone()
        })
        .collect();
    let result = private.update(|file| {
        file.baseline = next;
        file.next_id = file.next_id.max(PRIVATE_IDS);
        for mut alert in moved {
            alert.private = true;
            file.alerts.push(alert);
        }
        file.alerts.extend(mirrors);
        newest_first(&mut file.alerts);
        keep_alerts(&mut file.alerts);
        let mut all = private_alerts;
        all.extend(unsaved);
        file.add_alerts(all, now)
    });
    match result {
        Ok(added) => out.extend(added),
        Err(error) => problem = Some(problem.map_or(error.clone(), |p| format!("{p}; {error}"))),
    }
    out.sort_by_key(|a| std::cmp::Reverse(severity_rank(&a.severity)));
    (out, problem)
}

// ------------------------------------------------------------------------------------ one copy watches

/// What happened when this copy asked for the watch's named mutex.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Claim {
    /// It was free: this copy watches.
    Created,
    /// Another program holds the name (or it can't be opened).
    Taken,
}

/// Whether a copy that found the mutex taken watches anyway, under the fallback name: only when no
/// other copy of this Vigil is running, i.e. the name is held by some other program (squatting it
/// would otherwise silence the watch for good).
pub fn watch_anyway(claim: Claim, another_vigil: bool) -> bool {
    claim == Claim::Taken && !another_vigil
}

/// Holds the named mutex that makes this copy the one that watches (and shows the tray icon).
/// Another copy of Vigil (elevated or not) finds it taken. The mutex grants access to SYSTEM,
/// Administrators and this user only. When the name is taken but no other copy of this Vigil is
/// running, another program holds it: this copy says so and watches under a fallback name for its
/// integrity level, so a squatter cannot stop the watch.
pub fn claim_watch() -> bool {
    use windows::core::w;
    static HELD: AtomicBool = AtomicBool::new(false);
    if HELD.load(Ordering::Acquire) {
        return true;
    }
    if create_watch_mutex(w!("Local\\Vigil.Watch")) == Claim::Created {
        HELD.store(true, Ordering::Release);
        return true;
    }
    if !watch_anyway(Claim::Taken, another_vigil_running()) {
        return false;
    }
    eprintln!("the watch's name is held by a program that is not Vigil; watching under a fallback name");
    let elevated = vigil_sys::elevation::is_elevated();
    let private = if elevated { create_private_watch_mutex() } else { None };
    let standard = if elevated {
        Claim::Taken
    } else {
        create_watch_mutex(w!("Local\\Vigil.Watch.Standard"))
    };
    let watching = watch_after_squat(elevated, private, standard);
    if watching {
        HELD.store(true, Ordering::Release);
    }
    watching
}

/// After the shared name turned out to be held by another program: whether this copy watches.
/// An elevated copy uses a mutex in a private namespace only administrators can create (`private`;
/// a program without rights cannot take that name first), and watches anyway when even that can't
/// be made (`None`): a squatter never stops the elevated watch. A copy without rights uses its own
/// fallback name (`standard`).
pub fn watch_after_squat(elevated: bool, private: Option<Claim>, standard: Claim) -> bool {
    if elevated {
        private != Some(Claim::Taken)
    } else {
        standard == Claim::Created
    }
}

/// The elevated copy's watch mutex, inside a private namespace whose boundary is the
/// Administrators group: only a process with that group enabled can create or open it, so a
/// program running with the user's normal rights cannot create the name first. `None` when the
/// namespace can't be made. The namespace and the mutex stay open for the life of the process.
fn create_private_watch_mutex() -> Option<Claim> {
    use windows::Win32::Foundation::{ERROR_ALREADY_EXISTS, GetLastError, HLOCAL, LocalFree};
    use windows::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
    use windows::Win32::Security::{
        CreateWellKnownSid, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES, WinBuiltinAdministratorsSid,
    };
    use windows::Win32::System::Threading::{
        AddSIDToBoundaryDescriptor, CreateBoundaryDescriptorW, CreateMutexW, CreatePrivateNamespaceW,
        OpenPrivateNamespaceW,
    };
    use windows::core::w;
    // SECURITY_MAX_SID_SIZE.
    let mut sid = [0u8; 68];
    let mut size = sid.len() as u32;
    // SAFETY: `sid` is writable for `size` bytes; a built-in group needs no domain SID.
    unsafe {
        CreateWellKnownSid(
            WinBuiltinAdministratorsSid,
            None,
            Some(PSID(sid.as_mut_ptr().cast())),
            &mut size,
        )
    }
    .ok()?;
    // SAFETY: a static NUL-terminated name. The descriptor is kept for the life of the process,
    // which the namespace needs.
    let mut boundary = unsafe { CreateBoundaryDescriptorW(w!("Vigil.Watch"), 0) };
    if boundary.is_invalid() {
        return None;
    }
    // SAFETY: `boundary` is the descriptor just created; the API copies the SID from `sid`.
    unsafe { AddSIDToBoundaryDescriptor(&mut boundary, PSID(sid.as_mut_ptr().cast())) }.ok()?;
    let text: Vec<u16> = "D:P(A;;GA;;;SY)(A;;GA;;;BA)"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut sd = PSECURITY_DESCRIPTOR::default();
    // SAFETY: `text` is NUL-terminated; the descriptor is LocalAlloc'd and freed below.
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(windows::core::PCWSTR(text.as_ptr()), 1, &mut sd, None)
    }
    .ok()?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.0,
        bInheritHandle: false.into(),
    };
    // SAFETY: `attributes` and the boundary live for the call; the alias is static.
    let mut namespace =
        unsafe { CreatePrivateNamespaceW(Some(&attributes), boundary.0.cast_const(), w!("VigilWatch")) };
    if namespace.is_invalid() {
        // Another elevated copy made it first (the same boundary): open it.
        // SAFETY: as above.
        namespace = unsafe { OpenPrivateNamespaceW(boundary.0.cast_const(), w!("VigilWatch")) };
    }
    // SAFETY: the descriptor came from the conversion above and is freed once.
    unsafe {
        let _ = LocalFree(Some(HLOCAL(sd.0)));
    }
    if namespace.is_invalid() {
        return None;
    }
    // SAFETY: a static name in the private namespace; the handle is kept when the mutex is created.
    let handle = unsafe { CreateMutexW(None, false, w!("VigilWatch\\Watch")) };
    // SAFETY: reads this thread's last error, set by CreateMutexW above.
    let existed = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
    match handle {
        Ok(handle) if !handle.is_invalid() && !existed => Some(Claim::Created),
        Ok(_) => Some(Claim::Taken),
        Err(_) => None,
    }
}

/// Creates the named mutex with a DACL for SYSTEM, Administrators and this user; the handle is
/// kept open for the life of the process on purpose (closing it would let another copy watch).
fn create_watch_mutex(name: windows::core::PCWSTR) -> Claim {
    use windows::Win32::Foundation::{ERROR_ALREADY_EXISTS, GetLastError, HLOCAL, LocalFree};
    use windows::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
    use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows::Win32::System::Threading::CreateMutexW;
    let user = vigil_sys::accounts::token_user_sid().unwrap_or_default();
    let sddl = if user.starts_with("S-1-") {
        format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{user})")
    } else {
        "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;IU)".to_string()
    };
    let text: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
    let mut sd = PSECURITY_DESCRIPTOR::default();
    // SAFETY: `text` is NUL-terminated; the descriptor is LocalAlloc'd and freed below.
    let converted = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(windows::core::PCWSTR(text.as_ptr()), 1, &mut sd, None)
    };
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.0,
        bInheritHandle: false.into(),
    };
    // SAFETY: the name is a static NUL-terminated string; `attributes` (and its descriptor) live
    // for the call. The handle is deliberately never closed when the mutex is created.
    let handle = unsafe {
        CreateMutexW(
            converted.is_ok().then_some(std::ptr::from_ref(&attributes)),
            false,
            name,
        )
    };
    // SAFETY: GetLastError reads this thread's last error, set by CreateMutexW above.
    let existed = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
    if converted.is_ok() {
        // SAFETY: the descriptor came from the conversion above and is freed once.
        unsafe {
            let _ = LocalFree(Some(HLOCAL(sd.0)));
        }
    }
    match handle {
        Ok(handle) if !handle.is_invalid() && !existed => Claim::Created,
        Ok(handle) => {
            if !handle.is_invalid() {
                // SAFETY: the handle was just returned by CreateMutexW and is not used again.
                let _ = unsafe { windows::Win32::Foundation::CloseHandle(handle) };
            }
            Claim::Taken
        }
        // Access denied: a copy (or a program) with other rights created it.
        Err(_) => Claim::Taken,
    }
}

/// Another process runs this same `vigil.exe` (same path).
fn another_vigil_running() -> bool {
    let Ok(exe) = std::env::current_exe() else { return true };
    let own = std::process::id();
    vigil_actions::find_processes(Some(&exe.to_string_lossy()), &[], &[], None)
        .iter()
        .any(|p| p.pid != own)
}

// ------------------------------------------------------------------------------------ the watcher

pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// What the UI shows (Home, Alerts, the status bar, Settings).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Status {
    /// This copy runs the checks; false: another Vigil window does.
    pub owner: bool,
    pub watching: bool,
    /// Last check by this copy (ms since 1970).
    pub last_check: Option<i64>,
    pub unread: usize,
    pub notify_paused_until: Option<i64>,
    /// Scheduled tasks are watched only when elevated.
    pub tasks_watched: bool,
    /// Windows logs the last check could not read (the Security log without administrator rights).
    pub logs_hidden: Vec<String>,
    pub settings: WatchSettings,
    /// Vigil starts in the tray at sign-in.
    pub autostart: bool,
    /// The newest alerts (at most five).
    pub recent: Vec<Alert>,
    /// The last check failed to save its state (shown, never fatal).
    pub error: Option<String>,
    /// Automatic scans: the schedule, the next and the last one.
    pub auto_scan: crate::autoscan::AutoScanView,
}

/// What the watch needs from the front end it runs in.
pub trait WatchHost: Send + Sync {
    /// This copy took over the watch from one that quit: it gets the tray icon.
    fn became_owner(&self);
    /// Shows a notification about `page` (already in the watch's language).
    fn notify(&self, title: &str, body: &str, page: &str);
    /// The watch's state changed: refresh the window and the tray menu.
    fn changed(&self, status: &Status);
}

/// The tray menu's two changing texts, for the state in `file`: (watching, notifications).
fn tray_texts(file: &WatchFile) -> (String, String) {
    let watching = if file.settings.watching {
        tr!("Pause watching")
    } else {
        tr!("Resume watching")
    };
    let notifications = if file.notifications_paused(now_ms()) {
        tr!("Resume notifications")
    } else {
        tr!("Pause notifications for 1 hour")
    };
    (watching, notifications)
}

pub struct Watcher {
    pub(crate) store: Store,
    /// An elevated copy's own state in the administrators-only data folder: the whole baseline
    /// it compares with, and the alerts that quote what only administrators can read.
    private: OnceLock<Store>,
    elevated: bool,
    owner: AtomicBool,
    last_check: AtomicI64,
    error: Mutex<Option<String>>,
    wake: (Mutex<bool>, Condvar),
    limiter: Mutex<RateLimit>,
    /// The saved state's size and time when this copy last looked (to see the other copy's changes).
    seen: Mutex<Option<(u64, i64)>>,
    /// Logs the last check could not read.
    logs_hidden: Mutex<Vec<String>>,
    /// Where automatic scans save their reports (the data folder's `scans`); unset: no scans.
    pub(crate) scans: OnceLock<PathBuf>,
    /// An automatic scan runs in this copy.
    pub(crate) scan_running: AtomicBool,
    /// Battery, full screen and processor use, for automatic scans.
    pub(crate) conditions: crate::autoscan::SystemConditions,
}

impl Watcher {
    pub fn new(store: Store, elevated: bool, owner: bool) -> Self {
        Self {
            store,
            private: OnceLock::new(),
            elevated,
            owner: AtomicBool::new(owner),
            last_check: AtomicI64::new(0),
            error: Mutex::new(None),
            wake: (Mutex::new(false), Condvar::new()),
            limiter: Mutex::new(RateLimit::new(TOAST_GAP_MS)),
            seen: Mutex::new(None),
            logs_hidden: Mutex::new(Vec::new()),
            scans: OnceLock::new(),
            scan_running: AtomicBool::new(false),
            conditions: crate::autoscan::SystemConditions::default(),
        }
    }

    /// An elevated copy's own state, in its administrators-only data folder (`dir`, not the
    /// user's profile): see [`split_private`]. Ignored for a copy without administrator rights.
    pub fn set_private_store(&self, dir: PathBuf) {
        if self.elevated {
            let store = Store::new(dir);
            if store.path() != self.store.path() {
                let _ = self.private.set(store);
            }
        }
    }

    fn private_store(&self) -> Option<&Store> {
        self.private.get().filter(|_| self.elevated)
    }

    /// Every alert this copy may show, newest first: the shared ones, plus the administrators-only
    /// ones for an elevated copy (whose own copies replace the user's file's, see [`merge_alerts`]).
    pub fn alerts(&self) -> Vec<Alert> {
        let shared = self.store.current().alerts.clone();
        match self.private_store() {
            Some(private) => merge_alerts(shared, private.current().alerts.clone()),
            None => shared,
        }
    }

    /// Marks alerts read (`None`: all of them), in both states.
    pub fn mark_read(&self, ids: Option<&[u64]>) -> Result<(), String> {
        let mark = |file: &mut WatchFile| {
            for alert in &mut file.alerts {
                if ids.is_none_or(|ids| ids.contains(&alert.id)) {
                    alert.read = true;
                }
            }
        };
        if let Some(private) = self.private_store() {
            private.update(mark)?;
        }
        self.store.update(mark)
    }

    /// Deletes every alert, in both states.
    pub fn clear_alerts(&self) -> Result<(), String> {
        if let Some(private) = self.private_store() {
            private.update(|file| file.alerts.clear())?;
        }
        self.store.update(|file| file.alerts.clear())
    }

    /// Lets this copy run automatic scans, saving their reports in `dir`.
    pub fn set_scans_dir(&self, dir: PathBuf) {
        let _ = self.scans.set(dir);
    }

    pub fn owner(&self) -> bool {
        self.owner.load(Ordering::Acquire)
    }

    pub fn settings(&self) -> WatchSettings {
        self.store.current().settings.clone()
    }

    /// Saves the settings the user chose. The two notices already shown keep their marks.
    pub fn apply_settings(&self, settings: WatchSettings) -> Result<(), String> {
        let resumed = self.store.update(|file| {
            let resumed = settings.watching && !file.settings.watching;
            file.settings = WatchSettings {
                tray_notice_shown: file.settings.tray_notice_shown,
                welcome_shown: file.settings.welcome_shown,
                ..settings
            };
            resumed
        })?;
        if resumed {
            self.check_soon();
        }
        Ok(())
    }

    /// The welcome was shown: it does not open by itself again.
    pub fn welcome_shown(&self) {
        let _ = self.store.update(|file| file.settings.welcome_shown = true);
    }

    /// The notice that Vigil stays in the tray was shown.
    pub fn tray_notice_shown(&self) {
        let _ = self.store.update(|file| file.settings.tray_notice_shown = true);
    }

    /// Notifications are paused now.
    pub fn notifications_paused(&self) -> bool {
        self.store.current().notifications_paused(now_ms())
    }

    /// When the check for a newer Vigil last ran (ms since 1970; 0: never).
    pub fn last_update_check(&self) -> i64 {
        self.store.current().update.last_check
    }

    /// The tray menu's two changing texts now: (watching, notifications).
    pub fn tray_texts(&self) -> (String, String) {
        tray_texts(&self.store.current())
    }

    /// The language alerts and the tray use ("" when none was chosen yet).
    pub fn language(&self) -> String {
        self.store.current().language.clone()
    }

    /// Records the language the user chose (in this copy's Settings).
    pub fn set_language(&self, language: &str) {
        let _ = self.store.update(|file| file.language = language.to_string());
    }

    /// At start: a state without a language takes this copy's one.
    pub fn adopt_language(&self, language: &str) {
        let _ = self.store.update(|file| {
            if file.language.is_empty() {
                file.language = language.to_string();
            }
        });
    }

    pub fn status(&self) -> Status {
        let file = self.store.current();
        let alerts = self.alerts();
        let last = self.last_check.load(Ordering::Acquire);
        Status {
            owner: self.owner(),
            watching: file.settings.watching,
            last_check: (last > 0).then_some(last),
            unread: alerts.iter().filter(|a| !a.read).count(),
            notify_paused_until: file.notify_paused_until.filter(|_| file.notifications_paused(now_ms())),
            // Another copy does the checks: whether it can read the tasks is not known here.
            tasks_watched: self.elevated && self.owner(),
            logs_hidden: if self.owner() {
                self.logs_hidden.lock().unwrap_or_else(PoisonError::into_inner).clone()
            } else {
                Vec::new()
            },
            autostart: vigil_actions::autostart::enabled(),
            recent: alerts.iter().take(5).cloned().collect(),
            auto_scan: crate::autoscan::view(
                &file.settings,
                &file.auto_scan,
                self.scan_running.load(Ordering::Acquire),
            ),
            settings: file.settings.clone(),
            error: self.error.lock().unwrap_or_else(PoisonError::into_inner).clone(),
        }
    }

    /// Wakes the thread for a check now (after Resume watching).
    pub fn check_soon(&self) {
        let (lock, wake) = &self.wake;
        *lock.lock().unwrap_or_else(PoisonError::into_inner) = true;
        wake.notify_all();
    }

    /// Turns the checks on or off (`None` toggles). Returns whether watching is on now.
    pub fn set_watching(&self, value: Option<bool>) -> bool {
        self.store
            .update(|file| {
                file.settings.watching = value.unwrap_or(!file.settings.watching);
                file.settings.watching
            })
            .unwrap_or(false)
    }

    /// Pauses notifications for an hour (true) or resumes them (false).
    pub fn pause_notifications(&self, pause: bool) {
        let _ = self.store.update(|file| {
            file.notify_paused_until = pause.then(|| now_ms() + PAUSE_MS);
        });
    }

    /// Waits up to `timeout`; true when woken by [`check_soon`](Self::check_soon).
    fn sleep(&self, timeout: Duration) -> bool {
        let (lock, wake) = &self.wake;
        let flag = lock.lock().unwrap_or_else(PoisonError::into_inner);
        let (mut flag, _) = wake
            .wait_timeout_while(flag, timeout, |woken| !*woken)
            .unwrap_or_else(PoisonError::into_inner);
        std::mem::take(&mut *flag)
    }

    /// Whether the saved state changed since this copy last looked (another copy wrote it).
    fn state_changed(&self) -> bool {
        let now = std::fs::metadata(self.store.path())
            .ok()
            .map(|meta| (meta.len(), modified_ms(&meta)));
        let mut seen = self.seen.lock().unwrap_or_else(PoisonError::into_inner);
        let changed = seen.is_some() && *seen != now;
        if *seen != now {
            self.store.forget();
        }
        *seen = now;
        changed
    }

    /// One check: read, compare, store. Returns the new alerts.
    fn check(&self) -> Vec<Alert> {
        if let Some(private) = self.private_store() {
            return self.check_elevated(private);
        }
        let previous = self.store.load().baseline;
        let current = read_fingerprint(self.elevated, &previous);
        *self.logs_hidden.lock().unwrap_or_else(PoisonError::into_inner) = current.logs_hidden.clone();
        let now = now_ms();
        let result = self.store.update(|file| {
            let alerts = diff(&file.baseline, &current);
            file.baseline = merged(&file.baseline, current);
            file.add_alerts(alerts, now)
        });
        self.last_check.store(now, Ordering::Release);
        let mut error = self.error.lock().unwrap_or_else(PoisonError::into_inner);
        match result {
            Ok(alerts) => {
                *error = None;
                alerts
            }
            Err(problem) => {
                *error = Some(problem);
                Vec::new()
            }
        }
    }

    /// [`check`](Self::check) for an elevated copy. It compares with its own baseline from the
    /// administrators-only data folder, never with the user's `watch.json` (which any program of
    /// the user can change, e.g. to slip its own persistence into the baseline): a first check
    /// there only records what is there. The user's file gets what a copy without rights would
    /// read too (for one that takes the watch over later) and the alerts that quote nothing secret;
    /// tasks, Defender exclusions and the Security log stay in the data folder. When the user's
    /// file can't be written (another program holds its lock), every alert is kept there instead.
    fn check_elevated(&self, private: &Store) -> Vec<Alert> {
        let previous = private.load().baseline;
        let current = read_fingerprint(true, &previous);
        *self.logs_hidden.lock().unwrap_or_else(PoisonError::into_inner) = current.logs_hidden.clone();
        let now = now_ms();
        let (out, problem) = record_elevated(&self.store, private, previous, current, now);
        self.last_check.store(now, Ordering::Release);
        *self.error.lock().unwrap_or_else(PoisonError::into_inner) = problem;
        out
    }

    /// The alerts to show now as one notification, after the settings, the pause and the rate limit.
    fn to_notify(&self, alerts: Vec<Alert>) -> Vec<Alert> {
        let file = self.store.current();
        let mut limiter = self.limiter.lock().unwrap_or_else(PoisonError::into_inner);
        if file.notifications_paused(now_ms()) {
            limiter.clear();
            return Vec::new();
        }
        let wanted = alerts
            .into_iter()
            .filter(|a| file.settings.notifies(&a.kind) && !quiet(a))
            .collect();
        limiter.offer(wanted, monotonic_ms())
    }

    /// Starts the background thread (checks only while this copy owns the watch). `host` is the
    /// front end: it gets the tray icon when this copy takes the watch over, shows the
    /// notifications and refreshes what shows the watch's state.
    pub fn start(self: &Arc<Self>, host: Arc<dyn WatchHost>) {
        let watcher = Arc::clone(self);
        let spawned = thread::Builder::new()
            .name("vigil-watch".into())
            .spawn(move || watcher.run(&host));
        if let Err(error) = spawned {
            eprintln!("could not start the watch: {error}");
        }
    }

    fn run(self: &Arc<Self>, host: &Arc<dyn WatchHost>) {
        crate::notify::init_thread();
        let mut next_check = Instant::now();
        loop {
            if !self.owner() && claim_watch() {
                self.owner.store(true, Ordering::Release);
                host.became_owner();
                next_check = Instant::now();
            }
            if self.owner() && Instant::now() >= next_check {
                next_check = Instant::now() + INTERVAL;
                if self.settings().watching {
                    let language = self.language();
                    in_language(&language, || {
                        let alerts = self.check();
                        let batch = self.to_notify(alerts);
                        if !batch.is_empty() {
                            let (title, body, target) = toast_text(&batch);
                            host.notify(&title, &body, &target);
                        }
                    });
                    // An automatic scan, when one is due (it runs on its own thread).
                    crate::autoscan::tick(self, host);
                    self.state_changed();
                    host.changed(&self.status());
                }
                // The opt-in daily check for a newer Vigil (its own thread; also while paused).
                crate::version_check::tick(self);
            } else if self.state_changed() {
                // The other copy (or a window of this one) changed the state: show it.
                host.changed(&self.status());
            }
            let until_check = next_check.saturating_duration_since(Instant::now());
            if self.sleep(until_check.min(REFRESH)) {
                next_check = Instant::now();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `tests/data/watch.json` is a saved state with every key. It must keep opening, and be saved
    /// with the same keys: other copies of Vigil read this file.
    #[test]
    fn a_saved_state_opens_and_is_saved_with_the_same_keys() {
        let text = include_str!("../tests/data/watch.json");
        let file: WatchFile = serde_json::from_str(text).expect("it opens");
        assert_eq!(file.alerts.len(), 2);
        assert!(file.alerts[0].private && file.alerts[1].mirror);
        assert_eq!(file.baseline.version, FINGERPRINT_VERSION);
        let expected: serde_json::Value = serde_json::from_str(text).expect("JSON");
        assert_eq!(serde_json::to_value(&file).expect("it is saved"), expected);
    }

    #[test]
    fn readers_without_a_watcher_see_what_the_window_shows() {
        let temp = std::env::temp_dir().join(format!("vigil-alerts-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).expect("a temporary folder");
        let (user, admin) = (Store::new(temp.join("user")), Store::new(temp.join("admin")));
        assert_eq!(alerts_of(Some(&user), Some(&admin)), None);
        let put = |store: &Store, title: &str, private: bool| {
            let mut new = alert("task", "warning", "tasks", title.into(), String::new());
            new.private = private;
            store.update(|file| file.add_alerts(vec![new], 1)).expect("saved");
        };
        put(&user, "shared", false);
        put(&admin, "for administrators", true);
        let titles = |alerts: Option<Vec<Alert>>| {
            let mut titles: Vec<String> = alerts.unwrap_or_default().into_iter().map(|a| a.title).collect();
            titles.sort();
            titles
        };
        assert_eq!(titles(alerts_of(Some(&user), None)), ["shared"]);
        assert_eq!(
            titles(alerts_of(Some(&user), Some(&admin))),
            ["for administrators", "shared"]
        );
        let _ = std::fs::remove_dir_all(&temp);
    }

    fn startup(name: &str, command: &str, enabled: bool) -> StartupPrint {
        StartupPrint {
            name: name.into(),
            command: command.into(),
            location: r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run".into(),
            enabled,
        }
    }

    fn service(display: &str, start: &str, path: &str) -> ServicePrint {
        ServicePrint {
            display: display.into(),
            start: start.into(),
            path: path.into(),
            dll: String::new(),
        }
    }

    fn baseline() -> Fingerprint {
        Fingerprint {
            startup: Some(BTreeMap::from([
                (
                    "reg:a".into(),
                    startup("Updater", r"C:\Program Files\Example\updater.exe", true),
                ),
                (
                    "reg:b".into(),
                    startup("Helper", r"C:\Program Files\Example\helper.exe", false),
                ),
            ])),
            services: Some(BTreeMap::from([
                (
                    "updatersvc".into(),
                    service("Example Updater", "demand", r"C:\Program Files\Example\svc.exe"),
                ),
                ("locked".into(), service("Locked", "", "")),
            ])),
            tasks: None,
            task_files: None,
            security: Some(BTreeMap::from([
                ("defender".into(), true),
                ("firewall.public".into(), true),
                ("rdp".into(), true),
                ("uac".into(), false),
            ])),
            ports: Some(BTreeMap::new()),
            ports_absent: BTreeMap::new(),
            version: FINGERPRINT_VERSION,
            ..Fingerprint::default()
        }
    }

    fn kinds(alerts: &[Alert]) -> Vec<(String, String)> {
        alerts.iter().map(|a| (a.kind.clone(), a.title.clone())).collect()
    }

    #[test]
    fn nothing_changed_means_no_alert() {
        let old = baseline();
        assert!(diff(&old, &old.clone()).is_empty());
        // A section missing on either side is not compared.
        assert!(diff(&Fingerprint::default(), &old).is_empty());
        assert!(diff(&old, &Fingerprint::default()).is_empty());
    }

    #[test]
    fn changes_become_alerts() {
        vigil_i18n::with_language("en", || {
            let old = baseline();
            let mut new = old.clone();
            let startup_new = new.startup.as_mut().expect("startup");
            startup_new.insert(
                "reg:c".into(),
                startup("Evil", r"C:\Users\jdoe\AppData\Local\Temp\x.exe", true),
            );
            startup_new.insert(
                "reg:b".into(),
                startup("Helper", r"C:\Program Files\Example\helper.exe", true),
            );
            // Removing an entry is not an alert.
            startup_new.remove("reg:a");
            let services = new.services.as_mut().expect("services");
            services.insert(
                "evilsvc".into(),
                service("Evil Service", "auto", r"C:\Users\Public\evil.exe"),
            );
            services.insert(
                "updatersvc".into(),
                service("Example Updater", "auto", r"C:\Users\Public\svc.exe"),
            );
            // Unknown before (no rights to read it): never reported as a change.
            services.insert("locked".into(), service("Locked", "auto", r"C:\Windows\locked.exe"));
            let security = new.security.as_mut().expect("security");
            security.insert("defender".into(), false);
            security.insert("rdp".into(), false);
            // Already off before: no news; a switch turned back on is not an alert either.
            security.insert("uac".into(), false);
            new.ports = Some(BTreeMap::from([("tcp:3389".into(), "svchost.exe".into())]));
            let alerts = diff(&old, &new);
            assert_eq!(
                kinds(&alerts),
                [
                    ("startup", "Startup entry turned on: Helper"),
                    ("startup", "New startup entry: Evil"),
                    ("service", "New service: Evil Service"),
                    ("service", "Service program changed: Example Updater"),
                    ("service", "Service now starts automatically: Example Updater"),
                    ("security", "Microsoft Defender real-time protection is off"),
                    ("security", "Remote Desktop connections are now allowed"),
                    ("port", "Port 3389 (Remote Desktop) is open to the network"),
                ]
                .map(|(k, t)| (k.to_string(), t.to_string()))
            );
            let severities: Vec<&str> = alerts.iter().map(|a| a.severity.as_str()).collect();
            assert_eq!(severities[5], "critical");
            assert_eq!(alerts[7].target, "network");
            assert!(alerts[7].detail.starts_with("svchost.exe"));
        });
    }

    #[test]
    fn per_user_service_copies_are_not_news() {
        let config = |name: &str, instance: bool, dll: &str| vigil_sys::services::ServiceConfig {
            name: name.into(),
            display_name: name.into(),
            start_type: "demand".into(),
            path: r"C:\Windows\system32\svchost.exe -k UnistackSvcGroup".into(),
            dll: dll.into(),
            user_instance: instance,
        };
        let first = service_print(&[
            config("CDPUserSvc", false, r"C:\Windows\System32\CDPUserSvc.dll"),
            config("CDPUserSvc_4a5b2", true, r"C:\Windows\System32\CDPUserSvc.dll"),
        ]);
        assert_eq!(first.keys().collect::<Vec<_>>(), ["cdpusersvc"]);
        // The next sign-in: a new instance name, the same template.
        let second = service_print(&[
            config("CDPUserSvc", false, r"C:\Windows\System32\CDPUserSvc.dll"),
            config("CDPUserSvc_77c91", true, r"C:\Windows\System32\CDPUserSvc.dll"),
        ]);
        let old = Fingerprint {
            services: Some(first),
            ..Fingerprint::default()
        };
        let new = Fingerprint {
            services: Some(second),
            ..Fingerprint::default()
        };
        assert!(diff(&old, &new).is_empty());
        // A swapped svchost DLL is news; a DLL not known before is not.
        vigil_i18n::with_language("en", || {
            let mut swapped = new.clone();
            if let Some(s) = swapped.services.as_mut().and_then(|s| s.get_mut("cdpusersvc")) {
                s.dll = r"C:\Users\Public\evil.dll".into();
            }
            assert_eq!(
                kinds(&diff(&new, &swapped)),
                [("service".to_string(), "Service DLL changed: CDPUserSvc".to_string())]
            );
            let mut unknown = new.clone();
            if let Some(s) = unknown.services.as_mut().and_then(|s| s.get_mut("cdpusersvc")) {
                s.dll.clear();
            }
            assert!(diff(&unknown, &swapped).is_empty());
        });
    }

    #[test]
    fn new_tasks_are_reported_once_tasks_can_be_read() {
        vigil_i18n::with_language("en", || {
            let old = baseline();
            let mut new = old.clone();
            new.tasks = Some(BTreeMap::from([(r"\updater".into(), r"\Updater".into())]));
            // First read of the tasks (Vigil now elevated): it becomes the baseline, no alert.
            assert!(diff(&old, &new).is_empty());
            let next = merged(&old, new.clone());
            assert!(next.tasks.is_some());
            let mut later = new.clone();
            later.tasks = Some(BTreeMap::from([
                (r"\updater".into(), r"\Updater".into()),
                (r"\folder\sync".into(), r"\Folder\Sync".into()),
            ]));
            let alerts = diff(&next, &later);
            assert_eq!(
                kinds(&alerts),
                [("task".to_string(), "New scheduled task: Sync".to_string())]
            );
            assert_eq!(alerts[0].detail, r"\Folder\Sync");
            // Not elevated any more: the tasks keep their last baseline.
            later.tasks = None;
            assert_eq!(merged(&next, later).tasks, next.tasks);
        });
    }

    fn task_print(path: &str, actions: &str, outside: &str) -> TaskPrint {
        TaskPrint {
            path: path.into(),
            size: 100,
            modified: 1,
            actions: actions.into(),
            outside: outside.into(),
            windows_own: false,
        }
    }

    #[test]
    fn changed_task_actions_and_windows_tasks() {
        vigil_i18n::with_language("en", || {
            let windows = r"exec %windir%\system32\defrag.exe -c";
            let old = Fingerprint {
                task_files: Some(BTreeMap::from([
                    (
                        r"\vendor\updater".into(),
                        task_print(
                            r"\Vendor\Updater",
                            "exec updater.exe",
                            r"C:\Program Files\Vendor\updater.exe",
                        ),
                    ),
                    (
                        r"\microsoft\windows\defrag\scheduleddefrag".into(),
                        task_print(r"\Microsoft\Windows\Defrag\ScheduledDefrag", windows, ""),
                    ),
                    (
                        r"\microsoft\windows\other\refresh".into(),
                        task_print(r"\Microsoft\Windows\Other\Refresh", windows, ""),
                    ),
                ])),
                ..Fingerprint::default()
            };
            let mut new = old.clone();
            let files = new.task_files.as_mut().expect("files");
            files.insert(
                r"\vendor\updater".into(),
                task_print(
                    r"\Vendor\Updater",
                    r"exec C:\Users\Public\x.exe",
                    r"C:\Users\Public\x.exe",
                ),
            );
            // A Windows update rewrote a Windows task: still Windows' own program, no news.
            files.insert(
                r"\microsoft\windows\defrag\scheduleddefrag".into(),
                task_print(
                    r"\Microsoft\Windows\Defrag\ScheduledDefrag",
                    r"exec %windir%\system32\defrag.exe -c -h",
                    "",
                ),
            );
            // A Windows task now runs something outside the Windows folder: news.
            files.insert(
                r"\microsoft\windows\other\refresh".into(),
                task_print(
                    r"\Microsoft\Windows\Other\Refresh",
                    r"exec C:\ProgramData\x\run.exe",
                    r"C:\ProgramData\x\run.exe",
                ),
            );
            files.insert(
                r"\microsoft\windows\new\planted".into(),
                task_print(
                    r"\Microsoft\Windows\New\Planted",
                    r"exec C:\Users\jdoe\AppData\Roaming\p.exe",
                    r"C:\Users\jdoe\AppData\Roaming\p.exe",
                ),
            );
            files.insert(
                r"\microsoft\windows\new\update".into(),
                task_print(r"\Microsoft\Windows\New\Update", windows, ""),
            );
            let alerts = diff(&old, &new);
            let mut titles: Vec<String> = alerts.iter().map(|a| a.title.clone()).collect();
            titles.sort();
            assert_eq!(
                titles,
                [
                    "New scheduled task in a Windows folder: Planted",
                    "Scheduled task changed: Refresh",
                    "Scheduled task changed: Updater",
                ]
            );
            assert!(
                alerts
                    .iter()
                    .any(|a| a.detail == r"\Vendor\Updater now runs C:\Users\Public\x.exe")
            );
        });
    }

    #[test]
    fn task_files_are_read_once_and_listed_without_microsoft_names() {
        let root = std::env::temp_dir().join(format!("vigil-watch-tasks-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join(r"Microsoft\Windows")).ok();
        std::fs::create_dir_all(root.join("Vendor")).ok();
        let task = |command: &str| {
            format!(r#"<?xml version="1.0"?><Task><Actions><Exec><Command>{command}</Command></Exec></Actions></Task>"#)
        };
        std::fs::write(
            root.join(r"Microsoft\Windows\Defrag"),
            task(r"%windir%\system32\defrag.exe"),
        )
        .ok();
        std::fs::write(root.join("Updater"), task(r"C:\Program Files\Vendor\updater.exe")).ok();
        std::fs::write(root.join(r"Vendor\Sync"), task(r"C:\Users\jdoe\AppData\Local\sync.exe")).ok();
        let tasks = task_files(&root).expect("readable");
        assert_eq!(
            tasks.values().cloned().collect::<Vec<_>>(),
            [r"\Updater", r"\Vendor\Sync"]
        );
        let (_, files) = read_tasks(&root, None).expect("readable");
        assert_eq!(files.len(), 3);
        let defrag = &files[r"\microsoft\windows\defrag"];
        assert!(defrag.outside.is_empty(), "{defrag:?}");
        assert!(defrag.actions.contains("defrag.exe"));
        assert_eq!(files[r"\vendor\sync"].outside, r"C:\Users\jdoe\AppData\Local\sync.exe");
        // Unchanged files keep their print without being read: a fake print survives.
        let mut previous = files.clone();
        if let Some(p) = previous.get_mut(r"\updater") {
            p.actions = "kept".into();
        }
        let (_, again) = read_tasks(&root, Some(&previous)).expect("readable");
        assert_eq!(again[r"\updater"].actions, "kept");
        assert!(task_files(&root.join("missing")).is_none());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn new_windows_own_tasks_are_quiet_info() {
        vigil_i18n::with_language("en", || {
            let old = Fingerprint {
                tasks: Some(BTreeMap::new()),
                task_files: Some(BTreeMap::new()),
                ..Fingerprint::default()
            };
            let mut new = old.clone();
            let soft = r"\SoftLanding\S-1-5-21-1000\ActionCenterTask";
            let mut own = task_print(soft, "com {00000000-0000-0000-0000-000000000000}", "");
            own.windows_own = true;
            let other = r"\Vendor\Updater";
            new.tasks = Some(BTreeMap::from([
                (soft.to_lowercase(), soft.to_string()),
                (other.to_lowercase(), other.to_string()),
            ]));
            new.task_files = Some(BTreeMap::from([
                (soft.to_lowercase(), own),
                (
                    other.to_lowercase(),
                    task_print(other, "exec updater.exe", r"C:\Program Files\Vendor\updater.exe"),
                ),
            ]));
            let alerts = diff(&old, &new);
            assert_eq!(alerts.len(), 2, "{alerts:?}");
            let quiet_one = alerts
                .iter()
                .find(|a| a.title.contains("ActionCenterTask"))
                .expect("own");
            assert_eq!(quiet_one.severity, "info");
            assert_eq!(quiet_one.title, "New Windows scheduled task: ActionCenterTask");
            assert!(quiet(quiet_one), "no notification for Windows' own task");
            let loud = alerts.iter().find(|a| a.title.contains("Updater")).expect("vendor");
            assert_eq!(loud.severity, "warning");
            assert!(!quiet(loud));
        });
    }

    #[test]
    fn windows_own_needs_microsoft_signed_programs_and_no_host() {
        use std::rc::Rc;
        let root = std::env::temp_dir().join(format!("vigil-watch-own-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join(r"SoftLanding\S-1-5-21-1000")).ok();
        let task = |command: &str, arguments: &str| {
            format!(
                r#"<?xml version="1.0"?><Task><Actions><Exec><Command>{command}</Command><Arguments>{arguments}</Arguments></Exec></Actions></Task>"#
            )
        };
        std::fs::write(
            root.join(r"SoftLanding\S-1-5-21-1000\ActionCenterTask"),
            task(r"%windir%\system32\defrag.exe", ""),
        )
        .ok();
        // A Microsoft-signed host that runs whatever it is given is never Windows' own.
        std::fs::write(
            root.join("Planted"),
            task(r"%windir%\system32\rundll32.exe", r"C:\Users\Public\x.dll,Run"),
        )
        .ok();
        std::fs::write(root.join("Unsigned"), task(r"%windir%\system32\odd.exe", "")).ok();
        vigil_actions::testing::set_signature(Some(Rc::new(|path: &str| {
            let microsoft = path.to_lowercase().ends_with("defrag.exe");
            Some(vigil_actions::SignatureInfo {
                path: path.into(),
                sig_status: Some(if microsoft { "Valid" } else { "NotSigned" }.into()),
                signer: Some("Microsoft Windows".into()),
                issuer: Some("Microsoft Windows Production PCA 2011".into()),
                ..vigil_actions::SignatureInfo::default()
            })
        })));
        let read = read_tasks(&root, None);
        vigil_actions::testing::set_signature(None);
        let _ = std::fs::remove_dir_all(&root);
        let (_, files) = read.expect("readable");
        assert!(files[r"\softlanding\s-1-5-21-1000\actioncentertask"].windows_own);
        assert!(!files[r"\planted"].windows_own);
        assert!(!files[r"\unsigned"].windows_own);
    }

    #[test]
    fn only_remote_access_ports_on_every_interface_count() {
        let row = |protocol: &str, local: &str, state: &str, process: &str| vigil_sys::net::Connection {
            created_ms: 0,
            pid: 1,
            process: process.into(),
            exe: String::new(),
            protocol: protocol.into(),
            local: local.into(),
            remote: String::new(),
            remote_ip: String::new(),
            state: state.into(),
            public: false,
        };
        let ports = port_print(&[
            row("TCP", "0.0.0.0:3389", "LISTEN", "svchost.exe"),
            row("TCPv6", "[::]:3389", "LISTEN", ""),
            row("TCP", "127.0.0.1:5900", "LISTEN", "vnc.exe"),
            row("TCPv6", "[::]:22", "LISTEN", "sshd.exe"),
            row("TCP", "0.0.0.0:8080", "LISTEN", "web.exe"),
            row("UDP", "0.0.0.0:3389", "LISTEN", "svchost.exe"),
            row("TCP", "203.0.113.5:5985", "ESTABLISHED", "x.exe"),
        ]);
        assert_eq!(
            ports,
            BTreeMap::from([
                ("tcp:22".to_string(), "sshd.exe".to_string()),
                ("tcp:3389".to_string(), "svchost.exe".to_string()),
            ])
        );
    }

    #[test]
    fn ports_restarting_or_taken_over() {
        vigil_i18n::with_language("en", || {
            let with = |program: Option<&str>| Fingerprint {
                ports: Some(match program {
                    Some(p) => BTreeMap::from([("tcp:22".to_string(), p.to_string())]),
                    None => BTreeMap::new(),
                }),
                ..Fingerprint::default()
            };
            let mut baseline = merged(&Fingerprint::default(), with(Some("sshd.exe")));
            // Gone for a few checks (a restart): kept, so its return is not news.
            for _ in 1..PORT_GRACE {
                baseline = merged(&baseline, with(None));
                assert!(baseline.ports.as_ref().is_some_and(|p| p.contains_key("tcp:22")));
            }
            assert!(diff(&baseline, &with(Some("sshd.exe"))).is_empty());
            let back = merged(&baseline, with(Some("sshd.exe")));
            assert!(back.ports_absent.is_empty());
            // Another program on the same port is news.
            assert_eq!(
                kinds(&diff(&back, &with(Some("evil.exe")))),
                [(
                    "port".to_string(),
                    "Another program now listens on port 22 (SSH)".to_string()
                )]
            );
            // Gone for good: dropped after the grace, then its return is news again.
            let mut gone = back;
            for _ in 0..PORT_GRACE {
                gone = merged(&gone, with(None));
            }
            assert!(gone.ports.as_ref().is_some_and(BTreeMap::is_empty));
            assert_eq!(diff(&gone, &with(Some("sshd.exe"))).len(), 1);
        });
    }

    #[test]
    fn unread_switches_and_policy_entries_do_not_raise_alerts() {
        vigil_i18n::with_language("en", || {
            // A switch that could not be read keeps its last value...
            let old = baseline();
            let mut partial = old.clone();
            partial.security = Some(BTreeMap::from([("defender".into(), true)]));
            let next = merged(&old, partial);
            assert_eq!(next.security.as_ref().and_then(|s| s.get("rdp")), Some(&true));
            // ...so turning it off later is still news.
            let mut off = next.clone();
            off.security = Some(BTreeMap::from([("rdp".into(), false)]));
            assert_eq!(diff(&next, &off).len(), 1);
            // Policy Run entries an older Vigil did not read are not news once; later they are.
            let mut older = baseline();
            older.version = 0;
            let mut now = older.clone();
            let policy = StartupPrint {
                location: r"HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run".into(),
                ..startup("Agent", r"C:\Tools\agent.exe", true)
            };
            now.startup
                .as_mut()
                .map(|s| s.insert("reg:policy".into(), policy.clone()));
            assert!(diff(&older, &now).is_empty());
            let upgraded = merged(&older, now.clone());
            assert_eq!(upgraded.version, FINGERPRINT_VERSION);
            let mut more = now.clone();
            more.startup
                .as_mut()
                .map(|s| s.insert("reg:policy2".into(), policy.clone()));
            assert_eq!(diff(&upgraded, &more).len(), 1);
        });
    }

    fn some_alert(kind: &str, target: &str) -> Alert {
        alert(kind, "warning", target, format!("{kind} changed"), "detail".into())
    }

    #[test]
    fn alerts_are_kept_newest_first_up_to_the_limit() {
        let mut file = WatchFile::default();
        let first = file.add_alerts(vec![some_alert("startup", "startup")], 1000);
        assert_eq!((first[0].id, first[0].time), (1, 1000));
        for round in 0..30 {
            file.add_alerts(
                (0..10).map(|_| some_alert("service", "services")).collect(),
                2000 + round,
            );
        }
        assert_eq!(file.alerts.len(), MAX_ALERTS);
        assert_eq!(file.next_id, 301);
        assert_eq!(file.alerts[0].id, 301, "newest first");
        assert!(
            file.alerts.iter().all(|a| a.kind == "service"),
            "the oldest were dropped"
        );
        let added = file.add_alerts(vec![some_alert("task", "tasks"), some_alert("port", "network")], 9000);
        assert_eq!(added.iter().map(|a| a.id).collect::<Vec<_>>(), [303, 302]);
        assert_eq!(file.alerts[0].kind, "task");
        assert_eq!(file.alerts[1].kind, "port");
    }

    #[test]
    fn the_most_severe_come_first_and_unread_critical_ones_stay() {
        let mut file = WatchFile::default();
        let critical = alert("security", "critical", "alerts", "off".into(), String::new());
        let added = file.add_alerts(
            vec![
                some_alert("service", "services"),
                critical.clone(),
                alert("startup", "info", "startup", "on".into(), String::new()),
            ],
            1,
        );
        let severities: Vec<&str> = added.iter().map(|a| a.severity.as_str()).collect();
        assert_eq!(severities, ["critical", "warning", "info"]);
        assert_eq!(file.alerts[0].severity, "critical", "first in the list too");
        // A flood of new alerts does not push out the unread critical one.
        for round in 0..40 {
            file.add_alerts((0..10).map(|_| some_alert("service", "services")).collect(), 10 + round);
        }
        assert_eq!(file.alerts.len(), MAX_ALERTS);
        assert!(file.alerts.iter().any(|a| a.severity == "critical"));
        // Once read, it may go.
        for a in &mut file.alerts {
            a.read = true;
        }
        file.add_alerts((0..10).map(|_| some_alert("service", "services")).collect(), 99);
        assert!(file.alerts.iter().all(|a| a.severity != "critical"));
        // The toast names the most severe alerts first, whatever order they came in.
        let (_, body, _) = vigil_i18n::with_language("en", || {
            toast_text(&[
                some_alert("service", "services"),
                some_alert("task", "tasks"),
                some_alert("port", "network"),
                critical.clone(),
            ])
        });
        assert!(body.starts_with("off\n"), "{body}");
    }

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(name: &str) -> TempDir {
            let path = std::env::temp_dir().join(format!("vigil-watch-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&path);
            TempDir(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn state_round_trips_and_damage_is_kept_and_said() {
        let temp = TempDir::new("store");
        std::fs::create_dir_all(&temp.0).ok();
        let dir = temp.0.join("watch");
        let store = Store::new(dir.clone());
        assert_eq!(store.load(), WatchFile::default());
        assert!(store.load().settings.close_to_tray, "keep in tray by default");
        store
            .update(|file| {
                file.settings.notify_ports = false;
                file.settings.tray_notice_shown = true;
                file.baseline = baseline();
                file.add_alerts(vec![some_alert("startup", "startup")], 5);
            })
            .expect("saved");
        let loaded = store.load();
        assert!(!loaded.settings.notify_ports && loaded.settings.tray_notice_shown);
        assert_eq!(loaded.baseline, baseline());
        assert_eq!(loaded.alerts.len(), 1);
        let text = std::fs::read_to_string(dir.join("watch.json")).unwrap_or_default();
        assert!(text.contains("\"notifyPorts\":false") && text.contains("\"closeToTray\":true"));
        // Unknown keys are ignored, missing ones take their default (a state saved by 1.4.0
        // has no language, task files or version).
        std::fs::write(
            dir.join("watch.json"),
            r#"{"settings": {"watching": false}, "baseline": {"ports": {"tcp:22": "sshd.exe"}}, "unknown": 1}"#,
        )
        .ok();
        let partial = store.load();
        assert!(!partial.settings.watching && partial.settings.notify_startup);
        assert_eq!(partial.baseline.version, 0);
        assert!(partial.language.is_empty());
        // Damaged (zeroed by a power loss): kept aside, started again with an alert, and saved.
        std::fs::write(dir.join("watch.json"), [0u8; 64]).ok();
        vigil_i18n::with_language("en", || {
            store.update(|file| file.settings.watching = true).expect("saved");
        });
        assert_eq!(std::fs::read(dir.join("watch.json.bad")).ok(), Some(vec![0u8; 64]));
        let reset = store.load();
        assert_eq!(reset.alerts.len(), 1);
        assert_eq!(reset.alerts[0].kind, "watch");
        assert_eq!(reset.alerts[0].title, "The background watch started again");
        assert!(reset.baseline.startup.is_none(), "a new baseline is taken next");
    }

    #[test]
    fn two_copies_do_not_lose_each_others_changes() {
        let temp = TempDir::new("copies");
        std::fs::create_dir_all(&temp.0).ok();
        let dir = temp.0.join("watch");
        // Two stores on the same file behave like the elevated window and the tray copy.
        let one = Arc::new(Store::new(dir.clone()));
        let two = Arc::new(Store::new(dir.clone()));
        let threads: Vec<_> = [one, two]
            .into_iter()
            .map(|store| {
                std::thread::spawn(move || {
                    for _ in 0..20 {
                        store
                            .update(|file| {
                                file.add_alerts(vec![some_alert("startup", "startup")], 1);
                            })
                            .expect("saved");
                    }
                })
            })
            .collect();
        for thread in threads {
            thread.join().expect("thread");
        }
        let all = Store::new(dir).load();
        assert_eq!(all.alerts.len(), 40, "every change kept");
        assert_eq!(all.next_id, 40);
    }

    #[test]
    fn the_window_reads_the_state_once_until_it_changes() {
        let temp = TempDir::new("current");
        std::fs::create_dir_all(&temp.0).ok();
        let dir = temp.0.join("watch");
        let watcher = Watcher::new(Store::new(dir.clone()), false, false);
        let first = watcher.store.current();
        assert!(first.settings.watching);
        assert!(Arc::ptr_eq(&first, &watcher.store.current()), "not read again");
        // This copy's own changes show at once.
        assert!(!watcher.set_watching(Some(false)));
        assert!(!watcher.settings().watching && !watcher.status().watching);
        // The other copy's show when the watch sees that the file changed.
        assert!(!watcher.state_changed(), "the first look");
        assert_eq!(watcher.status().unread, 0);
        Store::new(dir)
            .update(|file| {
                file.settings.watching = true;
                file.add_alerts(vec![some_alert("startup", "startup")], 5);
            })
            .expect("saved");
        assert_eq!(watcher.status().unread, 0, "still the state it knew");
        assert!(watcher.state_changed());
        let status = watcher.status();
        assert!(status.watching && status.unread == 1);
        watcher.mark_read(None).expect("saved");
        assert_eq!(watcher.status().unread, 0);
    }

    #[test]
    fn settings_from_the_window_keep_the_notices_already_shown() {
        let temp = TempDir::new("apply");
        std::fs::create_dir_all(&temp.0).ok();
        let watcher = Watcher::new(Store::new(temp.0.join("watch")), false, false);
        watcher.welcome_shown();
        watcher.tray_notice_shown();
        watcher
            .apply_settings(WatchSettings {
                notify_ports: false,
                ..WatchSettings::default()
            })
            .expect("saved");
        let settings = watcher.settings();
        assert!(settings.welcome_shown && settings.tray_notice_shown && !settings.notify_ports);
    }

    #[test]
    fn bursts_are_grouped_and_rate_limited() {
        let mut limit = RateLimit::new(TOAST_GAP_MS);
        assert!(limit.offer(Vec::new(), 0).is_empty());
        let first = limit.offer(vec![some_alert("startup", "startup")], 1_000);
        assert_eq!(first.len(), 1, "the first alert is shown at once");
        assert!(limit.offer(vec![some_alert("service", "services")], 2_000).is_empty());
        assert!(limit.offer(vec![some_alert("task", "tasks")], 60_000).is_empty());
        assert!(limit.offer(Vec::new(), 1_000 + TOAST_GAP_MS - 1).is_empty());
        let grouped = limit.offer(Vec::new(), 1_000 + TOAST_GAP_MS);
        assert_eq!(grouped.len(), 2, "what waited comes as one notification");
        limit.offer(vec![some_alert("port", "network")], 1_000 + TOAST_GAP_MS + 5);
        limit.clear();
        assert!(limit.offer(Vec::new(), 10 * TOAST_GAP_MS).is_empty());
        // The monotonic clock only goes forward.
        let a = monotonic_ms();
        assert!(monotonic_ms() >= a);
    }

    #[test]
    fn grouped_notification_text() {
        vigil_i18n::with_language("en", || {
            let one = toast_text(&[some_alert("startup", "startup")]);
            assert_eq!(one, ("startup changed".into(), "detail".into(), "startup".into()));
            let same = toast_text(&[some_alert("startup", "startup"), some_alert("startup", "startup")]);
            assert_eq!(
                (same.0.as_str(), same.2.as_str()),
                ("Vigil noticed 2 changes", "startup")
            );
            let batch: Vec<Alert> = ["startup", "service", "task", "port", "security"]
                .iter()
                .map(|k| some_alert(k, k))
                .collect();
            let (title, body, target) = toast_text(&batch);
            assert_eq!(title, "Vigil noticed 5 changes");
            assert_eq!(body, "startup changed\nservice changed\ntask changed\nand 2 more");
            assert_eq!(target, "alerts");
            // Alerts follow the language saved in the state.
            let spanish = in_language("es", || tr!("New startup entry: {0}", "x"));
            assert_ne!(spanish, "New startup entry: x");
            assert_eq!(
                in_language("", || tr!("New startup entry: {0}", "x")),
                "New startup entry: x"
            );
        });
    }

    #[test]
    fn notification_switches_and_pause() {
        let mut settings = WatchSettings::default();
        assert!(
            ["startup", "service", "task", "security", "port"]
                .iter()
                .all(|k| settings.notifies(k))
        );
        settings.notify_tasks = false;
        assert!(!settings.notifies("task") && settings.notifies("service"));
        let file = WatchFile {
            notify_paused_until: Some(5_000),
            ..WatchFile::default()
        };
        assert!(file.notifications_paused(4_999));
        assert!(!file.notifications_paused(5_000));
        // The clock was set back by hours: the pause does not last that long.
        assert!(!file.notifications_paused(5_000 - PAUSE_MS - 1));
    }

    const HOUR: i64 = 60 * 60 * 1000;

    fn without_service(base: &Fingerprint, name: &str) -> Fingerprint {
        let mut next = base.clone();
        if let Some(services) = next.services.as_mut() {
            services.remove(name);
        }
        next
    }

    #[test]
    fn a_service_that_hides_now_and_then_is_not_new_again() {
        vigil_i18n::with_language("en", || {
            let start = 1_700_000_000_000;
            let mut base = baseline();
            base.services
                .as_mut()
                .expect("services")
                .insert("ztdnshelper".into(), service("ZTDNS Helper service", "demand", ""));
            // Hidden from the listing for three hours, then listed again.
            let hidden = without_service(&base, "ztdnshelper");
            assert!(diff(&base, &hidden).is_empty());
            let mut kept_base = merged_at(&base, hidden.clone(), start);
            assert!(
                kept_base
                    .services
                    .as_ref()
                    .is_some_and(|s| s.contains_key("ztdnshelper"))
            );
            assert_eq!(kept_base.absent.get("service|ztdnshelper"), Some(&start));
            kept_base = merged_at(&kept_base, hidden, start + 3 * HOUR);
            assert_eq!(
                kept_base.absent.get("service|ztdnshelper"),
                Some(&start),
                "first missing time is kept"
            );
            assert!(diff(&kept_base, &base).is_empty(), "it came back: not news");
            let back = merged_at(&kept_base, base.clone(), start + 3 * HOUR);
            assert!(back.absent.is_empty(), "present again: nothing pending");
        });
    }

    #[test]
    fn an_item_gone_longer_than_the_grace_period_is_new_again() {
        vigil_i18n::with_language("en", || {
            let start = 1_700_000_000_000;
            let base = baseline();
            let gone = without_service(&base, "updatersvc");
            let mut next = merged_at(&base, gone.clone(), start);
            next = merged_at(&next, gone.clone(), start + ABSENT_GRACE_MS - 1);
            assert!(next.services.as_ref().is_some_and(|s| s.contains_key("updatersvc")));
            next = merged_at(&next, gone, start + ABSENT_GRACE_MS);
            assert!(
                next.services.as_ref().is_some_and(|s| !s.contains_key("updatersvc")),
                "forgotten after the grace period"
            );
            assert!(next.absent.is_empty(), "and pruned");
            assert_eq!(
                kinds(&diff(&next, &base)),
                [("service".to_string(), "New service: Example Updater".to_string())]
            );
        });
    }

    #[test]
    fn a_present_item_that_changes_is_still_reported() {
        vigil_i18n::with_language("en", || {
            let start = 1_700_000_000_000;
            let base = baseline();
            let next = merged_at(&base, without_service(&base, "updatersvc"), start);
            let mut changed = base.clone();
            changed.services.as_mut().expect("services").insert(
                "updatersvc".into(),
                service("Example Updater", "demand", r"C:\Users\Public\svc.exe"),
            );
            assert_eq!(
                kinds(&diff(&next, &changed)),
                [(
                    "service".to_string(),
                    "Service program changed: Example Updater".to_string()
                )]
            );
        });
    }

    #[test]
    fn grace_covers_tasks_drivers_startup_and_hook_values() {
        let start = 1_700_000_000_000;
        let mut base = baseline();
        base.tasks = Some(BTreeMap::from([(r"\sync".into(), r"\Sync".into())]));
        base.drivers = Some(BTreeMap::from([("contosoflt".into(), DriverPrint::default())]));
        base.hooks = BTreeMap::from([(
            "ifeo".to_string(),
            BTreeMap::from([("sethc.exe".to_string(), r"C:\Windows\System32\cmd.exe".to_string())]),
        )]);
        let mut missing = base.clone();
        missing.tasks = Some(BTreeMap::new());
        missing.drivers = Some(BTreeMap::new());
        missing.startup.as_mut().expect("startup").remove("reg:a");
        missing.hooks = BTreeMap::from([("ifeo".to_string(), BTreeMap::new())]);
        let next = merged_at(&base, missing, start);
        assert!(next.tasks.as_ref().is_some_and(|t| t.contains_key(r"\sync")));
        assert!(next.drivers.as_ref().is_some_and(|d| d.contains_key("contosoflt")));
        assert!(next.startup.as_ref().is_some_and(|s| s.contains_key("reg:a")));
        assert!(next.hooks["ifeo"].contains_key("sethc.exe"));
        let keys: Vec<&str> = next.absent.keys().map(String::as_str).collect();
        assert_eq!(
            keys,
            [
                "driver|contosoflt",
                "hook:ifeo|sethc.exe",
                "startup|reg:a",
                r"task|\sync"
            ]
        );
        // A section not read this time keeps its pending entries.
        let mut unread = base.clone();
        unread.tasks = None;
        let later = merged_at(&next, unread, start + HOUR);
        assert_eq!(later.absent.get(r"task|\sync"), Some(&start));
    }

    #[test]
    fn persistence_that_comes_back_is_reported_but_a_quick_flap_is_not() {
        vigil_i18n::with_language("en", || {
            let now = 1_700_000_000_000;
            let base = baseline();
            let mut missing = base.clone();
            missing.startup.as_mut().expect("startup").remove("reg:a");
            let kept = merged_at(&base, missing, now);
            assert_eq!(kept.absent.get("startup|reg:a"), Some(&now));
            // Back after a minute: a flap, quiet.
            assert!(came_back(&kept, &base, now + 60_000).is_empty());
            // Back after an hour: reported, as information.
            let back = came_back(&kept, &base, now + HOUR);
            assert_eq!(
                kinds(&back),
                [("startup".to_string(), "Came back: Updater".to_string())]
            );
            assert_eq!(back[0].severity, "info");
            // A service that hides now and then stays quiet, however long it was missing.
            let mut hidden = kept.clone();
            hidden.absent.insert("service|updatersvc".into(), now);
            assert!(
                came_back(&hidden, &base, now + 3 * HOUR)
                    .iter()
                    .all(|a| a.kind != "service")
            );
        });
    }

    #[test]
    fn what_vigil_removed_leaves_the_baseline_and_its_return_is_news() {
        vigil_i18n::with_language("en", || {
            let now = 1_700_000_000_000;
            let mut base = baseline();
            base.tasks = Some(BTreeMap::from([(r"\contoso\sync".into(), r"\Contoso\Sync".into())]));
            // Vigil deleted the Run value "Updater" and the task \Contoso\Sync.
            let names = vec!["updater".to_string(), r"\contoso\sync".to_string()];
            assert_eq!(forget(&mut base, &names), 2);
            assert_eq!(base.absent.get("startup|reg:a"), Some(&REMOVED_BY_VIGIL));
            assert_eq!(base.absent.get(r"task|\contoso\sync"), Some(&REMOVED_BY_VIGIL));

            // Put back before the next check: reported at once (no grace).
            let mut readded = base.clone();
            readded.absent.clear();
            let back = came_back(&base, &readded, now);
            assert_eq!(back.len(), 2, "{:?}", kinds(&back));
            assert!(back.iter().all(|a| a.severity == "warning"));
            assert!(back.iter().any(|a| a.title == "Back after Vigil removed it: Updater"));

            // Really gone at the next check: dropped from the baseline at once...
            let mut gone = base.clone();
            gone.absent.clear();
            gone.startup.as_mut().expect("startup").remove("reg:a");
            gone.tasks = Some(BTreeMap::new());
            let next = merged_at(&base, gone, now);
            assert!(next.startup.as_ref().is_some_and(|s| !s.contains_key("reg:a")));
            assert!(next.tasks.as_ref().is_some_and(BTreeMap::is_empty));
            assert!(next.absent.is_empty());
            // ...so putting it back a day later is a new entry, not hidden by the grace period.
            let alerts = diff(&next, &baseline());
            assert!(
                alerts.iter().any(|a| a.title == "New startup entry: Updater"),
                "{:?}",
                kinds(&alerts)
            );
        });
    }

    #[test]
    fn removed_names_come_only_from_successful_removals() {
        let record = |op: &str, ok: bool, params: serde_json::Value| {
            let mut map = serde_json::Map::new();
            map.insert("op".into(), serde_json::json!(op));
            map.insert("ok".into(), serde_json::json!(ok));
            map.insert("target".into(), serde_json::json!("Updater"));
            map.insert("params".into(), params);
            vigil_actions::Record(map)
        };
        let records = vec![
            record(
                "registry.delete",
                true,
                serde_json::json!({"key": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", "name": "Updater"}),
            ),
            record("task.delete", false, serde_json::json!({"path": r"\Other"})),
            record("startup.disable", true, serde_json::json!({"name": "Helper"})),
        ];
        let names = removed_names(&records);
        assert!(names.contains(&"updater".to_string()));
        assert!(!names.iter().any(|n| n == r"\other"), "a failed removal names nothing");
        assert!(!names.iter().any(|n| n == "helper"), "turning off is not removing");
    }

    #[test]
    fn a_narrower_bits_read_does_not_drop_other_accounts_jobs() {
        let job = |name: &str| BitsPrint {
            name: name.into(),
            program: r"C:\Program Files\Contoso\notify.exe".into(),
            parameters: String::new(),
            owner: String::new(),
        };
        let mut old = baseline();
        old.bits = Some(BTreeMap::from([
            ("{A}".to_string(), job("other account")),
            ("{B}".to_string(), job("mine")),
        ]));
        old.bits_all_users = true;
        // The tray copy (standard rights) reads only its own jobs.
        let mut narrow = baseline();
        narrow.bits = Some(BTreeMap::from([("{B}".to_string(), job("mine"))]));
        narrow.bits_all_users = false;
        assert!(diff(&old, &narrow).is_empty());
        let start = 1_700_000_000_000;
        let mut next = merged_at(&old, narrow.clone(), start);
        next = merged_at(&next, narrow, start + ABSENT_GRACE_MS + 1);
        assert!(
            next.bits.as_ref().is_some_and(|b| b.contains_key("{A}")),
            "not read is not gone"
        );
        assert!(next.bits_all_users);
        // The elevated copy reads every account again: nothing is new.
        let mut all = baseline();
        all.bits = old.bits.clone();
        all.bits_all_users = true;
        assert!(diff(&next, &all).iter().all(|a| a.kind != "bits"));
    }

    #[test]
    fn older_watch_files_load_and_stay_quiet() {
        // A file saved before items were remembered: no `absent`, no `bits`.
        let old: Fingerprint = serde_json::from_str(
            r#"{"services": {"svc": {"display": "Svc", "start": "auto", "path": ""}}, "version": 3}"#,
        )
        .expect("old fingerprint");
        assert!(old.absent.is_empty() && old.bits.is_none() && old.bits_read == 0);
        let mut now = old.clone();
        now.bits = Some(BTreeMap::from([(
            "{1}".to_string(),
            BitsPrint {
                name: "x".into(),
                program: r"C:\Users\Public\run.exe".into(),
                ..BitsPrint::default()
            },
        )]));
        assert!(diff(&old, &now).is_empty(), "the first BITS read is a baseline");
    }

    #[test]
    fn bits_jobs_that_run_programs_raise_alerts() {
        vigil_i18n::with_language("en", || {
            let job = |program: &str| BitsPrint {
                name: "Contoso sync".into(),
                program: program.into(),
                parameters: "--quiet".into(),
                owner: "S-1-5-21-1-2-3-1001".into(),
            };
            let old = BTreeMap::new();
            let writable = BTreeMap::from([("{A}".to_string(), job(r"C:\Users\jdoe\AppData\Local\Temp\run.exe"))]);
            let alerts = bits_alerts(&old, &writable);
            assert_eq!(alerts.len(), 1);
            assert_eq!(
                (alerts[0].kind.as_str(), alerts[0].severity.as_str()),
                ("bits", "critical")
            );
            let program_files = BTreeMap::from([("{A}".to_string(), job(r"C:\Program Files\Contoso\notify.exe"))]);
            assert_eq!(bits_alerts(&old, &program_files)[0].severity, "warning");
            assert!(bits_alerts(&program_files, &program_files).is_empty());
            let swapped = bits_alerts(&program_files, &writable);
            assert_eq!(
                swapped[0].title,
                "Background transfer job now runs another program: Contoso sync"
            );
            assert!(WatchSettings::default().notifies("bits"));
        });
    }

    #[test]
    fn bits_print_keeps_only_jobs_with_a_program() {
        let jobs = vec![
            vigil_sys::bits::BitsJob {
                id: "{A}".into(),
                notify_program: r"C:\Users\Public\run.exe".into(),
                ..vigil_sys::bits::BitsJob::default()
            },
            vigil_sys::bits::BitsJob {
                id: "{B}".into(),
                ..vigil_sys::bits::BitsJob::default()
            },
        ];
        let print = bits_print(&jobs);
        assert_eq!(print.keys().collect::<Vec<_>>(), ["{A}"]);
    }
}

#[cfg(test)]
mod live {
    use super::*;

    #[test]
    #[ignore = "reads this computer; run by hand"]
    fn cycle_cost() {
        let start = Instant::now();
        let first = read_fingerprint(false, &Fingerprint::default());
        let cold = start.elapsed();
        let mut times = Vec::new();
        let mut previous = first;
        for _ in 0..5 {
            let start = Instant::now();
            let next = read_fingerprint(false, &previous);
            times.push(start.elapsed());
            previous = merged(&previous, next);
        }
        times.sort();
        println!("cycle: cold {cold:?}, warm median {:?}", times[times.len() / 2]);
        println!(
            "sections: hook sources {} ({} values), drivers {:?}, hosts redirects {:?}, logs marked {}, logs hidden {:?}",
            previous.hooks.len(),
            previous.hooks.values().map(BTreeMap::len).sum::<usize>(),
            previous.drivers.as_ref().map(BTreeMap::len),
            previous.hosts.as_ref().map(|h| h.redirects.len()),
            previous.events.len(),
            read_fingerprint(false, &previous).logs_hidden,
        );
        let start = Instant::now();
        let running = vigil_sys::bits::service_running();
        let status = start.elapsed();
        println!(
            "bits: service running {running:?} ({status:?}); jobs with a program {:?}; absent pending {}",
            previous.bits.as_ref().map(BTreeMap::len),
            previous.absent.len()
        );
    }
}

#[cfg(test)]
mod more_tests {
    use std::cell::RefCell;

    use super::*;

    fn titles(alerts: &[Alert]) -> Vec<(String, String, String)> {
        alerts
            .iter()
            .map(|a| (a.kind.clone(), a.severity.clone(), a.title.clone()))
            .collect()
    }

    fn values(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    #[test]
    fn hook_values_become_alerts() {
        vigil_i18n::with_language("en", || {
            let old = BTreeMap::from([
                ("ifeo".to_string(), values(&[])),
                ("appinit".to_string(), values(&[("LoadAppInit_DLLs", "0")])),
                ("lsa".to_string(), values(&[("Security Packages", "kerberos; msv1_0")])),
                ("exclusions_policy_paths".to_string(), values(&[])),
            ]);
            let new = BTreeMap::from([
                (
                    "ifeo".to_string(),
                    values(&[(r"sethc.exe\Debugger", r"C:\Windows\System32\cmd.exe")]),
                ),
                ("appinit".to_string(), values(&[("LoadAppInit_DLLs", "0")])),
                (
                    "lsa".to_string(),
                    values(&[("Security Packages", "kerberos; msv1_0; evil")]),
                ),
                (
                    "exclusions_policy_paths".to_string(),
                    values(&[(r"C:\Users\jdoe\Downloads", "0")]),
                ),
                // Not read before (a source this copy could not read): not compared.
                (
                    "netsh".to_string(),
                    values(&[("Contoso", r"C:\ProgramData\Contoso\h.dll")]),
                ),
            ]);
            let alerts = hook_alerts(&old, &new);
            let got = titles(&alerts);
            assert_eq!(got.len(), 3, "{got:?}");
            assert_eq!(
                got[0],
                (
                    "security".into(),
                    "critical".into(),
                    r"New Microsoft Defender exclusion: C:\Users\jdoe\Downloads".into()
                )
            );
            assert_eq!(alerts[0].target, "protection");
            assert_eq!(
                got[1],
                (
                    "hook".into(),
                    "critical".into(),
                    "A program now starts instead of sethc.exe".into()
                )
            );
            assert_eq!(got[2].1, "critical");
            assert!(got[2].2.starts_with("Change in LSA packages"));
            // The same values again: nothing.
            assert!(hook_alerts(&new, &new).is_empty());
        });
    }

    #[test]
    fn hook_severity_by_place() {
        vigil_i18n::with_language("en", || {
            let ifeo = hook_alert("ifeo", "HKLM", r"notepad.exe\Debugger", "x.exe", false).expect("alert");
            assert_eq!(ifeo.severity, "warning");
            assert!(hook_alert("appinit", "HKLM", "LoadAppInit_DLLs", "0", true).is_none());
            let load = hook_alert("appinit", "HKLM", "LoadAppInit_DLLs", "1", true).expect("alert");
            assert_eq!(load.severity, "warning");
            let monitor =
                hook_alert("print_monitor", "HKLM", r"Local Port\Driver", "localspl.dll", false).expect("alert");
            assert_eq!(monitor.severity, "info");
            let monitor = hook_alert(
                "print_monitor",
                "HKLM",
                r"Contoso\Driver",
                r"C:\ProgramData\Contoso\mon.dll",
                false,
            )
            .expect("alert");
            assert_eq!(monitor.severity, "warning");
            assert!(hook_alert("exclusion", "HKLM", r"C:\x", "0", true).is_none());
        });
    }

    #[test]
    fn amsi_and_root_certificate_alerts() {
        use vigil_sys::certs::Scope;
        vigil_i18n::with_language("en", || {
            let off = hook_alert("amsi_enable", "HKCU", "AmsiEnable", "0", true).expect("alert");
            assert_eq!((off.kind.as_str(), off.severity.as_str()), ("security", "critical"));
            assert!(hook_alert("amsi_enable", "HKCU", "AmsiEnable", "1", true).is_none());
            let defender = hook_alert(
                "amsi",
                "HKLM",
                "{2781761E-28E0-4109-99FE-B9D127C57AFE}",
                r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.1-0\MpOav.dll",
                false,
            )
            .expect("alert");
            assert_eq!(defender.severity, "info");
            let other = hook_alert(
                "amsi",
                "HKLM",
                "{11111111-2222-3333-4444-555555555555}",
                r"C:\Users\jdoe\AppData\Local\Contoso\amsi.dll",
                false,
            )
            .expect("alert");
            assert_eq!(other.severity, "warning");
            assert!(other.detail.contains("amsi.dll"));

            let user = root_alert(Scope::User, "HKCU", "00AA", "Contoso Root", false);
            assert_eq!(user.severity, "warning");
            assert!(user.title.contains("Contoso Root"));
            assert_eq!(root_alert(Scope::Machine, "HKLM", "00AA", "", true).severity, "info");
            assert!(
                root_alert(Scope::Machine, "HKLM", "00AA", "", true)
                    .title
                    .contains("00AA")
            );
            assert_eq!(
                root_alert(Scope::Policy, "HKLM", "00AA", "Corp", false).severity,
                "info"
            );
        });
    }

    #[test]
    fn a_new_root_store_entry_is_compared_only_when_both_sides_read_it() {
        let mut old = BTreeMap::new();
        let mut new = BTreeMap::new();
        new.insert(
            "root_user".to_string(),
            BTreeMap::from([("00AA".to_string(), String::new())]),
        );
        // Not in the previous fingerprint: a quiet baseline after the upgrade.
        assert!(hook_alerts(&old, &new).is_empty());
        old.insert("root_user".to_string(), BTreeMap::new());
        let alerts = vigil_i18n::with_language("en", || hook_alerts(&old, &new));
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].severity, "warning");
    }

    fn driver(path: &str) -> DriverPrint {
        DriverPrint {
            path: path.into(),
            start: "system".into(),
        }
    }

    #[test]
    fn vulnerable_drivers_become_alerts_once() {
        vigil_i18n::with_language("en", || {
            let drivers = BTreeMap::from([
                ("rtcore64".to_string(), driver(r"\??\C:\Tools\RTCore64.sys")),
                (
                    "gdrv".to_string(),
                    DriverPrint {
                        path: r"\??\C:\Tools\gdrv.sys".into(),
                        start: "demand".into(),
                    },
                ),
            ]);
            let old = BTreeMap::from([("known".to_string(), r"C:\Tools\known.sys".to_string())]);
            let new = BTreeMap::from([
                ("known".to_string(), r"C:\Tools\known.sys".to_string()),
                ("rtcore64".to_string(), r"C:\Tools\RTCore64.sys".to_string()),
                ("gdrv".to_string(), r"C:\Tools\gdrv.sys".to_string()),
            ]);
            let got = titles(&vulnerable_alerts(&old, &new, Some(&drivers)));
            assert_eq!(
                got,
                vec![
                    (
                        "driver".into(),
                        "warning".into(),
                        "Vulnerable driver installed: gdrv".into()
                    ),
                    (
                        "driver".into(),
                        "critical".into(),
                        "Vulnerable driver installed: rtcore64".into()
                    ),
                ]
            );
            // The first check after the upgrade (no section before) only records them.
            let before = Fingerprint::default();
            let after = Fingerprint {
                vulnerable_drivers: Some(new),
                drivers: Some(drivers),
                ..Fingerprint::default()
            };
            assert!(diff(&before, &after).iter().all(|a| !a.title.starts_with("Vulnerable")));
            // A section that could not be read keeps the old one.
            let kept = merged(&after, Fingerprint::default());
            assert_eq!(kept.vulnerable_drivers, after.vulnerable_drivers);
        });
    }

    #[test]
    fn drivers_become_alerts() {
        vigil_i18n::with_language("en", || {
            let old = BTreeMap::from([
                (
                    "nvlddmkm".to_string(),
                    driver(r"\SystemRoot\System32\DriverStore\FileRepository\nv_1\nvlddmkm.sys"),
                ),
                (
                    "contoso".to_string(),
                    driver(r"\SystemRoot\System32\drivers\contoso.sys"),
                ),
            ]);
            let new = BTreeMap::from([
                // A driver update within the driver store: not news.
                (
                    "nvlddmkm".to_string(),
                    driver(r"\SystemRoot\System32\DriverStore\FileRepository\nv_2\nvlddmkm.sys"),
                ),
                // Moved to a folder users can write to.
                ("contoso".to_string(), driver(r"\??\C:\ProgramData\Contoso\contoso.sys")),
                ("tcpip2".to_string(), driver("")),
                (
                    "evil".to_string(),
                    driver(r"\??\C:\Users\jdoe\AppData\Local\Temp\e.sys"),
                ),
                ("vendor".to_string(), driver(r"\??\D:\Tools\vendor.sys")),
            ]);
            let got = titles(&driver_alerts(&old, &new));
            assert_eq!(
                got,
                vec![
                    (
                        "driver".into(),
                        "critical".into(),
                        "Driver file changed: contoso".into()
                    ),
                    (
                        "driver".into(),
                        "critical".into(),
                        "New driver outside the Windows driver folders: evil".into()
                    ),
                    ("driver".into(), "info".into(), "New driver: tcpip2".into()),
                    (
                        "driver".into(),
                        "warning".into(),
                        "New driver outside the Windows driver folders: vendor".into()
                    ),
                ]
            );
        });
    }

    #[test]
    fn hosts_lines_are_read() {
        let text = "# comment\n127.0.0.1 localhost\n::1 localhost\n0.0.0.0 ads.example # blocked\n\
                    203.0.113.5 Update.Microsoft.com download.windowsupdate.com\nnot-an-ip example.org\n";
        assert_eq!(
            hosts_redirects(text),
            values(&[
                ("ads.example", "0.0.0.0"),
                ("download.windowsupdate.com", "203.0.113.5"),
                ("update.microsoft.com", "203.0.113.5"),
            ])
        );
    }

    fn hosts(hash: &str, pairs: &[(&str, &str)]) -> HostsPrint {
        HostsPrint {
            size: 10,
            modified: 1,
            hash: hash.into(),
            redirects: values(pairs),
        }
    }

    #[test]
    fn network_changes_become_alerts() {
        vigil_i18n::with_language("en", || {
            let dns = |servers: &[&str], manual: bool| DnsPrint {
                name: "Wi-Fi".into(),
                servers: servers.iter().map(|s| s.to_string()).collect(),
                manual,
            };
            let print = |servers: &[&str], manual: bool, winhttp: &str, proxy: &str| NetPrint {
                dns: BTreeMap::from([("{wifi}".to_string(), dns(servers, manual))]),
                winhttp: winhttp.into(),
                proxy: proxy.into(),
                pac: String::new(),
            };
            let old = print(&["192.168.1.1"], false, "", "");
            assert!(network_alerts(&old, &old.clone()).is_empty());

            // The network handed out other servers: information.
            let dhcp = network_alerts(&old, &print(&["192.168.1.254"], false, "", ""));
            assert_eq!(dhcp.len(), 1);
            assert_eq!((dhcp[0].kind.as_str(), dhcp[0].severity.as_str()), ("network", "info"));
            assert_eq!(dhcp[0].title, "DNS servers changed on Wi-Fi");

            // Set by hand or by a program: worth a look.
            let manual = network_alerts(&old, &print(&["203.0.113.53"], true, "", ""));
            assert_eq!(manual[0].severity, "warning");

            // A new adapter is a network change, not news.
            let mut more = old.clone();
            more.dns.insert("{tunnel}".into(), dns(&["203.0.113.53"], true));
            assert!(network_alerts(&old, &more).is_empty());

            // A proxy set is worth a look; removed, information.
            let set = network_alerts(
                &old,
                &print(&["192.168.1.1"], false, "203.0.113.80:3128", "127.0.0.1:8888"),
            );
            assert_eq!(set.len(), 2);
            assert!(set.iter().all(|a| a.severity == "warning"));
            assert_eq!(set[0].title, "Proxy for Windows services set: 203.0.113.80:3128");
            let removed = network_alerts(&print(&["192.168.1.1"], false, "", "127.0.0.1:8888"), &old);
            assert_eq!((removed.len(), removed[0].severity.as_str()), (1, "info"));
        });
    }

    #[test]
    fn the_network_section_starts_quietly() {
        // Saved before the network section existed: the first check only records it.
        let old = Fingerprint {
            version: FINGERPRINT_VERSION,
            ..Fingerprint::default()
        };
        let new = Fingerprint {
            network: Some(NetPrint {
                winhttp: "203.0.113.80:3128".into(),
                ..NetPrint::default()
            }),
            version: FINGERPRINT_VERSION,
            ..Fingerprint::default()
        };
        assert!(diff(&old, &new).iter().all(|a| a.kind != "network"));
        assert!(merged(&old, new).network.is_some());
    }

    #[test]
    fn hosts_changes_become_alerts() {
        vigil_i18n::with_language("en", || {
            let old = hosts("a", &[("ads.example", "0.0.0.0")]);
            assert!(hosts_alert(&old, &old.clone()).is_none());
            let blocking = hosts("b", &[("ads.example", "0.0.0.0"), ("tracker.example", "0.0.0.0")]);
            let found = hosts_alert(&old, &blocking).expect("alert");
            assert_eq!(found.severity, "info");
            assert_eq!(found.title, "The hosts file now redirects tracker.example");
            let fake = hosts("c", &[("shop.example", "203.0.113.9")]);
            assert_eq!(hosts_alert(&old, &fake).expect("alert").severity, "warning");
            let blocked_updates = hosts("d", &[("update.microsoft.com", "0.0.0.0")]);
            assert_eq!(hosts_alert(&old, &blocked_updates).expect("alert").severity, "critical");
            // Lines removed only: nothing new is redirected.
            assert!(hosts_alert(&blocking, &hosts("e", &[])).is_none());
        });
    }

    #[test]
    fn the_hosts_file_is_read_only_when_it_changed() {
        let dir = std::env::temp_dir().join(format!("vigil-hosts-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("hosts");
        std::fs::write(&path, "203.0.113.5 bank.example\n").expect("write");
        let first = read_hosts(&path, None).expect("read");
        assert_eq!(
            first.redirects.get("bank.example").map(String::as_str),
            Some("203.0.113.5")
        );
        // Same size and time: the previous print is kept without reading the file.
        let mut kept = first.clone();
        kept.redirects.clear();
        assert_eq!(read_hosts(&path, Some(&kept)), Some(kept.clone()));
        // A missing file redirects nothing.
        assert_eq!(read_hosts(&dir.join("none"), None), Some(HostsPrint::default()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A log source in memory: each log's events, and logs it cannot read.
    #[derive(Default)]
    struct FakeLogs {
        records: RefCell<BTreeMap<String, Vec<LogEvent>>>,
        hidden: Vec<String>,
    }

    impl FakeLogs {
        fn add(&self, log: &str, event_id: u32, record: u64, time: i64, data: &[(&str, &str)]) {
            self.records.borrow_mut().entry(log.into()).or_default().push(LogEvent {
                log: log.into(),
                provider: String::new(),
                event_id,
                record_id: record,
                time_ms: time,
                data: data.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
            });
        }
    }

    impl LogSource for FakeLogs {
        fn newest(&self, log: &str) -> Result<Option<(u64, i64)>, ()> {
            if self.hidden.iter().any(|h| h == log) {
                return Err(());
            }
            Ok(self
                .records
                .borrow()
                .get(log)
                .and_then(|list| list.iter().max_by_key(|e| e.record_id))
                .map(|e| (e.record_id, e.time_ms)))
        }

        fn read_after(&self, log: &str, ids: &[u32], after: u64, max: usize) -> Result<Vec<LogEvent>, ()> {
            let mut out: Vec<LogEvent> = self
                .records
                .borrow()
                .get(log)
                .map(|list| {
                    list.iter()
                        .filter(|e| e.record_id > after && ids.contains(&e.event_id))
                        .cloned()
                        .collect()
                })
                .unwrap_or_default();
            out.sort_by_key(|e| e.record_id);
            out.truncate(max);
            Ok(out)
        }
    }

    #[test]
    fn logs_are_read_from_where_the_last_check_stopped() {
        let logs = FakeLogs {
            hidden: vec![SECURITY_LOG.into()],
            ..FakeLogs::default()
        };
        logs.add(SYSTEM_LOG, 7045, 10, 1_000, &[("ServiceName", "Old")]);
        // First read: only marked (what the log already holds is not news).
        let (marks, hits, hidden) = read_events(&logs, &BTreeMap::new(), 5_000);
        assert!(hits.is_empty());
        assert_eq!(hidden, vec![SECURITY_LOG.to_string()]);
        assert_eq!(
            marks[SYSTEM_LOG],
            LogMark {
                record: 10,
                time: 1_000
            }
        );
        assert_eq!(marks[DEFENDER_LOG], LogMark { record: 0, time: 5_000 }, "an empty log");
        assert!(!marks.contains_key(SECURITY_LOG));

        // New events after the mark (other ids are not read); then a restart: no replay.
        logs.add(SYSTEM_LOG, 7036, 11, 2_000, &[]);
        logs.add(SYSTEM_LOG, 7045, 12, 2_100, &[("ServiceName", "New")]);
        let (next, hits, _) = read_events(&logs, &marks, 6_000);
        assert_eq!(hits.iter().map(|e| e.record_id).collect::<Vec<_>>(), vec![12]);
        assert_eq!(next[SYSTEM_LOG].record, 12);
        let (again, hits, _) = read_events(&logs, &next, 7_000);
        assert!(hits.is_empty(), "nothing is replayed");
        assert_eq!(again[SYSTEM_LOG].record, 12);

        // A hidden log keeps its old mark when merged.
        let old = Fingerprint {
            events: BTreeMap::from([(SECURITY_LOG.to_string(), LogMark { record: 7, time: 1 })]),
            ..Fingerprint::default()
        };
        let now = Fingerprint {
            events: again,
            ..Fingerprint::default()
        };
        assert_eq!(merged(&old, now).events[SECURITY_LOG].record, 7);
    }

    /// A source whose newest record is read before an event arrives (the race between the two
    /// calls of one check).
    struct LateEvent {
        logs: FakeLogs,
        newest_before: u64,
    }

    impl LogSource for LateEvent {
        fn newest(&self, log: &str) -> Result<Option<(u64, i64)>, ()> {
            if log == SYSTEM_LOG {
                return Ok(Some((self.newest_before, 1_000)));
            }
            self.logs.newest(log)
        }

        fn read_after(&self, log: &str, ids: &[u32], after: u64, max: usize) -> Result<Vec<LogEvent>, ()> {
            self.logs.read_after(log, ids, after, max)
        }
    }

    #[test]
    fn an_event_written_during_a_check_is_reported_once() {
        let logs = FakeLogs::default();
        logs.add(SYSTEM_LOG, 7045, 10, 1_000, &[("ServiceName", "Old")]);
        let (marks, _, _) = read_events(&logs, &BTreeMap::new(), 5_000);
        logs.add(SYSTEM_LOG, 7045, 11, 1_100, &[("ServiceName", "First")]);
        logs.add(SYSTEM_LOG, 7045, 12, 1_200, &[("ServiceName", "Late")]);
        // The newest record was read as 11, then record 12 arrived before the events were read.
        let racing = LateEvent {
            logs,
            newest_before: 11,
        };
        let (next, hits, _) = read_events(&racing, &marks, 6_000);
        assert_eq!(hits.iter().map(|e| e.record_id).collect::<Vec<_>>(), vec![11, 12]);
        assert_eq!(next[SYSTEM_LOG].record, 12, "the mark covers the late event");
        let (_, again, _) = read_events(&racing.logs, &next, 7_000);
        assert!(again.is_empty(), "the late event is not reported a second time");
    }

    #[test]
    fn many_events_are_read_over_several_checks() {
        let logs = FakeLogs::default();
        logs.add(SYSTEM_LOG, 104, 1, 1, &[]);
        let (marks, _, _) = read_events(&logs, &BTreeMap::new(), 10);
        for record in 2..(2 + MAX_EVENTS as u64 + 10) {
            logs.add(SYSTEM_LOG, 104, record, record as i64, &[("Channel", "Application")]);
        }
        let (marks, first, _) = read_events(&logs, &marks, 20);
        assert_eq!(first.len(), MAX_EVENTS);
        assert_eq!(marks[SYSTEM_LOG].record, first.last().map_or(0, |e| e.record_id));
        let (_, rest, _) = read_events(&logs, &marks, 30);
        assert_eq!(rest.len(), 10, "the next check goes on from there");
    }

    #[test]
    fn a_cleared_log_is_read_by_time() {
        let logs = FakeLogs::default();
        logs.add(SYSTEM_LOG, 104, 3, 500, &[]);
        let previous = BTreeMap::from([(SYSTEM_LOG.to_string(), LogMark { record: 900, time: 400 })]);
        let (marks, hits, _) = read_events(&logs, &previous, 1_000);
        assert_eq!(hits.len(), 1);
        assert_eq!(marks[SYSTEM_LOG].record, 3);
        let logs = FakeLogs::default();
        logs.add(SYSTEM_LOG, 104, 3, 300, &[]);
        let (_, hits, _) = read_events(&logs, &previous, 1_000);
        assert!(hits.is_empty(), "older than the last mark");
    }

    fn event(log: &str, id: u32, data: &[(&str, &str)]) -> LogEvent {
        LogEvent {
            log: log.into(),
            provider: String::new(),
            event_id: id,
            record_id: 1,
            time_ms: 1,
            data: data.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
        }
    }

    #[test]
    fn events_become_alerts_once() {
        vigil_i18n::with_language("en", || {
            let new = Fingerprint {
                services: Some(BTreeMap::from([(
                    "contosohelper".to_string(),
                    ServicePrint {
                        display: "Contoso Helper".into(),
                        start: "auto".into(),
                        path: r"C:\Program Files\Contoso\h.exe".into(),
                        dll: String::new(),
                    },
                )])),
                security: Some(BTreeMap::from([("defender".to_string(), true)])),
                ..Fingerprint::default()
            };
            let threat = [
                ("Threat Name", "Trojan:Win32/Fake"),
                ("Path", r"file:_C:\Users\jdoe\x.exe"),
            ];
            let hits = vec![
                // Still installed: the services section reports it.
                event(SYSTEM_LOG, 7045, &[("ServiceName", "Contoso Helper")]),
                // Installed and gone within the minute: only the log knows.
                event(
                    SYSTEM_LOG,
                    7045,
                    &[("ServiceName", "Fleeting"), ("ImagePath", r"C:\Users\jdoe\f.exe")],
                ),
                event(SECURITY_LOG, 1102, &[("SubjectUserName", "jdoe")]),
                event(
                    SECURITY_LOG,
                    4732,
                    &[
                        ("TargetSid", "S-1-5-32-555"),
                        ("MemberName", "-"),
                        ("MemberSid", "S-1-5-21-1-2-3-1002"),
                    ],
                ),
                event(
                    SECURITY_LOG,
                    4732,
                    &[
                        ("TargetSid", "S-1-5-32-544"),
                        ("MemberName", "-"),
                        ("MemberSid", "S-1-5-21-1-2-3-1002"),
                        ("SubjectUserName", "jdoe"),
                    ],
                ),
                event(DEFENDER_LOG, 1116, &threat),
                event(DEFENDER_LOG, 1116, &threat),
                // Defender is on again now: the switch did not see it, the log did.
                event(DEFENDER_LOG, 5001, &[]),
                event(
                    DEFENDER_LOG,
                    5007,
                    &[(
                        "New Value",
                        r"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\C:\Temp = 0x0",
                    )],
                ),
                event(
                    DEFENDER_LOG,
                    5007,
                    &[("New Value", r"HKLM\SOFTWARE\Microsoft\Windows Defender\Scan\X = 0x1")],
                ),
                event(
                    WMI_LOG,
                    5861,
                    &[
                        ("Namespace", "//./root/subscription"),
                        ("CONSUMER", "CommandLineEventConsumer=\"x\""),
                    ],
                ),
            ];
            let old = Fingerprint::default();
            let alerts = event_alerts(&hits, &old, &new);
            let got: Vec<String> = alerts.iter().map(|a| a.title.clone()).collect();
            assert_eq!(
                got,
                vec![
                    "Service installed: Fleeting",
                    "The Security log was cleared",
                    "Added to Administrators: S-1-5-21-1-2-3-1002",
                    "Microsoft Defender found a threat: Trojan:Win32/Fake",
                    "Microsoft Defender real-time protection was turned off",
                    r"New Microsoft Defender exclusion: C:\Temp",
                    "New permanent WMI event subscription",
                ]
            );
            assert_eq!(alerts[3].detail, r"C:\Users\jdoe\x.exe");

            // Defender still off: the switch reports it. A subscription reported before: not again.
            let off = Fingerprint {
                security: Some(BTreeMap::from([("defender".to_string(), false)])),
                ..Fingerprint::default()
            };
            let remembered = merged(
                &Fingerprint::default(),
                Fingerprint {
                    event_hits: hits.clone(),
                    ..Fingerprint::default()
                },
            );
            assert_eq!(remembered.wmi_seen.len(), 1);
            let again = event_alerts(&hits[7..], &remembered, &off);
            assert_eq!(
                again.iter().map(|a| a.title.as_str()).collect::<Vec<_>>(),
                vec![r"New Microsoft Defender exclusion: C:\Temp"]
            );
            // The exclusion keys are readable: the hook section reports exclusions instead.
            let readable = Fingerprint {
                hooks: BTreeMap::from([("exclusions_paths".to_string(), BTreeMap::new())]),
                ..off
            };
            assert!(event_alerts(&hits[8..9], &remembered, &readable).is_empty());
        });
    }

    #[test]
    fn event_alerts_are_capped() {
        vigil_i18n::with_language("en", || {
            let hits: Vec<LogEvent> = (0..40)
                .map(|i| event(SYSTEM_LOG, 7045, &[("ServiceName", &format!("svc{i}"))]))
                .collect();
            let alerts = event_alerts(&hits, &Fingerprint::default(), &Fingerprint::default());
            assert_eq!(alerts.len(), MAX_EVENT_ALERTS + 1);
            assert_eq!(alerts[MAX_EVENT_ALERTS].title, "15 more events from the Windows logs");
        });
    }

    #[test]
    fn the_first_check_with_new_sections_is_quiet() {
        // Saved by 1.5.0: no hooks, drivers, hosts or log marks.
        let old = Fingerprint {
            security: Some(BTreeMap::from([("defender".to_string(), true)])),
            version: 2,
            ..Fingerprint::default()
        };
        let new = Fingerprint {
            security: Some(BTreeMap::from([
                ("defender".to_string(), true),
                ("wdigest".to_string(), false),
                ("lsa".to_string(), false),
            ])),
            hooks: BTreeMap::from([("ifeo".to_string(), values(&[(r"sethc.exe\Debugger", "cmd.exe")]))]),
            drivers: Some(BTreeMap::from([("evil".to_string(), driver(r"C:\Users\jdoe\e.sys"))])),
            hosts: Some(hosts("x", &[("bank.example", "203.0.113.5")])),
            ..Fingerprint::default()
        };
        assert!(diff(&old, &new).is_empty());
        let next = merged(&old, new.clone());
        assert_eq!(next.version, FINGERPRINT_VERSION);
        assert!(diff(&next, &new).is_empty());
    }

    #[test]
    fn new_switches_and_kinds() {
        vigil_i18n::with_language("en", || {
            let old = Fingerprint {
                security: Some(BTreeMap::from([
                    ("wdigest".to_string(), true),
                    ("defender.tamper".to_string(), true),
                ])),
                ..Fingerprint::default()
            };
            let new = Fingerprint {
                security: Some(BTreeMap::from([
                    ("wdigest".to_string(), false),
                    ("defender.tamper".to_string(), false),
                ])),
                ..Fingerprint::default()
            };
            let alerts = diff(&old, &new);
            assert_eq!(alerts.len(), 2);
            assert!(alerts.iter().all(|a| a.severity == "critical"));
            assert_eq!(alerts[0].target, "protection");
            assert_eq!(alerts[1].target, "posture");
        });
        let mut settings = WatchSettings::default();
        assert!(settings.notifies("hook") && settings.notifies("event"));
        settings.notify_hooks = false;
        settings.notify_events = false;
        assert!(!settings.notifies("driver") && !settings.notifies("hosts") && !settings.notifies("event"));
        // Settings saved before these switches existed turn them on.
        let old: WatchSettings = serde_json::from_str(r#"{"watching":true}"#).expect("settings");
        assert!(old.notify_hooks && old.notify_events);
    }

    #[test]
    fn rendered_log_events_are_understood() {
        vigil_i18n::with_language("en", || {
            let cleared = r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>
<Provider Name="Microsoft-Windows-Eventlog"/><EventID>104</EventID><Level>4</Level>
<TimeCreated SystemTime="2026-11-20T10:00:00.0000000Z"/><EventRecordID>77</EventRecordID><Channel>System</Channel>
<Computer>PC-VICTIM</Computer></System><UserData><LogFileCleared xmlns="http://manifests.microsoft.com/win/2004/08/windows/eventlog">
<SubjectUserName>jdoe</SubjectUserName><SubjectDomainName>PC-VICTIM</SubjectDomainName><Channel>Application</Channel>
<BackupPath></BackupPath></LogFileCleared></UserData></Event>"#;
            let wmi = r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>
<Provider Name="Microsoft-Windows-WMI-Activity"/><EventID>5861</EventID><Level>0</Level>
<TimeCreated SystemTime="2026-11-20T10:01:00.0000000Z"/><EventRecordID>12</EventRecordID>
<Channel>Microsoft-Windows-WMI-Activity/Operational</Channel><Computer>PC-VICTIM</Computer></System>
<UserData><Operation_ESStoConsumerBinding xmlns="http://manifests.microsoft.com/win/2006/windows/WMI">
<Namespace>//./root/subscription</Namespace><ESS>Updater</ESS>
<CONSUMER>CommandLineEventConsumer="Updater"</CONSUMER><PossibleCause>Binding EventFilter</PossibleCause>
</Operation_ESStoConsumerBinding></UserData></Event>"#;
            let hits: Vec<LogEvent> = [(SYSTEM_LOG, cleared), (WMI_LOG, wmi)]
                .iter()
                .filter_map(|(log, xml)| LogEvent::from_xml(log, xml))
                .collect();
            assert_eq!(hits.len(), 2);
            let alerts = event_alerts(&hits, &Fingerprint::default(), &Fingerprint::default());
            assert_eq!(alerts[0].title, "The Application log was cleared");
            assert!(alerts[0].detail.starts_with("Cleared by jdoe."));
            assert!(
                alerts[1]
                    .detail
                    .starts_with("CommandLineEventConsumer=\"Updater\" (in //./root/subscription)")
            );
        });
    }

    // ------------------------------------------------------------------------- elevated-only state

    fn svc(display: &str, start: &str, path: &str) -> ServicePrint {
        ServicePrint {
            display: display.into(),
            start: start.into(),
            path: path.into(),
            dll: String::new(),
        }
    }

    fn note(kind: &str, target: &str) -> Alert {
        alert(kind, "warning", target, format!("{kind} title"), "detail".into())
    }

    fn private_fixture() -> Fingerprint {
        let mut print = Fingerprint {
            version: FINGERPRINT_VERSION,
            tasks: Some(BTreeMap::from([(r"\updater".into(), r"\Updater".into())])),
            task_files: Some(BTreeMap::new()),
            services: Some(BTreeMap::from([(
                "svc".into(),
                svc("Svc", "auto", r"C:\Program Files\Contoso\svc.exe"),
            )])),
            ..Default::default()
        };
        print.hooks.insert(
            "exclusions_paths".into(),
            BTreeMap::from([(r"C:\Users\jdoe\x".into(), "0".into())]),
        );
        print.hooks.insert("ifeo".into(), BTreeMap::new());
        print.events.insert(SECURITY_LOG.into(), LogMark::default());
        print.events.insert(SYSTEM_LOG.into(), LogMark::default());
        print.absent.insert(r"task|\old".into(), 5);
        print.absent.insert("service|old".into(), 5);
        print
    }

    #[test]
    fn what_only_administrators_read_is_split_off() {
        let (shared, private) = split_private(&private_fixture());
        assert!(shared.tasks.is_none() && shared.task_files.is_none());
        assert!(!shared.hooks.contains_key("exclusions_paths") && shared.hooks.contains_key("ifeo"));
        assert!(!shared.events.contains_key(SECURITY_LOG) && shared.events.contains_key(SYSTEM_LOG));
        assert!(shared.absent.contains_key("service|old") && !shared.absent.contains_key(r"task|\old"));
        assert!(shared.services.is_some());
        let text = serde_json::to_string(&shared).expect("json");
        assert!(!text.contains("jdoe") && !text.contains("Updater"), "{text}");
        assert!(private.tasks.is_some() && private.hooks.contains_key("exclusions_paths"));
        assert!(private.events.contains_key(SECURITY_LOG) && private.absent.contains_key(r"task|\old"));
        assert!(private.services.is_none());
    }

    fn temp_stores(name: &str) -> (std::path::PathBuf, Store, Store) {
        let dir = std::env::temp_dir().join(format!("vigil-watch-split-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp");
        (
            dir.clone(),
            Store::new(dir.join("shared")),
            Store::new(dir.join("private")),
        )
    }

    #[test]
    fn an_elevated_check_keeps_secrets_out_of_the_users_file_and_its_own_baseline() {
        let (dir, shared, private) = temp_stores("keep");
        // An older Vigil left a task alert and the task list in the user's file.
        shared
            .update(|file| {
                file.baseline = private_fixture();
                file.add_alerts(vec![note("task", "tasks"), note("port", "network")], 1);
            })
            .expect("old file");
        // Malware slips its own task into the user's baseline: the elevated copy never reads it.
        let mut planted = private_fixture();
        planted
            .tasks
            .as_mut()
            .expect("tasks")
            .insert(r"\evil".into(), r"\Evil".into());
        shared.update(|file| file.baseline = planted).expect("plant");

        // First elevated check: nothing to compare with yet, only recorded.
        let (first, problem) = record_elevated(&shared, &private, Fingerprint::default(), private_fixture(), 100);
        assert!(problem.is_none() && first.is_empty(), "{first:?}");
        let user = shared.load();
        assert!(user.baseline.tasks.is_none() && !user.baseline.hooks.contains_key("exclusions_paths"));
        assert!(user.alerts.iter().all(|a| a.kind != "task"), "the old task alert moved");
        let own = private.load();
        assert!(own.baseline.tasks.as_ref().is_some_and(|t| !t.contains_key(r"\evil")));
        assert!(own.alerts.iter().any(|a| a.kind == "task" && a.private));

        // A new task: the alert stays in the data folder, flagged private, with a private id.
        let mut now = private_fixture();
        now.tasks
            .as_mut()
            .expect("tasks")
            .insert(r"\evil".into(), r"\Evil".into());
        let (alerts, _) = record_elevated(&shared, &private, private.load().baseline, now, 200);
        assert!(
            alerts
                .iter()
                .any(|a| a.kind == "task" && a.private && a.id >= PRIVATE_IDS),
            "{alerts:?}"
        );
        assert!(shared.load().alerts.iter().all(|a| a.kind != "task"));
        assert!(
            !std::fs::read_to_string(shared.path())
                .expect("user file")
                .contains("Evil")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn alerts_are_kept_when_the_users_file_cannot_be_written() {
        let (dir, _, private) = temp_stores("blocked");
        // The user's watch folder is a file: its state can't be opened or written.
        std::fs::write(dir.join("blocked"), b"not a folder").expect("block");
        let shared = Store::new(dir.join("blocked").join("watch"));
        let mut now = private_fixture();
        now.services
            .as_mut()
            .expect("services")
            .insert("new".into(), svc("New", "auto", r"C:\Users\jdoe\new.exe"));
        let (alerts, problem) = record_elevated(&shared, &private, private_fixture(), now, 300);
        assert!(problem.is_some());
        assert!(alerts.iter().any(|a| a.kind == "service"), "{alerts:?}");
        assert!(private.load().alerts.iter().any(|a| a.kind == "service"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn editing_the_users_file_never_hides_an_alert_the_elevated_copy_raised() {
        let (dir, shared, private) = temp_stores("mirror");
        let mut now = private_fixture();
        now.services
            .as_mut()
            .expect("services")
            .insert("evil".into(), svc("Evil", "auto", r"C:\Users\jdoe\evil.exe"));
        let (alerts, problem) = record_elevated(&shared, &private, private_fixture(), now, 400);
        assert!(problem.is_none());
        let raised = alerts
            .iter()
            .find(|a| a.kind == "service")
            .expect("service alert")
            .clone();
        assert!(!raised.private, "an ordinary alert goes to the user's file too");
        assert!(shared.load().alerts.iter().any(|a| a.id == raised.id));
        // Malware running as the user marks it read, then deletes it from the user's file.
        shared
            .update(|file| file.alerts.iter_mut().for_each(|a| a.read = true))
            .expect("mark");
        shared.update(|file| file.alerts.clear()).expect("delete");
        let shown = merge_alerts(shared.load().alerts, private.load().alerts);
        let kept = shown.iter().find(|a| a.id == raised.id).expect("still shown");
        assert!(!kept.read && kept.mirror, "{kept:?}");
        // Shown once when both copies are there.
        let (_, _) = record_elevated(&shared, &private, private.load().baseline, private.load().baseline, 500);
        let both = merge_alerts(
            vec![Alert {
                mirror: false,
                ..raised.clone()
            }],
            private.load().alerts,
        );
        assert_eq!(both.iter().filter(|a| a.id == raised.id).count(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_squatter_never_stops_the_elevated_watch() {
        // The elevated copy watches in its private namespace, or anyway when that can't be made.
        assert!(watch_after_squat(true, Some(Claim::Created), Claim::Taken));
        assert!(watch_after_squat(true, None, Claim::Taken));
        assert!(
            !watch_after_squat(true, Some(Claim::Taken), Claim::Taken),
            "another elevated Vigil watches"
        );
        // A copy without rights uses its own fallback name.
        assert!(watch_after_squat(false, None, Claim::Created));
        assert!(!watch_after_squat(false, None, Claim::Taken));
    }

    #[test]
    fn a_squatted_name_only_stops_the_watch_when_vigil_holds_it() {
        assert!(!watch_anyway(Claim::Created, false));
        assert!(!watch_anyway(Claim::Taken, true), "another copy of Vigil watches");
        assert!(watch_anyway(Claim::Taken, false), "another program holds the name");
    }
}
