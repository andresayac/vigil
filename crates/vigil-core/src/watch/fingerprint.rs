//! What the watch remembers of the computer and compares at the next check: startup entries, services,
//! tasks, security switches, ports, hooks, drivers, the hosts file, DNS and proxies, logs and BITS jobs.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use vigil_sys::watchlog::LogEvent;

/// The fingerprint's format. 2: Run keys set by policy are read (entries found there by the first
/// check of a newer Vigil are not news). 3: hook values, drivers, the hosts file and log marks
/// (new sections: the first check that reads them only records them).
pub const FINGERPRINT_VERSION: u32 = 3;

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
