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

use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

mod claim;
mod compare;
mod drivers;
mod fingerprint;
mod hooks;
mod hosts;
#[cfg(test)]
mod live;
mod logs;
mod network;
mod read;
mod store;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_sources;
mod watcher;

pub use claim::{Claim, claim_watch, watch_after_squat, watch_anyway};
pub use compare::{
    ABSENT_GRACE_MS, COMEBACK_MS, PORT_GRACE, REMOVED_BY_VIGIL, bits_alerts, came_back, diff, forget, forget_removed,
    merged, merged_at, removed_names,
};
pub use drivers::{driver_alerts, driver_print, vulnerable_alerts, vulnerable_print};
pub use fingerprint::{
    BitsPrint, DnsPrint, DriverPrint, FINGERPRINT_VERSION, Fingerprint, HostsPrint, LogMark, NetPrint, ServicePrint,
    StartupPrint, TaskPrint,
};
pub use hooks::{hook_alerts, root_alert};
pub use hosts::{hosts_alert, hosts_redirects};
pub use logs::{DEFENDER_LOG, LogSource, SECURITY_LOG, SYSTEM_LOG, WATCHED_LOGS, WMI_LOG, event_alerts, read_events};
pub use network::network_alerts;
pub use read::{BITS_EVERY_MS, REMOTE_PORTS, bits_print, port_print, read_fingerprint, service_print};
pub use store::{MAX_ALERTS, MAX_KEPT, Store, WatchFile, merge_alerts, saved_alerts, split_private};
pub use watcher::{
    INTERVAL, PAUSE_MS, REFRESH, RateLimit, Status, TOAST_GAP_MS, WatchHost, Watcher, in_language, monotonic_ms,
    toast_text,
};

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

// ------------------------------------------------------------------------------------ the watcher

pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}
