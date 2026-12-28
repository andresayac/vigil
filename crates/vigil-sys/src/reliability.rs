//! Reliability: what went wrong on this computer lately, read from the Windows event logs. That
//! means blue screens, unexpected shutdowns, application crashes and hangs, service failures,
//! hardware (WHEA) and disk errors, and failed Windows updates, plus program installs and boot
//! times for context.
//!
//! Read-only: the logs are queried through the Event Log API (`wevtapi`) and never cleared or
//! written. Event data is untrusted text (an application may log anything); it is carried as text
//! and only the fields below are interpreted.
//!
//! [`read`] queries the live logs; [`event_from_xml`], [`summarize`] and [`hints`] work on
//! rendered event XML, so they can be tested with recorded, fictitious events.

use std::collections::BTreeMap;
use std::sync::mpsc;
use std::time::Duration;
use vigil_i18n::tr;

use serde::{Deserialize, Serialize};

use crate::SysError;

mod codes;
mod logs;
mod parse;
mod summary;
#[cfg(test)]
mod tests;

pub use codes::{exception_name, is_gpu_module, stop_code};
use logs::read_now;
pub(crate) use logs::{ERROR_EVT_CHANNEL_NOT_FOUND, Handle, LogReader, newest_event_xml, render_xml};
pub use logs::{clean_message, local_time};
pub(crate) use parse::{Record, iso_utc_ms};
pub use parse::{boot_from_xml, event_from_xml};
pub use summary::{hints, summarize};

/// The windows the page offers; anything else is clamped into 1..=MAX_DAYS.
pub const DEFAULT_DAYS: u32 = 30;
pub const MAX_DAYS: u32 = 365;
/// Events read per log at most (newest first); older ones are dropped and `truncated` is set.
const MAX_PER_LOG: usize = 5000;
/// Rendered messages are cut to this many characters.
const MAX_MESSAGE: usize = 2000;
const DAY_MS: i64 = 86_400_000;
/// Records of one incident (a crash and the reboot after it) are logged within this window.
const SAME_INCIDENT_MS: i64 = 30 * 60 * 1000;

/// The categories, in the order the page shows them.
pub const CATEGORIES: [&str; 9] = [
    "bluescreen",
    "shutdown",
    "app_crash",
    "app_hang",
    "service",
    "hardware",
    "disk",
    "update",
    "install",
];

/// Everything the Reliability page shows.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[serde(bound(deserialize = "'de: 'static"))]
pub struct Reliability {
    /// The window read, in days.
    pub days: u32,
    /// Its start (ms since 1970) and the moment it was read.
    pub since_ms: i64,
    pub read_ms: i64,
    /// Newest first.
    pub events: Vec<ReliabilityEvent>,
    /// Events per category (every category is present).
    pub counts: BTreeMap<&'static str, usize>,
    /// Application crashes and hangs grouped by program, most frequent first.
    pub crashing_apps: Vec<AppGroup>,
    pub hanging_apps: Vec<AppGroup>,
    /// Boot durations (Diagnostics-Performance), newest first; empty when that log is unreadable.
    pub boots: Vec<Boot>,
    pub hints: Vec<Hint>,
    /// Logs that could not be read (for example the boot performance log without administrator
    /// rights).
    pub unread_logs: Vec<String>,
    /// A log had more events than are read; the oldest were left out.
    pub truncated: bool,
}

/// One event, interpreted.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ReliabilityEvent {
    /// Unique within a read: "System:12345".
    pub id: String,
    /// One of [`CATEGORIES`].
    pub category: &'static str,
    /// What happened, within the category:
    /// - bluescreen: "bugcheck" (BugCheck 1001) or "kernel_power" (stop code recorded only by
    ///   Kernel-Power 41);
    /// - shutdown: "power_loss", "power_button" or "unexpected" (EventLog 6008);
    /// - app_crash: "crash"; app_hang: "hang";
    /// - service: "crashed", "start_failed", "start_timeout" or "stopped_with_error";
    /// - hardware: "fatal" or "corrected";
    /// - disk: "bad_block", "controller_error", "paging_error", "retried", "corruption" or
    ///   "needs_repair";
    /// - update: "install_failed";
    /// - install: "installed", "install_failed", "removed" or "remove_failed".
    pub kind: &'static str,
    /// "critical", "error", "warning" or "info".
    pub severity: &'static str,
    pub time_ms: i64,
    /// Local time, ISO 8601 (`2026-01-01T10:05:00`).
    pub time: String,
    pub log: String,
    pub provider: String,
    pub event_id: u32,
    pub record_id: u64,
    /// What it is about: the program, service, update, product, device or volume ("" when none).
    pub subject: String,
    pub version: String,
    /// The faulting module of an application crash.
    pub module: String,
    pub module_version: String,
    /// Stop code, exception code or error code, as `0x0000009F` / `0xC0000005`, or a Win32 error
    /// number.
    pub code: String,
    /// The symbolic name of `code` when it is a known stop or exception code.
    pub code_name: String,
    /// Stop code parameters, crash offset, hang type.
    pub parameters: String,
    /// The program's path, or the memory dump of a blue screen.
    pub path: String,
    /// The memory dump still exists (blue screens only).
    pub path_exists: Option<bool>,
    /// The manufacturer of an installed product.
    pub publisher: String,
    /// How many times a service has terminated so far (as Windows counted it).
    pub count: u32,
    /// The event's message as Windows formats it (in the system's language); may be empty.
    pub message: String,
}

/// Crashes or hangs of one program.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AppGroup {
    /// The program name in lower case.
    pub key: String,
    pub name: String,
    /// The most recent path.
    pub path: String,
    pub count: usize,
    pub first_ms: i64,
    pub last_ms: i64,
    /// The versions seen, newest first (at most five).
    pub versions: Vec<String>,
    /// The module named most often as the faulting one (crashes only).
    pub top_module: String,
    pub top_module_count: usize,
    /// The ids of its events, newest first.
    pub events: Vec<String>,
}

/// One boot, as Diagnostics-Performance measured it.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Boot {
    pub time_ms: i64,
    pub time: String,
    /// From power on to a usable desktop, then the background work after it (milliseconds).
    pub boot_ms: u64,
    pub main_path_ms: u64,
    pub post_boot_ms: u64,
}

/// A plain-language pointer drawn from the events. Its texts are built by the app from `code`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Hint {
    /// "hardware_errors", "graphics_driver", "memory_stop_codes", "disk_errors", "disk_retries",
    /// "repeated_stop_code", "power_loss", "power_button", "shared_module", "app_repeat",
    /// "update_repeat", "service_repeat" or "manual_crash".
    pub code: &'static str,
    /// "warn" (worth acting on) or "info".
    pub severity: &'static str,
    /// The program, module, stop code name, update, service or device it is about ("" when none).
    pub subject: String,
    pub count: usize,
    /// An error code that goes with it ("" when none).
    pub detail: String,
    /// The events behind it, newest first (at most 50).
    pub events: Vec<String>,
    /// Filled in by the app, in the user's language.
    pub title: String,
    pub text: String,
}

// ------------------------------------------------------------------------------ live read

/// Reads the last `days` days of the System and Application logs (and the boot performance log
/// when allowed), on a worker thread that gives up after `timeout`.
pub fn read(days: u32, timeout: Duration) -> Result<Reliability, SysError> {
    let days = days.clamp(1, MAX_DAYS);
    let (tx, rx) = mpsc::channel();
    std::thread::Builder::new()
        .name("vigil-reliability".into())
        .spawn(move || {
            let _ = tx.send(read_now(days));
        })
        .map_err(|e| SysError::new(tr!("could not start reading the event logs: {0}", e), 0))?;
    match rx.recv_timeout(timeout) {
        Ok(result) => result,
        Err(mpsc::RecvTimeoutError::Timeout) => Err(SysError::new(tr!("the event logs did not answer in time"), 0)),
        Err(mpsc::RecvTimeoutError::Disconnected) => Err(SysError::new(tr!("reading the event logs failed"), 0)),
    }
}
