//! What the Windows logs recorded since the last check.

use std::collections::BTreeMap;
use vigil_i18n::tr;
use vigil_sys::watchlog::LogEvent;

use super::compare::last_part;
use super::fingerprint::{Fingerprint, LogMark};
use super::hosts::short_hash;
use super::{Alert, alert};

/// The most events read from one log per check (the next check goes on from there).
pub(super) const MAX_EVENTS: usize = 50;

/// The most alerts made from log events per check; the rest are counted in one alert.
pub(super) const MAX_EVENT_ALERTS: usize = 25;

/// Where the watch reads log events from (Windows, or a fake in tests). `Err(())` only says "could
/// not be read": the watch skips that log for this check, it has nothing more to report.
#[allow(clippy::result_unit_err)]
pub trait LogSource {
    /// The newest record of a log: `Ok(None)` when it is empty, `Err` when it cannot be read.
    fn newest(&self, log: &str) -> Result<Option<(u64, i64)>, ()>;
    /// The events with one of `ids` after record `after`, oldest first, at most `max`.
    fn read_after(&self, log: &str, ids: &[u32], after: u64, max: usize) -> Result<Vec<LogEvent>, ()>;
}

pub(super) struct WindowsLogs;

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
pub(super) fn wmi_key(event: &LogEvent) -> String {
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
