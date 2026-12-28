//! Reads the Security and Remote Desktop logs.

use crate::SysError;
use crate::reliability::{ERROR_EVT_CHANNEL_NOT_FOUND, LogReader};
use crate::util::now_unix_ms;
use std::sync::mpsc;
use std::time::Duration;
use vigil_i18n::tr;

use super::parse::event_from_xml;
use super::summary::summarize;
use super::{DAY_MS, MAX_DAYS, RDP_AUTH_LOG, RDP_SESSION_LOG, SECURITY_LOG, Signins};

/// Reads the sign-in history of the last `days` days on a worker thread that gives up after
/// `timeout`. `is_public` says whether an address is on the internet.
pub fn read(days: u32, timeout: Duration, is_public: fn(&str) -> bool) -> Result<Signins, SysError> {
    let days = days.clamp(1, MAX_DAYS);
    let (tx, rx) = mpsc::channel();
    std::thread::Builder::new()
        .name("vigil-signins".into())
        .spawn(move || {
            let _ = tx.send(read_now(days, is_public));
        })
        .map_err(|e| SysError::new(tr!("could not start reading the event logs: {0}", e), 0))?;
    match rx.recv_timeout(timeout) {
        Ok(result) => Ok(result),
        Err(mpsc::RecvTimeoutError::Timeout) => Err(SysError::new(tr!("the event logs did not answer in time"), 0)),
        Err(mpsc::RecvTimeoutError::Disconnected) => Err(SysError::new(tr!("reading the event logs failed"), 0)),
    }
}

/// Successful sign-ins of people: at the computer, unlocks, Remote Desktop, cached credentials, and
/// network sign-ins that came from another address.
const SUCCESS_SELECT: &str = "Data[@Name='LogonType']='2' or Data[@Name='LogonType']='7' \
or Data[@Name='LogonType']='10' or Data[@Name='LogonType']='11' or Data[@Name='LogonType']='12' \
or Data[@Name='LogonType']='13' or (Data[@Name='LogonType']='3' and Data[@Name='IpAddress']!='-' \
and Data[@Name='IpAddress']!='127.0.0.1' and Data[@Name='IpAddress']!='::1')";

/// The queries: (log, XPath filter inside `System[...]`, extra filter on the event, Security).
pub(super) fn queries(window_ms: i64) -> Vec<(&'static str, String, bool)> {
    let time = format!("TimeCreated[timediff(@SystemTime) <= {window_ms}]");
    vec![
        (
            SECURITY_LOG,
            format!("*[System[EventID=4624 and {time}] and EventData[{SUCCESS_SELECT}]]"),
            true,
        ),
        (SECURITY_LOG, format!("*[System[EventID=4625 and {time}]]"), true),
        (
            SECURITY_LOG,
            format!(
                "*[System[(EventID=4740 or EventID=4720 or EventID=4726 or EventID=4732 or EventID=4733 or EventID=1102) and {time}]]"
            ),
            true,
        ),
        (RDP_AUTH_LOG, format!("*[System[EventID=1149 and {time}]]"), false),
        (
            RDP_SESSION_LOG,
            format!("*[System[(EventID=21 or EventID=25) and {time}]]"),
            false,
        ),
    ]
}

fn read_now(days: u32, is_public: fn(&str) -> bool) -> Signins {
    let window_ms = i64::from(days) * DAY_MS;
    let mut reader = LogReader::default();
    let mut events = Vec::new();
    let mut unread: Vec<String> = Vec::new();
    let mut truncated = false;
    let mut security_readable = true;
    for (log, query, security) in queries(window_ms) {
        match reader.query(log, &query, false) {
            Ok((records, cut)) => {
                truncated |= cut;
                events.extend(records.iter().filter_map(|(xml, _)| event_from_xml(xml, is_public)));
            }
            Err(error) => {
                if security {
                    security_readable = false;
                }
                // A log that does not exist is simply not there; anything else (access denied) is said.
                if error.code() != ERROR_EVT_CHANNEL_NOT_FOUND && !unread.iter().any(|l| l == log) {
                    unread.push(log.to_string());
                }
            }
        }
    }
    let mut result = summarize(events, days, now_unix_ms(), security_readable);
    result.unread_logs = unread;
    result.truncated = truncated;
    result
}
