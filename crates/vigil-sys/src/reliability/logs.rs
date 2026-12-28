//! Reads the event logs, newest first.

use crate::SysError;
use crate::util::{EPOCH_AS_FILETIME, from_wide, now_unix_ms};
use crate::xml::parse_xml;
use std::collections::HashMap;
use std::path::Path;
use vigil_i18n::tr;
use windows::Win32::Foundation::{FILETIME, SYSTEMTIME};
use windows::Win32::System::EventLog::{
    EVT_HANDLE, EvtClose, EvtFormatMessage, EvtFormatMessageEvent, EvtNext, EvtOpenPublisherMetadata, EvtQuery,
    EvtQueryChannelPath, EvtQueryReverseDirection, EvtRender, EvtRenderEventXml,
};
use windows::Win32::System::Time::{FileTimeToSystemTime, SystemTimeToTzSpecificLocalTime};
use windows::core::{HSTRING, PCWSTR};

use super::parse::{boot_from_xml, event_from_xml};
use super::summary::summarize;
use super::{DAY_MS, MAX_MESSAGE, MAX_PER_LOG, Reliability};

const SYSTEM_SELECT: &str = "(Provider[@Name='Microsoft-Windows-WER-SystemErrorReporting'] and EventID=1001) \
or (Provider[@Name='Microsoft-Windows-Kernel-Power'] and EventID=41) \
or (Provider[@Name='EventLog'] and EventID=6008) \
or (Provider[@Name='Service Control Manager'] and (EventID=7031 or EventID=7034 or EventID=7000 or EventID=7009 or EventID=7023)) \
or (Provider[@Name='Microsoft-Windows-WHEA-Logger'] and (Level=1 or Level=2 or Level=3)) \
or (Provider[@Name='disk'] and (EventID=7 or EventID=11 or EventID=51 or EventID=153)) \
or (Provider[@Name='Microsoft-Windows-Ntfs' or @Name='Ntfs'] and (EventID=55 or EventID=98) and (Level=1 or Level=2 or Level=3)) \
or (Provider[@Name='Microsoft-Windows-WindowsUpdateClient'] and EventID=20)";

const APPLICATION_SELECT: &str = "(Provider[@Name='Application Error'] and EventID=1000) \
or (Provider[@Name='Application Hang'] and EventID=1002) \
or (Provider[@Name='MsiInstaller'] and (EventID=1033 or EventID=1034 or EventID=11707 or EventID=11724))";

const BOOT_LOG: &str = "Microsoft-Windows-Diagnostics-Performance/Operational";

pub(super) fn read_now(days: u32) -> Result<Reliability, SysError> {
    let window_ms = i64::from(days) * DAY_MS;
    let mut reader = LogReader::default();
    let mut events = Vec::new();
    let mut unread = Vec::new();
    let mut truncated = false;
    let mut first_error = None;
    for (log, select) in [("System", SYSTEM_SELECT), ("Application", APPLICATION_SELECT)] {
        let query = format!("*[System[TimeCreated[timediff(@SystemTime) <= {window_ms}] and ({select})]]");
        match reader.query(log, &query, true) {
            Ok((records, cut)) => {
                truncated |= cut;
                events.extend(records.iter().filter_map(|(xml, message)| event_from_xml(xml, message)));
            }
            Err(error) => {
                unread.push(log.to_string());
                first_error.get_or_insert(error);
            }
        }
    }
    if unread.len() == 2
        && let Some(error) = first_error
    {
        return Err(error);
    }
    let boot_query = format!("*[System[EventID=100 and TimeCreated[timediff(@SystemTime) <= {window_ms}]]]");
    let boots = match reader.query(BOOT_LOG, &boot_query, false) {
        Ok((records, _)) => records.iter().filter_map(|(xml, _)| boot_from_xml(xml)).collect(),
        Err(error) => {
            // A log that does not exist is simply not there; anything else (access denied) is said.
            if error.code() != ERROR_EVT_CHANNEL_NOT_FOUND {
                unread.push(BOOT_LOG.to_string());
            }
            Vec::new()
        }
    };
    for event in &mut events {
        if event.category == "bluescreen" && !event.path.is_empty() {
            event.path_exists = Some(Path::new(&event.path).exists());
        }
    }
    let now = now_unix_ms();
    let mut result = summarize(events, days, now - window_ms, now);
    result.boots = boots;
    result.unread_logs = unread;
    result.truncated = truncated;
    Ok(result)
}

/// `ERROR_EVT_CHANNEL_NOT_FOUND` as an HRESULT.
pub(crate) const ERROR_EVT_CHANNEL_NOT_FOUND: i32 = 0x8007_3A9F_u32 as i32;

/// An event log handle closed when dropped.
pub(crate) struct Handle(pub(crate) EVT_HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: the handle came from the Event Log API and is closed once.
            unsafe {
                let _ = EvtClose(self.0);
            }
        }
    }
}

/// Publisher metadata, opened once per provider, to format messages.
#[derive(Default)]
pub(crate) struct LogReader {
    publishers: HashMap<String, Option<Handle>>,
}

impl LogReader {
    /// Rendered XML and formatted message of each matching event, newest first, and whether the
    /// cap cut the list.
    pub(crate) fn query(
        &mut self,
        log: &str,
        query: &str,
        messages: bool,
    ) -> Result<(Vec<(String, String)>, bool), SysError> {
        let flags = EvtQueryChannelPath.0 | EvtQueryReverseDirection.0;
        // SAFETY: both strings are NUL-terminated HSTRINGs that outlive the call.
        let results = unsafe { EvtQuery(None, &HSTRING::from(log), &HSTRING::from(query), flags) }
            .map(Handle)
            .map_err(|e| SysError::from_windows(&tr!("could not read the {0} log", log), &e))?;
        let mut out = Vec::new();
        let mut batch = [0isize; 64];
        loop {
            let mut returned = 0u32;
            // SAFETY: `batch` is writable for its length; `returned` receives how many were filled.
            if unsafe { EvtNext(results.0, &mut batch, 5000, 0, &mut returned) }.is_err() {
                // ERROR_NO_MORE_ITEMS (the end) or a failure: either way, keep what was read.
                return Ok((out, false));
            }
            let handles: Vec<Handle> = batch[..returned as usize]
                .iter()
                .map(|&raw| Handle(EVT_HANDLE(raw)))
                .collect();
            for event in &handles {
                if out.len() >= MAX_PER_LOG {
                    return Ok((out, true));
                }
                let Some(xml) = render_xml(event.0) else { continue };
                let message = if messages {
                    self.message(&xml, event.0)
                } else {
                    String::new()
                };
                out.push((xml, message));
            }
        }
    }

    fn message(&mut self, xml: &str, event: EVT_HANDLE) -> String {
        let provider = provider_of(xml);
        if provider.is_empty() {
            return String::new();
        }
        let meta = self.publishers.entry(provider.clone()).or_insert_with(|| {
            // SAFETY: the provider name is a NUL-terminated HSTRING; no log file, default locale.
            unsafe { EvtOpenPublisherMetadata(None, &HSTRING::from(provider.as_str()), PCWSTR::null(), 0, 0) }
                .ok()
                .map(Handle)
        });
        let Some(meta) = meta else { return String::new() };
        format_message(meta.0, event)
    }
}

/// The rendered XML of the newest event of `log` matching `query` that `accept` takes, looking at
/// most at `max` events (newest first). `None` when none was found or the log cannot be read.
pub(crate) fn newest_event_xml(log: &str, query: &str, max: usize, accept: impl Fn(&str) -> bool) -> Option<String> {
    let flags = EvtQueryChannelPath.0 | EvtQueryReverseDirection.0;
    // SAFETY: both strings are NUL-terminated HSTRINGs that outlive the call.
    let results = unsafe { EvtQuery(None, &HSTRING::from(log), &HSTRING::from(query), flags) }
        .map(Handle)
        .ok()?;
    let mut seen = 0usize;
    let mut batch = [0isize; 16];
    while seen < max {
        let mut returned = 0u32;
        // SAFETY: `batch` is writable for its length; `returned` receives how many were filled.
        if unsafe { EvtNext(results.0, &mut batch, 5000, 0, &mut returned) }.is_err() {
            return None;
        }
        let handles: Vec<Handle> = batch[..returned as usize]
            .iter()
            .map(|&raw| Handle(EVT_HANDLE(raw)))
            .collect();
        for event in &handles {
            seen += 1;
            if let Some(xml) = render_xml(event.0)
                && accept(&xml)
            {
                return Some(xml);
            }
        }
    }
    None
}

/// The provider name in rendered event XML.
fn provider_of(xml: &str) -> String {
    parse_xml(xml)
        .and_then(|root| {
            root.child("System")
                .and_then(|s| s.child("Provider"))
                .map(|p| p.attr("Name").to_string())
        })
        .unwrap_or_default()
}

pub(crate) fn render_xml(event: EVT_HANDLE) -> Option<String> {
    let mut used = 0u32;
    let mut count = 0u32;
    // SAFETY: a size query: no buffer, `used` receives the size needed in bytes.
    let _ = unsafe { EvtRender(None, event, EvtRenderEventXml.0, 0, None, &mut used, &mut count) };
    if used == 0 || used > 4 * 1024 * 1024 {
        return None;
    }
    let mut buffer = vec![0u16; (used as usize).div_ceil(2) + 1];
    let size = (buffer.len() * 2) as u32;
    // SAFETY: `buffer` is writable for `size` bytes.
    unsafe {
        EvtRender(
            None,
            event,
            EvtRenderEventXml.0,
            size,
            Some(buffer.as_mut_ptr().cast()),
            &mut used,
            &mut count,
        )
    }
    .ok()?;
    Some(from_wide(&buffer))
}

fn format_message(meta: EVT_HANDLE, event: EVT_HANDLE) -> String {
    let mut used = 0u32;
    // SAFETY: a size query: no buffer, `used` receives the length needed in characters.
    let _ = unsafe {
        EvtFormatMessage(
            Some(meta),
            Some(event),
            0,
            None,
            EvtFormatMessageEvent.0,
            None,
            &mut used,
        )
    };
    if used == 0 || used > 256 * 1024 {
        return String::new();
    }
    let mut buffer = vec![0u16; used as usize + 1];
    // SAFETY: `buffer` is writable for its length. A message whose inserts could not all be
    // resolved still comes back (with the error), so the buffer is read either way.
    let _ = unsafe {
        EvtFormatMessage(
            Some(meta),
            Some(event),
            0,
            None,
            EvtFormatMessageEvent.0,
            Some(&mut buffer),
            &mut used,
        )
    };
    clean_message(&from_wide(&buffer))
}

/// A message as text: line ends normalized, direction marks dropped, blank runs collapsed, capped.
pub fn clean_message(text: &str) -> String {
    let text = text.replace("\r\n", "\n").replace(['\u{200E}', '\u{200F}', '\r'], "");
    let mut out = String::new();
    let mut blank = 0;
    for line in text.lines() {
        let line = line.trim_end();
        if line.trim().is_empty() {
            blank += 1;
            if blank > 1 {
                continue;
            }
        } else {
            blank = 0;
        }
        out.push_str(line);
        out.push('\n');
    }
    let out = out.trim();
    if out.chars().count() > MAX_MESSAGE {
        format!("{}…", out.chars().take(MAX_MESSAGE).collect::<String>())
    } else {
        out.to_string()
    }
}

/// Unix milliseconds as local ISO time (`2026-01-01T10:05:00`); "" when out of range.
pub fn local_time(unix_ms: i64) -> String {
    if unix_ms <= 0 {
        return String::new();
    }
    let raw = unix_ms.saturating_mul(10_000).saturating_add(EPOCH_AS_FILETIME);
    let filetime = FILETIME {
        dwLowDateTime: raw as u32,
        dwHighDateTime: (raw >> 32) as u32,
    };
    let mut utc = SYSTEMTIME::default();
    let mut local = SYSTEMTIME::default();
    // SAFETY: plain conversions between valid structures; no pointers are kept.
    let ok = unsafe {
        FileTimeToSystemTime(&filetime, &mut utc).is_ok()
            && SystemTimeToTzSpecificLocalTime(None, &utc, &mut local).is_ok()
    };
    if !ok {
        return String::new();
    }
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
        local.wYear, local.wMonth, local.wDay, local.wHour, local.wMinute, local.wSecond
    )
}
