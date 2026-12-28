//! An event as Windows writes it, and what it says happened.

use crate::xml::{Node, parse_xml};

use super::codes::{exception_name, hex8, parse_code, stop_code};
use super::logs::{clean_message, local_time};
use super::{Boot, ReliabilityEvent};

/// The parts of a rendered event every category uses.
pub(crate) struct Record {
    pub(crate) provider: String,
    pub(crate) event_id: u32,
    pub(crate) level: u8,
    pub(crate) time_ms: i64,
    pub(crate) record_id: u64,
    pub(crate) log: String,
    /// EventData `<Data>` values (with their Name, "" when unnamed) or UserData leaves.
    pub(crate) data: Vec<(String, String)>,
}

impl Record {
    pub(crate) fn parse(xml: &str) -> Option<Self> {
        let root = parse_xml(xml)?;
        let system = root.child("System")?;
        let provider = system.child("Provider")?.attr("Name").to_string();
        let event_id = system.text_at(&["EventID"]).parse().ok()?;
        let time_ms = system
            .child("TimeCreated")
            .and_then(|t| iso_utc_ms(t.attr("SystemTime")))?;
        let mut data = Vec::new();
        if let Some(event_data) = root.child("EventData") {
            for item in event_data.children.iter().filter(|c| c.name == "Data") {
                data.push((item.attr("Name").to_string(), item.text.trim().to_string()));
            }
        }
        if let Some(user_data) = root.child("UserData") {
            leaves(user_data, &mut data, 0);
        }
        Some(Self {
            provider,
            event_id,
            level: system.text_at(&["Level"]).parse().unwrap_or(0),
            time_ms,
            record_id: system.text_at(&["EventRecordID"]).parse().unwrap_or(0),
            log: system.text_at(&["Channel"]).to_string(),
            data,
        })
    }

    /// A data value by name, or else by position when the event names none of its values ("" when
    /// missing). An empty `name` reads by position only.
    pub(crate) fn get(&self, name: &str, index: usize) -> &str {
        if !name.is_empty()
            && let Some((_, value)) = self.data.iter().find(|(n, _)| n.eq_ignore_ascii_case(name))
        {
            return value;
        }
        if self.data.iter().any(|(n, _)| !n.is_empty()) {
            return "";
        }
        self.data.get(index).map_or("", |(_, v)| v.as_str())
    }
}

fn leaves(node: &Node, out: &mut Vec<(String, String)>, depth: usize) {
    for child in &node.children {
        if child.children.is_empty() {
            out.push((child.name.clone(), child.text.trim().to_string()));
        } else if depth < 4 {
            leaves(child, out, depth + 1);
        }
    }
}

/// `2026-03-01T10:11:12.1234567Z` (UTC) to Unix milliseconds.
pub(crate) fn iso_utc_ms(text: &str) -> Option<i64> {
    let text = text.trim();
    let num = |range: std::ops::Range<usize>| text.get(range).and_then(|s| s.parse::<i64>().ok());
    let (year, month, day) = (num(0..4)?, num(5..7)?, num(8..10)?);
    let (hour, minute, second) = (num(11..13)?, num(14..16)?, num(17..19)?);
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    let mut millis = 0;
    if let Some(fraction) = text.get(19..).and_then(|r| r.strip_prefix('.')) {
        let digits: String = fraction.chars().take_while(char::is_ascii_digit).take(3).collect();
        millis = format!("{digits:0<3}").parse().unwrap_or(0);
    }
    // Days since 1970-01-01 (proleptic Gregorian calendar).
    let (y, m) = if month <= 2 {
        (year - 1, month + 9)
    } else {
        (year, month - 3)
    };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * m + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(((days * 24 + hour) * 60 + minute) * 60_000 + second * 1000 + millis)
}

/// `%%1053` (an insert Windows resolves to an error text) to `1053`.
fn insert_code(text: &str) -> String {
    text.trim().trim_start_matches("%%").to_string()
}

/// A rendered event (`EvtRenderEventXml`) and its formatted message, interpreted; `None` for
/// events that are not one of the kinds read here (or are not problems, like a healthy volume).
pub fn event_from_xml(xml: &str, message: &str) -> Option<ReliabilityEvent> {
    let record = Record::parse(xml)?;
    let r = &record;
    let mut event = ReliabilityEvent {
        id: format!("{}:{}", if r.log.is_empty() { "Log" } else { &r.log }, r.record_id),
        time_ms: r.time_ms,
        time: local_time(r.time_ms),
        log: r.log.clone(),
        provider: r.provider.clone(),
        event_id: r.event_id,
        record_id: r.record_id,
        message: clean_message(message),
        ..ReliabilityEvent::default()
    };
    match (r.provider.as_str(), r.event_id) {
        ("Microsoft-Windows-WER-SystemErrorReporting", 1001) => {
            // param1: "0x0000009f (0x0000000000000003, 0xffff..., ...)"; param2: the dump.
            let text = r.get("param1", 0);
            let (code, parameters) = match text.split_once('(') {
                Some((code, rest)) => (code.trim(), rest.trim_end().trim_end_matches(')').trim()),
                None => (text.trim(), ""),
            };
            let value = parse_code(code, false)?;
            let (name, _) = stop_code(value);
            event.category = "bluescreen";
            event.kind = "bugcheck";
            event.severity = "critical";
            event.code = hex8(value);
            event.code_name = name.to_string();
            event.subject = if name.is_empty() {
                event.code.clone()
            } else {
                name.to_string()
            };
            event.parameters = parameters.to_string();
            event.path = r.get("param2", 1).to_string();
        }
        ("Microsoft-Windows-Kernel-Power", 41) => {
            let code = parse_code(r.get("BugcheckCode", 0), true).unwrap_or(0);
            if code != 0 {
                let (name, _) = stop_code(code);
                event.category = "bluescreen";
                event.kind = "kernel_power";
                event.severity = "critical";
                event.code = hex8(code);
                event.code_name = name.to_string();
                event.subject = if name.is_empty() {
                    event.code.clone()
                } else {
                    name.to_string()
                };
                event.parameters = (1..=4)
                    .map(|i| r.get(&format!("BugcheckParameter{i}"), i).to_string())
                    .filter(|p| !p.is_empty())
                    .collect::<Vec<_>>()
                    .join(", ");
            } else {
                let pressed = r.get("PowerButtonTimestamp", 6).trim();
                let long_press = r.get("LongPowerButtonPressDetected", 15).eq_ignore_ascii_case("true");
                event.category = "shutdown";
                event.kind = if long_press || !(pressed.is_empty() || pressed == "0") {
                    "power_button"
                } else {
                    "power_loss"
                };
                event.severity = "error";
            }
        }
        ("EventLog", 6008) => {
            event.category = "shutdown";
            event.kind = "unexpected";
            event.severity = "error";
        }
        ("Service Control Manager", 7031 | 7034) => {
            event.category = "service";
            event.kind = "crashed";
            event.severity = "error";
            event.subject = r.get("param1", 0).to_string();
            event.count = r.get("param2", 1).trim().parse().unwrap_or(0);
        }
        ("Service Control Manager", 7000 | 7023) => {
            event.category = "service";
            event.kind = if r.event_id == 7000 {
                "start_failed"
            } else {
                "stopped_with_error"
            };
            event.severity = "warning";
            event.subject = r.get("param1", 0).to_string();
            event.code = insert_code(r.get("param2", 1));
        }
        ("Service Control Manager", 7009) => {
            event.category = "service";
            event.kind = "start_timeout";
            event.severity = "warning";
            event.subject = r.get("param2", 1).to_string();
            event.parameters = r.get("param1", 0).to_string();
        }
        ("Microsoft-Windows-WHEA-Logger", _) => {
            event.category = "hardware";
            let fatal = matches!(r.level, 1 | 2);
            event.kind = if fatal { "fatal" } else { "corrected" };
            event.severity = if fatal { "critical" } else { "warning" };
            event.subject = ["PrimaryDeviceName", "DeviceName", "ErrorSource"]
                .iter()
                .map(|n| r.get(n, usize::MAX))
                .find(|v| !v.is_empty())
                .unwrap_or("")
                .to_string();
        }
        ("disk", 7 | 11 | 51 | 153) => {
            event.category = "disk";
            event.kind = match r.event_id {
                7 => "bad_block",
                11 => "controller_error",
                51 => "paging_error",
                _ => "retried",
            };
            event.severity = if r.event_id == 153 { "warning" } else { "error" };
            event.subject = r.get("DeviceName", 0).to_string();
        }
        ("Microsoft-Windows-Ntfs" | "Ntfs", 55 | 98) => {
            if !matches!(r.level, 1..=3) {
                return None;
            }
            event.category = "disk";
            event.kind = if r.event_id == 55 { "corruption" } else { "needs_repair" };
            event.severity = if r.event_id == 55 { "error" } else { "warning" };
            event.subject = ["DriveName", "VolumeName"]
                .iter()
                .map(|n| r.get(n, 0))
                .find(|v| !v.is_empty())
                .unwrap_or("")
                .to_string();
        }
        ("Microsoft-Windows-WindowsUpdateClient", 20) => {
            event.category = "update";
            event.kind = "install_failed";
            event.subject = crate::updates::readable_title(r.get("updateTitle", 1));
            let code = r.get("errorCode", 0);
            event.code = parse_code(code, false).map_or_else(|| code.to_string(), hex8);
            // A Store app that could not update for now is no warning (Windows retries).
            event.severity = if crate::updates::store_retry(&event.code) {
                "info"
            } else {
                "warning"
            };
        }
        ("Application Error", 1000) => {
            event.category = "app_crash";
            event.kind = "crash";
            event.severity = "error";
            event.subject = r.get("AppName", 0).to_string();
            event.version = r.get("AppVersion", 1).to_string();
            event.module = r.get("ModuleName", 3).to_string();
            event.module_version = r.get("ModuleVersion", 4).to_string();
            if let Some(code) = parse_code(r.get("ExceptionCode", 6), false) {
                event.code = hex8(code);
                event.code_name = exception_name(code).to_string();
            }
            event.parameters = r.get("FaultingOffset", 7).to_string();
            event.path = r.get("AppPath", 10).to_string();
        }
        ("Application Hang", 1002) => {
            event.category = "app_hang";
            event.kind = "hang";
            event.severity = "warning";
            event.subject = r.get("AppName", 0).to_string();
            event.version = r.get("AppVersion", 1).to_string();
            event.path = r.get("ExeFileName", 5).to_string();
            event.parameters = r.get("HangType", 9).to_string();
        }
        ("MsiInstaller", 1033 | 1034) => {
            // Product name, version, language, status, manufacturer.
            let failed = r.get("", 3).trim().parse::<i64>().is_ok_and(|status| status != 0);
            event.category = "install";
            event.kind = match (r.event_id, failed) {
                (1033, false) => "installed",
                (1033, true) => "install_failed",
                (_, false) => "removed",
                (_, true) => "remove_failed",
            };
            event.severity = if failed { "warning" } else { "info" };
            event.subject = r.get("", 0).to_string();
            event.version = r.get("", 1).to_string();
            event.publisher = r.get("", 4).to_string();
            if failed {
                event.code = r.get("", 3).trim().to_string();
            }
        }
        ("MsiInstaller", 11707 | 11724) => {
            // "Product: Contoso Notes -- Installation completed successfully."
            let text = r.get("", 0);
            let product = text
                .split_once("Product:")
                .map(|(_, rest)| rest.split(" -- ").next().unwrap_or(rest).trim())
                .unwrap_or("");
            event.category = "install";
            event.kind = if r.event_id == 11707 { "installed" } else { "removed" };
            event.severity = "info";
            event.subject = product.to_string();
        }
        _ => return None,
    }
    Some(event)
}

/// A Diagnostics-Performance boot record (event 100).
pub fn boot_from_xml(xml: &str) -> Option<Boot> {
    let record = Record::parse(xml)?;
    if record.event_id != 100 {
        return None;
    }
    let ms = |name: &str| record.get(name, usize::MAX).trim().parse::<u64>().unwrap_or(0);
    let boot_ms = ms("BootTime");
    (boot_ms > 0).then(|| Boot {
        time_ms: record.time_ms,
        time: local_time(record.time_ms),
        boot_ms,
        main_path_ms: ms("MainPathBootTime"),
        post_boot_ms: ms("BootPostBootTime"),
    })
}
