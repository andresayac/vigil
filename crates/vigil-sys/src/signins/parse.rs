//! A sign-in event as Windows writes it.

use crate::reliability::{Record, local_time};

use super::SigninEvent;

/// The words for a Windows logon type.
pub fn logon_name(logon_type: u32) -> &'static str {
    match logon_type {
        2 => "interactive",
        3 | 8 => "network",
        4 => "batch",
        5 => "service",
        7 => "unlock",
        10 | 12 => "remote",
        11 | 13 => "cached",
        _ => "other",
    }
}

/// The reason of a failed sign-in from its status (and sub-status when the status is the generic one).
pub fn failure_reason(status: &str, sub_status: &str) -> &'static str {
    let code = |text: &str| u32::from_str_radix(text.trim().trim_start_matches("0x").trim_start_matches("0X"), 16).ok();
    let main = code(status);
    let detail = code(sub_status).filter(|c| *c != 0);
    let pick = match (main, detail) {
        (Some(0xC000_006D), Some(sub)) | (None, Some(sub)) => sub,
        (Some(main), _) => main,
        (None, None) => return "other",
    };
    match pick {
        0xC000_006A => "bad_password",
        0xC000_0064 => "no_such_user",
        0xC000_0234 => "locked",
        0xC000_0072 => "disabled",
        0xC000_0193 => "expired",
        0xC000_0071 => "password_expired",
        0xC000_0224 => "must_change",
        0xC000_006F | 0xC000_0070 | 0xC000_015B | 0xC000_0413 => "not_allowed",
        0xC000_0133 => "clock",
        _ => "other",
    }
}

/// `-`, empty and loopback addresses mean "this computer".
fn clean_address(text: &str) -> String {
    let text = text.trim();
    if matches!(text, "" | "-" | "::1" | "127.0.0.1" | "LOCAL") || text.eq_ignore_ascii_case("local") {
        return String::new();
    }
    text.trim_start_matches("::ffff:").to_string()
}

fn join_account(domain: &str, name: &str) -> String {
    let (domain, name) = (domain.trim(), name.trim());
    match (domain.is_empty() || domain == "-", name.is_empty() || name == "-") {
        (_, true) => String::new(),
        (true, false) => name.to_string(),
        (false, false) => format!("{domain}\\{name}"),
    }
}

/// Accounts that are Windows itself, not a person: SYSTEM, the service accounts, Window Manager and
/// Font Driver Host sessions, and computer accounts (ending in `$`).
fn machine_account(sid: &str, name: &str) -> bool {
    matches!(sid, "S-1-5-18" | "S-1-5-19" | "S-1-5-20" | "S-1-5-7")
        || sid.starts_with("S-1-5-90-")
        || sid.starts_with("S-1-5-96-")
        || name.trim().ends_with('$')
        || name.trim().eq_ignore_ascii_case("ANONYMOUS LOGON")
}

/// A rendered event (`EvtRenderEventXml`) interpreted; `None` for events that are not sign-ins, or
/// are Windows signing in to itself.
pub fn event_from_xml(xml: &str, is_public: fn(&str) -> bool) -> Option<SigninEvent> {
    let r = Record::parse(xml)?;
    let get = |name: &str| r.get(name, usize::MAX).trim().to_string();
    let mut event = SigninEvent {
        id: format!("{}:{}", if r.log.is_empty() { "Log" } else { &r.log }, r.record_id),
        time: local_time(r.time_ms),
        time_ms: r.time_ms,
        event_id: r.event_id,
        log: r.log.clone(),
        ..SigninEvent::default()
    };
    let subject = || join_account(&get("SubjectDomainName"), &get("SubjectUserName"));
    match (r.provider.as_str(), r.event_id) {
        ("Microsoft-Windows-Security-Auditing", 4624 | 4625) => {
            let name = get("TargetUserName");
            let sid = get("TargetUserSid");
            if machine_account(&sid, &name) {
                return None;
            }
            event.kind = if r.event_id == 4624 { "success" } else { "failure" }.into();
            event.account = join_account(&get("TargetDomainName"), &name);
            event.sid = if sid == "S-1-0-0" { String::new() } else { sid };
            event.logon_type = get("LogonType").parse().unwrap_or(0);
            event.logon = logon_name(event.logon_type).into();
            if event.kind == "success" && matches!(event.logon.as_str(), "service" | "batch") {
                return None;
            }
            event.address = clean_address(&get("IpAddress"));
            event.workstation = get("WorkstationName").trim_matches('-').to_string();
            event.process = get("ProcessName").trim_matches('-').to_string();
            // Network sign-ins from this computer itself (shares, services) are not sign-ins of a person.
            if event.kind == "success" && event.logon == "network" && event.address.is_empty() {
                return None;
            }
            if event.kind == "failure" {
                let status = get("Status");
                let sub = get("SubStatus");
                event.reason = failure_reason(&status, &sub).into();
                event.status = if status.eq_ignore_ascii_case("0xc000006d") && !sub.is_empty() && sub != "0x0" {
                    sub
                } else {
                    status
                };
            }
        }
        ("Microsoft-Windows-Security-Auditing", 4740) => {
            event.kind = "lockout".into();
            event.account = get("TargetUserName");
            event.sid = get("TargetSid");
            // In this event TargetDomainName is the computer the attempts came from.
            event.workstation = get("TargetDomainName");
        }
        ("Microsoft-Windows-Security-Auditing", 4720 | 4726) => {
            event.kind = if r.event_id == 4720 { "created" } else { "deleted" }.into();
            event.account = join_account(&get("TargetDomainName"), &get("TargetUserName"));
            event.sid = get("TargetSid");
            event.by = subject();
        }
        ("Microsoft-Windows-Security-Auditing", 4732 | 4733) => {
            event.kind = if r.event_id == 4732 {
                "member_added"
            } else {
                "member_removed"
            }
            .into();
            event.group = join_account(&get("TargetDomainName"), &get("TargetUserName"));
            event.group_sid = get("TargetSid");
            event.member_sid = get("MemberSid");
            let member = get("MemberName");
            event.member = if member == "-" { String::new() } else { member };
            event.account = event.member.clone();
            event.sid = event.member_sid.clone();
            event.by = subject();
        }
        ("Microsoft-Windows-Eventlog", 1102) => {
            event.kind = "log_cleared".into();
            event.by = subject();
            event.account = event.by.clone();
            event.sid = get("SubjectUserSid");
        }
        ("Microsoft-Windows-TerminalServices-RemoteConnectionManager", 1149) => {
            event.kind = "remote_auth".into();
            event.account = join_account(&get("Param2"), &get("Param1"));
            event.address = clean_address(&get("Param3"));
            event.logon = "remote".into();
            if event.address.is_empty() {
                return None;
            }
        }
        ("Microsoft-Windows-TerminalServices-LocalSessionManager", 21 | 25) => {
            event.account = get("User");
            event.address = clean_address(&get("Address"));
            event.logon = if event.address.is_empty() {
                "interactive"
            } else {
                "remote"
            }
            .into();
            event.kind = match (r.event_id, event.address.is_empty()) {
                (21, true) => "session_logon",
                (21, false) => "remote_logon",
                (_, false) => "remote_reconnect",
                (_, true) => return None,
            }
            .into();
        }
        _ => return None,
    }
    event.public = !event.address.is_empty() && is_public(&event.address);
    Some(event)
}
