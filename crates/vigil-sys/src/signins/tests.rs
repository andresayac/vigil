use crate::accounts::{ADMINISTRATORS, Snapshot};
use crate::reliability::{LogReader, local_time};
use std::time::Duration;

use super::parse::*;
use super::read::*;
use super::summary::*;
use super::*;
use crate::accounts::{Group, GroupMember, LocalAccount, REMOTE_DESKTOP_USERS};

const MACHINE: &str = "S-1-5-21-1111111111-2222222222-3333333333";

/// Treats the documentation ranges as the internet, as real public addresses would be.
fn public(address: &str) -> bool {
    address.starts_with("203.0.113.") || address.starts_with("198.51.100.")
}

fn security(id: u32, record: u64, time: &str, data: &[(&str, &str)]) -> String {
    let fields: String = data
        .iter()
        .map(|(k, v)| format!("<Data Name='{k}'>{v}</Data>"))
        .collect();
    format!(
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>\
         <Provider Name='Microsoft-Windows-Security-Auditing' Guid='{{54849625-5478-4994-a5ba-3e3b0328c30d}}'/>\
         <EventID>{id}</EventID><Level>0</Level><TimeCreated SystemTime='{time}'/>\
         <EventRecordID>{record}</EventRecordID><Channel>Security</Channel><Computer>PC-VICTIM</Computer></System>\
         <EventData>{fields}</EventData></Event>"
    )
}

fn user_data(provider: &str, channel: &str, id: u32, record: u64, time: &str, body: &str) -> String {
    format!(
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='{provider}'/>\
         <EventID>{id}</EventID><TimeCreated SystemTime='{time}'/><EventRecordID>{record}</EventRecordID>\
         <Channel>{channel}</Channel></System><UserData>{body}</UserData></Event>"
    )
}

fn success(record: u64, time: &str, user: &str, logon_type: &str, ip: &str) -> String {
    security(
        4624,
        record,
        time,
        &[
            ("SubjectUserSid", "S-1-5-18"),
            ("TargetUserSid", &format!("{MACHINE}-1001")),
            ("TargetUserName", user),
            ("TargetDomainName", "PC-VICTIM"),
            ("LogonType", logon_type),
            ("WorkstationName", "PC-VICTIM"),
            ("ProcessName", r"C:\Windows\System32\svchost.exe"),
            ("IpAddress", ip),
        ],
    )
}

fn failure(record: u64, time: &str, user: &str, ip: &str, sub: &str) -> String {
    security(
        4625,
        record,
        time,
        &[
            ("TargetUserSid", "S-1-0-0"),
            ("TargetUserName", user),
            ("TargetDomainName", ""),
            ("Status", "0xc000006d"),
            ("SubStatus", sub),
            ("LogonType", "3"),
            ("WorkstationName", "-"),
            ("IpAddress", ip),
        ],
    )
}

fn parse(xml: &str) -> SigninEvent {
    event_from_xml(xml, public).expect("a sign-in event")
}

#[test]
fn successful_and_failed_sign_ins_are_read() {
    let local = parse(&success(10, "2026-11-20T08:00:00.000Z", "jdoe", "2", "127.0.0.1"));
    assert_eq!(local.kind, "success");
    assert_eq!(local.account, r"PC-VICTIM\jdoe");
    assert_eq!(local.logon, "interactive");
    assert_eq!(local.address, "", "loopback is this computer");
    assert_eq!(local.id, "Security:10");
    assert!(!local.public);

    let rdp = parse(&success(11, "2026-11-20T09:00:00.000Z", "jdoe", "10", "203.0.113.50"));
    assert_eq!(
        (rdp.logon.as_str(), rdp.address.as_str(), rdp.public),
        ("remote", "203.0.113.50", true)
    );

    let bad = parse(&failure(
        12,
        "2026-11-20T10:00:00.000Z",
        "admin",
        "198.51.100.7",
        "0xc000006a",
    ));
    assert_eq!(bad.kind, "failure");
    assert_eq!(bad.reason, "bad_password");
    assert_eq!(bad.status, "0xc000006a", "the sub-status explains the generic status");
    assert_eq!(bad.sid, "", "S-1-0-0 is no account");
    let unknown = parse(&failure(
        13,
        "2026-11-20T10:00:01.000Z",
        "test",
        "198.51.100.7",
        "0xc0000064",
    ));
    assert_eq!(unknown.reason, "no_such_user");

    // Windows signing in to itself is not a sign-in.
    let system = security(
        4624,
        14,
        "2026-11-20T10:00:00.000Z",
        &[
            ("TargetUserSid", "S-1-5-18"),
            ("TargetUserName", "SYSTEM"),
            ("LogonType", "5"),
        ],
    );
    assert!(event_from_xml(&system, public).is_none());
    let dwm = security(
        4624,
        15,
        "2026-11-20T10:00:00.000Z",
        &[
            ("TargetUserSid", "S-1-5-90-0-1"),
            ("TargetUserName", "DWM-1"),
            ("LogonType", "2"),
        ],
    );
    assert!(event_from_xml(&dwm, public).is_none());
    let share = success(16, "2026-11-20T10:00:00.000Z", "jdoe", "3", "-");
    assert!(
        event_from_xml(&share, public).is_none(),
        "a network sign-in from this computer"
    );
    assert!(event_from_xml("<Event><System></System></Event>", public).is_none());
}

#[test]
fn failure_reasons_follow_the_status() {
    assert_eq!(failure_reason("0xC000006D", "0xC000006A"), "bad_password");
    assert_eq!(failure_reason("0xC000006D", "0x0"), "other");
    assert_eq!(failure_reason("0xC0000234", "0x0"), "locked");
    assert_eq!(failure_reason("0xc0000072", ""), "disabled");
    assert_eq!(failure_reason("0xC000006D", "0xC0000071"), "password_expired");
    assert_eq!(failure_reason("0xC000006D", "0xC0000070"), "not_allowed");
    assert_eq!(failure_reason("", ""), "other");
    assert_eq!(logon_name(10), "remote");
    assert_eq!(logon_name(7), "unlock");
    assert_eq!(logon_name(99), "other");
}

#[test]
fn account_and_group_changes_are_read() {
    let added = parse(&security(
        4732,
        20,
        "2026-11-19T12:00:00.000Z",
        &[
            ("MemberName", "-"),
            ("MemberSid", &format!("{MACHINE}-1003")),
            ("TargetUserName", "Administrators"),
            ("TargetDomainName", "Builtin"),
            ("TargetSid", "S-1-5-32-544"),
            ("SubjectUserName", "jdoe"),
            ("SubjectDomainName", "PC-VICTIM"),
        ],
    ));
    assert_eq!(added.kind, "member_added");
    assert_eq!(added.group, r"Builtin\Administrators");
    assert_eq!(added.group_sid, ADMINISTRATORS);
    assert_eq!(added.member, "", "a local member has no distinguished name");
    assert_eq!(added.member_sid, format!("{MACHINE}-1003"));
    assert_eq!(added.by, r"PC-VICTIM\jdoe");

    let created = parse(&security(
        4720,
        21,
        "2026-11-19T11:59:00.000Z",
        &[
            ("TargetUserName", "support"),
            ("TargetDomainName", "PC-VICTIM"),
            ("TargetSid", &format!("{MACHINE}-1003")),
            ("SubjectUserName", "jdoe"),
            ("SubjectDomainName", "PC-VICTIM"),
        ],
    ));
    assert_eq!(
        (created.kind.as_str(), created.account.as_str()),
        ("created", r"PC-VICTIM\support")
    );

    let lockout = parse(&security(
        4740,
        22,
        "2026-11-19T13:00:00.000Z",
        &[
            ("TargetUserName", "jdoe"),
            ("TargetDomainName", "DESKTOP-ABC123"),
            ("TargetSid", "x"),
        ],
    ));
    assert_eq!(
        (lockout.kind.as_str(), lockout.workstation.as_str()),
        ("lockout", "DESKTOP-ABC123")
    );

    let cleared = user_data(
        "Microsoft-Windows-Eventlog",
        "Security",
        1102,
        23,
        "2026-11-19T14:00:00.000Z",
        "<LogFileCleared xmlns='http://manifests.microsoft.com/win/2004/08/windows/eventlog'>\
         <SubjectUserSid>S-1-5-21-1-2-3-1001</SubjectUserSid><SubjectUserName>jdoe</SubjectUserName>\
         <SubjectDomainName>PC-VICTIM</SubjectDomainName></LogFileCleared>",
    );
    let cleared = parse(&cleared);
    assert_eq!(
        (cleared.kind.as_str(), cleared.by.as_str()),
        ("log_cleared", r"PC-VICTIM\jdoe")
    );
}

#[test]
fn remote_desktop_logs_are_read() {
    let auth = parse(&user_data(
        "Microsoft-Windows-TerminalServices-RemoteConnectionManager",
        RDP_AUTH_LOG,
        1149,
        30,
        "2026-11-18T20:00:00.000Z",
        "<EventXML xmlns='Event_NS'><Param1>jdoe</Param1><Param2>PC-VICTIM</Param2><Param3>203.0.113.9</Param3></EventXML>",
    ));
    assert_eq!(
        (
            auth.kind.as_str(),
            auth.account.as_str(),
            auth.address.as_str(),
            auth.public
        ),
        ("remote_auth", r"PC-VICTIM\jdoe", "203.0.113.9", true)
    );
    let session = |id: u32, record: u64, address: &str| {
        user_data(
            "Microsoft-Windows-TerminalServices-LocalSessionManager",
            RDP_SESSION_LOG,
            id,
            record,
            "2026-11-18T20:00:05.000Z",
            &format!(
                "<EventXML xmlns='Event_NS'><User>PC-VICTIM\\jdoe</User><SessionID>2</SessionID><Address>{address}</Address></EventXML>"
            ),
        )
    };
    assert_eq!(parse(&session(21, 31, "203.0.113.9")).kind, "remote_logon");
    assert_eq!(parse(&session(25, 32, "203.0.113.9")).kind, "remote_reconnect");
    assert_eq!(parse(&session(21, 33, "LOCAL")).kind, "session_logon");
    assert!(event_from_xml(&session(25, 34, "LOCAL"), public).is_none());
}

fn history() -> Vec<SigninEvent> {
    let mut xml = vec![
        success(1, "2026-11-20T08:00:00.000Z", "jdoe", "2", "-"),
        // The linked second sign-in of an administrator: the same sign-in.
        success(2, "2026-11-20T08:00:01.000Z", "jdoe", "2", "-"),
        success(3, "2026-11-20T21:00:00.000Z", "jdoe", "10", "203.0.113.50"),
        success(4, "2026-11-19T09:00:00.000Z", "jdoe", "3", "192.168.1.20"),
    ];
    for i in 0..12 {
        let user = ["admin", "administrator", "test", "user", "backup", "scanner"][i % 6];
        xml.push(failure(
            100 + i as u64,
            &format!("2026-11-19T03:{:02}:00.000Z", i),
            user,
            "198.51.100.7",
            "0xc0000064",
        ));
    }
    xml.push(failure(200, "2026-11-20T07:59:00.000Z", "jdoe", "-", "0xc000006a"));
    xml.push(user_data(
        "Microsoft-Windows-TerminalServices-RemoteConnectionManager",
        RDP_AUTH_LOG,
        1149,
        300,
        "2026-11-20T20:59:58.000Z",
        "<EventXML><Param1>jdoe</Param1><Param2>PC-VICTIM</Param2><Param3>203.0.113.50</Param3></EventXML>",
    ));
    xml.push(security(
        4732,
        400,
        "2026-11-19T12:00:00.000Z",
        &[
            ("MemberName", "-"),
            ("MemberSid", &format!("{MACHINE}-1003")),
            ("TargetUserName", "Administrators"),
            ("TargetDomainName", "Builtin"),
            ("TargetSid", "S-1-5-32-544"),
            ("SubjectUserName", "jdoe"),
            ("SubjectDomainName", "PC-VICTIM"),
        ],
    ));
    xml.push(user_data(
        "Microsoft-Windows-Eventlog",
        "Security",
        1102,
        401,
        "2026-11-19T14:00:00.000Z",
        "<LogFileCleared><SubjectUserName>jdoe</SubjectUserName><SubjectDomainName>PC-VICTIM</SubjectDomainName></LogFileCleared>",
    ));
    xml.iter().filter_map(|x| event_from_xml(x, public)).collect()
}

/// 2026-11-21 12:00 UTC.
fn now() -> i64 {
    crate::reliability::iso_utc_ms("2026-11-21T12:00:00.000Z").expect("time")
}

#[test]
fn the_history_is_counted_and_grouped() {
    let s = summarize(history(), 7, now(), true);
    assert_eq!(s.success, 3, "the linked twin is one sign-in");
    assert_eq!(s.failure, 13);
    assert_eq!(s.daily.len(), 7);
    assert_eq!(s.daily.iter().map(|d| d.failure).sum::<u32>(), 13);
    assert!(
        s.events.windows(2).all(|w| w[0].time_ms >= w[1].time_ms),
        "newest first"
    );

    let top = &s.sources[0];
    assert_eq!(
        (top.address.as_str(), top.count, top.account_count, top.public),
        ("198.51.100.7", 12, 6, true)
    );
    assert_eq!(top.accounts.len(), 5);
    assert_eq!(
        top.first,
        local_time(crate::reliability::iso_utc_ms("2026-11-19T03:00:00.000Z").expect("time"))
    );
    let here = s.sources.iter().find(|x| x.address.is_empty()).expect("this computer");
    assert_eq!(here.count, 1);
    assert_eq!(
        s.failed_accounts[0].count, 2,
        "admin, administrator, test... tried twice each"
    );
    assert!(s.failed_accounts.iter().any(|a| a.account == "jdoe" && a.sources == 1));

    // The Remote Desktop authentication and the sign-in two seconds later are one sign-in.
    assert_eq!(s.remote.len(), 2, "{:?}", s.remote);
    let rdp = s.remote.iter().find(|r| r.how == "remote_desktop").expect("rdp");
    assert_eq!(
        (rdp.address.as_str(), rdp.public, rdp.events.len()),
        ("203.0.113.50", true, 2)
    );
    assert_eq!(rdp.account, r"PC-VICTIM\jdoe");
    let lan = s.remote.iter().find(|r| r.how == "network").expect("network");
    assert!(!lan.public);
}

#[test]
fn without_the_security_log_the_session_logs_count() {
    let events = vec![
        parse(&user_data(
            "Microsoft-Windows-TerminalServices-LocalSessionManager",
            RDP_SESSION_LOG,
            21,
            1,
            "2026-11-20T08:00:00.000Z",
            "<EventXML><User>PC-VICTIM\\jdoe</User><SessionID>1</SessionID><Address>LOCAL</Address></EventXML>",
        )),
        parse(&success(2, "2026-11-20T09:00:00.000Z", "jdoe", "2", "-")),
    ];
    assert_eq!(summarize(events.clone(), 7, now(), false).success, 1);
    assert_eq!(summarize(events, 7, now(), true).success, 1);
}

fn snapshot() -> Snapshot {
    let account = |name: &str, rid: u32, enabled: bool, password_required: bool| LocalAccount {
        sid: format!("{MACHINE}-{rid}"),
        rid,
        name: name.into(),
        enabled,
        password_required,
        builtin: crate::accounts::builtin_role(rid).into(),
        ..LocalAccount::default()
    };
    Snapshot {
        machine_sid: MACHINE.into(),
        accounts: vec![
            account("Administrator", 500, true, true),
            account("Guest", 501, true, false),
            account("jdoe", 1001, true, true),
            account("old", 1002, false, false),
        ],
        administrators: Group {
            sid: ADMINISTRATORS.into(),
            members: vec![GroupMember {
                sid: format!("{MACHINE}-1009"),
                kind: "deleted".into(),
                local: true,
                ..GroupMember::default()
            }],
            ..Group::default()
        },
        remote_desktop_users: Group {
            sid: REMOTE_DESKTOP_USERS.into(),
            ..Group::default()
        },
        ..Snapshot::default()
    }
}

#[test]
fn warnings_name_what_deserves_a_look() {
    let s = summarize(history(), 7, now(), true);
    let list = warnings(&snapshot(), &s);
    let codes: Vec<&str> = list.iter().map(|w| w.code.as_str()).collect();
    for code in [
        "no_password_required",
        "guest_enabled",
        "builtin_admin_enabled",
        "unknown_admin",
        "guessing_address",
        "guessing_names",
        "internet_signin",
        "log_cleared",
        "admin_added",
    ] {
        assert!(codes.contains(&code), "{code} in {codes:?}");
    }
    assert!(!codes.contains(&"lockouts") && !codes.contains(&"account_created"));
    let rank = |w: &Warning| match w.severity.as_str() {
        "bad" => 0,
        "warn" => 1,
        _ => 2,
    };
    assert!(
        list.windows(2).all(|w| rank(&w[0]) <= rank(&w[1])),
        "most serious first"
    );

    let guess = list.iter().find(|w| w.code == "guessing_address").expect("guessing");
    assert_eq!(
        (guess.severity.as_str(), guess.subject.as_str(), guess.count),
        ("bad", "198.51.100.7", 12)
    );
    assert_eq!(guess.detail, "6");
    assert_eq!(guess.events.len(), 12);
    let internet = list.iter().find(|w| w.code == "internet_signin").expect("internet");
    assert_eq!(
        (internet.subject.as_str(), internet.detail.as_str()),
        ("203.0.113.50", r"PC-VICTIM\jdoe")
    );
    let blank = list.iter().find(|w| w.code == "no_password_required").expect("blank");
    assert_eq!(blank.subject, "Guest", "only enabled accounts");
    let added = list.iter().find(|w| w.code == "admin_added").expect("admin");
    assert_eq!(added.subject, format!("{MACHINE}-1003"));

    let quiet = summarize(Vec::new(), 7, now(), true);
    let calm = Snapshot {
        accounts: vec![LocalAccount {
            enabled: true,
            password_required: true,
            ..LocalAccount::default()
        }],
        ..Snapshot::default()
    };
    assert!(warnings(&calm, &quiet).is_empty());
}

#[test]
fn the_queries_are_valid() {
    // The Security log needs administrator rights, so the filters are checked against a log
    // every account can read: a filter Windows does not understand fails right away.
    let mut reader = LogReader::default();
    for (_, query, _) in queries(DAY_MS) {
        let result = reader.query("Application", &query, false);
        assert!(result.is_ok(), "{query}: {:?}", result.err());
    }
}

/// Reads this computer's logs (read-only) and prints counts only.
#[test]
#[ignore = "reads this computer's event logs; run by hand"]
fn live_read_prints_counts() {
    let started = std::time::Instant::now();
    let s = read(30, Duration::from_secs(60), |a| {
        !a.starts_with("192.168.") && !a.starts_with("10.")
    })
    .expect("read");
    println!(
        "events {} success {} failure {} sources {} remote {} security {} unread {} truncated {} in {:?}",
        s.events.len(),
        s.success,
        s.failure,
        s.sources.len(),
        s.remote.len(),
        s.security_readable,
        s.unread_logs.len(),
        s.truncated,
        started.elapsed()
    );
}
