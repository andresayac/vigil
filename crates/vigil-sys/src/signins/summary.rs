//! Days, sources, failures and what deserves a warning.

use crate::accounts::{ADMINISTRATORS, Snapshot};
use crate::reliability::local_time;
use std::collections::{BTreeMap, HashMap, HashSet};

use super::{
    AccountFailures, DAY_MS, Day, GUESSING_FAILURES, GUESSING_NAMES, MAX_EVENTS, RemoteSignin, SAME_SIGNIN_MS,
    SigninEvent, Signins, Source, Warning,
};

/// The account name without its domain, lower case (to group "PC\jdoe" with "jdoe").
fn bare_name(account: &str) -> String {
    account.rsplit('\\').next().unwrap_or(account).trim().to_lowercase()
}

/// The same successful sign-in recorded twice (an administrator gets two linked sign-ins).
fn drop_twins(events: Vec<SigninEvent>) -> Vec<SigninEvent> {
    let mut last: HashMap<(String, u32, String), i64> = HashMap::new();
    let mut out = Vec::with_capacity(events.len());
    for event in events {
        if event.kind == "success" {
            let key = (bare_name(&event.account), event.logon_type, event.address.clone());
            if let Some(&seen) = last.get(&key)
                && (seen - event.time_ms).abs() <= 5000
            {
                continue;
            }
            last.insert(key, event.time_ms);
        }
        out.push(event);
    }
    out
}

/// The local dates of the window, oldest first.
fn window_days(days: u32, now_ms: i64) -> Vec<String> {
    let mut out: Vec<String> = (0..i64::from(days))
        .rev()
        .map(|i| local_time(now_ms - i * DAY_MS).get(..10).unwrap_or("").to_string())
        .filter(|d| !d.is_empty())
        .collect();
    out.dedup();
    out
}

/// Remote sign-ins: Remote Desktop and network sign-ins from another computer, the events of one
/// sign-in merged.
fn remote_signins(events: &[SigninEvent]) -> Vec<RemoteSignin> {
    let mut out: Vec<RemoteSignin> = Vec::new();
    let mut ordered: Vec<&SigninEvent> = events
        .iter()
        .filter(|e| {
            !e.address.is_empty()
                && (matches!(e.kind.as_str(), "remote_auth" | "remote_logon" | "remote_reconnect")
                    || (e.kind == "success" && matches!(e.logon.as_str(), "remote" | "network" | "cached")))
        })
        .collect();
    ordered.sort_by_key(|e| e.time_ms);
    for event in ordered {
        let how = if event.logon == "network" {
            "network"
        } else {
            "remote_desktop"
        };
        let name = bare_name(&event.account);
        if let Some(found) = out.iter_mut().rev().find(|r| {
            r.address == event.address
                && r.how == how
                && (bare_name(&r.account) == name || r.account.is_empty() || name.is_empty())
                && (event.time_ms - r.time_ms).abs() <= SAME_SIGNIN_MS
        }) {
            found.events.push(event.id.clone());
            if found.account.is_empty() || event.kind == "success" {
                found.account = event.account.clone();
            }
            continue;
        }
        out.push(RemoteSignin {
            time: event.time.clone(),
            time_ms: event.time_ms,
            account: event.account.clone(),
            address: event.address.clone(),
            public: event.public,
            how: how.into(),
            events: vec![event.id.clone()],
        });
    }
    out.reverse();
    out
}

/// Counts and groups the events of the last `days` days (`events` in any order).
pub fn summarize(events: Vec<SigninEvent>, days: u32, now_ms: i64, security_readable: bool) -> Signins {
    let mut events = events;
    events.sort_by(|a, b| b.time_ms.cmp(&a.time_ms).then_with(|| b.id.cmp(&a.id)));
    let events = drop_twins(events);
    // Without the Security log, the Remote Desktop logs are the only record of sign-ins.
    let counts_as_success = |e: &SigninEvent| {
        if security_readable {
            e.kind == "success"
        } else {
            matches!(e.kind.as_str(), "session_logon" | "remote_logon" | "remote_reconnect")
        }
    };
    let mut by_day: BTreeMap<String, Day> = window_days(days, now_ms)
        .into_iter()
        .map(|date| (date.clone(), Day { date, ..Day::default() }))
        .collect();
    let (mut success, mut failure) = (0u32, 0u32);
    for event in &events {
        let date = event.time.get(..10).unwrap_or("").to_string();
        let ok = counts_as_success(event);
        let failed = event.kind == "failure";
        success += u32::from(ok);
        failure += u32::from(failed);
        if let Some(day) = by_day.get_mut(&date) {
            day.success += u32::from(ok);
            day.failure += u32::from(failed);
        }
    }

    // Failures per source address (newest first, so `last` is the first seen).
    let mut sources: Vec<Source> = Vec::new();
    let mut tried: HashMap<String, HashMap<String, u32>> = HashMap::new();
    let mut per_account: Vec<AccountFailures> = Vec::new();
    let mut account_sources: HashMap<String, HashSet<String>> = HashMap::new();
    for event in events.iter().filter(|e| e.kind == "failure") {
        let source = match sources.iter_mut().find(|s| s.address == event.address) {
            Some(found) => found,
            None => {
                sources.push(Source {
                    address: event.address.clone(),
                    public: event.public,
                    last: event.time.clone(),
                    ..Source::default()
                });
                sources.last_mut().expect("just pushed")
            }
        };
        source.count += 1;
        source.first = event.time.clone();
        let name = bare_name(&event.account);
        *tried
            .entry(event.address.clone())
            .or_default()
            .entry(name.clone())
            .or_default() += 1;
        match per_account.iter_mut().find(|a| bare_name(&a.account) == name) {
            Some(found) => found.count += 1,
            None => per_account.push(AccountFailures {
                account: if event.account.is_empty() {
                    name.clone()
                } else {
                    event.account.clone()
                },
                count: 1,
                last: event.time.clone(),
                ..AccountFailures::default()
            }),
        }
        account_sources.entry(name).or_default().insert(event.address.clone());
    }
    for source in &mut sources {
        let names = tried.remove(&source.address).unwrap_or_default();
        source.account_count = names.len() as u32;
        let mut names: Vec<(String, u32)> = names.into_iter().collect();
        names.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        source.accounts = names.into_iter().take(5).map(|(n, _)| n).collect();
    }
    sources.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.address.cmp(&b.address)));
    for account in &mut per_account {
        account.sources = account_sources
            .get(&bare_name(&account.account))
            .map_or(0, |s| s.len() as u32);
    }
    per_account.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.account.cmp(&b.account)));

    let remote = remote_signins(&events);
    let mut kept = events;
    kept.truncate(MAX_EVENTS);
    Signins {
        days,
        read_ms: now_ms,
        events: kept,
        daily: by_day.into_values().collect(),
        success,
        failure,
        sources,
        failed_accounts: per_account,
        remote,
        security_readable,
        unread_logs: Vec::new(),
        truncated: false,
    }
}

fn warning(code: &str, severity: &str, subject: &str, detail: &str, count: u32, events: Vec<String>) -> Warning {
    Warning {
        code: code.into(),
        severity: severity.into(),
        subject: subject.into(),
        detail: detail.into(),
        count,
        events: events.into_iter().take(500).collect(),
    }
}

/// What deserves a look in the accounts and the sign-in history, most serious first.
pub fn warnings(snapshot: &Snapshot, signins: &Signins) -> Vec<Warning> {
    let mut out = Vec::new();
    let ids = |pred: &dyn Fn(&SigninEvent) -> bool| -> Vec<String> {
        signins
            .events
            .iter()
            .filter(|e| pred(e))
            .map(|e| e.id.clone())
            .collect()
    };

    // The accounts as they are now.
    for account in snapshot.accounts.iter().filter(|a| a.enabled) {
        if !account.password_required {
            out.push(warning("no_password_required", "bad", &account.name, "", 1, Vec::new()));
        }
        match account.builtin.as_str() {
            "guest" => out.push(warning("guest_enabled", "warn", &account.name, "", 1, Vec::new())),
            "administrator" => out.push(warning(
                "builtin_admin_enabled",
                "info",
                &account.name,
                "",
                1,
                Vec::new(),
            )),
            _ => {}
        }
    }
    let unknown: Vec<&str> = snapshot
        .administrators
        .members
        .iter()
        .filter(|m| m.local && matches!(m.kind.as_str(), "deleted" | "unknown"))
        .map(|m| m.sid.as_str())
        .collect();
    if !unknown.is_empty() {
        out.push(warning(
            "unknown_admin",
            "info",
            unknown[0],
            "",
            unknown.len() as u32,
            Vec::new(),
        ));
    }

    // The history.
    for source in &signins.sources {
        if source.count >= GUESSING_FAILURES {
            let severity = if source.public { "bad" } else { "warn" };
            let address = source.address.clone();
            out.push(warning(
                "guessing_address",
                severity,
                &source.address,
                &source.account_count.to_string(),
                source.count,
                ids(&|e| e.kind == "failure" && e.address == address),
            ));
        }
    }
    let names: HashSet<String> = signins
        .events
        .iter()
        .filter(|e| e.kind == "failure")
        .map(|e| bare_name(&e.account))
        .filter(|n| !n.is_empty())
        .collect();
    if names.len() >= GUESSING_NAMES && signins.failure >= GUESSING_FAILURES {
        out.push(warning(
            "guessing_names",
            "warn",
            "",
            &names.len().to_string(),
            signins.failure,
            ids(&|e| e.kind == "failure"),
        ));
    }
    let mut public_seen: Vec<&str> = Vec::new();
    for remote in signins.remote.iter().filter(|r| r.public) {
        if public_seen.contains(&remote.address.as_str()) {
            continue;
        }
        public_seen.push(&remote.address);
        let from: Vec<&RemoteSignin> = signins.remote.iter().filter(|r| r.address == remote.address).collect();
        out.push(warning(
            "internet_signin",
            "bad",
            &remote.address,
            &remote.account,
            from.len() as u32,
            from.iter().flat_map(|r| r.events.clone()).collect(),
        ));
    }
    let cleared = ids(&|e| e.kind == "log_cleared");
    if let Some(first) = signins.events.iter().find(|e| e.kind == "log_cleared") {
        out.push(warning(
            "log_cleared",
            "bad",
            &first.by,
            "",
            cleared.len() as u32,
            cleared,
        ));
    }
    for event in signins
        .events
        .iter()
        .filter(|e| e.kind == "member_added" && e.group_sid.eq_ignore_ascii_case(ADMINISTRATORS))
    {
        let subject = if event.member.is_empty() {
            &event.member_sid
        } else {
            &event.member
        };
        out.push(warning(
            "admin_added",
            "warn",
            subject,
            &event.by,
            1,
            vec![event.id.clone()],
        ));
    }
    for event in signins.events.iter().filter(|e| e.kind == "created") {
        out.push(warning(
            "account_created",
            "info",
            &event.account,
            &event.by,
            1,
            vec![event.id.clone()],
        ));
    }
    let lockouts = ids(&|e| e.kind == "lockout");
    if let Some(first) = signins.events.iter().find(|e| e.kind == "lockout") {
        out.push(warning(
            "lockouts",
            "warn",
            &first.account,
            "",
            lockouts.len() as u32,
            lockouts,
        ));
    }
    let rank = |s: &str| match s {
        "bad" => 0,
        "warn" => 1,
        _ => 2,
    };
    out.sort_by_key(|w| rank(&w.severity));
    out
}
