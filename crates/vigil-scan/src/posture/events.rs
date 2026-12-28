//! What the Windows logs and Microsoft Defender recorded.

use crate::cmdline::parse_command;
use crate::ip;
use crate::lenient::{Get, as_integral, as_number, int_of, is_false, list, lower, max_of, obj, str_of, text, truthy};
use crate::model::{Flag, Item};
use crate::privacy::{clip, scrub_secrets};
use crate::rules::{label_flags, location_flags, scan_command, scan_text};
use serde_json::{Map, Value, json};
use std::collections::BTreeSet;
use vigil_i18n::{tl, tr};

use super::firewall::firewall_change_items;
use super::{count, count_n, facts, finish, sorted_strings};

pub(super) fn event(title: String, subtitle: String, flags: Vec<Flag>, facts: Map<String, Value>) -> Item {
    let mut item = Item::new("event", title, subtitle);
    item.facts = facts;
    finish(item, flags)
}

pub(super) fn with_fields(mut base: Map<String, Value>, extra: &Value) -> Map<String, Value> {
    for (k, v) in obj(extra) {
        base.insert(k.clone(), v.clone());
    }
    base
}

pub(super) fn weight_sum(flags: &[Flag]) -> i64 {
    flags.iter().map(|f| f.weight).sum()
}

/// Stable sort by descending score, then the first `n`.
pub(super) fn top(mut items: Vec<Item>, n: usize) -> Vec<Item> {
    items.sort_by_key(|i| -i.score);
    items.truncate(n);
    items
}

pub(crate) fn event_items(raw: &Value) -> Vec<Item> {
    let events = raw.at("events");
    let days = {
        let d = events.at("days");
        if truthy(d) {
            d.clone()
        } else if truthy(raw.at("meta").at("days")) {
            raw.at("meta").at("days").clone()
        } else {
            json!(30)
        }
    };
    let days = str_of(&days);
    // The event stores the display name of the service, so it is compared against both names.
    let mut current_services: BTreeSet<String> = BTreeSet::new();
    for entry in list(raw.at("services")).iter().chain(list(raw.at("drivers"))) {
        current_services.insert(lower(&text(entry.at("name"))));
        current_services.insert(lower(&text(entry.at("display"))));
    }
    let mut items = Vec::new();

    // Recently installed services (the event remains even when the service has since been deleted).
    let mut installs: Vec<(String, &Value, i64, Vec<String>)> = Vec::new();
    for ev in list(events.at("service_installs")) {
        let key = lower(&text(ev.at("service")));
        let position = match installs.iter().position(|(k, ..)| *k == key) {
            Some(p) => p,
            None => {
                installs.push((key, ev, 0, Vec::new()));
                installs.len() - 1
            }
        };
        let entry = &mut installs[position];
        entry.2 += 1;
        let image = text(ev.at("image"));
        if !image.is_empty() && !entry.3.contains(&image) {
            entry.3.push(image);
        }
    }
    let mut candidates = Vec::new();
    for (name_l, ev, n, images) in installs {
        let joined = images.join("\n");
        let service = text(ev.at("service"));
        let mut flags = scan_text(&joined);
        flags.extend(label_flags(&[&service, &joined]));
        for image in images.iter().take(3) {
            flags.extend(location_flags(parse_command(image, None).target().unwrap_or("")));
        }
        let gone = !current_services.contains(&name_l);
        if gone {
            flags.push(Flag::new(
                "ephemeral_service",
                10,
                tr!("service that was installed and no longer exists"),
            ));
        } else if !flags.iter().any(|f| f.weight != 0) {
            continue; // still installed and no signals: it is already evaluated as an executable
        }
        candidates.push(event(
            tr!("Service installed: {0}", str_of(ev.at("service"))),
            tr!(
                "installed {0} in the last {1} days",
                count_n(usize::try_from(n).unwrap_or(0), tl!("{0} time"), tl!("{0} times")),
                days
            ),
            flags,
            facts(vec![
                ("category", json!("service_installed")),
                (
                    "commands",
                    json!(
                        images
                            .iter()
                            .take(3)
                            .map(|i| clip(&scrub_secrets(i), 500))
                            .collect::<Vec<_>>()
                    ),
                ),
                ("account", ev.at("account").clone()),
                ("last_seen", ev.at("time").clone()),
                ("times", json!(n)),
                ("still_installed", json!(!gone)),
            ]),
        ));
    }
    items.extend(top(candidates, 15));

    let cleared = list(events.at("log_cleared"));
    if !cleared.is_empty() {
        let logs = sorted_strings(cleared.iter().map(|e| e.at("log")));
        items.push(event(
            tr!("Event logs cleared"),
            tr!(
                "cleared {0}: {1}",
                count_n(cleared.len(), tl!("{0} time"), tl!("{0} times")),
                logs.join(", ")
            ),
            vec![Flag::new(
                "event_log_cleared",
                50,
                tr!("event logs were cleared (possibly to hide activity)"),
            )],
            facts(vec![
                ("category", json!("event_log_cleared")),
                ("logs", json!(logs)),
                ("last_seen", cleared[0].at("time").clone()),
                ("times", json!(cleared.len())),
            ]),
        ));
    }

    items.extend(defender_items(raw, events, &days));

    // PowerShell: command-line history.
    let mut candidates = Vec::new();
    for entry in list(events.at("ps_commands")) {
        let command = text(entry.at("cmd"));
        let parsed = parse_command(&command, None);
        let mut flags = scan_command(&[Some(&command), parsed.inline.as_deref(), parsed.decoded.as_deref()]);
        if parsed.hidden {
            flags.push(Flag::new("hidden_window", 15, tr!("ran with a hidden window")));
        }
        let decoded = parsed.decoded.as_deref().filter(|d| !d.is_empty());
        if decoded.is_some() {
            flags.push(Flag::new("encoded_powershell", 20, tr!("command encoded in Base64")));
        }
        if weight_sum(&flags) < 30 {
            continue;
        }
        let mut f = facts(vec![
            ("category", json!("powershell_history")),
            ("command", json!(clip(&scrub_secrets(&command), 700))),
            ("last_seen", entry.at("last").clone()),
            ("times", entry.at("n").clone()),
        ]);
        if let Some(decoded) = decoded {
            f.insert("decoded".into(), json!(clip(&scrub_secrets(decoded), 900)));
        }
        candidates.push(event(
            tr!("PowerShell with risk indicators"),
            format!(
                "run {}; last: {}",
                count(entry.at("n"), tl!("{0} time"), tl!("{0} times")),
                str_of(entry.at("last"))
            ),
            flags,
            f,
        ));
    }
    items.extend(top(candidates, 15));

    let mut candidates = Vec::new();
    for block in list(events.at("ps_scriptblocks")) {
        let text_value = text(block.at("text"));
        let flags = scan_text(&text_value);
        if weight_sum(&flags) < 40 {
            continue;
        }
        let file = if truthy(block.at("path")) {
            block.at("path").clone()
        } else {
            json!("(inline)")
        };
        candidates.push(event(
            tr!("PowerShell script flagged as suspicious"),
            tr!("logged by Windows on {0}", str_of(block.at("time"))),
            flags,
            facts(vec![
                ("category", json!("powershell_script")),
                ("file", file),
                ("snippet", json!(clip(&scrub_secrets(&text_value), 900))),
                ("last_seen", block.at("time").clone()),
            ]),
        ));
    }
    items.extend(top(candidates, 10));

    let rdp = list(events.at("rdp_sessions"));
    if !rdp.is_empty() {
        let public = rdp.iter().any(|s| ip::is_public(&text(s.at("address"))));
        let mut flags = vec![Flag::new(
            "remote_session",
            25,
            tr!("there were Remote Desktop sessions to this computer"),
        )];
        if public {
            flags.push(Flag::new(
                "remote_session_internet",
                30,
                tr!("Remote Desktop sessions from Internet addresses"),
            ));
        }
        items.push(event(
            tr!("Remote Desktop sessions received"),
            count_n(rdp.len(), tl!("{0} distinct source"), tl!("{0} distinct sources")),
            flags,
            facts(vec![
                ("category", json!("remote_desktop")),
                ("sessions", json!(rdp.iter().take(20).collect::<Vec<_>>())),
            ]),
        ));
    }

    for group in list(events.at("failed_logons")) {
        let n = int_of(group.at("n"));
        if n < 10 {
            continue;
        }
        let mut flags = vec![Flag::new(
            "failed_logons",
            if n >= 100 { 45 } else { 30 },
            tr!("{0} failed logon attempts from the same source", n),
        )];
        if ip::is_public(&text(group.at("ip"))) {
            flags.push(Flag::new(
                "internet_attack",
                15,
                tr!("the attempts come from an Internet address"),
            ));
        }
        let source = {
            let s = text(group.at("ip"));
            if s.is_empty() { tr!("a local source") } else { s }
        };
        items.push(event(
            tr!("Failed logon attempts"),
            tr!("{0} attempts from {1}", n, source),
            flags,
            with_fields(facts(vec![("category", json!("failed_logons"))]), group),
        ));
    }

    let remote: Vec<&Value> = list(events.at("remote_logons"))
        .iter()
        .filter(|g| str_of(g.at("logon_type")) == "10" || ip::is_public(&text(g.at("ip"))))
        .collect();
    if !remote.is_empty() {
        let mut flags = vec![Flag::new(
            "remote_logon",
            30,
            tr!("successful logons from another computer"),
        )];
        if remote.iter().any(|g| ip::is_public(&text(g.at("ip")))) {
            flags.push(Flag::new(
                "remote_logon_internet",
                25,
                tr!("successful logons from Internet addresses"),
            ));
        }
        items.push(event(
            tr!("Successful remote logons"),
            count_n(remote.len(), tl!("{0} source"), tl!("{0} sources")),
            flags,
            facts(vec![
                ("category", json!("remote_logon")),
                ("logons", json!(remote.iter().take(20).collect::<Vec<_>>())),
            ]),
        ));
    }

    for ev in list(events.at("accounts_created")) {
        items.push(event(
            tr!("User account created: {0}", str_of(ev.at("user"))),
            tr!("on {0}", str_of(ev.at("time"))),
            vec![Flag::new(
                "account_created",
                50,
                tr!("a local user account was created"),
            )],
            with_fields(facts(vec![("category", json!("account_created"))]), ev),
        ));
    }
    for ev in list(events.at("admin_added")) {
        items.push(event(
            tr!("Account added to the Administrators group"),
            tr!("on {0}", str_of(ev.at("time"))),
            vec![Flag::new(
                "admin_added",
                50,
                tr!("administrator privileges were granted to an account"),
            )],
            with_fields(facts(vec![("category", json!("admin_added"))]), ev),
        ));
    }

    for ev in list(events.at("tasks_created")) {
        let content = text(ev.at("content"));
        let flags = scan_text(&content);
        if weight_sum(&flags) >= 30 {
            items.push(event(
                tr!("Scheduled task created: {0}", str_of(ev.at("task"))),
                tr!("on {0}", str_of(ev.at("time"))),
                flags,
                facts(vec![
                    ("category", json!("task_created")),
                    ("task", ev.at("task").clone()),
                    ("created_by", ev.at("by").clone()),
                    ("content", json!(clip(&scrub_secrets(&content), 900))),
                ]),
            ));
        }
    }

    items.extend(firewall_change_items(events, &days));

    let consumers: Vec<&Value> = list(events.at("wmi_consumers"))
        .iter()
        .filter(|e| {
            let joined = format!(
                "{}{}{}",
                str_of(e.at("filter")),
                str_of(e.at("consumer")),
                str_of(e.at("cause"))
            );
            !lower(&joined).contains("scm event log")
        })
        .collect();
    if !consumers.is_empty() {
        items.push(event(
            tr!("Permanent WMI subscription registered"),
            count_n(consumers.len(), tl!("{0} event"), tl!("{0} events")),
            vec![Flag::new(
                "wmi_registered",
                40,
                tr!("a permanent WMI consumer was registered (persistence mechanism)"),
            )],
            facts(vec![
                ("category", json!("wmi")),
                (
                    "detail",
                    json!(
                        consumers
                            .iter()
                            .take(5)
                            .map(|c| clip(&str_of(c.at("cause")), 500))
                            .collect::<Vec<_>>()
                    ),
                ),
            ]),
        ));
    }

    let changes = list(events.at("task_changes"));
    if !changes.is_empty() {
        let names = sorted_strings(changes.iter().map(|c| c.at("task")));
        items.push(event(
            tr!("Scheduled tasks registered or deleted"),
            tr!(
                "{0} in {1} days",
                count_n(names.len(), tl!("{0} task"), tl!("{0} tasks")),
                days
            ),
            vec![Flag::new(
                "tasks_modified",
                10,
                tr!("scheduled tasks were registered or deleted recently"),
            )],
            facts(vec![
                ("category", json!("tasks_modified")),
                ("tasks", json!(names.iter().take(25).collect::<Vec<_>>())),
            ]),
        ));
    }
    items
}

fn severity_label(value: &Value) -> Option<&'static str> {
    match as_integral(value) {
        Some(1) => Some("low"),
        Some(2) => Some("moderate"),
        Some(4) => Some("high"),
        Some(5) => Some("severe"),
        _ => None,
    }
}

#[derive(Default)]
struct Threat {
    n: i64,
    paths: Vec<Value>,
    processes: BTreeSet<String>,
    actions: BTreeSet<String>,
    last: Value,
    active: bool,
    executed: bool,
    severity: Value,
    failed: bool,
    category: Value,
}

fn event_id_in(value: &Value, ids: &[i64]) -> bool {
    as_number(value).is_some_and(|n| ids.iter().any(|&id| n == id as f64))
}

/// Antivirus detections, grouped by threat.
fn defender_items(raw: &Value, events: &Value, days: &str) -> Vec<Item> {
    let mut threats: Vec<(String, Threat)> = Vec::new();
    fn entry_for(threats: &mut Vec<(String, Threat)>, name: String) -> &mut Threat {
        let position = match threats.iter().position(|(n, _)| *n == name) {
            Some(p) => p,
            None => {
                threats.push((name, Threat::default()));
                threats.len() - 1
            }
        };
        &mut threats[position].1
    }

    for det in list(raw.at("system").at("defender_detections")) {
        let name = {
            let n = text(det.at("name"));
            if n.is_empty() {
                tr!("threat {0}", str_of(det.at("threat_id")))
            } else {
                n
            }
        };
        let entry = entry_for(&mut threats, name);
        entry.n += 1;
        entry.last = max_of(&entry.last, det.at("time"));
        entry.active |= truthy(det.at("active"));
        entry.executed |= truthy(det.at("executed"));
        entry.failed |= is_false(det.at("action_success"));
        if let Some(label) = severity_label(det.at("severity")) {
            entry.severity = json!(label);
        }
        if truthy(det.at("process")) {
            entry.processes.insert(str_of(det.at("process")));
        }
        for resource in list(det.at("resources")) {
            if !entry.paths.contains(resource) {
                entry.paths.push(resource.clone());
            }
        }
    }

    for ev in list(events.at("defender_detections")) {
        let name = ev.at("threat");
        if !truthy(name) {
            continue;
        }
        let entry = entry_for(&mut threats, str_of(name));
        if event_id_in(ev.at("id"), &[1006, 1116, 1015]) && entry.paths.is_empty() {
            entry.n += 1;
        }
        entry.last = max_of(&entry.last, ev.at("time"));
        if !truthy(&entry.severity) {
            entry.severity = ev.at("severity").clone();
        }
        if !truthy(&entry.category) {
            entry.category = ev.at("category").clone();
        }
        if truthy(ev.at("action")) {
            entry.actions.insert(str_of(ev.at("action")));
        }
        if event_id_in(ev.at("id"), &[1008, 1118, 1119]) {
            entry.failed = true;
        }
        if truthy(ev.at("process")) {
            entry.processes.insert(str_of(ev.at("process")));
        }
        let path = ev.at("path");
        if truthy(path) && !entry.paths.contains(path) && entry.paths.len() < 12 {
            entry.paths.push(path.clone());
        }
    }

    let mut items = Vec::new();
    for (name, entry) in threats {
        let mut flags = vec![Flag::new(
            "antivirus_detection",
            30,
            tr!("Microsoft Defender detected a threat"),
        )];
        if entry.active {
            flags.push(Flag::new(
                "active_threat",
                40,
                tr!("Defender still considers it active"),
            ));
        }
        if entry.executed {
            flags.push(Flag::new("threat_executed", 15, tr!("the threat managed to run")));
        }
        if entry.failed {
            flags.push(Flag::new("cleanup_failed", 20, tr!("a cleanup action failed")));
        }
        let times = entry.n.max(1);
        items.push(event(
            tr!("Defender detection: {0}", name),
            format!(
                "{}; last: {}",
                count(&json!(times), tl!("{0} detection"), tl!("{0} detections")),
                str_of(&entry.last)
            ),
            flags,
            facts(vec![
                ("category", json!("antivirus_detection")),
                ("threat", json!(name)),
                ("severity", entry.severity.clone()),
                ("type", entry.category.clone()),
                ("times", json!(times)),
                ("last_seen", entry.last.clone()),
                ("actions", json!(entry.actions.iter().collect::<Vec<_>>())),
                ("processes", json!(entry.processes.iter().take(5).collect::<Vec<_>>())),
                (
                    "files",
                    json!(
                        entry
                            .paths
                            .iter()
                            .take(6)
                            .map(|p| clip(&scrub_secrets(&text(p)), 300))
                            .collect::<Vec<_>>()
                    ),
                ),
                ("total_files", json!(entry.paths.len())),
            ]),
        ));
    }

    let disabled = list(events.at("defender_disabled"));
    if !disabled.is_empty() {
        items.push(event(
            tr!("Defender protection was turned off"),
            tr!(
                "{0} in {1} days",
                count_n(disabled.len(), tl!("{0} time"), tl!("{0} times")),
                days
            ),
            vec![Flag::new(
                "antivirus_disabled",
                45,
                tr!("real-time protection or scanning was turned off"),
            )],
            facts(vec![
                ("category", json!("antivirus_disabled")),
                ("last_seen", disabled[0].at("time").clone()),
                ("times", json!(disabled.len())),
            ]),
        ));
    }

    let config_changes = list(events.at("defender_config"));
    let is_exclusion =
        |c: &Value| lower(&format!("{}{}", str_of(c.at("new")), str_of(c.at("old")))).contains("exclusions\\");
    let change = |c: &&Value| json!({"when": c.at("time"), "before": c.at("old"), "after": c.at("new")});
    let exclusions: Vec<&Value> = config_changes.iter().filter(|c| is_exclusion(c)).collect();
    if !exclusions.is_empty() {
        items.push(event(
            tr!("Changes to Defender exclusions"),
            tr!(
                "{0} in {1} days",
                count_n(exclusions.len(), tl!("{0} change"), tl!("{0} changes")),
                days
            ),
            vec![Flag::new(
                "exclusion_changed",
                40,
                tr!("antivirus exclusions were added or removed"),
            )],
            facts(vec![
                ("category", json!("exclusions")),
                (
                    "changes",
                    json!(exclusions.iter().take(15).map(change).collect::<Vec<_>>()),
                ),
            ]),
        ));
    }
    let other: Vec<&Value> = config_changes.iter().filter(|c| !is_exclusion(c)).collect();
    if !other.is_empty() {
        items.push(event(
            tr!("Changes to Defender protection settings"),
            count_n(other.len(), tl!("{0} change"), tl!("{0} changes")),
            vec![Flag::new(
                "antivirus_settings",
                15,
                tr!("an antivirus protection setting changed"),
            )],
            facts(vec![
                ("category", json!("antivirus_settings")),
                ("changes", json!(other.iter().take(10).map(change).collect::<Vec<_>>())),
            ]),
        ));
    }
    items
}
