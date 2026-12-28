//! Firewall rules and their recent changes.

use crate::lenient::{Get, as_int, int_of, list, lower, str_of, text};
use crate::model::{Flag, Item};
use serde_json::{Value, json};
use vigil_i18n::{tl, tr};

use super::events::{event, top, with_fields};
use super::{config, count_n, facts};

/// Any remote address: empty, "*" or "Any".
fn any_remote(addresses: &str) -> bool {
    let a = lower(addresses.trim());
    a.is_empty() || a == "*" || a == "any"
}

/// The firewall rules the Firewall rules page marks (`sysconfig.firewall_rules`). Rules of Windows'
/// own groups only appear here when flagged; Remote Desktop's group is left to the Remote Desktop
/// setting. A rule for a program that no longer exists is housekeeping: one low summary.
pub(super) fn firewall_rule_items(raw: &Value) -> Vec<Item> {
    let rules = raw.at("sysconfig").at("firewall_rules");
    let mut candidates = Vec::new();
    let mut missing = Vec::new();
    let mut writable = Vec::new();
    for rule in list(rules.at("flagged")) {
        let codes: Vec<String> = list(rule.at("flags")).iter().map(str_of).collect();
        let has = |code: &str| codes.iter().any(|c| c == code);
        let name = str_of(rule.at("name"));
        let program = text(rule.at("program"));
        if has("missing_program") {
            missing.push(json!({"name": name, "program": program}));
        }
        let public_any = list(rule.at("profiles")).iter().any(|p| str_of(p) == "public")
            && any_remote(&text(rule.at("remote_addresses")));
        let port = as_int(rule.at("port")).unwrap_or(0);
        let mut found: Vec<(String, String, i64, String)> = Vec::new();
        if has("open_public") {
            found.push((
                "firewall_open_public".into(),
                tr!("Firewall rule open to everyone on public networks: {0}", name),
                35,
                tr!("every program on this computer can be reached from any address on public networks (cafés, airports, hotels)"),
            ));
        }
        if has("remote_access") {
            found.push((
                "firewall_remote_access".into(),
                tr!("Firewall rule opens a remote-access port: {0} (port {1})", name, port),
                if public_any { 45 } else { 30 },
                if public_any {
                    tr!("lets any computer, also on public networks, reach port {0}, used to control a computer remotely", port)
                } else {
                    tr!("lets other computers reach port {0}, used to control a computer remotely", port)
                },
            ));
        }
        // Many programs install in the user's folders (and Windows' "allow this app" prompt adds
        // their rule): on its own, that is one summary, not a finding per rule.
        if has("writable_program") && found.is_empty() {
            writable.push(json!({"name": name, "program": program}));
            continue;
        }
        if has("writable_program") {
            found.push((
                "firewall_writable_program".into(),
                tr!("Firewall rule for a program in a folder anyone can change: {0}", name),
                30,
                tr!(
                    "any program could take the place of {0} and receive connections through this rule",
                    program
                ),
            ));
        }
        if found.is_empty() {
            continue;
        }
        found.sort_by_key(|f| std::cmp::Reverse(f.2));
        let (topic, title, score, text_main) = found.remove(0);
        let extra = found
            .into_iter()
            .map(|(code, _, weight, text)| Flag::new(code, weight, text))
            .collect();
        let detail = facts(vec![
            ("rule", json!(name)),
            ("group", rule.at("group").clone()),
            ("program", json!(program)),
            ("service", rule.at("service").clone()),
            ("direction", rule.at("direction").clone()),
            ("profiles", rule.at("profiles").clone()),
            ("protocol", rule.at("protocol").clone()),
            ("local_ports", rule.at("local_ports").clone()),
            ("remote_addresses", rule.at("remote_addresses").clone()),
            ("windows_group", rule.at("builtin").clone()),
        ]);
        candidates.push(config(&topic, title, score, text_main, Some(&detail), extra));
    }
    let mut items = top(candidates, 15);
    if !writable.is_empty() {
        items.push(config(
            "firewall_writable_program",
            tr!("Firewall rules for programs in folders anyone can change"),
            15,
            count_n(
                writable.len(),
                tl!("{0} rule lets in traffic for a program kept where any program could take its place"),
                tl!("{0} rules let in traffic for programs kept where any program could take their place"),
            ),
            Some(&facts(vec![(
                "rules",
                json!(writable.iter().take(30).collect::<Vec<_>>()),
            )])),
            vec![],
        ));
    }
    if !missing.is_empty() {
        items.push(config(
            "firewall_missing_programs",
            tr!("Firewall rules for programs that no longer exist"),
            5,
            count_n(
                // The inventory keeps a capped list; the count covers every rule.
                as_int(rules.at("missing")).map_or(missing.len(), |n| usize::try_from(n).unwrap_or(missing.len())),
                tl!("{0} rule lets in traffic for a program that was removed; a file put at that path would inherit it"),
                tl!("{0} rules let in traffic for programs that were removed; a file put at one of those paths would inherit it"),
            ),
            Some(&facts(vec![("rules", json!(missing.iter().take(30).collect::<Vec<_>>()))])),
            vec![],
        ));
    }
    items
}

/// Programs that change the firewall from a script or a command line.
const SCRIPTED_MODIFIERS: &[&str] = &["netsh.exe", "powershell.exe", "pwsh.exe", "wmiprvse.exe", "cmd.exe"];

/// Remote-access ports (Remote Desktop, SSH, Telnet, VNC, WinRM).
const REMOTE_PORTS: &[&str] = &["3389", "22", "23", "5900", "5985", "5986"];

/// Firewall changes from the Firewall log (`events.firewall_changes`). Windows changes its own
/// rules all the time (Store apps, features, the "allow this app" prompt), so a change made by a
/// Windows program for a Windows program or for no program is never reported. Rules added by
/// command line, rules opening remote-access ports to the network and rules for every program are
/// worth a look; any other rule added for a program outside Windows goes to one low summary.
pub(super) fn firewall_change_items(events: &Value, days: &str) -> Vec<Item> {
    let mut items = Vec::new();
    let mut added = Vec::new();
    let mut deleted = 0usize;
    for change in list(events.at("firewall_changes")) {
        let id = int_of(change.at("id"));
        let by = text(change.at("by_app"));
        let by_name = lower(crate::ntpath::basename(&by));
        let scripted = SCRIPTED_MODIFIERS.contains(&by_name.as_str());
        let windows_modifier = !scripted && (by.is_empty() || crate::rules::in_windows_dir(&by));
        let program = text(change.at("program"));
        let windows_program = program.is_empty() || crate::rules::in_windows_dir(&program);
        let rule = str_of(change.at("rule"));
        let when = str_of(change.at("time"));
        let detail = facts(vec![
            ("rule", json!(rule)),
            ("program", json!(program)),
            ("changed_by", json!(by)),
            ("time", json!(when)),
            ("local_ports", change.at("local_ports").clone()),
        ]);
        match id {
            2004 | 2097 => {
                if windows_modifier && windows_program {
                    continue;
                }
                // Direction 1 is inbound; action 2 is block (the firewall's own numbering).
                let inbound = str_of(change.at("direction")) == "1";
                let allows = str_of(change.at("action")) != "2";
                let ports = text(change.at("local_ports"));
                let remote_port = ports.split(',').map(str::trim).find(|p| REMOTE_PORTS.contains(p));
                let every_program = program.is_empty() && text(change.at("service")).is_empty();
                let mut flags = Vec::new();
                if inbound && allows {
                    if scripted {
                        flags.push(Flag::new(
                            "firewall_rule_scripted",
                            35,
                            tr!("an inbound rule was added from a command line ({0})", by_name),
                        ));
                    }
                    if let Some(port) = remote_port {
                        flags.push(Flag::new(
                            "firewall_rule_remote_port",
                            35,
                            tr!(
                                "the new rule lets other computers reach port {0}, used to control a computer remotely",
                                port
                            ),
                        ));
                    }
                    if every_program && !windows_modifier {
                        flags.push(Flag::new(
                            "firewall_rule_every_program",
                            30,
                            tr!("the new rule lets in traffic for every program"),
                        ));
                    }
                }
                if flags.is_empty() {
                    if !windows_program {
                        added.push(json!({"rule": rule, "program": program, "by": by, "time": when}));
                    }
                    continue;
                }
                items.push(event(
                    tr!("Firewall rule added: {0}", rule),
                    tr!("on {0}", when),
                    flags,
                    detail,
                ));
            }
            2006 | 2052 => {
                if !windows_modifier {
                    deleted += 1;
                }
            }
            2003 if scripted => items.push(event(
                tr!("Firewall settings changed from a command line"),
                tr!("on {0}", when),
                vec![Flag::new(
                    "firewall_settings_scripted",
                    25,
                    tr!("{0} changed a firewall profile setting", by_name),
                )],
                with_fields(
                    detail,
                    &json!({"setting": change.at("setting"), "value": change.at("value")}),
                ),
            )),
            _ => {}
        }
    }
    if !added.is_empty() || deleted > 0 {
        items.push(event(
            tr!("Firewall rules added for programs"),
            tr!("in the last {0} days", days),
            vec![Flag::new(
                "firewall_rules_added",
                5,
                count_n(
                    added.len(),
                    tl!("{0} rule was added for a program outside Windows"),
                    tl!("{0} rules were added for programs outside Windows"),
                ),
            )],
            facts(vec![
                ("rules", json!(added.iter().take(20).collect::<Vec<_>>())),
                ("deleted_by_programs", json!(deleted)),
            ]),
        ));
    }
    items
}
