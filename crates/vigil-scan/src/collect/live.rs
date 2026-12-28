//! Processes, services, drivers, scheduled tasks, installed programs and the network, read with the readers of
//! `vigil-sys` that the pages also use. The words (`Running`, `Auto`, `Logon`…) are the ones saved
//! reports already have.

use std::collections::HashSet;

use chrono::{DateTime, Local};
use serde_json::{Value, json};
use vigil_i18n::tr;
use vigil_sys::net::Endpoint;
use vigil_sys::tasks::{ScheduledTask, TaskAction};
use vigil_sys::{net, netcfg, process, programs, services, tasks};

use crate::lenient::round_to;

/// `null` instead of an empty text: what was not read is not an empty value.
fn known(text: &str) -> Value {
    if text.is_empty() { Value::Null } else { json!(text) }
}

/// "start_pending" -> "Start Pending", "running" -> "Running".
fn capitalized(words: &str) -> String {
    let word = |w: &str| {
        let mut chars = w.chars();
        chars
            .next()
            .map(|c| c.to_uppercase().chain(chars).collect::<String>())
            .unwrap_or_default()
    };
    words.split('_').map(word).collect::<Vec<_>>().join(" ")
}

/// The programs of the Installed apps list, without repeats.
pub(super) fn collect_programs() -> Vec<Value> {
    let mut seen = HashSet::new();
    programs::list()
        .iter()
        .filter(|p| seen.insert((p.name.to_lowercase(), p.version.clone())))
        .map(|p| {
            let scope = match p.scope.as_str() {
                "machine32" => "machine (32-bit)",
                other => other,
            };
            json!({
                "name": p.name,
                "publisher": p.publisher,
                "version": p.version,
                // Only the day its installer wrote down.
                "installed": if p.installed_estimated { Value::Null } else { known(&p.installed) },
                "location": p.location,
                "uninstall": p.uninstall,
                "scope": scope,
                "key": p.id,
            })
        })
        .collect()
}

/// Every running process.
pub(super) fn collect_processes() -> Result<Value, String> {
    let rows = process::ProcessSampler::new()
        .and_then(|mut sampler| sampler.snapshot())
        .map_err(|e| e.to_string())?;
    let started = |ms: i64| {
        DateTime::from_timestamp_millis(ms)
            .filter(|_| ms > 0)
            .map(|t| t.with_timezone(&Local).format("%Y-%m-%dT%H:%M:%S").to_string())
    };
    let processes: Vec<Value> = rows
        .iter()
        .map(|p| {
            json!({
                "pid": p.pid,
                "ppid": p.ppid,
                "name": p.name,
                "path": known(&p.exe),
                "cmd": known(&p.cmdline),
                "started": started(p.created_ms),
                "session": p.session,
                "mem_mb": round_to(p.working_set as f64 / 1_048_576.0, 1),
            })
        })
        .collect();
    Ok(json!({ "processes": processes }))
}

fn start_word(start: &str) -> &'static str {
    match start {
        "auto" | "delayed-auto" => "Auto",
        "demand" => "Manual",
        "disabled" => "Disabled",
        "boot" => "Boot",
        "system" => "System",
        // Its configuration could not be read with these rights.
        _ => "Unknown",
    }
}

/// Every service and every driver.
pub(super) fn collect_services() -> Result<Value, String> {
    let services: Vec<Value> = services::list()
        .map_err(|e| e.to_string())?
        .iter()
        .map(|s| {
            json!({
                "name": s.name,
                "display": s.display_name,
                "state": capitalized(&s.state),
                "start": start_word(&s.start_type),
                "path": known(&s.path),
                "account": known(&s.account),
                "pid": s.pid,
                "desc": known(&s.description),
                "dll": known(&s.dll),
            })
        })
        .collect();
    let mut notes = Vec::new();
    let drivers: Vec<Value> = match services::drivers() {
        Ok(drivers) => drivers
            .iter()
            .map(|d| {
                json!({
                    "name": d.name,
                    "display": d.display_name,
                    "state": capitalized(&d.state),
                    "start": start_word(&d.start_type),
                    "path": known(&d.path),
                    "desc": known(&d.description),
                })
            })
            .collect(),
        Err(error) => {
            notes.push(json!({"area": tr!("services and drivers"), "message": error.to_string()}));
            Vec::new()
        }
    };
    Ok(json!({ "services": services, "drivers": drivers, "notes": notes }))
}

fn trigger_word(kind: &str) -> &'static str {
    match kind {
        "logon" => "Logon",
        "boot" => "Boot",
        "idle" => "Idle",
        "time" => "Time",
        "registration" => "Registration",
        "event" => "Event",
        "session" => "SessionStateChange",
        "daily" => "Daily",
        "weekly" => "Weekly",
        "monthly" | "monthly_dow" => "Monthly",
        _ => "",
    }
}

fn task_action(action: &TaskAction) -> Value {
    match action.kind.as_str() {
        "exec" => json!({
            "type": "exec",
            "exe": known(&action.command),
            "args": known(&action.arguments),
            "cwd": known(&action.working_dir),
        }),
        "com" => json!({
            "type": "com",
            "clsid": action.class_id,
            "server": known(&tasks::com_server(&action.class_id)),
        }),
        other => json!({ "type": other }),
    }
}

fn task(t: &ScheduledTask) -> Value {
    let group = t.account_kind == "group";
    // LocalSystem has a different name in every language: the analysis must recognise it in all.
    let account = if t.account_kind == "system" {
        "SYSTEM"
    } else {
        t.account.as_str()
    };
    json!({
        "name": t.name,
        "path": format!("{}\\", t.folder.trim_end_matches('\\')),
        "state": capitalized(&t.state),
        "author": known(&t.author),
        "date": known(&t.created),
        "desc": known(&t.description),
        "user": if group { Value::Null } else { known(account) },
        "group": if group { known(account) } else { Value::Null },
        "runlevel": if t.run_level == "highest" { "Highest" } else { "Limited" },
        "hidden": t.hidden,
        "actions": t.actions.iter().map(task_action).collect::<Vec<_>>(),
        "triggers": t.triggers.iter().map(|x| trigger_word(&x.kind)).collect::<Vec<_>>(),
        "last_run": known(&t.last_run),
        "last_result": t.last_result.map(|code| code as u32),
    })
}

/// Every scheduled task this account can see.
pub(super) fn collect_tasks() -> Result<Value, String> {
    let tasks = tasks::list().map_err(|e| e.to_string())?;
    Ok(json!({ "tasks": tasks.iter().map(task).collect::<Vec<_>>() }))
}

fn tcp(endpoint: &Endpoint) -> Option<Value> {
    let state = match endpoint.state {
        "LISTEN" => "Listen",
        "ESTABLISHED" => "Established",
        _ => return None,
    };
    let (local, port) = endpoint.local;
    let any = if local.is_ipv6() { "::" } else { "0.0.0.0" };
    let (remote, remote_port) = endpoint
        .remote
        .map_or((any.to_string(), 0), |(ip, port)| (ip.to_string(), port));
    Some(json!({
        "state": state,
        "laddr": local.to_string(),
        "lport": port,
        "raddr": remote,
        "rport": remote_port,
        "pid": endpoint.pid,
    }))
}

/// Connections and ports with their process, the DNS servers in use and the names in the DNS cache.
/// The analysis compares those names here, against known patterns; a name that does not match is
/// never sent anywhere.
pub(super) fn collect_network() -> Result<Value, String> {
    let mut notes = Vec::new();
    let mut note = |what: &str, problem: String| {
        notes.push(json!({"area": tr!("network"), "message": format!("{what}: {problem}")}));
    };
    let connections = net::tcp_endpoints().unwrap_or_else(|e| {
        note("TCP", e.to_string());
        Vec::new()
    });
    let udp = net::udp_endpoints().unwrap_or_else(|e| {
        note("UDP", e.to_string());
        Vec::new()
    });
    let cache = net::dns_cache().unwrap_or_else(|e| {
        note("DNS", e.to_string());
        Vec::new()
    });
    let mut servers = Vec::new();
    for adapter in netcfg::adapters_light().unwrap_or_default() {
        for (family, v6) in [("IPv4", false), ("IPv6", true)] {
            let list: Vec<&String> = adapter.dns.iter().filter(|s| s.contains(':') == v6).collect();
            if !list.is_empty() {
                servers.push(json!({ "iface": adapter.name, "family": family, "servers": list }));
            }
        }
    }
    let udp: Vec<Value> = udp
        .iter()
        .map(|e| json!({ "laddr": e.local.0.to_string(), "lport": e.local.1, "pid": e.pid }))
        .collect();
    Ok(json!({
        "tcp": connections.iter().filter_map(tcp).collect::<Vec<_>>(),
        "udp": udp,
        "dns_servers": servers,
        "dns_cache": cache,
        "notes": notes,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lenient::{Get, list, text};

    #[test]
    fn states_keep_the_words_of_saved_reports() {
        assert_eq!(capitalized("running"), "Running");
        assert_eq!(capitalized("start_pending"), "Start Pending");
        assert_eq!(capitalized(""), "");
        assert_eq!(start_word("delayed-auto"), "Auto");
        assert_eq!(start_word(""), "Unknown");
        assert_eq!(trigger_word("monthly_dow"), "Monthly");
        assert_eq!(trigger_word("custom"), "");
    }

    #[test]
    fn a_task_of_any_language_names_the_system_account_alike() {
        let found = task(&ScheduledTask {
            path: r"\Contoso\Updater".into(),
            name: "Updater".into(),
            folder: r"\Contoso".into(),
            state: "ready".into(),
            account: r"AUTORITE NT\Système".into(),
            account_kind: "system".into(),
            run_level: "highest".into(),
            last_result: Some(-2_147_024_894),
            ..ScheduledTask::default()
        });
        assert_eq!(found["path"], r"\Contoso\");
        assert_eq!(found["state"], "Ready");
        assert_eq!(found["user"], "SYSTEM");
        assert_eq!(found["group"], Value::Null);
        assert_eq!(found["runlevel"], "Highest");
        assert_eq!(found["last_result"], 0x8007_0002_u32);
        assert_eq!(found["last_run"], Value::Null);
        let root = task(&ScheduledTask {
            folder: r"\".into(),
            account: r"BUILTIN\Users".into(),
            account_kind: "group".into(),
            ..ScheduledTask::default()
        });
        assert_eq!(root["path"], r"\");
        assert_eq!(root["group"], r"BUILTIN\Users");
        assert_eq!(root["user"], Value::Null);
    }

    #[test]
    fn this_computer_answers_every_part() {
        let own = i64::from(std::process::id());
        let processes = collect_processes().expect("processes");
        let me = list(processes.at("processes"))
            .iter()
            .find(|p| p.at("pid").as_i64() == Some(own))
            .expect("this process");
        assert!(text(me.at("path")).to_lowercase().ends_with(".exe"));
        assert!(!text(me.at("cmd")).is_empty() && text(me.at("started")).len() == 19);

        let services = collect_services().expect("services");
        let rpc = list(services.at("services"))
            .iter()
            .find(|s| text(s.at("name")).eq_ignore_ascii_case("RpcSs"))
            .expect("RpcSs");
        assert_eq!(
            (rpc["state"].as_str(), rpc["start"].as_str()),
            (Some("Running"), Some("Auto"))
        );
        assert!(text(rpc.at("dll")).to_lowercase().ends_with(".dll"));
        assert!(!list(services.at("drivers")).is_empty() && list(services.at("notes")).is_empty());

        let network = collect_network().expect("network");
        assert!(list(network.at("notes")).is_empty(), "{:?}", network.at("notes"));
        assert!(!list(network.at("tcp")).is_empty() && !list(network.at("udp")).is_empty());
    }
}
