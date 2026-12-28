//! The security state of the computer: Windows and its last update, Defender and other antivirus
//! products, the firewall, accounts, shared folders, permanent WMI subscriptions and packaged apps,
//! read with the readers of `vigil-sys` that the pages also use.

use std::path::Path;
use std::time::Duration;

use serde_json::{Map, Value, json};
use vigil_i18n::tr;
use vigil_sys::accounts::{self, Group, GroupMember, Snapshot};
use vigil_sys::defender::{self, Answers};
use vigil_sys::wmi::{Row, boolean, int, list, local_time, text};
use vigil_sys::{SysError, firewall, packages, startup, system};

use super::known;
use crate::lenient::lower;

/// The longest script of a WMI subscription that is kept.
const MAX_SCRIPT: usize = 3000;
/// The most detections kept, newest first.
const MAX_DETECTIONS: usize = 60;

/// One part of the state: its keys, and what could not be read (area, why).
#[derive(Default)]
struct Part {
    data: Map<String, Value>,
    notes: Vec<Value>,
}

impl Part {
    /// Keeps `value` under `key`, or notes why it could not be read.
    fn put<E: std::fmt::Display>(&mut self, key: &str, area: &str, value: Result<Value, E>) {
        match value {
            Ok(value) => {
                self.data.insert(key.into(), value);
            }
            Err(error) => self.note(area, &error.to_string()),
        }
    }

    fn note(&mut self, area: &str, message: &str) {
        self.notes.push(json!({"area": area, "message": message}));
    }
}

/// Every part at once, each on its own thread.
pub(super) fn collect(startup_files: &[String]) -> Value {
    let parts: [&(dyn Fn() -> Part + Sync); 7] = [
        &windows_part,
        &|| defender_part(&defender::answers()),
        &firewall_part,
        &|| accounts_part(&accounts::read()),
        &network_part,
        &packages_part,
        &|| shortcuts_part(startup_files),
    ];
    let mut data = Map::new();
    let mut notes = Vec::new();
    std::thread::scope(|scope| {
        let running: Vec<_> = parts.iter().map(|part| scope.spawn(part)).collect();
        for part in running.into_iter().filter_map(|thread| thread.join().ok()) {
            data.extend(part.data);
            notes.extend(part.notes);
        }
    });
    data.insert("notes".into(), Value::Array(notes));
    Value::Object(data)
}

fn windows_part() -> Part {
    let mut part = Part::default();
    part.put(
        "os",
        "system",
        system::os().map(|os| {
            json!({
                "caption": os.caption,
                "version": os.version,
                "build": os.build,
                "arch": os.arch,
                "installed": known(&os.installed),
                "last_boot": known(&os.last_boot),
            })
        }),
    );
    part.put(
        "computer",
        "system",
        system::computer()
            .map(|pc| json!({"manufacturer": pc.manufacturer, "model": pc.model, "domain_joined": pc.domain_joined})),
    );
    match system::last_update() {
        Ok(Some(update)) => {
            part.data
                .insert("last_hotfix".into(), json!({"id": update.id, "date": update.installed}));
        }
        Ok(None) => {}
        Err(error) => part.note("updates", &error.to_string()),
    }
    part
}

// ------------------------------------------------------------------------------------ Defender

fn defender_part(answers: &Answers) -> Part {
    let mut part = Part::default();
    match &answers.status {
        Ok(row) => {
            part.data.insert("defender".into(), defender_status(row));
        }
        Err(error) => part.note("defender", &tr!("status not available: {0}", error)),
    }
    match &answers.preference {
        Ok(row) => {
            part.data.insert("defender_pref".into(), defender_preference(row));
        }
        Err(error) => part.note("defender", &tr!("preferences not available: {0}", error)),
    }
    match (&answers.threats, &answers.detections) {
        (Ok(threats), Ok(detections)) => {
            part.data
                .insert("defender_detections".into(), defender_detections(threats, detections));
        }
        (Err(error), _) | (_, Err(error)) => {
            part.note("defender", &tr!("threat history not available: {0}", error));
        }
    }
    let products = answers.antivirus.as_ref().map(|rows| {
        let product = |row: &Row| {
            json!({
                "name": text(row, "displayName"),
                "state": int(row, "productState"),
                "exe": text(row, "pathToSignedProductExe"),
            })
        };
        rows.iter().map(product).collect()
    });
    part.put("av_products", "antivirus", products);
    part
}

fn on(row: &Row, name: &str) -> bool {
    boolean(row, name).unwrap_or(false)
}

fn defender_status(row: &Row) -> Value {
    json!({
        "service_enabled": on(row, "AMServiceEnabled"),
        "antivirus": on(row, "AntivirusEnabled"),
        "antispyware": on(row, "AntispywareEnabled"),
        "realtime": on(row, "RealTimeProtectionEnabled"),
        "behavior": on(row, "BehaviorMonitorEnabled"),
        "ioav": on(row, "IoavProtectionEnabled"),
        "tamper": on(row, "IsTamperProtected"),
        "mode": text(row, "AMRunningMode"),
        "sig_updated": local_time(row, "AntivirusSignatureLastUpdated"),
        "sig_age_days": int(row, "AntivirusSignatureAge").unwrap_or(0),
        "quick_scan": local_time(row, "QuickScanEndTime"),
        "quick_scan_age_days": int(row, "QuickScanAge").unwrap_or(0),
        "full_scan": local_time(row, "FullScanEndTime"),
        "full_scan_age_days": int(row, "FullScanAge").unwrap_or(0),
    })
}

fn defender_preference(row: &Row) -> Value {
    // Two lists side by side: the ids, and what is set for each.
    let pairs = |ids: &str, actions: &str| -> Vec<(String, i64)> {
        let actions = list(row, actions);
        list(row, ids)
            .into_iter()
            .zip(actions.iter().map(|a| a.parse().unwrap_or(0)))
            .collect()
    };
    let threats: Vec<Value> = pairs("ThreatIDDefaultAction_Ids", "ThreatIDDefaultAction_Actions")
        .into_iter()
        .filter(|(id, _)| id != "0")
        .map(|(id, action)| json!({"id": id, "action": action}))
        .collect();
    // Attack surface reduction rules set to 0 (off) explicitly.
    let rules_off: Vec<String> = pairs("AttackSurfaceReductionRules_Ids", "AttackSurfaceReductionRules_Actions")
        .into_iter()
        .filter(|(_, action)| *action == 0)
        .map(|(id, _)| id)
        .collect();
    json!({
        "exclusion_path": list(row, "ExclusionPath"),
        "exclusion_process": list(row, "ExclusionProcess"),
        "exclusion_extension": list(row, "ExclusionExtension"),
        "exclusion_ip": list(row, "ExclusionIpAddress"),
        "disable_realtime": on(row, "DisableRealtimeMonitoring"),
        "disable_behavior": on(row, "DisableBehaviorMonitoring"),
        "disable_ioav": on(row, "DisableIOAVProtection"),
        "disable_script_scanning": on(row, "DisableScriptScanning"),
        "disable_block_at_first_seen": on(row, "DisableBlockAtFirstSeen"),
        "pua_protection": int(row, "PUAProtection").unwrap_or(0),
        "maps_reporting": int(row, "MAPSReporting"),
        "threat_default_actions": threats,
        "asr_disabled": rules_off,
    })
}

fn defender_detections(threats: &[Row], detections: &[Row]) -> Value {
    let mut found: Vec<(Option<String>, &Row)> = detections
        .iter()
        .map(|row| (local_time(row, "InitialDetectionTime"), row))
        .collect();
    found.sort_by(|a, b| b.0.cmp(&a.0));
    found
        .into_iter()
        .take(MAX_DETECTIONS)
        .map(|(time, row)| {
            let id = text(row, "ThreatID");
            let mut out = json!({
                "threat_id": id,
                "time": time,
                "resources": list(row, "Resources"),
                "process": known(&text(row, "ProcessName")),
                "action_success": on(row, "ActionSuccess"),
            });
            if let Some(threat) = threats.iter().find(|t| text(t, "ThreatID") == id) {
                out["name"] = json!(text(threat, "ThreatName"));
                out["severity"] = json!(int(threat, "SeverityID").unwrap_or(0));
                out["active"] = json!(on(threat, "IsActive"));
                out["executed"] = json!(on(threat, "DidThreatExecute"));
            }
            out
        })
        .collect()
}

// ------------------------------------------------------------------------------------ the rest

fn firewall_part() -> Part {
    let mut part = Part::default();
    let profiles = firewall::profiles(Duration::from_secs(30)).map(|profiles| {
        profiles
            .iter()
            .map(|p| json!({"name": super::capitalized(&p.name), "enabled": p.enabled}))
            .collect()
    });
    part.put("firewall", "firewall", profiles);
    part
}

fn accounts_part(found: &Snapshot) -> Part {
    let mut part = Part::default();
    for error in &found.errors {
        part.note("users", error);
    }
    let source = |sid: &str| {
        found.accounts.iter().find(|a| a.sid == sid).map(|account| {
            if account.online_provider.is_empty() {
                "Local"
            } else {
                "MicrosoftAccount"
            }
        })
    };
    let users: Vec<Value> = found
        .accounts
        .iter()
        .map(|a| {
            json!({
                "name": a.name,
                "enabled": a.enabled,
                "last_logon": known(&a.last_logon),
                "password_set": known(&a.password_set),
                "password_required": a.password_required,
                "desc": a.comment,
                "sid": a.sid,
                "source": source(&a.sid),
            })
        })
        .collect();
    let member = |m: &GroupMember| {
        json!({
            // An account that was deleted, or of a domain that does not answer, keeps its SID.
            "name": if m.name.is_empty() { &m.sid } else { &m.name },
            "class": if m.kind == "user" { "User" } else { "Group" },
            "source": source(&m.sid),
            "sid": m.sid,
        })
    };
    let members = |group: &Group| -> Value { group.members.iter().map(member).collect() };
    if !users.is_empty() {
        part.data.insert("users".into(), json!(users));
    }
    for (key, group) in [
        ("admins", &found.administrators),
        ("rdp_users", &found.remote_desktop_users),
    ] {
        if group.error.is_empty() {
            part.data.insert(key.into(), members(group));
        }
    }
    part
}

fn network_part() -> Part {
    let mut part = Part::default();
    let shares = system::shares().map(|shares| {
        shares
            .iter()
            .map(|s| json!({"name": s.name, "path": s.path, "desc": s.description}))
            .collect()
    });
    part.put("shares", "shares", shares);
    let subscriptions = system::subscriptions().map(|found| {
        let filters: Vec<Value> = found
            .filters
            .iter()
            .map(|f| json!({"name": f.name, "query": f.query, "ns": f.namespace}))
            .collect();
        let consumers: Vec<Value> = found
            .consumers
            .iter()
            .map(|c| {
                json!({
                    "name": c.name,
                    "class": c.class,
                    "command": known(&c.command),
                    "exe": known(&c.executable),
                    "script": c.script.chars().take(MAX_SCRIPT).collect::<String>(),
                    "script_file": known(&c.script_file),
                    "engine": known(&c.engine),
                })
            })
            .collect();
        let bindings: Vec<Value> = found
            .bindings
            .iter()
            .map(|b| json!({"filter": b.filter, "consumer": b.consumer}))
            .collect();
        json!({"filters": filters, "consumers": consumers, "bindings": bindings})
    });
    part.put(
        "wmi",
        "wmi",
        subscriptions.map_err(|e: SysError| tr!("WMI subscriptions not accessible: {0}", e)),
    );
    part
}

/// Packaged apps not published by Microsoft.
fn packages_part() -> Part {
    let mut part = Part::default();
    let apps = packages::list().map(|packages| {
        packages
            .iter()
            .filter(|p| !p.framework && p.signature != "System" && !p.publisher.contains("O=Microsoft Corporation"))
            .map(|p| {
                json!({
                    "name": p.name,
                    "publisher": p.publisher,
                    "version": p.version,
                    "kind": p.signature,
                    "location": known(&p.location),
                    "dev_mode": p.development,
                })
            })
            .collect()
    });
    part.put("appx", "appx", apps);
    part
}

/// Where the shortcuts of the Startup folders lead.
fn shortcuts_part(startup_files: &[String]) -> Part {
    let mut part = Part::default();
    let shortcuts: Vec<Value> = startup_files
        .iter()
        .filter(|file| lower(file).ends_with(".lnk"))
        .filter_map(|file| {
            let (target, arguments) = startup::shortcut_target(Path::new(file))?;
            Some(json!({"lnk": file, "target": target, "args": arguments}))
        })
        .collect();
    part.data.insert("shortcuts".into(), json!(shortcuts));
    part
}

#[cfg(test)]
mod tests {
    use vigil_sys::accounts::LocalAccount;
    use vigil_sys::wmi::Val;

    use super::*;

    fn row(values: &[(&str, Val)]) -> Row {
        values.iter().map(|(k, v)| ((*k).to_string(), v.clone())).collect()
    }

    fn texts(items: &[&str]) -> Val {
        Val::List(items.iter().map(|s| (*s).to_string()).collect())
    }

    #[test]
    fn defenders_answers_keep_the_words_of_saved_reports() {
        let when = |t: &str| Val::Text(format!("{t}.000000+000"));
        let detection = |id: &str, time: &str| {
            row(&[
                ("ThreatID", Val::Text(id.into())),
                ("InitialDetectionTime", when(time)),
                ("Resources", texts(&[r"file:_C:\x\a.exe"])),
                ("ActionSuccess", Val::Bool(true)),
            ])
        };
        let part = defender_part(&Answers {
            status: Ok(row(&[
                ("AntivirusEnabled", Val::Bool(true)),
                ("AMRunningMode", Val::Text("Normal".into())),
                ("FullScanAge", Val::Int(4_294_967_295)),
                ("FullScanEndTime", when("16010101000000")),
            ])),
            preference: Ok(row(&[
                ("ExclusionPath", texts(&[r"C:\games"])),
                ("ThreatIDDefaultAction_Ids", texts(&["42", "43"])),
                ("ThreatIDDefaultAction_Actions", texts(&["6", "2"])),
                ("AttackSurfaceReductionRules_Ids", texts(&["rule-a", "rule-b"])),
                ("AttackSurfaceReductionRules_Actions", texts(&["1", "0"])),
            ])),
            threats: Ok(vec![row(&[
                ("ThreatID", Val::Text("7".into())),
                ("ThreatName", Val::Text("Trojan:Win32/Example.A".into())),
                ("SeverityID", Val::Int(5)),
                ("IsActive", Val::Bool(true)),
            ])]),
            detections: Ok(vec![detection("8", "20260102100000"), detection("7", "20260103100000")]),
            antivirus: Err("off".into()),
        });
        let defender = &part.data["defender"];
        assert_eq!(
            (&defender["antivirus"], &defender["realtime"]),
            (&json!(true), &json!(false))
        );
        assert_eq!(
            (&defender["full_scan"], &defender["mode"]),
            (&Value::Null, &json!("Normal"))
        );
        let pref = &part.data["defender_pref"];
        assert_eq!(
            pref["threat_default_actions"],
            json!([{"id": "42", "action": 6}, {"id": "43", "action": 2}])
        );
        assert_eq!(
            (&pref["asr_disabled"], &pref["maps_reporting"]),
            (&json!(["rule-b"]), &Value::Null)
        );
        let detections = &part.data["defender_detections"];
        assert_eq!(
            (&detections[0]["threat_id"], &detections[0]["severity"]),
            (&json!("7"), &json!(5))
        );
        assert!(detections[1].get("name").is_none(), "a threat Defender no longer lists");
        assert!(part.data.get("av_products").is_none());
        assert_eq!(part.notes, [json!({"area": "antivirus", "message": "off"})]);
    }

    #[test]
    fn a_group_that_could_not_be_read_is_not_an_empty_one() {
        let part = accounts_part(&Snapshot {
            accounts: vec![LocalAccount {
                sid: "S-1-5-21-1-2-3-1001".into(),
                name: "jdoe".into(),
                online_provider: "MicrosoftAccount".into(),
                ..Default::default()
            }],
            administrators: Group {
                members: vec![
                    GroupMember {
                        sid: "S-1-5-21-1-2-3-1001".into(),
                        name: r"PC-VICTIM\jdoe".into(),
                        kind: "user".into(),
                        ..Default::default()
                    },
                    GroupMember {
                        sid: "S-1-5-21-9-9-9-512".into(),
                        kind: "deleted".into(),
                        ..Default::default()
                    },
                ],
                ..Default::default()
            },
            remote_desktop_users: Group {
                error: "denied".into(),
                ..Default::default()
            },
            errors: vec!["denied".into()],
            ..Default::default()
        });
        let admins = &part.data["admins"];
        assert_eq!(
            (&admins[0]["source"], &admins[0]["class"]),
            (&json!("MicrosoftAccount"), &json!("User"))
        );
        assert_eq!(admins[1]["name"], "S-1-5-21-9-9-9-512");
        assert_eq!(part.data["users"][0]["last_logon"], Value::Null);
        assert!(!part.data.contains_key("rdp_users") && part.notes.len() == 1);
    }
}
