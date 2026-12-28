//! What is sent about each item, and in which batches.

use crate::analyze::signature_text;
use crate::lenient::{Get, list, str_of, take, text, truthy};
use crate::model::{Analysis, Item};
use crate::privacy::clip;
use serde_json::{Map, Value, json};

fn is_blank(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::String(s) => s.is_empty(),
        Value::Array(a) => a.is_empty(),
        Value::Object(o) => o.is_empty(),
        _ => false,
    }
}

/// Trims long strings and lists so that no single item monopolizes the context.
pub(super) fn trim(value: &Value, text_limit: usize, list_limit: usize) -> Value {
    match value {
        Value::String(s) => json!(clip(s, text_limit)),
        Value::Object(map) => Value::Object(
            map.iter()
                .filter(|(_, v)| !is_blank(v))
                .map(|(k, v)| (k.clone(), trim(v, text_limit, list_limit)))
                .collect(),
        ),
        Value::Array(items) => {
            let mut out: Vec<Value> = items
                .iter()
                .take(list_limit)
                .map(|v| trim(v, text_limit, list_limit))
                .collect();
            if items.len() > list_limit {
                out.push(json!(format!("(+{} more)", items.len() - list_limit)));
            }
            Value::Array(out)
        }
        other => other.clone(),
    }
}

/// Compact view of an item for the AI (not anonymized yet).
pub fn item_payload(item: &Item) -> Value {
    let signals: Vec<&str> = item
        .flags
        .iter()
        .filter(|f| f.weight > 0)
        .map(|f| f.text.as_str())
        .collect();
    let mut data = Map::new();
    data.insert("id".into(), json!(item.id));
    let roles: Vec<&str> = item.roles.iter().take(6).map(|r| r.label.as_str()).collect();
    let decoded = item.decoded.first().map_or_else(String::new, |d| clip(d, 600));
    let facts = &item.facts;
    let mut put = |key: &str, value: Value| {
        data.insert(key.into(), value);
    };
    match item.kind.as_str() {
        "executable" => {
            let info = item.file.clone().unwrap_or_default();
            let version = if truthy(info.at("version")) {
                json!(format!("v{}", str_of(info.at("version"))))
            } else {
                Value::Null
            };
            let parts: Vec<String> = [info.at("description"), info.at("company"), &version]
                .into_iter()
                .filter(|x| truthy(x))
                .map(str_of)
                .collect();
            put("type", json!("executable"));
            put("file", json!(item.path));
            put("signature", json!(signature_text(item)));
            put("info", json!(parts.join(" · ")));
            put("modified", json!(take(&text(info.at("modified")), 10)));
            put("presence", json!(roles));
            put(
                "commands",
                json!(item.commands.iter().take(2).map(|c| clip(c, 350)).collect::<Vec<_>>()),
            );
            put("decoded", json!(decoded));
            put("launched_by", facts.at("launched_by").clone());
        }
        "command" => {
            let command = item.commands.first().unwrap_or(&item.title);
            put("type", json!("command"));
            put("command", json!(clip(command, 600)));
            put("interpreter", facts.at("host").clone());
            put("presence", json!(roles));
            put("decoded", json!(decoded));
        }
        "group" => {
            let components: Vec<String> = item
                .members
                .iter()
                .take(30)
                .map(|m| {
                    let description = if truthy(m.at("description")) {
                        text(m.at("description"))
                    } else {
                        text(m.at("company"))
                    };
                    let roles = list(m.at("roles")).iter().map(str_of).collect::<Vec<_>>().join("; ");
                    let parts = [str_of(m.at("name")), description, roles, text(m.at("path"))];
                    clip(
                        &parts
                            .into_iter()
                            .filter(|p| !p.is_empty())
                            .collect::<Vec<_>>()
                            .join(" — "),
                        300,
                    )
                })
                .collect();
            put("type", json!("vendor"));
            put("signer", json!(item.title));
            put("total_components", json!(item.members.len()));
            put("components", json!(components));
        }
        "program" => {
            put("type", json!("program"));
            put("name", json!(item.title));
            put("publisher", facts.at("publisher").clone());
            put("version", facts.at("version").clone());
            put("installed", facts.at("installed").clone());
            put("origin", facts.at("origin").clone());
        }
        "extension" => {
            let first = |key: &str, n: usize| json!(list(facts.at(key)).iter().take(n).collect::<Vec<_>>());
            put("type", json!("extension"));
            put("browser", facts.at("browser").clone());
            put("name", json!(item.title));
            put("version", facts.at("version").clone());
            put("origin", facts.at("origin").clone());
            put("active", facts.at("active").clone());
            put("description", json!(clip(&text(facts.at("description")), 140)));
            put("permissions", first("permissions", 14));
            put("sites", first("sites", 6));
        }
        "event" => {
            put("type", json!("event"));
            put("title", json!(item.title));
            put("detail", trim(&Value::Object(facts.clone()), 380, 12));
        }
        _ => {
            put("type", json!("configuration"));
            put("title", json!(item.title));
            put("detail", trim(&Value::Object(facts.clone()), 300, 14));
        }
    }
    if !item.network.is_empty() {
        let listening = if truthy(item.network.at("exposed")) {
            item.network.at("exposed")
        } else {
            item.network.at("listen")
        };
        put(
            "network",
            json!({"listening": listening, "connections_to": item.network.at("remote")}),
        );
    }
    if let Some(vt) = item.vt.as_ref().filter(|v| !v.is_empty()) {
        put("virustotal", vt.at("summary").clone());
    }
    if !signals.is_empty() {
        put("signals", json!(signals));
        put("score", json!(item.score));
    }
    Value::Object(data.into_iter().filter(|(_, v)| !is_blank(v)).collect())
}

pub(super) fn context(analysis: &Analysis) -> Value {
    let inventory: Map<String, Value> = ["processes", "services", "tasks", "programs", "extensions"]
        .iter()
        .map(|k| (k.to_string(), analysis.stats.at(k).clone()))
        .collect();
    let auto_trusted = analysis.stats.get("auto_trusted").cloned().unwrap_or(json!(0));
    json!({
        "system_state": analysis.posture,
        "inventory": inventory,
        "note": format!("{} Microsoft components with a valid signature were trusted automatically and are not included.", str_of(&auto_trusted)),
    })
}

/// Programs go separately (there are many and they are very short); the rest, in risk order.
pub(super) fn make_batches(items: &[&Item], pending: &[usize], size: usize) -> Vec<Vec<usize>> {
    let programs: Vec<usize> = pending
        .iter()
        .copied()
        .filter(|&i| items[i].kind == "program")
        .collect();
    let others: Vec<usize> = pending
        .iter()
        .copied()
        .filter(|&i| items[i].kind != "program")
        .collect();
    let mut chunks: Vec<Vec<usize>> = others.chunks(size).map(<[usize]>::to_vec).collect();
    chunks.extend(programs.chunks(size * 2).map(<[usize]>::to_vec));
    chunks.retain(|c| !c.is_empty());
    chunks
}
