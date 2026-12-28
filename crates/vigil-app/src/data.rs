//! What the report and maintenance pages read, as JSON with the same camelCase fields the core
//! serializes: from the core (blocking: call it off the UI thread) or, in the demo, from
//! fictitious data (`data/demo.json`: jdoe, PC-VICTIM, Contoso, documentation addresses).

use std::sync::{Arc, OnceLock};

use serde::Serialize;
use serde_json::{Value, json};
use vigil_core::state::AppState;

/// One thing a page reads.
#[derive(Debug, Clone)]
pub enum Src {
    Report,
    Ignored,
    Plans(String),
    Accounts(u32),
    Extensions,
    ExtensionIcons(Vec<String>),
    Firewall,
    Posture,
    Programs,
    ProgramSignatures(Vec<String>),
    Protection,
    Reliability(u32),
    Tasks,
    Connections,
    StartupImpact,
    Updates,
    Restore,
    Power,
    Tuning,
    Hardware(bool),
    Insights,
    Volumes,
    Settings,
    AiStatus,
    AiProviders,
    AiModels(String, String),
    Affinity(u32, i64),
    Icons(Vec<String>),
    Adapters,
}

fn demo_all() -> &'static Value {
    static DEMO: OnceLock<Value> = OnceLock::new();
    DEMO.get_or_init(|| serde_json::from_str(include_str!("../data/demo.json")).unwrap_or(Value::Null))
}

/// One part of the demo data.
pub fn demo(key: &str) -> Value {
    demo_all().get(key).cloned().unwrap_or(Value::Null)
}

fn to<T: Serialize>(value: T) -> Result<Value, String> {
    serde_json::to_value(value).map_err(|e| e.to_string())
}

/// Reads `src` (`core` missing: the demo). What the global search (Ctrl+K) can find in it is kept
/// for the search.
pub fn fetch(core: Option<&Arc<AppState>>, src: Src) -> Result<Value, String> {
    use crate::search::Kind;
    let kind = match src {
        Src::Tasks => Some(Kind::Task),
        Src::Programs => Some(Kind::Program),
        Src::Firewall => Some(Kind::Firewall),
        Src::Extensions => Some(Kind::Extension),
        _ => None,
    };
    let result = read(core, src);
    if let (Some(kind), Ok(value)) = (kind, &result) {
        crate::search::remember(kind, crate::search::entries_of(kind, value));
    }
    result
}

/// Reads `src` (`core` missing: the demo).
fn read(core: Option<&Arc<AppState>>, src: Src) -> Result<Value, String> {
    let Some(st) = core else {
        return Ok(from_demo(src));
    };
    use vigil_core::api;
    match src {
        // `viewOnly` is kept on every read of a report that is only to be looked at.
        Src::Report => Ok(st.report_view().unwrap_or(Value::Null)),
        Src::Ignored => to(api::ignored_list(st)),
        Src::Plans(id) => Ok(Value::Array(api::plan_actions(st, &id))),
        Src::Accounts(days) => to(vigil_core::accounts::read(Some(days), &st.store.records())),
        Src::Extensions => to(vigil_core::extensions::list()),
        Src::ExtensionIcons(keys) => to(vigil_core::extensions::icons(keys)),
        Src::Firewall => to(vigil_core::firewall::view()?),
        Src::Posture => to(vigil_core::posture::read()),
        Src::Programs => to(vigil_core::programs::list()),
        Src::ProgramSignatures(paths) => to(vigil_core::programs::signatures(paths)),
        Src::Protection => to(vigil_core::protection::view()),
        Src::Reliability(days) => to(vigil_core::reliability::load(days)?),
        Src::Tasks => to(vigil_core::inspect::scheduled_tasks()?),
        Src::Connections => to(vigil_sys::net::connections().map_err(|e| e.to_string())?),
        Src::StartupImpact => to(vigil_sys::bootimpact::read()),
        Src::Updates => to(vigil_sys::updates::read()),
        Src::Restore => to(vigil_core::restore::view(st.admin)),
        Src::Power => to(vigil_sys::power::read()),
        Src::Tuning => to(vigil_maint::tuning::tuning_state()),
        Src::Hardware(force) => to(st.hardware(force)?),
        Src::Insights => to(api::insights(st)?),
        Src::Volumes => to(api::volumes()),
        Src::Settings => to(api::settings_get(st)),
        Src::AiStatus => to(api::ai_status(st)),
        Src::AiProviders => to(api::ai_providers(st)),
        Src::AiModels(provider, endpoint) => to(api::ai_models(st, &provider, &endpoint)?),
        Src::Affinity(pid, created) => to(api::process_affinity(pid, created)?),
        Src::Icons(paths) => to(api::process_icons(paths)),
        Src::Adapters => to(vigil_sys::metrics::adapters()),
    }
}

fn from_demo(src: Src) -> Value {
    match src {
        Src::Report => demo("analysis"),
        Src::Ignored => json!([]),
        Src::Plans(id) => demo("plans").get(&id).cloned().unwrap_or(json!([])),
        Src::Accounts(_) => demo("accounts"),
        Src::Extensions => demo("extensions"),
        Src::Firewall => demo("firewall"),
        Src::Posture => demo("posture"),
        Src::Programs => demo("programs"),
        Src::Protection => demo("protection"),
        Src::Reliability(_) => demo("reliability"),
        Src::Tasks => demo("tasks"),
        Src::Connections => demo("connections"),
        Src::StartupImpact => demo("startupImpact"),
        Src::Updates => demo("updates"),
        Src::Restore => demo("restore"),
        Src::Power => demo("power"),
        Src::Tuning => demo("tuning"),
        Src::Hardware(_) => demo("hardware"),
        Src::Insights => demo("insights"),
        Src::Volumes => demo("volumes"),
        Src::Settings => demo("settings"),
        Src::AiStatus => demo("aiStatus"),
        Src::AiProviders => demo("aiProviders"),
        Src::AiModels(..) => demo("aiModels"),
        Src::Affinity(..) => demo("affinity"),
        Src::Adapters => demo("appInfo").get("adapters").cloned().unwrap_or(json!([])),
        Src::ExtensionIcons(_) | Src::ProgramSignatures(_) | Src::Icons(_) => json!({}),
    }
}

#[cfg(test)]
mod tests {
    use serde::{Deserialize, Serialize};
    use serde_json::Value;

    /// The numbers as text: 5 and 5.0 are the same size.
    fn plain(value: &Value) -> Value {
        match value {
            Value::Number(n) => Value::String(n.as_f64().unwrap_or(0.0).to_string()),
            Value::Array(items) => Value::Array(items.iter().map(plain).collect()),
            Value::Object(map) => Value::Object(map.iter().map(|(k, v)| (k.clone(), plain(v))).collect()),
            other => other.clone(),
        }
    }

    fn differences(at: &str, demo: &Value, real: &Value, out: &mut Vec<String>) {
        match (demo, real) {
            (Value::Object(a), Value::Object(b)) => {
                for (key, value) in a {
                    match b.get(key) {
                        Some(other) => differences(&format!("{at}.{key}"), value, other, out),
                        None => out.push(format!("{at}.{key}: the core has no such field")),
                    }
                }
                for key in b.keys().filter(|key| !a.contains_key(*key)) {
                    out.push(format!("{at}.{key}: missing in the demo"));
                }
            }
            (Value::Array(a), Value::Array(b)) if a.len() == b.len() => {
                for (i, (x, y)) in a.iter().zip(b).enumerate() {
                    differences(&format!("{at}[{i}]"), x, y, out);
                }
            }
            _ if demo != real => out.push(format!("{at}: {demo} is not {real}")),
            _ => {}
        }
    }

    /// The same value with its keys in snake_case ("fileSize" is "file_size").
    fn snake(value: &Value) -> Value {
        match value {
            Value::Array(items) => Value::Array(items.iter().map(snake).collect()),
            Value::Object(map) => {
                let key = |key: &str| {
                    key.chars().fold(String::new(), |mut out, c| {
                        if c.is_ascii_uppercase() {
                            out.push('_');
                        }
                        out.push(c.to_ascii_lowercase());
                        out
                    })
                };
                Value::Object(map.iter().map(|(k, v)| (key(k), snake(v))).collect())
            }
            other => other.clone(),
        }
    }

    /// Reads a part of the demo as the type the core gives, and writes it again.
    fn check<T: Deserialize<'static> + Serialize>(key: &str, out: &mut Vec<String>) {
        let demo: &'static Value = super::demo_all().get(key).unwrap_or(&Value::Null);
        compare::<T>(key, demo, demo, out);
    }

    /// `check` for the types read from a script's answer, which come in with snake_case names.
    fn check_script<T: Deserialize<'static> + Serialize>(key: &str, out: &mut Vec<String>) {
        let demo: &'static Value = super::demo_all().get(key).unwrap_or(&Value::Null);
        compare::<T>(key, demo, Box::leak(Box::new(snake(demo))), out);
    }

    fn compare<T: Deserialize<'static> + Serialize>(
        key: &str,
        demo: &Value,
        input: &'static Value,
        out: &mut Vec<String>,
    ) {
        match T::deserialize(input) {
            Ok(typed) => {
                let real = serde_json::to_value(typed).unwrap_or(Value::Null);
                differences(key, &plain(demo), &plain(&real), out);
            }
            Err(e) => out.push(format!("{key}: {e}")),
        }
    }

    /// The demo shows what the core gives: the same fields, of the same kinds. Without this, a
    /// renamed field would leave the page right in the demo and empty with real data.
    #[test]
    fn the_demo_has_the_shape_of_the_real_data() {
        let mut out = Vec::new();
        check::<vigil_core::accounts::AccountsView>("accounts", &mut out);
        check::<vigil_core::extensions::BrowserData>("extensions", &mut out);
        check::<vigil_core::firewall::FirewallView>("firewall", &mut out);
        check::<vigil_sys::posture::Posture>("posture", &mut out);
        check::<Vec<vigil_core::programs::ProgramView>>("programs", &mut out);
        check::<vigil_core::protection::ProtectionView>("protection", &mut out);
        check::<vigil_sys::reliability::Reliability>("reliability", &mut out);
        check::<Vec<vigil_sys::tasks::ScheduledTask>>("tasks", &mut out);
        check::<Vec<vigil_sys::net::Connection>>("connections", &mut out);
        check::<vigil_sys::bootimpact::BootImpact>("startupImpact", &mut out);
        check::<vigil_sys::updates::Updates>("updates", &mut out);
        check::<vigil_core::restore::RestoreView>("restore", &mut out);
        check::<vigil_sys::power::Power>("power", &mut out);
        check_script::<vigil_maint::tuning::TuningState>("tuning", &mut out);
        check_script::<vigil_maint::hardware::Hardware>("hardware", &mut out);
        check::<Vec<vigil_maint::insights::Insight>>("insights", &mut out);
        check::<Vec<vigil_maint::storage::Volume>>("volumes", &mut out);
        check::<Vec<vigil_maint::storage::CleanupTarget>>("cleanup", &mut out);
        check::<vigil_maint::storage::SpaceScan>("space", &mut out);
        check::<vigil_core::settings::View>("settings", &mut out);
        check::<vigil_core::api::AiStatus>("aiStatus", &mut out);
        check::<Vec<vigil_core::api::AiProviderView>>("aiProviders", &mut out);
        check::<vigil_core::api::Affinity>("affinity", &mut out);
        check::<Vec<String>>("aiModels", &mut out);
        check::<Vec<vigil_core::watch::Alert>>("watchAlerts", &mut out);
        check::<vigil_core::watch::Status>("watchStatus", &mut out);
        check::<vigil_maint::storage::DupScan>("duplicates", &mut out);
        check::<vigil_core::investigate::InvestigationView>("investigation", &mut out);
        check::<vigil_core::assistant::Reply>("assistantReply", &mut out);
        check::<vigil_core::api::ReviewOffer>("reviewOffer", &mut out);
        assert!(out.is_empty(), "{} differences:\n{}", out.len(), out.join("\n"));
    }
}
