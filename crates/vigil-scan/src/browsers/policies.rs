//! Policies that install extensions or change the browser.

use crate::collect::read_json;
use crate::lenient::{Get, list, text};
use crate::winreg::{self, Hive, RegData, View};
use serde_json::Value;
use std::path::{Path, PathBuf};

use super::{MAX_DATA, MAX_POLICY_VALUES, POLICY_VENDORS, Policy, PolicyRoot, store_update};

/// How a policy is shown and whether Vigil may remove it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Class {
    pub kind: &'static str,
    pub flagged: bool,
    pub removable: bool,
    pub extension_ids: Vec<String>,
    pub store: bool,
}

impl Class {
    pub(super) fn of(kind: &'static str, flagged: bool, removable: bool) -> Class {
        Class {
            kind,
            flagged,
            removable,
            ..Class::default()
        }
    }
}

/// Extensions an ExtensionSettings policy installs (`installation_mode` force_installed or
/// normal_installed), by id.
pub fn installed_by_settings(data: &str) -> Vec<String> {
    let Ok(Value::Object(map)) = serde_json::from_str::<Value>(data) else {
        return Vec::new();
    };
    map.iter()
        .filter(|(id, _)| id.as_str() != "*")
        .filter(|(_, cfg)| {
            matches!(
                cfg.at("installation_mode").as_str(),
                Some("force_installed" | "normal_installed")
            )
        })
        .map(|(id, _)| id.clone())
        .collect()
}

fn numeric(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit())
}

/// A Chrome, Edge or Brave policy, by its key below the browser's policy key (`""`,
/// `ExtensionInstallForcelist`, `Recommended`...), value name and data.
pub fn classify_chromium(rel: &str, value: &str, data: &str, number: Option<u64>) -> Class {
    let rel = rel.to_ascii_lowercase();
    let rel = rel
        .strip_prefix("recommended\\")
        .unwrap_or(if rel == "recommended" { "" } else { &rel });
    let name = value.to_ascii_lowercase();
    if numeric(value) {
        return match rel {
            "extensioninstallforcelist" => {
                let (id, url) = data.split_once(';').unwrap_or((data, ""));
                Class {
                    extension_ids: vec![id.trim().to_string()],
                    store: url.trim().is_empty() || store_update(url),
                    ..Class::of("force_install", true, true)
                }
            }
            "extensioninstallsources" => Class::of("install_sources", true, true),
            "extensioninstallallowlist" | "extensioninstallwhitelist" => Class::of("allow", false, false),
            "extensioninstallblocklist" | "extensioninstallblacklist" => Class::of("block", false, false),
            "restoreonstartupurls" => Class::of("startup", true, true),
            _ => Class::of("other", false, false),
        };
    }
    if !rel.is_empty() {
        return Class::of("other", false, false);
    }
    match name.as_str() {
        "extensionsettings" => {
            let ids = installed_by_settings(data);
            Class {
                flagged: !ids.is_empty(),
                removable: !ids.is_empty(),
                extension_ids: ids,
                ..Class::of("extension_settings", false, false)
            }
        }
        "defaultsearchproviderenabled" => Class::of("search", false, true),
        n if n.starts_with("defaultsearchprovider") => Class::of("search", true, true),
        "homepagelocation" => Class::of("homepage", true, true),
        "homepageisnewtabpage" => Class::of("homepage", false, true),
        "restoreonstartup" => Class::of("startup", number == Some(4), true),
        "newtabpagelocation" => Class::of("new_tab", true, true),
        "proxysettings" => {
            let lower = data.to_ascii_lowercase();
            Class::of(
                "proxy",
                lower.contains("fixed_servers") || lower.contains("pac_script"),
                true,
            )
        }
        "proxymode" => Class::of(
            "proxy",
            !matches!(
                data.trim().to_ascii_lowercase().as_str(),
                "direct" | "system" | "auto_detect"
            ),
            true,
        ),
        "proxyserver" | "proxypacurl" | "proxybypasslist" => Class::of("proxy", !data.trim().is_empty(), true),
        "proxyservermode" => Class::of("proxy", number == Some(2), true),
        "developertoolsavailability" => {
            let off = number == Some(2);
            Class::of("devtools", off, off)
        }
        "safebrowsingenabled" | "safebrowsingprotectionlevel" | "smartscreenenabled" | "smartscreenpuaenabled" => {
            let off = number == Some(0);
            Class::of("safe_browsing", off, off)
        }
        _ => Class::of("other", false, false),
    }
}

/// A Firefox policy in the registry, by its key below `Mozilla\Firefox`, value name and data.
pub fn classify_firefox(rel: &str, value: &str, data: &str, number: Option<u64>) -> Class {
    let rel = rel.to_ascii_lowercase();
    let name = value.to_ascii_lowercase();
    match (rel.as_str(), name.as_str()) {
        ("extensions\\install", _) if numeric(value) => Class {
            store: data.to_ascii_lowercase().contains("addons.mozilla.org"),
            ..Class::of("force_install", true, true)
        },
        ("extensions\\locked", _) if numeric(value) => Class {
            extension_ids: vec![data.trim().to_string()],
            ..Class::of("force_install", true, true)
        },
        ("", "extensionsettings") => {
            let ids = installed_by_settings(data);
            Class {
                flagged: !ids.is_empty(),
                removable: !ids.is_empty(),
                extension_ids: ids,
                ..Class::of("extension_settings", false, false)
            }
        }
        ("homepage", "url") => Class::of("homepage", true, true),
        ("homepage", "startpage" | "locked") => Class::of("homepage", false, true),
        ("homepage\\additional", _) if numeric(value) => Class::of("startup", true, true),
        ("searchengines", "default") => Class::of("search", true, true),
        (r, _) if r.starts_with("searchengines\\add") => Class::of("search", true, false),
        ("proxy", "mode") => Class::of(
            "proxy",
            !matches!(
                data.trim().to_ascii_lowercase().as_str(),
                "none" | "system" | "autodetect"
            ),
            true,
        ),
        ("proxy", "locked") => Class::of("proxy", false, true),
        ("proxy", _) => Class::of("proxy", !data.trim().is_empty(), true),
        ("", "disabledevelopertools") => {
            let off = number == Some(1);
            Class::of("devtools", off, off)
        }
        _ => Class::of("other", false, false),
    }
}

/// The policy's name as the browsers document it ("ExtensionInstallForcelist", "Homepage.URL").
pub(super) fn policy_name(rel: &str, value: &str) -> String {
    let rel = if rel.eq_ignore_ascii_case("recommended") {
        ""
    } else if rel
        .get(..12)
        .is_some_and(|head| head.eq_ignore_ascii_case("recommended\\"))
    {
        rel.get(12..).unwrap_or("")
    } else {
        rel
    };
    let dotted = rel.replace('\\', ".");
    if numeric(value) && !dotted.is_empty() {
        dotted
    } else if dotted.is_empty() {
        value.to_string()
    } else {
        format!("{dotted}.{value}")
    }
}

fn clip(text: &str) -> String {
    crate::lenient::take(text, MAX_DATA).to_string()
}

/// Registry data as text.
fn data_text(data: &RegData) -> (String, Option<u64>) {
    match data {
        RegData::Int(n) => (n.to_string(), Some(*n)),
        RegData::Multi(items) => (items.join("; "), None),
        other => (other.as_text(), None),
    }
}

/// Every value below a key, with its path below `base` ("" for the key itself), at most 3 levels down.
fn walk(hive: Hive, key: &str, rel: &str, depth: usize, out: &mut Vec<(String, String, RegData)>) {
    for (name, data) in winreg::values(hive, key, View::V64) {
        if out.len() >= MAX_POLICY_VALUES {
            return;
        }
        if name.is_empty() && data == RegData::None {
            continue;
        }
        out.push((rel.to_string(), name, data));
    }
    if depth >= 3 {
        return;
    }
    for sub in winreg::subkeys(hive, key, View::V64) {
        let child_rel = if rel.is_empty() {
            sub.clone()
        } else {
            format!(r"{rel}\{sub}")
        };
        walk(hive, &format!(r"{key}\{sub}"), &child_rel, depth + 1, out);
    }
}

/// The browsers' policies: registry values under each root, then Firefox's policies.json files.
pub fn read_policies(roots: &[PolicyRoot], firefox_dirs: &[PathBuf]) -> Vec<Policy> {
    let mut out = Vec::new();
    for root in roots {
        for (browser, vendor) in POLICY_VENDORS {
            let base = format!(r"{}\{vendor}", root.key);
            let mut values = Vec::new();
            walk(root.hive(), &base, "", 0, &mut values);
            for (rel, value, data) in values {
                let (shown, number) = data_text(&data);
                let class = if browser == "Firefox" {
                    classify_firefox(&rel, &value, &shown, number)
                } else {
                    classify_chromium(&rel, &value, &shown, number)
                };
                let key = if rel.is_empty() {
                    format!(r"{}\{vendor}", root.path())
                } else {
                    format!(r"{}\{vendor}\{rel}", root.path())
                };
                out.push(Policy {
                    id: format!("{key}|{value}"),
                    key,
                    name: policy_name(&rel, &value),
                    value,
                    browser: browser.to_string(),
                    scope: if root.machine { "machine" } else { "user" }.to_string(),
                    data: clip(&shown),
                    kind: class.kind.to_string(),
                    flagged: class.flagged,
                    extension_ids: class.extension_ids,
                    store: class.store,
                    removable: class.removable,
                });
            }
        }
    }
    for dir in firefox_dirs {
        out.extend(firefox_file_policies(&dir.join(r"distribution\policies.json")));
    }
    out
}

/// Firefox's policies.json. Shown only: Vigil does not edit this file (it sits in Program Files,
/// and a mistake there stops Firefox from starting).
pub fn firefox_file_policies(path: &Path) -> Vec<Policy> {
    let file = path.to_string_lossy().into_owned();
    let Some(root) = read_json(&file, 4 * 1024 * 1024) else {
        return Vec::new();
    };
    let Some(policies) = root.at("policies").as_object() else {
        return Vec::new();
    };
    let compact = |value: &Value| match value {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    };
    let mut out = Vec::new();
    let mut add = |where_: String, name: &str, data: &Value, class: Class| {
        out.push(Policy {
            id: format!("{file}|{where_}"),
            key: file.clone(),
            value: where_,
            browser: "Firefox".into(),
            scope: "file".into(),
            name: name.to_string(),
            data: clip(&compact(data)),
            kind: class.kind.to_string(),
            flagged: class.flagged,
            extension_ids: class.extension_ids,
            store: class.store,
            removable: false,
        });
    };
    for (name, value) in policies {
        match name.as_str() {
            "Extensions" => {
                for (part, ids) in [("Install", false), ("Locked", true)] {
                    for (i, item) in list(value.at(part)).iter().enumerate() {
                        let item_text = compact(item);
                        let class = Class {
                            extension_ids: if ids { vec![item_text.clone()] } else { Vec::new() },
                            store: !ids && item_text.to_ascii_lowercase().contains("addons.mozilla.org"),
                            ..Class::of("force_install", true, false)
                        };
                        add(
                            format!("Extensions.{part}[{i}]"),
                            &format!("Extensions.{part}"),
                            item,
                            class,
                        );
                    }
                }
                if value.at("Uninstall").is_array() {
                    add(
                        "Extensions.Uninstall".into(),
                        "Extensions.Uninstall",
                        value.at("Uninstall"),
                        Class::of("other", false, false),
                    );
                }
            }
            "ExtensionSettings" => {
                let ids = installed_by_settings(&value.to_string());
                let class = Class {
                    flagged: !ids.is_empty(),
                    extension_ids: ids,
                    ..Class::of("extension_settings", false, false)
                };
                add(name.clone(), name, value, class);
            }
            "Homepage" => {
                if !value.at("URL").is_null() {
                    add(
                        "Homepage.URL".into(),
                        "Homepage.URL",
                        value.at("URL"),
                        Class::of("homepage", true, false),
                    );
                }
                for (i, item) in list(value.at("Additional")).iter().enumerate() {
                    add(
                        format!("Homepage.Additional[{i}]"),
                        "Homepage.Additional",
                        item,
                        Class::of("startup", true, false),
                    );
                }
                if !value.at("StartPage").is_null() {
                    add(
                        "Homepage.StartPage".into(),
                        "Homepage.StartPage",
                        value.at("StartPage"),
                        Class::of("homepage", false, false),
                    );
                }
            }
            "SearchEngines" => {
                if !value.at("Default").is_null() {
                    add(
                        "SearchEngines.Default".into(),
                        "SearchEngines.Default",
                        value.at("Default"),
                        Class::of("search", true, false),
                    );
                }
                for (i, item) in list(value.at("Add")).iter().enumerate() {
                    add(
                        format!("SearchEngines.Add[{i}]"),
                        "SearchEngines.Add",
                        item,
                        Class::of("search", true, false),
                    );
                }
            }
            "Proxy" => {
                let mode = text(value.at("Mode")).to_ascii_lowercase();
                let flagged = !matches!(mode.as_str(), "" | "none" | "system" | "autodetect")
                    || !value.at("HTTPProxy").is_null()
                    || !value.at("AutoConfigURL").is_null();
                add(name.clone(), name, value, Class::of("proxy", flagged, false));
            }
            "DisableDeveloperTools" => {
                let off = value == &Value::Bool(true);
                add(name.clone(), name, value, Class::of("devtools", off, false));
            }
            _ => add(name.clone(), name, value, Class::of("other", false, false)),
        }
    }
    out
}
