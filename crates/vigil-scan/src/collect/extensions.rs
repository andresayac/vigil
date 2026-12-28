//! Browser extensions, as the inventory lists them.

use crate::lenient::{Get, as_integral, eq_num, list, lower, rx, take, truthy};
use crate::ntpath::{basename, isabs, join};
use serde_json::{Map, Value, json};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use vigil_i18n::tl;

use super::autoruns::entry;
use super::powershell::read_text;

fn chromium_roots() -> Vec<(&'static str, String)> {
    let local = crate::ntpath::known("LOCALAPPDATA");
    let roaming = crate::ntpath::known("APPDATA");
    vec![
        ("Chrome", join(&local, &[r"Google\Chrome\User Data"])),
        ("Edge", join(&local, &[r"Microsoft\Edge\User Data"])),
        ("Brave", join(&local, &[r"BraveSoftware\Brave-Browser\User Data"])),
        ("Vivaldi", join(&local, &[r"Vivaldi\User Data"])),
        ("Chromium", join(&local, &[r"Chromium\User Data"])),
        ("Opera", join(&roaming, &[r"Opera Software\Opera Stable"])),
        ("Opera GX", join(&roaming, &[r"Opera Software\Opera GX Stable"])),
    ]
}

pub(crate) fn read_json(path: &str, max_bytes: u64) -> Option<Value> {
    let metadata = fs::metadata(path).ok()?;
    if metadata.len() > max_bytes {
        return None;
    }
    serde_json::from_str(&read_text(Path::new(path)).ok()?).ok()
}

rx!(MSG_RE, r"^__MSG_(.+)__$");

rx!(CHROME_ID, r"^[a-p]{32}$");

/// Resolves `__MSG_key__` names using the extension's `_locales` files.
pub(crate) fn localized(manifest: &Map<String, Value>, ext_dir: &str, value: &str) -> String {
    let Some(caps) = MSG_RE.captures(value) else {
        return value.to_string();
    };
    let key = lower(caps.get(1).map_or("", |m| m.as_str()));
    let default_locale = manifest
        .get("default_locale")
        .filter(|v| truthy(v))
        .map(crate::lenient::str_of);
    for locale in [
        default_locale,
        Some("en".into()),
        Some("en_US".into()),
        Some("es".into()),
    ]
    .into_iter()
    .flatten()
    {
        let path = join(ext_dir, &["_locales", &locale, "messages.json"]);
        if let Some(Value::Object(messages)) = read_json(&path, 4 * 1024 * 1024) {
            for (name, entry) in &messages {
                if lower(name) == key && entry.is_object() && truthy(entry.at("message")) {
                    return crate::lenient::str_of(entry.at("message"));
                }
            }
        }
    }
    value.to_string()
}

/// Chromium's ManifestLocation enum: 7 = external policy download, 8 = command line, 9 = external policy.
/// posture.rs matches the policy, unpacked and external values by prefix: keep both sides in sync.
pub(super) fn chrome_location(location: &Value) -> String {
    let label = match as_integral(location) {
        Some(1) => tl!("store"),
        Some(2) => tl!("external (preferences)"),
        Some(3) => tl!("external (registry)"),
        Some(4) => tl!("unpacked (developer mode)"),
        Some(5) => tl!("browser component"),
        Some(6) => tl!("external (download)"),
        Some(7 | 9) => tl!("forced by policy"),
        Some(8) => tl!("command line"),
        Some(10) => tl!("browser component (external)"),
        _ if location.is_null() => tl!("extensions folder"),
        _ => tl!("unknown"),
    };
    label.to_string()
}

fn strings(value: &Value) -> Vec<String> {
    list(value)
        .iter()
        .filter_map(|v| v.as_str().map(str::to_string))
        .collect()
}

/// Entries of a folder (not starting with a dot), as full paths.
fn folder_entries(folder: &str) -> Vec<String> {
    let Ok(entries) = fs::read_dir(folder) else {
        return Vec::new();
    };
    entries
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|name| !name.starts_with('.'))
        .map(|name| join(folder, &[&name]))
        .collect()
}

fn chromium_profile(browser: &str, profile_dir: &str) -> Vec<Value> {
    let mut settings: Vec<(String, Map<String, Value>)> = Vec::new();
    for prefs_name in ["Secure Preferences", "Preferences"] {
        let prefs = read_json(&join(profile_dir, &[prefs_name]), 64 * 1024 * 1024);
        if let Some(Value::Object(found)) = prefs.as_ref().map(|p| p.at("extensions").at("settings"))
            && prefs.as_ref().is_some_and(Value::is_object)
        {
            for (ext_id, info) in found {
                if let Value::Object(info) = info {
                    match settings.iter_mut().find(|(id, _)| id == ext_id) {
                        Some((_, existing)) => existing.extend(info.clone()),
                        None => settings.push((ext_id.clone(), info.clone())),
                    }
                }
            }
        }
    }

    let ext_root = join(profile_dir, &["Extensions"]);
    let mut ids: BTreeSet<String> = settings.iter().map(|(id, _)| id.clone()).collect();
    if let Ok(entries) = fs::read_dir(&ext_root) {
        ids.extend(entries.flatten().map(|e| e.file_name().to_string_lossy().into_owned()));
    }

    let empty = Map::new();
    let mut out = Vec::new();
    for ext_id in ids {
        if !CHROME_ID.is_match(&ext_id) {
            continue;
        }
        let info = settings
            .iter()
            .find(|(id, _)| *id == ext_id)
            .map_or(&empty, |(_, info)| info);
        let location = info.at("location");
        if eq_num(location, 5.0) || eq_num(location, 10.0) {
            continue; // internal browser components
        }
        let mut versions = folder_entries(&join(&ext_root, &[&ext_id]));
        versions.sort();
        let ext_dir = match versions.pop() {
            Some(newest) => Some(newest),
            None => info.at("path").as_str().filter(|p| isabs(p)).map(str::to_string),
        };
        let manifest = ext_dir
            .as_deref()
            .and_then(|dir| read_json(&join(dir, &["manifest.json"]), 4 * 1024 * 1024));
        let manifest = match manifest {
            Some(Value::Object(m)) => m,
            _ => info.at("manifest").as_object().cloned().unwrap_or_default(),
        };
        if manifest.is_empty() && location.is_null() {
            continue; // leftovers of an extension already uninstalled: nothing to analyze
        }
        let all_permissions = strings(manifest.at("permissions"));
        let mut hosts = strings(manifest.at("host_permissions"));
        hosts.extend(
            all_permissions
                .iter()
                .filter(|p| p.contains("://") || *p == "<all_urls>")
                .cloned(),
        );
        let permissions: BTreeSet<String> = all_permissions
            .into_iter()
            .filter(|p| !p.contains("://") && p != "<all_urls>")
            .collect();
        for script in list(manifest.at("content_scripts")) {
            if script.is_object() {
                hosts.extend(strings(script.at("matches")));
            }
        }
        let disabled = truthy(info.at("disable_reasons")) || eq_num(info.at("state"), 0.0);
        let dir = ext_dir.clone().unwrap_or_default();
        let name = localized(&manifest, &dir, &crate::lenient::text(manifest.at("name")));
        let description = localized(&manifest, &dir, &crate::lenient::text(manifest.at("description")));
        let hosts: Vec<String> = hosts
            .into_iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .take(25)
            .collect();
        out.push(entry(vec![
            ("browser", json!(browser)),
            ("profile", json!(basename(profile_dir))),
            ("id", json!(ext_id)),
            ("name", json!(if name.is_empty() { ext_id.clone() } else { name })),
            ("version", json!(crate::lenient::text(manifest.at("version")))),
            ("description", json!(take(&description, 300))),
            ("enabled", json!(!disabled)),
            ("origin", json!(chrome_location(location))),
            ("from_webstore", info.at("from_webstore").clone()),
            ("update_url", manifest.at("update_url").clone()),
            ("permissions", json!(permissions.into_iter().collect::<Vec<_>>())),
            ("hosts", json!(hosts)),
            ("path", json!(ext_dir)),
        ]));
    }
    out
}

fn firefox_extensions() -> Vec<Value> {
    let mut out = Vec::new();
    let root = join(&crate::ntpath::known("APPDATA"), &[r"Mozilla\Firefox\Profiles"]);
    for profile_dir in folder_entries(&root) {
        let Some(data @ Value::Object(_)) = read_json(&join(&profile_dir, &["extensions.json"]), 64 * 1024 * 1024)
        else {
            continue;
        };
        for addon in list(data.at("addons")) {
            if !addon.is_object() || addon.at("type").as_str() != Some("extension") {
                continue;
            }
            let location = addon.get("location").map(crate::lenient::str_of).unwrap_or_default();
            if location.starts_with("app-") && addon.at("location").as_str() != Some("app-profile") {
                continue; // extensions built into Firefox
            }
            let locale = addon.at("defaultLocale");
            let perms = addon.at("userPermissions");
            let signed = addon.at("signedState");
            let id = crate::lenient::text(addon.at("id"));
            let name = {
                let n = crate::lenient::text(locale.at("name"));
                if n.is_empty() { id.clone() } else { n }
            };
            let mut permissions = strings(perms.at("permissions"));
            permissions.sort();
            let mut hosts = strings(perms.at("origins"));
            hosts.sort();
            hosts.truncate(25);
            let signed_ok = signed.as_i64().is_some_and(|s| s > 0);
            out.push(entry(vec![
                ("browser", json!("Firefox")),
                ("profile", json!(basename(&profile_dir))),
                ("id", json!(id)),
                ("name", json!(name)),
                ("version", json!(crate::lenient::text(addon.at("version")))),
                (
                    "description",
                    json!(take(&crate::lenient::text(locale.at("description")), 300)),
                ),
                (
                    "enabled",
                    json!(truthy(addon.at("active")) && !truthy(addon.at("userDisabled"))),
                ),
                // posture.rs compares against the unsigned value: keep both sides in sync.
                (
                    "origin",
                    json!(if signed_ok {
                        tl!("signed by Mozilla")
                    } else {
                        tl!("not signed by Mozilla")
                    }),
                ),
                ("from_webstore", Value::Null),
                ("update_url", addon.at("sourceURI").clone()),
                ("permissions", json!(permissions)),
                ("hosts", json!(hosts)),
                ("path", addon.at("path").clone()),
            ]));
        }
    }
    out
}

pub(crate) fn collect_extensions() -> Vec<Value> {
    let mut out = Vec::new();
    for (browser, root) in chromium_roots() {
        if !Path::new(&root).is_dir() {
            continue;
        }
        let mut profiles = Vec::new();
        if Path::new(&join(&root, &["Preferences"])).is_file() {
            profiles.push(root.clone());
        }
        let mut names: Vec<String> = folder_entries(&root)
            .iter()
            .map(|p| basename(p).to_string())
            .filter(|name| lower(name).starts_with("profile "))
            .collect();
        names.sort();
        for name in std::iter::once("Default".to_string()).chain(names) {
            let candidate = join(&root, &[&name]);
            if Path::new(&candidate).is_dir() {
                profiles.push(candidate);
            }
        }
        for profile_dir in profiles {
            out.extend(chromium_profile(browser, &profile_dir));
        }
    }
    out.extend(firefox_extensions());
    out
}
