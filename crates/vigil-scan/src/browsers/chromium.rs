//! Chromium browsers: profiles, extensions and why each is there or off.

use crate::lenient::{Get, as_integral, list, lower, rx, text, truthy};
use crate::ntpath::join;
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use vigil_i18n::tl;

use super::{
    Extension, MAX_HOSTS, MAX_JSON, all_sites, chrome_id, file_name, is_host, read_json, store_update, strings,
    version_key,
};

rx!(MSG_RE, r"^__MSG_(.+)__$");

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
/// `posture/inventory.rs` matches the policy, unpacked and external values by prefix.
pub(super) fn chrome_location(location: &Value) -> &'static str {
    match as_integral(location) {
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
    }
}

/// Windows FILETIME microseconds since 1601 (as Chromium writes them) -> Unix ms.
fn chromium_time(value: &Value) -> i64 {
    let micros = match value {
        Value::String(s) => s.trim().parse::<i64>().unwrap_or(0),
        other => as_integral(other).unwrap_or(0),
    };
    if micros <= 0 {
        return 0;
    }
    (micros / 1000 - 11_644_473_600_000).max(0)
}

/// What a permission set allows, as flags (most worrying first).
pub(super) fn permission_flags(permissions: &BTreeSet<String>, hosts: &BTreeSet<String>) -> Vec<String> {
    let has = |name: &str| permissions.iter().any(|p| p.eq_ignore_ascii_case(name));
    let every_site = hosts.iter().any(|h| all_sites(h));
    let mut out = Vec::new();
    if every_site {
        out.push("all_sites");
    }
    if has("history") || has("topSites") || has("sessions") {
        out.push("history");
    }
    if has("tabs") || has("webNavigation") {
        out.push("tabs");
    }
    if has("cookies") {
        out.push("cookies");
    }
    let dnr = has("declarativeNetRequest") || has("declarativeNetRequestWithHostAccess");
    if has("webRequest") || has("webRequestBlocking") || (dnr && every_site) {
        out.push("web_request");
    }
    if has("nativeMessaging") {
        out.push("native");
    }
    if has("debugger") {
        out.push("debugger");
    }
    if has("proxy") {
        out.push("proxy");
    }
    if has("management") {
        out.push("management");
    }
    out.into_iter().map(str::to_string).collect()
}

/// The flags of where an extension came from.
pub(super) fn source_flags(source: &str, update_url: &str) -> Vec<String> {
    let out: &[&str] = match source {
        "policy" => &["policy"],
        "outside_store" => &["outside_store"],
        "unpacked" => &["unpacked"],
        "external" if !update_url.is_empty() && !store_update(update_url) => &["external", "outside_store"],
        "external" => &["external"],
        _ => &[],
    };
    out.iter().map(|s| s.to_string()).collect()
}

/// The profiles of a Chromium user data folder: (folder, folder name, name shown by the browser).
pub(super) fn chromium_profiles(root: &Path) -> Vec<(PathBuf, String, String)> {
    let state = read_json(&root.join("Local State").to_string_lossy(), MAX_JSON);
    let names = state
        .as_ref()
        .map(|s| s.at("profile").at("info_cache").clone())
        .unwrap_or(Value::Null);
    let display = |folder: &str| {
        let name = text(names.at(folder).at("name"));
        if name.is_empty() { folder.to_string() } else { name }
    };
    let mut out = Vec::new();
    // Opera keeps its only profile in the user data folder itself.
    if root.join("Preferences").is_file() {
        out.push((root.to_path_buf(), file_name(root), "Default".to_string()));
    }
    let mut folders: BTreeSet<String> = BTreeSet::new();
    if let Ok(entries) = std::fs::read_dir(root) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name == "Default" || name.to_ascii_lowercase().starts_with("profile ") {
                folders.insert(name);
            }
        }
    }
    if let Some(cache) = names.as_object() {
        folders.extend(cache.keys().cloned());
    }
    for folder in folders {
        let dir = root.join(&folder);
        let lower = folder.to_ascii_lowercase();
        if lower == "system profile" || lower == "guest profile" || !dir.join("Preferences").is_file() {
            continue;
        }
        let shown = display(&folder);
        out.push((dir, folder, shown));
    }
    out
}

/// `extensions.settings` of a profile, Secure Preferences and Preferences merged.
fn chromium_settings(dir: &Path) -> BTreeMap<String, Map<String, Value>> {
    let mut settings: BTreeMap<String, Map<String, Value>> = BTreeMap::new();
    for prefs in ["Secure Preferences", "Preferences"] {
        let Some(found) = read_json(&dir.join(prefs).to_string_lossy(), MAX_JSON) else {
            continue;
        };
        if let Some(entries) = found.at("extensions").at("settings").as_object() {
            for (id, info) in entries {
                if let Some(info) = info.as_object() {
                    settings.entry(id.clone()).or_default().extend(info.clone());
                }
            }
        }
    }
    settings
}

/// Disable reasons as Chromium records them: a bit mask, or (newer versions) a list of the bits.
pub(super) fn chromium_disable_mask(value: &Value) -> u64 {
    match value {
        Value::Array(items) => items
            .iter()
            .filter_map(as_integral)
            .fold(0u64, |mask, bit| mask | bit.max(0) as u64),
        other => as_integral(other).map_or(0, |n| n.max(0) as u64),
    }
}

/// Chromium's `disable_reason` bits as keys.
pub fn chromium_disable_reasons(mask: u64) -> Vec<String> {
    const KNOWN: [(u64, &str); 10] = [
        (1, "user"),
        (1 << 1, "permissions"),
        (1 << 4, "sideload"),
        (1 << 5, "not_verified"),
        (1 << 6, "not_verified"),
        (1 << 7, "flagged"),
        (1 << 8, "corrupted"),
        (1 << 11, "external"),
        (1 << 14, "policy"),
        (1 << 19, "unsupported_manifest"),
    ];
    let mut out: Vec<String> = Vec::new();
    let mut rest = mask;
    for (bit, key) in KNOWN {
        if mask & bit != 0 {
            rest &= !bit;
            if !out.iter().any(|k| k == key) {
                out.push(key.to_string());
            }
        }
    }
    if rest != 0 {
        out.push("other".into());
    }
    out
}

/// Chromium's ManifestLocation as a source ("store", "external", "policy"...).
pub fn chromium_source(location: Option<i64>, from_store: bool, update_url: &str) -> &'static str {
    match location {
        Some(1) if from_store || store_update(update_url) => "store",
        Some(1) => "outside_store",
        Some(2 | 3 | 6) => "external",
        Some(4 | 8) => "unpacked",
        Some(5 | 10) => "component",
        Some(7 | 9) => "policy",
        _ => "unknown",
    }
}

/// The best icon of a manifest: the smallest PNG of at least 32 pixels (else the largest), when it
/// is a file inside the extension's folder.
fn chromium_icon(manifest: &Map<String, Value>, ext_dir: &Path) -> String {
    let Some(icons) = manifest.at("icons").as_object() else {
        return String::new();
    };
    let mut sizes: Vec<(u32, String)> = icons
        .iter()
        .filter_map(|(size, path)| Some((size.parse::<u32>().ok()?, path.as_str()?.to_string())))
        .collect();
    sizes.sort();
    let pick = sizes
        .iter()
        .find(|(size, _)| *size >= 32)
        .or_else(|| sizes.last())
        .map(|(_, path)| path.clone());
    let Some(relative) = pick else {
        return String::new();
    };
    let relative = relative.trim_start_matches(['/', '\\']);
    if relative.contains("..") || relative.contains(':') || !relative.to_ascii_lowercase().ends_with(".png") {
        return String::new();
    }
    let path = ext_dir.join(relative.replace('/', "\\"));
    if path.is_file() {
        path.to_string_lossy().into_owned()
    } else {
        String::new()
    }
}

/// What the browser recorded about the store listing: (flagged by the store, no longer listed).
fn chromium_store_state(info: &Map<String, Value>) -> (bool, bool) {
    let blocked = ["blacklist_state", "blocklist_state"]
        .iter()
        .any(|k| as_integral(info.at(k)).is_some_and(|n| (1..=4).contains(&n)));
    let cws = if info.at("cws-info").is_object() {
        info.at("cws-info")
    } else {
        info.at("cws_info")
    };
    let violation = as_integral(cws.at("violation_type")).is_some_and(|n| n > 0);
    let gone = cws.is_object()
        && (cws.at("is_present") == &Value::Bool(false)
            || cws.at("is_live") == &Value::Bool(false)
            || cws.at("unpublished_long_ago") == &Value::Bool(true));
    (blocked || violation, gone)
}

pub(super) fn chromium_profile(
    browser: &str,
    dir: &Path,
    folder: &str,
    profile: &str,
    account: &str,
) -> Vec<Extension> {
    let settings = chromium_settings(dir);
    let ext_root = dir.join("Extensions");
    let mut ids: BTreeSet<String> = settings.keys().cloned().collect();
    if let Ok(entries) = std::fs::read_dir(&ext_root) {
        ids.extend(entries.flatten().map(|e| e.file_name().to_string_lossy().into_owned()));
    }
    let empty = Map::new();
    let mut out = Vec::new();
    for id in ids {
        if !chrome_id(&id) {
            continue;
        }
        let info = settings.get(&id).unwrap_or(&empty);
        let location = as_integral(info.at("location"));
        // The newest version folder; unpacked extensions name their own folder.
        let mut versions: Vec<PathBuf> = std::fs::read_dir(ext_root.join(&id))
            .map(|entries| {
                entries
                    .flatten()
                    .map(|e| e.path())
                    .filter(|p| p.is_dir() && !file_name(p).starts_with('.'))
                    .collect()
            })
            .unwrap_or_default();
        versions.sort_by_key(|p| version_key(&file_name(p)));
        let ext_dir = versions
            .pop()
            .or_else(|| info.at("path").as_str().map(PathBuf::from).filter(|p| p.is_absolute()));
        let manifest = ext_dir
            .as_ref()
            .and_then(|d| read_json(&d.join("manifest.json").to_string_lossy(), 4 * 1024 * 1024))
            .and_then(|m| m.as_object().cloned())
            .or_else(|| info.at("manifest").as_object().cloned())
            .unwrap_or_default();
        if manifest.is_empty() && location.is_none() {
            continue; // what is left of an extension already removed
        }
        let dir_text = ext_dir
            .as_ref()
            .map(|d| d.to_string_lossy().into_owned())
            .unwrap_or_default();
        let name = localized(&manifest, &dir_text, &text(manifest.at("name")));
        let description = localized(&manifest, &dir_text, &text(manifest.at("description")));

        let mut permissions: BTreeSet<String> = BTreeSet::new();
        let mut hosts: BTreeSet<String> = BTreeSet::new();
        for p in strings(manifest.at("permissions")) {
            if is_host(&p) {
                hosts.insert(p);
            } else {
                permissions.insert(p);
            }
        }
        hosts.extend(strings(manifest.at("host_permissions")));
        for script in list(manifest.at("content_scripts")) {
            hosts.extend(strings(script.at("matches")));
        }
        let active = info.at("active_permissions");
        permissions.extend(strings(active.at("api")));
        hosts.extend(strings(active.at("explicit_host")));
        hosts.extend(strings(active.at("scriptable_host")));

        let mask = chromium_disable_mask(info.at("disable_reasons"));
        let state_off = as_integral(info.at("state")) == Some(0);
        let mut disable_reasons = chromium_disable_reasons(mask);
        if state_off && disable_reasons.is_empty() {
            disable_reasons.push("user".into());
        }
        let update_url = text(manifest.at("update_url"));
        let from_store = info.at("from_webstore") == &Value::Bool(true);
        let source = chromium_source(location, from_store, &update_url);
        let manifest_version = as_integral(manifest.at("manifest_version")).map_or(0, |n| n.clamp(0, 9) as u32);
        let (store_flagged, delisted) = chromium_store_state(info);

        let mut flags = source_flags(source, &update_url);
        flags.extend(permission_flags(&permissions, &hosts));
        if manifest_version == 2 {
            flags.push("mv2".into());
        }
        if store_flagged || mask & (1 << 7) != 0 {
            flags.insert(0, "store_flagged".into());
        }
        if delisted {
            flags.push("delisted".into());
        }
        let installed_ms = {
            let first = chromium_time(info.at("first_install_time"));
            if first > 0 {
                first
            } else {
                chromium_time(info.at("install_time"))
            }
        };
        let icon = ext_dir
            .as_ref()
            .map(|d| chromium_icon(&manifest, d))
            .unwrap_or_default();
        out.push(Extension {
            key: format!("{browser}|{account}|{folder}|{id}"),
            browser: browser.to_string(),
            profile: profile.to_string(),
            profile_dir: folder.to_string(),
            account: account.to_string(),
            name: if name.trim().is_empty() { id.clone() } else { name },
            id,
            version: text(manifest.at("version")),
            description: crate::lenient::take(&description, 300).to_string(),
            enabled: mask == 0 && !state_off,
            disable_reasons,
            installed_ms,
            source: source.to_string(),
            update_url,
            manifest_version,
            permissions: permissions.into_iter().collect(),
            hosts: hosts.into_iter().take(MAX_HOSTS).collect(),
            flags,
            path_exists: ext_dir.as_ref().is_some_and(|d| d.is_dir()),
            path: dir_text,
            icon,
            component: source == "component",
            origin: chrome_location(info.at("location")),
            from_store: info.at("from_webstore").as_bool(),
        });
    }
    out
}
