//! Firefox profiles and their extensions.

use crate::collect::read_text;
use crate::lenient::{Get, as_integral, list, text};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use super::chromium::{permission_flags, source_flags};
use super::{Extension, MAX_HOSTS, MAX_JSON, file_name, read_json, same_path, strings};
use vigil_i18n::tl;

/// The profiles listed in Firefox's profiles.ini (or found in its Profiles folder): (folder,
/// folder name, profile name).
pub(super) fn firefox_profiles(base: &Path) -> Vec<(PathBuf, String, String)> {
    let mut out: Vec<(PathBuf, String, String)> = Vec::new();
    if let Ok(ini) = read_text(&base.join("profiles.ini")) {
        let mut section: BTreeMap<String, String> = BTreeMap::new();
        let mut sections: Vec<BTreeMap<String, String>> = Vec::new();
        for line in ini.lines().map(str::trim) {
            if line.starts_with('[') {
                if !section.is_empty() {
                    sections.push(std::mem::take(&mut section));
                }
                section.insert("[".into(), line.to_ascii_lowercase());
            } else if let Some((k, v)) = line.split_once('=') {
                section.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
        }
        sections.push(section);
        for s in sections {
            if !s.get("[").is_some_and(|h| h.starts_with("[profile")) {
                continue;
            }
            let Some(path) = s.get("path") else { continue };
            let dir = if s.get("isrelative").is_some_and(|v| v == "1") {
                base.join(path.replace('/', "\\"))
            } else {
                PathBuf::from(path)
            };
            if dir.is_dir() && !out.iter().any(|(d, _, _)| same_path(d, &dir)) {
                let folder = file_name(&dir);
                let name = s.get("name").cloned().unwrap_or_else(|| folder.clone());
                out.push((dir, folder, name));
            }
        }
    }
    if let Ok(entries) = std::fs::read_dir(base.join("Profiles")) {
        for entry in entries.flatten() {
            let dir = entry.path();
            if dir.is_dir() && !out.iter().any(|(d, _, _)| same_path(d, &dir)) {
                let folder = file_name(&dir);
                out.push((dir, folder.clone(), folder));
            }
        }
    }
    out
}

/// Firefox's install location as a source.
pub fn firefox_source(location: &str, hidden: bool, policy: bool, signed: bool, from_amo: bool) -> &'static str {
    let location = location.to_ascii_lowercase();
    if hidden
        || location == "app-builtin"
        || location.starts_with("app-system-defaults")
        || location == "app-system-addons"
    {
        return "component";
    }
    if policy {
        return "policy";
    }
    if location == "app-temporary" {
        return "unpacked";
    }
    if location.starts_with("winreg-") || location.starts_with("app-system-") || location == "app-global" {
        return "external";
    }
    if signed && from_amo { "store" } else { "outside_store" }
}

pub(super) fn firefox_profile(dir: &Path, folder: &str, profile: &str, account: &str) -> Vec<Extension> {
    let Some(data) = read_json(&dir.join("extensions.json").to_string_lossy(), MAX_JSON) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for addon in list(data.at("addons")) {
        if addon.at("type").as_str() != Some("extension") {
            continue;
        }
        let id = text(addon.at("id"));
        if id.is_empty() {
            continue;
        }
        let locale = addon.at("defaultLocale");
        let name = text(locale.at("name"));
        let signed_state = as_integral(addon.at("signedState")).unwrap_or(0);
        let signed = signed_state > 0;
        let source_uri = text(addon.at("sourceURI"));
        let install_source = text(addon.at("installTelemetryInfo").at("source"));
        let from_amo = source_uri.to_ascii_lowercase().contains("addons.mozilla.org") || install_source == "amo";
        let hidden = addon.at("hidden") == &Value::Bool(true);
        let source = firefox_source(
            &text(addon.at("location")),
            hidden,
            install_source == "enterprise-policy",
            signed,
            from_amo,
        );

        let permissions: BTreeSet<String> = strings(addon.at("userPermissions").at("permissions"))
            .into_iter()
            .collect();
        let hosts: BTreeSet<String> = strings(addon.at("userPermissions").at("origins")).into_iter().collect();
        let user_off = addon.at("userDisabled") == &Value::Bool(true);
        let app_off = addon.at("appDisabled") == &Value::Bool(true);
        let soft_off = addon.at("softDisabled") == &Value::Bool(true);
        let blocked = as_integral(addon.at("blocklistState")).is_some_and(|n| n > 0);
        let mut disable_reasons = Vec::new();
        if user_off {
            disable_reasons.push("user".to_string());
        }
        if app_off {
            disable_reasons.push(if signed { "incompatible" } else { "not_verified" }.to_string());
        }
        if soft_off || blocked {
            disable_reasons.push("flagged".to_string());
        }
        let active = addon.at("active") != &Value::Bool(false);

        let mut flags = source_flags(source, &source_uri);
        flags.extend(permission_flags(&permissions, &hosts));
        if !signed && source != "component" {
            flags.push("not_signed".into());
        }
        if soft_off || blocked {
            flags.insert(0, "store_flagged".into());
        }
        let path = text(addon.at("path"));
        out.push(Extension {
            key: format!("Firefox|{account}|{folder}|{id}"),
            browser: "Firefox".into(),
            profile: profile.to_string(),
            profile_dir: folder.to_string(),
            account: account.to_string(),
            name: if name.trim().is_empty() { id.clone() } else { name },
            id,
            version: text(addon.at("version")),
            description: crate::lenient::take(&text(locale.at("description")), 300).to_string(),
            enabled: active && !user_off && !app_off && !soft_off,
            disable_reasons,
            installed_ms: as_integral(addon.at("installDate")).unwrap_or(0).max(0),
            source: source.to_string(),
            update_url: source_uri,
            manifest_version: as_integral(addon.at("manifestVersion")).map_or(0, |n| n.clamp(0, 9) as u32),
            permissions: permissions.into_iter().collect(),
            hosts: hosts.into_iter().take(MAX_HOSTS).collect(),
            flags,
            path_exists: !path.is_empty() && Path::new(&path).exists(),
            path,
            icon: String::new(),
            component: source == "component",
            origin: match source {
                "policy" => tl!("forced by policy"),
                "unpacked" => tl!("unpacked (developer mode)"),
                _ if !signed => tl!("not signed by Mozilla"),
                "external" => tl!("external (registry)"),
                _ => tl!("signed by Mozilla"),
            },
            from_store: None,
        });
    }
    out
}
