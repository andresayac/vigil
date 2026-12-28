//! Installed programs and browser extensions.

use crate::lenient::{Get, is_false, list, lower, obj, or_empty, rx, str_of, text, truthy};
use crate::model::{Flag, Item};
use crate::privacy::scrub_secrets;
use crate::rules::{OBSOLETE_SOFTWARE, label_flags};
use serde_json::{Map, Value, json};
use vigil_i18n::tr;

use super::{facts, finish, sorted_strings};

rx!(CN_RE, r"CN=([^,]+)");

pub(crate) fn program_items(raw: &Value) -> Vec<Item> {
    let mut items = Vec::new();
    for prog in list(raw.at("programs")) {
        if truthy(prog.at("hidden")) {
            continue; // installer subcomponents (they do not appear in "Installed apps")
        }
        let name = text(prog.at("name"));
        let publisher = text(prog.at("publisher"));
        let version = text(prog.at("version"));
        let mut flags = label_flags(&[&name, &publisher]);
        if OBSOLETE_SOFTWARE.is_match(&name) {
            flags.push(Flag::new(
                "outdated_software",
                25,
                tr!("unsupported software or software with known security flaws"),
            ));
        }
        let installed = text(prog.at("installed"));
        let version_text = if version.is_empty() {
            String::new()
        } else {
            format!("v{version}")
        };
        let subtitle = [publisher.as_str(), version_text.as_str(), installed.as_str()]
            .into_iter()
            .filter(|x| !x.is_empty())
            .collect::<Vec<_>>()
            .join(" · ");
        let mut item = Item::new("program", name, subtitle);
        let uninstall = scrub_secrets(&text(prog.at("uninstall")));
        item.facts = facts(vec![
            ("publisher", or_empty(prog.at("publisher"))),
            ("version", or_empty(prog.at("version"))),
            ("installed", prog.at("installed").clone()),
            ("folder", prog.at("location").clone()),
            ("scope", prog.at("scope").clone()),
            ("origin", json!(tr!("classic installer"))),
            ("uninstall", json!(uninstall)),
            ("registry_key", prog.at("key").clone()),
        ]);
        let no_flags = flags.is_empty();
        let mut item = finish(item, flags);
        if no_flags && lower(&publisher).starts_with("microsoft") {
            item.trusted = true;
            item.what = tr!("Microsoft program");
        }
        items.push(item);
    }

    for app in list(raw.at("system").at("appx")) {
        let name = text(app.at("name"));
        let publisher_raw = text(app.at("publisher"));
        let publisher = CN_RE
            .captures(&publisher_raw)
            .and_then(|c| c.get(1).map(|m| m.as_str().to_string()))
            .unwrap_or_else(|| publisher_raw.clone());
        let kind = text(app.at("kind"));
        let origin = match kind.as_str() {
            "Store" => tr!("Microsoft Store"),
            "Developer" => tr!("MSIX package installed outside the Store"),
            "Enterprise" => tr!("enterprise package"),
            "None" => tr!("unsigned package"),
            "" => "package".to_string(),
            other => other.to_string(),
        };
        let mut flags = label_flags(&[&name]);
        if kind == "None" {
            flags.push(Flag::new(
                "unsigned_package",
                30,
                tr!("packaged app without a signature (developer mode)"),
            ));
        }
        let mut item = Item::new(
            "program",
            name,
            format!("{publisher} · v{} · {origin}", str_of(app.at("version"))),
        );
        item.facts = facts(vec![
            ("publisher", json!(publisher)),
            ("version", app.at("version").clone()),
            ("folder", app.at("location").clone()),
            ("origin", json!(origin)),
        ]);
        items.push(finish(item, flags));
    }
    items
}

const BROAD_HOSTS: &[&str] = &["<all_urls>", "*://*/*", "http://*/*", "https://*/*", "*://*/"];

const RISKY_PERMISSIONS: &[&str] = &["proxy", "debugger", "nativeMessaging", "management"];

// Update URLs of the official stores (Edge and Opera do not count as the Chrome "webstore").
rx!(
    STORE_UPDATE,
    r"(?i)clients2\.google\.com|edge\.microsoft\.com/extensionwebstorebase|extension-updates\.opera\.com|addons\.opera\.com|update\.vivaldi\.com"
);

pub(crate) fn extension_items(raw: &Value) -> Vec<Item> {
    // (browser, id) -> merged entry, in order of first appearance.
    type Merged = ((String, String), Map<String, Value>, Vec<Value>);
    let mut merged: Vec<Merged> = Vec::new();
    for ext in list(raw.at("extensions")) {
        let key = (text(ext.at("browser")), text(ext.at("id")));
        let position = match merged.iter().position(|(k, _, _)| *k == key) {
            Some(p) => p,
            None => {
                let mut entry = obj(ext).clone();
                entry.insert("profiles".into(), json!([]));
                merged.push((key, entry, Vec::new()));
                merged.len() - 1
            }
        };
        let (_, entry, profiles) = &mut merged[position];
        profiles.push(ext.at("profile").clone());
        let enabled = truthy(entry.at("enabled")) || truthy(ext.at("enabled"));
        entry.insert("enabled".into(), json!(enabled));
    }

    let mut items = Vec::new();
    for ((browser, ext_id), ext, profiles) in merged {
        let name = {
            let n = text(ext.at("name"));
            if n.is_empty() { ext_id.clone() } else { n }
        };
        let origin = text(ext.at("origin"));
        let permissions = if truthy(ext.at("permissions")) {
            ext.at("permissions").clone()
        } else {
            json!([])
        };
        let hosts = if truthy(ext.at("hosts")) {
            ext.at("hosts").clone()
        } else {
            json!([])
        };
        let enabled = truthy(ext.at("enabled"));
        let from_store = truthy(ext.at("from_webstore")) || STORE_UPDATE.is_match(&text(ext.at("update_url")));
        let mut flags = label_flags(&[&name]);
        // The literals compared against `origin` are the origin labels written by the collector
        // (CHROME_LOCATIONS and the Firefox add-on reader): both sides must change together.
        if origin.starts_with("forced by policy") {
            flags.push(Flag::new(
                "forced_extension",
                30,
                tr!("force-installed by a browser policy"),
            ));
        } else if origin.starts_with("unpacked") {
            flags.push(Flag::new(
                "unpacked_extension",
                20,
                tr!("loaded unpacked (developer mode)"),
            ));
        } else if origin.starts_with("external") && !from_store {
            flags.push(Flag::new(
                "external_extension",
                20,
                tr!("installed by an external program, not by the browser store"),
            ));
        } else if origin == "not signed by Mozilla" {
            flags.push(Flag::new("unsigned_extension", 25, tr!("not signed by Mozilla")));
        } else if is_false(ext.at("from_webstore")) && !from_store {
            flags.push(Flag::new(
                "off_store_extension",
                20,
                tr!("does not come from the official browser store"),
            ));
        }
        if list(&hosts)
            .iter()
            .any(|h| h.as_str().is_some_and(|h| BROAD_HOSTS.iter().any(|b| h.starts_with(b))))
        {
            flags.push(Flag::new(
                "all_sites_access",
                10,
                tr!("can read and modify every page you visit"),
            ));
        }
        let risky: Vec<String> = list(&permissions)
            .iter()
            .filter_map(|p| p.as_str())
            .filter(|p| RISKY_PERMISSIONS.contains(p))
            .map(str::to_string)
            .collect();
        if !risky.is_empty() {
            flags.push(Flag::new(
                "high_risk_permissions",
                10,
                tr!("high-risk permissions: {0}", risky.join(", ")),
            ));
        }
        if !enabled {
            flags = flags
                .into_iter()
                .map(|f| Flag::new(f.code, f.weight.div_euclid(2), f.text))
                .collect();
        }

        // The collector's origin labels stay in English for the comparisons above; people see them translated.
        let origin = tr!(origin.as_str());
        let subtitle = format!(
            "{browser} · v{} · {origin}{}",
            str_of(ext.at("version")),
            if enabled { String::new() } else { tr!(" · disabled") }
        );
        let profiles = sorted_strings(profiles.iter().filter(|p| truthy(p)));
        let mut item = Item::new("extension", name, subtitle);
        item.facts = facts(vec![
            ("browser", json!(browser)),
            ("ext_id", json!(ext_id)),
            ("version", ext.at("version").clone()),
            ("origin", json!(origin)),
            ("active", json!(enabled)),
            ("profiles", json!(profiles)),
            ("description", ext.at("description").clone()),
            ("permissions", permissions),
            ("sites", hosts),
            ("updates_from", ext.at("update_url").clone()),
            ("folder", ext.at("path").clone()),
        ]);
        let mut item = finish(item, flags);
        if !enabled && item.score == 0 {
            item.trusted = true;
            item.what = tr!("Disabled extension with no risk signals");
        }
        items.push(item);
    }
    items
}
