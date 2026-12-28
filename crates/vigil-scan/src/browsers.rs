//! Browser extensions and browser policies, read live for the Browser extensions page.
//!
//! READ-ONLY: files are only read, the registry only queried, and nothing goes over the network.
//!
//! Chromium-family browsers (Chrome, Edge, Brave, Vivaldi, Chromium, Opera, Opera GX) keep each
//! profile's extensions in `Preferences` / `Secure Preferences` (`extensions.settings`) and in
//! `Extensions\<id>\<version>\manifest.json`; Firefox keeps them in each profile's
//! `extensions.json`. Browser policies live under `SOFTWARE\Policies` (for the machine and for the
//! user) and, for Firefox, in `distribution\policies.json` next to the browser.
//!
//! One reader for the page and for the scan ([`inventory`]): the profiles' names, where each
//! extension came from, why it is turned off, when it was installed, what its permissions allow,
//! and the policies that force or redirect things.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use vigil_i18n::tl;

use crate::collect::read_text;
use crate::lenient::list;
use crate::ntpath::known;
use crate::winreg::{self, Hive, RegData, View};

mod chromium;
mod firefox;
mod policies;
#[cfg(test)]
mod tests;

pub use chromium::{chromium_disable_reasons, chromium_source};
use chromium::{chromium_profile, chromium_profiles};
pub use firefox::firefox_source;
use firefox::{firefox_profile, firefox_profiles};
pub use policies::{
    Class, classify_chromium, classify_firefox, firefox_file_policies, installed_by_settings, read_policies,
};

/// Chromium-family browsers: (name, kept under %APPDATA% rather than %LOCALAPPDATA%, user data folder).
const CHROMIUM: [(&str, bool, &str); 7] = [
    ("Chrome", false, r"Google\Chrome\User Data"),
    ("Edge", false, r"Microsoft\Edge\User Data"),
    ("Brave", false, r"BraveSoftware\Brave-Browser\User Data"),
    ("Vivaldi", false, r"Vivaldi\User Data"),
    ("Chromium", false, r"Chromium\User Data"),
    ("Opera", true, r"Opera Software\Opera Stable"),
    ("Opera GX", true, r"Opera Software\Opera GX Stable"),
];

/// Browsers that read policies, and their key under `SOFTWARE\Policies`.
pub const POLICY_VENDORS: [(&str, &str); 4] = [
    ("Chrome", r"Google\Chrome"),
    ("Edge", r"Microsoft\Edge"),
    ("Brave", r"BraveSoftware\Brave"),
    ("Firefox", r"Mozilla\Firefox"),
];

/// Update addresses of the official extension stores (Chrome Web Store, Edge Add-ons, Opera add-ons).
const STORE_UPDATES: [&str; 5] = [
    "clients2.google.com/service/update2/crx",
    "update.googleapis.com/service/update2",
    "edge.microsoft.com/extensionwebstorebase/",
    "extension-updates.opera.com/",
    "addons.opera.com/",
];

const MAX_JSON: u64 = 64 * 1024 * 1024;
const MAX_HOSTS: usize = 40;
const MAX_POLICY_VALUES: usize = 600;
const MAX_DATA: usize = 500;

// --------------------------------------------------------------------------- data

/// One extension of one browser profile.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Extension {
    /// `browser|account|profile folder|id`: names the extension in requests.
    pub key: String,
    pub browser: String,
    /// The profile's name as the browser shows it ("Person 1", "Work", "default-release").
    pub profile: String,
    /// The profile's folder ("Default", "Profile 1", "abcd1234.default-release").
    pub profile_dir: String,
    /// Empty for the account Vigil runs as; another account's profile folder name otherwise.
    pub account: String,
    pub id: String,
    pub name: String,
    pub version: String,
    pub description: String,
    pub enabled: bool,
    /// Why the browser turned it off: "user", "permissions", "not_verified", "flagged", "corrupted",
    /// "sideload", "external", "policy", "unsupported_manifest", "incompatible", "other".
    pub disable_reasons: Vec<String>,
    /// When it was installed (Unix ms; 0 when unknown).
    pub installed_ms: i64,
    /// "store", "outside_store", "external", "policy", "unpacked", "component" or "unknown".
    pub source: String,
    pub update_url: String,
    /// 2 or 3 for Chromium browsers; 0 when unknown.
    pub manifest_version: u32,
    /// API permissions ("tabs", "cookies"...).
    pub permissions: Vec<String>,
    /// Sites it may read and change (`<all_urls>`, `https://*.example.com/*`...), at most 40.
    pub hosts: Vec<String>,
    /// What deserves a look: "all_sites", "history", "tabs", "cookies", "web_request", "native",
    /// "debugger", "proxy", "management", "policy", "outside_store", "external", "unpacked", "mv2",
    /// "not_signed", "store_flagged", "delisted".
    pub flags: Vec<String>,
    /// Its folder (Chromium) or its file or folder (Firefox).
    pub path: String,
    pub path_exists: bool,
    /// A PNG icon from its own folder, when there is one.
    pub icon: String,
    /// Part of the browser itself (hidden on the page unless asked for).
    pub component: bool,
    /// Where it came from as the report says it; `posture/inventory.rs` matches these words.
    #[serde(skip)]
    pub origin: &'static str,
    /// What a Chromium browser recorded about its own store (`None` when nothing).
    #[serde(skip)]
    pub from_store: Option<bool>,
}

/// One browser policy value.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Policy {
    /// `key|value`: names the policy in requests.
    pub id: String,
    /// The registry key (`HKLM\SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist`), or the
    /// path of Firefox's policies.json.
    pub key: String,
    /// The value name ("1", "HomepageLocation"), or where it sits in policies.json.
    pub value: String,
    pub browser: String,
    /// "machine", "user" or "file".
    pub scope: String,
    /// The policy's name ("ExtensionInstallForcelist", "Homepage.URL").
    pub name: String,
    /// What it is set to, as text (at most 500 characters).
    pub data: String,
    /// "force_install", "extension_settings", "install_sources", "allow", "block", "search",
    /// "homepage", "startup", "new_tab", "proxy", "devtools", "safe_browsing" or "other".
    pub kind: String,
    /// What adware and malware set: forcing extensions, redirecting search, home page, startup pages
    /// or the new tab, a proxy, no developer tools, no Safe Browsing / SmartScreen.
    pub flagged: bool,
    /// Extensions it forces (ids), when it names them.
    pub extension_ids: Vec<String>,
    /// A forced extension that updates from the official store.
    pub store: bool,
    /// Vigil can remove it (a registry value it knows, set to the value that weakens the browser).
    pub removable: bool,
}

/// A browser that has at least one profile on this computer.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BrowserInfo {
    pub name: String,
    pub profiles: usize,
    /// Extensions, browser components left out.
    pub extensions: usize,
}

/// What the page shows.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BrowserData {
    pub extensions: Vec<Extension>,
    pub policies: Vec<Policy>,
    pub browsers: Vec<BrowserInfo>,
    /// Other accounts' profiles were read too (only when elevated).
    pub other_accounts: bool,
}

// --------------------------------------------------------------------------- sources

/// The folders of one account: `%LOCALAPPDATA%` and `%APPDATA%`.
#[derive(Debug, Clone, Default)]
pub struct Home {
    pub local: PathBuf,
    pub roaming: PathBuf,
    /// Empty for the account Vigil runs as; the account's profile folder name otherwise.
    pub account: String,
}

impl Home {
    /// The account Vigil runs as.
    pub fn current() -> Option<Home> {
        let (local, roaming) = (known("LOCALAPPDATA"), known("APPDATA"));
        (!local.is_empty() && !roaming.is_empty()).then(|| Home {
            local: local.into(),
            roaming: roaming.into(),
            account: String::new(),
        })
    }
}

/// A key whose subkeys are the browsers' policies (`SOFTWARE\Policies`).
#[derive(Debug, Clone)]
pub struct PolicyRoot {
    /// HKLM (every user) or HKCU (this user).
    pub machine: bool,
    pub key: String,
}

impl PolicyRoot {
    fn hive(&self) -> Hive {
        if self.machine { Hive::Hklm } else { Hive::Hkcu }
    }

    /// `HKLM\SOFTWARE\Policies`.
    pub fn path(&self) -> String {
        format!(r"{}\{}", self.hive().short(), self.key)
    }
}

/// Where to read from.
#[derive(Debug, Clone, Default)]
pub struct Sources {
    pub homes: Vec<Home>,
    pub policy_roots: Vec<PolicyRoot>,
    /// Firefox install folders whose `distribution\policies.json` is read.
    pub firefox_dirs: Vec<PathBuf>,
}

impl Sources {
    /// This computer: the account Vigil runs as (and the other accounts when asked, which needs
    /// administrator rights to read their folders), the machine's and this user's policies, and
    /// the usual Firefox install folders.
    pub fn live(other_accounts: bool) -> Sources {
        let mut homes: Vec<Home> = Home::current().into_iter().collect();
        if other_accounts {
            homes.extend(other_homes());
        }
        let policies = r"SOFTWARE\Policies".to_string();
        let mut firefox_dirs: Vec<PathBuf> = Vec::new();
        for var in ["ProgramFiles", "ProgramFiles(x86)"] {
            let base = known(var);
            let dir = Path::new(&base).join("Mozilla Firefox");
            if !base.is_empty() && !firefox_dirs.iter().any(|d| same_path(d, &dir)) {
                firefox_dirs.push(dir);
            }
        }
        Sources {
            homes,
            policy_roots: vec![
                PolicyRoot {
                    machine: true,
                    key: policies.clone(),
                },
                PolicyRoot {
                    machine: false,
                    key: policies,
                },
            ],
            firefox_dirs,
        }
    }
}

fn same_path(a: &Path, b: &Path) -> bool {
    a.to_string_lossy().eq_ignore_ascii_case(&b.to_string_lossy())
}

/// `%SystemDrive%\Users\jdoe` -> `C:\Users\jdoe` (the scan's own expansion: Windows' folders, not
/// the environment).
fn expand_env(text: &str) -> String {
    crate::cmdline::expand_env(text)
}

/// The profile folders of the other accounts of this computer (from ProfileList).
pub fn other_homes() -> Vec<Home> {
    let own = known("USERPROFILE");
    let list_key = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";
    let mut out = Vec::new();
    for sid in winreg::subkeys(Hive::Hklm, list_key, View::V64) {
        if !sid.starts_with("S-1-5-21-") || sid.ends_with(".bak") {
            continue;
        }
        let key = format!(r"{list_key}\{sid}");
        let Some(RegData::Str(raw)) = winreg::value(Hive::Hklm, &key, "ProfileImagePath", View::V64) else {
            continue;
        };
        let path = expand_env(raw.trim());
        if path.is_empty() || path.eq_ignore_ascii_case(&own) || !Path::new(&path).is_dir() {
            continue;
        }
        let base = PathBuf::from(&path);
        let account = base
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| sid.clone());
        out.push(Home {
            local: base.join(r"AppData\Local"),
            roaming: base.join(r"AppData\Roaming"),
            account,
        });
    }
    out
}

// --------------------------------------------------------------------------- reading

/// Everything the page shows, read now.
pub fn read(sources: &Sources) -> BrowserData {
    let policies = read_policies(&sources.policy_roots, &sources.firefox_dirs);
    let mut extensions = Vec::new();
    let mut browsers: BTreeMap<&'static str, BrowserInfo> = BTreeMap::new();
    for home in &sources.homes {
        for (browser, roaming, folder) in CHROMIUM {
            let root = (if roaming { &home.roaming } else { &home.local }).join(folder);
            if !root.is_dir() {
                continue;
            }
            for (dir, folder_name, display) in chromium_profiles(&root) {
                let found = chromium_profile(browser, &dir, &folder_name, &display, &home.account);
                let info = browsers.entry(browser).or_default();
                info.profiles += 1;
                info.extensions += found.iter().filter(|e| !e.component).count();
                extensions.extend(found);
            }
        }
        for (dir, folder_name, display) in firefox_profiles(&home.roaming.join(r"Mozilla\Firefox")) {
            let found = firefox_profile(&dir, &folder_name, &display, &home.account);
            let info = browsers.entry("Firefox").or_default();
            info.profiles += 1;
            info.extensions += found.iter().filter(|e| !e.component).count();
            extensions.extend(found);
        }
    }
    mark_forced(&mut extensions, &policies);
    extensions.sort_by(|a, b| {
        (
            a.browser.as_str(),
            a.account.as_str(),
            a.profile_dir.as_str(),
            a.name.to_lowercase(),
        )
            .cmp(&(
                b.browser.as_str(),
                b.account.as_str(),
                b.profile_dir.as_str(),
                b.name.to_lowercase(),
            ))
            .then(a.id.cmp(&b.id))
    });
    BrowserData {
        extensions,
        policies,
        browsers: browsers
            .into_iter()
            .map(|(name, info)| BrowserInfo {
                name: name.to_string(),
                ..info
            })
            .collect(),
        other_accounts: sources.homes.iter().any(|h| !h.account.is_empty()),
    }
}

/// The extensions as the scan's inventory lists them: this account's and, with administrator
/// rights, the other accounts'.
pub(crate) fn inventory(elevated: bool) -> Vec<Value> {
    let data = read(&Sources::live(elevated));
    data.extensions.iter().filter(|e| !e.component).map(record).collect()
}

fn record(ext: &Extension) -> Value {
    let forced = ext.flags.iter().any(|flag| flag == "policy");
    let known = |text: &str| if text.is_empty() { Value::Null } else { json!(text) };
    json!({
        "browser": ext.browser,
        "profile": ext.profile_dir,
        "id": ext.id,
        "name": ext.name,
        "version": ext.version,
        "description": ext.description,
        "enabled": ext.enabled,
        "origin": if forced { tl!("forced by policy") } else { ext.origin },
        "from_webstore": ext.from_store,
        "update_url": known(&ext.update_url),
        "permissions": ext.permissions,
        "hosts": ext.hosts.iter().take(25).collect::<Vec<_>>(),
        "path": known(&ext.path),
    })
}

/// Extensions a policy forces get the "policy" flag, whatever their own record says.
fn mark_forced(extensions: &mut [Extension], policies: &[Policy]) {
    let forced: BTreeSet<(String, String)> = policies
        .iter()
        .filter(|p| p.kind == "force_install" || p.kind == "extension_settings")
        .flat_map(|p| p.extension_ids.iter().map(|id| (p.browser.clone(), id.to_lowercase())))
        .collect();
    for ext in extensions {
        if forced.contains(&(ext.browser.clone(), ext.id.to_lowercase())) && !ext.flags.iter().any(|f| f == "policy") {
            ext.flags.insert(0, "policy".into());
        }
    }
}

/// The JSON of a file no larger than `max_bytes`; `None` when it is not there or is not JSON.
fn read_json(path: &str, max_bytes: u64) -> Option<Value> {
    let metadata = std::fs::metadata(path).ok()?;
    if metadata.len() > max_bytes {
        return None;
    }
    serde_json::from_str(&read_text(Path::new(path)).ok()?).ok()
}

/// Text items of a JSON list.
fn strings(value: &Value) -> Vec<String> {
    list(value)
        .iter()
        .filter_map(|v| v.as_str().map(str::to_string))
        .collect()
}

fn file_name(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// A Chromium extension id: 32 letters from a to p.
fn chrome_id(text: &str) -> bool {
    text.len() == 32 && text.bytes().all(|b| (b'a'..=b'p').contains(&b))
}

/// Numbers of a version folder name ("1.10.2_0" -> [1, 10, 2, 0]), for picking the newest.
fn version_key(name: &str) -> Vec<u64> {
    name.split(|c: char| !c.is_ascii_digit())
        .filter(|s| !s.is_empty())
        .map(|s| s.parse().unwrap_or(0))
        .collect()
}

/// A host pattern that matches every site.
pub fn all_sites(host: &str) -> bool {
    let host = host.trim().to_ascii_lowercase();
    if host == "<all_urls>" {
        return true;
    }
    let Some((scheme, rest)) = host.split_once("://") else {
        return false;
    };
    matches!(scheme, "*" | "http" | "https" | "ws" | "wss") && rest.starts_with("*/")
}

/// A permission entry that names sites rather than an API.
fn is_host(permission: &str) -> bool {
    permission.contains("://") || permission == "<all_urls>"
}

/// The update address of an official extension store.
pub fn store_update(url: &str) -> bool {
    let url = url.trim().to_ascii_lowercase();
    STORE_UPDATES.iter().any(|known| url.contains(known))
}
