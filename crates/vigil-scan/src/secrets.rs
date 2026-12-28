//! Secrets left in the clear: passwords and keys in the PowerShell history, in Windows setup and
//! Group Policy leftovers, in a few well-known registry values, and in files in the user's own
//! folders (`.env`, cloud credentials, private keys without a passphrase, password lists...).
//!
//! Everything here is READ-ONLY and bounded: a fixed list of places, depth 2 under the user's
//! folders, files up to 1 MB, a total budget of files and bytes. Links (reparse points) and cloud
//! placeholders are never opened, so the scan does not download anything from OneDrive and friends.
//!
//! **A secret's value is never kept.** Each line is matched in memory and only the place (path,
//! line numbers, registry value name) and the kind of secret leave this module. The fixed masked
//! form of a kind (`sk-…`, `AKIA…`) comes from the kind, never from the text that was read, so the
//! report, the HTML page, the AI payload and the MCP tools cannot receive a value: it is not there.

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{Map, Value, json};
use vigil_i18n::tr;

use crate::lenient::{Get, list, str_of, text, truthy};
use crate::model::{Flag, Item};

mod files;
mod kinds;
#[cfg(test)]
mod tests;

#[cfg(test)]
pub(crate) use files::private_key_found;
pub(crate) use files::{Budget, FileKind, Found, file_found, gpp_found, unattend_found};
use files::{candidates, openable, read_text, scan_lines};
pub(crate) use kinds::{line_kinds, mask, mask_values};

pub(crate) const SECTION: &str = "secrets";

/// The most read from one file (the end of a longer PowerShell history).
const FILE_LIMIT: u64 = 1024 * 1024;
/// Directory entries looked at, files opened and bytes read in one scan.
const MAX_ENTRIES: usize = 20_000;
const MAX_FILES: usize = 400;
const MAX_BYTES: u64 = 16 * 1024 * 1024;
/// Line numbers kept per file.
const MAX_LINES: usize = 10;

// Windows file attributes of cloud files that are not on disk: opening them would download them.
const ATTR_OFFLINE: u32 = 0x1000;
const ATTR_RECALL_ON_OPEN: u32 = 0x40000;
const ATTR_RECALL_ON_DATA_ACCESS: u32 = 0x400000;

// --------------------------------------------------------------------------- where to look

/// The places one scan looks at. Tests build their own with temporary folders.
#[derive(Debug, Default, Clone)]
pub(crate) struct Places {
    /// PowerShell history files and the account they belong to ("" for the current user).
    pub histories: Vec<(PathBuf, String)>,
    /// Windows setup answer files.
    pub setup_files: Vec<PathBuf>,
    /// Folders holding Group Policy preference files.
    pub gpp_roots: Vec<PathBuf>,
    /// Folders of the current user and how deep to look in each.
    pub user_roots: Vec<(PathBuf, usize)>,
    /// Whether the registry values are read.
    pub registry: bool,
}

/// PowerShell history files in a roaming AppData folder.
fn history_files(roaming: &Path) -> Vec<PathBuf> {
    let folder = roaming.join(r"Microsoft\Windows\PowerShell\PSReadLine");
    let mut out: Vec<PathBuf> = fs::read_dir(&folder)
        .map(|entries| {
            entries
                .flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.file_name()
                        .is_some_and(|n| n.to_string_lossy().to_lowercase().ends_with("_history.txt"))
                })
                .collect()
        })
        .unwrap_or_default();
    out.sort();
    out
}

#[cfg(windows)]
fn known_folder(id: &windows::core::GUID) -> Option<PathBuf> {
    use windows::Win32::System::Com::CoTaskMemFree;
    use windows::Win32::UI::Shell::{KF_FLAG_DEFAULT, SHGetKnownFolderPath};
    // SAFETY: the GUID outlives the call; the returned buffer is read once and freed with
    // CoTaskMemFree, as the API requires, on success.
    unsafe {
        let path = SHGetKnownFolderPath(id, KF_FLAG_DEFAULT, None).ok()?;
        let text = path.to_string().ok();
        CoTaskMemFree(Some(path.0 as *const core::ffi::c_void));
        text.filter(|t| !t.is_empty()).map(PathBuf::from)
    }
}

/// The places of this computer and its current user.
fn this_computer(elevated: bool) -> Places {
    let mut places = Places {
        registry: true,
        ..Places::default()
    };
    let appdata = crate::ntpath::known("APPDATA");
    if !appdata.is_empty() {
        for file in history_files(Path::new(&appdata)) {
            places.histories.push((file, String::new()));
        }
    }
    if elevated {
        for home in crate::browsers::other_homes() {
            for file in history_files(&home.roaming) {
                places.histories.push((file, home.account.clone()));
            }
        }
    }

    let windir = crate::ntpath::WINDIR.clone();
    let system_drive = {
        let d = crate::ntpath::known("SystemDrive");
        if d.is_empty() { "C:".to_string() } else { d }
    };
    let win = Path::new(&windir);
    for relative in [
        r"Panther\unattend.xml",
        r"Panther\Unattend\Unattend.xml",
        r"Panther\autounattend.xml",
        r"System32\sysprep\unattend.xml",
        r"System32\sysprep\sysprep.xml",
        r"System32\sysprep\Panther\unattend.xml",
        r"System32\sysprep.inf",
    ] {
        places.setup_files.push(win.join(relative));
    }
    let drive = PathBuf::from(format!(r"{system_drive}\"));
    for name in [
        "unattend.xml",
        "autounattend.xml",
        r"sysprep\sysprep.xml",
        r"sysprep\sysprep.inf",
    ] {
        places.setup_files.push(drive.join(name));
    }

    let program_data = crate::ntpath::known("ProgramData");
    if !program_data.is_empty() {
        places
            .gpp_roots
            .push(Path::new(&program_data).join(r"Microsoft\Group Policy\History"));
    }
    places.gpp_roots.push(win.join(r"SYSVOL\domain\Policies"));
    places.gpp_roots.push(win.join(r"SYSVOL\sysvol"));

    let profile = crate::ntpath::known("USERPROFILE");
    if !profile.is_empty() {
        let home = PathBuf::from(&profile);
        places.user_roots.push((home.clone(), 0));
        for dot in [".ssh", ".aws", ".azure", ".config", ".docker"] {
            places.user_roots.push((home.join(dot), 2));
        }
        #[cfg(windows)]
        let folders = {
            use windows::Win32::UI::Shell::{FOLDERID_Desktop, FOLDERID_Documents, FOLDERID_Downloads};
            [
                known_folder(&FOLDERID_Desktop).unwrap_or_else(|| home.join("Desktop")),
                known_folder(&FOLDERID_Documents).unwrap_or_else(|| home.join("Documents")),
                known_folder(&FOLDERID_Downloads).unwrap_or_else(|| home.join("Downloads")),
            ]
        };
        #[cfg(not(windows))]
        let folders = [home.join("Desktop"), home.join("Documents"), home.join("Downloads")];
        for folder in folders {
            if !places.user_roots.iter().any(|(p, _)| *p == folder) {
                places.user_roots.push((folder, 2));
            }
        }
    }
    places
}

// --------------------------------------------------------------------------- collecting

fn entry(source: &str, path: &str, exposure: &str, found: &Found, extra: Vec<(&str, Value)>) -> Value {
    let mut map = Map::new();
    map.insert("source".into(), json!(source));
    map.insert("path".into(), json!(path));
    map.insert("exposure".into(), json!(exposure));
    map.insert("kinds".into(), json!(found.kinds));
    map.insert("lines".into(), json!(found.lines));
    map.insert("count".into(), json!(found.count));
    for (key, value) in extra {
        map.insert(key.into(), value);
    }
    Value::Object(map)
}

/// Group Policy preference XML files under a root (bounded walk, links never followed).
fn gpp_files(root: &Path, depth: usize, budget: &mut Budget, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    let mut folders = Vec::new();
    for entry in entries.flatten() {
        if !budget.entry() {
            return;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        let path = entry.path();
        if meta.file_type().is_symlink() {
            budget.skipped_links += 1;
        } else if meta.is_dir() {
            if depth > 0 && openable(&meta, budget) {
                folders.push(path);
            }
        } else if path
            .extension()
            .is_some_and(|e| e.to_string_lossy().eq_ignore_ascii_case("xml"))
        {
            out.push(path);
        }
    }
    folders.sort();
    for folder in folders {
        gpp_files(&folder, depth - 1, budget, out);
    }
}

/// Registry values that hold a password: Winlogon's automatic sign-in, VNC servers and PuTTY
/// proxy passwords. Only the value's place is kept.
fn registry_entries() -> Vec<Value> {
    use crate::winreg::{self, Hive, View};
    let single = |kind: &'static str| {
        let mut found = Found::default();
        found.add(&[kind], None);
        found
    };
    let mut out = Vec::new();
    let winlogon = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
    for view in [View::V64, View::V32] {
        let stored = winreg::value(Hive::Hklm, winlogon, "DefaultPassword", view).is_some_and(|v| v.truthy());
        if stored {
            let auto = winreg::value(Hive::Hklm, winlogon, "AutoAdminLogon", view)
                .map(|v| v.as_text())
                .unwrap_or_default();
            out.push(entry(
                "registry",
                &format!(r"HKLM\{winlogon}\DefaultPassword"),
                "shared",
                &single("winlogon_password"),
                vec![("auto_sign_in", json!(auto.trim() == "1"))],
            ));
            break;
        }
    }
    let vnc: [(Hive, &str, &str); 7] = [
        (Hive::Hklm, r"SOFTWARE\RealVNC\WinVNC4", "Password"),
        (Hive::Hklm, r"SOFTWARE\RealVNC\vncserver", "Password"),
        (Hive::Hklm, r"SOFTWARE\TightVNC\Server", "Password"),
        (Hive::Hkcu, r"Software\TightVNC\Server", "Password"),
        (Hive::Hklm, r"SOFTWARE\ORL\WinVNC3", "Password"),
        (Hive::Hkcu, r"Software\ORL\WinVNC3", "Password"),
        (Hive::Hklm, r"SOFTWARE\TigerVNC\WinVNC4", "Password"),
    ];
    for (hive, key, name) in vnc {
        if winreg::value(hive, key, name, View::V64).is_some_and(|v| v.truthy()) {
            let root = if matches!(hive, Hive::Hklm) { "HKLM" } else { "HKCU" };
            let exposure = if matches!(hive, Hive::Hklm) { "shared" } else { "user" };
            out.push(entry(
                "registry",
                &format!(r"{root}\{key}\{name}"),
                exposure,
                &single("vnc_password"),
                vec![],
            ));
        }
    }
    let putty = r"Software\SimonTatham\PuTTY\Sessions";
    for session in winreg::subkeys(Hive::Hkcu, putty, View::V64) {
        let key = format!(r"{putty}\{session}");
        if winreg::value(Hive::Hkcu, &key, "ProxyPassword", View::V64).is_some_and(|v| v.truthy()) {
            out.push(entry(
                "registry",
                &format!(r"HKCU\{key}\ProxyPassword"),
                "user",
                &single("putty_proxy"),
                vec![("session", json!(session))],
            ));
        }
    }
    out
}

/// Looks at every place and returns what to put in `sysconfig.secrets`.
pub(crate) fn collect_from(places: &Places, elevated: bool) -> Value {
    let mut budget = Budget::default();
    let mut entries: Vec<Value> = Vec::new();

    for (path, account) in &places.histories {
        let Some((text, complete)) = read_text(path, true, &mut budget) else {
            continue;
        };
        let found = scan_lines(&text, complete, line_kinds);
        if !found.is_empty() {
            let mut extra = vec![("partial", json!(!complete))];
            if !account.is_empty() {
                extra.push(("account", json!(account)));
            }
            entries.push(entry("ps_history", &path.to_string_lossy(), "user", &found, extra));
        }
    }

    for path in &places.setup_files {
        let Some((text, _)) = read_text(path, false, &mut budget) else {
            continue;
        };
        let found = unattend_found(&text);
        if !found.is_empty() {
            entries.push(entry("setup_file", &path.to_string_lossy(), "shared", &found, vec![]));
        }
    }

    let mut gpp = Vec::new();
    for root in &places.gpp_roots {
        gpp_files(root, 8, &mut budget, &mut gpp);
    }
    for path in gpp {
        let Some((text, _)) = read_text(&path, false, &mut budget) else {
            continue;
        };
        let found = gpp_found(&text);
        if !found.is_empty() {
            entries.push(entry("group_policy", &path.to_string_lossy(), "shared", &found, vec![]));
        }
    }

    if places.registry {
        entries.extend(registry_entries());
    }

    let mut files = Vec::new();
    for (root, depth) in &places.user_roots {
        if *depth == 0 {
            // The profile folder itself: only the files directly in it.
            candidates(root, 0, &mut budget, &mut files);
        } else if fs::symlink_metadata(root).is_ok_and(|m| m.is_dir() && openable(&m, &mut budget)) {
            candidates(root, *depth, &mut budget, &mut files);
        }
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));
    files.dedup_by(|a, b| a.0 == b.0);
    for (path, kind) in files {
        let found = if kind == FileKind::Kdbx {
            // A password database is reported by its presence; it is never opened.
            file_found(kind, "")
        } else {
            let Some((text, _)) = read_text(&path, false, &mut budget) else {
                continue;
            };
            file_found(kind, &text)
        };
        if !found.is_empty() {
            entries.push(entry("user_file", &path.to_string_lossy(), "user", &found, vec![]));
        }
    }

    let mut notes = Vec::new();
    if !elevated {
        notes.push(json!({"area": tr!("secrets in the clear"), "message":
            tr!("other accounts' PowerShell history was not checked (it needs administrator rights)")}));
    }
    if budget.exhausted {
        notes.push(json!({"area": tr!("secrets in the clear"), "message":
            tr!("the search for secrets in files stopped at its limit; some files were not read")}));
    }
    json!({
        "elevated": elevated,
        "entries": entries,
        "stats": {
            "entries_seen": budget.entries,
            "files_read": budget.files,
            "bytes_read": budget.bytes,
            "skipped_links": budget.skipped_links,
            "skipped_cloud_files": budget.skipped_cloud,
            "limit_reached": budget.exhausted,
        },
        "notes": notes,
    })
}

/// `sysconfig.secrets` for this computer.
pub(crate) fn collect(elevated: bool) -> Value {
    collect_from(&this_computer(elevated), elevated)
}

// --------------------------------------------------------------------------- judging

fn file_name(path: &str) -> String {
    crate::ntpath::basename(path).to_string()
}

/// Files of one topic in the user's folders shown one by one up to this many.
const GROUP_FROM: usize = 5;
/// Paths listed in a grouped finding.
const GROUP_PATHS: usize = 50;

/// One finding for many files of the same topic: the highest score, every kind, the paths.
fn grouped(topic: &'static str, group: Vec<Item>) -> Item {
    let count = group.len();
    let title = match topic {
        "secret_private_key" => tr!("Private keys without a passphrase: {0} files", count),
        "secret_password_list" => tr!("Files that look like lists of passwords: {0}", count),
        _ => tr!("Files that keep a password or key in the clear: {0}", count),
    };
    let best = group
        .iter()
        .max_by_key(|i| i.score)
        .map(|i| i.subtitle.clone())
        .unwrap_or_default();
    let score = group
        .iter()
        .flat_map(|i| i.flags.iter())
        .map(|f| f.weight)
        .max()
        .unwrap_or(0);
    let mut kinds: Vec<Value> = Vec::new();
    let mut paths: Vec<Value> = Vec::new();
    for item in &group {
        for kind in list(item.facts.at("kinds")) {
            if !kinds.contains(kind) {
                kinds.push(kind.clone());
            }
        }
        if paths.len() < GROUP_PATHS {
            paths.push(item.facts.at("path").clone());
        }
    }
    let mut item = Item::new("config", title, &best);
    item.facts.insert("topic".into(), json!(topic));
    item.facts.insert("category".into(), json!("secrets"));
    item.facts.insert("exposure".into(), json!("user"));
    item.facts.insert("kinds".into(), json!(kinds));
    item.facts.insert("files".into(), json!(count));
    item.facts.insert("paths".into(), json!(paths));
    item.add_flag(Flag::new(topic, score, best));
    item.rescore();
    item
}

/// One finding per place. The facts hold the place, the kinds (as fixed masks) and line numbers.
pub(crate) fn items(raw: &Value) -> Vec<Item> {
    let section = raw.at("sysconfig").at(SECTION);
    let mut items = Vec::new();
    let mut databases: Vec<String> = Vec::new();
    // Files in the user's folders, by topic: more than GROUP_FROM of one topic become one finding
    // (a developer's projects can hold dozens of test keys or .env files).
    let mut files: std::collections::BTreeMap<&'static str, Vec<Item>> = std::collections::BTreeMap::new();
    for e in list(section.at("entries")) {
        let source = str_of(e.at("source"));
        let path = text(e.at("path"));
        let kinds: Vec<String> = list(e.at("kinds")).iter().map(str_of).collect();
        if kinds.iter().all(|k| k == "password_database") {
            databases.push(path);
            continue;
        }
        let masks: Vec<&str> = kinds.iter().map(|k| mask(k)).collect();
        let shared = str_of(e.at("exposure")) == "shared";
        let has = |k: &str| kinds.iter().any(|x| x == k);
        let cloud = kinds.iter().any(|k| {
            matches!(
                k.as_str(),
                "aws_key"
                    | "aws_credentials"
                    | "github_token"
                    | "slack_token"
                    | "openai_key"
                    | "anthropic_key"
                    | "azure_key"
                    | "azure_tokens"
                    | "npm_token"
                    | "docker_credentials"
                    | "private_key"
                    | "git_credentials"
                    | "bearer_token"
            )
        });
        let (topic, title, score, about) = match source.as_str() {
            "setup_file" => (
                "secret_shared",
                tr!("Windows setup file keeps a password: {0}", file_name(&path)),
                60,
                tr!(
                    "any user of this computer can read this setup file, and the password in it is only encoded, not encrypted"
                ),
            ),
            "group_policy" => (
                "secret_shared",
                tr!("Group Policy file keeps a password: {0}", file_name(&path)),
                60,
                tr!(
                    "the cpassword in this file is encrypted with a key Microsoft published, so anyone who can read the file can read the password"
                ),
            ),
            "registry" if has("winlogon_password") => (
                "secret_shared",
                tr!("Windows keeps the password for automatic sign-in in the registry"),
                60,
                tr!("the DefaultPassword value is stored in plain text where every user of this computer can read it"),
            ),
            "registry" if has("vnc_password") => (
                "secret_registry",
                tr!("VNC password stored in the registry"),
                if shared { 40 } else { 30 },
                tr!(
                    "VNC stores its password with a fixed, publicly known key, so anyone who can read the value can recover it"
                ),
            ),
            "registry" => (
                "secret_registry",
                tr!("PuTTY keeps a proxy password: {0}", str_of(e.at("session"))),
                20,
                tr!("PuTTY stores proxy passwords in the registry in plain text"),
            ),
            "ps_history" => (
                "secret_history",
                tr!("Passwords or keys in the PowerShell history: {0}", file_name(&path)),
                if cloud { 30 } else { 25 },
                tr!(
                    "PowerShell saves every command you type in this file, including passwords and keys written on the command line"
                ),
            ),
            _ if has("private_key") => (
                "secret_private_key",
                tr!("Private key without a passphrase: {0}", file_name(&path)),
                30,
                tr!("anyone or any program that copies this file can use the key; it is not protected by a passphrase"),
            ),
            _ if has("rdp_password") => (
                "secret_file",
                tr!("Remote Desktop file keeps a password: {0}", file_name(&path)),
                15,
                tr!(
                    "the password is encrypted for your account only, but anyone who uses your account can connect with it"
                ),
            ),
            _ if has("password_list") => (
                "secret_password_list",
                tr!("File that looks like a list of passwords: {0}", file_name(&path)),
                25,
                tr!("a text file named like a password list; passwords kept in plain files are easy to steal"),
            ),
            _ => (
                "secret_file",
                tr!("File keeps a password or key in the clear: {0}", file_name(&path)),
                if cloud { 30 } else { 25 },
                tr!("this file holds a password, token or key in plain text; any program you run can read it"),
            ),
        };
        let mut facts = Map::new();
        facts.insert("topic".into(), json!(topic));
        facts.insert("category".into(), json!("secrets"));
        facts.insert("path".into(), json!(path));
        facts.insert("kinds".into(), json!(masks));
        facts.insert("exposure".into(), json!(if shared { "shared" } else { "user" }));
        let lines = list(e.at("lines"));
        if !lines.is_empty() {
            facts.insert("lines".into(), json!(lines));
        }
        facts.insert("count".into(), e.at("count").clone());
        if truthy(e.at("partial")) {
            facts.insert("partial".into(), json!(true));
        }
        for key in ["account", "session", "auto_sign_in"] {
            if !e.at(key).is_null() {
                facts.insert(key.into(), e.at(key).clone());
            }
        }
        let mut item = Item::new("config", &title, &about);
        item.facts = facts;
        item.add_flag(Flag::new(topic, score, about));
        item.rescore();
        if source == "user_file" {
            files.entry(topic).or_default().push(item);
        } else {
            items.push(item);
        }
    }
    for (topic, group) in files {
        if group.len() <= GROUP_FROM {
            items.extend(group);
        } else {
            items.push(grouped(topic, group));
        }
    }
    if !databases.is_empty() {
        let mut item = Item::new(
            "config",
            tr!("Password databases (KeePass): {0}", databases.len()),
            tr!("for your information: these files are encrypted by their own master password"),
        );
        item.facts.insert("topic".into(), json!("password_database"));
        item.facts.insert("category".into(), json!("secrets"));
        item.facts.insert("paths".into(), json!(databases));
        item.rescore();
        items.push(item);
    }
    items
}
