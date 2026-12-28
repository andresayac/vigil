//! Startup entries of the registry and the Startup folders.

use crate::lenient::{lower, strip};
use crate::ntpath::{basename, dirname, join};
use crate::winreg::{self, Hive, RegData, View};
use serde_json::{Value, json};
use std::fs;
use std::path::Path;

const RUN_KEYS: &[(Hive, &str, View, Option<&str>)] = &[
    (
        Hive::Hklm,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        View::V64,
        Some("Run"),
    ),
    (
        Hive::Hklm,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        View::V32,
        Some("Run32"),
    ),
    (
        Hive::Hklm,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
        View::V64,
        None,
    ),
    (
        Hive::Hklm,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
        View::V32,
        None,
    ),
    (
        Hive::Hklm,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
        View::V64,
        None,
    ),
    (
        Hive::Hklm,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
        View::V32,
        None,
    ),
    (
        Hive::Hkcu,
        r"Software\Microsoft\Windows\CurrentVersion\Run",
        View::V64,
        Some("Run"),
    ),
    (
        Hive::Hkcu,
        r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
        View::V64,
        None,
    ),
    (
        Hive::Hkcu,
        r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
        View::V64,
        None,
    ),
    (
        Hive::Hkcu,
        r"Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run",
        View::V64,
        Some("Run32"),
    ),
];

const APPROVED: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved";

const WINLOGON: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";

const NT_WINDOWS: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows";

const IFEO: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";

const SILENT_EXIT: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit";

const ACTIVE_SETUP: &str = r"SOFTWARE\Microsoft\Active Setup\Installed Components";

pub(super) fn entry(pairs: Vec<(&str, Value)>) -> Value {
    Value::Object(pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}

pub(super) fn text_of(data: Option<&RegData>) -> String {
    data.map(RegData::as_text).unwrap_or_default()
}

/// Enabled/disabled state set from Task Manager (Startup apps tab).
fn approved_state(hive: Hive, kind: &str) -> Vec<(String, bool)> {
    winreg::values(hive, &format!("{APPROVED}\\{kind}"), View::V64)
        .into_iter()
        .filter_map(|(name, data)| match data {
            // 02/06 = enabled, 03/07 = disabled
            RegData::Bytes(bytes) if !bytes.is_empty() => Some((lower(&name), bytes[0] % 2 == 0)),
            _ => None,
        })
        .collect()
}

fn lookup(state: &[(String, bool)], name: &str) -> bool {
    state
        .iter()
        .rev()
        .find(|(n, _)| n == name)
        .is_none_or(|(_, enabled)| *enabled)
}

pub(crate) fn startup_folders() -> Vec<String> {
    // From Windows, not the environment: a redirected `%ProgramData%` would hide the computer's
    // Startup folder from an elevated scan.
    let mut folders = Vec::new();
    let bases = [
        vigil_sys::paths::roaming_app_data(),
        Some(vigil_sys::paths::program_data()),
    ];
    for base in bases.into_iter().flatten() {
        folders.push(join(
            &base.to_string_lossy(),
            &[r"Microsoft\Windows\Start Menu\Programs\Startup"],
        ));
    }
    folders
}

pub(crate) fn list_startup_files() -> Vec<String> {
    let mut files = Vec::new();
    for folder in startup_folders() {
        let Ok(entries) = fs::read_dir(&folder) else { continue };
        for item in entries.flatten() {
            let name = item.file_name().to_string_lossy().into_owned();
            let full = join(&folder, &[&name]);
            if Path::new(&full).is_file() && lower(&name) != "desktop.ini" {
                files.push(full);
            }
        }
    }
    files
}

fn list_values(data: Option<RegData>) -> Vec<RegData> {
    match data {
        Some(RegData::Multi(items)) => items.into_iter().map(RegData::Str).collect(),
        Some(other) if other.truthy() => vec![other],
        _ => Vec::new(),
    }
}

pub(crate) fn collect_autoruns() -> Vec<Value> {
    let mut entries = Vec::new();

    for &(hive, key, view, approved_kind) in RUN_KEYS {
        let approved = approved_kind.map(|kind| approved_state(hive, kind)).unwrap_or_default();
        let location = winreg::display(hive, key, view);
        for (name, data) in winreg::values(hive, key, view) {
            let command = strip(&data.as_text()).to_string();
            if command.is_empty() {
                continue;
            }
            let enabled = lookup(&approved, &lower(&name));
            entries.push(entry(vec![
                ("source", json!("run")),
                ("location", json!(location)),
                ("name", json!(name)),
                ("command", json!(command)),
                ("enabled", json!(enabled)),
            ]));
        }
    }

    // Winlogon: Shell and Userinit decide what starts at logon.
    for hive in [Hive::Hklm, Hive::Hkcu] {
        let values = winreg::values(hive, WINLOGON, View::V64);
        for name in ["Shell", "Userinit", "Taskman", "AppSetup", "VmApplet"] {
            let command = strip(&text_of(winreg::get(&values, name))).to_string();
            if !command.is_empty() {
                entries.push(entry(vec![
                    ("source", json!("winlogon")),
                    ("location", json!(format!("{}\\{WINLOGON}", hive.short()))),
                    ("name", json!(name)),
                    ("command", json!(command)),
                    ("enabled", json!(true)),
                ]));
            }
        }
    }

    for view in [View::V64, View::V32] {
        let values = winreg::values(Hive::Hklm, NT_WINDOWS, view);
        let dlls = strip(&text_of(winreg::get(&values, "AppInit_DLLs"))).to_string();
        if !dlls.is_empty() {
            entries.push(entry(vec![
                ("source", json!("appinit_dlls")),
                ("location", json!(winreg::display(Hive::Hklm, NT_WINDOWS, view))),
                ("name", json!("AppInit_DLLs")),
                ("command", json!(dlls)),
                (
                    "enabled",
                    json!(winreg::get(&values, "LoadAppInit_DLLs").is_some_and(RegData::truthy)),
                ),
            ]));
        }
    }

    let legacy = winreg::values(
        Hive::Hkcu,
        r"Software\Microsoft\Windows NT\CurrentVersion\Windows",
        View::V64,
    );
    for name in ["Load", "Run"] {
        let command = strip(&text_of(winreg::get(&legacy, name))).to_string();
        if !command.is_empty() {
            entries.push(entry(vec![
                ("source", json!("legacy_load")),
                ("name", json!(name)),
                ("command", json!(command)),
                ("enabled", json!(true)),
                (
                    "location",
                    json!(r"HKCU\Software\Microsoft\Windows NT\CurrentVersion\Windows"),
                ),
            ]));
        }
    }

    let script = strip(&text_of(
        winreg::value(Hive::Hkcu, "Environment", "UserInitMprLogonScript", View::V64).as_ref(),
    ))
    .to_string();
    if !script.is_empty() {
        entries.push(entry(vec![
            ("source", json!("logon_script")),
            ("location", json!(r"HKCU\Environment")),
            ("name", json!("UserInitMprLogonScript")),
            ("command", json!(script)),
            ("enabled", json!(true)),
        ]));
    }

    // Debuggers hooked onto programs: they run instead of the original program.
    for view in [View::V64, View::V32] {
        for sub in winreg::subkeys(Hive::Hklm, IFEO, view) {
            let key = format!("{IFEO}\\{sub}");
            let debugger = strip(&text_of(winreg::value(Hive::Hklm, &key, "Debugger", view).as_ref())).to_string();
            if !debugger.is_empty() {
                entries.push(entry(vec![
                    ("source", json!("ifeo_debugger")),
                    ("location", json!(winreg::display(Hive::Hklm, &key, view))),
                    ("name", json!(sub)),
                    ("command", json!(debugger)),
                    ("enabled", json!(true)),
                ]));
            }
        }
    }
    for sub in winreg::subkeys(Hive::Hklm, SILENT_EXIT, View::V64) {
        let key = format!("{SILENT_EXIT}\\{sub}");
        let monitor = strip(&text_of(
            winreg::value(Hive::Hklm, &key, "MonitorProcess", View::V64).as_ref(),
        ))
        .to_string();
        if !monitor.is_empty() {
            entries.push(entry(vec![
                ("source", json!("ifeo_debugger")),
                ("location", json!(format!("HKLM\\{key}"))),
                ("name", json!(sub)),
                ("command", json!(monitor)),
                ("enabled", json!(true)),
            ]));
        }
    }

    let session = r"SYSTEM\CurrentControlSet\Control\Session Manager";
    for name in crate::hooks::BOOT_VALUES {
        for line in list_values(winreg::value(Hive::Hklm, session, name, View::V64)) {
            let line = strip(&line.as_text()).to_string();
            if !line.is_empty() {
                entries.push(entry(vec![
                    ("source", json!("boot_execute")),
                    ("location", json!(format!("HKLM\\{session}"))),
                    ("name", json!(name)),
                    ("command", json!(line)),
                    ("enabled", json!(true)),
                ]));
            }
        }
    }
    for (name, data) in winreg::values(Hive::Hklm, &format!("{session}\\AppCertDlls"), View::V64) {
        entries.push(entry(vec![
            ("source", json!("appcert_dlls")),
            ("location", json!(format!("HKLM\\{session}\\AppCertDlls"))),
            ("name", json!(name)),
            ("command", json!(data.as_text())),
            ("enabled", json!(true)),
        ]));
    }

    let lsa = r"SYSTEM\CurrentControlSet\Control\Lsa";
    let lsa_values = winreg::values(Hive::Hklm, lsa, View::V64);
    for name in ["Authentication Packages", "Notification Packages", "Security Packages"] {
        for package in list_values(winreg::get(&lsa_values, name).cloned()) {
            let package = strip(&package.as_text()).trim_matches('"').to_string();
            if !package.is_empty() {
                entries.push(entry(vec![
                    ("source", json!("lsa_package")),
                    ("location", json!(format!("HKLM\\{lsa}"))),
                    ("name", json!(name)),
                    ("command", json!(package)),
                    ("enabled", json!(true)),
                ]));
            }
        }
    }

    for view in [View::V64, View::V32] {
        for sub in winreg::subkeys(Hive::Hklm, ACTIVE_SETUP, view) {
            let key = format!("{ACTIVE_SETUP}\\{sub}");
            let values = winreg::values(Hive::Hklm, &key, view);
            let stub = strip(&text_of(winreg::get(&values, "StubPath"))).to_string();
            if !stub.is_empty() {
                let default = text_of(winreg::get(&values, ""));
                let installed = winreg::get(&values, "IsInstalled").is_none_or(|d| !d.eq_int(0));
                entries.push(entry(vec![
                    ("source", json!("active_setup")),
                    ("name", json!(if default.is_empty() { sub.clone() } else { default })),
                    ("location", json!(winreg::display(Hive::Hklm, &key, view))),
                    ("command", json!(stub)),
                    ("enabled", json!(installed)),
                ]));
            }
        }
    }

    let mut approved_folder = approved_state(Hive::Hklm, "StartupFolder");
    approved_folder.extend(approved_state(Hive::Hkcu, "StartupFolder"));
    for full in list_startup_files() {
        let name = basename(&full).to_string();
        let enabled = lookup(&approved_folder, &lower(&name));
        entries.push(entry(vec![
            ("source", json!("startup_folder")),
            ("location", json!(dirname(&full))),
            ("name", json!(name)),
            ("command", json!(format!("\"{full}\""))),
            ("file", json!(full)),
            ("enabled", json!(enabled)),
        ]));
    }
    entries.extend(crate::hooks::collect_autoruns());
    entries.extend(crate::persist::collect_autoruns());
    entries.extend(crate::amsi::collect_autoruns());
    entries.extend(crate::com::collect().0);
    entries.extend(crate::shellext::collect().0);
    entries
}
