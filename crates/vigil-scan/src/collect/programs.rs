//! Installed programs.

use crate::lenient::{Get, lower, rx, skip, strip, take};
use crate::winreg::{self, Hive, RegData, View};
use serde_json::{Value, json};

use super::autoruns::{entry, text_of};

const UNINSTALL: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";

rx!(EIGHT_DIGITS, r"^\d{8}$");

pub(crate) fn collect_programs() -> Vec<Value> {
    let mut programs: Vec<((String, String), Value)> = Vec::new();
    for (hive, view, label) in [
        (Hive::Hklm, View::V64, "machine"),
        (Hive::Hklm, View::V32, "machine (32-bit)"),
        (Hive::Hkcu, View::V64, "user"),
    ] {
        for sub in winreg::subkeys(hive, UNINSTALL, view) {
            let key = format!("{UNINSTALL}\\{sub}");
            let values = winreg::values(hive, &key, view);
            let get = |name: &str| strip(&text_of(winreg::get(&values, name))).to_string();
            let name = get("DisplayName");
            if name.is_empty() || winreg::get(&values, "ParentKeyName").is_some_and(RegData::truthy) {
                continue;
            }
            let publisher = get("Publisher");
            let hidden = winreg::get(&values, "SystemComponent").is_some_and(|d| d.eq_int(1));
            if hidden && lower(&publisher).contains("microsoft") {
                continue; // internal Microsoft components
            }
            let date = get("InstallDate");
            let installed = if EIGHT_DIGITS.is_match(&date) {
                json!(format!(
                    "{}-{}-{}",
                    take(&date, 4),
                    take(skip(&date, 4), 2),
                    take(skip(&date, 6), 2)
                ))
            } else {
                Value::Null
            };
            let version = get("DisplayVersion");
            let id = (lower(&name), version.clone());
            if programs.iter().any(|(k, _)| *k == id) {
                continue;
            }
            let record = entry(vec![
                ("name", json!(name)),
                ("publisher", json!(publisher)),
                ("version", json!(version)),
                ("installed", installed),
                ("location", json!(get("InstallLocation"))),
                ("uninstall", json!(get("UninstallString"))),
                ("hidden", json!(hidden)),
                ("scope", json!(label)),
                ("key", json!(winreg::display(hive, &key, view))),
            ]);
            programs.push((id, record));
        }
    }
    let mut programs: Vec<Value> = programs.into_iter().map(|(_, v)| v).collect();
    programs.sort_by_cached_key(|p| lower(p.at("name").as_str().unwrap_or("")));
    programs
}
