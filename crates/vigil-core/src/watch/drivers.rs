//! Kernel drivers, and those on Microsoft's vulnerable driver blocklist.

use std::collections::BTreeMap;
use vigil_i18n::tr;

use super::fingerprint::DriverPrint;
use super::{Alert, alert};

pub fn driver_print(list: &[vigil_sys::hooks::Driver]) -> BTreeMap<String, DriverPrint> {
    list.iter()
        .map(|d| {
            (
                d.name.to_lowercase(),
                DriverPrint {
                    path: d.path.clone(),
                    start: d.start.clone(),
                },
            )
        })
        .collect()
}

/// Whether a path is in a folder standard users can write to.
pub(super) fn user_writable(path: &str) -> bool {
    let lower = path.to_lowercase();
    [r"\users\", r"\programdata\", r"\temp\", r"\appdata\"]
        .iter()
        .any(|part| lower.contains(part))
}

pub fn driver_alerts(old: &BTreeMap<String, DriverPrint>, new: &BTreeMap<String, DriverPrint>) -> Vec<Alert> {
    use vigil_sys::hooks::standard_driver_path;
    let mut out = Vec::new();
    for (name, driver) in new {
        let shown = if driver.path.is_empty() {
            tr!("{0}.sys in the Windows driver folder", name)
        } else {
            driver.path.clone()
        };
        let outside = if user_writable(&driver.path) {
            "critical"
        } else {
            "warning"
        };
        match old.get(name) {
            None if standard_driver_path(&driver.path) => {
                out.push(alert("driver", "info", "alerts", tr!("New driver: {0}", name), shown))
            }
            None => out.push(alert(
                "driver",
                outside,
                "alerts",
                tr!("New driver outside the Windows driver folders: {0}", name),
                shown,
            )),
            Some(before) if !before.path.eq_ignore_ascii_case(&driver.path) => {
                // A driver update moves the file within the driver store: not news.
                if standard_driver_path(&before.path) && standard_driver_path(&driver.path) {
                    continue;
                }
                out.push(alert(
                    "driver",
                    if standard_driver_path(&driver.path) {
                        "info"
                    } else {
                        outside
                    },
                    "alerts",
                    tr!("Driver file changed: {0}", name),
                    tr!("{0} (was {1})", shown, before.path),
                ));
            }
            Some(_) => {}
        }
    }
    out
}

/// The drivers whose file is on Microsoft's vulnerable driver blocklist. Each file is hashed once
/// and again only when its size or time changes, so a check costs a file status per driver.
/// `None` when there is no readable blocklist.
pub fn vulnerable_print(list: &[vigil_sys::hooks::Driver]) -> Option<BTreeMap<String, String>> {
    let policy = vigil_sys::drvblock::installed_policy()?;
    // Only a list signed by Microsoft accuses a driver; any other one leaves the section unread.
    let rules = policy.trusted_rules()?;
    let windows = vigil_sys::drvblock::windows_dir();
    let paths: Vec<String> = list
        .iter()
        .map(|driver| {
            if driver.path.trim().is_empty() {
                format!(r"{windows}\System32\drivers\{}.sys", driver.name)
            } else {
                vigil_sys::netcfg::driver_file(&driver.path, &windows)
            }
        })
        .collect();
    // `None` while new or changed driver files are still being hashed in the background: the
    // section counts as not read this round, so nothing is reported from a partial list.
    let hits = vigil_sys::drvblock::watch_hits(rules, &paths)?;
    Some(
        list.iter()
            .zip(paths)
            .zip(hits)
            .filter(|(_, hit)| hit.is_some())
            .map(|((driver, path), _)| (driver.name.to_lowercase(), path))
            .collect(),
    )
}

/// A driver newly on the blocklist list of this computer: critical when it starts with Windows.
pub fn vulnerable_alerts(
    old: &BTreeMap<String, String>,
    new: &BTreeMap<String, String>,
    drivers: Option<&BTreeMap<String, DriverPrint>>,
) -> Vec<Alert> {
    let mut out = Vec::new();
    for (name, path) in new {
        if old.contains_key(name) {
            continue;
        }
        let start = drivers
            .and_then(|d| d.get(name))
            .map(|d| d.start.as_str())
            .unwrap_or("");
        let severity = if matches!(start, "boot" | "system" | "auto") {
            "critical"
        } else {
            "warning"
        };
        out.push(alert(
            "driver",
            severity,
            "alerts",
            tr!("Vulnerable driver installed: {0}", name),
            tr!(
                "{0} is on Microsoft's list of drivers that attackers load to switch off security software. Uninstall or update the program that added it, and turn on the vulnerable driver blocklist in Windows Security.",
                path
            ),
        ));
    }
    out
}
