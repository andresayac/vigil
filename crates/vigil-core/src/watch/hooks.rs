//! Registry values that make Windows load or run something else (Winlogon, AppInit, IFEO, AMSI, root
//! certificates...).

use std::collections::BTreeMap;
use vigil_i18n::tr;

use super::read::windows_folder;
use super::{Alert, alert};

/// The places Vigil reads, by source id: (kind, location as shown).
fn hook_sources() -> BTreeMap<String, (&'static str, String)> {
    vigil_sys::hooks::default_sources()
        .into_iter()
        .map(|s| {
            let location = s.location();
            (s.id, (s.kind, location))
        })
        .collect()
}

/// Programs Windows starts at the sign-in screen with full rights (Ease of Access and friends): an
/// image hijack on them gives a command prompt to anyone at the keyboard.
const ACCESSIBILITY: [&str; 7] = [
    "sethc.exe",
    "utilman.exe",
    "osk.exe",
    "magnify.exe",
    "narrator.exe",
    "displayswitch.exe",
    "atbroker.exe",
];

/// Whether a hook value points into the Windows folder (or is a bare DLL name Windows loads from
/// System32).
fn windows_hook_value(value: &str) -> bool {
    let lower = value.to_lowercase();
    let windows = format!("{}\\", windows_folder().display()).to_lowercase();
    !lower.contains('\\') || lower.starts_with(&windows) || lower.starts_with(r"%systemroot%\")
}

fn hook_label(kind: &str) -> String {
    match kind {
        "winlogon" => tr!("Winlogon (the programs Windows starts at sign-in)"),
        "appinit" => tr!("AppInit DLLs (loaded into every program)"),
        "appcert" => tr!("AppCert DLLs (loaded with every new program)"),
        "boot_execute" => tr!("BootExecute (programs run while Windows starts)"),
        "lsa" => tr!("LSA packages (loaded into the process that signs you in)"),
        "class" => tr!("A per-user handler for the Settings app or consoles"),
        "profiler" => tr!(".NET profiler (loaded into .NET programs)"),
        "netsh" => tr!("NetSh helpers"),
        "print_monitor" => tr!("Print monitors (loaded by the print spooler)"),
        "time_provider" => tr!("Time providers (loaded by the time service)"),
        "amsi" => tr!("AMSI providers (they see every script before it runs)"),
        other => other.to_string(),
    }
}

/// Alerts for hook values that are new or changed, in sources read on both sides.
pub fn hook_alerts(
    old: &BTreeMap<String, BTreeMap<String, String>>,
    new: &BTreeMap<String, BTreeMap<String, String>>,
) -> Vec<Alert> {
    let sources = hook_sources();
    let mut out = Vec::new();
    // Microsoft's root program, read once and only when a root appeared.
    let mut program: Option<Option<std::collections::BTreeSet<String>>> = None;
    for (id, values) in new {
        let Some(before) = old.get(id) else { continue };
        let (kind, location) = sources.get(id).cloned().unwrap_or(("", String::new()));
        for (name, value) in values {
            let changed = match before.get(name) {
                Some(was) if was.eq_ignore_ascii_case(value) => continue,
                Some(_) => true,
                None => false,
            };
            if kind == "root_cert" {
                let scope = root_scope(id);
                let subject = vigil_sys::certs::root_subject(scope, name).unwrap_or_default();
                let known = program
                    .get_or_insert_with(vigil_sys::certs::root_program)
                    .as_ref()
                    .is_some_and(|p| p.contains(&name.to_uppercase()));
                out.push(root_alert(scope, &location, name, &subject, known));
                continue;
            }
            let value = if kind == "amsi" {
                vigil_sys::hooks::amsi_provider_dll(name)
            } else {
                value.clone()
            };
            if let Some(found) = hook_alert(kind, &location, name, &value, changed) {
                out.push(found);
            }
        }
    }
    out
}

/// Which store a root certificate source reads.
fn root_scope(id: &str) -> vigil_sys::certs::Scope {
    use vigil_sys::certs::Scope;
    match id {
        "root_user" => Scope::User,
        "root_policy" => Scope::Policy,
        "root_enterprise" => Scope::Enterprise,
        _ => Scope::Machine,
    }
}

/// A root certificate that appeared. In your account's store any program can add one without
/// administrator rights; one in Microsoft's root program (Windows downloads these by itself) is
/// information only, as are roots set by Group Policy or an enterprise.
pub fn root_alert(
    scope: vigil_sys::certs::Scope,
    location: &str,
    sha1: &str,
    subject: &str,
    in_program: bool,
) -> Alert {
    use vigil_sys::certs::Scope;
    let name = if subject.is_empty() { sha1 } else { subject };
    let severity = match scope {
        _ if in_program => "info",
        Scope::Policy | Scope::Enterprise => "info",
        _ => "warning",
    };
    let detail = if in_program {
        tr!(
            "It is in Microsoft's list of trusted root authorities (in {0}); Windows adds these by itself.",
            location
        )
    } else if matches!(scope, Scope::Policy | Scope::Enterprise) {
        tr!(
            "It was set by your organization (in {0}). Companies and schools add their own roots this way.",
            location
        )
    } else {
        tr!(
            "It is not in Microsoft's list of trusted root authorities (in {0}). With its key, websites and programs can be made to look genuine on this computer. Debugging proxies, antivirus web shields and local development tools add one; if you did not install such a tool, remove it with certmgr.msc or certlm.msc.",
            location
        )
    };
    alert(
        "hook",
        severity,
        "alerts",
        tr!("New trusted root certificate: {0}", name),
        detail,
    )
}

pub(super) fn hook_alert(kind: &str, location: &str, name: &str, value: &str, changed: bool) -> Option<Alert> {
    let (image, value_name) = name.split_once('\\').unwrap_or((name, ""));
    let accessibility = ACCESSIBILITY.iter().any(|a| a.eq_ignore_ascii_case(image));
    Some(match kind {
        "ifeo" if value_name.eq_ignore_ascii_case("Debugger") => alert(
            "hook",
            if accessibility { "critical" } else { "warning" },
            "alerts",
            tr!("A program now starts instead of {0}", image),
            tr!(
                "Windows runs {0} whenever {1} is started (in {2}).",
                value,
                image,
                location
            ),
        ),
        "ifeo" => alert(
            "hook",
            if accessibility { "critical" } else { "warning" },
            "alerts",
            tr!("A DLL is now loaded into {0}", image),
            tr!("{0} (in {1})", value, location),
        ),
        "silent_exit" => alert(
            "hook",
            "warning",
            "alerts",
            tr!("A program now runs when {0} closes", image),
            tr!("{0} (in {1})", value, location),
        ),
        // A changed exclusion value means nothing; a new name is a new exclusion.
        "exclusion" if changed => return None,
        "exclusion" => alert(
            "security",
            "critical",
            "protection",
            tr!("New Microsoft Defender exclusion: {0}", name),
            tr!(
                "Microsoft Defender no longer scans it. Malware adds exclusions to hide; if you did not add it, remove it on the Protection page."
            ),
        ),
        "appinit" if name.eq_ignore_ascii_case("LoadAppInit_DLLs") && value == "0" => return None,
        // AmsiEnable back to 1 (or another value) is not news; 0 turns scanning off.
        "amsi_enable" if value.trim() != "0" => return None,
        "amsi_enable" => alert(
            "security",
            "critical",
            "alerts",
            tr!("Script scanning turned off for Windows Script Host"),
            tr!(
                "AmsiEnable is now 0 (in {0}): .vbs and .js scripts run without being shown to the antivirus. Malware sets it before running its scripts.",
                location
            ),
        ),
        "amsi" if changed => return None,
        "amsi" => alert(
            "hook",
            if value.is_empty() {
                "warning"
            } else if windows_hook_value(value) || value.to_lowercase().contains(r"\microsoft\windows defender\") {
                "info"
            } else {
                "warning"
            },
            "alerts",
            tr!("New AMSI provider: {0}", name),
            tr!(
                "{0} now sees every script before it runs (PowerShell, Office macros, Windows Script Host), in {1}. Antivirus programs add one; if you did not install a security program, look at it.",
                if value.is_empty() { name } else { value },
                location
            ),
        ),
        "appinit" | "appcert" | "winlogon" | "lsa" | "class" => alert(
            "hook",
            if name.eq_ignore_ascii_case("LoadAppInit_DLLs") {
                "warning"
            } else {
                "critical"
            },
            "alerts",
            tr!("Change in {0}", hook_label(kind)),
            tr!("{0} is now {1} (in {2})", name, value, location),
        ),
        "netsh" | "print_monitor" | "time_provider" => alert(
            "hook",
            if windows_hook_value(value) { "info" } else { "warning" },
            "alerts",
            tr!("Change in {0}", hook_label(kind)),
            tr!("{0} is now {1} (in {2})", name, value, location),
        ),
        _ => alert(
            "hook",
            "warning",
            "alerts",
            tr!("Change in {0}", hook_label(kind)),
            tr!("{0} is now {1} (in {2})", name, value, location),
        ),
    })
}
