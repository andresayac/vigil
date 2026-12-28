//! What the window may open: settings pages, consoles, folders and the links Vigil knows.

use crate::planner::{SpecExt, spec};
use serde_json::json;
use std::path::Path;
use vigil_actions::ActionSpec;
use vigil_i18n::tr;

use super::Plan;

const SHELL_OPS: [&str; 10] = [
    "shell.location",
    "shell.properties",
    "shell.folder",
    "shell.regedit",
    "shell.url",
    "shell.browser",
    "shell.hosts",
    "shell.console",
    "shell.tool",
    "signature.verify",
];

pub(super) fn classify(spec: ActionSpec, item: Option<String>) -> Plan {
    if SHELL_OPS.contains(&spec.op.as_str()) {
        Plan::Shell(spec)
    } else {
        Plan::Run { spec, item }
    }
}

/// URLs the app opens: Windows Security and Settings pages, a VirusTotal hash lookup, and a release
/// page of Vigil's own repository (a newer version found by the update check).
pub fn allowed_url(url: &str) -> bool {
    if vigil_scan::release::valid_release_url(url) {
        return true;
    }
    let low = url.to_ascii_lowercase();
    let simple = |rest: &str| rest.chars().all(|c| c.is_ascii_alphanumeric() || "-_/.".contains(c));
    if let Some(rest) = low.strip_prefix("windowsdefender://") {
        return simple(rest);
    }
    if let Some(rest) = low.strip_prefix("ms-settings:") {
        return !rest.is_empty() && simple(rest);
    }
    if let Some(hash) = low.strip_prefix("https://www.virustotal.com/gui/file/") {
        return hash.len() == 64 && hash.chars().all(|c| c.is_ascii_hexdigit());
    }
    false
}

pub(super) fn shell_plan(op: &str, path: Option<&str>, url: Option<&str>, name: Option<&str>) -> Result<Plan, String> {
    let spec = match op {
        "location" => {
            let path = path
                .filter(|p| Path::new(p).is_absolute())
                .ok_or(tr!("Unknown file."))?;
            spec("shell.location", tr!("Open file location"), path, "").params(json!({"path": path}))
        }
        "properties" => {
            let path = path
                .filter(|p| Path::new(p).is_absolute())
                .ok_or(tr!("Unknown file."))?;
            spec("shell.properties", tr!("Properties"), path, "").params(json!({"path": path}))
        }
        "url" => {
            let url = url
                .filter(|u| allowed_url(u))
                .ok_or(tr!("This address is not opened from Vigil."))?;
            spec("shell.url", "Open", url, "").params(json!({"url": url}))
        }
        "console" => {
            let name = name.unwrap_or("");
            if !matches!(
                name,
                "taskschd.msc" | "services.msc" | "eventvwr.msc" | "wf.msc" | "lusrmgr.msc"
            ) {
                return Err(tr!("Unknown console."));
            }
            spec("shell.console", name, "", "").params(json!({"name": name}))
        }
        "tool" => {
            let name = name.unwrap_or("");
            // The action engine checks its own allowlist again.
            if name.is_empty() || name.contains(['\\', '/', ':']) {
                return Err(tr!("Unknown tool."));
            }
            spec("shell.tool", name, "", "").params(json!({"name": name}))
        }
        _ => return Err(tr!("Unknown request: {0}", op)),
    };
    Ok(Plan::Shell(spec.no_admin()))
}
