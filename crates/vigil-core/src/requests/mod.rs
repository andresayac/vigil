//! Turns what the UI asks for into an action Rust trusts.
//!
//! The window sends small requests ("end process 1234 started at T", "run action 2 of finding
//! B1"). Nothing in them is used as is: Rust rebuilds the ActionSpec from its own state (the report
//! it loaded, the live process list, the targets it measured), validates every value, and writes
//! the texts the confirmation shows. A misbehaving window can at most ask for an action the user
//! then sees and declines.

use serde::Deserialize;
use serde_json::Value;
use vigil_actions::ActionSpec;

use crate::planner::{self};
use vigil_i18n::tr;

mod links;
mod process;
mod services;
mod storage;
#[cfg(test)]
mod tests;
mod tuning;

pub use links::allowed_url;
use links::{classify, shell_plan};
pub use process::{GPU_PREFERENCE_LABEL, MAX_GROUP, PRIORITY_LABEL};
use process::{affinity_plan, group_terminate_plan, process_plan, run_plan};
pub use services::{START_TYPES, protected_service};
use services::{service_plan, startup_plan, task_plan};
use storage::{cleanup_plan, recycle_plan};
use tuning::tuning_plan;

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum Request {
    /// Action `index` of a finding's offered actions, with the op and target the page showed: if
    /// the report changed meanwhile (another one was opened, a scan finished), the same index can
    /// mean another action, and the request is refused.
    #[serde(rename_all = "camelCase")]
    Finding {
        item_id: String,
        index: usize,
        op: String,
        target: String,
    },
    #[serde(rename_all = "camelCase")]
    Process {
        op: String,
        pid: u32,
        created_ms: i64,
        priority: Option<String>,
        /// End task on a group: every process of the group (at most `MAX_GROUP`).
        #[serde(default)]
        pids: Vec<ProcessRef>,
        /// Processor affinity: the logical-processor indexes the process may use.
        #[serde(default)]
        cores: Vec<u32>,
    },
    /// Run new task: a program (full path or bare name), its arguments, and whether to ask for
    /// administrator rights.
    Run {
        path: String,
        #[serde(default)]
        args: String,
        #[serde(default)]
        admin: bool,
    },
    Journal {
        op: String,
        id: String,
    },
    Tuning {
        op: String,
        #[serde(default)]
        params: Value,
    },
    Cleanup {
        keys: Vec<String>,
    },
    Recycle {
        paths: Vec<String>,
    },
    /// Copies found by the last duplicate search, sent to the Recycle Bin (checked against that
    /// search in `service::build_plan`; see `duplicates::plan`).
    Duplicates {
        paths: Vec<String>,
    },
    Shell {
        op: String,
        path: Option<String>,
        url: Option<String>,
        name: Option<String>,
    },
    #[serde(rename_all = "camelCase")]
    Service {
        op: String,
        name: String,
        start_type: Option<String>,
    },
    /// Turn a startup app on or off (`id` from `startup_list`).
    Startup {
        op: String,
        id: String,
    },
    /// Enable, disable, run or delete a scheduled task (`path` from `tasks_list`).
    Task {
        op: String,
        path: String,
    },
    /// Turn a firewall rule on or off, or delete it (`key` from `firewall_list`).
    #[serde(rename = "firewall-rule")]
    FirewallRule {
        op: String,
        key: String,
    },
    /// Uninstall a program, remove its leftover entry or open its install folder (`id` from
    /// `programs_list`; the program is read again from its Uninstall key).
    Program {
        op: String,
        id: String,
    },
    /// From the Accounts page: disable a local account (`sid`), remove a member (`sid`) from
    /// `group` ("administrators" or "remote_desktop_users"), or sign out a `session`. Everything is
    /// read again and checked with the action engine's guards (see `accounts::plan`).
    Account {
        op: String,
        #[serde(default)]
        sid: String,
        #[serde(default)]
        group: String,
        #[serde(default)]
        session: u32,
    },
    /// Microsoft Defender, from the Protection page: scans, update, turning a setting on
    /// (`setting`), removing an exclusion (`list` + `value`) or the active threats. Checked
    /// against a fresh read (see `protection::plan`).
    Defender {
        op: String,
        #[serde(default)]
        setting: String,
        #[serde(default)]
        list: String,
        #[serde(default)]
        value: String,
    },
    /// Raise one setting of the Security posture page (`op`: "uac-default", "rdp-nla",
    /// "smb1-off"...). Checked against a fresh read (see `posture::plan`).
    Posture {
        op: String,
    },
    /// A browser extension, from the Browser extensions page: open the browser's extensions page
    /// (of the extension's browser, or of `browser` by name) or the extension's folder. `key` comes
    /// from `extensions_list`; everything is read again (see `extensions::plan_extension`).
    Extension {
        op: String,
        #[serde(default)]
        key: String,
        #[serde(default)]
        browser: String,
    },
    /// Remove a browser policy (`id` from `extensions_list`), read again from the registry.
    #[serde(rename = "browser-policy")]
    BrowserPolicy {
        op: String,
        id: String,
    },
}

/// One process instance as the page saw it.
#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ProcessRef {
    pub pid: u32,
    pub created_ms: i64,
}

/// What to do with a request once it is understood.
#[derive(Debug, Clone)]
pub enum Plan {
    /// Confirm natively, then run through the action engine. `item` is the finding it belongs to.
    Run {
        spec: ActionSpec,
        item: Option<String>,
    },
    /// Opens something (Explorer, a console, a web page); runs without confirmation.
    Shell(ActionSpec),
    Undo(String),
    UndoBatch(String),
    Restore(String),
    Delete(String),
}

/// The state a request is checked against.
pub struct Context<'a> {
    /// The current report (render_json form).
    pub analysis: Option<&'a Value>,
    /// The live process list.
    pub processes: &'a [vigil_sys::process::ProcessRow],
    /// The cleanup targets measured last (serialized `CleanupTarget`s: key, label, size, admin).
    pub cleanup: &'a [Value],
    /// Files listed by the last space scan: (path, size).
    pub space_files: &'a [(String, u64)],
    /// Power plans: (guid, name, active).
    pub power_plans: &'a [(String, String, bool)],
    /// Drive letter (upper case, no colon) -> media ("SSD", "HDD").
    pub drive_media: &'a [(String, String)],
    /// The live Windows services (read for service requests only).
    pub services: &'a [vigil_sys::services::Service],
    /// The live startup apps (read for startup requests only).
    pub startup: &'a [vigil_sys::startup::StartupEntry],
    /// The live scheduled tasks (read for task requests only).
    pub tasks: &'a [vigil_sys::tasks::ScheduledTask],
    /// The live firewall rules (read for firewall-rule requests only).
    pub firewall: &'a [vigil_sys::firewall::FirewallRule],
}

pub fn size_text(value: u64) -> String {
    vigil_sys::size::format_size(value as f64)
}

fn base_name(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

fn items(analysis: Option<&Value>) -> &[Value] {
    analysis
        .and_then(|a| a.get("items"))
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[])
}

pub fn find_item<'v>(analysis: Option<&'v Value>, id: &str) -> Option<&'v Value> {
    items(analysis)
        .iter()
        .find(|i| i.get("id").and_then(Value::as_str) == Some(id))
}

pub fn scan_started(analysis: Option<&Value>) -> Option<&str> {
    analysis
        .and_then(|a| a.get("meta"))
        .and_then(|m| m.get("started"))
        .and_then(Value::as_str)
}

pub fn build(request: &Request, ctx: &Context<'_>) -> Result<Plan, String> {
    match request {
        Request::Finding {
            item_id,
            index,
            op,
            target,
        } => {
            let item = find_item(ctx.analysis, item_id).ok_or(tr!("The finding is no longer in the report."))?;
            let specs = planner::plan_actions(item, scan_started(ctx.analysis));
            let spec = specs
                .into_iter()
                .nth(*index)
                .ok_or(tr!("That action is no longer offered for this finding."))?;
            if spec.op != *op || spec.target != *target {
                return Err(tr!(
                    "The report changed since this finding was shown. Look at the finding again."
                ));
            }
            Ok(classify(spec, Some(item_id.clone())))
        }
        Request::Process {
            op,
            pid,
            created_ms,
            priority,
            pids,
            cores,
        } => {
            if !pids.is_empty() && matches!(op.as_str(), "terminate" | "terminate_tree") {
                return group_terminate_plan(*pid, *created_ms, pids, op == "terminate_tree", ctx);
            }
            if op == "affinity" {
                return affinity_plan(*pid, *created_ms, cores, ctx);
            }
            process_plan(op, *pid, *created_ms, priority.as_deref(), ctx)
        }
        Request::Run { path, args, admin } => run_plan(path, args, *admin),
        Request::Journal { op, id } => {
            let id = id.trim();
            if id.is_empty() || id.len() > 80 || !id.chars().all(|c| c.is_ascii_alphanumeric() || "-_.:".contains(c)) {
                return Err(tr!("Unknown record."));
            }
            match op.as_str() {
                "undo" => Ok(Plan::Undo(id.into())),
                "undo_batch" => Ok(Plan::UndoBatch(id.into())),
                "restore" => Ok(Plan::Restore(id.into())),
                "delete" => Ok(Plan::Delete(id.into())),
                _ => Err(tr!("Unknown request: {0}", op)),
            }
        }
        Request::Tuning { op, params } => tuning_plan(op, params, ctx),
        Request::Cleanup { keys } => cleanup_plan(keys, ctx),
        Request::Recycle { paths } => recycle_plan(paths, ctx),
        // Planned in `service::build_plan` from the last duplicate search (not part of `Context`).
        Request::Duplicates { .. } => Err(tr!("Unknown request: {0}", "duplicates")),
        Request::Shell { op, path, url, name } => shell_plan(op, path.as_deref(), url.as_deref(), name.as_deref()),
        Request::Service { op, name, start_type } => service_plan(op, name, start_type.as_deref(), ctx),
        Request::Startup { op, id } => startup_plan(op, id, ctx),
        Request::Task { op, path } => task_plan(op, path, ctx),
        Request::FirewallRule { op, key } => crate::firewall::plan(op, key, ctx),
        Request::Program { op, id } => crate::programs::plan(op, id),
        Request::Account {
            op,
            sid,
            group,
            session,
        } => crate::accounts::plan(op, sid, group, *session),
        // Planned in `commands::build_plan` from a fresh read of Defender (not part of `Context`).
        Request::Defender { op, .. } => Err(tr!("Unknown request: {0}", op)),
        // Planned in `commands::build_plan` from a fresh read of the posture.
        Request::Posture { op } => Err(tr!("Unknown request: {0}", op)),
        // Planned in `commands::build_plan` from a fresh read of the browsers (see `extensions`).
        Request::Extension { op, .. } | Request::BrowserPolicy { op, .. } => Err(tr!("Unknown request: {0}", op)),
    }
}
