//! Processes: ending, pausing, priority, affinity, efficiency, and running something new.

use crate::planner::{SpecExt, spec};
use serde_json::{Value, json};
use vigil_i18n::{tl, tr};

use super::links::classify;
use super::{Context, Plan, ProcessRef};

/// The most processes one End task may name.
pub const MAX_GROUP: usize = 256;

pub const PRIORITY_LABEL: [(&str, &str); 5] = [
    ("idle", tl!("Low")),
    ("below_normal", tl!("Below normal")),
    ("normal", tl!("Normal")),
    ("above_normal", tl!("Above normal")),
    ("high", tl!("High")),
];

pub const GPU_PREFERENCE_LABEL: [(u64, &str); 3] = [
    (0, tl!("Let Windows decide")),
    (1, tl!("Power saving")),
    (2, tl!("High performance")),
];

pub(super) fn process_plan(
    op: &str,
    pid: u32,
    created_ms: i64,
    priority: Option<&str>,
    ctx: &Context<'_>,
) -> Result<Plan, String> {
    // Re-read the process: the PID must still belong to the process the user selected.
    let row = live_row(ctx, pid, created_ms).ok_or(tr!("The process has exited."))?;
    let name = format!("{} (PID {})", row.name, row.pid);
    let ident = json!({"pid": row.pid, "create_time": row.created_ms as f64 / 1000.0});
    let exe = row.exe.clone();
    let need_exe = || {
        if exe.is_empty() {
            Err(tr!("Windows does not report the file of this process."))
        } else {
            Ok(())
        }
    };
    let spec = match op {
        "terminate" | "terminate_tree" => {
            let tree = op == "terminate_tree";
            if row.pid <= 4 {
                return Err(tr!("This is a core Windows process and cannot be ended."));
            }
            spec(
                "process.terminate",
                if tree { tr!("End process tree") } else { tr!("End process") },
                &name,
                if tree {
                    tr!("Ends the process and every process it started. Unsaved work in them is lost.")
                } else {
                    tr!("Ends the process. Unsaved work in it is lost.")
                },
            )
            .params(json!({"pids": [row.pid], "names": [row.name], "tree": tree, "scan_started": null,
                           "create_time": row.created_ms as f64 / 1000.0}))
            .group("contain")
            .destructive()
            .irreversible()
            .no_admin()
        }
        "suspend" | "resume" => {
            let suspend = op == "suspend";
            if suspend && row.pid <= 4 {
                return Err(tr!("This is a core Windows process and cannot be suspended."));
            }
            spec(
                if suspend { "process.suspend" } else { "process.resume" },
                if suspend { "Suspend" } else { "Resume" },
                &name,
                if suspend { tr!("Freezes the process without ending it.") } else { tr!("Lets a suspended process run again.") },
            )
            .params(ident)
            .group("contain")
            .no_admin()
        }
        "priority" => {
            let key = priority.unwrap_or("");
            let (key, text) =
                PRIORITY_LABEL.iter().find(|(k, _)| *k == key).copied().ok_or(tr!("Unknown priority."))?;
            let text = tr!(text);
            let mut params = ident;
            params["priority"] = json!(key);
            spec(
                "process.priority",
                tr!("Priority: {0}", text),
                &name,
                tr!("Sets the CPU priority of the process to {0} until it exits.", text),
            )
            .params(params)
            .group("fix")
            .no_admin()
            .warning(&if key == "high" {
                tr!("High priority can make the rest of Windows less responsive.")
            } else {
                String::new()
            })
        }
        "efficiency" => spec(
            "process.efficiency",
            tr!("Efficiency mode"),
            &name,
            tr!("Runs the process at low priority on power-efficient cores, like Task Manager's efficiency mode. It \
             keeps working, just more slowly."),
        )
        .params(ident)
        .group("contain")
        .no_admin(),
        "background" => spec(
            "process.background",
            tr!("Low disk and memory priority"),
            &name,
            tr!("Its disk reads and writes wait behind other programs', and its memory is the first to leave RAM when memory is short. Its CPU priority does not change. Undo restores the previous priorities."),
        )
        .params(ident)
        .group("fix")
        .no_admin(),
        "trim" => spec(
            "process.trim",
            tr!("Trim memory"),
            &name,
            tr!("Asks Windows to move the pages this process is not using out of RAM. It reloads them when needed, so \
             this only helps when memory is short."),
        )
        .params(ident)
        .group("fix")
        .irreversible()
        .no_admin(),
        "quarantine" => {
            need_exe()?;
            spec("file.quarantine", tr!("Quarantine file"), &exe, tr!("Ends every process running this file and moves it into quarantine."))
                .params(json!({"path": exe, "reason": row.name, "kill": true}))
                .group("remove")
                .destructive()
        }
        "block" => {
            need_exe()?;
            spec("firewall.block", tr!("Block network access"), &exe, tr!("Adds Windows Firewall rules that block all its traffic."))
                .params(json!({"path": exe}))
                .group("contain")
        }
        "location" | "properties" | "verify" => {
            need_exe()?;
            let (op, label) = match op {
                "location" => ("shell.location", tr!("Open file location")),
                "properties" => ("shell.properties", tr!("Properties")),
                _ => ("signature.verify", tr!("Verify signature")),
            };
            spec(op, label, &exe, "").params(json!({"path": exe})).no_admin()
        }
        _ => return Err(tr!("Unknown request: {0}", op)),
    };
    Ok(classify(spec, None))
}

/// The running process with this PID and start time. Both must match: a start time of 0 names no
/// process (it is not a wildcard), so a PID reused by another process is never acted on.
fn live_row<'r>(ctx: &'r Context<'_>, pid: u32, created_ms: i64) -> Option<&'r vigil_sys::process::ProcessRow> {
    if created_ms == 0 {
        return None;
    }
    ctx.processes
        .iter()
        .find(|r| r.pid == pid && r.created_ms == created_ms)
}

/// End task on a group row: one `process.terminate` for every process of the group that still runs
/// (same PID and start time). Protected processes are left out, and the confirmation says so.
pub(super) fn group_terminate_plan(
    pid: u32,
    created_ms: i64,
    refs: &[ProcessRef],
    tree: bool,
    ctx: &Context<'_>,
) -> Result<Plan, String> {
    if refs.len() > MAX_GROUP {
        return Err(tr!("Too many processes at once (at most {0}).", MAX_GROUP));
    }
    let mut live: Vec<&vigil_sys::process::ProcessRow> = Vec::new();
    let mut protected: Vec<String> = Vec::new();
    for r in refs {
        let Some(row) = ctx
            .processes
            .iter()
            .find(|row| row.pid == r.pid && row.created_ms == r.created_ms)
        else {
            continue;
        };
        if live.iter().any(|l| l.pid == row.pid) {
            continue;
        }
        let proc = vigil_actions::Proc {
            pid: row.pid,
            name: row.name.clone(),
        };
        if let Some(reason) = vigil_actions::process_protection(&proc) {
            protected.push(format!("{} (PID {}): {reason}", row.name, row.pid));
        } else {
            live.push(row);
        }
    }
    if live.is_empty() {
        return Err(if protected.is_empty() {
            tr!("These processes have exited.")
        } else {
            tr!("Every process here is protected: {0}", protected.join("; "))
        });
    }
    let main = live_row(ctx, pid, created_ms).unwrap_or(live[0]);
    let program = if main.description.trim().is_empty() {
        main.name.clone()
    } else {
        main.description.trim().to_string()
    };
    let count = live.len();
    let mut names: Vec<&str> = live.iter().map(|r| r.name.as_str()).collect();
    names.sort_unstable_by_key(|n| n.to_lowercase());
    names.dedup_by_key(|n| n.to_lowercase());
    let explain = match (count, tree) {
        (1, false) => tr!("Ends {0}. Unsaved work in it is lost.", program),
        (1, true) => tr!(
            "Ends {0} and every process it started. Unsaved work in them is lost.",
            program
        ),
        (_, false) => tr!(
            "Ends the {0} processes of {1}. Unsaved work in them is lost.",
            count,
            program
        ),
        (_, true) => tr!(
            "Ends the {0} processes of {1} and every process they started. Unsaved work in them is lost.",
            count,
            program
        ),
    };
    let target = if count == 1 {
        format!("{} (PID {})", main.name, live[0].pid)
    } else {
        tr!("{0} ({1} processes)", program, count)
    };
    let warning = if protected.is_empty() {
        String::new()
    } else {
        tr!("Left out because they are protected: {0}", protected.join("; "))
    };
    let instances: Vec<Value> = live
        .iter()
        .map(|r| json!({"pid": r.pid, "create_time": r.created_ms as f64 / 1000.0}))
        .collect();
    let spec = spec("process.terminate", tr!("End task"), target, explain)
        .params(json!({
            "pids": live.iter().map(|r| r.pid).collect::<Vec<_>>(),
            "names": names,
            "tree": tree,
            "scan_started": null,
            "instances": instances,
        }))
        .group("contain")
        .destructive()
        .irreversible()
        .no_admin()
        .warning(&warning);
    Ok(classify(spec, None))
}

/// "0-3, 8, 10-11": processor indexes for people.
pub(super) fn index_ranges(indexes: &[u32]) -> String {
    let mut parts: Vec<String> = Vec::new();
    let mut i = 0;
    while i < indexes.len() {
        let start = indexes[i];
        let mut end = start;
        while i + 1 < indexes.len() && indexes[i + 1] == end + 1 {
            i += 1;
            end = indexes[i];
        }
        parts.push(if start == end {
            start.to_string()
        } else {
            format!("{start}-{end}")
        });
        i += 1;
    }
    parts.join(", ")
}

/// Processor affinity: the logical processors (Vigil's indexes, as `cpu_topology` lists them) a
/// process may use.
pub(super) fn affinity_plan(pid: u32, created_ms: i64, cores: &[u32], ctx: &Context<'_>) -> Result<Plan, String> {
    let row = live_row(ctx, pid, created_ms).ok_or(tr!("The process has exited."))?;
    let total = vigil_sys::cpusets::logical_processors().len() as u32;
    if total == 0 {
        return Err(tr!("Windows did not report the processors of this computer."));
    }
    let mut chosen: Vec<u32> = cores.to_vec();
    chosen.sort_unstable();
    chosen.dedup();
    if chosen.is_empty() {
        return Err(tr!("Choose at least one processor."));
    }
    if chosen.iter().any(|c| *c >= total) {
        return Err(tr!("Unknown processor."));
    }
    let name = format!("{} (PID {})", row.name, row.pid);
    let count = chosen.len() as u32;
    let explain = if count == total {
        tr!("Lets the process use every logical processor, as Windows does by default.")
    } else {
        tr!(
            "Limits the process to {0} of the {1} logical processors (CPU {2}) until it exits. Undo restores the previous choice.",
            count,
            total,
            index_ranges(&chosen)
        )
    };
    let warning = if count < total && count <= total / 4 {
        tr!("With few processors, the program can become much slower.")
    } else {
        String::new()
    };
    let spec = spec("process.affinity", tr!("Processor affinity"), &name, explain)
        .params(json!({"pid": row.pid, "create_time": row.created_ms as f64 / 1000.0, "cores": chosen}))
        .group("fix")
        .no_admin()
        .warning(&warning);
    Ok(classify(spec, None))
}

/// Run new task: the program is resolved to one existing file and the confirmation shows the exact
/// command line that will start.
pub(super) fn run_plan(path: &str, args: &str, admin: bool) -> Result<Plan, String> {
    use vigil_actions::run::RunMode;
    let program = vigil_actions::run::resolve_program(path, admin).map_err(|e| e.to_string())?;
    vigil_actions::run::check_args(args).map_err(|e| e.to_string())?;
    let args = args.trim();
    let plan = vigil_actions::run::plan(&program, args, admin, vigil_actions::is_admin()).map_err(|e| e.to_string())?;
    // Exactly what starts (with administrator rights a console or batch file runs through its
    // System32 host, and a shortcut through its target); the action refuses anything else.
    let line = plan.command_line();
    let mut explain = format!("{}\n{line}\n\n", tr!("Starts this command:"));
    explain.push_str(&match plan.mode {
        RunMode::AskAdmin => tr!("Windows asks for administrator permission first."),
        RunMode::Elevated => tr!("It runs with administrator rights."),
        RunMode::AsUser => {
            tr!("It runs with your normal rights, not Vigil's administrator rights: Explorer starts it for you.")
        }
        RunMode::Normal => tr!("It runs with your normal rights."),
    });
    let spec = spec("process.run", tr!("Run new task"), "", explain)
        .params(json!({"path": program, "args": args, "admin": admin, "command": line}))
        .group("fix")
        .irreversible()
        .no_admin();
    Ok(Plan::Run { spec, item: None })
}
