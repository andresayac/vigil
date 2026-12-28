//! Services, drivers, startup entries and scheduled tasks.

use crate::planner::{SpecExt, spec};
use serde_json::json;
use vigil_i18n::{tl, tr};

use super::{Context, Plan};

/// A scheduled task. It must be in the live list and outside `\Microsoft\`; its folder and name
/// come from that list, never from the page. The action engine checks the guard again.
pub(super) fn task_plan(op: &str, path: &str, ctx: &Context<'_>) -> Result<Plan, String> {
    let task = ctx
        .tasks
        .iter()
        .find(|t| t.path.eq_ignore_ascii_case(path.trim()))
        .ok_or(tr!("The scheduled task is no longer there. Refresh the list."))?;
    if task.microsoft {
        return Err(tr!(
            "Tasks under \\Microsoft\\ belong to Windows and are not changed from Vigil."
        ));
    }
    let quoted = format!("\"{}\"", task.path);
    let target = tr!("scheduled task {0}", task.path);
    let risky = task.elevated && task.user_writable;
    let built = match op {
        "enable" => {
            if task.enabled {
                return Err(tr!("The task is already enabled."));
            }
            let built = spec(
                "task.enable",
                tr!("Enable task {0}", quoted),
                target,
                tr!("Task Scheduler starts it again when its triggers fire. It is not run now."),
            )
            .group("fix");
            if risky {
                built.warning(&tr!(
                    "This task runs with full rights a program from a folder that standard users can change. Enable it only if you trust that program."
                ))
            } else if !task.program.is_empty() && !task.program_exists {
                built.warning(&tr!("The program this task starts was not found, so the task will fail when it runs."))
            } else {
                built
            }
        }
        "disable" => {
            if !task.enabled {
                return Err(tr!("The task is already disabled."));
            }
            spec(
                "task.disable",
                tr!("Disable task {0}", quoted),
                target,
                tr!("Turns the scheduled task off; it stays in Task Scheduler and can be enabled again."),
            )
            .group("disable")
        }
        "run" => {
            if !task.enabled {
                return Err(tr!("Enable the task before running it."));
            }
            let explain = if task.account.is_empty() {
                tr!("Starts the task now, as Task Scheduler's Run command does: with the task's own account and rights, not yours. Running it cannot be undone.")
            } else {
                tr!(
                    "Starts the task now, as Task Scheduler's Run command does: as {0}, with the task's own rights, not yours. Running it cannot be undone.",
                    task.account
                )
            };
            let built = spec("task.run", tr!("Run task {0}", quoted), target, explain)
                .group("inspect")
                .irreversible();
            if risky {
                built.warning(&tr!(
                    "This task runs with full rights a program from a folder that standard users can change. Run it only if you trust that program."
                ))
            } else {
                built
            }
        }
        // The password a task stores is not part of its definition: such a task cannot be recreated.
        "delete" if task.logon_type == "password" => spec(
            "task.delete",
            tr!("Delete task {0}", quoted),
            target,
            tr!(
                "Removes the task from Task Scheduler. It runs with a stored password, which its saved definition does not contain, so it cannot be recreated from History: you would have to create it again by hand. The program it starts is not deleted."
            ),
        )
        .group("remove")
        .destructive()
        .irreversible(),
        "delete" => spec(
            "task.delete",
            tr!("Delete task {0}", quoted),
            target,
            tr!(
                "Removes the task from Task Scheduler. Its XML definition is saved first, so History can recreate it. The program it starts is not deleted."
            ),
        )
        .group("remove")
        .destructive(),
        _ => return Err(tr!("Unknown request: {0}", op)),
    };
    Ok(Plan::Run {
        spec: built.params(json!({ "path": task.folder, "name": task.name })),
        item: None,
    })
}

/// Turning a startup app on or off. The entry must be in the live list; its key, value or file
/// come from that list, never from the page.
pub(super) fn startup_plan(op: &str, id: &str, ctx: &Context<'_>) -> Result<Plan, String> {
    let entry = ctx
        .startup
        .iter()
        .find(|e| e.id == id)
        .ok_or(tr!("The startup app is no longer there. Refresh the list."))?;
    if !entry.can_toggle && (op == "disable" || op == "enable") {
        return Err(if entry.kind == "policy" {
            tr!("A policy sets this entry; it has no on/off switch. You can delete it instead.")
        } else {
            tr!("This entry runs only once and has no on/off switch.")
        });
    }
    if op == "delete" && entry.kind != "policy" {
        return Err(tr!("Unknown request: {0}", op));
    }
    let (params, target) = if entry.kind == "folder" {
        (json!({ "file": entry.file }), entry.file.clone())
    } else {
        (
            json!({ "key": entry.location, "value": entry.value }),
            format!("{}\\{}", entry.location, entry.value),
        )
    };
    let shown = if entry.description.is_empty() {
        &entry.name
    } else {
        &entry.description
    };
    let quoted = format!("\"{shown}\"");
    let built = match op {
        "disable" => spec(
            "startup.disable",
            tr!("Disable startup app {0}", quoted),
            target,
            tr!(
                "Windows will not start it the next time you sign in. Nothing is closed or deleted: the entry stays where it is, with the same switch Task Manager uses, and you can turn it back on here or in Task Manager."
            ),
        )
        .group("disable"),
        "enable" => {
            let built = spec(
                "startup.enable",
                tr!("Enable startup app {0}", quoted),
                target,
                tr!("Windows starts it again the next time you sign in. It is not started now."),
            )
            .group("fix");
            if entry.exists {
                built
            } else {
                built.warning(&tr!("The program this entry starts was not found, so Windows cannot start it."))
            }
        }
        // A Run key set by policy has no switch: the value itself is removed (and saved first).
        "delete" => spec(
            "registry.delete",
            tr!("Delete startup entry {0}", quoted),
            target,
            tr!(
                "Removes this value from a Run key that is normally set by a policy. Windows will not start the program at the next sign-in. The value is saved first, so History can put it back. The program itself is not deleted, and a policy that still sets the value may write it again."
            ),
        )
        .group("remove")
        .destructive(),
        _ => return Err(tr!("Unknown request: {0}", op)),
    };
    let built = built.params(params);
    // The user's own entries live in their part of the registry: no administrator rights needed.
    // (Policy keys are protected even in the user's own part of the registry.)
    let built = if entry.scope == "user" && op != "delete" {
        built.no_admin()
    } else {
        built
    };
    Ok(Plan::Run {
        spec: built,
        item: None,
    })
}

/// A service the action engine refuses to change: an essential Windows service, or a Windows
/// component (its binary, or the DLL svchost loads for it, lives in the Windows folder). The page
/// uses it to lock its buttons; the engine's own guard stays the authority.
pub fn protected_service(service: &vigil_sys::services::Service) -> bool {
    let windir = vigil_sys::paths::windows_dir()
        .display()
        .to_string()
        .trim_end_matches('\\')
        .to_lowercase();
    let target = if service.dll.is_empty() {
        &service.executable
    } else {
        &service.dll
    };
    vigil_actions::ESSENTIAL_SERVICES.contains(&service.name.to_lowercase().as_str())
        || target.to_lowercase().starts_with(&format!("{windir}\\"))
}

/// The startup types the Services page offers, with their display names.
pub const START_TYPES: [(&str, &str); 4] = [
    ("auto", tl!("Automatic")),
    ("delayed-auto", tl!("Automatic (delayed start)")),
    ("demand", tl!("Manual")),
    ("disabled", tl!("Disabled")),
];

pub(super) fn service_plan(op: &str, name: &str, start_type: Option<&str>, ctx: &Context<'_>) -> Result<Plan, String> {
    // The service must exist right now; its canonical name is used from here on.
    let service = ctx
        .services
        .iter()
        .find(|s| s.name.eq_ignore_ascii_case(name))
        .ok_or(tr!("The service no longer exists."))?;
    let name = service.name.as_str();
    let target = if service.display_name.is_empty() || service.display_name == name {
        name.to_string()
    } else {
        format!("{} ({name})", service.display_name)
    };
    let quoted = format!("\"{}\"", service.display_name);
    let spec = match op {
        "start" => spec(
            "service.start",
            tr!("Start service {0}", quoted),
            target,
            tr!("Starts the service now. Its startup type does not change."),
        )
        .params(json!({"name": name}))
        .group("fix")
        .irreversible(),
        "stop" => spec(
            "service.stop",
            tr!("Stop service {0}", quoted),
            target,
            tr!(
                "Stops the service now. Programs that depend on it may stop working until it runs again; with an automatic startup type it starts again at the next restart."
            ),
        )
        .params(json!({"name": name}))
        .group("contain"),
        "restart" => spec(
            "service.restart",
            tr!("Restart service {0}", quoted),
            target,
            tr!("Stops the service and starts it again. Programs that use it may lose their connection for a moment."),
        )
        .params(json!({"name": name}))
        .group("fix")
        .irreversible(),
        "start_type" => {
            let wanted = start_type.unwrap_or("");
            let (value, text) = START_TYPES
                .iter()
                .find(|(value, _)| *value == wanted)
                .copied()
                .ok_or(tr!("Unknown startup type."))?;
            let explain = match value {
                "auto" => tr!("Windows starts the service at every boot."),
                "delayed-auto" => tr!("Windows starts the service shortly after boot, once the desktop is ready."),
                "demand" => tr!("Windows starts the service only when a program asks for it."),
                _ => tr!("The service no longer starts, not even when a program asks for it."),
            };
            let built = spec(
                "service.start_type",
                tr!("Startup type of {0}: {1}", quoted, tr!(text)),
                target,
                format!("{explain} {}", tr!("You can undo it from History.")),
            )
            .params(json!({"name": name, "start_type": value}))
            .group("disable");
            if value == "disabled" {
                built.warning(&tr!(
                    "Programs that need this service fail while it is disabled. Disable only services you know you do not use."
                ))
            } else {
                built
            }
        }
        _ => return Err(tr!("Unknown request: {0}", op)),
    };
    Ok(Plan::Run { spec, item: None })
}
