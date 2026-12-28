//! System settings: power plans, visual effects, background apps and the like.

use crate::planner::{SpecExt, spec};
use serde_json::{Value, json};
use std::path::Path;
use vigil_i18n::tr;

use super::process::GPU_PREFERENCE_LABEL;
use super::{Context, Plan, base_name};

fn flag(params: &Value, key: &str) -> Result<bool, String> {
    params
        .get(key)
        .and_then(Value::as_bool)
        .ok_or_else(|| tr!("Missing value: {0}", key))
}

pub(super) fn tuning_plan(op: &str, params: &Value, ctx: &Context<'_>) -> Result<Plan, String> {
    let spec = match op {
        "power.plan" => {
            let guid = params
                .get("guid")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_ascii_lowercase();
            let (guid, name, _) = ctx
                .power_plans
                .iter()
                .find(|(g, _, _)| g.to_ascii_lowercase() == guid)
                .ok_or(tr!("That power plan no longer exists."))?;
            let previous = ctx
                .power_plans
                .iter()
                .find(|(_, _, active)| *active)
                .map(|(_, n, _)| n.clone());
            spec(
                "power.plan",
                tr!("Use the {0} plan", name),
                tr!("Windows power plan"),
                tr!("Switches the active power plan to {0}.", name),
            )
            .params(json!({"guid": guid, "name": name, "previous_name": previous}))
            .group("fix")
            .no_admin()
        }
        "power.ultimate" => spec(
            "power.ultimate",
            tr!("Add the Ultimate Performance plan"),
            tr!("Windows power plans"),
            tr!("Ultimate Performance removes the last power-saving delays. For desktops doing sustained heavy work; it \
             raises idle power use."),
        )
        .group("fix"),
        "memory.purge_standby" => spec(
            "memory.purge_standby",
            tr!("Free standby memory"),
            tr!("Windows memory"),
            tr!("Empties the standby list (the file cache) into free memory. Programs may load slightly slower until the \
             cache fills again."),
        )
        .group("fix")
        .irreversible(),
        "memory.trim_all" => spec(
            "memory.trim_all",
            tr!("Trim all programs"),
            tr!("Every running program"),
            tr!("Asks every program to give back the memory it is not using right now. They reload it on demand, so the \
             effect is temporary."),
        )
        .group("fix")
        .irreversible(),
        "gaming.game_mode" => {
            let on = flag(params, "on")?;
            spec(
                "gaming.game_mode",
                if on { tr!("Turn Game Mode on") } else { tr!("Turn Game Mode off") },
                tr!("Windows Game Mode"),
                tr!("Changes the Game Mode switch (the same one as in Settings)."),
            )
            .params(json!({"on": on}))
            .group("fix")
            .no_admin()
        }
        "gaming.hags" => {
            let on = flag(params, "on")?;
            spec(
                "gaming.hags",
                if on { tr!("Turn GPU scheduling on") } else { tr!("Turn GPU scheduling off") },
                tr!("Windows graphics settings"),
                tr!("Changes hardware-accelerated GPU scheduling. It takes effect after a restart."),
            )
            .params(json!({"on": on}))
            .group("fix")
        }
        "gpu.preference" => {
            let exe = params.get("exe").and_then(Value::as_str).unwrap_or("");
            let path = Path::new(exe);
            let is_exe = path.extension().is_some_and(|e| e.eq_ignore_ascii_case("exe"));
            if !path.is_absolute() || !is_exe || !path.is_file() {
                return Err(tr!("Choose a program (.exe) that exists."));
            }
            let value = params.get("preference").and_then(Value::as_u64).unwrap_or(99);
            let (value, text) = GPU_PREFERENCE_LABEL
                .iter()
                .find(|(v, _)| *v == value)
                .copied()
                .ok_or(tr!("Unknown GPU preference."))?;
            let text = tr!(text);
            spec(
                "gpu.preference",
                tr!("GPU for {0}: {1}", base_name(exe), text),
                exe,
                tr!("Sets the graphics preference Windows uses for this app (Settings > Display > Graphics)."),
            )
            .params(json!({"exe": exe, "preference": value}))
            .group("fix")
            .no_admin()
        }
        "power.hibernate" => {
            let on = flag(params, "on")?;
            spec(
                "power.hibernate",
                if on { tr!("Turn hibernation on") } else { tr!("Turn hibernation off") },
                tr!("Windows hibernation"),
                if on {
                    tr!("Runs powercfg /hibernate on.")
                } else {
                    tr!("Runs powercfg /hibernate off. Laptops lose the Hibernate option.")
                },
            )
            .params(json!({"on": on}))
            .group("fix")
        }
        "disk.optimize" => {
            let drive = params
                .get("drive")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim_end_matches(':')
                .to_ascii_uppercase();
            let (letter, media) = ctx
                .drive_media
                .iter()
                .find(|(l, m)| *l == drive && matches!(m.to_ascii_uppercase().as_str(), "SSD" | "HDD"))
                .ok_or(tr!("That drive is not an SSD or hard disk with a drive letter."))?;
            let ssd = media.eq_ignore_ascii_case("SSD");
            spec(
                "disk.optimize",
                format!("Optimize {letter}:"),
                format!("drive {letter}: ({media})"),
                if ssd {
                    tr!("Runs Optimize-Volume -ReTrim.")
                } else {
                    tr!("Runs Optimize-Volume -Defrag (can take a long time on a full disk).")
                },
            )
            .params(json!({"drive": letter, "media": media}))
            .group("fix")
            .irreversible()
        }
        "disk.component_cleanup" => spec(
            "disk.component_cleanup",
            tr!("Clean up the component store"),
            "Windows (WinSxS)",
            tr!("Runs DISM /StartComponentCleanup. It can take 5 to 20 minutes."),
        )
        .group("fix")
        .irreversible(),
        "vigil.autostart" => {
            let on = flag(params, "on")?;
            let command = vigil_actions::autostart::command().map_err(|e| e.to_string())?;
            spec(
                "vigil.autostart",
                if on {
                    tr!("Start Vigil in the tray when I sign in")
                } else {
                    tr!("Do not start Vigil when I sign in")
                },
                format!(r"{}\{}", vigil_actions::autostart::RUN_KEY, vigil_sys::startup::OWN_VALUE),
                if on {
                    tr!(
                        "Adds Vigil to the programs Windows starts when you sign in (your account only). It \
                         starts hidden in the tray, without asking for administrator rights: {0}",
                        command
                    )
                } else {
                    tr!("Removes Vigil from the programs Windows starts when you sign in.")
                },
            )
            .params(json!({"on": on}))
            .group("fix")
            .no_admin()
        }
        "system.restore_point" => {
            let typed = params.get("description").and_then(Value::as_str).unwrap_or("");
            let description = crate::restore::description(typed)?;
            spec(
                "system.restore_point",
                tr!("Create a restore point"),
                description.clone(),
                tr!(
                    "Creates a System Restore point you can return to. Windows makes at most one every 24 hours: if one was made recently, it keeps that one."
                ),
            )
            .params(json!({"description": description}))
            .group("fix")
            .irreversible()
        }
        "defender.full_scan" => spec(
            "defender.full_scan",
            tr!("Run a full Defender scan"),
            tr!("Microsoft Defender"),
            tr!("Starts a full scan in the background."),
        )
        .group("fix")
        .irreversible(),
        "defender.update" => spec(
            "defender.update",
            tr!("Update security intelligence"),
            tr!("Microsoft Defender"),
            tr!("Downloads the latest Defender definitions."),
        )
        .group("fix")
        .irreversible(),
        _ => return Err(tr!("Unknown request: {0}", op)),
    };
    Ok(Plan::Run { spec, item: None })
}
