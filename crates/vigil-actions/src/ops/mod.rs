//! The security operations: processes, services and drivers, scheduled tasks, startup entries,
//! registry values, quarantine, uninstallers, firewall, Microsoft Defender and a few settings.

use crate::engine::OpDef;
use crate::error::Result;
use crate::params::Params;
use crate::registry::restore_value;
use crate::store::Store;
use vigil_i18n::{tl, tr};

mod defender;
mod files;
mod network;
mod process;
mod programs;
mod services;
mod startup;
mod system;
mod tasks;
#[cfg(test)]
mod tests;

use defender::{
    op_defender_full_scan, op_defender_realtime, op_defender_remove_exclusion, op_defender_scan_file,
    op_defender_update, undo_defender_remove_exclusion,
};
use files::{op_file_quarantine, undo_file_quarantine};
use network::{op_firewall_block, op_firewall_enable, op_proxy_disable, undo_firewall_block, undo_firewall_enable};
pub(crate) use process::live_process;
use process::{op_process_resume, op_process_suspend, op_process_terminate, undo_process_suspend};
use programs::op_program_uninstall;
pub use services::service_status;
pub(crate) use services::{export_key, sc, service_reg, service_start, start_arg, stop_service, undo_service_disable};
use services::{
    op_driver_disable, op_service_delete, op_service_disable, op_service_restart, op_service_start,
    op_service_start_type, op_service_stop, undo_service_delete, undo_service_stop,
};
pub use startup::{approved_location, startup_folder_approved};
use startup::{
    op_appinit_off, op_registry_delete, op_startup_disable, op_startup_enable, op_winlogon_restore, op_wmi_remove,
    undo_registry_value,
};
pub use system::create_restore_point;
use system::{op_account_disable, op_rdp_disable, op_restore_point, undo_account_disable};
use tasks::{
    op_task_delete, op_task_disable, op_task_enable, op_task_run, undo_task_delete, undo_task_disable, undo_task_enable,
};
pub use tasks::{task_enabled, task_stores_password};

const INET_KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";

fn undo_values(u: Params<'_>, _store: &Store) -> Result<String> {
    if let Some(values) = u.object("values")
        && !values.is_empty()
    {
        let key = u.req_str("key")?;
        for (name, snapshot) in values {
            restore_value(&key, name, Some(snapshot))?;
        }
    }
    Ok(tr!("restored the previous settings"))
}

// --------------------------------------------------------------------------- table

pub(crate) const OPS: &[OpDef] = &[
    OpDef::new("process.terminate", tl!("End process"), op_process_terminate).no_admin(),
    OpDef::new("process.suspend", tl!("Suspend process"), op_process_suspend)
        .undo(undo_process_suspend)
        .no_admin(),
    OpDef::new("process.resume", tl!("Resume process"), op_process_resume).no_admin(),
    OpDef::new("service.stop", tl!("Stop service"), op_service_stop).undo(undo_service_stop),
    OpDef::new("service.disable", tl!("Disable service"), op_service_disable).undo(undo_service_disable),
    OpDef::new("service.delete", tl!("Delete service"), op_service_delete)
        .undo(undo_service_delete)
        .removes(),
    OpDef::new("service.start", tl!("Start service"), op_service_start),
    OpDef::new("service.restart", tl!("Restart service"), op_service_restart),
    OpDef::new(
        "service.start_type",
        tl!("Change service startup type"),
        op_service_start_type,
    )
    .undo(undo_service_disable),
    OpDef::new("driver.disable", tl!("Disable driver"), op_driver_disable).undo(undo_service_disable),
    OpDef::new("task.disable", tl!("Disable task"), op_task_disable).undo(undo_task_disable),
    OpDef::new("task.delete", tl!("Delete task"), op_task_delete)
        .undo(undo_task_delete)
        .removes(),
    OpDef::new("task.enable", tl!("Enable task"), op_task_enable).undo(undo_task_enable),
    OpDef::new("task.run", tl!("Run task"), op_task_run),
    OpDef::new("startup.disable", tl!("Disable startup entry"), op_startup_disable).undo(undo_registry_value),
    OpDef::new("startup.enable", tl!("Enable startup entry"), op_startup_enable).undo(undo_registry_value),
    OpDef::new("registry.delete", tl!("Delete registry value"), op_registry_delete)
        .undo(undo_registry_value)
        .removes(),
    OpDef::new("winlogon.restore", tl!("Restore Winlogon value"), op_winlogon_restore).undo(undo_registry_value),
    OpDef::new("appinit.off", tl!("Turn off AppInit DLLs"), op_appinit_off).undo(undo_registry_value),
    OpDef::new("wmi.remove", tl!("Remove WMI subscription"), op_wmi_remove).removes(),
    OpDef::new("file.quarantine", tl!("Quarantine file"), op_file_quarantine).undo(undo_file_quarantine),
    OpDef::new("program.uninstall", tl!("Uninstall program"), op_program_uninstall),
    OpDef::new("firewall.block", tl!("Block network access"), op_firewall_block).undo(undo_firewall_block),
    OpDef::new("firewall.enable", tl!("Turn firewall on"), op_firewall_enable).undo(undo_firewall_enable),
    OpDef::new("defender.scan_file", tl!("Defender file scan"), op_defender_scan_file).no_admin(),
    OpDef::new("defender.full_scan", tl!("Defender full scan"), op_defender_full_scan),
    OpDef::new("defender.update", tl!("Update Defender"), op_defender_update),
    OpDef::new(
        "defender.realtime_on",
        tl!("Real-time protection on"),
        op_defender_realtime,
    ),
    OpDef::new(
        "defender.remove_exclusion",
        tl!("Remove Defender exclusion"),
        op_defender_remove_exclusion,
    )
    .undo(undo_defender_remove_exclusion),
    OpDef::new("rdp.disable", tl!("Turn Remote Desktop off"), op_rdp_disable).undo(undo_values),
    OpDef::new("proxy.disable", tl!("Turn proxy off"), op_proxy_disable).undo(undo_values),
    OpDef::new("account.disable", tl!("Disable account"), op_account_disable).undo(undo_account_disable),
    OpDef::new("system.restore_point", tl!("Restore point"), op_restore_point),
];
