use crate::params::Params;
use crate::runner::{self};
use crate::store::Store;
use serde_json::json;

use super::programs::*;
use super::startup::*;
use super::tasks::*;

#[test]
fn per_user_uninstallers_run_with_the_users_rights_and_as_shown() {
    use std::cell::RefCell;
    use std::rc::Rc;
    assert!(per_user_key(
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\Contoso"
    ));
    assert!(per_user_key(
        r"HKEY_USERS\S-1-5-21-1-2-3-1001\Software\Microsoft\Windows\CurrentVersion\Uninstall\X"
    ));
    assert!(!per_user_key(
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Contoso"
    ));

    let sub = format!(r"Software\VigilTests\uninstall-{}", std::process::id());
    let key = format!(r"HKCU\{sub}");
    let notepad = format!(r"{}\notepad.exe", runner::system32().to_string_lossy());
    let command = format!("\"{notepad}\" /uninstall");
    crate::registry::reg_write(&key, "UninstallString", &json!({"type": "REG_SZ", "data": command})).expect("write");
    let calls: Rc<RefCell<Vec<String>>> = Rc::default();
    let seen = calls.clone();
    crate::testing::set_user_launch(Some(Rc::new(move |file: &str, args: &str, _: &str| {
        seen.borrow_mut().push(format!("{file}|{args}"));
        Ok(())
    })));
    crate::testing::set_admin(Some(true));
    let store_dir = std::env::temp_dir().join(format!("vigil-uninstall-{}", std::process::id()));
    let store = Store::open(&store_dir).expect("store");
    // The command shown in the confirmation is no longer the one listed: nothing starts.
    let changed = json!({"registry_key": key, "name": "Contoso", "command": "\"C:\\Other\\u.exe\""});
    assert!(op_program_uninstall(Params::new(&changed), &store, "").is_err());
    assert!(calls.borrow().is_empty());
    // As shown: Explorer starts it for the user (here the fake records it).
    let same = json!({"registry_key": key, "name": "Contoso", "command": command});
    op_program_uninstall(Params::new(&same), &store, "").expect("started");
    assert_eq!(calls.borrow().as_slice(), [format!("{notepad}|/uninstall")]);
    crate::testing::reset();
    let _ = crate::testing::delete_scratch_key(&sub);
    let _ = std::fs::remove_dir_all(&store_dir);
}

#[test]
fn task_enabled_parser() {
    assert!(task_enabled("<Task><Settings><Hidden>true</Hidden></Settings></Task>"));
    assert!(!task_enabled(
        "<Task><Settings><Enabled>false</Enabled></Settings></Task>"
    ));
    assert!(task_enabled(
        "<Task><Triggers><Enabled>false</Enabled></Triggers><Settings></Settings></Task>"
    ));
}

#[test]
fn startup_approved_mapping() {
    let map = |key: &str| approved_location(key).ok().flatten();
    assert_eq!(
        map(r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run").as_deref(),
        Some(r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run")
    );
    assert_eq!(
        map(r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run").as_deref(),
        Some(r"HKLM\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32")
    );
    assert_eq!(map(r"HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce"), None);
}

#[test]
fn microsoft_tasks_are_refused() {
    let params = json!({"path": "\\Microsoft\\Windows\\Defrag\\", "name": "ScheduledDefrag"});
    assert!(task_full(Params::new(&params)).is_err());
    let params = json!({"path": "\\Vendor", "name": "Updater"});
    assert_eq!(
        task_full(Params::new(&params)).ok().as_deref(),
        Some("\\Vendor\\Updater")
    );
}
