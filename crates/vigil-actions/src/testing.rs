//! Test seams. Each one only affects the calling thread (Rust tests run in parallel threads) and the
//! app never sets them. They stand in for elevation, live signature checks,
//! the service registry and state, the sleeps while waiting for a service, and the registry keys
//! the startup operations may touch (so the tests act on a scratch key, never on the real Run keys).

use std::cell::RefCell;
use std::path::Path;
use std::rc::Rc;

use serde_json::{Map, Value};

use crate::engine::{OpDef, RunOp, UndoOp};
use crate::error::Result;
use crate::signature::SignatureInfo;

type SignatureFn = Rc<dyn Fn(&str) -> Option<SignatureInfo>>;
type ServiceRegFn = Rc<dyn Fn(&str) -> Result<Map<String, Value>>>;
type ServiceStatusFn = Rc<dyn Fn(&str) -> Option<String>>;
type ApprovedFn = Rc<dyn Fn(&str) -> Option<String>>;
/// Stands in for Explorer starting something as the signed-in user: (file, arguments, folder).
pub type UserLaunchFn = Rc<dyn Fn(&str, &str, &str) -> Result<()>>;

/// What only the engine's own operations may do: open to the tests, never used by the app.
pub use crate::params::Params;
pub use crate::quarantine::{delete_quarantined, mask, quarantine_file, restore_quarantined};
pub use crate::registry::{reg_delete, reg_write, restore_value};

#[derive(Default)]
struct Seams {
    admin: Option<bool>,
    signature: Option<SignatureFn>,
    service_reg: Option<ServiceRegFn>,
    service_status: Option<ServiceStatusFn>,
    approved: Option<ApprovedFn>,
    editable: Vec<String>,
    settings: Vec<(String, String)>,
    no_sleep: bool,
    uninstall_root: Option<String>,
    policy_root: Option<String>,
    account_backend: Option<Rc<dyn crate::accounts::AccountBackend>>,
    user_launch: Option<UserLaunchFn>,
    ops: Vec<&'static OpDef>,
}

thread_local! {
    static SEAMS: RefCell<Seams> = RefCell::new(Seams::default());
}

/// Adds an operation of a test (`test.…`) to the engine, for this thread.
pub fn add_op(id: &'static str, run: RunOp, undo: Option<UndoOp>) {
    if id.starts_with("test.") {
        let mut def = OpDef::new(id, id, run).no_admin();
        if let Some(undo) = undo {
            def = def.undo(undo);
        }
        SEAMS.with(|s| s.borrow_mut().ops.push(Box::leak(Box::new(def))));
    }
}

pub(crate) fn op(id: &str) -> Option<&'static OpDef> {
    SEAMS.with(|s| s.borrow().ops.iter().copied().find(|op| op.id == id))
}

/// Replaces the accounts the account operations read and change (a fake that records the calls).
/// `None` uses Windows again.
pub fn set_account_backend(backend: Option<Rc<dyn crate::accounts::AccountBackend>>) {
    SEAMS.with(|s| s.borrow_mut().account_backend = backend);
}

/// Replaces starting something as the signed-in user through Explorer (a fake that records the
/// calls). `None` uses Explorer again.
pub fn set_user_launch(launch: Option<UserLaunchFn>) {
    SEAMS.with(|s| s.borrow_mut().user_launch = launch);
}

pub(crate) fn user_launch() -> Option<UserLaunchFn> {
    SEAMS.with(|s| s.borrow().user_launch.clone())
}

pub(crate) fn account_backend() -> Option<Rc<dyn crate::accounts::AccountBackend>> {
    SEAMS.with(|s| s.borrow().account_backend.clone())
}

/// Pretends the app is (or is not) elevated. `None` asks Windows again.
pub fn set_admin(value: Option<bool>) {
    SEAMS.with(|s| s.borrow_mut().admin = value);
}

/// Replaces the live signature check (return `None` for "could not be checked").
pub fn set_signature(check: Option<SignatureFn>) {
    SEAMS.with(|s| s.borrow_mut().signature = check);
}

/// Replaces the read of `HKLM\SYSTEM\CurrentControlSet\Services\<name>`.
pub fn set_service_reg(read: Option<ServiceRegFn>) {
    SEAMS.with(|s| s.borrow_mut().service_reg = read);
}

/// Replaces the service state query ("running", "stopped"... or `None` when it does not exist).
pub fn set_service_status(query: Option<ServiceStatusFn>) {
    SEAMS.with(|s| s.borrow_mut().service_status = query);
}

/// Replaces the StartupApproved key chosen for a Run key.
pub fn set_approved_location(map: Option<ApprovedFn>) {
    SEAMS.with(|s| s.borrow_mut().approved = map);
}

/// Lets the startup operations edit one more key (exact path, any value). Only keys under
/// `HKCU\Software\VigilTests` are accepted.
pub fn allow_editable_key(key: &str) {
    let low = key.to_lowercase();
    if low.starts_with("hkcu\\software\\vigiltests\\") {
        SEAMS.with(|s| s.borrow_mut().editable.push(low));
    }
}

/// Makes the waits for a service return at once.
pub fn set_no_sleep(value: bool) {
    SEAMS.with(|s| s.borrow_mut().no_sleep = value);
}

/// Makes `program.remove_entry` work on the entries under this key instead of the real Uninstall
/// keys (and only there). Only keys under `HKCU\Software\VigilTests` are accepted.
pub fn set_uninstall_root(key: Option<&str>) {
    let key = key
        .filter(|k| k.to_lowercase().starts_with("hkcu\\software\\vigiltests\\"))
        .map(str::to_string);
    SEAMS.with(|s| s.borrow_mut().uninstall_root = key);
}

pub(crate) fn uninstall_root() -> Option<String> {
    SEAMS.with(|s| s.borrow().uninstall_root.clone())
}

/// Makes `browser.policy_remove` treat this key as `HKCU\SOFTWARE\Policies` (and accept no other
/// root). Only keys under `HKCU\Software\VigilTests` are accepted.
pub fn set_policy_root(key: Option<&str>) {
    let key = key
        .filter(|k| k.to_lowercase().starts_with("hkcu\\software\\vigiltests\\"))
        .map(str::to_string);
    SEAMS.with(|s| s.borrow_mut().policy_root = key);
}

pub(crate) fn policy_root() -> Option<String> {
    SEAMS.with(|s| s.borrow().policy_root.clone())
}

/// Clears every seam of this thread.
pub fn reset() {
    SEAMS.with(|s| *s.borrow_mut() = Seams::default());
    crate::runner::set_runner(None);
}

/// Deletes `HKCU\<sub>` with everything below it; refuses anything outside `Software\VigilTests`.
pub fn delete_scratch_key(sub: &str) -> Result<()> {
    crate::registry::delete_scratch_tree(sub)
}

/// The data-folder lock-down with other accounts in place of Administrators (a test cannot count
/// on being elevated). Returns the notice it would show, empty unless an untrusted folder was
/// moved aside.
pub fn prepare_private_dir_as(root: &Path, owner_sid: &str, grant_sids: &[&str]) -> Result<String> {
    crate::datadir::forget_locked(root);
    let moved = crate::datadir::prepare_private_dir(root, owner_sid, grant_sids)?;
    Ok(moved
        .map(|m| format!("{} -> {}: {}", m.root.display(), m.aside.display(), m.reason))
        .unwrap_or_default())
}

/// Creates a folder with the security descriptor `sddl` in one step, the way the data folder is
/// created (tests build folders with chosen permissions this way).
pub fn create_dir_with_sddl(path: &Path, sddl: &str) -> Result<()> {
    crate::datadir::create_with_sddl(path, sddl)
}

pub(crate) fn admin() -> Option<bool> {
    SEAMS.with(|s| s.borrow().admin)
}

pub(crate) fn signature() -> Option<SignatureFn> {
    SEAMS.with(|s| s.borrow().signature.clone())
}

pub(crate) fn service_reg() -> Option<ServiceRegFn> {
    SEAMS.with(|s| s.borrow().service_reg.clone())
}

pub(crate) fn service_status() -> Option<ServiceStatusFn> {
    SEAMS.with(|s| s.borrow().service_status.clone())
}

pub(crate) fn approved() -> Option<ApprovedFn> {
    SEAMS.with(|s| s.borrow().approved.clone())
}

pub(crate) fn extra_editable(key: &str, _value: &str) -> bool {
    let low = key.to_lowercase();
    SEAMS.with(|s| s.borrow().editable.contains(&low))
}

pub(crate) fn no_sleep() -> bool {
    SEAMS.with(|s| s.borrow().no_sleep)
}

/// Points one of the optimization settings (`gpu` = per-app GPU preference, `game_mode`) at another
/// key. Only keys under `HKCU\Software\VigilTests` are accepted.
pub fn redirect_setting(which: &str, key: &str) {
    if key.to_lowercase().starts_with("hkcu\\software\\vigiltests\\") {
        SEAMS.with(|s| s.borrow_mut().settings.push((which.to_string(), key.to_string())));
    }
}

pub(crate) fn setting_key(which: &str) -> Option<String> {
    SEAMS.with(|s| {
        s.borrow()
            .settings
            .iter()
            .rev()
            .find(|(w, _)| w == which)
            .map(|(_, k)| k.clone())
    })
}
