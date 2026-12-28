//! Deletes what the chosen cleanup targets hold.
//!
//! A program could plant a link in a folder the user can write to, so that an elevated delete lands
//! somewhere else. Every file is opened without following links, its real path is read from that
//! same handle and checked to be inside the real root (which the [`RootPolicy`] accepted), and only
//! then is it deleted through that handle.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use vigil_i18n::tr;
use vigil_maint::storage::{
    Cancel, CleanupTarget, NeverCancel, RootIdentity, RootPolicy, TargetKind, Walk, inside_root, now_seconds,
    recycle_bin_size, root_identity,
};
use vigil_sys::files::{
    ATTR_DIRECTORY, ATTR_NORMAL, ATTR_READONLY, ATTR_REPARSE_POINT, ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND,
    ERROR_LOCK_VIOLATION, ERROR_PATH_NOT_FOUND, ERROR_SHARING_VIOLATION, OwnedHandle, exists, final_path, open,
    wide_path,
};
use vigil_sys::size::format_size;
use windows::Win32::Storage::FileSystem::{
    FILE_BASIC_INFO, FILE_INFO_BY_HANDLE_CLASS, GetFileInformationByHandleEx, RemoveDirectoryW,
    SetFileInformationByHandle,
};
use windows::core::PCWSTR;

use super::recycle::empty_recycle_bin;

const DELETE: u32 = 0x0001_0000;
const FILE_READ_ATTRIBUTES: u32 = 0x80;
const FILE_WRITE_ATTRIBUTES: u32 = 0x100;
const FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
const FILE_BASIC_INFO_CLASS: FILE_INFO_BY_HANDLE_CLASS = FILE_INFO_BY_HANDLE_CLASS(0);
const FILE_DISPOSITION_INFO_CLASS: FILE_INFO_BY_HANDLE_CLASS = FILE_INFO_BY_HANDLE_CLASS(4);
const FILE_DISPOSITION_INFO_EX_CLASS: FILE_INFO_BY_HANDLE_CLASS = FILE_INFO_BY_HANDLE_CLASS(21);
/// Delete now (POSIX semantics: the name goes away even if another program has it open with
/// delete sharing) and ignore the read-only attribute. Needs Windows 10 1809 and NTFS.
const DISPOSITION_EX_FLAGS: u32 = 0x1 | 0x2 | 0x10;

/// What a clean removed.
#[derive(Debug, Clone, Default, PartialEq)]
pub(super) struct CleanResult {
    pub freed: u64,
    pub deleted: u64,
    /// In use, locked, or changed since it was measured.
    pub skipped: u64,
    pub errors: Vec<String>,
    pub per_target: BTreeMap<String, u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Deleted {
    Done,
    Gone,
    InUse,
    Readonly,
    Outside,
    Changed,
    Error(u32),
}

fn windows_code(error: &windows::core::Error) -> u32 {
    (error.code().0 as u32) & 0xFFFF
}

fn set_attributes(handle: &OwnedHandle, attributes: u32) -> Result<(), u32> {
    // Zero times leave them unchanged.
    let info = FILE_BASIC_INFO {
        FileAttributes: if attributes == 0 { ATTR_NORMAL } else { attributes },
        ..Default::default()
    };
    // SAFETY: `handle` is open with FILE_WRITE_ATTRIBUTES; `info` is a FILE_BASIC_INFO of the given size.
    unsafe {
        SetFileInformationByHandle(
            handle.0,
            FILE_BASIC_INFO_CLASS,
            (&info as *const FILE_BASIC_INFO).cast(),
            size_of::<FILE_BASIC_INFO>() as u32,
        )
    }
    .map_err(|e| windows_code(&e))
}

/// Deletes the open file. Returns the Windows error code on failure.
fn dispose(handle: &OwnedHandle) -> Result<(), u32> {
    let flags: u32 = DISPOSITION_EX_FLAGS;
    // SAFETY: `handle` is open with DELETE access; FILE_DISPOSITION_INFO_EX is a single ULONG.
    let result = unsafe {
        SetFileInformationByHandle(
            handle.0,
            FILE_DISPOSITION_INFO_EX_CLASS,
            (&flags as *const u32).cast(),
            4,
        )
    };
    let code = match result {
        Ok(()) => return Ok(()),
        Err(error) => windows_code(&error),
    };
    // ERROR_INVALID_FUNCTION, ERROR_NOT_SUPPORTED, ERROR_INVALID_PARAMETER: older Windows or a
    // file system without the extended call.
    if !matches!(code, 1 | 50 | 87) {
        return Err(code);
    }
    let delete: u8 = 1;
    // SAFETY: `handle` is open with DELETE access; FILE_DISPOSITION_INFO is a single BOOLEAN.
    unsafe { SetFileInformationByHandle(handle.0, FILE_DISPOSITION_INFO_CLASS, (&delete as *const u8).cast(), 1) }
        .map_err(|e| windows_code(&e))
}

fn delete_file(path: &Path, root: &RootIdentity, clear_readonly: bool) -> Deleted {
    let access = DELETE | FILE_READ_ATTRIBUTES | if clear_readonly { FILE_WRITE_ATTRIBUTES } else { 0 };
    let handle = match open(path, access, FLAG_OPEN_REPARSE_POINT) {
        Ok(handle) => handle,
        Err(ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND) => return Deleted::Gone,
        Err(ERROR_ACCESS_DENIED | ERROR_SHARING_VIOLATION | ERROR_LOCK_VIOLATION) => return Deleted::InUse,
        Err(code) => return Deleted::Error(code),
    };
    let mut info = FILE_BASIC_INFO::default();
    // SAFETY: `handle` is open with FILE_READ_ATTRIBUTES; `info` is writable and of the given size.
    let read = unsafe {
        GetFileInformationByHandleEx(
            handle.0,
            FILE_BASIC_INFO_CLASS,
            (&mut info as *mut FILE_BASIC_INFO).cast(),
            size_of::<FILE_BASIC_INFO>() as u32,
        )
    };
    if let Err(error) = read {
        return Deleted::Error(windows_code(&error));
    }
    let attributes = info.FileAttributes;
    if attributes & (ATTR_DIRECTORY | ATTR_REPARSE_POINT) != 0 {
        return Deleted::Changed; // swapped for a folder or a link since the walk
    }
    match final_path(&handle) {
        Some(real) if inside_root(&real, root) => {}
        _ => return Deleted::Outside,
    }
    if clear_readonly
        && attributes & ATTR_READONLY != 0
        && let Err(code) = set_attributes(&handle, attributes & !ATTR_READONLY)
    {
        return Deleted::Error(code);
    }
    match dispose(&handle) {
        Ok(()) => Deleted::Done,
        Err(ERROR_ACCESS_DENIED) if attributes & ATTR_READONLY != 0 && !clear_readonly => Deleted::Readonly,
        Err(ERROR_ACCESS_DENIED) => Deleted::InUse, // a running program, or a file already being deleted
        Err(code) => Deleted::Error(code),
    }
}

/// Deepest first; never the root (it is not in the list). A folder that turned into a link
/// meanwhile only loses the link itself: removing a directory never follows it.
fn remove_empty_dirs(dirs: &mut [(usize, PathBuf, bool)]) {
    dirs.sort_by_key(|dir| std::cmp::Reverse(dir.0));
    for (_depth, path, old) in dirs.iter() {
        if !old {
            continue;
        }
        let wide = wide_path(path);
        // SAFETY: `wide` is null-terminated; the call fails harmlessly if the folder is not empty.
        let _ = unsafe { RemoveDirectoryW(PCWSTR(wide.as_ptr())) };
    }
}

struct Cleaner<'a> {
    result: CleanResult,
    progress: &'a dyn Fn(&str),
    cancel: &'a dyn Cancel,
    cancelled: bool,
    next_report: Instant,
    policy: &'a RootPolicy,
}

impl Cleaner<'_> {
    fn report(&mut self, label: &str) {
        let now = Instant::now();
        if now >= self.next_report {
            self.next_report = now + Duration::from_millis(250);
            (self.progress)(&tr!(
                "Cleaning {0} · {1} freed",
                label,
                format_size(self.result.freed as f64)
            ));
        }
    }

    fn error(&mut self, message: String) {
        let errors = &mut self.result.errors;
        if errors.len() < 50 {
            errors.push(message);
        } else if errors.len() == 50 {
            errors.push(tr!("… more errors not listed"));
        }
    }

    fn files(&mut self, target: &CleanupTarget, now: f64) -> u64 {
        let mut freed = 0u64;
        let cancel = self.cancel;
        for root_text in &target.roots {
            let root_path = PathBuf::from(root_text);
            let Some(root) = root_identity(&root_path) else {
                if exists(&root_path) {
                    self.result
                        .errors
                        .push(tr!("{0}: skipped, it is a link or cannot be opened", root_text));
                }
                continue;
            };
            if !self.policy.allows(&root.0) {
                self.result.errors.push(tr!(
                    "{0}: skipped, it is outside the folders cleanup may touch",
                    root_text
                ));
                continue;
            }
            let mut walk = Walk::new(&root_path, target, now, cancel);
            walk.files(&mut |path, size| {
                if cancel.cancelled() {
                    self.cancelled = true;
                    return false;
                }
                let mut status = delete_file(path, &root, false);
                if status == Deleted::Readonly {
                    status = delete_file(path, &root, true);
                }
                match status {
                    Deleted::Done => {
                        freed += size;
                        self.result.freed += size;
                        self.result.deleted += 1;
                    }
                    Deleted::InUse | Deleted::Changed | Deleted::Outside | Deleted::Readonly => {
                        self.result.skipped += 1;
                    }
                    Deleted::Gone => {}
                    Deleted::Error(code) => self.error(tr!("{0}: error {1}", path.display(), code)),
                }
                self.report(&target.label);
                true
            });
            if walk.cancelled {
                self.cancelled = true;
            }
            if self.cancelled {
                break;
            }
            if target.patterns.is_empty() {
                remove_empty_dirs(&mut walk.dirs);
            }
        }
        freed
    }

    fn recycle_bin(&mut self) -> u64 {
        let (before, _items) = recycle_bin_size();
        if let Err(error) = empty_recycle_bin() {
            self.error(tr!("Recycle Bin: {0}", error));
        }
        let (after, _items) = recycle_bin_size();
        let freed = before.saturating_sub(after);
        self.result.freed += freed;
        freed
    }

    fn delivery_optimization(&mut self, target: &CleanupTarget, now: f64) -> u64 {
        let size = || -> u64 {
            let mut total = 0u64;
            for root in &target.roots {
                let root = PathBuf::from(root);
                let mut walk = Walk::new(&root, target, now, &NeverCancel);
                walk.files(&mut |_p, s| {
                    total += s;
                    true
                });
            }
            total
        };
        let before = size();
        match crate::runner::ps("Delete-DeliveryOptimizationCache -Force", 600, &[]) {
            Ok(result) if result.code != 0 => {
                let text = result.text();
                let detail = text
                    .lines()
                    .next()
                    .map_or_else(|| tr!("the cleanup failed"), str::to_string);
                self.error(tr!("Delivery Optimization: {0}", detail));
            }
            Ok(_) => {}
            Err(error) => self.error(tr!("Delivery Optimization: {0}", error)),
        }
        let freed = if before > 0 { before.saturating_sub(size()) } else { 0 };
        self.result.freed += freed;
        freed
    }
}

/// Deletes what the selected targets hold. Files in use are skipped, never forced.
pub(super) fn clean(targets: &[CleanupTarget], progress: &dyn Fn(&str), cancel: &dyn Cancel) -> CleanResult {
    clean_at(targets, now_seconds(), progress, cancel)
}

pub(super) fn clean_at(
    targets: &[CleanupTarget],
    now: f64,
    progress: &dyn Fn(&str),
    cancel: &dyn Cancel,
) -> CleanResult {
    clean_with(targets, now, &RootPolicy::from_windows(), progress, cancel)
}

pub(super) fn clean_with(
    targets: &[CleanupTarget],
    now: f64,
    policy: &RootPolicy,
    progress: &dyn Fn(&str),
    cancel: &dyn Cancel,
) -> CleanResult {
    let mut cleaner = Cleaner {
        result: CleanResult::default(),
        progress,
        cancel,
        cancelled: false,
        next_report: Instant::now(),
        policy,
    };
    for target in targets {
        if !target.selected {
            continue;
        }
        if cleaner.cancelled || cancel.cancelled() {
            break;
        }
        progress(&tr!("Cleaning {0}", target.label));
        let freed = match target.kind {
            TargetKind::RecycleBin => cleaner.recycle_bin(),
            TargetKind::DeliveryOptimization => cleaner.delivery_optimization(target, now),
            TargetKind::Files => cleaner.files(target, now),
        };
        cleaner.result.per_target.insert(target.key.clone(), freed);
    }
    cleaner.result
}
