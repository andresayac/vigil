//! Quarantine: the file is copied through a XOR mask (so the stored copy cannot run and antivirus does
//! not keep flagging it), its record saved next to it, and the original removed. The record format is stable,
//! so a file quarantined in any session can be restored later.

use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::Path;
use std::sync::LazyLock;

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use windows::Wdk::Storage::FileSystem::{FILE_CREATE, FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE, FILE_OPEN};
use windows::Win32::Foundation::HANDLE;
use windows::Win32::Storage::FileSystem::{
    DELETE, FILE_ADD_FILE, FILE_ADD_SUBDIRECTORY, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_LIST_DIRECTORY,
    FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_MODE, FILE_TRAVERSE, FILE_WRITE_ATTRIBUTES,
    MOVEFILE_DELAY_UNTIL_REBOOT, MoveFileExW,
};
use windows::core::{HSTRING, PCWSTR};

use crate::cmdline::{basename, dirname, normalize_path, normcase};
use crate::engine::{OpDef, Outcome};
use crate::error::{ActionError, Result, fail, io_text};
use crate::guards::guard_file;
use crate::json_text;
use crate::nofollow;
use crate::params::Params;
use crate::procs;
use crate::store::Store;
use vigil_i18n::{tl, tr};

/// Never change this key: files already in quarantine are masked with it and could not be restored.
static QKEY: LazyLock<[u8; 32]> = LazyLock::new(|| Sha256::digest(b"process-checker quarantine v1").into());
const CHUNK: usize = 1024 * 1024;

/// XOR with the quarantine key, starting at `offset` of the file (the mask is symmetric).
pub fn mask(chunk: &[u8], offset: u64) -> Vec<u8> {
    let key = &*QKEY;
    let start = (offset % key.len() as u64) as usize;
    chunk
        .iter()
        .enumerate()
        .map(|(i, byte)| byte ^ key[(start + i) % key.len()])
        .collect()
}

/// Copies through the mask; returns the SHA-256 of the plain content.
fn copy_masked(input: &mut File, dst: &Path) -> std::io::Result<String> {
    let mut output = File::create(dst)?;
    let mut digest = Sha256::new();
    let mut buffer = vec![0u8; CHUNK];
    let mut offset = 0u64;
    loop {
        let read = read_full(input, &mut buffer)?;
        if read == 0 {
            break;
        }
        let chunk = &buffer[..read];
        digest.update(chunk);
        output.write_all(&mask(chunk, offset))?;
        offset += read as u64;
    }
    output.flush()?;
    Ok(digest.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

fn read_full(input: &mut File, buffer: &mut [u8]) -> std::io::Result<usize> {
    let mut filled = 0;
    while filled < buffer.len() {
        match input.read(&mut buffer[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(filled)
}

/// The file to quarantine, open without delete sharing: nobody can replace it, rename it or swap a
/// folder on the way to it while it is checked and copied.
struct Source {
    file: File,
    /// Where it really is (long names, no links on the way).
    path: String,
    identity: (u32, u32, u32),
}

/// Opens the file at `path` as itself. One reached through a link (its own, or a folder's on the
/// way) is refused: the user confirmed another path than the file that would be removed.
fn open_source(path: &str) -> Result<Source> {
    let gone = || ActionError::new(tr!("the file no longer exists"));
    let handle =
        nofollow::open_path(Path::new(path), FILE_GENERIC_READ, nofollow::SHARE_NO_DELETE).map_err(|e| {
            match e.kind() {
                std::io::ErrorKind::NotFound => gone(),
                _ => ActionError::new(tr!("could not read the file: {0}", io_text(&e))),
            }
        })?;
    let (real, identity) = checked_path(&handle, path)?;
    Ok(Source {
        file: handle.into_file(),
        path: real,
        identity,
    })
}

/// The real path and the identity of an open file; refused when it is not a plain local file or
/// not the one `path` names.
fn checked_path(handle: &nofollow::Handle, path: &str) -> Result<(String, (u32, u32, u32))> {
    let found =
        nofollow::info(handle).map_err(|e| ActionError::new(tr!("could not read the file: {0}", io_text(&e))))?;
    if nofollow::is_link(&found) {
        return fail(tr!("{0} is a link or a cloud file and is not touched", path));
    }
    if nofollow::is_dir(&found) {
        return fail(tr!("the file no longer exists"));
    }
    let Some(real) = nofollow::final_path(handle.raw()) else {
        return fail(tr!("the file is not on a drive of this computer: {0}", path));
    };
    if normcase(&real) != normcase(&nofollow::long_name(path)) {
        return fail(tr!(
            "{0} is reached through a link; the real file is {1}. Nothing was changed",
            path,
            real
        ));
    }
    Ok((real, nofollow::identity(&found)))
}

/// Removes the file that was copied (the same one, not what may have taken its name since), or has
/// Windows delete it at the next restart when it is in use.
fn delete_or_schedule(path: &str, identity: (u32, u32, u32)) -> Result<&'static str> {
    let failed = |e: &std::io::Error| ActionError::new(tr!("could not remove the original file: {0}", io_text(e)));
    let share = FILE_SHARE_MODE(nofollow::SHARE_NO_DELETE.0 | FILE_SHARE_DELETE.0);
    let access = DELETE | FILE_READ_ATTRIBUTES;
    let handle = nofollow::open_path(Path::new(path), access | FILE_WRITE_ATTRIBUTES, share)
        .or_else(|_| nofollow::open_path(Path::new(path), access, share));
    let error = match handle {
        Ok(handle) => {
            if checked_path(&handle, path)?.1 != identity {
                return fail(tr!("{0} was replaced meanwhile; it was not removed", path));
            }
            match nofollow::delete_open_file(&handle.into_file()) {
                Ok(()) => return Ok("removed"),
                Err(error) => error,
            }
        }
        Err(error) => error,
    };
    if error.kind() != std::io::ErrorKind::PermissionDenied {
        return Err(failed(&error));
    }
    let wide = HSTRING::from(path);
    // SAFETY: `wide` outlives the call; a null target with DELAY_UNTIL_REBOOT schedules a delete.
    match unsafe { MoveFileExW(&wide, PCWSTR::null(), MOVEFILE_DELAY_UNTIL_REBOOT) } {
        Ok(()) => Ok("scheduled"),
        Err(_) => Err(failed(&error)),
    }
}

fn file_times(meta: &fs::Metadata) -> (f64, f64) {
    use std::os::windows::fs::MetadataExt;
    let seconds = |ticks: u64| (ticks as f64 - 116_444_736_000_000_000.0) / 10_000_000.0;
    (seconds(meta.last_write_time()), seconds(meta.creation_time()))
}

pub(crate) fn now_iso() -> String {
    chrono::Local::now().format("%Y-%m-%dT%H:%M:%S").to_string()
}

pub(crate) fn new_id() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

/// Moves a file into quarantine (ending the processes that run it first when `kill`). The file is
/// opened once and held: the guards judge where it really is, and what they judged is what is
/// copied and removed.
pub fn quarantine_file(path: &str, store: &Store, reason: &str, kill: bool, check_signature: bool) -> Result<Outcome> {
    let path = normalize_path(path);
    // The text first, so nothing protected is even opened; then the real place of the open file.
    guard_file(&path, false)?;
    let mut source = open_source(&path)?;
    guard_file(&source.path, check_signature)?;
    let mut killed = Vec::new();
    if kill {
        let procs = procs::find_processes(Some(&source.path), &[], &[], None);
        if !procs.is_empty() {
            let (done, failed) = procs::terminate(&procs, false);
            if !failed.is_empty() {
                return fail(tr!(
                    "the file is in use and its process could not be ended: {0}",
                    failed.join("; ")
                ));
            }
            killed = done;
        }
    }
    let qid = new_id();
    let blob = store.quarantine_dir().join(format!("{qid}.bin"));
    let read_error = |e: &std::io::Error| ActionError::new(tr!("could not read the file: {0}", io_text(e)));
    let meta = source.file.metadata().map_err(|e| read_error(&e))?;
    let sha256 = match copy_masked(&mut source.file, &blob) {
        Ok(hash) => hash,
        Err(e) => {
            let _ = fs::remove_file(&blob);
            return Err(read_error(&e));
        }
    };
    let (modified, created) = file_times(&meta);
    let name = basename(&path).to_string();
    let mut record = json!({
        "id": qid, "original_path": path, "name": name, "size": meta.len(), "sha256": sha256,
        "quarantined_at": now_iso(), "modified": modified, "created": created, "reason": reason,
    });
    // Closed so it can be opened again for deletion: that open checks it is still the same file.
    let Source {
        file,
        path: real,
        identity,
    } = source;
    drop(file);
    let state = match delete_or_schedule(&real, identity) {
        Ok(state) => state,
        Err(error) => {
            let _ = fs::remove_file(&blob);
            return Err(error);
        }
    };
    if let Some(map) = record.as_object_mut() {
        map.insert("state".into(), Value::String(state.into()));
    }
    let meta_path = store.quarantine_dir().join(format!("{qid}.json"));
    fs::write(&meta_path, json_text::dumps_indent1(&record))
        .map_err(|e| ActionError::new(tr!("could not save the quarantine record: {0}", io_text(&e))))?;
    let mut message = if state == "scheduled" {
        tr!(
            "copied {0} to quarantine; the file is in use, so Windows will delete it at the next restart",
            name
        )
    } else {
        tr!("moved {0} to quarantine", name)
    };
    if !killed.is_empty() {
        message.push_str(&format!(" (ended {})", killed.join(", ")));
    }
    Ok(Outcome::new(message, Some(json!({ "quarantine_id": qid }))))
}

fn valid_id(qid: &str) -> Result<()> {
    // Ids are uuid hex; anything else could point outside the quarantine folder.
    if qid.is_empty() || !qid.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
        return fail(tr!("that file is no longer in quarantine"));
    }
    Ok(())
}

/// Puts a quarantined file back where it was (refuses to overwrite a file that is there now).
pub fn restore_quarantined(qid: &str, store: &Store) -> Result<String> {
    valid_id(qid)?;
    let meta_path = store.quarantine_dir().join(format!("{qid}.json"));
    let blob = store.quarantine_dir().join(format!("{qid}.bin"));
    if !meta_path.is_file() || !blob.is_file() {
        return fail(tr!("that file is no longer in quarantine"));
    }
    let text = fs::read_to_string(&meta_path)
        .map_err(|e| ActionError::new(tr!("could not read the quarantine record: {0}", io_text(&e))))?;
    let meta: Value = serde_json::from_str(text.trim_start_matches('\u{feff}'))
        .map_err(|e| ActionError::new(tr!("the quarantine record is damaged: {0}", e)))?;
    let target = meta
        .get("original_path")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if target.is_empty() {
        return fail(tr!("the quarantine record is damaged: it has no original path"));
    }
    // The record lives in the administrators-only data folder, but the folders on the way to the
    // original place may be anyone's: the file is written only through folders that are not links,
    // never over an existing file, and only where a quarantined file could have come from.
    let target = normalize_path(&target);
    if crate::cmdline::is_remote_path(&target) || !local_absolute(&target) {
        return fail(tr!("the original place is not a local folder: {0}", target));
    }
    guard_file(&target, false)?;
    if Path::new(&target).exists() || fs::symlink_metadata(&target).is_ok() {
        let scheduled = meta.get("state").and_then(Value::as_str) == Some("scheduled");
        return fail(tr!(
            "a file already exists at {0}{1}",
            target,
            if scheduled {
                tr!(" (it is scheduled for deletion at the next restart; restart first)")
            } else {
                String::new()
            }
        ));
    }
    let folder = dirname(&target);
    let held = safe_folder(&folder)?;
    if let Err(error) = write_restored(&held, &target, &blob, &meta) {
        // The file is gone by now (deleted when its handle closed); so are the folders made for it.
        held.remove_created();
        return Err(error);
    }
    drop(held);
    let _ = fs::remove_file(&blob);
    let _ = fs::remove_file(&meta_path);
    let name = meta.get("name").and_then(Value::as_str).unwrap_or(qid);
    Ok(tr!("restored {0} to {1}", name, target))
}

/// `C:\...`: a drive letter and an absolute path (no `\\?\`, UNC or device names).
fn local_absolute(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes.len() > 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\'
}

/// The folders from the drive root to `folder`, each opened relative to the one before
/// (`NtCreateFile` with a root directory and `OBJ_DONT_REPARSE`), never by path, and held without
/// delete sharing, so none of them can be renamed or swapped while the file is written. A folder
/// someone else holds open for deletion is refused (there is no fallback that shares delete
/// access). A missing folder is created relative to its parent's handle and checked the same way;
/// any link (junction, symbolic link, mount point) on the way refuses the restore.
struct HeldFolders {
    /// Root first, `folder` last, each with whether this restore created it.
    handles: Vec<(nofollow::Handle, bool)>,
    /// `folder` as Windows names it (long names, the drive's real letter).
    real: String,
}

impl HeldFolders {
    fn last(&self) -> Option<&nofollow::Handle> {
        self.handles.last().map(|(handle, _)| handle)
    }

    /// Removes the folders this restore created, deepest first (empty by then), through their
    /// handles; the others are only closed.
    fn remove_created(mut self) {
        while let Some((handle, created)) = self.handles.pop() {
            if created {
                let _ = nofollow::delete_on_close(handle.raw());
            }
            drop(handle);
        }
    }
}

fn safe_folder(folder: &str) -> Result<HeldFolders> {
    let parts: Vec<&str> = folder.trim_end_matches('\\').split('\\').collect();
    let not_local = || ActionError::new(tr!("the original place is not a local folder: {0}", folder));
    let (drive, below) = parts.split_first().ok_or_else(not_local)?;
    if drive.len() != 2 || !below.iter().all(|part| nofollow::plain_name(part)) {
        return Err(not_local());
    }
    let mut held = HeldFolders {
        handles: Vec::with_capacity(parts.len()),
        real: String::new(),
    };
    match open_folders(&mut held, drive, below, folder) {
        Ok(()) => Ok(held),
        Err(error) => {
            held.remove_created();
            Err(error)
        }
    }
}

fn open_folders(held: &mut HeldFolders, drive: &str, below: &[&str], folder: &str) -> Result<()> {
    let walk = FILE_TRAVERSE | FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES;
    let mut path = format!("{drive}\\");
    let open_error = |path: &str, e: &std::io::Error| -> ActionError {
        match e.raw_os_error() {
            // ERROR_SHARING_VIOLATION: another program holds it open, possibly to move it.
            Some(32) => ActionError::new(tr!(
                "{0} is held by another program that could move it; the file was not restored",
                path
            )),
            // A link met by an open that refuses links.
            Some(681 | 1920 | 4395) => ActionError::new(tr!("{0} is a link; the file was not restored", path)),
            _ => ActionError::new(tr!("could not open {0}: {1}", path, io_text(e))),
        }
    };
    let root = nofollow::open_path(
        Path::new(&path),
        walk | FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY,
        nofollow::SHARE_NO_DELETE,
    )
    .or_else(|_| nofollow::open_path(Path::new(&path), walk, nofollow::SHARE_NO_DELETE))
    .map_err(|e| open_error(&path, &e))?;
    check_folder(&root, &path)?;
    held.handles.push((root, false));
    for part in below {
        if !path.ends_with('\\') {
            path.push('\\');
        }
        path.push_str(part);
        let Some(parent) = held.last() else {
            return fail(tr!("the original place is not a local folder: {0}", folder));
        };
        let open = |access| {
            nofollow::open_at(
                parent,
                part,
                access,
                nofollow::SHARE_NO_DELETE,
                FILE_OPEN,
                FILE_DIRECTORY_FILE,
            )
        };
        let existing = open(walk | FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY).or_else(|e| match e.kind() {
            std::io::ErrorKind::PermissionDenied => open(walk),
            _ => Err(e),
        });
        let (handle, created) = match existing {
            Ok(handle) => (handle, false),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let access = walk | FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY | DELETE;
                let made = nofollow::open_at(
                    parent,
                    part,
                    access,
                    nofollow::SHARE_NO_DELETE,
                    FILE_CREATE,
                    FILE_DIRECTORY_FILE,
                )
                .map_err(|e| ActionError::new(tr!("could not create {0}: {1}", path, io_text(&e))))?;
                (made, true)
            }
            Err(e) => return Err(open_error(&path, &e)),
        };
        // Pushed before the check, so a folder this restore made is removed if the check fails.
        held.handles.push((handle, created));
        if let Some(handle) = held.last() {
            check_folder(handle, &path)?;
        }
    }
    let last = held
        .last()
        .ok_or_else(|| ActionError::new(tr!("could not open {0}", folder)))?;
    let real = nofollow::final_path(last.raw()).ok_or_else(|| ActionError::new(tr!("could not open {0}", folder)))?;
    if !real.eq_ignore_ascii_case(&nofollow::long_name(folder)) {
        return fail(tr!(
            "{0} is reached through a link ({1}); the file was not restored",
            folder,
            real
        ));
    }
    held.real = real;
    Ok(())
}

/// What was opened is a folder and not a link.
fn check_folder(handle: &nofollow::Handle, path: &str) -> Result<()> {
    let found =
        nofollow::info(handle).map_err(|e| ActionError::new(tr!("could not open {0}: {1}", path, io_text(&e))))?;
    if nofollow::is_link(&found) || !nofollow::is_dir(&found) {
        return fail(tr!("{0} is a link; the file was not restored", path));
    }
    Ok(())
}

/// Creates the file (never an existing one) relative to the held folder, fills it from the
/// quarantined copy and checks its hash. On an error the new file is deleted when it closes.
fn write_restored(held: &HeldFolders, target: &str, blob: &Path, meta: &Value) -> Result<()> {
    let mut output = create_in(held, target)?;
    let sha256 = match unmask_into(blob, &mut output) {
        Ok(sha) => sha,
        Err(e) => {
            discard(&output);
            return fail(tr!("could not restore: {0}", io_text(&e)));
        }
    };
    if Some(sha256.as_str()) != meta.get("sha256").and_then(Value::as_str) {
        discard(&output);
        return fail(tr!(
            "the quarantined copy is damaged (hash mismatch); it was not restored"
        ));
    }
    let modified = meta.get("modified").and_then(Value::as_f64).filter(|m| *m != 0.0);
    if let Some(modified) = modified {
        let time = std::time::UNIX_EPOCH + std::time::Duration::from_secs_f64(modified.max(0.0));
        let _ = output.set_times(fs::FileTimes::new().set_modified(time).set_accessed(time));
    }
    Ok(())
}

/// Creates `target` (a new file, never an existing one) relative to the held folder's handle and
/// checks Windows put it there.
fn create_in(held: &HeldFolders, target: &str) -> Result<File> {
    use std::os::windows::io::AsRawHandle;
    let name = basename(target);
    let folder = held
        .last()
        .ok_or_else(|| ActionError::new(tr!("the original place is not a local folder: {0}", target)))?;
    let file = nofollow::open_at(
        folder,
        name,
        FILE_GENERIC_READ | FILE_GENERIC_WRITE | DELETE,
        FILE_SHARE_MODE(0),
        FILE_CREATE,
        FILE_NON_DIRECTORY_FILE,
    )
    .map_err(|e| match e.kind() {
        std::io::ErrorKind::AlreadyExists => ActionError::new(tr!("a file already exists at {0}{1}", target, "")),
        _ => ActionError::new(tr!("could not restore: {0}", io_text(&e))),
    })?
    .into_file();
    let expected = format!("{}\\{}", held.real.trim_end_matches('\\'), name);
    match nofollow::final_path(HANDLE(file.as_raw_handle())) {
        Some(real) if real.eq_ignore_ascii_case(&expected) => Ok(file),
        other => {
            discard(&file);
            fail(tr!(
                "{0} is reached through a link ({1}); the file was not restored",
                target,
                other.unwrap_or_default()
            ))
        }
    }
}

/// Marks a file this restore created for deletion when its handle closes.
fn discard(file: &File) {
    use std::os::windows::io::AsRawHandle;
    let _ = nofollow::delete_on_close(HANDLE(file.as_raw_handle()));
}

/// Copies the quarantined (masked) copy into `output`; returns the SHA-256 of the plain content.
fn unmask_into(blob: &Path, output: &mut File) -> std::io::Result<String> {
    let mut input = File::open(blob)?;
    let mut digest = Sha256::new();
    let mut buffer = vec![0u8; CHUNK];
    let mut offset = 0u64;
    loop {
        let read = read_full(&mut input, &mut buffer)?;
        if read == 0 {
            break;
        }
        let plain = mask(&buffer[..read], offset);
        digest.update(&plain);
        output.write_all(&plain)?;
        offset += read as u64;
    }
    output.flush()?;
    Ok(digest.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

pub(crate) const OPS: &[OpDef] = &[
    OpDef::new("quarantine.restore", tl!("Restore from quarantine"), op_restore).no_admin(),
    OpDef::new("quarantine.delete", tl!("Delete from quarantine"), op_delete).no_admin(),
];

fn op_restore(p: Params<'_>, store: &Store, _id: &str) -> Result<Outcome> {
    restore_quarantined(&p.req_str("id")?, store).map(Outcome::done)
}

fn op_delete(p: Params<'_>, store: &Store, _id: &str) -> Result<Outcome> {
    delete_quarantined(&p.req_str("id")?, store).map(Outcome::done)
}

/// Deletes the quarantined copy and its record for good.
pub fn delete_quarantined(qid: &str, store: &Store) -> Result<String> {
    valid_id(qid)?;
    let meta_path = store.quarantine_dir().join(format!("{qid}.json"));
    let mut name = qid.to_string();
    if let Ok(text) = fs::read_to_string(&meta_path)
        && let Ok(meta) = serde_json::from_str::<Value>(text.trim_start_matches('\u{feff}'))
        && let Some(saved) = meta.get("name").and_then(Value::as_str).filter(|n| !n.is_empty())
    {
        name = saved.to_string();
    }
    // The copy first: while it is there its record stays, so it is still listed.
    for path in [store.quarantine_dir().join(format!("{qid}.bin")), meta_path] {
        match fs::remove_file(&path) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                return fail(tr!("could not delete {0}: {1}", name, io_text(&error)));
            }
            _ => {}
        }
    }
    Ok(tr!("permanently deleted {0}", name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mask_is_symmetric_across_chunks() {
        let data: Vec<u8> = (0..70_001u32)
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
            .collect();
        let mut masked = mask(&data[..33_333], 0);
        masked.extend(mask(&data[33_333..], 33_333));
        assert_ne!(masked, data);
        assert_eq!(mask(&masked, 0), data);
    }

    #[test]
    fn the_key_never_changes() {
        assert_eq!(&QKEY[..4], &Sha256::digest(b"process-checker quarantine v1")[..4]);
        assert_eq!(mask(&[0, 0], 0), QKEY[..2].to_vec());
    }
}
