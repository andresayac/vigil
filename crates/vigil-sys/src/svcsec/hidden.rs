//! Services and tasks Windows' own tools do not list.

use std::collections::{HashMap, HashSet};
use std::path::Path;

use windows::Win32::System::Registry::{HKEY_LOCAL_MACHINE, KEY_WOW64_64KEY, REG_BINARY};
use windows::Win32::System::Services::{SC_MANAGER_CONNECT, SC_MANAGER_ENUMERATE_SERVICE};

use crate::hooks::Key;

use super::descriptors::{Presence, listed_services, manager, presence, service_dacl};
use super::keys::{ServiceKey, dword, image_file, string};
use super::rights::denies_query;

/// A service key the Service Control Manager does not show.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HiddenService {
    pub name: String,
    pub image: String,
    pub file: String,
    pub account: String,
    pub driver: bool,
    pub start: u32,
    /// "denied" (its descriptor refuses even a status query), "unregistered" (unknown to the
    /// SCM) or "query_denied" (listed, but its descriptor denies reading it to administrators or
    /// everyone).
    pub reason: &'static str,
}

/// Service keys missing from the SCM's list, classified with `presence` (pure: tests pass fakes).
/// Keys marked for deletion are left out.
pub fn compare_services(
    keys: &[ServiceKey],
    listed: &HashSet<String>,
    mut presence: impl FnMut(&str) -> Presence,
) -> Vec<HiddenService> {
    let mut out = Vec::new();
    for key in keys {
        if key.pending_delete || listed.contains(&key.name.to_lowercase()) {
            continue;
        }
        let reason = match presence(&key.name) {
            Presence::Denied => "denied",
            Presence::Unknown => "unregistered",
            Presence::Listed | Presence::Error => continue,
        };
        out.push(HiddenService {
            name: key.name.clone(),
            image: key.image.clone(),
            file: image_file(key),
            account: key.account.clone(),
            driver: key.is_driver(),
            start: key.start,
            reason,
        });
    }
    out
}

/// Services hidden from the SCM's list or whose descriptor denies reading them; `None` when the
/// lists cannot be read.
pub fn hidden_services(keys: &[ServiceKey]) -> Option<Vec<HiddenService>> {
    let manager = manager(SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE)?;
    let listed = listed_services(&manager)?;
    let mut out = compare_services(keys, &listed, |name| presence(&manager, name));
    for key in keys
        .iter()
        .filter(|k| k.is_win32() && listed.contains(&k.name.to_lowercase()))
    {
        if let Some(dacl) = service_dacl(&manager, &key.name)
            && denies_query(&dacl)
        {
            out.push(HiddenService {
                name: key.name.clone(),
                image: key.image.clone(),
                file: image_file(key),
                account: key.account.clone(),
                driver: false,
                start: key.start,
                reason: "query_denied",
            });
        }
    }
    Some(out)
}

const TREE: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree";

const CACHE_TASKS: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks";

/// A task as the task cache registers it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TreeEntry {
    /// `\Folder\Name`.
    pub path: String,
    pub id: String,
    /// Has its `SD` value: without it the Task Scheduler API does not return the task.
    pub has_sd: bool,
    pub index: Option<u32>,
}

/// A task the Task Scheduler API does not return.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HiddenTask {
    pub path: String,
    /// "no_security_descriptor", "index_zero", "not_listed", "file_only".
    pub reasons: Vec<&'static str>,
    pub command: String,
    pub arguments: String,
    pub account: String,
}

/// The result of the task comparison.
#[derive(Clone, Debug, Default)]
pub struct HiddenTasks {
    /// The task cache could be read (it needs administrator rights).
    pub registry_read: bool,
    /// `System32\Tasks` could be listed (it needs administrator rights).
    pub files_read: bool,
    /// The Task Scheduler API answered.
    pub api_read: bool,
    pub tasks: Vec<HiddenTask>,
}

/// Compares the task cache and the task files with what the API lists (pure; paths compared case
/// insensitively). Returns each hidden path with its reasons.
pub fn compare_tasks(
    tree: &[TreeEntry],
    files: &[String],
    listed: &HashSet<String>,
) -> Vec<(String, Vec<&'static str>)> {
    let mut out: Vec<(String, Vec<&'static str>)> = Vec::new();
    let in_tree: HashSet<String> = tree.iter().map(|t| t.path.to_lowercase()).collect();
    for entry in tree {
        let mut reasons = Vec::new();
        if !listed.contains(&entry.path.to_lowercase()) {
            reasons.push("not_listed");
        }
        if reasons.is_empty() {
            continue;
        }
        if !entry.has_sd {
            reasons.push("no_security_descriptor");
        }
        if entry.index == Some(0) {
            reasons.push("index_zero");
        }
        out.push((entry.path.clone(), reasons));
    }
    for file in files {
        let lower = file.to_lowercase();
        if !in_tree.contains(&lower) && !listed.contains(&lower) {
            out.push((file.clone(), vec!["file_only"]));
        }
    }
    out
}

fn tree_entries(key: &Key, prefix: &str, depth: usize, out: &mut Vec<TreeEntry>) {
    if depth > 16 {
        return;
    }
    let Some(names) = key.subkeys() else { return };
    for name in names {
        let Ok(Some(child)) = Key::open(key.0, &name, KEY_WOW64_64KEY) else {
            continue;
        };
        let path = format!(r"{prefix}\{name}");
        if let Some(values) = child.raw_values() {
            let id = string(&values, "Id");
            if !id.is_empty() {
                out.push(TreeEntry {
                    path: path.clone(),
                    id,
                    has_sd: values
                        .iter()
                        .any(|(n, kind, data)| n.eq_ignore_ascii_case("SD") && *kind == REG_BINARY && !data.is_empty()),
                    index: dword(&values, "Index"),
                });
            }
        }
        tree_entries(&child, &path, depth + 1, out);
    }
}

fn task_files(dir: &Path, prefix: &str, depth: usize, out: &mut Vec<String>) -> bool {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    if depth > 16 {
        return true;
    }
    for entry in entries.flatten() {
        let Ok(meta) = std::fs::symlink_metadata(entry.path()) else {
            continue;
        };
        // Links are never followed.
        if meta.file_type().is_symlink() || std::os::windows::fs::MetadataExt::file_attributes(&meta) & 0x400 != 0 {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        let path = format!(r"{prefix}\{name}");
        if meta.is_dir() {
            task_files(&entry.path(), &path, depth + 1, out);
        } else {
            out.push(path);
        }
    }
    true
}

/// The program and arguments of the first "exec" action in a task cache `Actions` value. The
/// layout is undocumented: a version word, optionally the context ("Author") as a length-prefixed
/// UTF-16 string, then actions tagged 0x6666 (exec) with length-prefixed id, program, arguments and
/// working folder. Anything that does not fit gives `None`.
pub fn parse_actions(blob: &[u8]) -> Option<(String, String)> {
    fn read_string(blob: &[u8], at: &mut usize) -> Option<String> {
        let len = u32::from_le_bytes(blob.get(*at..*at + 4)?.try_into().ok()?) as usize;
        if !len.is_multiple_of(2) || len > 8192 {
            return None;
        }
        let bytes = blob.get(*at + 4..*at + 4 + len)?;
        *at += 4 + len;
        let units: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        Some(String::from_utf16_lossy(&units).trim_end_matches('\0').to_string())
    }
    let mut at = 2;
    while at + 2 <= blob.len() {
        if blob[at] == 0x66 && blob[at + 1] == 0x66 {
            let mut cursor = at + 2;
            if let (Some(_id), Some(program), Some(arguments)) = (
                read_string(blob, &mut cursor),
                read_string(blob, &mut cursor),
                read_string(blob, &mut cursor),
            ) && !program.trim().is_empty()
            {
                return Some((program, arguments));
            }
        }
        at += 1;
    }
    None
}

/// Tasks present in the task cache or `System32\Tasks` that the Task Scheduler API does not
/// return. Without administrator rights neither source can be read and the result says so.
pub fn hidden_tasks() -> HiddenTasks {
    let mut out = HiddenTasks::default();
    let listed: HashSet<String> = match crate::tasks::list() {
        Ok(tasks) => {
            out.api_read = true;
            tasks.into_iter().map(|t| t.path.to_lowercase()).collect()
        }
        Err(_) => return out,
    };
    let mut tree = Vec::new();
    if let Ok(Some(root)) = Key::open(HKEY_LOCAL_MACHINE, TREE, KEY_WOW64_64KEY)
        && root.subkeys().is_some()
    {
        out.registry_read = true;
        tree_entries(&root, "", 0, &mut tree);
    }
    let windir = crate::startup::expand("%SystemRoot%");
    let tasks_dir = format!(r"{windir}\System32\Tasks");
    let mut files = Vec::new();
    out.files_read = task_files(Path::new(&tasks_dir), "", 0, &mut files);
    if !out.registry_read && !out.files_read {
        return out;
    }
    let ids: HashMap<String, String> = tree.iter().map(|t| (t.path.to_lowercase(), t.id.clone())).collect();
    for (path, reasons) in compare_tasks(&tree, &files, &listed) {
        let mut task = HiddenTask {
            path: path.clone(),
            reasons,
            ..HiddenTask::default()
        };
        // The definition file first (it has the account too), then the cache's Actions value.
        if let Some(bytes) = read_at_most(&format!("{tasks_dir}{path}"), 1024 * 1024) {
            let parsed = crate::tasks::from_xml(&path, &crate::tasks::decode_task_file(&bytes));
            task.account = parsed.account.clone();
            if let Some(action) = parsed.actions.iter().find(|a| a.kind == "exec") {
                task.command = action.command.clone();
                task.arguments = action.arguments.clone();
            }
        }
        if task.command.is_empty()
            && let Some(id) = ids.get(&path.to_lowercase())
            && let Ok(Some(key)) = Key::open(HKEY_LOCAL_MACHINE, &format!(r"{CACHE_TASKS}\{id}"), KEY_WOW64_64KEY)
            && let Some(values) = key.raw_values()
            && let Some((_, _, blob)) = values.iter().find(|(n, _, _)| n.eq_ignore_ascii_case("Actions"))
            && let Some((program, arguments)) = parse_actions(blob)
        {
            task.command = program;
            task.arguments = arguments;
        }
        out.tasks.push(task);
    }
    out
}

/// A file of at most `limit` bytes (`None` when it is larger or cannot be read), read without ever
/// holding more than `limit + 1` bytes.
fn read_at_most(path: &str, limit: u64) -> Option<Vec<u8>> {
    use std::io::Read;
    let file = std::fs::File::open(path).ok()?;
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes).ok()?;
    (bytes.len() as u64 <= limit).then_some(bytes)
}
