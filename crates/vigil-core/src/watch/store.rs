//! The saved state, `watch.json`: the user's, shared by both copies of Vigil, and what an elevated copy
//! keeps for administrators only.

use crate::userdir::Dir;
use serde::{Deserialize, Serialize};
use std::io;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use vigil_i18n::tr;
use vigil_sys::watchlog::LogEvent;

use super::compare::{diff, merged};
use super::fingerprint::Fingerprint;
use super::logs::SECURITY_LOG;
use super::watcher::PAUSE_MS;
use super::{Alert, WatchSettings, alert, now_ms, severity_rank};

/// The most alerts kept (the oldest are dropped first).
pub const MAX_ALERTS: usize = 200;

/// Unread critical alerts are never dropped to make room, up to this many alerts in all.
pub const MAX_KEPT: usize = 400;

/// How long a change waits for the other copy of Vigil to finish its own. Generous: a save may
/// retry its rename for a few seconds while an antivirus has the file open, and a change must not
/// be lost because the other copy was slow.
const LOCK_WAIT: Duration = Duration::from_secs(30);

const FILE: &str = "watch.json";

const DAMAGED: &str = "watch.json.bad";

const LOCK: &str = "watch.lock";

/// The alerts saved on this computer that this copy may read, newest first, for readers without a
/// [`Watcher`] (the AI tools); `None` when the watch has not run yet. An elevated copy adds the ones
/// kept for administrators only, as the window does.
pub fn saved_alerts(elevated: bool) -> Option<Vec<Alert>> {
    let private = elevated.then(|| Store::new(vigil_sys::paths::program_data().join("Vigil").join("watch")));
    alerts_of(Store::in_profile().as_ref(), private.as_ref())
}

/// The alerts of the user's state and of the administrators' one, those that exist.
pub(super) fn alerts_of(shared: Option<&Store>, private: Option<&Store>) -> Option<Vec<Alert>> {
    let read = |store: Option<&Store>| store.filter(|s| s.path().exists()).map(|s| s.load().alerts);
    match (read(shared), read(private)) {
        (None, None) => None,
        (shared, private) => Some(merge_alerts(shared.unwrap_or_default(), private.unwrap_or_default())),
    }
}

/// `watch.json`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default, rename_all = "camelCase")]
pub struct WatchFile {
    pub settings: WatchSettings,
    pub baseline: Fingerprint,
    /// Newest first, at most [`MAX_ALERTS`] (plus unread critical ones, up to [`MAX_KEPT`]).
    pub alerts: Vec<Alert>,
    pub next_id: u64,
    /// Notifications are paused until then (ms since 1970).
    pub notify_paused_until: Option<i64>,
    /// The language the user chose last, in any copy of Vigil ("es"); "" before one was chosen.
    /// Alerts, notifications and the tray menu use it.
    pub language: String,
    /// Automatic scans: the schedule's arming time, the last run and its result.
    pub auto_scan: crate::autoscan::AutoScanState,
    /// The check for a newer Vigil: when it last ran and what it found.
    pub update: crate::version_check::UpdateState,
}

/// Drops the oldest alerts beyond [`MAX_ALERTS`], never an unread critical one (up to [`MAX_KEPT`]).
fn keep_alerts(alerts: &mut Vec<Alert>) {
    let mut excess = alerts.len().saturating_sub(MAX_ALERTS);
    let mut index = alerts.len();
    while excess > 0 && index > 0 {
        index -= 1;
        if alerts[index].severity == "critical" && !alerts[index].read {
            continue;
        }
        alerts.remove(index);
        excess -= 1;
    }
    alerts.truncate(MAX_KEPT);
}

impl WatchFile {
    /// Stores new alerts and returns them with their ids and time, most severe first. The list
    /// stays newest first, and within one check the most severe alert comes first.
    pub fn add_alerts(&mut self, mut alerts: Vec<Alert>, now: i64) -> Vec<Alert> {
        // Most severe first, in the order they were found within one severity; the ids count
        // down along that order, so the list (newest, i.e. highest id, first) shows it too.
        alerts.sort_by_key(|a| std::cmp::Reverse(severity_rank(&a.severity)));
        let count = alerts.len() as u64;
        for (index, alert) in alerts.iter_mut().enumerate() {
            alert.id = self.next_id + count - index as u64;
            alert.time = now;
        }
        self.next_id += count;
        let mut all = alerts.clone();
        all.append(&mut self.alerts);
        keep_alerts(&mut all);
        self.alerts = all;
        alerts
    }

    /// Notifications are paused now. A pause that ends further away than [`PAUSE_MS`] (the clock
    /// was set back) has ended.
    pub fn notifications_paused(&self, now: i64) -> bool {
        self.notify_paused_until
            .is_some_and(|until| until > now && until - now <= PAUSE_MS)
    }
}

/// Where `watch.json` lives.
#[derive(Debug, Clone)]
struct Location {
    /// A folder opened by path: `%LOCALAPPDATA%`.
    base: PathBuf,
    /// The folders below it, opened by handle: `Vigil\watch`.
    parts: Vec<String>,
    /// The folder the base must be in once links are resolved: the user's profile.
    inside: Option<PathBuf>,
}

/// Reads and writes `watch.json`. Every change is load-modify-save under a lock that both copies
/// of Vigil take (elevated and not), so neither undoes the other's "mark as read".
pub struct Store {
    location: Location,
    lock: Mutex<()>,
    /// The state as last read, until this copy changes it or sees that the other one did: the
    /// window asks for it on every frame, which must not read the disk.
    cache: Mutex<Option<Arc<WatchFile>>>,
}

/// The state as read, and whether it had to be rebuilt.
struct Loaded {
    file: WatchFile,
    /// The file did not exist yet.
    missing: bool,
    /// The file was damaged: its bytes, to keep aside when the new state is saved (the state
    /// starts again, and an alert says so).
    damaged: Option<Vec<u8>>,
}

impl Store {
    /// `watch.json` in `dir` (tests, and the data folder when the profile cannot be found).
    pub fn new(dir: PathBuf) -> Self {
        let name = dir.file_name().map(|n| n.to_string_lossy().into_owned());
        let (base, parts) = match (dir.parent(), name) {
            (Some(parent), Some(name)) => (parent.to_path_buf(), vec![name]),
            _ => (dir, Vec::new()),
        };
        Self {
            location: Location {
                base,
                parts,
                inside: None,
            },
            lock: Mutex::new(()),
            cache: Mutex::new(None),
        }
    }

    /// `%LOCALAPPDATA%\Vigil\watch`, shared by elevated and standard runs; `None` without a profile.
    pub fn in_profile() -> Option<Self> {
        // From Windows, not the environment (which the user controls).
        let base = vigil_sys::paths::local_app_data()?;
        let profile = vigil_sys::paths::profile()?;
        Some(Self {
            location: Location {
                base,
                parts: vec!["Vigil".into(), "watch".into()],
                inside: Some(profile),
            },
            lock: Mutex::new(()),
            cache: Mutex::new(None),
        })
    }

    fn guard(&self) -> MutexGuard<'_, ()> {
        self.lock.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn folder(&self) -> PathBuf {
        let mut path = self.location.base.clone();
        path.extend(&self.location.parts);
        path
    }

    /// The file's path (only to see whether it changed; it is never opened by this path).
    pub fn path(&self) -> PathBuf {
        self.folder().join(FILE)
    }

    fn open(&self) -> io::Result<Dir> {
        let parts: Vec<&str> = self.location.parts.iter().map(String::as_str).collect();
        Dir::open(&self.location.base, &parts, self.location.inside.as_deref())
    }

    fn read(dir: &Dir) -> Result<Loaded, String> {
        match dir.read(FILE) {
            Ok(bytes) => match serde_json::from_slice::<WatchFile>(&bytes) {
                Ok(mut file) => {
                    keep_alerts(&mut file.alerts);
                    Ok(Loaded {
                        file,
                        missing: false,
                        damaged: None,
                    })
                }
                Err(_) => {
                    // Damaged (a crash or power loss while it was written, or edited by hand):
                    // start again, saying so; `update` keeps the damaged file for a look.
                    let mut file = WatchFile::default();
                    file.add_alerts(
                        vec![alert(
                            "watch",
                            "info",
                            "alerts",
                            tr!("The background watch started again"),
                            tr!(
                                "Its saved state was damaged and was set aside as {0}. Changes made before this moment may not be reported.",
                                DAMAGED
                            ),
                        )],
                        now_ms(),
                    );
                    Ok(Loaded {
                        file,
                        missing: false,
                        damaged: Some(bytes),
                    })
                }
            },
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Loaded {
                file: WatchFile::default(),
                missing: true,
                damaged: None,
            }),
            Err(error) => Err(error.to_string()),
        }
    }

    fn try_load(&self) -> Result<WatchFile, String> {
        let _guard = self.guard();
        let dir = self.open().map_err(|e| e.to_string())?;
        Ok(Self::read(&dir)?.file)
    }

    /// The saved state, read now (defaults when it cannot be read; nothing is written).
    pub fn load(&self) -> WatchFile {
        self.try_load().unwrap_or_default()
    }

    /// The saved state as last read (see [`Store::forget`]); one that could not be read is not kept.
    pub fn current(&self) -> Arc<WatchFile> {
        // Held while reading, so a change made meanwhile is forgotten after this, never before.
        let mut cache = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(file) = &*cache {
            return Arc::clone(file);
        }
        match self.try_load() {
            Ok(file) => Arc::clone(cache.insert(Arc::new(file))),
            Err(_) => Arc::default(),
        }
    }

    /// The next [`Store::current`] reads the file again: the other copy of Vigil changed it.
    pub fn forget(&self) {
        *self.cache.lock().unwrap_or_else(PoisonError::into_inner) = None;
    }

    /// Changes the saved state; it is written only when something changed. A state that cannot
    /// be read (other than missing or damaged) is not overwritten.
    pub fn update<T>(&self, change: impl FnOnce(&mut WatchFile) -> T) -> Result<T, String> {
        let result = self.update_file(change);
        self.forget();
        result
    }

    fn update_file<T>(&self, change: impl FnOnce(&mut WatchFile) -> T) -> Result<T, String> {
        let _guard = self.guard();
        let dir = self.open().map_err(|e| e.to_string())?;
        let _lock = dir.lock(LOCK, LOCK_WAIT).map_err(|e| e.to_string())?;
        let Loaded {
            mut file,
            missing,
            damaged,
        } = Self::read(&dir)?;
        if let Some(bytes) = &damaged {
            dir.write(DAMAGED, bytes).map_err(|e| e.to_string())?;
        }
        let before = file.clone();
        let result = change(&mut file);
        if missing || damaged.is_some() || file != before {
            let text = serde_json::to_vec(&file).map_err(|e| e.to_string())?;
            dir.write(FILE, &text).map_err(|e| e.to_string())?;
        }
        Ok(result)
    }
}

/// Hook sources only administrators can read: Microsoft Defender's exclusions.
fn private_hook(source: &str) -> bool {
    source.starts_with("exclusions")
}

/// Logs only administrators can read.
fn private_log(log: &str) -> bool {
    log.eq_ignore_ascii_case(SECURITY_LOG)
}

/// `section|key` entries of [`Fingerprint::absent`] that belong to the elevated-only part.
fn private_absent(key: &str) -> bool {
    key.starts_with("task|") || key.starts_with("taskfile|") || key.starts_with("hook:exclusions")
}

/// Splits a fingerprint into what a copy of Vigil without administrator rights reads too (kept in
/// the user's `watch.json`, which any program of the user can read and change) and what only an
/// elevated copy reads: scheduled tasks and their files, Defender's exclusions and the Security
/// log. The second part never leaves the administrators-only data folder.
pub fn split_private(fingerprint: &Fingerprint) -> (Fingerprint, Fingerprint) {
    let mut shared = fingerprint.clone();
    let mut private = Fingerprint {
        version: fingerprint.version,
        tasks: shared.tasks.take(),
        task_files: shared.task_files.take(),
        ..Default::default()
    };
    let hooks = std::mem::take(&mut shared.hooks);
    for (source, values) in hooks {
        if private_hook(&source) {
            private.hooks.insert(source, values);
        } else {
            shared.hooks.insert(source, values);
        }
    }
    let events = std::mem::take(&mut shared.events);
    for (log, mark) in events {
        if private_log(&log) {
            private.events.insert(log, mark);
        } else {
            shared.events.insert(log, mark);
        }
    }
    let (secret, open): (Vec<LogEvent>, Vec<LogEvent>) = std::mem::take(&mut shared.event_hits)
        .into_iter()
        .partition(|hit| private_log(&hit.log));
    shared.event_hits = open;
    private.event_hits = secret;
    let absent = std::mem::take(&mut shared.absent);
    for (key, since) in absent {
        if private_absent(&key) {
            private.absent.insert(key, since);
        } else {
            shared.absent.insert(key, since);
        }
    }
    (shared, private)
}

/// Alerts of older `watch.json` files (before [`Alert::private`]) that quote what only
/// administrators can read: tasks, Defender exclusions, and the Security log's accounts and tasks.
fn quotes_private(alert: &Alert) -> bool {
    alert.private
        || alert.kind == "task"
        || (alert.kind == "hook" && alert.target == "protection")
        || (alert.kind == "event" && matches!(alert.target.as_str(), "accounts" | "tasks"))
}

/// Ids of the administrators-only alerts start here, so they never meet the shared file's ids.
pub(super) const PRIVATE_IDS: u64 = 1 << 40;

/// Newest first (time, then id), the order both files keep.
fn newest_first(alerts: &mut [Alert]) {
    alerts.sort_by(|a, b| b.time.cmp(&a.time).then(b.id.cmp(&a.id)));
}

/// What an elevated window shows: its administrators-only alerts and its own copies of the alerts
/// it wrote to the user's file (`mirror`), plus the user's file's other alerts (those the copy
/// without rights raised). A user's-file alert that has a copy here is dropped in favour of the
/// copy, so editing, deleting or marking read the user's file never hides what the elevated copy
/// recorded.
pub fn merge_alerts(shared: Vec<Alert>, private: Vec<Alert>) -> Vec<Alert> {
    let copies: std::collections::HashSet<(u64, i64)> =
        private.iter().filter(|a| a.mirror).map(|a| (a.id, a.time)).collect();
    let mut all: Vec<Alert> = shared
        .into_iter()
        .filter(|a| !copies.contains(&(a.id, a.time)))
        .collect();
    all.extend(private);
    newest_first(&mut all);
    all
}

/// What an elevated check saves (see `Watcher::check_elevated`): `previous` is its own baseline
/// from the administrators-only `private` state, `current` what it read now. Returns the new alerts
/// (most severe first) and the problem to show, if a state could not be saved.
pub(crate) fn record_elevated(
    shared: &Store,
    private: &Store,
    previous: Fingerprint,
    current: Fingerprint,
    now: i64,
) -> (Vec<Alert>, Option<String>) {
    let (old_shared, old_private) = split_private(&previous);
    let (new_shared, new_private) = split_private(&current);
    let shared_alerts = diff(&old_shared, &new_shared);
    let mut private_alerts = diff(&old_private, &new_private);
    for alert in &mut private_alerts {
        alert.private = true;
    }
    let next = merged(&previous, current);
    let (next_shared, _) = split_private(&next);
    let saved = shared.update(|file| {
        file.baseline = next_shared;
        // Alerts an older Vigil left in the user's file that quote secrets move to the data folder.
        let (moved, kept): (Vec<Alert>, Vec<Alert>) =
            std::mem::take(&mut file.alerts).into_iter().partition(quotes_private);
        file.alerts = kept;
        (file.add_alerts(shared_alerts.clone(), now), moved)
    });
    let (mut out, moved, mut problem) = match saved {
        Ok((added, moved)) => (added, moved, None),
        Err(problem) => (Vec::new(), Vec::new(), Some(problem)),
    };
    let unsaved = if problem.is_some() { shared_alerts } else { Vec::new() };
    // Every alert written to the user's file is also kept here: that file can be edited by any
    // program the user runs, this one cannot.
    let mirrors: Vec<Alert> = out
        .iter()
        .map(|alert| Alert {
            mirror: true,
            ..alert.clone()
        })
        .collect();
    let result = private.update(|file| {
        file.baseline = next;
        file.next_id = file.next_id.max(PRIVATE_IDS);
        for mut alert in moved {
            alert.private = true;
            file.alerts.push(alert);
        }
        file.alerts.extend(mirrors);
        newest_first(&mut file.alerts);
        keep_alerts(&mut file.alerts);
        let mut all = private_alerts;
        all.extend(unsaved);
        file.add_alerts(all, now)
    });
    match result {
        Ok(added) => out.extend(added),
        Err(error) => problem = Some(problem.map_or(error.clone(), |p| format!("{p}; {error}"))),
    }
    out.sort_by_key(|a| std::cmp::Reverse(severity_rank(&a.severity)));
    (out, problem)
}
