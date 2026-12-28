//! The watch itself: the thread that checks, notifies through its host and starts automatic scans.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, PoisonError};
use std::thread;
use std::time::{Duration, Instant};
use vigil_i18n::tr;

use super::claim::claim_watch;
use super::compare::{diff, merged, quiet};
use super::read::{modified_ms, read_fingerprint};
use super::store::{MAX_ALERTS, Store, WatchFile, merge_alerts, record_elevated};
use super::{Alert, WatchSettings, now_ms, severity_rank};

/// How often the fingerprint is compared.
pub const INTERVAL: Duration = Duration::from_secs(60);

/// How often a window looks whether the other copy of Vigil changed the saved state.
pub const REFRESH: Duration = Duration::from_secs(3);

/// Notifications closer together than this are grouped into one.
pub const TOAST_GAP_MS: u64 = 2 * 60 * 1000;

/// "Pause notifications for 1 hour".
pub const PAUSE_MS: i64 = 60 * 60 * 1000;

/// Milliseconds on a clock that never goes back (unlike the wall clock).
pub fn monotonic_ms() -> u64 {
    static START: OnceLock<Instant> = OnceLock::new();
    let start = START.get_or_init(Instant::now);
    u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// Groups bursts: the first alert is shown at once; alerts that come within [`TOAST_GAP_MS`] of the
/// last notification wait and are shown together. Times are [`monotonic_ms`].
#[derive(Debug, Default)]
pub struct RateLimit {
    gap_ms: u64,
    last: Option<u64>,
    pending: Vec<Alert>,
}

impl RateLimit {
    pub fn new(gap_ms: u64) -> Self {
        Self {
            gap_ms,
            last: None,
            pending: Vec::new(),
        }
    }

    /// Queues alerts and returns the batch to show now as one notification (empty: nothing yet).
    pub fn offer(&mut self, alerts: Vec<Alert>, now: u64) -> Vec<Alert> {
        self.pending.extend(alerts);
        if self.pending.len() > MAX_ALERTS {
            let extra = self.pending.len() - MAX_ALERTS;
            self.pending.drain(..extra);
        }
        if self.pending.is_empty() || self.last.is_some_and(|last| now.saturating_sub(last) < self.gap_ms) {
            return Vec::new();
        }
        self.last = Some(now);
        std::mem::take(&mut self.pending)
    }

    /// Drops what is waiting (notifications were paused or turned off).
    pub fn clear(&mut self) {
        self.pending.clear();
    }
}

/// The notification for a batch: (title, body, page to open). The most severe alerts are named.
pub fn toast_text(batch: &[Alert]) -> (String, String, String) {
    match batch {
        [] => (String::new(), String::new(), String::new()),
        [one] => (one.title.clone(), one.detail.clone(), one.target.clone()),
        many => {
            let mut sorted: Vec<&Alert> = many.iter().collect();
            sorted.sort_by_key(|a| std::cmp::Reverse(severity_rank(&a.severity)));
            let mut lines: Vec<String> = sorted.iter().take(3).map(|a| a.title.clone()).collect();
            if many.len() > 3 {
                lines.push(tr!("and {0} more", many.len() - 3));
            }
            let first = &many[0].target;
            let target = if many.iter().all(|a| &a.target == first) {
                first.clone()
            } else {
                "alerts".into()
            };
            (tr!("Vigil noticed {0} changes", many.len()), lines.join("\n"), target)
        }
    }
}

/// Runs `f` in the language saved in the state ("" keeps this copy's own language).
pub fn in_language<R>(language: &str, f: impl FnOnce() -> R) -> R {
    if language.is_empty() {
        f()
    } else {
        vigil_i18n::with_language(language, f)
    }
}

/// What the UI shows (Home, Alerts, the status bar, Settings).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Status {
    /// This copy runs the checks; false: another Vigil window does.
    pub owner: bool,
    pub watching: bool,
    /// Last check by this copy (ms since 1970).
    pub last_check: Option<i64>,
    pub unread: usize,
    pub notify_paused_until: Option<i64>,
    /// Scheduled tasks are watched only when elevated.
    pub tasks_watched: bool,
    /// Windows logs the last check could not read (the Security log without administrator rights).
    pub logs_hidden: Vec<String>,
    pub settings: WatchSettings,
    /// Vigil starts in the tray at sign-in.
    pub autostart: bool,
    /// The newest alerts (at most five).
    pub recent: Vec<Alert>,
    /// The last check failed to save its state (shown, never fatal).
    pub error: Option<String>,
    /// Automatic scans: the schedule, the next and the last one.
    pub auto_scan: crate::autoscan::AutoScanView,
}

/// What the watch needs from the front end it runs in.
pub trait WatchHost: Send + Sync {
    /// This copy took over the watch from one that quit: it gets the tray icon.
    fn became_owner(&self);
    /// Shows a notification about `page` (already in the watch's language).
    fn notify(&self, title: &str, body: &str, page: &str);
    /// The watch's state changed: refresh the window and the tray menu.
    fn changed(&self, status: &Status);
}

/// The tray menu's two changing texts, for the state in `file`: (watching, notifications).
fn tray_texts(file: &WatchFile) -> (String, String) {
    let watching = if file.settings.watching {
        tr!("Pause watching")
    } else {
        tr!("Resume watching")
    };
    let notifications = if file.notifications_paused(now_ms()) {
        tr!("Resume notifications")
    } else {
        tr!("Pause notifications for 1 hour")
    };
    (watching, notifications)
}

pub struct Watcher {
    pub(crate) store: Store,
    /// An elevated copy's own state in the administrators-only data folder: the whole baseline
    /// it compares with, and the alerts that quote what only administrators can read.
    private: OnceLock<Store>,
    elevated: bool,
    owner: AtomicBool,
    last_check: AtomicI64,
    error: Mutex<Option<String>>,
    wake: (Mutex<bool>, Condvar),
    limiter: Mutex<RateLimit>,
    /// The saved state's size and time when this copy last looked (to see the other copy's changes).
    seen: Mutex<Option<(u64, i64)>>,
    /// Logs the last check could not read.
    logs_hidden: Mutex<Vec<String>>,
    /// Where automatic scans save their reports (the data folder's `scans`); unset: no scans.
    pub(crate) scans: OnceLock<PathBuf>,
    /// An automatic scan runs in this copy.
    pub(crate) scan_running: AtomicBool,
    /// Battery, full screen and processor use, for automatic scans.
    pub(crate) conditions: crate::autoscan::SystemConditions,
}

impl Watcher {
    pub fn new(store: Store, elevated: bool, owner: bool) -> Self {
        Self {
            store,
            private: OnceLock::new(),
            elevated,
            owner: AtomicBool::new(owner),
            last_check: AtomicI64::new(0),
            error: Mutex::new(None),
            wake: (Mutex::new(false), Condvar::new()),
            limiter: Mutex::new(RateLimit::new(TOAST_GAP_MS)),
            seen: Mutex::new(None),
            logs_hidden: Mutex::new(Vec::new()),
            scans: OnceLock::new(),
            scan_running: AtomicBool::new(false),
            conditions: crate::autoscan::SystemConditions::default(),
        }
    }

    /// An elevated copy's own state, in its administrators-only data folder (`dir`, not the
    /// user's profile): see [`split_private`]. Ignored for a copy without administrator rights.
    pub fn set_private_store(&self, dir: PathBuf) {
        if self.elevated {
            let store = Store::new(dir);
            if store.path() != self.store.path() {
                let _ = self.private.set(store);
            }
        }
    }

    fn private_store(&self) -> Option<&Store> {
        self.private.get().filter(|_| self.elevated)
    }

    /// Every alert this copy may show, newest first: the shared ones, plus the administrators-only
    /// ones for an elevated copy (whose own copies replace the user's file's, see [`merge_alerts`]).
    pub fn alerts(&self) -> Vec<Alert> {
        let shared = self.store.current().alerts.clone();
        match self.private_store() {
            Some(private) => merge_alerts(shared, private.current().alerts.clone()),
            None => shared,
        }
    }

    /// Marks alerts read (`None`: all of them), in both states.
    pub fn mark_read(&self, ids: Option<&[u64]>) -> Result<(), String> {
        let mark = |file: &mut WatchFile| {
            for alert in &mut file.alerts {
                if ids.is_none_or(|ids| ids.contains(&alert.id)) {
                    alert.read = true;
                }
            }
        };
        if let Some(private) = self.private_store() {
            private.update(mark)?;
        }
        self.store.update(mark)
    }

    /// Deletes every alert, in both states.
    pub fn clear_alerts(&self) -> Result<(), String> {
        if let Some(private) = self.private_store() {
            private.update(|file| file.alerts.clear())?;
        }
        self.store.update(|file| file.alerts.clear())
    }

    /// Lets this copy run automatic scans, saving their reports in `dir`.
    pub fn set_scans_dir(&self, dir: PathBuf) {
        let _ = self.scans.set(dir);
    }

    pub fn owner(&self) -> bool {
        self.owner.load(Ordering::Acquire)
    }

    pub fn settings(&self) -> WatchSettings {
        self.store.current().settings.clone()
    }

    /// Saves the settings the user chose. The two notices already shown keep their marks.
    pub fn apply_settings(&self, settings: WatchSettings) -> Result<(), String> {
        let resumed = self.store.update(|file| {
            let resumed = settings.watching && !file.settings.watching;
            file.settings = WatchSettings {
                tray_notice_shown: file.settings.tray_notice_shown,
                welcome_shown: file.settings.welcome_shown,
                ..settings
            };
            resumed
        })?;
        if resumed {
            self.check_soon();
        }
        Ok(())
    }

    /// The welcome was shown: it does not open by itself again.
    pub fn welcome_shown(&self) {
        let _ = self.store.update(|file| file.settings.welcome_shown = true);
    }

    /// The notice that Vigil stays in the tray was shown.
    pub fn tray_notice_shown(&self) {
        let _ = self.store.update(|file| file.settings.tray_notice_shown = true);
    }

    /// Notifications are paused now.
    pub fn notifications_paused(&self) -> bool {
        self.store.current().notifications_paused(now_ms())
    }

    /// When the check for a newer Vigil last ran (ms since 1970; 0: never).
    pub fn last_update_check(&self) -> i64 {
        self.store.current().update.last_check
    }

    /// The tray menu's two changing texts now: (watching, notifications).
    pub fn tray_texts(&self) -> (String, String) {
        tray_texts(&self.store.current())
    }

    /// The language alerts and the tray use ("" when none was chosen yet).
    pub fn language(&self) -> String {
        self.store.current().language.clone()
    }

    /// Records the language the user chose (in this copy's Settings).
    pub fn set_language(&self, language: &str) {
        let _ = self.store.update(|file| file.language = language.to_string());
    }

    /// At start: a state without a language takes this copy's one.
    pub fn adopt_language(&self, language: &str) {
        let _ = self.store.update(|file| {
            if file.language.is_empty() {
                file.language = language.to_string();
            }
        });
    }

    pub fn status(&self) -> Status {
        let file = self.store.current();
        let alerts = self.alerts();
        let last = self.last_check.load(Ordering::Acquire);
        Status {
            owner: self.owner(),
            watching: file.settings.watching,
            last_check: (last > 0).then_some(last),
            unread: alerts.iter().filter(|a| !a.read).count(),
            notify_paused_until: file.notify_paused_until.filter(|_| file.notifications_paused(now_ms())),
            // Another copy does the checks: whether it can read the tasks is not known here.
            tasks_watched: self.elevated && self.owner(),
            logs_hidden: if self.owner() {
                self.logs_hidden.lock().unwrap_or_else(PoisonError::into_inner).clone()
            } else {
                Vec::new()
            },
            autostart: vigil_actions::autostart::enabled(),
            recent: alerts.iter().take(5).cloned().collect(),
            auto_scan: crate::autoscan::view(
                &file.settings,
                &file.auto_scan,
                self.scan_running.load(Ordering::Acquire),
            ),
            settings: file.settings.clone(),
            error: self.error.lock().unwrap_or_else(PoisonError::into_inner).clone(),
        }
    }

    /// Wakes the thread for a check now (after Resume watching).
    pub fn check_soon(&self) {
        let (lock, wake) = &self.wake;
        *lock.lock().unwrap_or_else(PoisonError::into_inner) = true;
        wake.notify_all();
    }

    /// Turns the checks on or off (`None` toggles). Returns whether watching is on now.
    pub fn set_watching(&self, value: Option<bool>) -> bool {
        self.store
            .update(|file| {
                file.settings.watching = value.unwrap_or(!file.settings.watching);
                file.settings.watching
            })
            .unwrap_or(false)
    }

    /// Pauses notifications for an hour (true) or resumes them (false).
    pub fn pause_notifications(&self, pause: bool) {
        let _ = self.store.update(|file| {
            file.notify_paused_until = pause.then(|| now_ms() + PAUSE_MS);
        });
    }

    /// Waits up to `timeout`; true when woken by [`check_soon`](Self::check_soon).
    fn sleep(&self, timeout: Duration) -> bool {
        let (lock, wake) = &self.wake;
        let flag = lock.lock().unwrap_or_else(PoisonError::into_inner);
        let (mut flag, _) = wake
            .wait_timeout_while(flag, timeout, |woken| !*woken)
            .unwrap_or_else(PoisonError::into_inner);
        std::mem::take(&mut *flag)
    }

    /// Whether the saved state changed since this copy last looked (another copy wrote it).
    pub(super) fn state_changed(&self) -> bool {
        let now = std::fs::metadata(self.store.path())
            .ok()
            .map(|meta| (meta.len(), modified_ms(&meta)));
        let mut seen = self.seen.lock().unwrap_or_else(PoisonError::into_inner);
        let changed = seen.is_some() && *seen != now;
        if *seen != now {
            self.store.forget();
        }
        *seen = now;
        changed
    }

    /// One check: read, compare, store. Returns the new alerts.
    fn check(&self) -> Vec<Alert> {
        if let Some(private) = self.private_store() {
            return self.check_elevated(private);
        }
        let previous = self.store.load().baseline;
        let current = read_fingerprint(self.elevated, &previous);
        *self.logs_hidden.lock().unwrap_or_else(PoisonError::into_inner) = current.logs_hidden.clone();
        let now = now_ms();
        let result = self.store.update(|file| {
            let alerts = diff(&file.baseline, &current);
            file.baseline = merged(&file.baseline, current);
            file.add_alerts(alerts, now)
        });
        self.last_check.store(now, Ordering::Release);
        let mut error = self.error.lock().unwrap_or_else(PoisonError::into_inner);
        match result {
            Ok(alerts) => {
                *error = None;
                alerts
            }
            Err(problem) => {
                *error = Some(problem);
                Vec::new()
            }
        }
    }

    /// [`check`](Self::check) for an elevated copy. It compares with its own baseline from the
    /// administrators-only data folder, never with the user's `watch.json` (which any program of
    /// the user can change, e.g. to slip its own persistence into the baseline): a first check
    /// there only records what is there. The user's file gets what a copy without rights would
    /// read too (for one that takes the watch over later) and the alerts that quote nothing secret;
    /// tasks, Defender exclusions and the Security log stay in the data folder. When the user's
    /// file can't be written (another program holds its lock), every alert is kept there instead.
    fn check_elevated(&self, private: &Store) -> Vec<Alert> {
        let previous = private.load().baseline;
        let current = read_fingerprint(true, &previous);
        *self.logs_hidden.lock().unwrap_or_else(PoisonError::into_inner) = current.logs_hidden.clone();
        let now = now_ms();
        let (out, problem) = record_elevated(&self.store, private, previous, current, now);
        self.last_check.store(now, Ordering::Release);
        *self.error.lock().unwrap_or_else(PoisonError::into_inner) = problem;
        out
    }

    /// The alerts to show now as one notification, after the settings, the pause and the rate limit.
    fn to_notify(&self, alerts: Vec<Alert>) -> Vec<Alert> {
        let file = self.store.current();
        let mut limiter = self.limiter.lock().unwrap_or_else(PoisonError::into_inner);
        if file.notifications_paused(now_ms()) {
            limiter.clear();
            return Vec::new();
        }
        let wanted = alerts
            .into_iter()
            .filter(|a| file.settings.notifies(&a.kind) && !quiet(a))
            .collect();
        limiter.offer(wanted, monotonic_ms())
    }

    /// Starts the background thread (checks only while this copy owns the watch). `host` is the
    /// front end: it gets the tray icon when this copy takes the watch over, shows the
    /// notifications and refreshes what shows the watch's state.
    pub fn start(self: &Arc<Self>, host: Arc<dyn WatchHost>) {
        let watcher = Arc::clone(self);
        let spawned = thread::Builder::new()
            .name("vigil-watch".into())
            .spawn(move || watcher.run(&host));
        if let Err(error) = spawned {
            eprintln!("could not start the watch: {error}");
        }
    }

    fn run(self: &Arc<Self>, host: &Arc<dyn WatchHost>) {
        crate::notify::init_thread();
        let mut next_check = Instant::now();
        loop {
            if !self.owner() && claim_watch() {
                self.owner.store(true, Ordering::Release);
                host.became_owner();
                next_check = Instant::now();
            }
            if self.owner() && Instant::now() >= next_check {
                next_check = Instant::now() + INTERVAL;
                if self.settings().watching {
                    let language = self.language();
                    in_language(&language, || {
                        let alerts = self.check();
                        let batch = self.to_notify(alerts);
                        if !batch.is_empty() {
                            let (title, body, target) = toast_text(&batch);
                            host.notify(&title, &body, &target);
                        }
                    });
                    // An automatic scan, when one is due (it runs on its own thread).
                    crate::autoscan::tick(self, host);
                    self.state_changed();
                    host.changed(&self.status());
                }
                // The opt-in daily check for a newer Vigil (its own thread; also while paused).
                crate::version_check::tick(self);
            } else if self.state_changed() {
                // The other copy (or a window of this one) changed the state: show it.
                host.changed(&self.status());
            }
            let until_check = next_check.saturating_duration_since(Instant::now());
            if self.sleep(until_check.min(REFRESH)) {
                next_check = Instant::now();
            }
        }
    }
}
