//! From two fingerprints to alerts, and the baseline kept for the next check (with the grace period of
//! items that come and go).

use std::collections::BTreeMap;
use std::path::Path;
use vigil_i18n::tr;
use vigil_sys::folders::user_writable;

use super::drivers::{driver_alerts, vulnerable_alerts};
use super::fingerprint::{BitsPrint, FINGERPRINT_VERSION, Fingerprint};
use super::hooks::hook_alerts;
use super::hosts::hosts_alert;
use super::logs::{event_alerts, wmi_key};
use super::network::network_alerts;
use super::read::REMOTE_PORTS;
use super::store::Store;
use super::{Alert, alert, now_ms};

/// A listening port counts as closed after this many checks in a row without it.
pub const PORT_GRACE: u32 = 5;

/// How long an item that disappeared from a section read by the watch is still remembered: one
/// that comes back within this time is not news (a service its own permissions hide from the
/// listing now and then, a driver or task briefly unreadable). After it, the item is forgotten
/// and a return is reported as new.
pub const ABSENT_GRACE_MS: i64 = 7 * 24 * 60 * 60 * 1000;

/// An item missing for at least this long that comes back is reported ("came back"): only a quick
/// flap stays quiet. Services are left out (some hide from the list now and then; see
/// [`came_back`]).
pub const COMEBACK_MS: i64 = 5 * 60 * 1000;

/// The most WMI subscription hashes remembered.
const MAX_WMI_SEEN: usize = 200;

fn auto_start(start: &str) -> bool {
    matches!(start, "auto" | "delayed-auto")
}

fn policy_location(location: &str) -> bool {
    location.to_lowercase().ends_with(r"\policies\explorer\run")
}

pub(super) fn microsoft_task(key: &str) -> bool {
    key.starts_with(r"\microsoft\")
}

/// An alert the window lists without a notification: a new task Windows itself created.
pub(super) fn quiet(alert: &Alert) -> bool {
    alert.kind == "task" && alert.severity == "info"
}

pub(super) fn last_part(path: &str) -> &str {
    path.rsplit('\\').next().unwrap_or(path)
}

/// The alerts for what changed between two fingerprints (sections missing on either side are skipped).
pub fn diff(old: &Fingerprint, new: &Fingerprint) -> Vec<Alert> {
    let mut out = diff_items(old, new);
    out.extend(came_back(old, new, now_ms()));
    out
}

/// Items that were missing for at least [`COMEBACK_MS`] and are there again (they stayed in the
/// baseline for the grace period, so [`diff_items`] does not call them new). Persistence that is
/// removed, then put back by what installed it, is news. Services are not reported: some hide from
/// the service list now and then and would come back at every check.
pub fn came_back(old: &Fingerprint, new: &Fingerprint, now: i64) -> Vec<Alert> {
    let mut out = Vec::new();
    for (id, since) in &old.absent {
        // 0: Vigil removed it (see [`forget`]); it is there again.
        let removed_by_vigil = *since == REMOVED_BY_VIGIL;
        if !removed_by_vigil && now - since < COMEBACK_MS {
            continue;
        }
        let Some((section, key)) = id.split_once('|') else {
            continue;
        };
        // Services are left out even after Vigil deleted one: a deleted service can stay in the
        // list until the next restart. It leaves the baseline once gone, so a new one is reported.
        let found = match section {
            "startup" => new
                .startup
                .as_ref()
                .and_then(|m| m.get(key))
                .map(|e| ("startup", "startup", e.name.clone(), e.command.clone())),
            "task" => new
                .tasks
                .as_ref()
                .and_then(|m| m.get(key))
                .map(|path| ("task", "tasks", path.clone(), path.clone())),
            "driver" => new
                .drivers
                .as_ref()
                .and_then(|m| m.get(key))
                .map(|d| ("driver", "alerts", key.to_string(), d.path.clone())),
            "bits" => new.bits.as_ref().and_then(|m| m.get(key)).map(|job| {
                let name = if job.name.is_empty() {
                    key.to_string()
                } else {
                    job.name.clone()
                };
                ("bits", "alerts", name, job.program.clone())
            }),
            hook if hook.starts_with("hook:") => new
                .hooks
                .get(&hook["hook:".len()..])
                .and_then(|values| values.get(key))
                .map(|value| ("hook", "alerts", key.to_string(), value.clone())),
            _ => None,
        };
        if let Some((kind, target, name, detail)) = found {
            out.push(if removed_by_vigil {
                alert(
                    kind,
                    "warning",
                    target,
                    tr!("Back after Vigil removed it: {0}", name),
                    detail,
                )
            } else {
                alert(kind, "info", target, tr!("Came back: {0}", name), detail)
            });
        }
    }
    out
}

/// The `absent` time of an item Vigil itself removed: older than any grace period, so a removed
/// item leaves the baseline at the next check, and one that is there again is reported.
pub const REMOVED_BY_VIGIL: i64 = 0;

/// True for an operation that makes an item disappear. After one succeeds, the items it names leave
/// the baseline at once ([`forget`]): if what installed them puts them back, that is reported, never
/// hidden by the grace period.
fn removes(op: &str) -> bool {
    vigil_actions::op(op).is_some_and(|op| op.removes)
}

/// The names (lower case) a successful removing action recorded: its target and every text of its
/// parameters (key, value name, service, task path…).
pub fn removed_names(records: &[vigil_actions::Record]) -> Vec<String> {
    fn texts(value: &serde_json::Value, out: &mut Vec<String>) {
        match value {
            serde_json::Value::String(text) => {
                let text = text.trim().to_lowercase();
                if text.chars().count() >= 3 {
                    out.push(text);
                }
            }
            serde_json::Value::Array(list) => list.iter().for_each(|v| texts(v, out)),
            serde_json::Value::Object(map) => map.values().for_each(|v| texts(v, out)),
            _ => {}
        }
    }
    let mut out = Vec::new();
    for record in records.iter().filter(|r| r.ok() && removes(r.op())) {
        record.0.get("target").into_iter().for_each(|v| texts(v, &mut out));
        record.0.get("params").into_iter().for_each(|v| texts(v, &mut out));
    }
    out.sort();
    out.dedup();
    out
}

/// Marks the baseline items `names` designate as removed by Vigil (see [`REMOVED_BY_VIGIL`]):
/// startup entries by name or id, services, drivers and BITS jobs by name, tasks by path or name,
/// registry hook values by value name. Returns how many were marked.
pub fn forget(baseline: &mut Fingerprint, names: &[String]) -> usize {
    let named = |candidates: &[&str]| {
        candidates
            .iter()
            .any(|c| !c.is_empty() && names.iter().any(|n| n.eq_ignore_ascii_case(c)))
    };
    let mut marked: Vec<String> = Vec::new();
    for (id, entry) in baseline.startup.iter().flatten() {
        if named(&[id, &entry.name]) {
            marked.push(format!("startup|{id}"));
        }
    }
    for (name, service) in baseline.services.iter().flatten() {
        if named(&[name, &service.display]) {
            marked.push(format!("service|{name}"));
        }
    }
    for (key, path) in baseline.tasks.iter().flatten() {
        if named(&[key, path, last_part(path)]) {
            marked.push(format!("task|{key}"));
        }
    }
    for (key, task) in baseline.task_files.iter().flatten() {
        if named(&[key, &task.path, last_part(&task.path)]) {
            marked.push(format!("taskfile|{key}"));
        }
    }
    for name in baseline.drivers.iter().flatten().map(|(name, _)| name) {
        if named(&[name]) {
            marked.push(format!("driver|{name}"));
        }
    }
    for (id, job) in baseline.bits.iter().flatten() {
        if named(&[id, &job.name]) {
            marked.push(format!("bits|{id}"));
        }
    }
    for (source, values) in &baseline.hooks {
        for name in values.keys() {
            if named(&[name]) {
                marked.push(format!("hook:{source}|{name}"));
            }
        }
    }
    for id in &marked {
        baseline.absent.insert(id.clone(), REMOVED_BY_VIGIL);
    }
    marked.len()
}

/// [`forget`] in the saved state of this account (the watch reads it at its next check), and in an
/// elevated copy's own state in `private` (its data folder's `watch`).
pub fn forget_removed(records: &[vigil_actions::Record], private: Option<&Path>) {
    let names = removed_names(records);
    if names.is_empty() {
        return;
    }
    if let Some(store) = Store::in_profile() {
        let _ = store.update(|file| forget(&mut file.baseline, &names));
    }
    if let Some(dir) = private {
        let _ = Store::new(dir.to_path_buf()).update(|file| forget(&mut file.baseline, &names));
    }
}

/// [`diff`] without the items that came back.
fn diff_items(old: &Fingerprint, new: &Fingerprint) -> Vec<Alert> {
    let mut out = Vec::new();
    let migrating = old.version < 2;
    if let (Some(old), Some(new)) = (&old.startup, &new.startup) {
        for (id, entry) in new {
            let (severity, title) = match old.get(id) {
                // An older Vigil did not read the policy Run keys: what is there now is not news.
                None if migrating && policy_location(&entry.location) => continue,
                None => ("warning", tr!("New startup entry: {0}", entry.name)),
                Some(before) if !before.command.eq_ignore_ascii_case(&entry.command) => {
                    ("warning", tr!("Startup entry changed: {0}", entry.name))
                }
                Some(before) if !before.enabled && entry.enabled => {
                    ("info", tr!("Startup entry turned on: {0}", entry.name))
                }
                Some(_) => continue,
            };
            let shown = tr!("{0} (in {1})", entry.command, entry.location);
            out.push(alert("startup", severity, "startup", title, shown));
        }
    }
    if let (Some(old), Some(new)) = (&old.services, &new.services) {
        for (name, service) in new {
            let display = if service.display.is_empty() {
                name
            } else {
                &service.display
            };
            let shown = || {
                if service.path.is_empty() {
                    name.clone()
                } else {
                    service.path.clone()
                }
            };
            let Some(before) = old.get(name) else {
                out.push(alert(
                    "service",
                    "warning",
                    "services",
                    tr!("New service: {0}", display),
                    shown(),
                ));
                continue;
            };
            if !before.path.is_empty() && !service.path.is_empty() && !before.path.eq_ignore_ascii_case(&service.path) {
                out.push(alert(
                    "service",
                    "warning",
                    "services",
                    tr!("Service program changed: {0}", display),
                    tr!("{0} (was {1})", service.path, before.path),
                ));
            }
            if !before.dll.is_empty() && !service.dll.is_empty() && !before.dll.eq_ignore_ascii_case(&service.dll) {
                out.push(alert(
                    "service",
                    "warning",
                    "services",
                    tr!("Service DLL changed: {0}", display),
                    tr!("{0} (was {1})", service.dll, before.dll),
                ));
            }
            if !before.start.is_empty() && !auto_start(&before.start) && auto_start(&service.start) {
                out.push(alert(
                    "service",
                    "warning",
                    "services",
                    tr!("Service now starts automatically: {0}", display),
                    shown(),
                ));
            }
        }
    }
    if let (Some(old_tasks), Some(new_tasks)) = (&old.tasks, &new.tasks) {
        for (key, path) in new_tasks {
            if old_tasks.contains_key(key) {
                continue;
            }
            let windows_own = new
                .task_files
                .as_ref()
                .and_then(|files| files.get(key))
                .is_some_and(|task| task.windows_own);
            if windows_own {
                out.push(alert(
                    "task",
                    "info",
                    "tasks",
                    tr!("New Windows scheduled task: {0}", last_part(path)),
                    tr!("{0} runs only Microsoft-signed programs from the Windows folder", path),
                ));
            } else {
                out.push(alert(
                    "task",
                    "warning",
                    "tasks",
                    tr!("New scheduled task: {0}", last_part(path)),
                    path.clone(),
                ));
            }
        }
    }
    if let (Some(old), Some(new)) = (&old.task_files, &new.task_files) {
        for (key, task) in new {
            let name = last_part(&task.path);
            match old.get(key) {
                // New tasks outside \Microsoft\ are reported from `tasks` above.
                None if microsoft_task(key) && !task.outside.is_empty() => out.push(alert(
                    "task",
                    "warning",
                    "tasks",
                    tr!("New scheduled task in a Windows folder: {0}", name),
                    tr!("{0} runs {1}", task.path, task.outside),
                )),
                None => {}
                Some(before) => {
                    let changed =
                        !before.actions.is_empty() && !task.actions.is_empty() && before.actions != task.actions;
                    if changed && (!microsoft_task(key) || !task.outside.is_empty()) {
                        let runs = if task.outside.is_empty() {
                            task.actions.lines().next().unwrap_or_default().to_string()
                        } else {
                            task.outside.clone()
                        };
                        out.push(alert(
                            "task",
                            "warning",
                            "tasks",
                            tr!("Scheduled task changed: {0}", name),
                            tr!("{0} now runs {1}", task.path, runs),
                        ));
                    }
                }
            }
        }
    }
    if let (Some(old), Some(new)) = (&old.security, &new.security) {
        for (switch, protects) in new {
            if *protects || old.get(switch) != Some(&true) {
                continue;
            }
            if let Some((severity, title, detail)) = security_text(switch) {
                out.push(alert("security", severity, security_target(switch), title, detail));
            }
        }
    }
    if let (Some(old), Some(new)) = (&old.ports, &new.ports) {
        for (key, program) in new {
            let port: u16 = key.rsplit(':').next().and_then(|p| p.parse().ok()).unwrap_or(0);
            let service = REMOTE_PORTS.iter().find(|(p, _)| *p == port).map_or("", |(_, n)| *n);
            let shown = if program.is_empty() {
                tr!("an unknown program")
            } else {
                program.clone()
            };
            match old.get(key) {
                None => out.push(alert(
                    "port",
                    "warning",
                    "network",
                    tr!("Port {0} ({1}) is open to the network", port, service),
                    tr!("{0} accepts connections on every network interface.", shown),
                )),
                Some(before) if !before.is_empty() && !program.is_empty() && !before.eq_ignore_ascii_case(program) => {
                    out.push(alert(
                        "port",
                        "warning",
                        "network",
                        tr!("Another program now listens on port {0} ({1})", port, service),
                        tr!("{0} (was {1})", program, before),
                    ));
                }
                Some(_) => {}
            }
        }
    }
    out.extend(hook_alerts(&old.hooks, &new.hooks));
    if let (Some(old_list), Some(new_list)) = (&old.vulnerable_drivers, &new.vulnerable_drivers) {
        out.extend(vulnerable_alerts(old_list, new_list, new.drivers.as_ref()));
    }
    if let (Some(old), Some(new)) = (&old.drivers, &new.drivers) {
        out.extend(driver_alerts(old, new));
    }
    if let (Some(old), Some(new)) = (&old.hosts, &new.hosts) {
        out.extend(hosts_alert(old, new));
    }
    if let (Some(old), Some(new)) = (&old.network, &new.network) {
        out.extend(network_alerts(old, new));
    }
    if let (Some(old), Some(new)) = (&old.bits, &new.bits) {
        out.extend(bits_alerts(old, new));
    }
    out.extend(event_alerts(&new.event_hits, old, new));
    out
}

/// A new BITS job that runs a program, or a job that now runs another one. Critical when the
/// program sits in a folder any program can change (the full scan also checks its signature).
pub fn bits_alerts(old: &BTreeMap<String, BitsPrint>, new: &BTreeMap<String, BitsPrint>) -> Vec<Alert> {
    let mut out = Vec::new();
    for (id, job) in new {
        let severity = if user_writable(&job.program) {
            "critical"
        } else {
            "warning"
        };
        let name = if job.name.is_empty() {
            id.as_str()
        } else {
            job.name.as_str()
        };
        let runs = if job.parameters.is_empty() {
            job.program.clone()
        } else {
            format!("{} {}", job.program, job.parameters)
        };
        match old.get(id) {
            None => out.push(alert(
                "bits",
                severity,
                "alerts",
                tr!("New background transfer job runs a program: {0}", name),
                tr!("BITS runs {0} when job {1} finishes or fails.", runs, id),
            )),
            Some(before) if !before.program.eq_ignore_ascii_case(&job.program) => out.push(alert(
                "bits",
                severity,
                "alerts",
                tr!("Background transfer job now runs another program: {0}", name),
                tr!("{0} (was {1})", runs, before.program),
            )),
            Some(_) => {}
        }
    }
    out
}

/// The page a security switch belongs to.
fn security_target(switch: &str) -> &'static str {
    if switch.starts_with("defender") {
        "protection"
    } else if switch.starts_with("firewall") {
        "firewall"
    } else {
        "posture"
    }
}

fn security_text(switch: &str) -> Option<(&'static str, String, String)> {
    let firewall = || tr!("Programs on this computer can be reached from the network without the firewall's rules.");
    Some(match switch {
        "defender" => (
            "critical",
            tr!("Microsoft Defender real-time protection is off"),
            tr!(
                "Files are no longer scanned when they are opened. If you installed another antivirus, it may have taken over."
            ),
        ),
        "firewall.domain" => ("critical", tr!("The firewall is off for domain networks"), firewall()),
        "firewall.private" => ("critical", tr!("The firewall is off for private networks"), firewall()),
        "firewall.public" => ("critical", tr!("The firewall is off for public networks"), firewall()),
        "uac" => (
            "critical",
            tr!("User Account Control is off"),
            tr!("Programs can get administrator rights without asking you."),
        ),
        "rdp" => (
            "warning",
            tr!("Remote Desktop connections are now allowed"),
            tr!("Other computers can sign in to this one over the network (port 3389)."),
        ),
        "defender.tamper" => (
            "critical",
            tr!("Microsoft Defender tamper protection is off"),
            tr!("Programs can now change Microsoft Defender's settings, including turning it off."),
        ),
        "defender.policy" => (
            "critical",
            tr!("A policy turns Microsoft Defender off"),
            tr!(
                "The DisableAntiSpyware policy is set. Malware sets it to switch Defender off; companies rarely do, and only when another antivirus protects the computer."
            ),
        ),
        "wdigest" => (
            "critical",
            tr!("Windows now keeps sign-in passwords in memory (WDigest)"),
            tr!(
                "Password-stealing tools can read them from memory. Malware turns this on before it steals credentials."
            ),
        ),
        "lsa" => (
            "warning",
            tr!("LSA protection is off"),
            tr!("Other programs can again read passwords and tokens from the process that signs you in."),
        ),
        _ => return None,
    })
}

/// The next baseline: each section read now replaces the old one; a section not read keeps it.
/// A security switch that could not be read keeps its last value; a port that disappeared stays
/// for [`PORT_GRACE`] checks, so a listener that comes back is not news; any other item that
/// disappeared stays for [`ABSENT_GRACE_MS`] (see [`kept`]).
pub fn merged(old: &Fingerprint, new: Fingerprint) -> Fingerprint {
    merged_at(old, new, now_ms())
}

/// `new` plus the items of `old` missing from it for less than [`ABSENT_GRACE_MS`] (`section`
/// names them in `absent`). Only called for a section read now: `absent` loses that section's
/// old entries and gets the ones still within the grace period.
pub(super) fn kept<V: Clone>(
    section: &str,
    old: Option<&BTreeMap<String, V>>,
    mut new: BTreeMap<String, V>,
    before: &BTreeMap<String, i64>,
    absent: &mut BTreeMap<String, i64>,
    now: i64,
) -> BTreeMap<String, V> {
    let prefix = format!("{section}|");
    absent.retain(|key, _| !key.starts_with(&prefix));
    for (key, value) in old.into_iter().flatten() {
        if new.contains_key(key) {
            continue;
        }
        let id = format!("{prefix}{key}");
        // A time in the future (the clock was set back) counts from now.
        let since = before.get(&id).copied().filter(|since| *since <= now).unwrap_or(now);
        if now - since < ABSENT_GRACE_MS {
            new.insert(key.clone(), value.clone());
            absent.insert(id, since);
        }
    }
    new
}

/// [`merged`] at a given time (ms since 1970).
pub fn merged_at(old: &Fingerprint, new: Fingerprint, now: i64) -> Fingerprint {
    let security = match (&old.security, new.security) {
        (Some(before), Some(now)) => {
            let mut all = before.clone();
            all.extend(now);
            Some(all)
        }
        (before, now) => now.or_else(|| before.clone()),
    };
    let (ports, ports_absent) = match new.ports {
        Some(now) => {
            let mut kept = now.clone();
            let mut absent = BTreeMap::new();
            for (key, program) in old.ports.iter().flatten() {
                if now.contains_key(key) {
                    continue;
                }
                let count = old.ports_absent.get(key).copied().unwrap_or(0) + 1;
                if count < PORT_GRACE {
                    kept.insert(key.clone(), program.clone());
                    absent.insert(key.clone(), count);
                }
            }
            (Some(kept), absent)
        }
        None => (old.ports.clone(), old.ports_absent.clone()),
    };
    let mut absent = old.absent.clone();
    let startup = kept_or(
        "startup",
        old.startup.as_ref(),
        new.startup,
        &old.absent,
        &mut absent,
        now,
    );
    let services = kept_or(
        "service",
        old.services.as_ref(),
        new.services,
        &old.absent,
        &mut absent,
        now,
    );
    let tasks = kept_or("task", old.tasks.as_ref(), new.tasks, &old.absent, &mut absent, now);
    let task_files = kept_or(
        "taskfile",
        old.task_files.as_ref(),
        new.task_files,
        &old.absent,
        &mut absent,
        now,
    );
    let drivers = kept_or(
        "driver",
        old.drivers.as_ref(),
        new.drivers,
        &old.absent,
        &mut absent,
        now,
    );
    // A read of one account's jobs after a read of every account's: the other accounts' jobs were
    // not read, so they stay as they were (and are neither dropped nor reported later as new).
    let narrower = new.bits.is_some() && !new.bits_all_users && old.bits_all_users;
    let bits_all_users = if new.bits.is_some() {
        new.bits_all_users || old.bits_all_users
    } else {
        old.bits_all_users
    };
    let bits = if narrower {
        let mut jobs = new.bits.unwrap_or_default();
        for (id, job) in old.bits.iter().flatten() {
            jobs.entry(id.clone()).or_insert_with(|| job.clone());
        }
        Some(jobs)
    } else {
        kept_or("bits", old.bits.as_ref(), new.bits, &old.absent, &mut absent, now)
    };
    // A hook source read now replaces the old one (keeping values missing for less than the grace
    // period); one not read keeps it.
    let mut hooks = old.hooks.clone();
    for (source, values) in new.hooks {
        let section = format!("hook:{source}");
        let values = kept(&section, old.hooks.get(&source), values, &old.absent, &mut absent, now);
        hooks.insert(source, values);
    }
    let mut events = old.events.clone();
    events.extend(new.events);
    let mut wmi_seen = old.wmi_seen.clone();
    for hit in new.event_hits.iter().filter(|e| e.event_id == 5861) {
        let key = wmi_key(hit);
        if !wmi_seen.contains(&key) {
            wmi_seen.push(key);
        }
    }
    let excess = wmi_seen.len().saturating_sub(MAX_WMI_SEEN);
    wmi_seen.drain(..excess);
    Fingerprint {
        startup,
        services,
        tasks,
        task_files,
        security,
        ports,
        ports_absent,
        version: FINGERPRINT_VERSION,
        hooks,
        drivers,
        // A file's hash does not flap: what was read now replaces what was there.
        vulnerable_drivers: new.vulnerable_drivers.or_else(|| old.vulnerable_drivers.clone()),
        hosts: new.hosts.or_else(|| old.hosts.clone()),
        network: new.network.or_else(|| old.network.clone()),
        events,
        wmi_seen,
        event_hits: Vec::new(),
        logs_hidden: Vec::new(),
        absent,
        bits,
        bits_read: old.bits_read.max(new.bits_read),
        bits_all_users,
    }
}

/// [`kept`] for a section read now (`Some`), the old section otherwise.
fn kept_or<V: Clone>(
    section: &str,
    old: Option<&BTreeMap<String, V>>,
    new: Option<BTreeMap<String, V>>,
    before: &BTreeMap<String, i64>,
    absent: &mut BTreeMap<String, i64>,
    now: i64,
) -> Option<BTreeMap<String, V>> {
    match new {
        Some(map) => Some(kept(section, old, map, before, absent, now)),
        None => old.cloned(),
    }
}
