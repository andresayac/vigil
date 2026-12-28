use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use vigil_i18n::tr;

use super::compare::*;
use super::fingerprint::*;
use super::read::*;
use super::store::*;
use super::watcher::*;
use super::*;

/// `tests/data/watch.json` is a saved state with every key. It must keep opening, and be saved
/// with the same keys: other copies of Vigil read this file.
#[test]
fn a_saved_state_opens_and_is_saved_with_the_same_keys() {
    let text = include_str!("../../tests/data/watch.json");
    let file: WatchFile = serde_json::from_str(text).expect("it opens");
    assert_eq!(file.alerts.len(), 2);
    assert!(file.alerts[0].private && file.alerts[1].mirror);
    assert_eq!(file.baseline.version, FINGERPRINT_VERSION);
    let expected: serde_json::Value = serde_json::from_str(text).expect("JSON");
    assert_eq!(serde_json::to_value(&file).expect("it is saved"), expected);
}

#[test]
fn readers_without_a_watcher_see_what_the_window_shows() {
    let temp = std::env::temp_dir().join(format!("vigil-alerts-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&temp);
    std::fs::create_dir_all(&temp).expect("a temporary folder");
    let (user, admin) = (Store::new(temp.join("user")), Store::new(temp.join("admin")));
    assert_eq!(alerts_of(Some(&user), Some(&admin)), None);
    let put = |store: &Store, title: &str, private: bool| {
        let mut new = alert("task", "warning", "tasks", title.into(), String::new());
        new.private = private;
        store.update(|file| file.add_alerts(vec![new], 1)).expect("saved");
    };
    put(&user, "shared", false);
    put(&admin, "for administrators", true);
    let titles = |alerts: Option<Vec<Alert>>| {
        let mut titles: Vec<String> = alerts.unwrap_or_default().into_iter().map(|a| a.title).collect();
        titles.sort();
        titles
    };
    assert_eq!(titles(alerts_of(Some(&user), None)), ["shared"]);
    assert_eq!(
        titles(alerts_of(Some(&user), Some(&admin))),
        ["for administrators", "shared"]
    );
    let _ = std::fs::remove_dir_all(&temp);
}

fn startup(name: &str, command: &str, enabled: bool) -> StartupPrint {
    StartupPrint {
        name: name.into(),
        command: command.into(),
        location: r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run".into(),
        enabled,
    }
}

fn service(display: &str, start: &str, path: &str) -> ServicePrint {
    ServicePrint {
        display: display.into(),
        start: start.into(),
        path: path.into(),
        dll: String::new(),
    }
}

fn baseline() -> Fingerprint {
    Fingerprint {
        startup: Some(BTreeMap::from([
            (
                "reg:a".into(),
                startup("Updater", r"C:\Program Files\Example\updater.exe", true),
            ),
            (
                "reg:b".into(),
                startup("Helper", r"C:\Program Files\Example\helper.exe", false),
            ),
        ])),
        services: Some(BTreeMap::from([
            (
                "updatersvc".into(),
                service("Example Updater", "demand", r"C:\Program Files\Example\svc.exe"),
            ),
            ("locked".into(), service("Locked", "", "")),
        ])),
        tasks: None,
        task_files: None,
        security: Some(BTreeMap::from([
            ("defender".into(), true),
            ("firewall.public".into(), true),
            ("rdp".into(), true),
            ("uac".into(), false),
        ])),
        ports: Some(BTreeMap::new()),
        ports_absent: BTreeMap::new(),
        version: FINGERPRINT_VERSION,
        ..Fingerprint::default()
    }
}

fn kinds(alerts: &[Alert]) -> Vec<(String, String)> {
    alerts.iter().map(|a| (a.kind.clone(), a.title.clone())).collect()
}

#[test]
fn nothing_changed_means_no_alert() {
    let old = baseline();
    assert!(diff(&old, &old.clone()).is_empty());
    // A section missing on either side is not compared.
    assert!(diff(&Fingerprint::default(), &old).is_empty());
    assert!(diff(&old, &Fingerprint::default()).is_empty());
}

#[test]
fn changes_become_alerts() {
    vigil_i18n::with_language("en", || {
        let old = baseline();
        let mut new = old.clone();
        let startup_new = new.startup.as_mut().expect("startup");
        startup_new.insert(
            "reg:c".into(),
            startup("Evil", r"C:\Users\jdoe\AppData\Local\Temp\x.exe", true),
        );
        startup_new.insert(
            "reg:b".into(),
            startup("Helper", r"C:\Program Files\Example\helper.exe", true),
        );
        // Removing an entry is not an alert.
        startup_new.remove("reg:a");
        let services = new.services.as_mut().expect("services");
        services.insert(
            "evilsvc".into(),
            service("Evil Service", "auto", r"C:\Users\Public\evil.exe"),
        );
        services.insert(
            "updatersvc".into(),
            service("Example Updater", "auto", r"C:\Users\Public\svc.exe"),
        );
        // Unknown before (no rights to read it): never reported as a change.
        services.insert("locked".into(), service("Locked", "auto", r"C:\Windows\locked.exe"));
        let security = new.security.as_mut().expect("security");
        security.insert("defender".into(), false);
        security.insert("rdp".into(), false);
        // Already off before: no news; a switch turned back on is not an alert either.
        security.insert("uac".into(), false);
        new.ports = Some(BTreeMap::from([("tcp:3389".into(), "svchost.exe".into())]));
        let alerts = diff(&old, &new);
        assert_eq!(
            kinds(&alerts),
            [
                ("startup", "Startup entry turned on: Helper"),
                ("startup", "New startup entry: Evil"),
                ("service", "New service: Evil Service"),
                ("service", "Service program changed: Example Updater"),
                ("service", "Service now starts automatically: Example Updater"),
                ("security", "Microsoft Defender real-time protection is off"),
                ("security", "Remote Desktop connections are now allowed"),
                ("port", "Port 3389 (Remote Desktop) is open to the network"),
            ]
            .map(|(k, t)| (k.to_string(), t.to_string()))
        );
        let severities: Vec<&str> = alerts.iter().map(|a| a.severity.as_str()).collect();
        assert_eq!(severities[5], "critical");
        assert_eq!(alerts[7].target, "network");
        assert!(alerts[7].detail.starts_with("svchost.exe"));
    });
}

#[test]
fn per_user_service_copies_are_not_news() {
    let config = |name: &str, instance: bool, dll: &str| vigil_sys::services::ServiceConfig {
        name: name.into(),
        display_name: name.into(),
        start_type: "demand".into(),
        path: r"C:\Windows\system32\svchost.exe -k UnistackSvcGroup".into(),
        dll: dll.into(),
        user_instance: instance,
    };
    let first = service_print(&[
        config("CDPUserSvc", false, r"C:\Windows\System32\CDPUserSvc.dll"),
        config("CDPUserSvc_4a5b2", true, r"C:\Windows\System32\CDPUserSvc.dll"),
    ]);
    assert_eq!(first.keys().collect::<Vec<_>>(), ["cdpusersvc"]);
    // The next sign-in: a new instance name, the same template.
    let second = service_print(&[
        config("CDPUserSvc", false, r"C:\Windows\System32\CDPUserSvc.dll"),
        config("CDPUserSvc_77c91", true, r"C:\Windows\System32\CDPUserSvc.dll"),
    ]);
    let old = Fingerprint {
        services: Some(first),
        ..Fingerprint::default()
    };
    let new = Fingerprint {
        services: Some(second),
        ..Fingerprint::default()
    };
    assert!(diff(&old, &new).is_empty());
    // A swapped svchost DLL is news; a DLL not known before is not.
    vigil_i18n::with_language("en", || {
        let mut swapped = new.clone();
        if let Some(s) = swapped.services.as_mut().and_then(|s| s.get_mut("cdpusersvc")) {
            s.dll = r"C:\Users\Public\evil.dll".into();
        }
        assert_eq!(
            kinds(&diff(&new, &swapped)),
            [("service".to_string(), "Service DLL changed: CDPUserSvc".to_string())]
        );
        let mut unknown = new.clone();
        if let Some(s) = unknown.services.as_mut().and_then(|s| s.get_mut("cdpusersvc")) {
            s.dll.clear();
        }
        assert!(diff(&unknown, &swapped).is_empty());
    });
}

#[test]
fn new_tasks_are_reported_once_tasks_can_be_read() {
    vigil_i18n::with_language("en", || {
        let old = baseline();
        let mut new = old.clone();
        new.tasks = Some(BTreeMap::from([(r"\updater".into(), r"\Updater".into())]));
        // First read of the tasks (Vigil now elevated): it becomes the baseline, no alert.
        assert!(diff(&old, &new).is_empty());
        let next = merged(&old, new.clone());
        assert!(next.tasks.is_some());
        let mut later = new.clone();
        later.tasks = Some(BTreeMap::from([
            (r"\updater".into(), r"\Updater".into()),
            (r"\folder\sync".into(), r"\Folder\Sync".into()),
        ]));
        let alerts = diff(&next, &later);
        assert_eq!(
            kinds(&alerts),
            [("task".to_string(), "New scheduled task: Sync".to_string())]
        );
        assert_eq!(alerts[0].detail, r"\Folder\Sync");
        // Not elevated any more: the tasks keep their last baseline.
        later.tasks = None;
        assert_eq!(merged(&next, later).tasks, next.tasks);
    });
}

fn task_print(path: &str, actions: &str, outside: &str) -> TaskPrint {
    TaskPrint {
        path: path.into(),
        size: 100,
        modified: 1,
        actions: actions.into(),
        outside: outside.into(),
        windows_own: false,
    }
}

#[test]
fn changed_task_actions_and_windows_tasks() {
    vigil_i18n::with_language("en", || {
        let windows = r"exec %windir%\system32\defrag.exe -c";
        let old = Fingerprint {
            task_files: Some(BTreeMap::from([
                (
                    r"\vendor\updater".into(),
                    task_print(
                        r"\Vendor\Updater",
                        "exec updater.exe",
                        r"C:\Program Files\Vendor\updater.exe",
                    ),
                ),
                (
                    r"\microsoft\windows\defrag\scheduleddefrag".into(),
                    task_print(r"\Microsoft\Windows\Defrag\ScheduledDefrag", windows, ""),
                ),
                (
                    r"\microsoft\windows\other\refresh".into(),
                    task_print(r"\Microsoft\Windows\Other\Refresh", windows, ""),
                ),
            ])),
            ..Fingerprint::default()
        };
        let mut new = old.clone();
        let files = new.task_files.as_mut().expect("files");
        files.insert(
            r"\vendor\updater".into(),
            task_print(
                r"\Vendor\Updater",
                r"exec C:\Users\Public\x.exe",
                r"C:\Users\Public\x.exe",
            ),
        );
        // A Windows update rewrote a Windows task: still Windows' own program, no news.
        files.insert(
            r"\microsoft\windows\defrag\scheduleddefrag".into(),
            task_print(
                r"\Microsoft\Windows\Defrag\ScheduledDefrag",
                r"exec %windir%\system32\defrag.exe -c -h",
                "",
            ),
        );
        // A Windows task now runs something outside the Windows folder: news.
        files.insert(
            r"\microsoft\windows\other\refresh".into(),
            task_print(
                r"\Microsoft\Windows\Other\Refresh",
                r"exec C:\ProgramData\x\run.exe",
                r"C:\ProgramData\x\run.exe",
            ),
        );
        files.insert(
            r"\microsoft\windows\new\planted".into(),
            task_print(
                r"\Microsoft\Windows\New\Planted",
                r"exec C:\Users\jdoe\AppData\Roaming\p.exe",
                r"C:\Users\jdoe\AppData\Roaming\p.exe",
            ),
        );
        files.insert(
            r"\microsoft\windows\new\update".into(),
            task_print(r"\Microsoft\Windows\New\Update", windows, ""),
        );
        let alerts = diff(&old, &new);
        let mut titles: Vec<String> = alerts.iter().map(|a| a.title.clone()).collect();
        titles.sort();
        assert_eq!(
            titles,
            [
                "New scheduled task in a Windows folder: Planted",
                "Scheduled task changed: Refresh",
                "Scheduled task changed: Updater",
            ]
        );
        assert!(
            alerts
                .iter()
                .any(|a| a.detail == r"\Vendor\Updater now runs C:\Users\Public\x.exe")
        );
    });
}

#[test]
fn task_files_are_read_once_and_listed_without_microsoft_names() {
    let root = std::env::temp_dir().join(format!("vigil-watch-tasks-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join(r"Microsoft\Windows")).ok();
    std::fs::create_dir_all(root.join("Vendor")).ok();
    let task = |command: &str| {
        format!(r#"<?xml version="1.0"?><Task><Actions><Exec><Command>{command}</Command></Exec></Actions></Task>"#)
    };
    std::fs::write(
        root.join(r"Microsoft\Windows\Defrag"),
        task(r"%windir%\system32\defrag.exe"),
    )
    .ok();
    std::fs::write(root.join("Updater"), task(r"C:\Program Files\Vendor\updater.exe")).ok();
    std::fs::write(root.join(r"Vendor\Sync"), task(r"C:\Users\jdoe\AppData\Local\sync.exe")).ok();
    let tasks = task_files(&root).expect("readable");
    assert_eq!(
        tasks.values().cloned().collect::<Vec<_>>(),
        [r"\Updater", r"\Vendor\Sync"]
    );
    let (_, files) = read_tasks(&root, None).expect("readable");
    assert_eq!(files.len(), 3);
    let defrag = &files[r"\microsoft\windows\defrag"];
    assert!(defrag.outside.is_empty(), "{defrag:?}");
    assert!(defrag.actions.contains("defrag.exe"));
    assert_eq!(files[r"\vendor\sync"].outside, r"C:\Users\jdoe\AppData\Local\sync.exe");
    // Unchanged files keep their print without being read: a fake print survives.
    let mut previous = files.clone();
    if let Some(p) = previous.get_mut(r"\updater") {
        p.actions = "kept".into();
    }
    let (_, again) = read_tasks(&root, Some(&previous)).expect("readable");
    assert_eq!(again[r"\updater"].actions, "kept");
    assert!(task_files(&root.join("missing")).is_none());
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn new_windows_own_tasks_are_quiet_info() {
    vigil_i18n::with_language("en", || {
        let old = Fingerprint {
            tasks: Some(BTreeMap::new()),
            task_files: Some(BTreeMap::new()),
            ..Fingerprint::default()
        };
        let mut new = old.clone();
        let soft = r"\SoftLanding\S-1-5-21-1000\ActionCenterTask";
        let mut own = task_print(soft, "com {00000000-0000-0000-0000-000000000000}", "");
        own.windows_own = true;
        let other = r"\Vendor\Updater";
        new.tasks = Some(BTreeMap::from([
            (soft.to_lowercase(), soft.to_string()),
            (other.to_lowercase(), other.to_string()),
        ]));
        new.task_files = Some(BTreeMap::from([
            (soft.to_lowercase(), own),
            (
                other.to_lowercase(),
                task_print(other, "exec updater.exe", r"C:\Program Files\Vendor\updater.exe"),
            ),
        ]));
        let alerts = diff(&old, &new);
        assert_eq!(alerts.len(), 2, "{alerts:?}");
        let quiet_one = alerts
            .iter()
            .find(|a| a.title.contains("ActionCenterTask"))
            .expect("own");
        assert_eq!(quiet_one.severity, "info");
        assert_eq!(quiet_one.title, "New Windows scheduled task: ActionCenterTask");
        assert!(quiet(quiet_one), "no notification for Windows' own task");
        let loud = alerts.iter().find(|a| a.title.contains("Updater")).expect("vendor");
        assert_eq!(loud.severity, "warning");
        assert!(!quiet(loud));
    });
}

#[test]
fn windows_own_needs_microsoft_signed_programs_and_no_host() {
    use std::rc::Rc;
    let root = std::env::temp_dir().join(format!("vigil-watch-own-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join(r"SoftLanding\S-1-5-21-1000")).ok();
    let task = |command: &str, arguments: &str| {
        format!(
            r#"<?xml version="1.0"?><Task><Actions><Exec><Command>{command}</Command><Arguments>{arguments}</Arguments></Exec></Actions></Task>"#
        )
    };
    std::fs::write(
        root.join(r"SoftLanding\S-1-5-21-1000\ActionCenterTask"),
        task(r"%windir%\system32\defrag.exe", ""),
    )
    .ok();
    // A Microsoft-signed host that runs whatever it is given is never Windows' own.
    std::fs::write(
        root.join("Planted"),
        task(r"%windir%\system32\rundll32.exe", r"C:\Users\Public\x.dll,Run"),
    )
    .ok();
    std::fs::write(root.join("Unsigned"), task(r"%windir%\system32\odd.exe", "")).ok();
    vigil_actions::testing::set_signature(Some(Rc::new(|path: &str| {
        let microsoft = path.to_lowercase().ends_with("defrag.exe");
        Some(vigil_actions::SignatureInfo {
            path: path.into(),
            sig_status: Some(if microsoft { "Valid" } else { "NotSigned" }.into()),
            signer: Some("Microsoft Windows".into()),
            issuer: Some("Microsoft Windows Production PCA 2011".into()),
            ..vigil_actions::SignatureInfo::default()
        })
    })));
    let read = read_tasks(&root, None);
    vigil_actions::testing::set_signature(None);
    let _ = std::fs::remove_dir_all(&root);
    let (_, files) = read.expect("readable");
    assert!(files[r"\softlanding\s-1-5-21-1000\actioncentertask"].windows_own);
    assert!(!files[r"\planted"].windows_own);
    assert!(!files[r"\unsigned"].windows_own);
}

#[test]
fn only_remote_access_ports_on_every_interface_count() {
    let row = |protocol: &str, local: &str, state: &str, process: &str| vigil_sys::net::Connection {
        created_ms: 0,
        pid: 1,
        process: process.into(),
        exe: String::new(),
        protocol: protocol.into(),
        local: local.into(),
        remote: String::new(),
        remote_ip: String::new(),
        state: state.into(),
        public: false,
    };
    let ports = port_print(&[
        row("TCP", "0.0.0.0:3389", "LISTEN", "svchost.exe"),
        row("TCPv6", "[::]:3389", "LISTEN", ""),
        row("TCP", "127.0.0.1:5900", "LISTEN", "vnc.exe"),
        row("TCPv6", "[::]:22", "LISTEN", "sshd.exe"),
        row("TCP", "0.0.0.0:8080", "LISTEN", "web.exe"),
        row("UDP", "0.0.0.0:3389", "LISTEN", "svchost.exe"),
        row("TCP", "203.0.113.5:5985", "ESTABLISHED", "x.exe"),
    ]);
    assert_eq!(
        ports,
        BTreeMap::from([
            ("tcp:22".to_string(), "sshd.exe".to_string()),
            ("tcp:3389".to_string(), "svchost.exe".to_string()),
        ])
    );
}

#[test]
fn ports_restarting_or_taken_over() {
    vigil_i18n::with_language("en", || {
        let with = |program: Option<&str>| Fingerprint {
            ports: Some(match program {
                Some(p) => BTreeMap::from([("tcp:22".to_string(), p.to_string())]),
                None => BTreeMap::new(),
            }),
            ..Fingerprint::default()
        };
        let mut baseline = merged(&Fingerprint::default(), with(Some("sshd.exe")));
        // Gone for a few checks (a restart): kept, so its return is not news.
        for _ in 1..PORT_GRACE {
            baseline = merged(&baseline, with(None));
            assert!(baseline.ports.as_ref().is_some_and(|p| p.contains_key("tcp:22")));
        }
        assert!(diff(&baseline, &with(Some("sshd.exe"))).is_empty());
        let back = merged(&baseline, with(Some("sshd.exe")));
        assert!(back.ports_absent.is_empty());
        // Another program on the same port is news.
        assert_eq!(
            kinds(&diff(&back, &with(Some("evil.exe")))),
            [(
                "port".to_string(),
                "Another program now listens on port 22 (SSH)".to_string()
            )]
        );
        // Gone for good: dropped after the grace, then its return is news again.
        let mut gone = back;
        for _ in 0..PORT_GRACE {
            gone = merged(&gone, with(None));
        }
        assert!(gone.ports.as_ref().is_some_and(BTreeMap::is_empty));
        assert_eq!(diff(&gone, &with(Some("sshd.exe"))).len(), 1);
    });
}

#[test]
fn unread_switches_and_policy_entries_do_not_raise_alerts() {
    vigil_i18n::with_language("en", || {
        // A switch that could not be read keeps its last value...
        let old = baseline();
        let mut partial = old.clone();
        partial.security = Some(BTreeMap::from([("defender".into(), true)]));
        let next = merged(&old, partial);
        assert_eq!(next.security.as_ref().and_then(|s| s.get("rdp")), Some(&true));
        // ...so turning it off later is still news.
        let mut off = next.clone();
        off.security = Some(BTreeMap::from([("rdp".into(), false)]));
        assert_eq!(diff(&next, &off).len(), 1);
        // Policy Run entries an older Vigil did not read are not news once; later they are.
        let mut older = baseline();
        older.version = 0;
        let mut now = older.clone();
        let policy = StartupPrint {
            location: r"HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run".into(),
            ..startup("Agent", r"C:\Tools\agent.exe", true)
        };
        now.startup
            .as_mut()
            .map(|s| s.insert("reg:policy".into(), policy.clone()));
        assert!(diff(&older, &now).is_empty());
        let upgraded = merged(&older, now.clone());
        assert_eq!(upgraded.version, FINGERPRINT_VERSION);
        let mut more = now.clone();
        more.startup
            .as_mut()
            .map(|s| s.insert("reg:policy2".into(), policy.clone()));
        assert_eq!(diff(&upgraded, &more).len(), 1);
    });
}

fn some_alert(kind: &str, target: &str) -> Alert {
    alert(kind, "warning", target, format!("{kind} changed"), "detail".into())
}

#[test]
fn alerts_are_kept_newest_first_up_to_the_limit() {
    let mut file = WatchFile::default();
    let first = file.add_alerts(vec![some_alert("startup", "startup")], 1000);
    assert_eq!((first[0].id, first[0].time), (1, 1000));
    for round in 0..30 {
        file.add_alerts(
            (0..10).map(|_| some_alert("service", "services")).collect(),
            2000 + round,
        );
    }
    assert_eq!(file.alerts.len(), MAX_ALERTS);
    assert_eq!(file.next_id, 301);
    assert_eq!(file.alerts[0].id, 301, "newest first");
    assert!(
        file.alerts.iter().all(|a| a.kind == "service"),
        "the oldest were dropped"
    );
    let added = file.add_alerts(vec![some_alert("task", "tasks"), some_alert("port", "network")], 9000);
    assert_eq!(added.iter().map(|a| a.id).collect::<Vec<_>>(), [303, 302]);
    assert_eq!(file.alerts[0].kind, "task");
    assert_eq!(file.alerts[1].kind, "port");
}

#[test]
fn the_most_severe_come_first_and_unread_critical_ones_stay() {
    let mut file = WatchFile::default();
    let critical = alert("security", "critical", "alerts", "off".into(), String::new());
    let added = file.add_alerts(
        vec![
            some_alert("service", "services"),
            critical.clone(),
            alert("startup", "info", "startup", "on".into(), String::new()),
        ],
        1,
    );
    let severities: Vec<&str> = added.iter().map(|a| a.severity.as_str()).collect();
    assert_eq!(severities, ["critical", "warning", "info"]);
    assert_eq!(file.alerts[0].severity, "critical", "first in the list too");
    // A flood of new alerts does not push out the unread critical one.
    for round in 0..40 {
        file.add_alerts((0..10).map(|_| some_alert("service", "services")).collect(), 10 + round);
    }
    assert_eq!(file.alerts.len(), MAX_ALERTS);
    assert!(file.alerts.iter().any(|a| a.severity == "critical"));
    // Once read, it may go.
    for a in &mut file.alerts {
        a.read = true;
    }
    file.add_alerts((0..10).map(|_| some_alert("service", "services")).collect(), 99);
    assert!(file.alerts.iter().all(|a| a.severity != "critical"));
    // The toast names the most severe alerts first, whatever order they came in.
    let (_, body, _) = vigil_i18n::with_language("en", || {
        toast_text(&[
            some_alert("service", "services"),
            some_alert("task", "tasks"),
            some_alert("port", "network"),
            critical.clone(),
        ])
    });
    assert!(body.starts_with("off\n"), "{body}");
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let path = std::env::temp_dir().join(format!("vigil-watch-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        TempDir(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn state_round_trips_and_damage_is_kept_and_said() {
    let temp = TempDir::new("store");
    std::fs::create_dir_all(&temp.0).ok();
    let dir = temp.0.join("watch");
    let store = Store::new(dir.clone());
    assert_eq!(store.load(), WatchFile::default());
    assert!(store.load().settings.close_to_tray, "keep in tray by default");
    store
        .update(|file| {
            file.settings.notify_ports = false;
            file.settings.tray_notice_shown = true;
            file.baseline = baseline();
            file.add_alerts(vec![some_alert("startup", "startup")], 5);
        })
        .expect("saved");
    let loaded = store.load();
    assert!(!loaded.settings.notify_ports && loaded.settings.tray_notice_shown);
    assert_eq!(loaded.baseline, baseline());
    assert_eq!(loaded.alerts.len(), 1);
    let text = std::fs::read_to_string(dir.join("watch.json")).unwrap_or_default();
    assert!(text.contains("\"notifyPorts\":false") && text.contains("\"closeToTray\":true"));
    // Unknown keys are ignored, missing ones take their default (a state saved by 1.4.0
    // has no language, task files or version).
    std::fs::write(
        dir.join("watch.json"),
        r#"{"settings": {"watching": false}, "baseline": {"ports": {"tcp:22": "sshd.exe"}}, "unknown": 1}"#,
    )
    .ok();
    let partial = store.load();
    assert!(!partial.settings.watching && partial.settings.notify_startup);
    assert_eq!(partial.baseline.version, 0);
    assert!(partial.language.is_empty());
    // Damaged (zeroed by a power loss): kept aside, started again with an alert, and saved.
    std::fs::write(dir.join("watch.json"), [0u8; 64]).ok();
    vigil_i18n::with_language("en", || {
        store.update(|file| file.settings.watching = true).expect("saved");
    });
    assert_eq!(std::fs::read(dir.join("watch.json.bad")).ok(), Some(vec![0u8; 64]));
    let reset = store.load();
    assert_eq!(reset.alerts.len(), 1);
    assert_eq!(reset.alerts[0].kind, "watch");
    assert_eq!(reset.alerts[0].title, "The background watch started again");
    assert!(reset.baseline.startup.is_none(), "a new baseline is taken next");
}

#[test]
fn two_copies_do_not_lose_each_others_changes() {
    let temp = TempDir::new("copies");
    std::fs::create_dir_all(&temp.0).ok();
    let dir = temp.0.join("watch");
    // Two stores on the same file behave like the elevated window and the tray copy.
    let one = Arc::new(Store::new(dir.clone()));
    let two = Arc::new(Store::new(dir.clone()));
    let threads: Vec<_> = [one, two]
        .into_iter()
        .map(|store| {
            std::thread::spawn(move || {
                for _ in 0..20 {
                    store
                        .update(|file| {
                            file.add_alerts(vec![some_alert("startup", "startup")], 1);
                        })
                        .expect("saved");
                }
            })
        })
        .collect();
    for thread in threads {
        thread.join().expect("thread");
    }
    let all = Store::new(dir).load();
    assert_eq!(all.alerts.len(), 40, "every change kept");
    assert_eq!(all.next_id, 40);
}

#[test]
fn the_window_reads_the_state_once_until_it_changes() {
    let temp = TempDir::new("current");
    std::fs::create_dir_all(&temp.0).ok();
    let dir = temp.0.join("watch");
    let watcher = Watcher::new(Store::new(dir.clone()), false, false);
    let first = watcher.store.current();
    assert!(first.settings.watching);
    assert!(Arc::ptr_eq(&first, &watcher.store.current()), "not read again");
    // This copy's own changes show at once.
    assert!(!watcher.set_watching(Some(false)));
    assert!(!watcher.settings().watching && !watcher.status().watching);
    // The other copy's show when the watch sees that the file changed.
    assert!(!watcher.state_changed(), "the first look");
    assert_eq!(watcher.status().unread, 0);
    Store::new(dir)
        .update(|file| {
            file.settings.watching = true;
            file.add_alerts(vec![some_alert("startup", "startup")], 5);
        })
        .expect("saved");
    assert_eq!(watcher.status().unread, 0, "still the state it knew");
    assert!(watcher.state_changed());
    let status = watcher.status();
    assert!(status.watching && status.unread == 1);
    watcher.mark_read(None).expect("saved");
    assert_eq!(watcher.status().unread, 0);
}

#[test]
fn settings_from_the_window_keep_the_notices_already_shown() {
    let temp = TempDir::new("apply");
    std::fs::create_dir_all(&temp.0).ok();
    let watcher = Watcher::new(Store::new(temp.0.join("watch")), false, false);
    watcher.welcome_shown();
    watcher.tray_notice_shown();
    watcher
        .apply_settings(WatchSettings {
            notify_ports: false,
            ..WatchSettings::default()
        })
        .expect("saved");
    let settings = watcher.settings();
    assert!(settings.welcome_shown && settings.tray_notice_shown && !settings.notify_ports);
}

#[test]
fn bursts_are_grouped_and_rate_limited() {
    let mut limit = RateLimit::new(TOAST_GAP_MS);
    assert!(limit.offer(Vec::new(), 0).is_empty());
    let first = limit.offer(vec![some_alert("startup", "startup")], 1_000);
    assert_eq!(first.len(), 1, "the first alert is shown at once");
    assert!(limit.offer(vec![some_alert("service", "services")], 2_000).is_empty());
    assert!(limit.offer(vec![some_alert("task", "tasks")], 60_000).is_empty());
    assert!(limit.offer(Vec::new(), 1_000 + TOAST_GAP_MS - 1).is_empty());
    let grouped = limit.offer(Vec::new(), 1_000 + TOAST_GAP_MS);
    assert_eq!(grouped.len(), 2, "what waited comes as one notification");
    limit.offer(vec![some_alert("port", "network")], 1_000 + TOAST_GAP_MS + 5);
    limit.clear();
    assert!(limit.offer(Vec::new(), 10 * TOAST_GAP_MS).is_empty());
    // The monotonic clock only goes forward.
    let a = monotonic_ms();
    assert!(monotonic_ms() >= a);
}

#[test]
fn grouped_notification_text() {
    vigil_i18n::with_language("en", || {
        let one = toast_text(&[some_alert("startup", "startup")]);
        assert_eq!(one, ("startup changed".into(), "detail".into(), "startup".into()));
        let same = toast_text(&[some_alert("startup", "startup"), some_alert("startup", "startup")]);
        assert_eq!(
            (same.0.as_str(), same.2.as_str()),
            ("Vigil noticed 2 changes", "startup")
        );
        let batch: Vec<Alert> = ["startup", "service", "task", "port", "security"]
            .iter()
            .map(|k| some_alert(k, k))
            .collect();
        let (title, body, target) = toast_text(&batch);
        assert_eq!(title, "Vigil noticed 5 changes");
        assert_eq!(body, "startup changed\nservice changed\ntask changed\nand 2 more");
        assert_eq!(target, "alerts");
        // Alerts follow the language saved in the state.
        let spanish = in_language("es", || tr!("New startup entry: {0}", "x"));
        assert_ne!(spanish, "New startup entry: x");
        assert_eq!(
            in_language("", || tr!("New startup entry: {0}", "x")),
            "New startup entry: x"
        );
    });
}

#[test]
fn notification_switches_and_pause() {
    let mut settings = WatchSettings::default();
    assert!(
        ["startup", "service", "task", "security", "port"]
            .iter()
            .all(|k| settings.notifies(k))
    );
    settings.notify_tasks = false;
    assert!(!settings.notifies("task") && settings.notifies("service"));
    let file = WatchFile {
        notify_paused_until: Some(5_000),
        ..WatchFile::default()
    };
    assert!(file.notifications_paused(4_999));
    assert!(!file.notifications_paused(5_000));
    // The clock was set back by hours: the pause does not last that long.
    assert!(!file.notifications_paused(5_000 - PAUSE_MS - 1));
}

const HOUR: i64 = 60 * 60 * 1000;

fn without_service(base: &Fingerprint, name: &str) -> Fingerprint {
    let mut next = base.clone();
    if let Some(services) = next.services.as_mut() {
        services.remove(name);
    }
    next
}

#[test]
fn a_service_that_hides_now_and_then_is_not_new_again() {
    vigil_i18n::with_language("en", || {
        let start = 1_700_000_000_000;
        let mut base = baseline();
        base.services
            .as_mut()
            .expect("services")
            .insert("ztdnshelper".into(), service("ZTDNS Helper service", "demand", ""));
        // Hidden from the listing for three hours, then listed again.
        let hidden = without_service(&base, "ztdnshelper");
        assert!(diff(&base, &hidden).is_empty());
        let mut kept_base = merged_at(&base, hidden.clone(), start);
        assert!(
            kept_base
                .services
                .as_ref()
                .is_some_and(|s| s.contains_key("ztdnshelper"))
        );
        assert_eq!(kept_base.absent.get("service|ztdnshelper"), Some(&start));
        kept_base = merged_at(&kept_base, hidden, start + 3 * HOUR);
        assert_eq!(
            kept_base.absent.get("service|ztdnshelper"),
            Some(&start),
            "first missing time is kept"
        );
        assert!(diff(&kept_base, &base).is_empty(), "it came back: not news");
        let back = merged_at(&kept_base, base.clone(), start + 3 * HOUR);
        assert!(back.absent.is_empty(), "present again: nothing pending");
    });
}

#[test]
fn an_item_gone_longer_than_the_grace_period_is_new_again() {
    vigil_i18n::with_language("en", || {
        let start = 1_700_000_000_000;
        let base = baseline();
        let gone = without_service(&base, "updatersvc");
        let mut next = merged_at(&base, gone.clone(), start);
        next = merged_at(&next, gone.clone(), start + ABSENT_GRACE_MS - 1);
        assert!(next.services.as_ref().is_some_and(|s| s.contains_key("updatersvc")));
        next = merged_at(&next, gone, start + ABSENT_GRACE_MS);
        assert!(
            next.services.as_ref().is_some_and(|s| !s.contains_key("updatersvc")),
            "forgotten after the grace period"
        );
        assert!(next.absent.is_empty(), "and pruned");
        assert_eq!(
            kinds(&diff(&next, &base)),
            [("service".to_string(), "New service: Example Updater".to_string())]
        );
    });
}

#[test]
fn a_present_item_that_changes_is_still_reported() {
    vigil_i18n::with_language("en", || {
        let start = 1_700_000_000_000;
        let base = baseline();
        let next = merged_at(&base, without_service(&base, "updatersvc"), start);
        let mut changed = base.clone();
        changed.services.as_mut().expect("services").insert(
            "updatersvc".into(),
            service("Example Updater", "demand", r"C:\Users\Public\svc.exe"),
        );
        assert_eq!(
            kinds(&diff(&next, &changed)),
            [(
                "service".to_string(),
                "Service program changed: Example Updater".to_string()
            )]
        );
    });
}

#[test]
fn grace_covers_tasks_drivers_startup_and_hook_values() {
    let start = 1_700_000_000_000;
    let mut base = baseline();
    base.tasks = Some(BTreeMap::from([(r"\sync".into(), r"\Sync".into())]));
    base.drivers = Some(BTreeMap::from([("contosoflt".into(), DriverPrint::default())]));
    base.hooks = BTreeMap::from([(
        "ifeo".to_string(),
        BTreeMap::from([("sethc.exe".to_string(), r"C:\Windows\System32\cmd.exe".to_string())]),
    )]);
    let mut missing = base.clone();
    missing.tasks = Some(BTreeMap::new());
    missing.drivers = Some(BTreeMap::new());
    missing.startup.as_mut().expect("startup").remove("reg:a");
    missing.hooks = BTreeMap::from([("ifeo".to_string(), BTreeMap::new())]);
    let next = merged_at(&base, missing, start);
    assert!(next.tasks.as_ref().is_some_and(|t| t.contains_key(r"\sync")));
    assert!(next.drivers.as_ref().is_some_and(|d| d.contains_key("contosoflt")));
    assert!(next.startup.as_ref().is_some_and(|s| s.contains_key("reg:a")));
    assert!(next.hooks["ifeo"].contains_key("sethc.exe"));
    let keys: Vec<&str> = next.absent.keys().map(String::as_str).collect();
    assert_eq!(
        keys,
        [
            "driver|contosoflt",
            "hook:ifeo|sethc.exe",
            "startup|reg:a",
            r"task|\sync"
        ]
    );
    // A section not read this time keeps its pending entries.
    let mut unread = base.clone();
    unread.tasks = None;
    let later = merged_at(&next, unread, start + HOUR);
    assert_eq!(later.absent.get(r"task|\sync"), Some(&start));
}

#[test]
fn persistence_that_comes_back_is_reported_but_a_quick_flap_is_not() {
    vigil_i18n::with_language("en", || {
        let now = 1_700_000_000_000;
        let base = baseline();
        let mut missing = base.clone();
        missing.startup.as_mut().expect("startup").remove("reg:a");
        let kept = merged_at(&base, missing, now);
        assert_eq!(kept.absent.get("startup|reg:a"), Some(&now));
        // Back after a minute: a flap, quiet.
        assert!(came_back(&kept, &base, now + 60_000).is_empty());
        // Back after an hour: reported, as information.
        let back = came_back(&kept, &base, now + HOUR);
        assert_eq!(
            kinds(&back),
            [("startup".to_string(), "Came back: Updater".to_string())]
        );
        assert_eq!(back[0].severity, "info");
        // A service that hides now and then stays quiet, however long it was missing.
        let mut hidden = kept.clone();
        hidden.absent.insert("service|updatersvc".into(), now);
        assert!(
            came_back(&hidden, &base, now + 3 * HOUR)
                .iter()
                .all(|a| a.kind != "service")
        );
    });
}

#[test]
fn what_vigil_removed_leaves_the_baseline_and_its_return_is_news() {
    vigil_i18n::with_language("en", || {
        let now = 1_700_000_000_000;
        let mut base = baseline();
        base.tasks = Some(BTreeMap::from([(r"\contoso\sync".into(), r"\Contoso\Sync".into())]));
        // Vigil deleted the Run value "Updater" and the task \Contoso\Sync.
        let names = vec!["updater".to_string(), r"\contoso\sync".to_string()];
        assert_eq!(forget(&mut base, &names), 2);
        assert_eq!(base.absent.get("startup|reg:a"), Some(&REMOVED_BY_VIGIL));
        assert_eq!(base.absent.get(r"task|\contoso\sync"), Some(&REMOVED_BY_VIGIL));

        // Put back before the next check: reported at once (no grace).
        let mut readded = base.clone();
        readded.absent.clear();
        let back = came_back(&base, &readded, now);
        assert_eq!(back.len(), 2, "{:?}", kinds(&back));
        assert!(back.iter().all(|a| a.severity == "warning"));
        assert!(back.iter().any(|a| a.title == "Back after Vigil removed it: Updater"));

        // Really gone at the next check: dropped from the baseline at once...
        let mut gone = base.clone();
        gone.absent.clear();
        gone.startup.as_mut().expect("startup").remove("reg:a");
        gone.tasks = Some(BTreeMap::new());
        let next = merged_at(&base, gone, now);
        assert!(next.startup.as_ref().is_some_and(|s| !s.contains_key("reg:a")));
        assert!(next.tasks.as_ref().is_some_and(BTreeMap::is_empty));
        assert!(next.absent.is_empty());
        // ...so putting it back a day later is a new entry, not hidden by the grace period.
        let alerts = diff(&next, &baseline());
        assert!(
            alerts.iter().any(|a| a.title == "New startup entry: Updater"),
            "{:?}",
            kinds(&alerts)
        );
    });
}

#[test]
fn removed_names_come_only_from_successful_removals() {
    let record = |op: &str, ok: bool, params: serde_json::Value| {
        let mut map = serde_json::Map::new();
        map.insert("op".into(), serde_json::json!(op));
        map.insert("ok".into(), serde_json::json!(ok));
        map.insert("target".into(), serde_json::json!("Updater"));
        map.insert("params".into(), params);
        vigil_actions::Record(map)
    };
    let records = vec![
        record(
            "registry.delete",
            true,
            serde_json::json!({"key": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", "name": "Updater"}),
        ),
        record("task.delete", false, serde_json::json!({"path": r"\Other"})),
        record("startup.disable", true, serde_json::json!({"name": "Helper"})),
    ];
    let names = removed_names(&records);
    assert!(names.contains(&"updater".to_string()));
    assert!(!names.iter().any(|n| n == r"\other"), "a failed removal names nothing");
    assert!(!names.iter().any(|n| n == "helper"), "turning off is not removing");
}

#[test]
fn a_narrower_bits_read_does_not_drop_other_accounts_jobs() {
    let job = |name: &str| BitsPrint {
        name: name.into(),
        program: r"C:\Program Files\Contoso\notify.exe".into(),
        parameters: String::new(),
        owner: String::new(),
    };
    let mut old = baseline();
    old.bits = Some(BTreeMap::from([
        ("{A}".to_string(), job("other account")),
        ("{B}".to_string(), job("mine")),
    ]));
    old.bits_all_users = true;
    // The tray copy (standard rights) reads only its own jobs.
    let mut narrow = baseline();
    narrow.bits = Some(BTreeMap::from([("{B}".to_string(), job("mine"))]));
    narrow.bits_all_users = false;
    assert!(diff(&old, &narrow).is_empty());
    let start = 1_700_000_000_000;
    let mut next = merged_at(&old, narrow.clone(), start);
    next = merged_at(&next, narrow, start + ABSENT_GRACE_MS + 1);
    assert!(
        next.bits.as_ref().is_some_and(|b| b.contains_key("{A}")),
        "not read is not gone"
    );
    assert!(next.bits_all_users);
    // The elevated copy reads every account again: nothing is new.
    let mut all = baseline();
    all.bits = old.bits.clone();
    all.bits_all_users = true;
    assert!(diff(&next, &all).iter().all(|a| a.kind != "bits"));
}

#[test]
fn older_watch_files_load_and_stay_quiet() {
    // A file saved before items were remembered: no `absent`, no `bits`.
    let old: Fingerprint =
        serde_json::from_str(r#"{"services": {"svc": {"display": "Svc", "start": "auto", "path": ""}}, "version": 3}"#)
            .expect("old fingerprint");
    assert!(old.absent.is_empty() && old.bits.is_none() && old.bits_read == 0);
    let mut now = old.clone();
    now.bits = Some(BTreeMap::from([(
        "{1}".to_string(),
        BitsPrint {
            name: "x".into(),
            program: r"C:\Users\Public\run.exe".into(),
            ..BitsPrint::default()
        },
    )]));
    assert!(diff(&old, &now).is_empty(), "the first BITS read is a baseline");
}

#[test]
fn bits_jobs_that_run_programs_raise_alerts() {
    vigil_i18n::with_language("en", || {
        let job = |program: &str| BitsPrint {
            name: "Contoso sync".into(),
            program: program.into(),
            parameters: "--quiet".into(),
            owner: "S-1-5-21-1-2-3-1001".into(),
        };
        let old = BTreeMap::new();
        let writable = BTreeMap::from([("{A}".to_string(), job(r"C:\Users\jdoe\AppData\Local\Temp\run.exe"))]);
        let alerts = bits_alerts(&old, &writable);
        assert_eq!(alerts.len(), 1);
        assert_eq!(
            (alerts[0].kind.as_str(), alerts[0].severity.as_str()),
            ("bits", "critical")
        );
        let program_files = BTreeMap::from([("{A}".to_string(), job(r"C:\Program Files\Contoso\notify.exe"))]);
        assert_eq!(bits_alerts(&old, &program_files)[0].severity, "warning");
        assert!(bits_alerts(&program_files, &program_files).is_empty());
        let swapped = bits_alerts(&program_files, &writable);
        assert_eq!(
            swapped[0].title,
            "Background transfer job now runs another program: Contoso sync"
        );
        assert!(WatchSettings::default().notifies("bits"));
    });
}

#[test]
fn bits_print_keeps_only_jobs_with_a_program() {
    let jobs = vec![
        vigil_sys::bits::BitsJob {
            id: "{A}".into(),
            notify_program: r"C:\Users\Public\run.exe".into(),
            ..vigil_sys::bits::BitsJob::default()
        },
        vigil_sys::bits::BitsJob {
            id: "{B}".into(),
            ..vigil_sys::bits::BitsJob::default()
        },
    ];
    let print = bits_print(&jobs);
    assert_eq!(print.keys().collect::<Vec<_>>(), ["{A}"]);
}
