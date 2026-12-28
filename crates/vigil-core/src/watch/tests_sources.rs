use std::cell::RefCell;

use std::collections::BTreeMap;
use vigil_sys::watchlog::LogEvent;

use super::claim::*;
use super::compare::*;
use super::drivers::*;
use super::fingerprint::*;
use super::hooks::*;
use super::hosts::*;
use super::logs::*;
use super::network::*;
use super::store::*;
use super::*;

fn titles(alerts: &[Alert]) -> Vec<(String, String, String)> {
    alerts
        .iter()
        .map(|a| (a.kind.clone(), a.severity.clone(), a.title.clone()))
        .collect()
}

fn values(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
}

#[test]
fn hook_values_become_alerts() {
    vigil_i18n::with_language("en", || {
        let old = BTreeMap::from([
            ("ifeo".to_string(), values(&[])),
            ("appinit".to_string(), values(&[("LoadAppInit_DLLs", "0")])),
            ("lsa".to_string(), values(&[("Security Packages", "kerberos; msv1_0")])),
            ("exclusions_policy_paths".to_string(), values(&[])),
        ]);
        let new = BTreeMap::from([
            (
                "ifeo".to_string(),
                values(&[(r"sethc.exe\Debugger", r"C:\Windows\System32\cmd.exe")]),
            ),
            ("appinit".to_string(), values(&[("LoadAppInit_DLLs", "0")])),
            (
                "lsa".to_string(),
                values(&[("Security Packages", "kerberos; msv1_0; evil")]),
            ),
            (
                "exclusions_policy_paths".to_string(),
                values(&[(r"C:\Users\jdoe\Downloads", "0")]),
            ),
            // Not read before (a source this copy could not read): not compared.
            (
                "netsh".to_string(),
                values(&[("Contoso", r"C:\ProgramData\Contoso\h.dll")]),
            ),
        ]);
        let alerts = hook_alerts(&old, &new);
        let got = titles(&alerts);
        assert_eq!(got.len(), 3, "{got:?}");
        assert_eq!(
            got[0],
            (
                "security".into(),
                "critical".into(),
                r"New Microsoft Defender exclusion: C:\Users\jdoe\Downloads".into()
            )
        );
        assert_eq!(alerts[0].target, "protection");
        assert_eq!(
            got[1],
            (
                "hook".into(),
                "critical".into(),
                "A program now starts instead of sethc.exe".into()
            )
        );
        assert_eq!(got[2].1, "critical");
        assert!(got[2].2.starts_with("Change in LSA packages"));
        // The same values again: nothing.
        assert!(hook_alerts(&new, &new).is_empty());
    });
}

#[test]
fn hook_severity_by_place() {
    vigil_i18n::with_language("en", || {
        let ifeo = hook_alert("ifeo", "HKLM", r"notepad.exe\Debugger", "x.exe", false).expect("alert");
        assert_eq!(ifeo.severity, "warning");
        assert!(hook_alert("appinit", "HKLM", "LoadAppInit_DLLs", "0", true).is_none());
        let load = hook_alert("appinit", "HKLM", "LoadAppInit_DLLs", "1", true).expect("alert");
        assert_eq!(load.severity, "warning");
        let monitor = hook_alert("print_monitor", "HKLM", r"Local Port\Driver", "localspl.dll", false).expect("alert");
        assert_eq!(monitor.severity, "info");
        let monitor = hook_alert(
            "print_monitor",
            "HKLM",
            r"Contoso\Driver",
            r"C:\ProgramData\Contoso\mon.dll",
            false,
        )
        .expect("alert");
        assert_eq!(monitor.severity, "warning");
        assert!(hook_alert("exclusion", "HKLM", r"C:\x", "0", true).is_none());
    });
}

#[test]
fn amsi_and_root_certificate_alerts() {
    use vigil_sys::certs::Scope;
    vigil_i18n::with_language("en", || {
        let off = hook_alert("amsi_enable", "HKCU", "AmsiEnable", "0", true).expect("alert");
        assert_eq!((off.kind.as_str(), off.severity.as_str()), ("security", "critical"));
        assert!(hook_alert("amsi_enable", "HKCU", "AmsiEnable", "1", true).is_none());
        let defender = hook_alert(
            "amsi",
            "HKLM",
            "{2781761E-28E0-4109-99FE-B9D127C57AFE}",
            r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.1-0\MpOav.dll",
            false,
        )
        .expect("alert");
        assert_eq!(defender.severity, "info");
        let other = hook_alert(
            "amsi",
            "HKLM",
            "{11111111-2222-3333-4444-555555555555}",
            r"C:\Users\jdoe\AppData\Local\Contoso\amsi.dll",
            false,
        )
        .expect("alert");
        assert_eq!(other.severity, "warning");
        assert!(other.detail.contains("amsi.dll"));

        let user = root_alert(Scope::User, "HKCU", "00AA", "Contoso Root", false);
        assert_eq!(user.severity, "warning");
        assert!(user.title.contains("Contoso Root"));
        assert_eq!(root_alert(Scope::Machine, "HKLM", "00AA", "", true).severity, "info");
        assert!(
            root_alert(Scope::Machine, "HKLM", "00AA", "", true)
                .title
                .contains("00AA")
        );
        assert_eq!(
            root_alert(Scope::Policy, "HKLM", "00AA", "Corp", false).severity,
            "info"
        );
    });
}

#[test]
fn a_new_root_store_entry_is_compared_only_when_both_sides_read_it() {
    let mut old = BTreeMap::new();
    let mut new = BTreeMap::new();
    new.insert(
        "root_user".to_string(),
        BTreeMap::from([("00AA".to_string(), String::new())]),
    );
    // Not in the previous fingerprint: a quiet baseline after the upgrade.
    assert!(hook_alerts(&old, &new).is_empty());
    old.insert("root_user".to_string(), BTreeMap::new());
    let alerts = vigil_i18n::with_language("en", || hook_alerts(&old, &new));
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].severity, "warning");
}

fn driver(path: &str) -> DriverPrint {
    DriverPrint {
        path: path.into(),
        start: "system".into(),
    }
}

#[test]
fn vulnerable_drivers_become_alerts_once() {
    vigil_i18n::with_language("en", || {
        let drivers = BTreeMap::from([
            ("rtcore64".to_string(), driver(r"\??\C:\Tools\RTCore64.sys")),
            (
                "gdrv".to_string(),
                DriverPrint {
                    path: r"\??\C:\Tools\gdrv.sys".into(),
                    start: "demand".into(),
                },
            ),
        ]);
        let old = BTreeMap::from([("known".to_string(), r"C:\Tools\known.sys".to_string())]);
        let new = BTreeMap::from([
            ("known".to_string(), r"C:\Tools\known.sys".to_string()),
            ("rtcore64".to_string(), r"C:\Tools\RTCore64.sys".to_string()),
            ("gdrv".to_string(), r"C:\Tools\gdrv.sys".to_string()),
        ]);
        let got = titles(&vulnerable_alerts(&old, &new, Some(&drivers)));
        assert_eq!(
            got,
            vec![
                (
                    "driver".into(),
                    "warning".into(),
                    "Vulnerable driver installed: gdrv".into()
                ),
                (
                    "driver".into(),
                    "critical".into(),
                    "Vulnerable driver installed: rtcore64".into()
                ),
            ]
        );
        // The first check after the upgrade (no section before) only records them.
        let before = Fingerprint::default();
        let after = Fingerprint {
            vulnerable_drivers: Some(new),
            drivers: Some(drivers),
            ..Fingerprint::default()
        };
        assert!(diff(&before, &after).iter().all(|a| !a.title.starts_with("Vulnerable")));
        // A section that could not be read keeps the old one.
        let kept = merged(&after, Fingerprint::default());
        assert_eq!(kept.vulnerable_drivers, after.vulnerable_drivers);
    });
}

#[test]
fn drivers_become_alerts() {
    vigil_i18n::with_language("en", || {
        let old = BTreeMap::from([
            (
                "nvlddmkm".to_string(),
                driver(r"\SystemRoot\System32\DriverStore\FileRepository\nv_1\nvlddmkm.sys"),
            ),
            (
                "contoso".to_string(),
                driver(r"\SystemRoot\System32\drivers\contoso.sys"),
            ),
        ]);
        let new = BTreeMap::from([
            // A driver update within the driver store: not news.
            (
                "nvlddmkm".to_string(),
                driver(r"\SystemRoot\System32\DriverStore\FileRepository\nv_2\nvlddmkm.sys"),
            ),
            // Moved to a folder users can write to.
            ("contoso".to_string(), driver(r"\??\C:\ProgramData\Contoso\contoso.sys")),
            ("tcpip2".to_string(), driver("")),
            (
                "evil".to_string(),
                driver(r"\??\C:\Users\jdoe\AppData\Local\Temp\e.sys"),
            ),
            ("vendor".to_string(), driver(r"\??\D:\Tools\vendor.sys")),
        ]);
        let got = titles(&driver_alerts(&old, &new));
        assert_eq!(
            got,
            vec![
                (
                    "driver".into(),
                    "critical".into(),
                    "Driver file changed: contoso".into()
                ),
                (
                    "driver".into(),
                    "critical".into(),
                    "New driver outside the Windows driver folders: evil".into()
                ),
                ("driver".into(), "info".into(), "New driver: tcpip2".into()),
                (
                    "driver".into(),
                    "warning".into(),
                    "New driver outside the Windows driver folders: vendor".into()
                ),
            ]
        );
    });
}

#[test]
fn hosts_lines_are_read() {
    let text = "# comment\n127.0.0.1 localhost\n::1 localhost\n0.0.0.0 ads.example # blocked\n\
                203.0.113.5 Update.Microsoft.com download.windowsupdate.com\nnot-an-ip example.org\n";
    assert_eq!(
        hosts_redirects(text),
        values(&[
            ("ads.example", "0.0.0.0"),
            ("download.windowsupdate.com", "203.0.113.5"),
            ("update.microsoft.com", "203.0.113.5"),
        ])
    );
}

fn hosts(hash: &str, pairs: &[(&str, &str)]) -> HostsPrint {
    HostsPrint {
        size: 10,
        modified: 1,
        hash: hash.into(),
        redirects: values(pairs),
    }
}

#[test]
fn network_changes_become_alerts() {
    vigil_i18n::with_language("en", || {
        let dns = |servers: &[&str], manual: bool| DnsPrint {
            name: "Wi-Fi".into(),
            servers: servers.iter().map(|s| s.to_string()).collect(),
            manual,
        };
        let print = |servers: &[&str], manual: bool, winhttp: &str, proxy: &str| NetPrint {
            dns: BTreeMap::from([("{wifi}".to_string(), dns(servers, manual))]),
            winhttp: winhttp.into(),
            proxy: proxy.into(),
            pac: String::new(),
        };
        let old = print(&["192.168.1.1"], false, "", "");
        assert!(network_alerts(&old, &old.clone()).is_empty());

        // The network handed out other servers: information.
        let dhcp = network_alerts(&old, &print(&["192.168.1.254"], false, "", ""));
        assert_eq!(dhcp.len(), 1);
        assert_eq!((dhcp[0].kind.as_str(), dhcp[0].severity.as_str()), ("network", "info"));
        assert_eq!(dhcp[0].title, "DNS servers changed on Wi-Fi");

        // Set by hand or by a program: worth a look.
        let manual = network_alerts(&old, &print(&["203.0.113.53"], true, "", ""));
        assert_eq!(manual[0].severity, "warning");

        // A new adapter is a network change, not news.
        let mut more = old.clone();
        more.dns.insert("{tunnel}".into(), dns(&["203.0.113.53"], true));
        assert!(network_alerts(&old, &more).is_empty());

        // A proxy set is worth a look; removed, information.
        let set = network_alerts(
            &old,
            &print(&["192.168.1.1"], false, "203.0.113.80:3128", "127.0.0.1:8888"),
        );
        assert_eq!(set.len(), 2);
        assert!(set.iter().all(|a| a.severity == "warning"));
        assert_eq!(set[0].title, "Proxy for Windows services set: 203.0.113.80:3128");
        let removed = network_alerts(&print(&["192.168.1.1"], false, "", "127.0.0.1:8888"), &old);
        assert_eq!((removed.len(), removed[0].severity.as_str()), (1, "info"));
    });
}

#[test]
fn the_network_section_starts_quietly() {
    // Saved before the network section existed: the first check only records it.
    let old = Fingerprint {
        version: FINGERPRINT_VERSION,
        ..Fingerprint::default()
    };
    let new = Fingerprint {
        network: Some(NetPrint {
            winhttp: "203.0.113.80:3128".into(),
            ..NetPrint::default()
        }),
        version: FINGERPRINT_VERSION,
        ..Fingerprint::default()
    };
    assert!(diff(&old, &new).iter().all(|a| a.kind != "network"));
    assert!(merged(&old, new).network.is_some());
}

#[test]
fn hosts_changes_become_alerts() {
    vigil_i18n::with_language("en", || {
        let old = hosts("a", &[("ads.example", "0.0.0.0")]);
        assert!(hosts_alert(&old, &old.clone()).is_none());
        let blocking = hosts("b", &[("ads.example", "0.0.0.0"), ("tracker.example", "0.0.0.0")]);
        let found = hosts_alert(&old, &blocking).expect("alert");
        assert_eq!(found.severity, "info");
        assert_eq!(found.title, "The hosts file now redirects tracker.example");
        let fake = hosts("c", &[("shop.example", "203.0.113.9")]);
        assert_eq!(hosts_alert(&old, &fake).expect("alert").severity, "warning");
        let blocked_updates = hosts("d", &[("update.microsoft.com", "0.0.0.0")]);
        assert_eq!(hosts_alert(&old, &blocked_updates).expect("alert").severity, "critical");
        // Lines removed only: nothing new is redirected.
        assert!(hosts_alert(&blocking, &hosts("e", &[])).is_none());
    });
}

#[test]
fn the_hosts_file_is_read_only_when_it_changed() {
    let dir = std::env::temp_dir().join(format!("vigil-hosts-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let path = dir.join("hosts");
    std::fs::write(&path, "203.0.113.5 bank.example\n").expect("write");
    let first = read_hosts(&path, None).expect("read");
    assert_eq!(
        first.redirects.get("bank.example").map(String::as_str),
        Some("203.0.113.5")
    );
    // Same size and time: the previous print is kept without reading the file.
    let mut kept = first.clone();
    kept.redirects.clear();
    assert_eq!(read_hosts(&path, Some(&kept)), Some(kept.clone()));
    // A missing file redirects nothing.
    assert_eq!(read_hosts(&dir.join("none"), None), Some(HostsPrint::default()));
    let _ = std::fs::remove_dir_all(&dir);
}

/// A log source in memory: each log's events, and logs it cannot read.
#[derive(Default)]
struct FakeLogs {
    records: RefCell<BTreeMap<String, Vec<LogEvent>>>,
    hidden: Vec<String>,
}

impl FakeLogs {
    fn add(&self, log: &str, event_id: u32, record: u64, time: i64, data: &[(&str, &str)]) {
        self.records.borrow_mut().entry(log.into()).or_default().push(LogEvent {
            log: log.into(),
            provider: String::new(),
            event_id,
            record_id: record,
            time_ms: time,
            data: data.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
        });
    }
}

impl LogSource for FakeLogs {
    fn newest(&self, log: &str) -> Result<Option<(u64, i64)>, ()> {
        if self.hidden.iter().any(|h| h == log) {
            return Err(());
        }
        Ok(self
            .records
            .borrow()
            .get(log)
            .and_then(|list| list.iter().max_by_key(|e| e.record_id))
            .map(|e| (e.record_id, e.time_ms)))
    }

    fn read_after(&self, log: &str, ids: &[u32], after: u64, max: usize) -> Result<Vec<LogEvent>, ()> {
        let mut out: Vec<LogEvent> = self
            .records
            .borrow()
            .get(log)
            .map(|list| {
                list.iter()
                    .filter(|e| e.record_id > after && ids.contains(&e.event_id))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        out.sort_by_key(|e| e.record_id);
        out.truncate(max);
        Ok(out)
    }
}

#[test]
fn logs_are_read_from_where_the_last_check_stopped() {
    let logs = FakeLogs {
        hidden: vec![SECURITY_LOG.into()],
        ..FakeLogs::default()
    };
    logs.add(SYSTEM_LOG, 7045, 10, 1_000, &[("ServiceName", "Old")]);
    // First read: only marked (what the log already holds is not news).
    let (marks, hits, hidden) = read_events(&logs, &BTreeMap::new(), 5_000);
    assert!(hits.is_empty());
    assert_eq!(hidden, vec![SECURITY_LOG.to_string()]);
    assert_eq!(
        marks[SYSTEM_LOG],
        LogMark {
            record: 10,
            time: 1_000
        }
    );
    assert_eq!(marks[DEFENDER_LOG], LogMark { record: 0, time: 5_000 }, "an empty log");
    assert!(!marks.contains_key(SECURITY_LOG));

    // New events after the mark (other ids are not read); then a restart: no replay.
    logs.add(SYSTEM_LOG, 7036, 11, 2_000, &[]);
    logs.add(SYSTEM_LOG, 7045, 12, 2_100, &[("ServiceName", "New")]);
    let (next, hits, _) = read_events(&logs, &marks, 6_000);
    assert_eq!(hits.iter().map(|e| e.record_id).collect::<Vec<_>>(), vec![12]);
    assert_eq!(next[SYSTEM_LOG].record, 12);
    let (again, hits, _) = read_events(&logs, &next, 7_000);
    assert!(hits.is_empty(), "nothing is replayed");
    assert_eq!(again[SYSTEM_LOG].record, 12);

    // A hidden log keeps its old mark when merged.
    let old = Fingerprint {
        events: BTreeMap::from([(SECURITY_LOG.to_string(), LogMark { record: 7, time: 1 })]),
        ..Fingerprint::default()
    };
    let now = Fingerprint {
        events: again,
        ..Fingerprint::default()
    };
    assert_eq!(merged(&old, now).events[SECURITY_LOG].record, 7);
}

/// A source whose newest record is read before an event arrives (the race between the two
/// calls of one check).
struct LateEvent {
    logs: FakeLogs,
    newest_before: u64,
}

impl LogSource for LateEvent {
    fn newest(&self, log: &str) -> Result<Option<(u64, i64)>, ()> {
        if log == SYSTEM_LOG {
            return Ok(Some((self.newest_before, 1_000)));
        }
        self.logs.newest(log)
    }

    fn read_after(&self, log: &str, ids: &[u32], after: u64, max: usize) -> Result<Vec<LogEvent>, ()> {
        self.logs.read_after(log, ids, after, max)
    }
}

#[test]
fn an_event_written_during_a_check_is_reported_once() {
    let logs = FakeLogs::default();
    logs.add(SYSTEM_LOG, 7045, 10, 1_000, &[("ServiceName", "Old")]);
    let (marks, _, _) = read_events(&logs, &BTreeMap::new(), 5_000);
    logs.add(SYSTEM_LOG, 7045, 11, 1_100, &[("ServiceName", "First")]);
    logs.add(SYSTEM_LOG, 7045, 12, 1_200, &[("ServiceName", "Late")]);
    // The newest record was read as 11, then record 12 arrived before the events were read.
    let racing = LateEvent {
        logs,
        newest_before: 11,
    };
    let (next, hits, _) = read_events(&racing, &marks, 6_000);
    assert_eq!(hits.iter().map(|e| e.record_id).collect::<Vec<_>>(), vec![11, 12]);
    assert_eq!(next[SYSTEM_LOG].record, 12, "the mark covers the late event");
    let (_, again, _) = read_events(&racing.logs, &next, 7_000);
    assert!(again.is_empty(), "the late event is not reported a second time");
}

#[test]
fn many_events_are_read_over_several_checks() {
    let logs = FakeLogs::default();
    logs.add(SYSTEM_LOG, 104, 1, 1, &[]);
    let (marks, _, _) = read_events(&logs, &BTreeMap::new(), 10);
    for record in 2..(2 + MAX_EVENTS as u64 + 10) {
        logs.add(SYSTEM_LOG, 104, record, record as i64, &[("Channel", "Application")]);
    }
    let (marks, first, _) = read_events(&logs, &marks, 20);
    assert_eq!(first.len(), MAX_EVENTS);
    assert_eq!(marks[SYSTEM_LOG].record, first.last().map_or(0, |e| e.record_id));
    let (_, rest, _) = read_events(&logs, &marks, 30);
    assert_eq!(rest.len(), 10, "the next check goes on from there");
}

#[test]
fn a_cleared_log_is_read_by_time() {
    let logs = FakeLogs::default();
    logs.add(SYSTEM_LOG, 104, 3, 500, &[]);
    let previous = BTreeMap::from([(SYSTEM_LOG.to_string(), LogMark { record: 900, time: 400 })]);
    let (marks, hits, _) = read_events(&logs, &previous, 1_000);
    assert_eq!(hits.len(), 1);
    assert_eq!(marks[SYSTEM_LOG].record, 3);
    let logs = FakeLogs::default();
    logs.add(SYSTEM_LOG, 104, 3, 300, &[]);
    let (_, hits, _) = read_events(&logs, &previous, 1_000);
    assert!(hits.is_empty(), "older than the last mark");
}

fn event(log: &str, id: u32, data: &[(&str, &str)]) -> LogEvent {
    LogEvent {
        log: log.into(),
        provider: String::new(),
        event_id: id,
        record_id: 1,
        time_ms: 1,
        data: data.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
    }
}

#[test]
fn events_become_alerts_once() {
    vigil_i18n::with_language("en", || {
        let new = Fingerprint {
            services: Some(BTreeMap::from([(
                "contosohelper".to_string(),
                ServicePrint {
                    display: "Contoso Helper".into(),
                    start: "auto".into(),
                    path: r"C:\Program Files\Contoso\h.exe".into(),
                    dll: String::new(),
                },
            )])),
            security: Some(BTreeMap::from([("defender".to_string(), true)])),
            ..Fingerprint::default()
        };
        let threat = [
            ("Threat Name", "Trojan:Win32/Fake"),
            ("Path", r"file:_C:\Users\jdoe\x.exe"),
        ];
        let hits = vec![
            // Still installed: the services section reports it.
            event(SYSTEM_LOG, 7045, &[("ServiceName", "Contoso Helper")]),
            // Installed and gone within the minute: only the log knows.
            event(
                SYSTEM_LOG,
                7045,
                &[("ServiceName", "Fleeting"), ("ImagePath", r"C:\Users\jdoe\f.exe")],
            ),
            event(SECURITY_LOG, 1102, &[("SubjectUserName", "jdoe")]),
            event(
                SECURITY_LOG,
                4732,
                &[
                    ("TargetSid", "S-1-5-32-555"),
                    ("MemberName", "-"),
                    ("MemberSid", "S-1-5-21-1-2-3-1002"),
                ],
            ),
            event(
                SECURITY_LOG,
                4732,
                &[
                    ("TargetSid", "S-1-5-32-544"),
                    ("MemberName", "-"),
                    ("MemberSid", "S-1-5-21-1-2-3-1002"),
                    ("SubjectUserName", "jdoe"),
                ],
            ),
            event(DEFENDER_LOG, 1116, &threat),
            event(DEFENDER_LOG, 1116, &threat),
            // Defender is on again now: the switch did not see it, the log did.
            event(DEFENDER_LOG, 5001, &[]),
            event(
                DEFENDER_LOG,
                5007,
                &[(
                    "New Value",
                    r"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\C:\Temp = 0x0",
                )],
            ),
            event(
                DEFENDER_LOG,
                5007,
                &[("New Value", r"HKLM\SOFTWARE\Microsoft\Windows Defender\Scan\X = 0x1")],
            ),
            event(
                WMI_LOG,
                5861,
                &[
                    ("Namespace", "//./root/subscription"),
                    ("CONSUMER", "CommandLineEventConsumer=\"x\""),
                ],
            ),
        ];
        let old = Fingerprint::default();
        let alerts = event_alerts(&hits, &old, &new);
        let got: Vec<String> = alerts.iter().map(|a| a.title.clone()).collect();
        assert_eq!(
            got,
            vec![
                "Service installed: Fleeting",
                "The Security log was cleared",
                "Added to Administrators: S-1-5-21-1-2-3-1002",
                "Microsoft Defender found a threat: Trojan:Win32/Fake",
                "Microsoft Defender real-time protection was turned off",
                r"New Microsoft Defender exclusion: C:\Temp",
                "New permanent WMI event subscription",
            ]
        );
        assert_eq!(alerts[3].detail, r"C:\Users\jdoe\x.exe");

        // Defender still off: the switch reports it. A subscription reported before: not again.
        let off = Fingerprint {
            security: Some(BTreeMap::from([("defender".to_string(), false)])),
            ..Fingerprint::default()
        };
        let remembered = merged(
            &Fingerprint::default(),
            Fingerprint {
                event_hits: hits.clone(),
                ..Fingerprint::default()
            },
        );
        assert_eq!(remembered.wmi_seen.len(), 1);
        let again = event_alerts(&hits[7..], &remembered, &off);
        assert_eq!(
            again.iter().map(|a| a.title.as_str()).collect::<Vec<_>>(),
            vec![r"New Microsoft Defender exclusion: C:\Temp"]
        );
        // The exclusion keys are readable: the hook section reports exclusions instead.
        let readable = Fingerprint {
            hooks: BTreeMap::from([("exclusions_paths".to_string(), BTreeMap::new())]),
            ..off
        };
        assert!(event_alerts(&hits[8..9], &remembered, &readable).is_empty());
    });
}

#[test]
fn event_alerts_are_capped() {
    vigil_i18n::with_language("en", || {
        let hits: Vec<LogEvent> = (0..40)
            .map(|i| event(SYSTEM_LOG, 7045, &[("ServiceName", &format!("svc{i}"))]))
            .collect();
        let alerts = event_alerts(&hits, &Fingerprint::default(), &Fingerprint::default());
        assert_eq!(alerts.len(), MAX_EVENT_ALERTS + 1);
        assert_eq!(alerts[MAX_EVENT_ALERTS].title, "15 more events from the Windows logs");
    });
}

#[test]
fn the_first_check_with_new_sections_is_quiet() {
    // Saved by 1.5.0: no hooks, drivers, hosts or log marks.
    let old = Fingerprint {
        security: Some(BTreeMap::from([("defender".to_string(), true)])),
        version: 2,
        ..Fingerprint::default()
    };
    let new = Fingerprint {
        security: Some(BTreeMap::from([
            ("defender".to_string(), true),
            ("wdigest".to_string(), false),
            ("lsa".to_string(), false),
        ])),
        hooks: BTreeMap::from([("ifeo".to_string(), values(&[(r"sethc.exe\Debugger", "cmd.exe")]))]),
        drivers: Some(BTreeMap::from([("evil".to_string(), driver(r"C:\Users\jdoe\e.sys"))])),
        hosts: Some(hosts("x", &[("bank.example", "203.0.113.5")])),
        ..Fingerprint::default()
    };
    assert!(diff(&old, &new).is_empty());
    let next = merged(&old, new.clone());
    assert_eq!(next.version, FINGERPRINT_VERSION);
    assert!(diff(&next, &new).is_empty());
}

#[test]
fn new_switches_and_kinds() {
    vigil_i18n::with_language("en", || {
        let old = Fingerprint {
            security: Some(BTreeMap::from([
                ("wdigest".to_string(), true),
                ("defender.tamper".to_string(), true),
            ])),
            ..Fingerprint::default()
        };
        let new = Fingerprint {
            security: Some(BTreeMap::from([
                ("wdigest".to_string(), false),
                ("defender.tamper".to_string(), false),
            ])),
            ..Fingerprint::default()
        };
        let alerts = diff(&old, &new);
        assert_eq!(alerts.len(), 2);
        assert!(alerts.iter().all(|a| a.severity == "critical"));
        assert_eq!(alerts[0].target, "protection");
        assert_eq!(alerts[1].target, "posture");
    });
    let mut settings = WatchSettings::default();
    assert!(settings.notifies("hook") && settings.notifies("event"));
    settings.notify_hooks = false;
    settings.notify_events = false;
    assert!(!settings.notifies("driver") && !settings.notifies("hosts") && !settings.notifies("event"));
    // Settings saved before these switches existed turn them on.
    let old: WatchSettings = serde_json::from_str(r#"{"watching":true}"#).expect("settings");
    assert!(old.notify_hooks && old.notify_events);
}

#[test]
fn rendered_log_events_are_understood() {
    vigil_i18n::with_language("en", || {
        let cleared = r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>
<Provider Name="Microsoft-Windows-Eventlog"/><EventID>104</EventID><Level>4</Level>
<TimeCreated SystemTime="2026-11-20T10:00:00.0000000Z"/><EventRecordID>77</EventRecordID><Channel>System</Channel>
<Computer>PC-VICTIM</Computer></System><UserData><LogFileCleared xmlns="http://manifests.microsoft.com/win/2004/08/windows/eventlog">
<SubjectUserName>jdoe</SubjectUserName><SubjectDomainName>PC-VICTIM</SubjectDomainName><Channel>Application</Channel>
<BackupPath></BackupPath></LogFileCleared></UserData></Event>"#;
        let wmi = r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>
<Provider Name="Microsoft-Windows-WMI-Activity"/><EventID>5861</EventID><Level>0</Level>
<TimeCreated SystemTime="2026-11-20T10:01:00.0000000Z"/><EventRecordID>12</EventRecordID>
<Channel>Microsoft-Windows-WMI-Activity/Operational</Channel><Computer>PC-VICTIM</Computer></System>
<UserData><Operation_ESStoConsumerBinding xmlns="http://manifests.microsoft.com/win/2006/windows/WMI">
<Namespace>//./root/subscription</Namespace><ESS>Updater</ESS>
<CONSUMER>CommandLineEventConsumer="Updater"</CONSUMER><PossibleCause>Binding EventFilter</PossibleCause>
</Operation_ESStoConsumerBinding></UserData></Event>"#;
        let hits: Vec<LogEvent> = [(SYSTEM_LOG, cleared), (WMI_LOG, wmi)]
            .iter()
            .filter_map(|(log, xml)| LogEvent::from_xml(log, xml))
            .collect();
        assert_eq!(hits.len(), 2);
        let alerts = event_alerts(&hits, &Fingerprint::default(), &Fingerprint::default());
        assert_eq!(alerts[0].title, "The Application log was cleared");
        assert!(alerts[0].detail.starts_with("Cleared by jdoe."));
        assert!(
            alerts[1]
                .detail
                .starts_with("CommandLineEventConsumer=\"Updater\" (in //./root/subscription)")
        );
    });
}

// ------------------------------------------------------------------------- elevated-only state

fn svc(display: &str, start: &str, path: &str) -> ServicePrint {
    ServicePrint {
        display: display.into(),
        start: start.into(),
        path: path.into(),
        dll: String::new(),
    }
}

fn note(kind: &str, target: &str) -> Alert {
    alert(kind, "warning", target, format!("{kind} title"), "detail".into())
}

fn private_fixture() -> Fingerprint {
    let mut print = Fingerprint {
        version: FINGERPRINT_VERSION,
        tasks: Some(BTreeMap::from([(r"\updater".into(), r"\Updater".into())])),
        task_files: Some(BTreeMap::new()),
        services: Some(BTreeMap::from([(
            "svc".into(),
            svc("Svc", "auto", r"C:\Program Files\Contoso\svc.exe"),
        )])),
        ..Default::default()
    };
    print.hooks.insert(
        "exclusions_paths".into(),
        BTreeMap::from([(r"C:\Users\jdoe\x".into(), "0".into())]),
    );
    print.hooks.insert("ifeo".into(), BTreeMap::new());
    print.events.insert(SECURITY_LOG.into(), LogMark::default());
    print.events.insert(SYSTEM_LOG.into(), LogMark::default());
    print.absent.insert(r"task|\old".into(), 5);
    print.absent.insert("service|old".into(), 5);
    print
}

#[test]
fn what_only_administrators_read_is_split_off() {
    let (shared, private) = split_private(&private_fixture());
    assert!(shared.tasks.is_none() && shared.task_files.is_none());
    assert!(!shared.hooks.contains_key("exclusions_paths") && shared.hooks.contains_key("ifeo"));
    assert!(!shared.events.contains_key(SECURITY_LOG) && shared.events.contains_key(SYSTEM_LOG));
    assert!(shared.absent.contains_key("service|old") && !shared.absent.contains_key(r"task|\old"));
    assert!(shared.services.is_some());
    let text = serde_json::to_string(&shared).expect("json");
    assert!(!text.contains("jdoe") && !text.contains("Updater"), "{text}");
    assert!(private.tasks.is_some() && private.hooks.contains_key("exclusions_paths"));
    assert!(private.events.contains_key(SECURITY_LOG) && private.absent.contains_key(r"task|\old"));
    assert!(private.services.is_none());
}

fn temp_stores(name: &str) -> (std::path::PathBuf, Store, Store) {
    let dir = std::env::temp_dir().join(format!("vigil-watch-split-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp");
    (
        dir.clone(),
        Store::new(dir.join("shared")),
        Store::new(dir.join("private")),
    )
}

#[test]
fn an_elevated_check_keeps_secrets_out_of_the_users_file_and_its_own_baseline() {
    let (dir, shared, private) = temp_stores("keep");
    // An older Vigil left a task alert and the task list in the user's file.
    shared
        .update(|file| {
            file.baseline = private_fixture();
            file.add_alerts(vec![note("task", "tasks"), note("port", "network")], 1);
        })
        .expect("old file");
    // Malware slips its own task into the user's baseline: the elevated copy never reads it.
    let mut planted = private_fixture();
    planted
        .tasks
        .as_mut()
        .expect("tasks")
        .insert(r"\evil".into(), r"\Evil".into());
    shared.update(|file| file.baseline = planted).expect("plant");

    // First elevated check: nothing to compare with yet, only recorded.
    let (first, problem) = record_elevated(&shared, &private, Fingerprint::default(), private_fixture(), 100);
    assert!(problem.is_none() && first.is_empty(), "{first:?}");
    let user = shared.load();
    assert!(user.baseline.tasks.is_none() && !user.baseline.hooks.contains_key("exclusions_paths"));
    assert!(user.alerts.iter().all(|a| a.kind != "task"), "the old task alert moved");
    let own = private.load();
    assert!(own.baseline.tasks.as_ref().is_some_and(|t| !t.contains_key(r"\evil")));
    assert!(own.alerts.iter().any(|a| a.kind == "task" && a.private));

    // A new task: the alert stays in the data folder, flagged private, with a private id.
    let mut now = private_fixture();
    now.tasks
        .as_mut()
        .expect("tasks")
        .insert(r"\evil".into(), r"\Evil".into());
    let (alerts, _) = record_elevated(&shared, &private, private.load().baseline, now, 200);
    assert!(
        alerts
            .iter()
            .any(|a| a.kind == "task" && a.private && a.id >= PRIVATE_IDS),
        "{alerts:?}"
    );
    assert!(shared.load().alerts.iter().all(|a| a.kind != "task"));
    assert!(
        !std::fs::read_to_string(shared.path())
            .expect("user file")
            .contains("Evil")
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn alerts_are_kept_when_the_users_file_cannot_be_written() {
    let (dir, _, private) = temp_stores("blocked");
    // The user's watch folder is a file: its state can't be opened or written.
    std::fs::write(dir.join("blocked"), b"not a folder").expect("block");
    let shared = Store::new(dir.join("blocked").join("watch"));
    let mut now = private_fixture();
    now.services
        .as_mut()
        .expect("services")
        .insert("new".into(), svc("New", "auto", r"C:\Users\jdoe\new.exe"));
    let (alerts, problem) = record_elevated(&shared, &private, private_fixture(), now, 300);
    assert!(problem.is_some());
    assert!(alerts.iter().any(|a| a.kind == "service"), "{alerts:?}");
    assert!(private.load().alerts.iter().any(|a| a.kind == "service"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn editing_the_users_file_never_hides_an_alert_the_elevated_copy_raised() {
    let (dir, shared, private) = temp_stores("mirror");
    let mut now = private_fixture();
    now.services
        .as_mut()
        .expect("services")
        .insert("evil".into(), svc("Evil", "auto", r"C:\Users\jdoe\evil.exe"));
    let (alerts, problem) = record_elevated(&shared, &private, private_fixture(), now, 400);
    assert!(problem.is_none());
    let raised = alerts
        .iter()
        .find(|a| a.kind == "service")
        .expect("service alert")
        .clone();
    assert!(!raised.private, "an ordinary alert goes to the user's file too");
    assert!(shared.load().alerts.iter().any(|a| a.id == raised.id));
    // Malware running as the user marks it read, then deletes it from the user's file.
    shared
        .update(|file| file.alerts.iter_mut().for_each(|a| a.read = true))
        .expect("mark");
    shared.update(|file| file.alerts.clear()).expect("delete");
    let shown = merge_alerts(shared.load().alerts, private.load().alerts);
    let kept = shown.iter().find(|a| a.id == raised.id).expect("still shown");
    assert!(!kept.read && kept.mirror, "{kept:?}");
    // Shown once when both copies are there.
    let (_, _) = record_elevated(&shared, &private, private.load().baseline, private.load().baseline, 500);
    let both = merge_alerts(
        vec![Alert {
            mirror: false,
            ..raised.clone()
        }],
        private.load().alerts,
    );
    assert_eq!(both.iter().filter(|a| a.id == raised.id).count(), 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_squatter_never_stops_the_elevated_watch() {
    // The elevated copy watches in its private namespace, or anyway when that can't be made.
    assert!(watch_after_squat(true, Some(Claim::Created), Claim::Taken));
    assert!(watch_after_squat(true, None, Claim::Taken));
    assert!(
        !watch_after_squat(true, Some(Claim::Taken), Claim::Taken),
        "another elevated Vigil watches"
    );
    // A copy without rights uses its own fallback name.
    assert!(watch_after_squat(false, None, Claim::Created));
    assert!(!watch_after_squat(false, None, Claim::Taken));
}

#[test]
fn a_squatted_name_only_stops_the_watch_when_vigil_holds_it() {
    assert!(!watch_anyway(Claim::Created, false));
    assert!(!watch_anyway(Claim::Taken, true), "another copy of Vigil watches");
    assert!(watch_anyway(Claim::Taken, false), "another program holds the name");
}
