use crate::planner;
use serde_json::{Value, json};
use std::path::Path;
use vigil_actions::ActionSpec;

use super::links::*;
use super::process::*;
use super::services::*;
use super::*;

#[test]
fn sizes_read_with_thousands_and_one_decimal() {
    assert_eq!(size_text(0), "0 bytes");
    assert_eq!(size_text(1023), "1,023 bytes");
    assert_eq!(size_text(1536), "1.5 KB");
    assert_eq!(size_text(5 * 1024 * 1024 * 1024), "5.0 GB");
}

#[test]
fn only_known_urls_open() {
    assert!(allowed_url("windowsdefender://threatsettings"));
    assert!(allowed_url("ms-settings:storagesense"));
    assert!(allowed_url(&format!(
        "https://www.virustotal.com/gui/file/{}",
        "a".repeat(64)
    )));
    assert!(!allowed_url("ms-msdt:/id PCWDiagnostic"));
    assert!(!allowed_url("https://example.com/"));
    assert!(!allowed_url("file:///C:/Windows/System32/calc.exe"));
    assert!(!allowed_url("ms-settings:"));
    assert!(allowed_url("https://github.com/andresayac/vigil/releases/tag/v9.0.0"));
    assert!(!allowed_url("https://github.com/someone/vigil/releases/tag/v9.0.0"));
    assert!(!allowed_url("https://github.com/andresayac/vigil/releases/tag/v9?x=1"));
    // Only the tag page of a plain version: never a download link of the repository.
    assert!(!allowed_url(
        "https://github.com/andresayac/vigil/releases/download/v9.0.0/Vigil-9.0.0-portable.exe"
    ));
    assert!(!allowed_url("https://github.com/andresayac/vigil/releases/latest"));
}

#[test]
fn requests_parse() {
    let r: Request = serde_json::from_value(json!({"kind": "process", "op": "terminate", "pid": 10, "createdMs": 5}))
        .unwrap_or(Request::Cleanup { keys: vec![] });
    assert!(matches!(
        r,
        Request::Process {
            pid: 10,
            created_ms: 5,
            ..
        }
    ));
    let r: Request = serde_json::from_value(
        json!({"kind": "finding", "itemId": "B1", "index": 2, "op": "file.quarantine", "target": r"C:\x.exe"}),
    )
    .unwrap_or(Request::Cleanup { keys: vec![] });
    assert!(matches!(r, Request::Finding { index: 2, .. }));
    // A finding request names the action the page showed, or it is not understood.
    assert!(serde_json::from_value::<Request>(json!({"kind": "finding", "itemId": "B1", "index": 2})).is_err());
    assert!(serde_json::from_value::<Request>(json!({"kind": "exec", "cmd": "calc"})).is_err());
}

/// A start time of 0 is not a wildcard: the request names no process and is refused, even when
/// a process with that PID runs (it may have taken the PID of the one the page showed).
#[test]
fn a_zero_start_time_names_no_process() {
    let rows = [row(4242, "notes.exe", 1000)];
    let ctx = context(&rows);
    let ask = |created_ms: i64, op: &str| {
        build(
            &Request::Process {
                op: op.into(),
                pid: 4242,
                created_ms,
                priority: None,
                pids: Vec::new(),
                cores: Vec::new(),
            },
            &ctx,
        )
    };
    assert!(ask(1000, "terminate").is_ok());
    for op in ["terminate", "block", "suspend", "location"] {
        assert!(ask(0, op).is_err(), "{op} with a zero start time");
    }
    assert!(ask(999, "terminate").is_err(), "another start time is another process");
}

fn fixture_analysis() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("data")
        .join("fixture-analysis.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap_or_default()).unwrap_or(Value::Null)
}

/// The same index can mean another action once another report is loaded: the op and target the
/// page showed must still match, or nothing runs.
#[test]
fn a_finding_action_must_be_the_one_shown() {
    let analysis = fixture_analysis();
    let started = scan_started(Some(&analysis));
    let (item_id, spec) = items(Some(&analysis))
        .iter()
        .find_map(|item| {
            let specs = planner::plan_actions(item, started);
            let id = item.get("id").and_then(Value::as_str)?.to_string();
            specs.into_iter().next().map(|spec| (id, spec))
        })
        .unwrap_or_default();
    assert!(!item_id.is_empty(), "the fixture offers actions");
    let mut ctx = context(&[]);
    ctx.analysis = Some(&analysis);
    let ask = |op: &str, target: &str| {
        build(
            &Request::Finding {
                item_id: item_id.clone(),
                index: 0,
                op: op.into(),
                target: target.into(),
            },
            &ctx,
        )
    };
    assert!(ask(&spec.op, &spec.target).is_ok());
    assert!(ask("not.this.op", &spec.target).is_err(), "a different op is refused");
    assert!(ask(&spec.op, r"C:\Windows\explorer.exe").is_err());
}

fn row(pid: u32, name: &str, created_ms: i64) -> vigil_sys::process::ProcessRow {
    vigil_sys::process::ProcessRow {
        pid,
        ppid: 0,
        name: name.into(),
        exe: format!(r"C:\Program Files\Contoso\{name}"),
        user: String::new(),
        cmdline: String::new(),
        cpu: 0.0,
        private_bytes: 0,
        working_set: 0,
        threads: 1,
        handles: 1,
        session: 1,
        created_ms,
        io_bps: 0.0,
        status: vigil_sys::process::ProcessStatus::Running,
        window: false,
        description: "Contoso Notes".into(),
    }
}

fn context(processes: &[vigil_sys::process::ProcessRow]) -> Context<'_> {
    Context {
        analysis: None,
        processes,
        cleanup: &[],
        space_files: &[],
        power_plans: &[],
        drive_media: &[],
        services: &[],
        startup: &[],
        tasks: &[],
        firewall: &[],
    }
}

fn spec_of(plan: Result<Plan, String>) -> ActionSpec {
    match plan {
        Ok(Plan::Run { spec, .. }) => spec,
        other => panic!("not a confirmed action: {other:?}"),
    }
}

#[test]
fn group_end_task_names_the_program_and_drops_what_is_gone_or_protected() {
    let processes = [
        row(5001, "notes.exe", 1_000),
        row(5002, "notes.exe", 2_000),
        row(5003, "notes.exe", 3_000),
        row(std::process::id(), "vigil.exe", 500),
    ];
    let ctx = context(&processes);
    let request: Request = serde_json::from_value(json!({
        "kind": "process", "op": "terminate", "pid": 5001, "createdMs": 1000,
        "pids": [
            {"pid": 5001, "createdMs": 1000},
            {"pid": 5002, "createdMs": 2000},
            {"pid": 5003, "createdMs": 9999},
            {"pid": std::process::id(), "createdMs": 500},
        ],
    }))
    .expect("request");
    let spec = spec_of(build(&request, &ctx));
    assert_eq!(spec.op, "process.terminate");
    assert_eq!(spec.target, "Contoso Notes (2 processes)");
    assert_eq!(
        spec.explain,
        "Ends the 2 processes of Contoso Notes. Unsaved work in them is lost."
    );
    assert_eq!(
        spec.params["pids"],
        json!([5001, 5002]),
        "5003 started at another time: its PID was reused"
    );
    assert_eq!(spec.params["instances"][1], json!({"pid": 5002, "create_time": 2.0}));
    assert_eq!(spec.params["tree"], json!(false));
    assert!(
        spec.warning
            .starts_with("Left out because they are protected: vigil.exe"),
        "{}",
        spec.warning
    );
    assert!(spec.destructive && !spec.reversible);

    let only_protected: Request = serde_json::from_value(json!({
        "kind": "process", "op": "terminate", "pid": 1, "createdMs": 0,
        "pids": [{"pid": std::process::id(), "createdMs": 500}],
    }))
    .expect("request");
    assert!(build(&only_protected, &ctx).is_err_and(|e| e.starts_with("Every process here is protected")));
    let too_many = Request::Process {
        op: "terminate".into(),
        pid: 5001,
        created_ms: 1000,
        priority: None,
        pids: vec![
            ProcessRef {
                pid: 5001,
                created_ms: 1000
            };
            MAX_GROUP + 1
        ],
        cores: vec![],
    };
    assert!(build(&too_many, &ctx).is_err());
}

#[test]
fn affinity_requests_are_checked_against_the_processors() {
    let processes = [row(5001, "notes.exe", 1_000)];
    let ctx = context(&processes);
    let total = vigil_sys::cpusets::logical_processors().len() as u32;
    let ask = |cores: Vec<u32>| {
        build(
            &Request::Process {
                op: "affinity".into(),
                pid: 5001,
                created_ms: 1000,
                priority: None,
                pids: vec![],
                cores,
            },
            &ctx,
        )
    };
    assert_eq!(ask(vec![]).err().as_deref(), Some("Choose at least one processor."));
    assert_eq!(ask(vec![total]).err().as_deref(), Some("Unknown processor."));
    let spec = spec_of(ask(vec![0, 0]));
    assert_eq!(spec.op, "process.affinity");
    assert_eq!(spec.params["cores"], json!([0]));
    assert_eq!(spec.params["create_time"], json!(1.0));
    assert!(spec.reversible);
    if total > 1 {
        assert!(spec.explain.starts_with(&format!(
            "Limits the process to 1 of the {total} logical processors (CPU 0)"
        )));
    }
    let all = spec_of(ask((0..total).rev().collect()));
    assert!(all.explain.starts_with("Lets the process use every logical processor"));
    assert_eq!(index_ranges(&[0, 1, 2, 3, 8, 10, 11]), "0-3, 8, 10-11");
}

#[test]
fn run_requests_resolve_one_program_and_show_its_command_line() {
    let request: Request =
        serde_json::from_value(json!({"kind": "run", "path": "notepad", "args": "  C:\\notes.txt  "}))
            .expect("request");
    let spec = spec_of(build(&request, &context(&[])));
    assert_eq!(spec.op, "process.run");
    let path = spec.params["path"].as_str().unwrap_or("").to_string();
    assert!(path.to_lowercase().ends_with(r"\notepad.exe"), "{path}");
    assert_eq!(spec.params["args"], json!(r"C:\notes.txt"));
    assert!(
        spec.explain.contains(&format!("\"{path}\" C:\\notes.txt")),
        "{}",
        spec.explain
    );
    assert!(!spec.reversible);
    for bad in [
        json!({"kind": "run", "path": ""}),
        json!({"kind": "run", "path": r"\\203.0.113.5\share\tool.exe"}),
        json!({"kind": "run", "path": "notepad", "args": "a\nb"}),
        json!({"kind": "run", "path": "readme.txt"}),
    ] {
        let request: Request = serde_json::from_value(bad.clone()).expect("request");
        assert!(build(&request, &context(&[])).is_err(), "{bad}");
    }
}

#[test]
fn unknown_or_stale_requests_are_refused() {
    let ctx = Context {
        analysis: None,
        processes: &[],
        cleanup: &[],
        space_files: &[],
        power_plans: &[],
        drive_media: &[],
        services: &[],
        startup: &[],
        tasks: &[],
        firewall: &[],
    };
    let stale = Request::Process {
        op: "terminate".into(),
        pid: 1234,
        created_ms: 1,
        priority: None,
        pids: vec![],
        cores: vec![],
    };
    assert!(build(&stale, &ctx).is_err());
    let recycle = Request::Recycle {
        paths: vec!["C:\\Users\\jdoe\\big.iso".into()],
    };
    assert!(build(&recycle, &ctx).is_err());
    let tuning = Request::Tuning {
        op: "registry.delete".into(),
        params: json!({}),
    };
    assert!(build(&tuning, &ctx).is_err());
    let console = Request::Shell {
        op: "console".into(),
        path: None,
        url: None,
        name: Some("cmd.exe".into()),
    };
    assert!(build(&console, &ctx).is_err());
}

fn service(name: &str, display: &str, executable: &str, dll: &str) -> vigil_sys::services::Service {
    vigil_sys::services::Service {
        name: name.into(),
        display_name: display.into(),
        description: String::new(),
        state: "running".into(),
        start_type: "auto".into(),
        pid: 4242,
        service_type: if dll.is_empty() { "own".into() } else { "share".into() },
        path: executable.into(),
        executable: executable.into(),
        dll: dll.into(),
        account: "LocalSystem".into(),
        group: String::new(),
    }
}

#[test]
fn service_requests_are_checked_against_the_live_list() {
    let services = [service(
        "UpdaterSvc",
        "Example Updater",
        r"C:\Program Files\Example\updater.exe",
        "",
    )];
    let ctx = Context {
        analysis: None,
        processes: &[],
        cleanup: &[],
        space_files: &[],
        power_plans: &[],
        drive_media: &[],
        services: &services,
        startup: &[],
        tasks: &[],
        firewall: &[],
    };
    let ask = |op: &str, name: &str, start: Option<&str>| {
        build(
            &Request::Service {
                op: op.into(),
                name: name.into(),
                start_type: start.map(str::to_string),
            },
            &ctx,
        )
    };
    let Ok(Plan::Run { spec, .. }) = ask("stop", "updatersvc", None) else {
        panic!("stop is offered")
    };
    assert_eq!(spec.op, "service.stop");
    assert_eq!(spec.params["name"], "UpdaterSvc", "the canonical name is used");
    let Ok(Plan::Run { spec, .. }) = ask("start_type", "UpdaterSvc", Some("disabled")) else {
        panic!("start type is offered")
    };
    assert_eq!(spec.params["start_type"], "disabled");
    assert!(spec.reversible && !spec.warning.is_empty());
    let Ok(Plan::Run { spec, .. }) = ask("restart", "UpdaterSvc", None) else {
        panic!("restart")
    };
    assert!(!spec.reversible);
    assert!(ask("start", "GhostSvc", None).is_err(), "unknown services are refused");
    assert!(
        ask("start_type", "UpdaterSvc", Some("boot")).is_err(),
        "only the four startup types"
    );
    assert!(ask("start_type", "UpdaterSvc", None).is_err());
    assert!(ask("delete", "UpdaterSvc", None).is_err(), "only the page's operations");
    let parsed: Request = serde_json::from_value(
        json!({"kind": "service", "op": "start_type", "name": "UpdaterSvc", "startType": "demand"}),
    )
    .expect("request");
    assert!(matches!(parsed, Request::Service { ref start_type, .. } if start_type.as_deref() == Some("demand")));
}

fn startup_entry(id: &str, kind: &str, scope: &str) -> vigil_sys::startup::StartupEntry {
    let folder = kind == "folder";
    vigil_sys::startup::StartupEntry {
        id: id.into(),
        name: "Updater".into(),
        command: r#""C:\Program Files\Example\updater.exe" --tray"#.into(),
        executable: r"C:\Program Files\Example\updater.exe".into(),
        location: if folder {
            r"C:\Users\jdoe\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup".into()
        } else {
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run".into()
        },
        kind: kind.into(),
        scope: scope.into(),
        enabled: true,
        disabled_at_ms: None,
        can_toggle: kind != "run_once",
        approved_key: String::new(),
        value: if folder { "Updater.lnk".into() } else { "Updater".into() },
        file: if folder {
            r"C:\Users\jdoe\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\Updater.lnk".into()
        } else {
            String::new()
        },
        publisher: "Example Corp".into(),
        description: "Example Updater".into(),
        exists: true,
        host: false,
        own: false,
    }
}

#[test]
fn startup_requests_are_checked_against_the_live_list() {
    let mut missing = startup_entry("reg:machine", "run", "machine");
    missing.exists = false;
    let mut policy = startup_entry("reg:policy", "policy", "user");
    policy.can_toggle = false;
    policy.location = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run".into();
    let entries = [
        startup_entry("reg:user", "run", "user"),
        startup_entry("file:user", "folder", "user"),
        startup_entry("reg:once", "run_once", "user"),
        missing,
        policy,
    ];
    let ctx = Context {
        analysis: None,
        processes: &[],
        cleanup: &[],
        space_files: &[],
        power_plans: &[],
        drive_media: &[],
        services: &[],
        startup: &entries,
        tasks: &[],
        firewall: &[],
    };
    let ask = |op: &str, id: &str| {
        build(
            &Request::Startup {
                op: op.into(),
                id: id.into(),
            },
            &ctx,
        )
    };
    let Ok(Plan::Run { spec, .. }) = ask("disable", "reg:user") else {
        panic!("disable is offered")
    };
    assert_eq!(spec.op, "startup.disable");
    assert_eq!(
        spec.params["key"],
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run"
    );
    assert_eq!(spec.params["value"], "Updater");
    assert!(
        spec.reversible && !spec.admin,
        "the user's own entry needs no administrator"
    );
    assert!(spec.label.contains("Example Updater"));
    let Ok(Plan::Run { spec, .. }) = ask("enable", "file:user") else {
        panic!("enable is offered")
    };
    assert_eq!(spec.op, "startup.enable");
    assert!(spec.params["file"].as_str().is_some_and(|f| f.ends_with("Updater.lnk")));
    assert!(spec.params.get("key").is_none());
    let Ok(Plan::Run { spec, .. }) = ask("enable", "reg:machine") else {
        panic!("machine entry")
    };
    assert!(spec.admin, "an entry for every user needs administrator rights");
    assert!(!spec.warning.is_empty(), "a missing program is pointed out");
    assert!(ask("disable", "reg:once").is_err(), "RunOnce has no switch");
    assert!(ask("disable", "reg:ghost").is_err(), "unknown ids are refused");
    assert!(ask("delete", "reg:user").is_err(), "only enable and disable");
    // A Run key set by policy has no switch; its value can be deleted (and put back).
    let refused = ask("disable", "reg:policy").err().unwrap_or_default();
    assert!(refused.contains("policy"), "{refused}");
    let Ok(Plan::Run { spec, .. }) = ask("delete", "reg:policy") else {
        panic!("delete is offered for policy entries")
    };
    assert_eq!(spec.op, "registry.delete");
    assert_eq!(
        spec.params["key"],
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run"
    );
    assert!(spec.destructive && spec.reversible && spec.admin);
    let parsed: Request =
        serde_json::from_value(json!({"kind": "startup", "op": "enable", "id": "reg:user"})).expect("request");
    assert!(matches!(parsed, Request::Startup { ref op, .. } if op == "enable"));
}

fn task(path: &str, enabled: bool) -> vigil_sys::tasks::ScheduledTask {
    let (folder, name) = path.rsplit_once('\\').expect("a library path");
    vigil_sys::tasks::ScheduledTask {
        path: path.into(),
        name: name.into(),
        folder: if folder.is_empty() { "\\".into() } else { folder.into() },
        enabled,
        state: if enabled { "ready" } else { "disabled" }.into(),
        account: r"DESKTOP-ABC123\jdoe".into(),
        account_kind: "user".into(),
        program: r"C:\Program Files\Vendor\updater.exe".into(),
        program_exists: true,
        microsoft: path.to_lowercase().starts_with("\\microsoft\\"),
        ..Default::default()
    }
}

#[test]
fn task_requests_are_checked_against_the_live_list() {
    let mut risky = task(r"\Vendor\Helper", false);
    risky.elevated = true;
    risky.user_writable = true;
    let mut password = task(r"\Vendor\Nightly Backup", true);
    password.logon_type = "password".into();
    let tasks = [
        task(r"\Vendor\Updater Task", true),
        task(r"\Root task", false),
        task(r"\Microsoft\Windows\Defrag\ScheduledDefrag", true),
        risky,
        password,
    ];
    let ctx = Context {
        analysis: None,
        processes: &[],
        cleanup: &[],
        space_files: &[],
        power_plans: &[],
        drive_media: &[],
        services: &[],
        startup: &[],
        tasks: &tasks,
        firewall: &[],
    };
    let ask = |op: &str, path: &str| {
        build(
            &Request::Task {
                op: op.into(),
                path: path.into(),
            },
            &ctx,
        )
    };
    let disable = spec_of(ask("disable", r"\vendor\updater task"));
    assert_eq!(disable.op, "task.disable");
    assert_eq!(disable.params, json!({"path": r"\Vendor", "name": "Updater Task"}));
    assert!(disable.reversible && disable.admin && !disable.destructive);
    let run = spec_of(ask("run", r"\Vendor\Updater Task"));
    assert_eq!(run.op, "task.run");
    assert!(!run.reversible, "running a task cannot be undone");
    assert!(run.explain.contains(r"DESKTOP-ABC123\jdoe"), "{}", run.explain);
    let delete = spec_of(ask("delete", r"\Vendor\Updater Task"));
    assert!(delete.destructive && delete.reversible);
    assert!(delete.explain.contains("XML"), "{}", delete.explain);
    let stored = spec_of(ask("delete", r"\Vendor\Nightly Backup"));
    assert!(
        stored.destructive && !stored.reversible,
        "a stored password cannot be recreated"
    );
    assert!(stored.explain.contains("password"), "{}", stored.explain);
    let enable = spec_of(ask("enable", r"\Root task"));
    assert_eq!(enable.params, json!({"path": "\\", "name": "Root task"}));
    assert!(enable.warning.is_empty());
    assert!(
        !spec_of(ask("enable", r"\Vendor\Helper")).warning.is_empty(),
        "full rights from a writable folder"
    );
    assert!(ask("enable", r"\Vendor\Updater Task").is_err(), "already enabled");
    assert!(ask("disable", r"\Root task").is_err(), "already disabled");
    assert!(ask("run", r"\Root task").is_err(), "a disabled task is not run");
    for op in ["disable", "run", "delete"] {
        assert!(
            ask(op, r"\Microsoft\Windows\Defrag\ScheduledDefrag").is_err(),
            "Windows tasks stay as they are"
        );
    }
    assert!(ask("disable", r"\Vendor\Ghost").is_err(), "unknown tasks are refused");
    assert!(
        ask("export", r"\Vendor\Updater Task").is_err(),
        "unknown operations are refused"
    );
    let parsed: Request =
        serde_json::from_value(json!({"kind": "task", "op": "run", "path": r"\Vendor\Updater Task"})).expect("request");
    assert!(matches!(parsed, Request::Task { ref op, .. } if op == "run"));
}

#[test]
fn windows_components_and_essential_services_are_locked() {
    let windir = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let hosted = service(
        "Dnscache",
        "DNS Client",
        &format!(r"{windir}\system32\svchost.exe"),
        &format!(r"{windir}\System32\dnsrslvr.dll"),
    );
    assert!(protected_service(&hosted));
    let foreign_dll = service(
        "OddSvc",
        "Odd",
        &format!(r"{windir}\system32\svchost.exe"),
        r"C:\ProgramData\odd\odd.dll",
    );
    assert!(
        !protected_service(&foreign_dll),
        "a third-party DLL in svchost is not a Windows component"
    );
    assert!(protected_service(&service(
        "WinDefend",
        "Microsoft Defender",
        r"C:\ProgramData\x\MsMpEng.exe",
        ""
    )));
    assert!(!protected_service(&service(
        "UpdaterSvc",
        "Example Updater",
        r"C:\Program Files\Example\updater.exe",
        ""
    )));
}

#[test]
fn autostart_request_is_rebuilt_by_rust() {
    let ctx = context(&[]);
    let ask = |params: Value| {
        build(
            &Request::Tuning {
                op: "vigil.autostart".into(),
                params,
            },
            &ctx,
        )
    };
    let on = spec_of(ask(json!({"on": true, "command": "calc.exe"})));
    assert_eq!(on.params, json!({"on": true}), "the page cannot choose the command");
    assert!(!on.admin && on.reversible && !on.destructive);
    assert!(on.target.ends_with(r"CurrentVersion\Run\Vigil"));
    assert!(on.explain.contains("--tray --no-elevate"));
    assert_eq!(spec_of(ask(json!({"on": false}))).params, json!({"on": false}));
    assert!(ask(json!({})).is_err());
}
