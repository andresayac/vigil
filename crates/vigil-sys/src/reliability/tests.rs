use std::time::Duration;

use super::codes::*;
use super::logs::*;
use super::parse::*;
use super::summary::*;
use super::*;

const NS: &str = "xmlns='http://schemas.microsoft.com/win/2004/08/events/event'";

/// A rendered event with the given System fields and EventData.
fn xml(provider: &str, id: u32, level: u8, time: &str, record: u64, channel: &str, data: &str) -> String {
    format!(
        "<Event {NS}><System><Provider Name='{provider}' Guid='{{00000000-0000-0000-0000-000000000000}}'/>\
         <EventID Qualifiers='16384'>{id}</EventID><Version>0</Version><Level>{level}</Level><Task>0</Task>\
         <TimeCreated SystemTime='{time}'/><EventRecordID>{record}</EventRecordID><Correlation/>\
         <Execution ProcessID='4' ThreadID='8'/><Channel>{channel}</Channel><Computer>PC-VICTIM</Computer>\
         <Security/></System><EventData>{data}</EventData></Event>"
    )
}

fn named(pairs: &[(&str, &str)]) -> String {
    pairs
        .iter()
        .map(|(n, v)| format!("<Data Name='{n}'>{v}</Data>"))
        .collect()
}

fn unnamed(values: &[&str]) -> String {
    values.iter().map(|v| format!("<Data>{v}</Data>")).collect()
}

fn bugcheck(time: &str, record: u64, code: &str) -> String {
    xml(
        "Microsoft-Windows-WER-SystemErrorReporting",
        1001,
        2,
        time,
        record,
        "System",
        &named(&[
            (
                "param1",
                &format!("{code} (0x0000000000000003, 0xffffc40c3d5a4060, 0x0, 0x0)"),
            ),
            ("param2", r"C:\Windows\Minidump\010126-12345-01.dmp"),
            ("param3", "00000000-0000-0000-0000-000000000000"),
        ]),
    )
}

fn kernel_power(time: &str, record: u64, code: u32, button: &str) -> String {
    xml(
        "Microsoft-Windows-Kernel-Power",
        41,
        1,
        time,
        record,
        "System",
        &named(&[
            ("BugcheckCode", &code.to_string()),
            ("BugcheckParameter1", "0x3"),
            ("BugcheckParameter2", "0x0"),
            ("BugcheckParameter3", "0x0"),
            ("BugcheckParameter4", "0x0"),
            ("SleepInProgress", "0"),
            ("PowerButtonTimestamp", button),
            ("LongPowerButtonPressDetected", "false"),
        ]),
    )
}

fn app_crash(time: &str, record: u64, app: &str, module: &str, code: &str) -> String {
    xml(
        "Application Error",
        1000,
        2,
        time,
        record,
        "Application",
        &named(&[
            ("AppName", app),
            ("AppVersion", "1.2.3.4"),
            ("AppTimeStamp", "6b0208b7"),
            ("ModuleName", module),
            ("ModuleVersion", "10.0.1.0"),
            ("ModuleTimeStamp", "00000000"),
            ("ExceptionCode", code),
            ("FaultingOffset", "000000000000c628"),
            ("ProcessId", "0x1a2b"),
            ("ProcessCreationTime", "0x1dd79fcf9109503"),
            ("AppPath", &format!(r"C:\Program Files\Contoso\{app}")),
            ("ModulePath", &format!(r"C:\Program Files\Contoso\{module}")),
            ("IntegratorReportId", "00000000-0000-0000-0000-000000000000"),
            ("PackageFullName", ""),
            ("PackageRelativeAppId", ""),
        ]),
    )
}

fn parse(xml: &str) -> ReliabilityEvent {
    event_from_xml(xml, "").expect("an event of a kind read here")
}

#[test]
fn times_parse_as_utc() {
    assert_eq!(iso_utc_ms("1970-01-01T00:00:00Z"), Some(0));
    assert_eq!(iso_utc_ms("2026-03-01T10:11:12.1234567Z"), Some(1_772_359_872_123));
    assert_eq!(iso_utc_ms("2024-02-29T23:59:59.9Z"), Some(1_709_251_199_900));
    assert_eq!(iso_utc_ms("2026-13-01T00:00:00Z"), None);
    assert_eq!(iso_utc_ms("yesterday"), None);
}

#[test]
fn stop_codes_have_names_and_families() {
    assert_eq!(stop_code(0x7E), ("SYSTEM_THREAD_EXCEPTION_NOT_HANDLED", "driver"));
    assert_eq!(
        stop_code(0x1000_007E),
        ("SYSTEM_THREAD_EXCEPTION_NOT_HANDLED", "driver")
    );
    assert_eq!(stop_code(0x116), ("VIDEO_TDR_FAILURE", "graphics"));
    assert_eq!(stop_code(0x124), ("WHEA_UNCORRECTABLE_ERROR", "hardware"));
    assert_eq!(stop_code(0x1A), ("MEMORY_MANAGEMENT", "memory"));
    assert_eq!(stop_code(0xDEAD_DEAD), ("MANUALLY_INITIATED_CRASH1", "manual"));
    assert_eq!(stop_code(0x1234), ("", ""));
    assert_eq!(exception_name(0xC000_0005), "ACCESS_VIOLATION");
    assert_eq!(exception_name(0x1234), "");
    assert_eq!(parse_code("159", true), Some(0x9F));
    assert_eq!(parse_code("0x0000009f", false), Some(0x9F));
    assert_eq!(parse_code("c0000005", false), Some(0xC000_0005));
    assert!(is_gpu_module("nvlddmkm.sys") && is_gpu_module("AMDKMDAG.SYS") && !is_gpu_module("ntdll.dll"));
}

#[test]
fn blue_screens_are_read_from_bugcheck_and_kernel_power() {
    let event = parse(&bugcheck("2026-01-01T10:00:00.0000000Z", 10, "0x0000007e"));
    assert_eq!(
        (event.category, event.kind, event.severity),
        ("bluescreen", "bugcheck", "critical")
    );
    assert_eq!(event.code, "0x0000007E");
    assert_eq!(event.code_name, "SYSTEM_THREAD_EXCEPTION_NOT_HANDLED");
    assert_eq!(event.subject, event.code_name);
    assert!(event.parameters.starts_with("0x0000000000000003, "));
    assert!(event.path.ends_with(".dmp"));
    assert_eq!(event.id, "System:10");

    let crash = parse(&kernel_power("2026-01-01T09:58:00Z", 9, 0x116, "0"));
    assert_eq!((crash.category, crash.kind), ("bluescreen", "kernel_power"));
    assert_eq!(crash.code_name, "VIDEO_TDR_FAILURE");
    assert_eq!(crash.parameters, "0x3, 0x0, 0x0, 0x0");

    let cut = parse(&kernel_power("2026-01-02T08:00:00Z", 20, 0, "0"));
    assert_eq!(
        (cut.category, cut.kind, cut.severity),
        ("shutdown", "power_loss", "error")
    );
    let held = parse(&kernel_power("2026-01-02T09:00:00Z", 21, 0, "133000000000000000"));
    assert_eq!(held.kind, "power_button");
}

#[test]
fn programs_services_disks_updates_and_installs() {
    let crash = parse(&app_crash(
        "2026-01-03T12:00:00Z",
        5,
        "notes.exe",
        "contoso.dll",
        "c0000005",
    ));
    assert_eq!((crash.category, crash.subject.as_str()), ("app_crash", "notes.exe"));
    assert_eq!(
        (crash.module.as_str(), crash.code.as_str()),
        ("contoso.dll", "0xC0000005")
    );
    assert_eq!(crash.code_name, "ACCESS_VIOLATION");
    assert_eq!(crash.path, r"C:\Program Files\Contoso\notes.exe");

    // Older Windows writes the same fields without names, by position.
    let old = xml(
        "Application Error",
        1000,
        2,
        "2026-01-03T12:00:00Z",
        6,
        "Application",
        &unnamed(&["notes.exe", "1.0", "0", "contoso.dll", "2.0", "0", "c0000409", "00ff"]),
    );
    let old = parse(&old);
    assert_eq!(
        (old.module.as_str(), old.code_name.as_str()),
        ("contoso.dll", "STACK_BUFFER_OVERRUN")
    );

    let hang = xml(
        "Application Hang",
        1002,
        2,
        "2026-01-03T13:00:00Z",
        7,
        "Application",
        &named(&[
            ("AppName", "notes.exe"),
            ("AppVersion", "1.0"),
            ("ExeFileName", r"C:\Program Files\Contoso\notes.exe"),
            ("HangType", "Quiesce"),
        ]),
    );
    let hang = parse(&hang);
    assert_eq!((hang.category, hang.parameters.as_str()), ("app_hang", "Quiesce"));

    let service = xml(
        "Service Control Manager",
        7031,
        2,
        "2026-01-03T14:00:00Z",
        30,
        "System",
        &named(&[
            ("param1", "Contoso Updater"),
            ("param2", "2"),
            ("param3", "60000"),
            ("param4", "1"),
            ("param5", "Restart the service"),
        ]),
    );
    let service = parse(&service);
    assert_eq!(
        (service.kind, service.subject.as_str(), service.count),
        ("crashed", "Contoso Updater", 2)
    );
    let failed = parse(&xml(
        "Service Control Manager",
        7023,
        2,
        "2026-01-03T14:00:00Z",
        31,
        "System",
        &named(&[("param1", "Contoso Sync"), ("param2", "%%1053")]),
    ));
    assert_eq!((failed.kind, failed.code.as_str()), ("stopped_with_error", "1053"));
    let timeout = parse(&xml(
        "Service Control Manager",
        7009,
        2,
        "2026-01-03T14:00:00Z",
        32,
        "System",
        &named(&[("param1", "30000"), ("param2", "Contoso Sync")]),
    ));
    assert_eq!(
        (timeout.kind, timeout.subject.as_str()),
        ("start_timeout", "Contoso Sync")
    );

    let disk = parse(&xml(
        "disk",
        153,
        3,
        "2026-01-04T00:00:00Z",
        40,
        "System",
        &unnamed(&[r"\Device\Harddisk2\DR3", "0x0", "2", r"\Device\0000054c"]),
    ));
    assert_eq!(
        (disk.category, disk.kind, disk.severity),
        ("disk", "retried", "warning")
    );
    assert_eq!(disk.subject, r"\Device\Harddisk2\DR3");

    // A healthy volume (information) is not a problem.
    let healthy = xml(
        "Microsoft-Windows-Ntfs",
        98,
        4,
        "2026-01-04T00:00:00Z",
        41,
        "System",
        &named(&[
            ("DriveName", "C:"),
            ("DeviceName", r"\Device\HarddiskVolume3"),
            ("CorruptionActionState", "0"),
        ]),
    );
    assert!(event_from_xml(&healthy, "").is_none());
    let damaged = parse(&healthy.replace("<Level>4</Level>", "<Level>3</Level>"));
    assert_eq!((damaged.kind, damaged.subject.as_str()), ("needs_repair", "C:"));

    let update = parse(&xml(
        "Microsoft-Windows-WindowsUpdateClient",
        20,
        2,
        "2026-01-05T00:00:00Z",
        50,
        "System",
        &named(&[
            ("errorCode", "0x80073d02"),
            ("updateTitle", "Contoso Notes 1.2"),
            ("updateGuid", "{0}"),
        ]),
    ));
    assert_eq!((update.category, update.code.as_str()), ("update", "0x80073D02"));
    assert_eq!(update.subject, "Contoso Notes 1.2");
    assert_eq!(update.severity, "info", "an app that was open: Windows retries");
    let store = |record: u64, title: &str, code: &str| {
        parse(&xml(
            "Microsoft-Windows-WindowsUpdateClient",
            20,
            2,
            "2026-01-05T00:00:00Z",
            record,
            "System",
            &named(&[("errorCode", code), ("updateTitle", title), ("updateGuid", "{0}")]),
        ))
    };
    let codex = store(51, "9PLM9XGG6VKS-OpenAI.Codex", "0x80073d02");
    assert_eq!((codex.subject.as_str(), codex.severity), ("OpenAI.Codex", "info"));
    let driver = store(52, "Contoso driver 1.2", "0x80073701");
    assert_eq!(driver.severity, "warning");
    let retried = [
        codex.clone(),
        codex.clone(),
        codex,
        driver.clone(),
        driver.clone(),
        driver,
    ];
    let found = hints(&retried, &[]);
    let codes: Vec<&str> = found.iter().map(|h| h.code).collect();
    assert_eq!(codes, ["update_repeat", "store_retry"], "{found:?}");
    assert_eq!(found[0].subject, "Contoso driver 1.2");
    assert_eq!((found[1].subject.as_str(), found[1].count), ("OpenAI.Codex", 3));

    let installed = parse(&xml(
        "MsiInstaller",
        1033,
        4,
        "2026-01-06T00:00:00Z",
        60,
        "Application",
        &unnamed(&["Contoso Notes", "1.2.0", "1033", "0", "Contoso Ltd.", "(NULL)"]),
    ));
    assert_eq!((installed.kind, installed.severity), ("installed", "info"));
    assert_eq!(
        (installed.subject.as_str(), installed.publisher.as_str()),
        ("Contoso Notes", "Contoso Ltd.")
    );
    let failed_remove = parse(&xml(
        "MsiInstaller",
        1034,
        4,
        "2026-01-06T00:00:00Z",
        61,
        "Application",
        &unnamed(&["Contoso Notes", "1.2.0", "1033", "1603", "Contoso Ltd.", "(NULL)"]),
    ));
    assert_eq!(
        (failed_remove.kind, failed_remove.code.as_str()),
        ("remove_failed", "1603")
    );
    let done = parse(&xml(
        "MsiInstaller",
        11707,
        4,
        "2026-01-06T00:00:00Z",
        62,
        "Application",
        &unnamed(&[
            "Product: Contoso Notes -- Installation completed successfully.",
            "(NULL)",
        ]),
    ));
    assert_eq!((done.kind, done.subject.as_str()), ("installed", "Contoso Notes"));

    // Anything else is not read.
    assert!(event_from_xml(&xml("Contoso", 1, 2, "2026-01-01T00:00:00Z", 1, "Application", ""), "").is_none());
    assert!(event_from_xml("<Event><System></System></Event>", "").is_none());
    assert!(event_from_xml("", "").is_none());
}

#[test]
fn boots_and_messages() {
    let boot = xml(
        "Microsoft-Windows-Diagnostics-Performance",
        100,
        2,
        "2026-01-07T07:00:00Z",
        70,
        "Microsoft-Windows-Diagnostics-Performance/Operational",
        &named(&[
            ("BootTime", "31500"),
            ("MainPathBootTime", "12000"),
            ("BootPostBootTime", "19500"),
        ]),
    );
    let boot = boot_from_xml(&boot).expect("a boot");
    assert_eq!(
        (boot.boot_ms, boot.main_path_ms, boot.post_boot_ms),
        (31_500, 12_000, 19_500)
    );
    assert_eq!(
        clean_message("The previous system shutdown at \u{200E}10:05 was unexpected.\r\n\r\n\r\n\r\nDone.  "),
        "The previous system shutdown at 10:05 was unexpected.\n\nDone."
    );
    assert_eq!(clean_message(&"x".repeat(3000)).chars().count(), MAX_MESSAGE + 1);
}

#[test]
fn incidents_are_counted_once_and_programs_grouped() {
    let events: Vec<ReliabilityEvent> = [
        bugcheck("2026-01-01T10:02:00Z", 11, "0x0000007e"),
        kernel_power("2026-01-01T10:00:30Z", 10, 0x7E, "0"),
        xml(
            "EventLog",
            6008,
            2,
            "2026-01-01T10:00:20Z",
            9,
            "System",
            &unnamed(&["10:00", "01/01/2026"]),
        ),
        kernel_power("2026-01-05T08:00:00Z", 30, 0, "0"),
        xml(
            "EventLog",
            6008,
            2,
            "2026-01-05T08:00:05Z",
            31,
            "System",
            &unnamed(&["07:59", "05/01/2026"]),
        ),
        xml(
            "EventLog",
            6008,
            2,
            "2026-01-08T08:00:05Z",
            40,
            "System",
            &unnamed(&["07:59", "08/01/2026"]),
        ),
        app_crash("2026-01-02T10:00:00Z", 1, "notes.exe", "contoso.dll", "c0000005"),
        app_crash("2026-01-03T10:00:00Z", 2, "Notes.exe", "contoso.dll", "c0000005"),
        app_crash("2026-01-04T10:00:00Z", 3, "notes.exe", "ntdll.dll", "c0000374"),
        app_crash("2026-01-04T11:00:00Z", 4, "paint.exe", "contoso.dll", "c0000005"),
    ]
    .iter()
    .map(|x| parse(x))
    .collect();
    let since = iso_utc_ms("2025-12-31T00:00:00Z").unwrap_or(0);
    let summary = summarize(events, 30, since, since + 30 * DAY_MS);
    // The blue screen once (BugCheck kept), the power loss once (Kernel-Power kept), and the
    // lone 6008 on its own.
    assert_eq!(summary.counts["bluescreen"], 1);
    assert_eq!(
        summary
            .events
            .iter()
            .find(|e| e.category == "bluescreen")
            .map(|e| e.kind),
        Some("bugcheck")
    );
    assert_eq!(summary.counts["shutdown"], 2);
    assert_eq!(summary.counts["app_crash"], 4);
    assert_eq!(summary.counts.len(), CATEGORIES.len());
    assert!(summary.events.windows(2).all(|w| w[0].time_ms >= w[1].time_ms));

    let notes = &summary.crashing_apps[0];
    assert_eq!((notes.key.as_str(), notes.count), ("notes.exe", 3));
    assert_eq!((notes.top_module.as_str(), notes.top_module_count), ("contoso.dll", 2));
    assert_eq!(notes.name, "notes.exe", "the newest spelling names the group");
    assert_eq!(notes.events.first().map(String::as_str), Some("Application:3"));
    assert!(notes.last_ms > notes.first_ms);

    let codes: Vec<&str> = summary.hints.iter().map(|h| h.code).collect();
    assert!(codes.contains(&"shared_module"), "{codes:?}");
    assert!(codes.contains(&"app_repeat"), "{codes:?}");
    assert!(codes.contains(&"power_loss"), "{codes:?}");
    let shared = summary.hints.iter().find(|h| h.code == "shared_module");
    assert_eq!(
        shared.map(|h| (h.subject.as_str(), h.detail.as_str())),
        Some(("contoso.dll", "2"))
    );

    // Events before the window are left out.
    let late = summarize(
        summary.events.clone(),
        1,
        iso_utc_ms("2026-01-08T00:00:00Z").unwrap_or(0),
        0,
    );
    assert_eq!(late.events.len(), 1);
}

#[test]
fn hints_point_to_hardware_graphics_memory_and_disks() {
    let whea = |record: u64, level: u8| {
        xml(
            "Microsoft-Windows-WHEA-Logger",
            17,
            level,
            "2026-01-02T00:00:00Z",
            record,
            "System",
            &named(&[("ErrorSource", "4")]),
        )
    };
    let events: Vec<ReliabilityEvent> = [
        whea(1, 3),
        whea(2, 3),
        app_crash("2026-01-03T00:00:00Z", 3, "game.exe", "nvwgf2umx.dll", "c0000005"),
        bugcheck("2026-01-04T00:00:00Z", 4, "0x0000001a"),
        xml(
            "disk",
            7,
            2,
            "2026-01-05T00:00:00Z",
            5,
            "System",
            &unnamed(&[r"\Device\Harddisk1\DR1"]),
        ),
        bugcheck("2026-01-06T00:00:00Z", 6, "0x000000d1"),
        bugcheck("2026-01-07T00:00:00Z", 7, "0x000000d1"),
        bugcheck("2026-01-08T00:00:00Z", 8, "0x000000e2"),
    ]
    .iter()
    .map(|x| parse(x))
    .collect();
    let summary = summarize(events, 30, 0, 0);
    let find = |code: &str| summary.hints.iter().find(|h| h.code == code).cloned();
    // Two corrected errors are not enough to point at the hardware; a third would be.
    assert!(find("hardware_errors").is_none());
    let graphics = find("graphics_driver").expect("graphics");
    assert_eq!((graphics.subject.as_str(), graphics.count), ("nvwgf2umx.dll", 1));
    assert_eq!(
        find("memory_stop_codes").map(|h| h.subject),
        Some("MEMORY_MANAGEMENT".into())
    );
    assert_eq!(
        find("disk_errors").map(|h| h.subject),
        Some(r"\Device\Harddisk1\DR1".into())
    );
    let repeated = find("repeated_stop_code").expect("repeated");
    assert_eq!(
        (repeated.subject.as_str(), repeated.count, repeated.detail.as_str()),
        ("DRIVER_IRQL_NOT_LESS_OR_EQUAL", 2, "0x000000D1")
    );
    assert_eq!(find("manual_crash").map(|h| h.severity), Some("info"));

    let fatal = summarize(vec![parse(&whea(9, 2))], 30, 0, 0);
    assert_eq!(
        fatal.hints.first().map(|h| (h.code, h.severity)),
        Some(("hardware_errors", "warn"))
    );
    let quiet = summarize(Vec::new(), 30, 0, 0);
    assert!(quiet.hints.is_empty() && quiet.crashing_apps.is_empty());
}

/// Reads the live logs (read-only) and prints counts only. Run by hand:
/// `cargo test -p vigil-sys reliability::tests::live -- --ignored --nocapture`
#[test]
#[ignore = "reads this computer's event logs"]
fn live() {
    let started = std::time::Instant::now();
    let result = read(30, Duration::from_secs(60)).expect("the event logs answer");
    let counts: Vec<String> = result.counts.iter().map(|(k, v)| format!("{k}={v}")).collect();
    println!(
        "{} events in {:?}: {}; {} crashing apps, {} hanging apps, {} boots, {} hints {:?}; unread {:?}; truncated {}",
        result.events.len(),
        started.elapsed(),
        counts.join(" "),
        result.crashing_apps.len(),
        result.hanging_apps.len(),
        result.boots.len(),
        result.hints.len(),
        result.hints.iter().map(|h| h.code).collect::<Vec<_>>(),
        result.unread_logs.len(),
        result.truncated
    );
    let with_message = result.events.iter().filter(|e| !e.message.is_empty()).count();
    println!("{with_message} events with a message");
}
