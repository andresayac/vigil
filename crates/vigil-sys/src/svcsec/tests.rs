use std::collections::{HashMap, HashSet};

use super::descriptors::*;
use super::hidden::*;
use super::keys::*;
use super::rights::*;
use super::weak::*;

fn dacl(sddl: &str) -> Dacl {
    parse_sddl(sddl).expect("valid SDDL")
}

#[test]
fn sddl_entries_are_read() {
    let d = dacl("D:(A;;GA;;;SY)(D;;WD;;;WD)(A;OICIIO;GW;;;AU)");
    let Dacl::Aces(aces) = d else { panic!("aces expected") };
    assert_eq!(aces.len(), 3);
    assert!(aces[0].allow && aces[0].sid == "S-1-5-18" && aces[0].mask == GENERIC_ALL);
    assert!(!aces[1].allow && aces[1].sid == "S-1-1-0" && aces[1].mask == WRITE_DAC);
    assert!(aces[2].inherit_only && aces[2].sid == "S-1-5-11");
    assert_eq!(dacl("D:NO_ACCESS_CONTROL"), Dacl::Null);
}

#[test]
fn standard_users_rights_are_evaluated_in_order() {
    // Program Files style: users read and execute only; inherit-only write does not apply.
    let protected = dacl("D:(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)(A;OICIIO;GW;;;AU)");
    assert_eq!(risky_rights(&protected, Object::Folder), 0);
    assert_eq!(risky_rights(&protected, Object::File), 0);
    // A folder created at the root of the drive: Authenticated Users may modify it.
    let modify = dacl("D:(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1301bf;;;AU)");
    assert_ne!(risky_rights(&modify, Object::Folder) & FILE_WRITE_DATA, 0);
    assert_eq!(
        right_names(risky_rights(&modify, Object::File), Object::File),
        vec!["write", "append"]
    );
    // An explicit deny before the allow wins.
    let denied = dacl("D:(D;;0x2;;;WD)(A;;FA;;;WD)");
    assert_eq!(risky_rights(&denied, Object::Folder) & FILE_WRITE_DATA, 0);
    assert_ne!(risky_rights(&denied, Object::Folder) & FILE_DELETE_CHILD, 0);
    // An allow before the deny wins (non-canonical order, evaluated as Windows does).
    let late_deny = dacl("D:(A;;FA;;;WD)(D;;0x2;;;WD)");
    assert_ne!(risky_rights(&late_deny, Object::Folder) & FILE_WRITE_DATA, 0);
    // No DACL: everyone has every right.
    assert_eq!(risky_rights(&Dacl::Null, Object::Key), Object::Key.risky());
    // Rights for Administrators only never count.
    assert_eq!(risky_rights(&dacl("D:(A;;GA;;;BA)"), Object::Key), 0);
}

#[test]
fn service_object_rights_and_hiding() {
    // Windows' default for a service: interactive users query and start, nothing more.
    let default = dacl("D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)");
    assert_eq!(risky_rights(&default, Object::Service), 0);
    assert!(!denies_query(&default));
    // Users may change the configuration (DC = SERVICE_CHANGE_CONFIG).
    let weak = dacl("D:(A;;CCDCLCSWRPWPDTLOCRRC;;;BU)");
    assert_eq!(
        right_names(risky_rights(&weak, Object::Service), Object::Service),
        vec!["change_config"]
    );
    // Generic write maps to SERVICE_CHANGE_CONFIG.
    let generic = dacl("D:(A;;GW;;;AU)");
    assert_ne!(risky_rights(&generic, Object::Service) & SERVICE_CHANGE_CONFIG, 0);
    // The hiding technique: deny query and read to everyone, administrators and SYSTEM.
    let hidden = dacl("D:(D;;DCLCWPDTSD;;;IU)(D;;DCLCWPDTSD;;;SU)(D;;DCLCWPDTSD;;;BA)(A;;CCLCSWLOCRRC;;;IU)");
    assert!(denies_query(&hidden));
}

#[test]
fn registry_key_rights() {
    let weak = dacl("D:(A;;KA;;;SY)(A;;0x20006;;;BU)");
    assert_eq!(
        right_names(risky_rights(&weak, Object::Key), Object::Key),
        vec!["set_value", "create_subkey"]
    );
    let read_only = dacl("D:(A;;KA;;;SY)(A;;KR;;;BU)");
    assert_eq!(risky_rights(&read_only, Object::Key), 0);
}

#[test]
fn unquoted_candidates_follow_windows_search() {
    assert_eq!(
        unquoted_candidates(r"C:\Program Files\Contoso Sync\Sync Agent\agent.exe -service"),
        vec![
            r"C:\Program.exe".to_string(),
            r"C:\Program Files\Contoso.exe".to_string(),
            r"C:\Program Files\Contoso Sync\Sync.exe".to_string(),
        ]
    );
    // Quoted, no space before the program, or relative: nothing to hijack.
    assert!(unquoted_candidates(r#""C:\Program Files\Contoso\agent.exe" -k"#).is_empty());
    assert!(unquoted_candidates(r"C:\Windows\System32\svchost.exe -k netsvcs").is_empty());
    assert!(unquoted_candidates(r"system32\drivers\x.sys").is_empty());
    // A path without .exe: every space counts.
    assert_eq!(
        unquoted_candidates(r"C:\Tools\My Svc\run"),
        vec![r"C:\Tools\My.exe".to_string()]
    );
    assert_eq!(parent(r"C:\Program.exe"), Some(r"C:\"));
    assert_eq!(parent(r"C:\Program Files\Contoso.exe"), Some(r"C:\Program Files"));
}

fn key(name: &str, kind: u32, image: &str, account: &str) -> ServiceKey {
    ServiceKey {
        name: name.into(),
        kind,
        start: 2,
        image: image.into(),
        account: account.into(),
        ..ServiceKey::default()
    }
}

#[test]
fn hidden_services_are_classified() {
    let keys = vec![
        key("Spooler", 0x10, r"%SystemRoot%\System32\spoolsv.exe", "LocalSystem"),
        key(
            "FabrikamHidden",
            0x10,
            r"C:\ProgramData\Fabrikam\svc.exe",
            "LocalSystem",
        ),
        key("ContosoNew", 0x10, r"C:\Contoso\agent.exe", "LocalSystem"),
        ServiceKey {
            pending_delete: true,
            ..key("OldUpdater", 0x10, r"C:\Old\upd.exe", "LocalSystem")
        },
    ];
    let listed: HashSet<String> = ["spooler".to_string()].into();
    let hidden = compare_services(&keys, &listed, |name| match name {
        "FabrikamHidden" => Presence::Denied,
        "ContosoNew" => Presence::Unknown,
        _ => Presence::Error,
    });
    let found: Vec<(&str, &str)> = hidden.iter().map(|h| (h.name.as_str(), h.reason)).collect();
    assert_eq!(
        found,
        vec![("FabrikamHidden", "denied"), ("ContosoNew", "unregistered")]
    );
}

#[test]
fn privileged_accounts() {
    assert!(key("a", 0x10, "x", "").privileged());
    assert!(key("a", 0x10, "x", "NT AUTHORITY\\NetworkService").privileged());
    assert!(key("a", 0x1, "x", "").privileged());
    assert!(!key("a", 0x10, "x", r".\jdoe").privileged());
    assert!(!key("a", 0x10, "x", r"NT SERVICE\Contoso").privileged());
}

#[test]
fn hidden_tasks_are_found_three_ways() {
    let tree = vec![
        TreeEntry {
            path: r"\Microsoft\Windows\Defrag\ScheduledDefrag".into(),
            id: "{1}".into(),
            has_sd: true,
            index: Some(3),
        },
        TreeEntry {
            path: r"\ContosoUpdate".into(),
            id: "{2}".into(),
            has_sd: false,
            index: Some(0),
        },
    ];
    let files = vec![
        r"\Microsoft\Windows\Defrag\ScheduledDefrag".to_string(),
        r"\ContosoUpdate".to_string(),
        r"\Leftover".to_string(),
    ];
    let listed: HashSet<String> = [r"\microsoft\windows\defrag\scheduleddefrag".to_string()].into();
    let found = compare_tasks(&tree, &files, &listed);
    assert_eq!(
        found,
        vec![
            (
                r"\ContosoUpdate".to_string(),
                vec!["not_listed", "no_security_descriptor", "index_zero"]
            ),
            (r"\Leftover".to_string(), vec!["file_only"]),
        ]
    );
}

fn utf16(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let bytes: Vec<u8> = text.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    out.extend((bytes.len() as u32).to_le_bytes());
    out.extend(bytes);
    out
}

#[test]
fn task_cache_actions_are_parsed() {
    let mut blob = vec![0x03, 0x00];
    blob.extend(utf16("Author"));
    blob.extend([0x66, 0x66]);
    blob.extend(utf16(""));
    blob.extend(utf16(r"C:\Users\Public\contoso.exe"));
    blob.extend(utf16("--quiet"));
    blob.extend(utf16(""));
    assert_eq!(
        parse_actions(&blob),
        Some((r"C:\Users\Public\contoso.exe".to_string(), "--quiet".to_string()))
    );
    assert_eq!(parse_actions(&[0x03, 0x00, 0x66, 0x66, 0xff]), None);
}

/// Prints counts only (run by hand): `cargo test -p vigil-sys svcsec_live -- --ignored --nocapture`.
#[test]
#[ignore]
fn svcsec_live_counts() {
    let started = std::time::Instant::now();
    let keys = service_keys().expect("service keys");
    let hidden = hidden_services(&keys).expect("service lists");
    let perms = permissions(&keys);
    let tasks = hidden_tasks();
    println!(
        "keys {} hidden services {} | privileged checked {} unreadable {} weak {} (issues {}) unquoted safe {} | tasks api {} registry {} files {} hidden {} | {:?}",
        keys.len(),
        hidden.len(),
        perms.checked,
        perms.unreadable,
        perms.weak.len(),
        perms.weak.iter().map(|w| w.issues.len()).sum::<usize>(),
        perms.unquoted_safe.len(),
        tasks.api_read,
        tasks.registry_read,
        tasks.files_read,
        tasks.tasks.len(),
        started.elapsed()
    );
    let mut kinds: HashMap<&str, usize> = HashMap::new();
    for issue in perms.weak.iter().flat_map(|w| &w.issues) {
        *kinds.entry(issue.kind).or_default() += 1;
    }
    println!("issue kinds {kinds:?}");
    let mut reasons: HashMap<&str, usize> = HashMap::new();
    for h in &hidden {
        *reasons.entry(h.reason).or_default() += 1;
    }
    println!("hidden reasons {reasons:?}");
}
