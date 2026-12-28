use serde_json::{Value, json};

use super::entities::*;
use super::references::*;

#[test]
fn helpers() {
    assert_eq!(
        split_list(r#""C:\a b\x.dll", y.dll z.dll"#),
        vec![r"C:\a b\x.dll", "y.dll", "z.dll"]
    );
    assert_eq!(command_key("  A \t B  "), "a b");
    assert_eq!(valid_date(&json!("1999-11-30T00:00:00")), Value::Null);
    assert_eq!(valid_date(&json!("2024-01-01")), json!("2024-01-01"));
    assert!(DETECTION_RESOURCE.is_valid() && MSIX_RE.is_valid() && LIST_PART.is_valid());
}

#[test]
fn vigil_own_sign_in_entry_is_not_inventoried() {
    let exe = std::env::current_exe().expect("test program");
    let own = vigil_sys::startup::own_command(&exe);
    let run = |location: &str, name: &str, command: &str| json!({"source": "run", "location": location, "name": name, "command": command, "enabled": true});
    let user_run = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
    let raw = json!({"autoruns": [
        run(user_run, "Vigil", &own),
        run(user_run, "Vigil", &format!("{own} & calc.exe")),
        run(r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run", "Vigil", &own),
        run(user_run, "Updater", r#""C:\Program Files\Example\updater.exe""#),
    ]});
    let (refs, _) = autorun_refs(&raw);
    assert_eq!(refs.len(), 3, "only the exact own entry is left out");
}
