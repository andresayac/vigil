//! The services as the registry has them, and the paths they run.

use windows::Win32::System::Registry::{HKEY_LOCAL_MACHINE, KEY_WOW64_64KEY, REG_DWORD};

use crate::hooks::{Key, text};

pub(super) const SERVICES: &str = r"SYSTEM\CurrentControlSet\Services";

/// A service as its registry key describes it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ServiceKey {
    pub name: String,
    /// Type: 1 kernel driver, 2 file system driver, 0x10 own process, 0x20 shared process,
    /// 0x50/0x60 user service templates (+0x100 interactive).
    pub kind: u32,
    pub start: u32,
    /// ImagePath as written (unexpanded).
    pub image: String,
    /// ObjectName: the account ("" for drivers and LocalSystem).
    pub account: String,
    /// `Parameters\ServiceDll` (or ServiceDll on the key), for shared services.
    pub service_dll: String,
    /// Marked for deletion: gone after the next restart.
    pub pending_delete: bool,
}

impl ServiceKey {
    pub fn is_driver(&self) -> bool {
        self.kind & 0x3 != 0
    }

    pub fn is_win32(&self) -> bool {
        self.kind & 0x30 != 0
    }

    /// Runs with rights a standard user does not have.
    pub fn privileged(&self) -> bool {
        if self.is_driver() {
            return true;
        }
        let account = self.account.trim().to_lowercase();
        matches!(
            account.as_str(),
            "" | "localsystem"
                | ".\\localsystem"
                | "nt authority\\system"
                | "nt authority\\localservice"
                | "nt authority\\local service"
                | "nt authority\\networkservice"
                | "nt authority\\network service"
        )
    }
}

pub(super) fn dword(
    values: &[(String, windows::Win32::System::Registry::REG_VALUE_TYPE, Vec<u8>)],
    name: &str,
) -> Option<u32> {
    values
        .iter()
        .find(|(n, kind, _)| n.eq_ignore_ascii_case(name) && *kind == REG_DWORD)
        .and_then(|(_, _, data)| data.get(..4))
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

pub(super) fn string(
    values: &[(String, windows::Win32::System::Registry::REG_VALUE_TYPE, Vec<u8>)],
    name: &str,
) -> String {
    values
        .iter()
        .find(|(n, _, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, kind, data)| text(*kind, data))
        .unwrap_or_default()
}

/// Every service key with a service type (drivers, Win32 and user services) and an ImagePath;
/// `None` when the service database cannot be listed.
pub fn service_keys() -> Option<Vec<ServiceKey>> {
    let root = Key::open(HKEY_LOCAL_MACHINE, SERVICES, KEY_WOW64_64KEY).ok()??;
    let mut out = Vec::new();
    for name in root.subkeys()? {
        let Ok(Some(key)) = Key::open(root.0, &name, KEY_WOW64_64KEY) else {
            continue;
        };
        let Some(values) = key.raw_values() else { continue };
        let Some(kind) = dword(&values, "Type") else { continue };
        if kind & 0x33 == 0 {
            continue;
        }
        let image = string(&values, "ImagePath");
        if image.trim().is_empty() {
            continue;
        }
        let mut service_dll = String::new();
        if let Ok(Some(parameters)) = Key::open(key.0, "Parameters", KEY_WOW64_64KEY)
            && let Some(p) = parameters.raw_values()
        {
            service_dll = string(&p, "ServiceDll");
        }
        if service_dll.is_empty() {
            service_dll = string(&values, "ServiceDll");
        }
        out.push(ServiceKey {
            name,
            kind,
            start: dword(&values, "Start").unwrap_or(3),
            image,
            account: string(&values, "ObjectName"),
            service_dll,
            pending_delete: dword(&values, "DeleteFlag").unwrap_or(0) != 0,
        });
    }
    Some(out)
}

/// The file a service or driver ImagePath runs, expanded and absolute when it can be.
pub fn image_file(key: &ServiceKey) -> String {
    let raw = key.image.trim();
    let windir = crate::startup::expand("%SystemRoot%");
    let mut path = raw.to_string();
    for prefix in [r"\??\", r"\\?\"] {
        if let Some(rest) = path.strip_prefix(prefix) {
            path = rest.to_string();
        }
    }
    if path.len() >= 12 && path[..12].eq_ignore_ascii_case(r"\SystemRoot\") {
        path = format!(r"{windir}\{}", &path[12..]);
    }
    let path = crate::startup::expand(&path);
    let file = if key.is_win32() {
        crate::services::executable_of(&path)
    } else {
        path
    };
    let lower = file.to_ascii_lowercase();
    if lower.starts_with(r"system32\") || lower.starts_with(r"syswow64\") {
        format!(r"{windir}\{file}")
    } else {
        file
    }
}

pub(super) fn parent(path: &str) -> Option<&str> {
    let index = path.rfind('\\')?;
    // "C:\x.exe" -> "C:\" (the root keeps its backslash).
    Some(if index == 2 { &path[..3] } else { &path[..index] })
}

pub(super) fn absolute(path: &str) -> bool {
    let b = path.as_bytes();
    b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\'
}

/// The programs Windows tries before the real one when an ImagePath with spaces is not quoted:
/// `C:\Program Files\A B\svc.exe -k` tries `C:\Program.exe` and `C:\Program Files\A.exe` first.
/// Empty when the path is quoted, has no space before the program, or is not absolute.
pub fn unquoted_candidates(image: &str) -> Vec<String> {
    let image = image.trim();
    if image.starts_with('"') || !absolute(image) {
        return Vec::new();
    }
    let lower = image.to_ascii_lowercase();
    // The program ends at the first ".exe" followed by a space or the end.
    let end = lower
        .match_indices(".exe")
        .map(|(i, _)| i + 4)
        .find(|&i| lower.len() == i || lower.as_bytes()[i] == b' ')
        .unwrap_or(lower.len());
    let mut out = Vec::new();
    for (index, ch) in image[..end].char_indices() {
        if ch != ' ' {
            continue;
        }
        let prefix = image[..index].trim_end();
        if prefix.ends_with('\\') || prefix.len() < 4 {
            continue;
        }
        let candidate = if prefix.to_ascii_lowercase().ends_with(".exe") {
            prefix.to_string()
        } else {
            format!("{prefix}.exe")
        };
        if !out.contains(&candidate) {
            out.push(candidate);
        }
    }
    out
}
