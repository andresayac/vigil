//! Services a standard program could take over.

use std::collections::HashMap;
use std::path::Path;

use windows::Win32::Security::Authorization::{SE_FILE_OBJECT, SE_REGISTRY_KEY};

use windows::Win32::System::Services::SC_MANAGER_CONNECT;

use super::descriptors::{manager, named_dacl, service_dacl};
use super::keys::{SERVICES, ServiceKey, absolute, image_file, parent, unquoted_candidates};
use super::rights::{FILE_WRITE_DATA, Object, WRITE_DAC, WRITE_OWNER, right_names, risky_rights};

/// One way a standard user could take over a privileged service.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Weakness {
    /// "service" (the service object), "binary", "dll", "folder", "key" or "unquoted".
    pub kind: &'static str,
    /// What it concerns: a path, a registry key or the service name.
    pub target: String,
    /// The rights standard users hold ([`right_names`] keys).
    pub rights: Vec<&'static str>,
    /// Unquoted paths: a program already sits where Windows looks first.
    pub exists: bool,
}

/// A privileged service and what standard users can change about it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WeakService {
    pub name: String,
    pub account: String,
    pub image: String,
    pub driver: bool,
    pub issues: Vec<Weakness>,
}

/// The permission check over every privileged service.
#[derive(Clone, Debug, Default)]
pub struct Permissions {
    /// Privileged services checked.
    pub checked: usize,
    /// Descriptors that could not be read (needs administrator rights, or the object is gone).
    pub unreadable: usize,
    pub weak: Vec<WeakService>,
    /// Services whose unquoted path with spaces cannot be used here (the folders are protected).
    pub unquoted_safe: Vec<String>,
    /// Lower-case program paths whose permissions were read, with whether standard users can
    /// change the program or its folder.
    pub binaries: Vec<(String, bool)>,
}

/// Caches descriptor reads: many services share a program (svchost) or a folder.
#[derive(Default)]
struct Cache {
    files: HashMap<(String, bool), Option<u32>>,
}

impl Cache {
    fn risky(&mut self, path: &str, folder: bool) -> Option<u32> {
        let key = (path.to_lowercase(), folder);
        if let Some(found) = self.files.get(&key) {
            return *found;
        }
        let object = if folder { Object::Folder } else { Object::File };
        let found = if folder || Path::new(path).is_file() {
            named_dacl(path, SE_FILE_OBJECT).map(|d| risky_rights(&d, object))
        } else {
            None
        };
        self.files.insert(key, found);
        found
    }
}

/// Reads the permissions of every privileged service: one pass, folder results cached.
pub fn permissions(keys: &[ServiceKey]) -> Permissions {
    let mut out = Permissions::default();
    let mut cache = Cache::default();
    let manager = manager(SC_MANAGER_CONNECT);
    for key in keys.iter().filter(|k| k.privileged() && !k.pending_delete) {
        out.checked += 1;
        let mut issues = Vec::new();
        let mut unreadable = false;

        if let Some(manager) = &manager {
            match service_dacl(manager, &key.name) {
                Some(dacl) => {
                    let risky = risky_rights(&dacl, Object::Service);
                    if risky != 0 {
                        issues.push(Weakness {
                            kind: "service",
                            target: key.name.clone(),
                            rights: right_names(risky, Object::Service),
                            exists: false,
                        });
                    }
                }
                None => unreadable = true,
            }
        }

        let key_path = format!(r"MACHINE\{SERVICES}\{}", key.name);
        match named_dacl(&key_path, SE_REGISTRY_KEY) {
            Some(dacl) => {
                let risky = risky_rights(&dacl, Object::Key);
                if risky != 0 {
                    issues.push(Weakness {
                        kind: "key",
                        target: format!(r"HKLM\{SERVICES}\{}", key.name),
                        rights: right_names(risky, Object::Key),
                        exists: false,
                    });
                }
            }
            None => unreadable = true,
        }

        let binary = image_file(key);
        let mut files = vec![("binary", binary.clone())];
        if !key.service_dll.trim().is_empty() {
            files.push(("dll", crate::startup::expand(key.service_dll.trim())));
        }
        for (kind, file) in files {
            if !absolute(&file) {
                continue;
            }
            let mut writable = false;
            match cache.risky(&file, false) {
                Some(0) => {}
                Some(risky) => {
                    writable = true;
                    issues.push(Weakness {
                        kind,
                        target: file.clone(),
                        rights: right_names(risky, Object::File),
                        exists: false,
                    });
                }
                None => unreadable |= Path::new(&file).is_file(),
            }
            if let Some(folder) = parent(&file) {
                match cache.risky(folder, true) {
                    Some(0) => {}
                    Some(risky) => {
                        writable = true;
                        issues.push(Weakness {
                            kind: "folder",
                            target: folder.to_string(),
                            rights: right_names(risky, Object::Folder),
                            exists: false,
                        });
                    }
                    None => {}
                }
            }
            if kind == "binary" {
                out.binaries.push((file.to_lowercase(), writable));
            }
        }

        if key.is_win32() {
            let expanded = crate::startup::expand(key.image.trim());
            let candidates = unquoted_candidates(&expanded);
            let mut usable = false;
            for candidate in &candidates {
                let exists = Path::new(candidate).is_file();
                let folder = parent(candidate).unwrap_or_default().to_string();
                let creatable = cache.risky(&folder, true).unwrap_or(0) & (FILE_WRITE_DATA | WRITE_DAC | WRITE_OWNER);
                if exists || creatable != 0 {
                    usable = true;
                    issues.push(Weakness {
                        kind: "unquoted",
                        target: candidate.clone(),
                        rights: right_names(creatable, Object::Folder),
                        exists,
                    });
                }
            }
            if !candidates.is_empty() && !usable {
                out.unquoted_safe.push(key.name.clone());
            }
        }

        if unreadable {
            out.unreadable += 1;
        }
        if !issues.is_empty() {
            out.weak.push(WeakService {
                name: key.name.clone(),
                account: key.account.clone(),
                image: key.image.clone(),
                driver: key.is_driver(),
                issues,
            });
        }
    }
    out
}
