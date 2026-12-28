//! Where cleanup may work: the folders Windows itself names, and the ones it must never enter.

use std::path::{Path, PathBuf};

use super::dupes::{long_path, resolved_path};
use super::targets::{CleanupTarget, TargetKind, has_link};
use crate::win::{final_path, open};

const FILE_READ_ATTRIBUTES: u32 = 0x80;
const FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
const FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;

/// (real path, is a single file) of a root that is safe to clean.
pub type RootIdentity = (String, bool);

/// The identity of a root that may be cleaned: `None` when it is a link, or cannot be opened.
pub fn root_identity(root: &Path) -> Option<RootIdentity> {
    if has_link(root) {
        return None;
    }
    let handle = open(
        root,
        FILE_READ_ATTRIBUTES,
        FLAG_OPEN_REPARSE_POINT | FLAG_BACKUP_SEMANTICS,
    )
    .ok()?;
    let real = final_path(&handle)?;
    Some((real, !std::fs::metadata(root).is_ok_and(|m| m.is_dir())))
}

/// True when the real path `real` (as `final_path` gives it) is in the root.
pub fn inside_root(real: &str, root: &RootIdentity) -> bool {
    let (real_root, single) = root;
    if *single {
        return real == real_root;
    }
    real.starts_with(&format!("{}\\", real_root.trim_end_matches('\\')))
}

/// The real path of `path`; while it does not exist yet, the real path of its nearest folder that
/// does and the rest as given. Without this, a folder created later under a short (8.3) name would
/// be known by that name only, and its real path would not match.
fn resolved_or_parent(path: &Path) -> PathBuf {
    path.ancestors()
        .find_map(|base| {
            let real = resolved_path(base)?;
            let rest = path.strip_prefix(base).ok()?;
            Some(if rest.as_os_str().is_empty() {
                real
            } else {
                real.join(rest)
            })
        })
        .unwrap_or_else(|| path.to_path_buf())
}

/// Where cleanup may delete, from folders Windows itself names (never environment variables a
/// program can change). A root is cleaned only when its real path, read through a handle, is
/// inside one of `allowed` and inside none of `protected`.
///
/// Allowed: the user's profile (from the token's profile, not a redirectable folder) for the
/// per-user caches, and only the Windows and ProgramData folders cleanup is meant for. Protected:
/// Vigil's data folders, Program Files and System32, even if an allowed folder was pointed there.
#[derive(Debug, Clone, Default)]
pub struct RootPolicy {
    allowed: Vec<String>,
    protected: Vec<String>,
}

impl RootPolicy {
    /// The policy for this computer and user.
    pub fn from_windows() -> Self {
        use vigil_sys::paths;
        let windows = paths::windows_dir();
        let program_data = paths::program_data();
        let profile = paths::profile();
        let mut allowed: Vec<PathBuf> = vec![
            windows.join("Temp"),
            windows.join(r"SoftwareDistribution\Download"),
            windows.join("Minidump"),
            windows.join("MEMORY.DMP"),
            program_data.join(r"Microsoft\Windows\WER"),
        ];
        allowed.extend(profile.clone());
        let mut protected: Vec<PathBuf> = vec![
            paths::vigil_data(),
            paths::program_files(),
            paths::program_files_x86(),
            paths::common_program_files(),
            paths::system_dir(),
        ];
        protected.extend(paths::vigil_local());
        protected.extend(profile.map(|p| p.join(r"AppData\Local\Vigil")));
        Self::new(&allowed, &protected)
    }

    /// A policy from explicit folders (tests, and the computer's own in `from_windows`).
    pub fn new(allowed: &[PathBuf], protected: &[PathBuf]) -> Self {
        let real = |paths: &[PathBuf]| -> Vec<String> {
            let mut out: Vec<String> = Vec::new();
            for path in paths {
                for form in [resolved_or_parent(path), long_path(path), path.clone()] {
                    let text = crate::win::normcase(&form.to_string_lossy())
                        .trim_end_matches('\\')
                        .to_string();
                    if !text.is_empty() && !out.contains(&text) {
                        out.push(text);
                    }
                }
            }
            out
        };
        Self {
            allowed: real(allowed),
            protected: real(protected),
        }
    }

    /// True when `real` (a real path in lower case, as `final_path` gives it) may be cleaned.
    pub fn allows(&self, real: &str) -> bool {
        let real = real.trim_end_matches('\\');
        let within = |base: &String| real == base || real.starts_with(&format!("{base}\\"));
        self.allowed.iter().any(within) && !self.protected.iter().any(within)
    }
}

/// The real folders `clean` would work in for `targets`, after the policy (for the confirmation).
pub fn cleanup_roots(targets: &[CleanupTarget]) -> Vec<String> {
    let policy = RootPolicy::from_windows();
    let mut out: Vec<String> = Vec::new();
    for target in targets.iter().filter(|t| t.kind == TargetKind::Files) {
        for root in &target.roots {
            if let Some((real, _)) = root_identity(Path::new(root))
                && policy.allows(&real)
                && !out.contains(root)
            {
                out.push(root.clone());
            }
        }
    }
    out
}
