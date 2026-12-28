//! What can be cleaned: the caches and temporary folders Windows or their program rebuilds.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use vigil_i18n::{tl, tr};

use crate::win::{ATTR_REPARSE_POINT, StatError, exists, lstat, read_folder};

/// How a target is cleaned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetKind {
    Files,
    RecycleBin,
    DeliveryOptimization,
}

/// A place that can be cleaned.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CleanupTarget {
    pub key: String,
    pub label: String,
    pub description: String,
    /// "Windows", "Browsers", "Graphics", "Apps", "Recycle Bin".
    pub group: String,
    pub roots: Vec<String>,
    pub kind: TargetKind,
    pub size: u64,
    pub files: u64,
    pub admin: bool,
    pub selected: bool,
    pub note: String,
    pub min_age_hours: u32,
    /// File-name globs (`*` and `?`); empty = every file.
    pub patterns: Vec<String>,
}

const BROWSER_NOTE: &str = tl!(
    "Close the browser first; files in use are skipped. Sign-ins, cookies, history and saved \
                            passwords are not touched."
);
const GRAPHICS_NOTE: &str = tl!("Rebuilt automatically; the first launch of a game can be slower.");
const APP_NOTE: &str = tl!("Close the app first; files in use are skipped. Rebuilt automatically.");
const BROWSER_DESCRIPTION: &str =
    tl!("Copies of web pages, scripts and images the browser keeps to load sites faster.");

const CHROMIUM: [(&str, &str, &[&str]); 4] = [
    ("chrome", "Google Chrome", &["Google", "Chrome", "User Data"]),
    ("edge", "Microsoft Edge", &["Microsoft", "Edge", "User Data"]),
    ("brave", "Brave", &["BraveSoftware", "Brave-Browser", "User Data"]),
    ("vivaldi", "Vivaldi", &["Vivaldi", "User Data"]),
];
const OPERA: [(&str, &str, &str); 2] = [
    ("opera", "Opera", "Opera Stable"),
    ("opera_gx", "Opera GX", "Opera GX Stable"),
];
const CHROMIUM_CACHES: [&str; 2] = ["Code Cache", "GPUCache"];
const CHROMIUM_SHARED: [&str; 2] = ["ShaderCache", "GrShaderCache"];
const IO_REPARSE_TAG_SYMLINK: u32 = 0xA000_000C;

/// Environment variables: the real ones, or a replacement map (tests).
fn env_get(env: Option<&HashMap<String, String>>, name: &str) -> String {
    match env {
        None => std::env::var(name).unwrap_or_default(),
        Some(map) => map
            .get(name)
            .or_else(|| map.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v))
            .cloned()
            .unwrap_or_default(),
    }
}

/// None unless `base` is an absolute folder: an empty variable must never become a relative
/// path that points into the current folder.
fn join(base: &str, parts: &[&str]) -> Option<PathBuf> {
    if base.is_empty() || !Path::new(base).is_absolute() {
        return None;
    }
    let mut path = PathBuf::from(base);
    for part in parts {
        path.push(part);
    }
    Some(path)
}

fn is_dir_following(path: &Path) -> bool {
    std::fs::metadata(path).map(|m| m.is_dir()).unwrap_or(false)
}

fn is_file_following(path: &Path) -> bool {
    std::fs::metadata(path).map(|m| m.is_file()).unwrap_or(false)
}

/// The Delivery Optimization cache lives in a profile only administrators can read: without
/// rights, "access denied" is the best sign that it is there.
fn exists_or_denied(path: &Path) -> bool {
    matches!(lstat(path), Ok(_) | Err(StatError::Denied))
}

/// True if the path or any folder above it is a link (or cannot be checked).
pub fn has_link(path: &Path) -> bool {
    let start = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let mut current = start.clone();
    loop {
        match lstat(&current) {
            Err(StatError::NotFound) => return current != start,
            Err(_) => return true,
            Ok(entry) if entry.attributes & ATTR_REPARSE_POINT != 0 => return true,
            Ok(_) => {}
        }
        match current.parent() {
            Some(parent) if parent != current => current = parent.to_path_buf(),
            _ => return false,
        }
    }
}

fn display(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

fn usable(paths: Vec<Option<PathBuf>>) -> Vec<String> {
    let mut seen: Vec<String> = Vec::new();
    for path in paths.into_iter().flatten() {
        let text = display(&path);
        if exists(&path) && !has_link(&path) && !seen.contains(&text) {
            seen.push(text);
        }
    }
    seen
}

/// Folders inside `folder` (not symbolic links), sorted by path.
fn subfolders(folder: &Path) -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = read_folder(folder)
        .unwrap_or_default()
        .into_iter()
        .filter(|e| e.is_dir() && !(e.is_reparse() && e.reparse_tag == IO_REPARSE_TAG_SYMLINK))
        .map(|e| e.path)
        .collect();
    found.sort_by_key(|p| display(p));
    found
}

/// Caches of every profile (a folder of User Data with a Preferences file).
fn chromium_roots(user_data: Option<PathBuf>) -> Vec<Option<PathBuf>> {
    let Some(user_data) = user_data.filter(|p| is_dir_following(p)) else {
        return Vec::new();
    };
    let mut roots = Vec::new();
    for profile in subfolders(&user_data)
        .into_iter()
        .filter(|p| is_file_following(&p.join("Preferences")))
    {
        let cache = profile.join("Cache").join("Cache_Data");
        roots.push(Some(if is_dir_following(&cache) {
            cache
        } else {
            profile.join("Cache")
        }));
        roots.extend(CHROMIUM_CACHES.iter().map(|name| Some(profile.join(name))));
    }
    roots.extend(CHROMIUM_SHARED.iter().map(|name| Some(user_data.join(name))));
    roots
}

/// Opera keeps its profile in Roaming and the disk cache in Local.
fn opera_roots(local: &str, roaming: &str, folder: &str) -> Vec<Option<PathBuf>> {
    let mut roots = Vec::new();
    for base in [
        join(local, &["Opera Software", folder]),
        join(roaming, &["Opera Software", folder]),
    ]
    .into_iter()
    .flatten()
    {
        let cache = base.join("Cache").join("Cache_Data");
        roots.push(Some(if is_dir_following(&cache) {
            cache
        } else {
            base.join("Cache")
        }));
        roots.extend(
            CHROMIUM_CACHES
                .iter()
                .chain(CHROMIUM_SHARED.iter())
                .map(|name| Some(base.join(name))),
        );
    }
    roots
}

fn firefox_roots(local: &str) -> Vec<Option<PathBuf>> {
    match join(local, &["Mozilla", "Firefox", "Profiles"]) {
        Some(profiles) if is_dir_following(&profiles) => {
            // Sorted after joining: "x.default-release\cache2" < "x.default\cache2".
            let mut roots: Vec<PathBuf> = subfolders(&profiles).into_iter().map(|p| p.join("cache2")).collect();
            roots.sort_by_key(|p| display(p));
            roots.into_iter().map(Some).collect()
        }
        _ => Vec::new(),
    }
}

struct Spec<'a> {
    key: &'a str,
    label: &'a str,
    description: &'a str,
    group: &'a str,
    admin: bool,
    selected: bool,
    note: &'a str,
    min_age_hours: u32,
    patterns: &'a [&'a str],
}

impl<'a> Spec<'a> {
    fn new(key: &'a str, label: &'a str, description: &'a str, group: &'a str) -> Self {
        Self {
            key,
            label,
            description,
            group,
            admin: false,
            selected: true,
            note: "",
            min_age_hours: 0,
            patterns: &[],
        }
    }

    fn target(&self, roots: Vec<String>, kind: TargetKind) -> CleanupTarget {
        CleanupTarget {
            key: self.key.to_string(),
            label: tr!(self.label),
            description: tr!(self.description),
            group: tr!(self.group),
            roots,
            kind,
            size: 0,
            files: 0,
            admin: self.admin,
            selected: self.selected,
            note: tr!(self.note),
            min_age_hours: self.min_age_hours,
            patterns: self.patterns.iter().map(|p| p.to_string()).collect(),
        }
    }
}

/// What can be cleaned on this PC. Only targets with at least one existing root are listed.
///
/// Pre-selected: temporary files, Windows Update downloads, Delivery Optimization, thumbnails,
/// error reports and crash dumps (nothing anyone works with). Not pre-selected: browser and app
/// caches (the program should be closed first), graphics shader caches (games stutter once while
/// they are rebuilt) and the Recycle Bin (emptying it is permanent).
///
/// `env` replaces the environment variables (tests). The Recycle Bin and the Delivery
/// Optimization cache are system-wide and cleaned through Windows itself, so they are only
/// offered for the real environment.
pub fn cleanup_targets(env: Option<&HashMap<String, String>>) -> Vec<CleanupTarget> {
    let real = env.is_none();
    // The real folders come from Windows itself, never from environment variables: a program
    // running as the user could set TEMP to Vigil's data folder or a program's folder, and the
    // elevated cleanup would then delete there. The user's temporary folder is LocalAppData\Temp.
    let (local, roaming, temp, windir, programdata) = if real {
        let local = vigil_sys::paths::local_app_data()
            .map(|p| display(&p))
            .unwrap_or_default();
        let roaming = vigil_sys::paths::roaming_app_data()
            .map(|p| display(&p))
            .unwrap_or_default();
        let temp = join(&local, &["Temp"]).map(|p| display(&p)).unwrap_or_default();
        (
            local,
            roaming,
            temp,
            display(&vigil_sys::paths::windows_dir()),
            display(&vigil_sys::paths::program_data()),
        )
    } else {
        let temp = Some(env_get(env, "TEMP"))
            .filter(|t| !t.is_empty())
            .unwrap_or_else(|| env_get(env, "TMP"));
        let windir = Some(env_get(env, "SystemRoot"))
            .filter(|w| !w.is_empty())
            .unwrap_or_else(|| env_get(env, "windir"));
        (
            env_get(env, "LOCALAPPDATA"),
            env_get(env, "APPDATA"),
            temp,
            windir,
            env_get(env, "ProgramData"),
        )
    };
    let mut out: Vec<CleanupTarget> = Vec::new();
    let mut add = |spec: Spec, roots: Vec<Option<PathBuf>>| {
        let roots = usable(roots);
        if !roots.is_empty() {
            out.push(spec.target(roots, TargetKind::Files));
        }
    };

    add(
        Spec {
            min_age_hours: 24,
            ..Spec::new(
                "user_temp",
                tl!("Temporary files (your account)"),
                tl!(
                    "Files programs left in your temporary folder. Files from the last 24 hours are kept, in case a \
                 program or installer is still using them."
                ),
                tl!("Windows"),
            )
        },
        vec![join(&temp, &[])],
    );
    add(
        Spec {
            admin: true,
            min_age_hours: 24,
            ..Spec::new(
                "windows_temp",
                tl!("Temporary files (Windows)"),
                tl!(
                    "Files Windows and services left in the Windows temporary folder. Files from the last 24 hours are \
                 kept."
                ),
                tl!("Windows"),
            )
        },
        vec![join(&windir, &["Temp"])],
    );
    add(
        Spec {
            admin: true,
            min_age_hours: 48,
            ..Spec::new(
                "update_cache",
                tl!("Windows Update downloads"),
                tl!(
                    "Installers Windows Update has already used. Anything still needed is downloaded again. Files from \
                 the last two days are kept so an update in progress is not disturbed."
                ),
                tl!("Windows"),
            )
        },
        vec![join(&windir, &["SoftwareDistribution", "Download"])],
    );
    let mut delivery = None;
    if real {
        let cache = join(
            &windir,
            &[
                "ServiceProfiles",
                "NetworkService",
                "AppData",
                "Local",
                "Microsoft",
                "Windows",
                "DeliveryOptimization",
                "Cache",
            ],
        );
        let module = join(
            &windir,
            &[
                "System32",
                "WindowsPowerShell",
                "v1.0",
                "Modules",
                "DeliveryOptimization",
            ],
        );
        if let (Some(cache), Some(module)) = (cache, module)
            && is_dir_following(&module)
            && exists_or_denied(&cache)
        {
            let spec = Spec {
                admin: true,
                ..Spec::new(
                    "delivery_optimization",
                    tl!("Delivery Optimization cache"),
                    tl!("Update pieces Windows keeps to share with other PCs. Cleared through Windows itself."),
                    tl!("Windows"),
                )
            };
            delivery = Some(spec.target(vec![display(&cache)], TargetKind::DeliveryOptimization));
        }
    }
    drop(add);
    if let Some(target) = delivery {
        out.push(target);
    }
    let mut add = |spec: Spec, roots: Vec<Option<PathBuf>>| {
        let roots = usable(roots);
        if !roots.is_empty() {
            out.push(spec.target(roots, TargetKind::Files));
        }
    };
    add(
        Spec {
            patterns: &["thumbcache_*.db"],
            note: tl!("Explorer keeps some of these files open; those are skipped."),
            ..Spec::new(
                "thumbnails",
                tl!("Thumbnail cache"),
                tl!("Picture and video previews Explorer stores. They are created again as you browse."),
                tl!("Windows"),
            )
        },
        vec![join(&local, &["Microsoft", "Windows", "Explorer"])],
    );
    add(
        Spec::new(
            "wer_user",
            tl!("Error reports (your account)"),
            tl!("Crash and problem reports already sent to Microsoft, or never going to be."),
            tl!("Windows"),
        ),
        vec![join(&local, &["Microsoft", "Windows", "WER"])],
    );
    add(
        Spec {
            admin: true,
            ..Spec::new(
                "wer_system",
                tl!("Error reports (Windows)"),
                tl!("System-wide crash and problem reports already sent to Microsoft, or never going to be."),
                tl!("Windows"),
            )
        },
        vec![
            join(&programdata, &["Microsoft", "Windows", "WER", "ReportArchive"]),
            join(&programdata, &["Microsoft", "Windows", "WER", "ReportQueue"]),
        ],
    );
    add(
        Spec::new(
            "crash_dumps_user",
            tl!("Crash dumps (your account)"),
            tl!("Memory snapshots saved when a program crashed. Only useful to investigate those crashes."),
            tl!("Windows"),
        ),
        vec![join(&local, &["CrashDumps"])],
    );
    add(
        Spec {
            admin: true,
            ..Spec::new(
                "crash_dumps_system",
                tl!("Crash dumps (Windows)"),
                tl!("Memory snapshots saved after a blue screen. Only useful to investigate that crash."),
                tl!("Windows"),
            )
        },
        vec![join(&windir, &["Minidump"]), join(&windir, &["MEMORY.DMP"])],
    );

    let graphics = |key, label, description| Spec {
        selected: false,
        note: GRAPHICS_NOTE,
        ..Spec::new(key, label, description, tl!("Graphics"))
    };
    add(
        graphics(
            "d3d_cache",
            "DirectX shader cache",
            "Compiled shaders that games and apps keep to start faster.",
        ),
        vec![join(&local, &["D3DSCache"])],
    );
    add(
        graphics(
            "nvidia_cache",
            "NVIDIA shader cache",
            "Compiled shaders the NVIDIA driver keeps.",
        ),
        vec![
            join(&local, &["NVIDIA", "DXCache"]),
            join(&local, &["NVIDIA", "GLCache"]),
            join(&local, &["NVIDIA Corporation", "NV_Cache"]),
        ],
    );
    add(
        graphics(
            "amd_cache",
            "AMD shader cache",
            "Compiled shaders the AMD driver keeps.",
        ),
        ["DxCache", "DxcCache", "GLCache", "VkCache"]
            .iter()
            .map(|name| join(&local, &["AMD", name]))
            .collect(),
    );
    add(
        graphics(
            "intel_cache",
            "Intel shader cache",
            "Compiled shaders the Intel driver keeps.",
        ),
        vec![join(&local, &["Intel", "ShaderCache"])],
    );

    for (key, name, parts) in CHROMIUM {
        let key = format!("browser_{key}");
        let label = tr!("{0} cache", name);
        add(
            Spec {
                selected: false,
                note: BROWSER_NOTE,
                ..Spec::new(&key, &label, BROWSER_DESCRIPTION, tl!("Browsers"))
            },
            chromium_roots(join(&local, parts)),
        );
    }
    for (key, name, folder) in OPERA {
        let key = format!("browser_{key}");
        let label = tr!("{0} cache", name);
        add(
            Spec {
                selected: false,
                note: BROWSER_NOTE,
                ..Spec::new(&key, &label, BROWSER_DESCRIPTION, tl!("Browsers"))
            },
            opera_roots(&local, &roaming, folder),
        );
    }
    add(
        Spec {
            selected: false,
            note: BROWSER_NOTE,
            ..Spec::new(
                "browser_firefox",
                tl!("Firefox cache"),
                tl!("Copies of web pages, scripts and images Firefox keeps to load sites faster."),
                tl!("Browsers"),
            )
        },
        firefox_roots(&local),
    );

    let app = |key, label, description| Spec {
        selected: false,
        note: APP_NOTE,
        ..Spec::new(key, label, description, tl!("Apps"))
    };
    add(
        app(
            "app_teams",
            tl!("Microsoft Teams (classic) cache"),
            tl!("Cached pictures, scripts and graphics."),
        ),
        ["Cache", "GPUCache", "Code Cache"]
            .iter()
            .map(|name| join(&roaming, &["Microsoft", "Teams", name]))
            .collect(),
    );
    add(
        app(
            "app_discord",
            tl!("Discord cache"),
            tl!("Cached pictures, scripts and graphics."),
        ),
        ["Cache", "Code Cache", "GPUCache"]
            .iter()
            .map(|name| join(&roaming, &["discord", name]))
            .collect(),
    );
    add(
        app(
            "app_vscode",
            tl!("Visual Studio Code cache"),
            tl!("Cached scripts and graphics of the editor."),
        ),
        ["Cache", "CachedData", "GPUCache"]
            .iter()
            .map(|name| join(&roaming, &["Code", name]))
            .collect(),
    );

    if real {
        let spec = Spec {
            selected: false,
            note: tl!("Check that nothing in it is still needed."),
            ..Spec::new(
                "recycle_bin",
                tl!("Recycle Bin"),
                tl!("Files you deleted. Emptying it is permanent."),
                tl!("Recycle Bin"),
            )
        };
        out.push(spec.target(Vec::new(), TargetKind::RecycleBin));
    }
    out
}
