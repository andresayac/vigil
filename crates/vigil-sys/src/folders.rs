//! Folders a program without administrator rights can write to. One answer for everything that asks:
//! the pages, the background watch, the firewall's rules and the tools for AI models.
//!
//! By name, not by the folder's permissions: fast enough for thousands of paths. `location` asks
//! Windows itself, for Vigil's own folder.

use std::sync::LazyLock;

/// Folders anyone's programs can write to, and folders only administrators can.
#[derive(Debug, Clone, Default)]
pub struct Folders {
    writable: Vec<String>,
    protected: Vec<String>,
}

/// Inside the Windows folder, but writable: a program there is not Windows'.
const WRITABLE_IN_WINDOWS: [&str; 5] = [
    r"Temp",
    r"Tasks",
    r"Tracing",
    r"System32\Tasks",
    r"System32\spool\drivers\color",
];

impl Folders {
    /// `writable` and `protected` are folder paths; a path is writable when the longest folder
    /// that contains it is a writable one (so `C:\Windows\Temp` stays writable inside the
    /// protected `C:\Windows`).
    pub fn new<S: AsRef<str>>(writable: &[S], protected: &[S]) -> Self {
        let clean = |dirs: &[S]| {
            dirs.iter()
                .map(|d| d.as_ref().trim().trim_end_matches('\\').to_lowercase())
                .filter(|d| !d.is_empty())
                .collect()
        };
        Self {
            writable: clean(writable),
            protected: clean(protected),
        }
    }

    /// This computer's, from Windows (never the environment, which the user controls): every
    /// profile, ProgramData and the temporary folders are writable; Windows, the Program Files
    /// folders and `ProgramData\Microsoft` are not.
    pub fn live() -> Self {
        let text = |p: std::path::PathBuf| p.display().to_string();
        let root = text(crate::paths::windows_dir());
        let drive = root.get(..2).unwrap_or("C:").to_string();
        let program_data = text(crate::paths::program_data());
        let mut writable = vec![
            format!(r"{drive}\Users"),
            format!(r"{drive}\Temp"),
            program_data.clone(),
        ];
        writable.extend(crate::paths::profile().map(text));
        // The profiles may be in another folder or drive.
        writable.extend(crate::paths::profile().and_then(|p| p.parent().map(|p| text(p.into()))));
        writable.extend(crate::paths::local_app_data().map(|local| text(local.join("Temp"))));
        writable.extend(WRITABLE_IN_WINDOWS.iter().map(|inside| format!(r"{root}\{inside}")));
        let mut protected = vec![
            root,
            text(crate::paths::program_files()),
            text(crate::paths::program_files_x86()),
        ];
        if !program_data.is_empty() {
            protected.push(format!(r"{program_data}\Microsoft"));
        }
        Self::new(&writable, &protected)
    }

    pub fn user_writable(&self, path: &str) -> bool {
        // Drivers are written `\??\C:\...`, long paths `\\?\C:\...`.
        let path = path.trim().trim_matches('"').to_lowercase();
        let path = path
            .strip_prefix(r"\??\")
            .or_else(|| path.strip_prefix(r"\\?\"))
            .unwrap_or(&path);
        let longest = |dirs: &[String]| {
            dirs.iter()
                .filter(|d| path.strip_prefix(d.as_str()).is_some_and(|rest| rest.starts_with('\\')))
                .map(String::len)
                .max()
        };
        match (longest(&self.writable), longest(&self.protected)) {
            (Some(writable), Some(protected)) => writable > protected,
            (Some(_), None) => true,
            _ => false,
        }
    }
}

/// Whether a program without administrator rights could replace the file at `path`, on this computer.
pub fn user_writable(path: &str) -> bool {
    static LIVE: LazyLock<Folders> = LazyLock::new(Folders::live);
    LIVE.user_writable(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn folders() -> Folders {
        Folders::new(
            &[
                r"C:\Users\jdoe",
                r"C:\Users",
                r"C:\ProgramData",
                r"C:\Users\jdoe\AppData\Local\Temp",
                r"C:\Windows\Temp",
            ],
            &[
                r"C:\Windows",
                r"C:\Program Files",
                r"C:\Program Files (x86)",
                r"C:\ProgramData\Microsoft",
            ],
        )
    }

    #[test]
    fn writable_folders_follow_the_longest_match() {
        let f = folders();
        assert!(f.user_writable(r"C:\Users\jdoe\AppData\Roaming\Tool\tool.exe"));
        assert!(f.user_writable(r"c:\programdata\updater\up.exe"));
        assert!(f.user_writable(r"C:\Windows\Temp\x.exe"));
        assert!(!f.user_writable(r"C:\Windows\System32\svchost.exe"));
        assert!(!f.user_writable(r"C:\ProgramData\Microsoft\Windows Defender\MsMpEng.exe"));
        assert!(!f.user_writable(r"C:\Program Files\App\app.exe"));
        assert!(!f.user_writable(r"D:\Games\game.exe"));
        assert!(f.user_writable(r"\??\C:\ProgramData\updater\up.sys"));
        assert!(f.user_writable(r"\\?\C:\Users\jdoe\x.exe"));
        // A folder that only has one of those names somewhere.
        assert!(!f.user_writable(r"C:\Program Files\App\users\temp\x.dll"));
        assert!(!f.user_writable(r"C:\UsersOld\x.exe"));
    }

    #[test]
    fn this_computers_folders() {
        let text = |p: std::path::PathBuf| p.display().to_string();
        let profile = crate::paths::profile().expect("profile");
        let users = text(profile.parent().expect("users").into());
        let profile = text(profile);
        let root = text(crate::paths::windows_dir());
        let program_files = text(crate::paths::program_files());
        let program_data = text(crate::paths::program_data());
        assert!(user_writable(&format!(r"{profile}\AppData\Local\Temp\x.dll")));
        assert!(user_writable(&format!(r"{program_data}\Vendor\x.dll")));
        // Another account's profile is writable by that user too.
        assert!(user_writable(&format!(r"{users}\jdoe\AppData\Roaming\x.exe")));
        assert!(user_writable(&format!(r"{root}\Temp\x.exe")));
        assert!(user_writable(&format!(r"{root}\System32\spool\drivers\color\x.exe")));
        assert!(!user_writable(&format!(r"{root}\System32\ntdll.dll")));
        assert!(!user_writable(&format!(r"{program_files}\App\app.dll")));
        assert!(!user_writable(&format!(
            r"{program_data}\Microsoft\Windows Defender\x.exe"
        )));
    }
}
