//! Temporary folders with files of chosen ages and junctions.

use std::fs;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const HOUR: f64 = 3600.0;

static COUNTER: AtomicUsize = AtomicUsize::new(0);

/// A fresh folder under the system temporary folder, removed (links first) when dropped.
pub struct TempTree {
    pub base: PathBuf,
    links: Vec<PathBuf>,
}

impl TempTree {
    pub fn new(prefix: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!("{prefix}{}-{n}-{nanos}", std::process::id()));
        fs::create_dir_all(&base).unwrap();
        Self {
            base,
            links: Vec::new(),
        }
    }

    pub fn file(&self, path: &Path, size: usize) -> PathBuf {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, vec![b'x'; size]).unwrap();
        path.to_path_buf()
    }

    /// Modified one hour before the shifted clock (`real_now + 71 h`).
    pub fn recent_file(&self, path: &Path, size: usize, real_now: f64) -> PathBuf {
        let path = self.file(path, size);
        let future = UNIX_EPOCH + Duration::from_secs_f64(real_now + 71.0 * HOUR);
        fs::File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(future)
            .unwrap();
        path
    }

    /// A junction, made without administrator rights, removed with the tree.
    pub fn junction(&mut self, link: &Path, target: &Path) -> PathBuf {
        fs::create_dir_all(target).unwrap();
        fs::create_dir_all(link.parent().unwrap()).unwrap();
        junction(link, target);
        self.links.push(link.to_path_buf());
        link.to_path_buf()
    }
}

/// Makes `link` a junction to `target` (no administrator rights needed). Panics when it cannot.
pub fn junction(link: &Path, target: &Path) {
    let cmd = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap()
        .join(r"System32\cmd.exe");
    let status = std::process::Command::new(cmd)
        .args(["/d", "/c", "mklink", "/J"])
        .arg(link)
        .arg(target)
        .creation_flags(0x0800_0000)
        .stdout(std::process::Stdio::null())
        .status()
        .unwrap();
    assert!(status.success(), "could not create the junction {}", link.display());
}

impl Drop for TempTree {
    fn drop(&mut self) {
        for link in &self.links {
            if fs::symlink_metadata(link).is_ok() {
                let _ = fs::remove_dir(link); // the junction only, never its target
            }
        }
        if self.base.starts_with(std::env::temp_dir()) {
            let _ = fs::remove_dir_all(&self.base);
        }
    }
}
