//! Disk space: volumes, what cleanup can remove, duplicate files and folder sizes. Read-only: what
//! deletes (cleaning, the Recycle Bin) is an action of vigil-actions.
//!
//! Cleanup only offers data that Windows or the owning program rebuilds by itself. Cookies,
//! history, saved passwords, sign-ins, site storage, documents and downloads are never touched.
//!
//! The elevated app cleans folders that any program of the user can write to. A program could
//! plant a junction there to make an elevated delete land somewhere else, so a root whose path
//! contains a link is not offered, walks never enter a link (junction, symbolic link or other
//! reparse point), and a root is cleaned only when [`RootPolicy`] accepts its real path.

mod dupes;
mod measure;
mod policy;
mod space;
mod targets;
#[cfg(test)]
mod tests;
mod volumes;

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

pub use dupes::{
    CheckedFile, DEFAULT_MIN_SIZE, DupFile, DupGroup, DupOptions, DupScan, check_file, file_sha256, find_duplicates,
    in_other_profile, in_system_folder, long_path, resolved_path, system_folders,
};
pub use measure::{Walk, measure, measure_at, recycle_bin_size};
pub use policy::{RootIdentity, RootPolicy, cleanup_roots, inside_root, root_identity};
pub use space::{LargeFile, Node, SpaceScan, scan_space};
pub use targets::{CleanupTarget, TargetKind, cleanup_targets, has_link};
pub use vigil_sys::size::format_size;
pub use volumes::{Volume, volumes};

/// Stops a long operation between files. `&AtomicBool` and `&|| -> bool` closures both work.
pub trait Cancel {
    fn cancelled(&self) -> bool;
}

impl Cancel for AtomicBool {
    fn cancelled(&self) -> bool {
        self.load(Ordering::Relaxed)
    }
}

impl<F: Fn() -> bool> Cancel for F {
    fn cancelled(&self) -> bool {
        self()
    }
}

/// Never cancels.
pub struct NeverCancel;

impl Cancel for NeverCancel {
    fn cancelled(&self) -> bool {
        false
    }
}

/// Ignores progress messages.
pub fn no_progress(_: &str) {}

/// Seconds since 1970, as file times are compared.
pub fn now_seconds() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or_default()
}
