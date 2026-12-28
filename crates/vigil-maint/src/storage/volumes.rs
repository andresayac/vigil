//! The mounted drives and their space.

use serde::{Deserialize, Serialize};
use windows::Win32::Storage::FileSystem::{
    GetDiskFreeSpaceExW, GetDriveTypeW, GetLogicalDriveStringsW, GetVolumeInformationW,
};
use windows::core::PCWSTR;

use crate::win::{NoErrorDialogs, wide};

/// A mounted drive and its space.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Volume {
    pub mount: String,
    pub label: String,
    pub fs: String,
    pub total: u64,
    pub used: u64,
    pub free: u64,
    pub removable: bool,
    pub network: bool,
}

const DRIVE_UNKNOWN: u32 = 0;
const DRIVE_NO_ROOT_DIR: u32 = 1;
const DRIVE_REMOVABLE: u32 = 2;
const DRIVE_REMOTE: u32 = 4;
const DRIVE_CDROM: u32 = 5;
const DRIVE_RAMDISK: u32 = 6;

/// Hard drives and optical drives with their space (network drives, RAM disks and the floppy
/// drive are left out). Drives that are not ready (empty card readers) too.
pub fn volumes() -> Vec<Volume> {
    let _quiet = NoErrorDialogs::begin();
    let mut buffer = vec![0u16; 1024];
    // SAFETY: the buffer is writable; the function writes at most its length.
    let length = unsafe { GetLogicalDriveStringsW(Some(&mut buffer)) } as usize;
    if length == 0 || length > buffer.len() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for drive in buffer[..length].split(|&c| c == 0).filter(|s| !s.is_empty()) {
        let mount = String::from_utf16_lossy(drive);
        let wide_drive = wide(&mount);
        // SAFETY: `wide_drive` is null-terminated.
        let kind = unsafe { GetDriveTypeW(PCWSTR(wide_drive.as_ptr())) };
        if matches!(kind, DRIVE_UNKNOWN | DRIVE_NO_ROOT_DIR | DRIVE_REMOTE | DRIVE_RAMDISK) {
            continue;
        }
        if kind == DRIVE_REMOVABLE && mount.eq_ignore_ascii_case("A:\\") {
            continue;
        }
        let mut name = [0u16; 261];
        let mut fs = [0u16; 261];
        // SAFETY: `wide_drive` is null-terminated; both buffers are writable.
        let info = unsafe {
            GetVolumeInformationW(
                PCWSTR(wide_drive.as_ptr()),
                Some(&mut name),
                None,
                None,
                None,
                Some(&mut fs),
            )
        };
        let (label, fs) = if info.is_ok() {
            (crate::win::from_wide(&name), crate::win::from_wide(&fs))
        } else {
            (String::new(), String::new())
        };
        let (mut total, mut free) = (0u64, 0u64);
        // SAFETY: `wide_drive` is null-terminated; the outputs are writable u64s.
        let usage =
            unsafe { GetDiskFreeSpaceExW(PCWSTR(wide_drive.as_ptr()), None, Some(&mut total), Some(&mut free)) };
        if usage.is_err() {
            continue;
        }
        out.push(Volume {
            mount,
            label,
            fs,
            total,
            used: total.saturating_sub(free),
            free,
            removable: matches!(kind, DRIVE_REMOVABLE | DRIVE_CDROM),
            network: kind == DRIVE_REMOTE,
        });
    }
    out
}
