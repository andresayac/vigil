//! The version resource of a file: who made it and what it says it is.

use std::ffi::c_void;

use windows::Win32::Storage::FileSystem::{GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW};
use windows::core::PCWSTR;

use crate::util::{from_wide, wide};

/// A version resource larger than this is not read.
const MAX_BYTES: u32 = 4 * 1024 * 1024;

/// The version resource of one file, held in memory.
pub(crate) struct VersionInfo {
    block: Vec<u8>,
    /// The translations to look in: the ones the file declares, then the usual US English ones.
    codes: Vec<String>,
}

impl VersionInfo {
    /// `None` when the file has none or cannot be read.
    pub(crate) fn read(path: &str) -> Option<Self> {
        let name = wide(path);
        // SAFETY: `name` is NUL-terminated.
        let size = unsafe { GetFileVersionInfoSizeW(PCWSTR(name.as_ptr()), None) };
        if size == 0 || size > MAX_BYTES {
            return None;
        }
        let mut block = vec![0u8; size as usize];
        // SAFETY: `block` is writable for `size` bytes.
        unsafe { GetFileVersionInfoW(PCWSTR(name.as_ptr()), None, size, block.as_mut_ptr().cast()) }.ok()?;
        let mut codes: Vec<String> = units(&block, r"\VarFileInfo\Translation", true)
            .as_chunks::<2>()
            .0
            .iter()
            .take(4)
            .map(|pair| format!("{:04x}{:04x}", pair[0], pair[1]))
            .collect();
        codes.extend(["040904b0".to_string(), "040904e4".to_string(), "000004b0".to_string()]);
        Some(Self { block, codes })
    }

    /// One of its strings (`CompanyName`, `FileDescription`, `OriginalFilename`…), trimmed.
    pub(crate) fn text(&self, field: &str) -> Option<String> {
        self.codes.iter().find_map(|code| {
            let found = from_wide(units(&self.block, &format!(r"\StringFileInfo\{code}\{field}"), false));
            let text = found.trim();
            (!text.is_empty()).then(|| text.to_string())
        })
    }
}

/// A value of a version resource as UTF-16 units; `bytes` says its length comes in bytes.
fn units<'a>(block: &'a [u8], query: &str, bytes: bool) -> &'a [u16] {
    let mut pointer: *mut c_void = std::ptr::null_mut();
    let mut length = 0u32;
    let query = wide(query);
    // SAFETY: `block` holds a version resource read by GetFileVersionInfoW; the out pointers are valid.
    let found = unsafe { VerQueryValueW(block.as_ptr().cast(), PCWSTR(query.as_ptr()), &mut pointer, &mut length) };
    let count = if bytes { length / 2 } else { length } as usize;
    if !found.as_bool() || pointer.is_null() || count == 0 {
        return &[];
    }
    // SAFETY: VerQueryValueW points inside `block`, which outlives the slice, at `count` UTF-16 units.
    unsafe { std::slice::from_raw_parts(pointer.cast::<u16>(), count) }
}
