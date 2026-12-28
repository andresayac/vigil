//! Files and folders read without following links: attributes and reparse tags, fast listings, real
//! paths of open handles and long paths. The one place these calls live.

use std::ffi::OsString;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};

use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAGS_AND_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    FIND_FIRST_EX_LARGE_FETCH, FindClose, FindExInfoBasic, FindExSearchNameMatch, FindFirstFileExW, FindNextFileW,
    GetFileAttributesExW, GetFileExInfoStandard, GetFinalPathNameByHandleW, OPEN_EXISTING, VOLUME_NAME_DOS,
    WIN32_FILE_ATTRIBUTE_DATA, WIN32_FIND_DATAW,
};
use windows::Win32::System::Diagnostics::Debug::{SetThreadErrorMode, THREAD_ERROR_MODE};
use windows::core::PCWSTR;

pub const ATTR_READONLY: u32 = 0x1;
pub const ATTR_DIRECTORY: u32 = 0x10;
pub const ATTR_NORMAL: u32 = 0x80;
pub const ATTR_REPARSE_POINT: u32 = 0x400;
/// Cloud placeholders (OneDrive "online-only" and the like): their data is not on this disk.
/// OFFLINE | RECALL_ON_OPEN | RECALL_ON_DATA_ACCESS.
pub const ATTR_NOT_LOCAL: u32 = 0x1000 | 0x40000 | 0x400000;
/// Reparse tags of links (junctions, symbolic links) carry this bit.
pub const TAG_NAME_SURROGATE: u32 = 0x2000_0000;

pub const ERROR_FILE_NOT_FOUND: u32 = 2;
pub const ERROR_PATH_NOT_FOUND: u32 = 3;
pub const ERROR_ACCESS_DENIED: u32 = 5;
pub const ERROR_SHARING_VIOLATION: u32 = 32;
pub const ERROR_LOCK_VIOLATION: u32 = 33;

/// Seconds between 1601-01-01 (FILETIME) and 1970-01-01.
const EPOCH_DIFF_100NS: i64 = 116_444_736_000_000_000;

/// Null-terminated UTF-16 for a Win32 call. Long absolute paths get the `\\?\` prefix so that
/// folders deeper than MAX_PATH can still be read and cleaned.
pub fn wide_path(path: &Path) -> Vec<u16> {
    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    if wide.len() >= 240 && path.is_absolute() && !wide.starts_with(&[92, 92, 63, 92]) {
        let text: Vec<u16> = wide.iter().map(|&c| if c == 47 { 92 } else { c }).collect();
        wide = if text.starts_with(&[92, 92]) {
            // \\server\share -> \\?\UNC\server\share
            let mut prefixed: Vec<u16> = r"\\?\UNC".encode_utf16().collect();
            prefixed.extend_from_slice(&text[1..]);
            prefixed
        } else {
            let mut prefixed: Vec<u16> = r"\\?\".encode_utf16().collect();
            prefixed.extend_from_slice(&text);
            prefixed
        };
    }
    wide.push(0);
    wide
}

pub fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

pub fn from_wide(buffer: &[u16]) -> String {
    let end = buffer.iter().position(|&c| c == 0).unwrap_or(buffer.len());
    String::from_utf16_lossy(&buffer[..end])
}

fn filetime_seconds(low: u32, high: u32) -> f64 {
    let ticks = ((high as i64) << 32) | low as i64;
    (ticks - EPOCH_DIFF_100NS) as f64 / 1e7
}

fn error_code(error: &windows::core::Error) -> u32 {
    // HRESULT_FROM_WIN32 keeps the Win32 code in the low 16 bits.
    (error.code().0 as u32) & 0xFFFF
}

/// Attributes and times of a file or folder, as read from its directory entry.
#[derive(Debug, Clone)]
pub struct Entry {
    pub name: OsString,
    pub path: PathBuf,
    pub attributes: u32,
    pub size: u64,
    pub created: f64,
    pub modified: f64,
    /// Valid when `attributes` has ATTR_REPARSE_POINT.
    pub reparse_tag: u32,
}

impl Entry {
    pub fn is_dir(&self) -> bool {
        self.attributes & ATTR_DIRECTORY != 0
    }

    pub fn is_reparse(&self) -> bool {
        self.attributes & ATTR_REPARSE_POINT != 0
    }

    /// Junctions and symbolic links. Other reparse points (cloud placeholders, deduplicated
    /// files) hold real content.
    pub fn is_link(&self) -> bool {
        self.is_reparse() && (self.reparse_tag == 0 || self.reparse_tag & TAG_NAME_SURROGATE != 0)
    }

    pub fn name_lossy(&self) -> String {
        self.name.to_string_lossy().into_owned()
    }

    fn from_find(folder: &Path, data: &WIN32_FIND_DATAW) -> Option<Self> {
        let len = data
            .cFileName
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(data.cFileName.len());
        let name_units = &data.cFileName[..len];
        if name_units == [46] || name_units == [46, 46] {
            return None; // "." and ".."
        }
        let name = OsString::from_wide(name_units);
        Some(Self {
            path: folder.join(&name),
            name,
            attributes: data.dwFileAttributes,
            size: ((data.nFileSizeHigh as u64) << 32) | data.nFileSizeLow as u64,
            created: filetime_seconds(data.ftCreationTime.dwLowDateTime, data.ftCreationTime.dwHighDateTime),
            modified: filetime_seconds(data.ftLastWriteTime.dwLowDateTime, data.ftLastWriteTime.dwHighDateTime),
            reparse_tag: data.dwReserved0,
        })
    }
}

/// Why a path could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatError {
    NotFound,
    Denied,
    Other(u32),
}

impl StatError {
    fn from_code(code: u32) -> Self {
        match code {
            // Codes that mean "not found": missing file, folder, drive or share.
            2 | 3 | 15 | 53 | 67 | 123 | 161 => Self::NotFound,
            5 | 32 | 33 => Self::Denied,
            other => Self::Other(other),
        }
    }
}

/// The entry of `path` itself, never following a link at its end (like `os.lstat`).
pub fn lstat(path: &Path) -> Result<Entry, StatError> {
    let wide = wide_path(path);
    let mut data = WIN32_FILE_ATTRIBUTE_DATA::default();
    // SAFETY: `wide` is null-terminated and `data` is a valid, writable WIN32_FILE_ATTRIBUTE_DATA.
    let result = unsafe {
        GetFileAttributesExW(
            PCWSTR(wide.as_ptr()),
            GetFileExInfoStandard,
            (&mut data as *mut WIN32_FILE_ATTRIBUTE_DATA).cast(),
        )
    };
    match result {
        Ok(()) => {
            let mut entry = Entry {
                name: path.file_name().map(OsString::from).unwrap_or_default(),
                path: path.to_path_buf(),
                attributes: data.dwFileAttributes,
                size: ((data.nFileSizeHigh as u64) << 32) | data.nFileSizeLow as u64,
                created: filetime_seconds(data.ftCreationTime.dwLowDateTime, data.ftCreationTime.dwHighDateTime),
                modified: filetime_seconds(data.ftLastWriteTime.dwLowDateTime, data.ftLastWriteTime.dwHighDateTime),
                reparse_tag: 0,
            };
            if entry.is_reparse()
                && let Ok(found) = find_one(path)
            {
                entry.reparse_tag = found.reparse_tag;
            }
            Ok(entry)
        }
        Err(error) => {
            let code = error_code(&error);
            match StatError::from_code(code) {
                // Locked or protected files (pagefile.sys, hiberfil.sys): the directory entry
                // still answers.
                StatError::Denied => find_one(path),
                other => Err(other),
            }
        }
    }
}

/// The directory entry of one path (FindFirstFile on the name itself).
pub fn find_one(path: &Path) -> Result<Entry, StatError> {
    let wide = wide_path(path);
    let mut data = WIN32_FIND_DATAW::default();
    // SAFETY: `wide` is null-terminated; `data` is a writable WIN32_FIND_DATAW for FindExInfoBasic.
    let handle = unsafe {
        FindFirstFileExW(
            PCWSTR(wide.as_ptr()),
            FindExInfoBasic,
            (&mut data as *mut WIN32_FIND_DATAW).cast(),
            FindExSearchNameMatch,
            None,
            Default::default(),
        )
    };
    match handle {
        Ok(handle) => {
            // SAFETY: closes the search handle opened above, exactly once.
            let _ = unsafe { FindClose(handle) };
            let folder = path.parent().unwrap_or(path);
            let mut entry = Entry::from_find(folder, &data).ok_or(StatError::NotFound)?;
            entry.path = path.to_path_buf();
            Ok(entry)
        }
        Err(error) => Err(StatError::from_code(error_code(&error))),
    }
}

/// Every entry of a folder (without "." and ".."), with sizes, times and reparse tags read from
/// the listing itself: no file is opened.
pub fn read_folder(folder: &Path) -> Result<Vec<Entry>, StatError> {
    let pattern = folder.join("*");
    let wide = wide_path(&pattern);
    let mut data = WIN32_FIND_DATAW::default();
    // SAFETY: `wide` is null-terminated; `data` is a writable WIN32_FIND_DATAW for FindExInfoBasic.
    let handle = unsafe {
        FindFirstFileExW(
            PCWSTR(wide.as_ptr()),
            FindExInfoBasic,
            (&mut data as *mut WIN32_FIND_DATAW).cast(),
            FindExSearchNameMatch,
            None,
            FIND_FIRST_EX_LARGE_FETCH,
        )
    };
    let handle = match handle {
        Ok(handle) => handle,
        Err(error) => {
            let code = error_code(&error);
            // An empty drive root has no "." entries: nothing found is not an error there.
            return if code == ERROR_FILE_NOT_FOUND {
                Ok(Vec::new())
            } else {
                Err(StatError::from_code(code))
            };
        }
    };
    let mut out = Vec::new();
    loop {
        if let Some(entry) = Entry::from_find(folder, &data) {
            out.push(entry);
        }
        // SAFETY: `handle` is the open search handle; `data` is writable.
        if unsafe { FindNextFileW(handle, &mut data) }.is_err() {
            break;
        }
    }
    // SAFETY: closes the search handle opened above, exactly once.
    let _ = unsafe { FindClose(handle) };
    Ok(out)
}

/// A handle that closes itself.
pub struct OwnedHandle(pub HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        // SAFETY: the handle came from CreateFileW and is closed only here.
        let _ = unsafe { CloseHandle(self.0) };
    }
}

/// Opens a file or folder with every share mode. Returns the Win32 error code on failure.
pub fn open(path: &Path, access: u32, flags: u32) -> Result<OwnedHandle, u32> {
    let wide = wide_path(path);
    // SAFETY: `wide` is null-terminated; no security attributes or template handle are passed.
    let handle = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAGS_AND_ATTRIBUTES(flags),
            None,
        )
    };
    handle.map(OwnedHandle).map_err(|error| error_code(&error))
}

/// Real path of an open file or folder (links resolved), normalised for comparison.
pub fn final_path(handle: &OwnedHandle) -> Option<String> {
    final_path_exact(handle.0).map(|path| normcase(&path))
}

/// Real path of an open handle as Windows writes it (links in its folders resolved, short names
/// expanded, the case on disk), without the `\\?\` prefix; `\\server\share\…` for a network path.
pub fn final_path_exact(handle: HANDLE) -> Option<String> {
    let mut buffer = vec![0u16; 32768];
    // SAFETY: `handle` is open and `buffer` is a writable slice of the given length.
    let length = unsafe { GetFinalPathNameByHandleW(handle, &mut buffer, VOLUME_NAME_DOS) } as usize;
    if length == 0 || length >= buffer.len() {
        return None;
    }
    let path = String::from_utf16_lossy(&buffer[..length]);
    Some(if let Some(rest) = path.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = path.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        path
    })
}

/// A path as Windows compares it: forward slashes become backslashes, everything lower case.
pub fn normcase(path: &str) -> String {
    path.replace('/', "\\").to_lowercase()
}

/// Keeps Windows from asking to insert a disk while an empty drive is queried.
pub struct NoErrorDialogs(THREAD_ERROR_MODE);

impl NoErrorDialogs {
    /// Until the value is dropped, on this thread.
    pub fn begin() -> Self {
        let mut old = THREAD_ERROR_MODE(0);
        // SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX.
        // SAFETY: changes only the calling thread's error mode; `old` is writable.
        let _ = unsafe { SetThreadErrorMode(THREAD_ERROR_MODE(0x1 | 0x8000), Some(&mut old)) };
        Self(old)
    }
}

impl Drop for NoErrorDialogs {
    fn drop(&mut self) {
        // SAFETY: restores the error mode saved in `begin` for this same thread.
        let _ = unsafe { SetThreadErrorMode(self.0, None) };
    }
}

/// True when something is at `path` (a link counts, whatever it points to).
pub fn exists(path: &Path) -> bool {
    lstat(path).is_ok()
}
