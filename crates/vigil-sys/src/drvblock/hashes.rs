//! Authenticode hashes of a driver file, and what the watch already knows.

use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::File;
use std::io::Read;
use std::sync::{Mutex, PoisonError};

use super::policy::{Hit, Rules, modified_ms};
use super::{MAX_DRIVER_BYTES, MAX_DRIVERS};

/// The Authenticode hashes of a PE file: what code integrity policies list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthHashes {
    pub sha1: [u8; 20],
    pub sha256: [u8; 32],
}

fn le_u16(buf: &[u8], at: usize) -> Option<u16> {
    buf.get(at..at + 2).map(|b| u16::from_le_bytes([b[0], b[1]]))
}

fn le_u32(buf: &[u8], at: usize) -> Option<u32> {
    buf.get(at..at + 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

/// The byte ranges the Authenticode hash covers in a PE file of `len` bytes whose first bytes are
/// `head`: the whole file except its checksum field, the certificate table entry and the
/// certificate table itself. `None` when it is not a PE file, or its headers are not within `head`.
fn authenticode_ranges(head: &[u8], len: usize) -> Option<Vec<(usize, usize)>> {
    if head.get(..2)? != b"MZ" {
        return None;
    }
    let header = le_u32(head, 0x3c)? as usize;
    if head.get(header..header.checked_add(4)?)? != b"PE\0\0" {
        return None;
    }
    let optional = header.checked_add(24)?;
    let directories = match le_u16(head, optional)? {
        0x10b => optional + 96,
        0x20b => optional + 112,
        _ => return None,
    };
    let checksum = optional + 64;
    let count = le_u32(head, directories.checked_sub(4)?)?;
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    if count > 4 {
        let security = directories + 4 * 8;
        let offset = le_u32(head, security)? as usize;
        let size = le_u32(head, security + 4)? as usize;
        let end = if offset != 0 && size != 0 && offset.checked_add(size)? <= len && offset > security + 8 {
            offset
        } else {
            len
        };
        if security + 8 > end || checksum + 4 > security {
            return None;
        }
        ranges.extend([(0, checksum), (checksum + 4, security), (security + 8, end)]);
    } else {
        if checksum + 4 > len {
            return None;
        }
        ranges.extend([(0, checksum), (checksum + 4, len)]);
    }
    Some(ranges)
}

/// The Authenticode hashes of a PE image held in memory. `None` when it is not a PE file.
pub fn authenticode(pe: &[u8]) -> Option<AuthHashes> {
    let mut sha1 = sha1_smol::Sha1::new();
    let mut sha256 = Sha256::new();
    for (start, end) in authenticode_ranges(pe, pe.len())? {
        let part = pe.get(start..end)?;
        sha1.update(part);
        sha256.update(part);
    }
    Some(AuthHashes {
        sha1: sha1.digest().bytes(),
        sha256: sha256.finalize().into(),
    })
}

/// The first bytes of a driver file that are read to find its headers.
const HEAD_BYTES: usize = 64 * 1024;

/// The rest of the file is hashed this many bytes at a time, so memory does not grow with it.
pub(super) const CHUNK_BYTES: usize = 256 * 1024;

/// A driver file hashed a piece at a time: `None` when it cannot be read, is not a PE file, or
/// changed size while it was read. Very large files are skipped.
pub fn file_hashes(path: &str) -> Option<AuthHashes> {
    use std::io::{Seek, SeekFrom};
    let mut file = File::open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > MAX_DRIVER_BYTES {
        return None;
    }
    let len = meta.len() as usize;
    let mut head = vec![0u8; len.min(HEAD_BYTES)];
    file.read_exact(&mut head).ok()?;
    let ranges = authenticode_ranges(&head, len)?;
    let mut sha1 = sha1_smol::Sha1::new();
    let mut sha256 = Sha256::new();
    let mut buffer = vec![0u8; CHUNK_BYTES];
    for (start, end) in ranges {
        file.seek(SeekFrom::Start(start as u64)).ok()?;
        let mut left = end.checked_sub(start)?;
        while left > 0 {
            let want = left.min(buffer.len());
            file.read_exact(&mut buffer[..want]).ok()?;
            sha1.update(&buffer[..want]);
            sha256.update(&buffer[..want]);
            left -= want;
        }
    }
    (file.metadata().ok()?.len() as usize == len).then(|| AuthHashes {
        sha1: sha1.digest().bytes(),
        sha256: sha256.finalize().into(),
    })
}

/// A file's original name from its version resource.
pub fn original_name(path: &str) -> Option<String> {
    crate::version::VersionInfo::read(path)?.text("OriginalFilename")
}

/// What the watch keeps about one driver file: its hashes (`None`: not a readable PE file) and its
/// original file name (read only when the policy has name rules).
type Fingerprinted = (Option<AuthHashes>, Option<String>);

/// A driver file as the watch knows it: lower-case path, size, time, and whether its name was read.
type FileKey = (String, u64, i64, bool);

/// The watch's driver files already hashed, by path, size and time.
static WATCH_CACHE: Mutex<Option<HashMap<FileKey, Fingerprinted>>> = Mutex::new(None);

/// Whether the background hashing thread is running.
static WARMING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn file_key(path: &str, with_name: bool) -> Option<FileKey> {
    let meta = std::fs::metadata(path).ok()?;
    Some((path.to_lowercase(), meta.len(), modified_ms(&meta), with_name))
}

/// The blocklist verdict for each driver file, for the watch, or `None` while some of them are
/// still being hashed. Hashing never runs on the caller's thread: files not hashed yet (new ones,
/// or ones that changed since) are handed to one background thread that hashes them one at a time,
/// a bounded piece at a time; the watch reads the verdicts on a later round. A file that cannot be
/// read gives `None` in its place.
pub fn watch_hits(rules: &Rules, paths: &[String]) -> Option<Vec<Option<Hit>>> {
    let with_name = rules.has_name_rules();
    let keys: Vec<Option<FileKey>> = paths.iter().map(|p| file_key(p, with_name)).collect();
    let missing: Vec<(String, FileKey)> = {
        let mut cache = WATCH_CACHE.lock().unwrap_or_else(PoisonError::into_inner);
        let map = cache.get_or_insert_with(HashMap::new);
        paths
            .iter()
            .zip(&keys)
            .filter_map(|(path, key)| key.as_ref().map(|k| (path, k)))
            .filter(|(_, key)| !map.contains_key(*key))
            .map(|(path, key)| (path.clone(), key.clone()))
            .collect()
    };
    if !missing.is_empty() {
        warm(missing);
        return None;
    }
    let cache = WATCH_CACHE.lock().unwrap_or_else(PoisonError::into_inner);
    let map = cache.as_ref()?;
    Some(
        keys.iter()
            .map(|key| {
                let (hashes, name) = map.get(key.as_ref()?)?;
                rules.check(hashes.as_ref()?, name.as_deref())
            })
            .collect(),
    )
}

/// Starts the background thread that hashes `missing`, unless one is already running (it will be
/// asked again on the next round for whatever it did not do).
fn warm(missing: Vec<(String, FileKey)>) {
    use std::sync::atomic::Ordering;
    if WARMING.swap(true, Ordering::AcqRel) {
        return;
    }
    let started = std::thread::Builder::new()
        .name("vigil-driver-hashes".into())
        .spawn(move || {
            for (path, key) in missing.into_iter().take(MAX_DRIVERS) {
                let found = (file_hashes(&path), if key.3 { original_name(&path) } else { None });
                let mut cache = WATCH_CACHE.lock().unwrap_or_else(PoisonError::into_inner);
                let map = cache.get_or_insert_with(HashMap::new);
                if map.len() > 8 * MAX_DRIVERS {
                    map.clear();
                }
                map.insert(key, found);
            }
            WARMING.store(false, Ordering::Release);
        });
    if started.is_err() {
        WARMING.store(false, Ordering::Release);
    }
}
