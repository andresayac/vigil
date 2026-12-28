//! SHA-256 of the files worth looking up.

use crate::cmdline::is_remote_path;
use crate::lenient::Get;
use crate::model::Item;
use crate::rules::file_exists;
use sha2::{Digest, Sha256};
use std::io::Read;

fn sha256_file(path: &str, limit: u64) -> Option<String> {
    if is_remote_path(path) {
        return None;
    }
    let metadata = std::fs::metadata(path).ok()?;
    if metadata.len() > limit {
        return None;
    }
    let mut file = std::fs::File::open(path).ok()?;
    let mut digest = Sha256::new();
    let mut buffer = vec![0u8; 1024 * 1024];
    loop {
        let read = file.read(&mut buffer).ok()?;
        if read == 0 {
            break;
        }
        digest.update(&buffer[..read]);
    }
    Some(digest.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

/// Computes the SHA-256 of the files that are not trusted (to look them up on VirusTotal).
pub(crate) fn add_hashes(items: &mut [Item]) -> usize {
    let targets: Vec<&mut Item> = items
        .iter_mut()
        .filter(|item| {
            item.kind == "executable"
                && !item.trusted
                && item.path.as_deref().is_some_and(|p| !p.is_empty())
                && file_exists(item.file.as_ref())
                && (item
                    .file
                    .as_ref()
                    .is_some_and(|i| i.at("sig_status").as_str() != Some("Valid"))
                    || item.score >= 15)
        })
        .collect();
    let chunk = targets.len().div_ceil(4).max(1);
    let mut targets = targets;
    std::thread::scope(|scope| {
        for part in targets.chunks_mut(chunk) {
            scope.spawn(move || {
                for item in part.iter_mut() {
                    item.sha256 = item.path.as_deref().and_then(|p| sha256_file(p, 512 * 1024 * 1024));
                }
            });
        }
    });
    targets.iter().filter(|item| item.sha256.is_some()).count()
}
