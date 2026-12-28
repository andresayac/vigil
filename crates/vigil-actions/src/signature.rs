//! Live signature checks: the scan's data may be stale by the time something is changed.

pub use vigil_sys::signature::SignatureInfo;

/// Reads a file's signature and version information now.
pub fn verify_signature(path: &str) -> SignatureInfo {
    match crate::testing::signature() {
        Some(check) => check(path),
        None => vigil_sys::signature::read(path),
    }
}

/// [`verify_signature`] for many files at once, in the same order.
pub fn verify_signatures(paths: &[String]) -> Vec<SignatureInfo> {
    match crate::testing::signature() {
        Some(check) => paths.iter().map(|path| check(path)).collect(),
        None => vigil_sys::signature::read_many(paths, &std::sync::atomic::AtomicBool::new(false))
            .into_iter()
            .map(Option::unwrap_or_default)
            .collect(),
    }
}
