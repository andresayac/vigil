//! What the pages show about a program's signature: one word and who signed it (read-only).

use std::collections::{HashMap, HashSet};
use std::sync::{LazyLock, Mutex, PoisonError};
use std::time::SystemTime;

use serde::Serialize;
use vigil_actions::SignatureInfo;

/// The most files one request checks.
const MAX_FILES: usize = 256;

/// The signature of one file, as a page shows it.
#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct FileSignature {
    /// "valid", "unsigned", "broken", "untrusted", "missing" or "unknown".
    pub status: String,
    pub signer: String,
}

impl From<SignatureInfo> for FileSignature {
    fn from(info: SignatureInfo) -> Self {
        let status = match (info.exists, info.sig_status.as_deref()) {
            (Some(false), _) => "missing",
            (_, Some("Valid")) => "valid",
            (_, Some("NotSigned")) => "unsigned",
            (_, Some("HashMismatch")) => "broken",
            (_, Some("NotTrusted")) => "untrusted",
            _ => "unknown",
        };
        Self {
            status: status.into(),
            signer: info.signer.unwrap_or_default(),
        }
    }
}

/// A file as it was when it was checked: its size and when it was last written.
type Version = Option<(u64, SystemTime)>;

/// What this session already checked, by lower-case path: an updated program is checked again.
static CHECKED: LazyLock<Mutex<HashMap<String, (Version, FileSignature)>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn version(path: &str) -> Version {
    let found = std::fs::metadata(path).ok()?;
    Some((found.len(), found.modified().ok()?))
}

/// The signatures of `paths`, leaving out every path that is not in `known` (lower case): a page
/// only asks about the files of its own live list. Slow the first time: call it off the UI thread.
pub fn of_files(paths: Vec<String>, known: &HashSet<String>) -> HashMap<String, FileSignature> {
    let mut out = HashMap::new();
    let mut todo: Vec<(String, Version)> = Vec::new();
    for path in paths.into_iter().take(MAX_FILES) {
        let key = path.to_lowercase();
        if !known.contains(&key) {
            continue;
        }
        let now = version(&path);
        let checked = CHECKED.lock().unwrap_or_else(PoisonError::into_inner);
        match checked.get(&key) {
            Some((then, found)) if now.is_some() && *then == now => {
                out.insert(path, found.clone());
            }
            _ => todo.push((path, now)),
        }
    }
    let (paths, versions): (Vec<String>, Vec<Version>) = todo.into_iter().unzip();
    let found = vigil_actions::verify_signatures(&paths);
    let mut checked = CHECKED.lock().unwrap_or_else(PoisonError::into_inner);
    for ((path, version), info) in paths.into_iter().zip(versions).zip(found) {
        let signature = FileSignature::from(info);
        checked.insert(path.to_lowercase(), (version, signature.clone()));
        out.insert(path, signature);
    }
    out
}

/// Who signed a file, when its signature is valid. Used to tell the user which program serves a
/// local model.
pub fn valid_signer(path: &str) -> Option<String> {
    let info = vigil_actions::verify_signature(path);
    if info.sig_status.as_deref() != Some("Valid") {
        return None;
    }
    info.signer
        .filter(|s| !s.trim().is_empty())
        .or(info.signer_subject)
        .filter(|s| !s.trim().is_empty())
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::rc::Rc;

    use super::*;

    #[test]
    fn only_known_files_are_checked_and_again_only_when_they_change() {
        let file = std::env::temp_dir().join(format!("vigil-signatures-{}.exe", std::process::id()));
        std::fs::write(&file, b"MZ").expect("file");
        let path = file.display().to_string();
        let checks = Rc::new(Cell::new(0));
        let counter = checks.clone();
        vigil_actions::testing::set_signature(Some(Rc::new(move |_: &str| {
            counter.set(counter.get() + 1);
            SignatureInfo {
                exists: Some(true),
                sig_status: Some("NotSigned".into()),
                ..Default::default()
            }
        })));
        let known = HashSet::from([path.to_lowercase()]);
        let ask = || of_files(vec![path.clone(), r"C:\Windows\explorer.exe".into()], &known);
        let first = ask();
        assert_eq!((first.len(), first[&path].status.as_str()), (1, "unsigned"));
        assert_eq!((ask(), checks.get()), (first, 1));
        std::fs::write(&file, b"MZ and more").expect("file");
        ask();
        assert_eq!(checks.get(), 2);
        vigil_actions::testing::set_signature(None);
        let _ = std::fs::remove_file(&file);
    }

    #[test]
    fn one_word_per_signature() {
        let word = |exists: Option<bool>, status: Option<&str>| {
            FileSignature::from(SignatureInfo {
                exists,
                sig_status: status.map(String::from),
                ..Default::default()
            })
            .status
        };
        assert_eq!(word(Some(true), Some("Valid")), "valid");
        assert_eq!(word(Some(true), Some("NotSigned")), "unsigned");
        assert_eq!(word(Some(true), Some("HashMismatch")), "broken");
        assert_eq!(word(Some(true), Some("NotTrusted")), "untrusted");
        assert_eq!(word(Some(true), Some("Error")), "unknown");
        assert_eq!(word(Some(false), None), "missing");
        assert_eq!(word(None, None), "unknown");
    }
}
