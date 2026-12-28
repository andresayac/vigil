//! The hosts file: which names it redirects.

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use vigil_i18n::tr;

use super::fingerprint::HostsPrint;
use super::read::{modified_ms, windows_folder};
use super::{Alert, alert};

/// The hosts file is read up to this size.
const MAX_HOSTS: u64 = 4 * 1024 * 1024;

pub(super) fn hosts_path() -> PathBuf {
    windows_folder().join(r"System32\drivers\etc\hosts")
}

/// FNV-1a, as hex: enough to see that the file's contents changed.
pub(super) fn short_hash(bytes: &[u8]) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    format!("{hash:016x}")
}

/// The names a hosts file redirects (lower case) -> the address; `localhost` names are left out.
pub fn hosts_redirects(text: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or_default();
        let mut parts = line.split_whitespace();
        let Some(address) = parts.next() else { continue };
        if address.parse::<std::net::IpAddr>().is_err() {
            continue;
        }
        for name in parts {
            let name = name.to_lowercase();
            if matches!(
                name.as_str(),
                "localhost" | "localhost.localdomain" | "ip6-localhost" | "ip6-loopback" | "broadcasthost"
            ) {
                continue;
            }
            out.entry(name).or_insert_with(|| address.to_string());
        }
    }
    out
}

/// The hosts file's print; `None` when it cannot be read. When its size and time match `previous`,
/// the file is not read again.
pub(super) fn read_hosts(path: &Path, previous: Option<&HostsPrint>) -> Option<HostsPrint> {
    let meta = match std::fs::metadata(path) {
        Ok(meta) => meta,
        // No hosts file at all: nothing is redirected.
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Some(HostsPrint::default()),
        Err(_) => return None,
    };
    let (size, modified) = (meta.len(), modified_ms(&meta));
    if let Some(before) = previous
        && before.size == size
        && before.modified == modified
    {
        return Some(before.clone());
    }
    let mut bytes = Vec::new();
    {
        use std::io::Read;
        let file = std::fs::File::open(path).ok()?;
        file.take(MAX_HOSTS).read_to_end(&mut bytes).ok()?;
    }
    Some(HostsPrint {
        size,
        modified,
        hash: short_hash(&bytes),
        redirects: hosts_redirects(&String::from_utf8_lossy(&bytes)),
    })
}

/// Security, update and banking names malware redirects (to block updates or show fake sites).
const SENSITIVE_HOSTS: [&str; 18] = [
    "microsoft.com",
    "windowsupdate",
    "windows.com",
    "live.com",
    "defender",
    "virustotal",
    "malwarebytes",
    "kaspersky",
    "eset.com",
    "avast",
    "avg.com",
    "bitdefender",
    "norton",
    "mcafee",
    "sophos",
    "trendmicro",
    "paypal",
    "bank",
];

fn blocking_address(address: &str) -> bool {
    matches!(address, "0.0.0.0" | "127.0.0.1" | "::" | "::1" | "::0")
}

pub fn hosts_alert(old: &HostsPrint, new: &HostsPrint) -> Option<Alert> {
    if old.hash == new.hash && !old.hash.is_empty() {
        return None;
    }
    let added: Vec<(&String, &String)> = new
        .redirects
        .iter()
        .filter(|(name, address)| old.redirects.get(*name) != Some(*address))
        .collect();
    if added.is_empty() {
        return None;
    }
    let sensitive = added
        .iter()
        .any(|(name, _)| SENSITIVE_HOSTS.iter().any(|s| name.contains(s)));
    let blocking_only = added.iter().all(|(_, address)| blocking_address(address));
    let severity = if sensitive {
        "critical"
    } else if blocking_only {
        "info"
    } else {
        "warning"
    };
    let mut names: Vec<&str> = added.iter().take(3).map(|(name, _)| name.as_str()).collect();
    let more = added.len().saturating_sub(names.len());
    let shown_more = tr!("and {0} more", more);
    if more > 0 {
        names.push(&shown_more);
    }
    let mut addresses: Vec<&str> = added.iter().map(|(_, address)| address.as_str()).collect();
    addresses.sort_unstable();
    addresses.dedup();
    Some(alert(
        "hosts",
        severity,
        "alerts",
        tr!("The hosts file now redirects {0}", names.join(", ")),
        tr!(
            "These names now lead to {0} instead of their real servers. Malware does this to block security updates or to send you to fake sites; ad blockers do it too.",
            addresses.join(", ")
        ),
    ))
}
