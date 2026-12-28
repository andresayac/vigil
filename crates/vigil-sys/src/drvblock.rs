//! Microsoft's vulnerable driver blocklist, read offline from the copy Windows keeps.
//!
//! Attackers bring a signed but flawed driver along, load it, and use its flaw to switch off
//! security software ("bring your own vulnerable driver"). Microsoft lists such drivers in a code
//! integrity policy that Windows ships and updates: `System32\CodeIntegrity\driversipolicy.p7b`.
//! It is a PKCS#7 signed message whose content is a binary SIPolicy. The format is not documented
//! by Microsoft, but its layout is stable and well studied; the reader below is bounded and
//! refuses anything that does not look exactly like it.
//!
//! The list is used only when its signature verifies and its certificate chain ends, offline, at
//! one of Microsoft's product roots (state "microsoft"). Anything else ("intact", "invalid",
//! "unknown") is reported and never used to accuse a driver: a policy file planted by someone
//! with write access to the Windows folder must not make Vigil offer to disable a security
//! product's driver. The rules are read from the content the signature check returns, so they
//! are exactly the signed bytes.
//!
//! What is used:
//! - the deny rules that name a file by hash: the Authenticode SHA-1 and SHA-256 of the driver
//!   (the policy also lists page hashes, which never match a whole-file hash and are harmless);
//! - the deny rules that name a file by its original file name with the version
//!   65535.65535.65535.65535, which the list uses for "every version of this file".
//!
//! What is not used, only counted: deny-by-name rules with another version (they cover a range of
//! versions whose exact reading is not documented; matching them by name alone would accuse a
//! fixed version), and the rules that deny a signer for some file names and versions (matching
//! them needs the certificates' TBS hashes and version ranges kept in later parts of the policy).
//!
//! Nothing is sent anywhere and nothing is executed: the policy is parsed as data, its signature
//! is checked with the certificates it carries and the local stores only (no URL retrieval), and
//! driver files are only read, a bounded piece at a time, to hash them.

mod drivers;
mod hashes;
mod policy;
#[cfg(test)]
mod tests;

pub use drivers::{BlockedEvent, Match, Report, blocked_event, blocked_events, check_drivers, loaded_drivers, scan};
pub use hashes::{AuthHashes, authenticode, file_hashes, original_name, watch_hits};
pub use policy::{
    Hit, Policy, PolicyInfo, Rules, Signature, installed_policy, parse_policy, pkcs7_content, read_policy,
    read_policy_at, signature, verify, windows_dir,
};

/// The policy file, relative to the Windows folder.
pub const POLICY_FILE: &str = r"System32\CodeIntegrity\driversipolicy.p7b";

const MAX_POLICY_BYTES: u64 = 16 * 1024 * 1024;
const MAX_DRIVER_BYTES: u64 = 64 * 1024 * 1024;
const MAX_RULES: u32 = 200_000;
const MAX_NAME_BYTES: u32 = 64 * 1024;
const MAX_HASH_BYTES: u32 = 64;
/// At most this many driver files are hashed in one scan.
const MAX_DRIVERS: usize = 4000;
/// At most this many blocked-driver events are kept.
const MAX_EVENTS: usize = 50;
