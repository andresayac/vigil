//! Sign-in history from the event logs: successful and failed sign-ins, lockouts, accounts created
//! or deleted, group changes, a cleared security log, and Remote Desktop connections. Read-only,
//! through the Event Log API (the same reader as the Reliability page).
//!
//! The Security log needs administrator rights; the Remote Desktop logs can often be read without
//! them. Everything is aggregated here (per day, per source address, per account) and turned into
//! warnings with a code; the app words them. Addresses are classified by a function the caller
//! passes, so this crate needs no address tables.

use serde::{Deserialize, Serialize};

mod parse;
mod read;
mod summary;
#[cfg(test)]
mod tests;

pub use parse::{event_from_xml, failure_reason, logon_name};
pub use read::read;
pub use summary::{summarize, warnings};

pub const DEFAULT_DAYS: u32 = 30;
pub const MAX_DAYS: u32 = 90;
const DAY_MS: i64 = 86_400_000;
/// Events kept in the answer (the newest); the counts use every event read.
const MAX_EVENTS: usize = 2000;
/// Failures from one address before it counts as password guessing.
pub const GUESSING_FAILURES: u32 = 10;
/// Different account names tried before it counts as guessing names.
pub const GUESSING_NAMES: usize = 5;
/// Events of one Remote Desktop sign-in (authentication, sign-in, session) this close are one sign-in.
const SAME_SIGNIN_MS: i64 = 2 * 60 * 1000;

pub const SECURITY_LOG: &str = "Security";
pub const RDP_AUTH_LOG: &str = "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational";
pub const RDP_SESSION_LOG: &str = "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational";

/// One sign-in event.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct SigninEvent {
    /// "<log>:<record id>".
    pub id: String,
    /// Local ISO time.
    pub time: String,
    pub time_ms: i64,
    /// "success", "failure", "lockout", "created", "deleted", "member_added", "member_removed",
    /// "log_cleared", "remote_auth" (1149), "remote_logon" (21), "remote_reconnect" (25) or
    /// "session_logon" (21 at this computer).
    pub kind: String,
    pub event_id: u32,
    pub log: String,
    /// The account signed in (or tried, or changed): "DOMAIN\name" as recorded.
    pub account: String,
    pub sid: String,
    /// The Windows logon type (2 interactive, 3 network, 10 Remote Desktop...); 0 when none.
    pub logon_type: u32,
    /// "interactive", "network", "unlock", "remote", "cached", "batch", "service" or "other".
    pub logon: String,
    /// The source address ("" when the event names none, as for sign-ins at this computer).
    pub address: String,
    /// The address is on the internet (not a local or private network).
    pub public: bool,
    pub workstation: String,
    pub process: String,
    /// Failures: "bad_password", "no_such_user", "locked", "disabled", "expired",
    /// "password_expired", "must_change", "not_allowed", "clock" or "other".
    pub reason: String,
    /// The NTSTATUS code of a failure (`0xC000006A`).
    pub status: String,
    /// Group changes: the group and the member.
    pub group: String,
    pub group_sid: String,
    pub member: String,
    pub member_sid: String,
    /// Who made a change (account created or deleted, group change, log cleared).
    pub by: String,
}

/// Successful and failed sign-ins of one day.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Day {
    /// `YYYY-MM-DD` (local).
    pub date: String,
    pub success: u32,
    pub failure: u32,
}

/// Failed sign-ins from one address ("" for this computer).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Source {
    pub address: String,
    pub public: bool,
    pub count: u32,
    /// The account names tried most, up to five.
    pub accounts: Vec<String>,
    pub account_count: u32,
    pub first: String,
    pub last: String,
}

/// Failed sign-ins for one account name.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct AccountFailures {
    pub account: String,
    pub count: u32,
    pub sources: u32,
    pub last: String,
}

/// One sign-in from another computer (its events merged).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct RemoteSignin {
    pub time: String,
    pub time_ms: i64,
    pub account: String,
    pub address: String,
    pub public: bool,
    /// "remote_desktop" or "network".
    pub how: String,
    pub events: Vec<String>,
}

/// Something worth a look, with a code the app words.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Warning {
    /// "guessing_address", "guessing_names", "internet_signin", "log_cleared", "admin_added",
    /// "account_created", "lockouts", "no_password_required", "guest_enabled",
    /// "builtin_admin_enabled" or "unknown_admin".
    pub code: String,
    /// "bad", "warn" or "info".
    pub severity: String,
    /// An address, an account or a member, depending on the code.
    pub subject: String,
    pub detail: String,
    pub count: u32,
    /// The events behind it (ids), to show them.
    pub events: Vec<String>,
}

/// The sign-in history of the last `days` days.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Signins {
    pub days: u32,
    /// Unix ms of the read.
    pub read_ms: i64,
    /// Newest first, at most [`MAX_EVENTS`].
    pub events: Vec<SigninEvent>,
    pub daily: Vec<Day>,
    pub success: u32,
    pub failure: u32,
    pub sources: Vec<Source>,
    pub failed_accounts: Vec<AccountFailures>,
    pub remote: Vec<RemoteSignin>,
    /// The Security log could be read (it needs administrator rights).
    pub security_readable: bool,
    /// Logs that exist but could not be read.
    pub unread_logs: Vec<String>,
    /// A log had more events than are read.
    pub truncated: bool,
}
