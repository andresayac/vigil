use std::fmt;

/// What went wrong, so callers can react (for example, tell "not a full path" from a Windows
/// failure) without parsing messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MaintErrorKind {
    /// A path argument was empty, relative or malformed.
    InvalidPath,
    /// A path that should exist does not.
    NotFound,
    /// The operation does not apply there (a network location, a system folder).
    Unsupported,
    /// A Windows call failed.
    Windows,
    /// The hardware collector failed or produced unreadable output.
    Collector,
}

/// An error with a message that can be shown to the user as is.
#[derive(Debug, Clone)]
pub struct MaintError {
    pub kind: MaintErrorKind,
    pub message: String,
}

impl MaintError {
    pub(crate) fn new(kind: MaintErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }
}

impl fmt::Display for MaintError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for MaintError {}
