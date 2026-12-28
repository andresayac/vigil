//! Moving a file to quarantine and back.

use crate::engine::Outcome;
use crate::error::Result;
use crate::params::Params;
use crate::quarantine::{self};
use crate::store::Store;

pub(super) fn op_file_quarantine(p: Params<'_>, store: &Store, _id: &str) -> Result<Outcome> {
    let path = p.req_str("path")?;
    quarantine::quarantine_file(&path, store, &p.str_or_empty("reason"), p.flag_or("kill", true), true)
}

pub(super) fn undo_file_quarantine(u: Params<'_>, store: &Store) -> Result<String> {
    quarantine::restore_quarantined(&u.req_str("quarantine_id")?, store)
}
