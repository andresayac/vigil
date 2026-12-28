//! From the raw inventory to evaluated entities.
//!
//! An "entity" is the file (or the command) that actually decides what runs. Every way it
//! shows up on the system (processes, services, tasks, startup entries) is gathered into
//! it, so it is judged once and with the full context.

use serde_json::{Map, Value};

mod entities;
mod hashes;
mod references;
#[cfg(test)]
mod tests;

pub(crate) use entities::evaluate_entities;
pub use entities::signature_text;
pub(crate) use hashes::add_hashes;
pub(crate) use references::{Aux, Ref, build_references, needed_paths};

pub(crate) type Files = Map<String, Value>;

fn map(pairs: Vec<(&str, Value)>) -> Map<String, Value> {
    pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect()
}
