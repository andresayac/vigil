//! Helpers shared by the tests of every crate. A development dependency only: nothing here is part
//! of the app, and nothing here changes the computer outside temporary folders.

#![cfg(windows)]

pub mod fuzz;
pub mod profile;
pub mod tree;

pub use profile::FakeProfile;
pub use tree::{TempTree, junction};
