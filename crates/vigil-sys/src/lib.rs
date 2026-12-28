//! Windows access layer for Vigil: running processes, live system metrics, network
//! connections and elevation.
//!
//! Everything here only reads the system (apart from `elevation::relaunch_elevated`, which
//! starts a new copy of the app after the user accepts the UAC prompt). Data structs derive
//! `serde::Serialize` with camelCase field names: the desktop UI consumes them as JSON.
#![cfg(windows)]

mod error;
#[cfg(test)]
mod fuzz_tests;
mod nt;
pub mod paths;
mod util;
mod version;
pub mod wmi;
mod worker;
mod xml;

pub mod accounts;
pub mod apps;
pub mod bits;
pub mod bootimpact;
pub mod certs;
pub mod cpusets;
pub mod defender;
pub mod drvblock;
pub mod elevation;
pub mod files;
pub mod firewall;
pub mod folders;
pub mod hooks;
pub mod inspect;
pub mod location;
pub mod metrics;
pub mod net;
pub mod netcfg;
pub mod packages;
pub mod posture;
pub mod power;
pub mod process;
pub mod programs;
pub mod reliability;
pub mod restore;
pub mod services;
pub mod signature;
pub mod signins;
pub mod size;
pub mod startup;
pub mod svcsec;
pub mod system;
pub mod tasks;
pub mod updates;
pub mod watchlog;

pub use error::SysError;
