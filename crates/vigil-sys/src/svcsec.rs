//! Who may change a service, and entries hidden from the lists Windows shows. READ-ONLY: security
//! descriptors, registry values and folder listings are read, nothing is changed.
//!
//! - **Permissions.** A service that runs as SYSTEM (or LocalService, NetworkService, a driver)
//!   is a way to administrator rights when a standard user can change it: its configuration
//!   (the service object), its program or the folder it runs from, its registry key, or a folder
//!   where an unquoted path with spaces lets Windows run another program first.
//! - **Hidden services.** A service key the Service Control Manager does not list: its security
//!   descriptor denies even reading it, or it was written to the registry behind the SCM's back.
//! - **Hidden scheduled tasks.** A task in the task cache or in `System32\Tasks` that the Task
//!   Scheduler API does not return, typically because its `SD` value was deleted.
//!
//! The evaluation of a DACL ([`granted`]) is a pure function over [`Ace`] lists, so it is tested
//! with security descriptors built from SDDL strings, never with the real system's.

mod descriptors;
mod hidden;
mod keys;
mod rights;
#[cfg(test)]
mod tests;
mod weak;

pub use descriptors::{Descriptor, Presence, file_descriptor, handle_descriptor, parse_descriptor, parse_sddl};
pub use hidden::{
    HiddenService, HiddenTask, HiddenTasks, TreeEntry, compare_services, compare_tasks, hidden_services, hidden_tasks,
    parse_actions,
};
pub use keys::{ServiceKey, image_file, service_keys, unquoted_candidates};
pub use rights::{Ace, Dacl, Object, STANDARD_USERS, denies_query, granted, map_generic, right_names, risky_rights};
pub use weak::{Permissions, WeakService, Weakness, permissions};
