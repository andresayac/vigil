//! The pages of the window, and what they share.

pub mod accounts;
pub mod alerts;
pub mod assistant;
pub mod common;
pub mod dates;
pub mod extensions;
pub mod findings;
pub mod firewall;
pub mod history;
pub mod labels;
pub mod network;
pub mod optimize;
pub mod overview;
pub mod performance;
pub mod posture;
pub mod power;
pub mod processes;
pub mod programs;
pub mod protection;
pub mod quarantine;
pub mod reliability;
pub mod restore;
pub mod services;
pub mod startup;
pub mod storage;
pub mod system;
pub mod tasks;
pub mod updates;
pub mod watchui;

use gpui_kit::{Context, Render, Window};

use crate::app::{Ctx, Focus};

/// A page of the window (listed in `nav.rs`). The shell builds it the first time it opens and keeps
/// it: coming back finds the search, the sort order, the selection and the work in progress as they
/// were left.
pub trait Page: Render + Sized {
    /// Builds the page. It reads nothing yet: `opened` follows.
    fn build(ctx: Ctx, window: &mut Window, cx: &mut Context<Self>) -> Self;

    /// The page shows, the first time and every time after: it reads its data again (what it showed
    /// stays until the answer comes) and takes the keyboard. `focus`: what to show first.
    fn opened(&mut self, focus: Option<Focus>, window: &mut Window, cx: &mut Context<Self>);

    /// Another page shows: nothing here is worth keeping up to date.
    fn closed(&mut self, _: &mut Context<Self>) {}
}
