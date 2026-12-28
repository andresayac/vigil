//! The Processes page:
//! Task Manager's grouped view (Apps, Background processes, Windows processes), the process tree
//! and a flat list, live once a second, in a virtualized table (gpui-component's `DataTable`) with
//! sortable, resizable columns and the heat map. Ending a process goes through the action service.
//!
//! Process names, paths, command lines and users come from the inspected computer and may come
//! from malware: GPUI draws them as plain text, never as markup.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use gpui_kit::component::input::{InputEvent, InputState};
use gpui_kit::component::table::{DataTable, TableState};
use gpui_kit::component::{Sizable, Size};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::{
    App, AppContext, Context, Entity, FocusHandle, InteractiveElement, IntoElement, KeyBinding, ParentElement, Render,
    StatefulInteractiveElement, Styled, Subscription, Window, div, px,
};
use vigil_core::inspect::ProcessDetails;
use vigil_core::state::AppState;
use vigil_sys::process::{ProcessRow, ProcessStatus};

use crate::app::{Ctx, Focus};
use crate::format::{pct, size};
use crate::i18n::{t, tf, tn};
use crate::pages::Page;
use crate::pages::common::{Acting, Acts};
use crate::theme::{RADIUS_CARD, tokens};
use crate::ui::{self, grid};

mod commands;
mod details;
mod live;
mod table;
#[cfg(test)]
mod tests;

use table::ROW_HEIGHT;
pub use table::{ProcTable, View};

const KEY_CONTEXT: &str = "VigilProcesses";

gpui_kit::actions!(vigil, [EndTask]);

/// The page's keys: Delete ends the selected task (Task Manager's shortcut).
pub fn bind_keys(cx: &mut App) {
    cx.bind_keys([KeyBinding::new("delete", EndTask, Some(KEY_CONTEXT))]);
}

/// The inspector's tabs under the list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Details,
    Modules,
    Services,
}

/// The Processes page.
pub struct ProcessesPage {
    ctx: Ctx,
    /// The page shows: only then is each sample worth sorting.
    open: bool,
    table: Entity<TableState<ProcTable>>,
    search: Entity<InputState>,
    acting: Acting,
    seen: u64,
    /// A process chosen elsewhere (`--pid`, "Show in Processes"): selected once the list has it.
    pending_pid: Option<u32>,
    tab: Tab,
    /// Modules and hosted services of the selected process, read when its tab opens: (key, details).
    details: Option<(String, Arc<ProcessDetails>)>,
    details_loading: bool,
    /// Program icons asked for (lower-case path); the table holds the decoded ones.
    icons_asked: HashSet<String>,
    focus: FocusHandle,
    _subscriptions: Vec<Subscription>,
}

impl Acts for ProcessesPage {
    fn acting(&mut self) -> &mut Acting {
        &mut self.acting
    }
    fn core(&self) -> Option<Arc<AppState>> {
        self.ctx.core.clone()
    }
    fn after(&mut self, _: &mut Window, _: &mut Context<Self>) {
        // The next sample (within a second) shows the change.
    }
}

impl Page for ProcessesPage {
    fn build(ctx: Ctx, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let page = cx.entity().downgrade();
        let table = cx.new(|cx| {
            let mut delegate = ProcTable::new(HashMap::new());
            delegate.page = Some(page);
            TableState::new(delegate, window, cx)
                .row_selectable(false)
                .col_movable(false)
                .sortable(true)
        });
        let search = cx.new(|cx| InputState::new(window, cx).placeholder(t("proc.search")));
        let subscriptions = vec![
            cx.observe(&ctx.live, |this, _, cx| this.on_sample(cx)),
            cx.observe(&ctx.report, |this, _, cx| this.mark_findings(cx)),
            cx.observe(&table, |this, _, cx| {
                this.selection_changed(cx);
                cx.notify();
            }),
            cx.subscribe(&search, |this, input, event: &InputEvent, cx| {
                if matches!(event, InputEvent::Change) {
                    let filter = input.read(cx).value().to_string();
                    this.table.update(cx, |table, cx| {
                        let delegate = table.delegate_mut();
                        delegate.filter = filter;
                        delegate.ranks = None;
                        delegate.rebuild();
                        table.refresh(cx);
                        cx.notify();
                    });
                }
            }),
        ];
        Self {
            ctx,
            open: false,
            table,
            search,
            acting: Acting::default(),
            seen: 0,
            pending_pid: None,
            tab: Tab::Details,
            details: None,
            details_loading: false,
            icons_asked: HashSet::new(),
            focus: cx.focus_handle(),
            _subscriptions: subscriptions,
        }
    }

    fn opened(&mut self, focus: Option<Focus>, window: &mut Window, cx: &mut Context<Self>) {
        self.open = true;
        if let Some(Focus::Process(pid)) = focus {
            self.pending_pid = Some(pid);
            // Looked for in the sample at hand too, when there is one.
            self.seen = 0;
        }
        // Keyboard first: Delete ends the selected task, the arrows move the selection.
        window.focus(&self.focus, cx);
        self.mark_findings(cx);
        self.on_sample(cx);
    }

    fn closed(&mut self, _: &mut Context<Self>) {
        self.open = false;
        self.acting.seen();
    }
}

impl ProcessesPage {
    /// The selection moved: the inspector's modules and services belong to another process now.
    fn selection_changed(&mut self, cx: &mut Context<Self>) {
        let key = self.table.read(cx).delegate().selected.clone();
        if self.tab != Tab::Details && key.is_some() && self.details.as_ref().map(|(k, _)| k) != key.as_ref() {
            self.read_details(cx);
        }
    }

    fn set_tab(&mut self, tab: Tab, cx: &mut Context<Self>) {
        self.tab = tab;
        if tab != Tab::Details {
            self.read_details(cx);
        }
        cx.notify();
    }

    fn set_view(&mut self, view: View, cx: &mut Context<Self>) {
        self.table.update(cx, |table, cx| {
            let delegate = table.delegate_mut();
            delegate.view = view;
            delegate.ranks = None;
            delegate.rebuild();
            table.refresh(cx);
            cx.notify();
        });
    }

    fn step(&mut self, delta: isize, cx: &mut Context<Self>) {
        self.table.update(cx, |table, cx| {
            if let Some(ix) = table.delegate_mut().step(delta) {
                table.scroll_to_row(ix, cx);
            }
            cx.notify();
        });
    }

    /// The finding of the last scan for the selected program, if any: (id, verdict).
    fn finding(&self, row: &ProcessRow, cx: &App) -> Option<String> {
        self.table
            .read(cx)
            .delegate()
            .marks
            .get(&row.exe.to_lowercase())
            .cloned()
    }
}

impl Render for ProcessesPage {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let tk = *tokens(cx);
        let picked = self.picked(cx);
        let live = self.ctx.live.read(cx);
        let count = live.processes.len();
        let suspended_count = live
            .processes
            .iter()
            .filter(|r| r.status == ProcessStatus::Suspended)
            .count();
        let usage = live.snapshot.as_ref().map(|snap| {
            tf(
                "proc.usage",
                &[
                    ("cpu", &pct(f64::from(snap.cpu), 0)),
                    (
                        "memory",
                        &pct(snap.memory.used as f64 / (snap.memory.total.max(1)) as f64 * 100.0, 0),
                    ),
                    ("total", &size(snap.memory.total as f64, 0)),
                ],
            )
        });
        let error = live.error.clone();
        let held = self.table.read(cx).delegate().hold;
        let mut footer = vec![tn("proc.count", count as u64, &[])];
        if suspended_count > 0 {
            footer.push(tn("proc.suspendedCount", suspended_count as u64, &[]));
        }
        if held {
            footer.push(t("proc.held"));
        }
        footer.extend(usage);
        let table = self.table.clone();

        div()
            .key_context(KEY_CONTEXT)
            .track_focus(&self.focus)
            .on_action(cx.listener(|this, _: &EndTask, window, cx| {
                if !this.acting.busy {
                    this.act("terminate", None, window, cx);
                }
            }))
            .on_action(cx.listener(|this, _: &grid::SelectPrevious, _, cx| this.step(-1, cx)))
            .on_action(cx.listener(|this, _: &grid::SelectNext, _, cx| this.step(1, cx)))
            .on_action(cx.listener(|this, _: &grid::SelectFirst, _, cx| this.step(isize::MIN, cx)))
            .on_action(cx.listener(|this, _: &grid::SelectLast, _, cx| this.step(isize::MAX, cx)))
            .on_action(cx.listener(|this, _: &grid::PagePrevious, _, cx| this.step(-grid::PAGE, cx)))
            .on_action(cx.listener(|this, _: &grid::PageNext, _, cx| this.step(grid::PAGE, cx)))
            .size_full()
            .flex()
            .flex_col()
            .gap_2()
            .px(px(20.))
            .pt(px(10.))
            .pb(px(12.))
            .child(
                div()
                    .flex()
                    .justify_center()
                    .child(div().w(px(640.)).max_w_full().child(ui::search_box(&self.search, &tk))),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .min_h(px(40.))
                    .child(ui::page_title(t("page.processes")))
                    .child(self.render_commandbar(window, cx)),
            )
            .children(self.acting.bar("proc-result", &tk))
            .when_some(error, |this, error| {
                this.child(div().text_size(px(12.)).text_color(tk.warn).child(error))
            })
            .child(
                div()
                    .id("proc-rows")
                    .flex_1()
                    .min_h_0()
                    .rounded(RADIUS_CARD)
                    .border_1()
                    .border_color(tk.rule)
                    .bg(tk.surface)
                    .overflow_hidden()
                    .on_hover(cx.listener(move |this, hovered: &bool, _, cx| {
                        let hovered = *hovered;
                        this.table.update(cx, |table, cx| {
                            let delegate = table.delegate_mut();
                            delegate.hold = hovered;
                            if !hovered {
                                delegate.rebuild();
                            }
                            cx.notify();
                        });
                    }))
                    .child(
                        DataTable::new(&table)
                            .with_size(Size::Size(px(ROW_HEIGHT)))
                            .header_row_height(px(52.))
                            .bordered(false)
                            .stripe(false)
                            // Columns past the right edge stay discoverable.
                            .scrollbar_mode(gpui_kit::component::scroll::ScrollbarMode::Always)
                            .accessibility_label(t("page.processes")),
                    ),
            )
            .when_some(picked, |this, (row, members, label)| {
                this.child(self.render_inspector(&row, members.len(), &label, cx))
            })
            .child(
                div()
                    .pl_1()
                    .text_size(px(12.))
                    .text_color(tk.ink3)
                    .child(footer.join(" · ")),
            )
    }
}
