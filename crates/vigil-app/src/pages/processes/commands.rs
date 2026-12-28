//! The command bar, the context menu and what they ask Vigil to do.

use crate::i18n::{t, tf};
use crate::icons;
use crate::pages::common;
use crate::theme::tokens;
use crate::ui::{self, grid};
use gpui_kit::component::menu::PopupMenuItem;
use gpui_kit::{App, Context, WeakEntity, Window};
use std::rc::Rc;
use vigil_core::requests::{ProcessRef, Request};
use vigil_sys::process::{ProcessRow, ProcessStatus};

use super::ProcessesPage;
use super::table::{COLS, Item, View, sort_kind};

/// CPU priority classes, lowest first, with their names.
const PRIORITIES: [(&str, &str); 5] = [
    ("idle", "priority.idle"),
    ("below_normal", "priority.below_normal"),
    ("normal", "priority.normal"),
    ("above_normal", "priority.above_normal"),
    ("high", "priority.high"),
];

impl ProcessesPage {
    /// The selected line: its process, the processes it stands for and its label.
    pub(super) fn picked(&self, cx: &App) -> Option<(ProcessRow, Vec<ProcessRef>, String)> {
        let table = self.table.read(cx).delegate();
        let Item::Row {
            row, members, label, ..
        } = table.selected_item()?
        else {
            return None;
        };
        let refs = members
            .iter()
            .map(|&m| ProcessRef {
                pid: table.rows[m].pid,
                created_ms: table.rows[m].created_ms,
            })
            .collect();
        Some((table.rows[*row].clone(), refs, label.clone()))
    }

    /// Sends a process request through the action service (checked, confirmed natively, journaled).
    pub(crate) fn act(&mut self, op: &str, priority: Option<&str>, window: &mut Window, cx: &mut Context<Self>) {
        if op == "run_task" {
            crate::dialogs::run_task(self.ctx.clone(), window, cx);
            return;
        }
        let Some((row, members, _)) = self.picked(cx) else {
            return;
        };
        if op == "affinity" {
            let name = format!("{} (PID {})", row.name, row.pid);
            crate::dialogs::affinity(self.ctx.clone(), row.pid, row.created_ms, name, window, cx);
            return;
        }
        let group = members.len() > 1 && matches!(op, "terminate" | "terminate_tree");
        let request = match op {
            "location" | "properties" | "verify" => Request::Shell {
                op: op.into(),
                path: Some(row.exe.clone()),
                url: None,
                name: None,
            },
            _ => Request::Process {
                op: op.to_string(),
                pid: row.pid,
                created_ms: row.created_ms,
                priority: priority.map(str::to_string),
                pids: if group { members } else { Vec::new() },
                cores: Vec::new(),
            },
        };
        common::send(self, request, window, cx);
    }

    /// The menus of the command bar and of a row's context menu, built from the same items.
    pub(super) fn menu_items(
        page: WeakEntity<ProcessesPage>,
        menu: &'static str,
        row: Option<&ProcessRow>,
        elevated: bool,
        busy: bool,
    ) -> Vec<PopupMenuItem> {
        let can = row.is_some() && !busy;
        let can_end = row.is_some_and(|r| r.pid > 4) && !busy;
        let has_file = row.is_some_and(|r| !r.exe.is_empty());
        let suspended = row.is_some_and(|r| r.status == ProcessStatus::Suspended);
        let item = |label: String, op: &'static str, priority: Option<&'static str>, enabled: bool| {
            let page = page.clone();
            PopupMenuItem::new(label)
                .disabled(!enabled)
                .on_click(move |_, window, cx| {
                    let _ = page.update(cx, |page, cx| page.act(op, priority, window, cx));
                })
        };
        match menu {
            "priority" => {
                let mut items: Vec<PopupMenuItem> = PRIORITIES
                    .iter()
                    .map(|(value, key)| {
                        item(
                            tf("proc.cpuPriority", &[("level", &t(key))]),
                            "priority",
                            Some(value),
                            can,
                        )
                    })
                    .collect();
                items.push(PopupMenuItem::separator());
                items.push(item(t("proc.background"), "background", None, can));
                items.push(PopupMenuItem::separator());
                items.push(item(t("proc.affinity"), "affinity", None, can));
                items
            }
            "file" => vec![
                item(t("proc.location"), "location", None, has_file),
                item(t("proc.properties"), "properties", None, has_file),
                item(t("proc.verify"), "verify", None, has_file),
                PopupMenuItem::separator(),
                item(t("proc.block"), "block", None, has_file && elevated && !busy),
                item(t("proc.quarantine"), "quarantine", None, has_file && elevated && !busy),
            ],
            "more" => vec![
                item(t("proc.endTree"), "terminate_tree", None, can_end),
                if suspended {
                    item(t("proc.resume"), "resume", None, can)
                } else {
                    item(t("proc.suspend"), "suspend", None, can_end)
                },
                item(t("proc.trim"), "trim", None, can),
            ],
            // The row's context menu: Task Manager's order.
            _ => {
                let mut items = vec![
                    item(t("proc.endTask"), "terminate", None, can_end),
                    item(t("proc.endTree"), "terminate_tree", None, can_end),
                    item(t("proc.efficiency"), "efficiency", None, can),
                    if suspended {
                        item(t("proc.resume"), "resume", None, can)
                    } else {
                        item(t("proc.suspend"), "suspend", None, can_end)
                    },
                    PopupMenuItem::separator(),
                ];
                items.extend(Self::menu_items(page.clone(), "file", row, elevated, busy));
                items
            }
        }
    }

    pub(super) fn render_commandbar(&self, window: &Window, cx: &mut Context<Self>) -> ui::CommandBar {
        let tk = *tokens(cx);
        let picked = self.picked(cx).map(|(row, _, _)| row);
        let busy = self.acting.busy;
        let has_row = picked.is_some();
        let can_end = picked.as_ref().is_some_and(|r| r.pid > 4) && !busy;
        let view = self.table.read(cx).delegate().view;
        let elevated = self.ctx.elevated;
        let menu = |id: &'static str, glyph: char, label: String, which: &'static str, enabled: bool| {
            let page = cx.entity().downgrade();
            let row = picked.clone();
            ui::cmd(id, glyph, label).disabled(!enabled).menu(move |menu, _, _| {
                let mut menu = menu;
                for item in Self::menu_items(page.clone(), which, row.as_ref(), elevated, busy) {
                    menu = menu.item(item);
                }
                menu
            })
        };
        let sort = {
            let current = self.table.read(cx).delegate().sort;
            let cols: Vec<grid::SortCol> = COLS
                .iter()
                .enumerate()
                .map(|(i, c)| (i, t(c.title), sort_kind(c)))
                .collect();
            let label = grid::sort_label(&cols, current);
            let table = self.table.downgrade();
            let pick: grid::PickSort = Rc::new(move |sort, cx| {
                let _ = table.update(cx, |table, cx| {
                    table.delegate_mut().set_sort(sort);
                    cx.notify();
                });
            });
            ui::cmd("proc-sort", icons::SORT, label)
                .keep()
                .menu(move |menu, _, _| grid::sort_items(menu, &cols, current, pick.clone()))
        };
        let weak = cx.entity().downgrade();
        let views = [t("proc.viewGrouped"), t("proc.viewTree"), t("proc.viewList")];
        let views_width = ui::bar::segmented_width(window, &views.iter().map(String::as_str).collect::<Vec<_>>());
        let [grouped, tree, list] = views;
        ui::CommandBar::new("proc-bar")
            .cmd(
                ui::cmd("run-task", '\u{E7C4}', t("proc.runTask"))
                    .disabled(busy)
                    .on_click(cx.listener(|this, _, window, cx| this.act("run_task", None, window, cx))),
            )
            .cmd(
                ui::cmd("end-task", icons::END_TASK, t("proc.endTask"))
                    .keep()
                    .disabled(!can_end)
                    .on_click(cx.listener(|this, _, window, cx| this.act("terminate", None, window, cx))),
            )
            .cmd(
                ui::cmd("efficiency", icons::EFFICIENCY, t("proc.efficiency"))
                    .disabled(!has_row || busy)
                    .on_click(cx.listener(|this, _, window, cx| this.act("efficiency", None, window, cx))),
            )
            .cmd(menu(
                "priority",
                icons::PRIORITY,
                t("proc.priority"),
                "priority",
                has_row && !busy,
            ))
            .cmd(menu(
                "file",
                icons::FILE,
                t("proc.file"),
                "file",
                picked.as_ref().is_some_and(|r| !r.exe.is_empty()),
            ))
            .cmd(menu("more", icons::MORE, t("proc.more"), "more", has_row))
            .cmd(sort)
            .separator()
            .fixed(
                ui::segmented(
                    "proc-view",
                    t("proc.view"),
                    vec![(View::Grouped, grouped), (View::Tree, tree), (View::List, list)],
                    view,
                    move |value, _, cx| {
                        let _ = weak.update(cx, |page, cx| page.set_view(value, cx));
                    },
                    &tk,
                ),
                views_width,
            )
    }
}
