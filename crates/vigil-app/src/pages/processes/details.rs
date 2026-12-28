//! The details pane of the selected process.

use crate::format::{age, now_ms, num, size};
use crate::groups;
use crate::i18n::{t, tf, tn};
use crate::pages::common;
use crate::theme::{FONT_MONO, RADIUS, Tokens, tokens};
use crate::ui;
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::{
    AnyElement, Context, Div, FontWeight, InteractiveElement, IntoElement, ParentElement, StatefulInteractiveElement,
    Styled, div, px,
};
use std::sync::Arc;
use vigil_sys::process::{ProcessRow, ProcessStatus};

use super::{ProcessesPage, Tab};

fn faint(text: String, tk: &Tokens) -> AnyElement {
    div()
        .text_size(px(12.))
        .text_color(tk.ink3)
        .child(text)
        .into_any_element()
}

impl ProcessesPage {
    pub(super) fn render_inspector(&self, row: &ProcessRow, count: usize, label: &str, cx: &mut Context<Self>) -> Div {
        let tk = *tokens(cx);
        let dash = |text: &str| {
            if text.is_empty() {
                "—".to_string()
            } else {
                text.to_string()
            }
        };
        let state = if row.status == ProcessStatus::Suspended {
            t("proc.stateSuspended")
        } else {
            t("proc.stateRunning")
        };
        let mut head = String::new();
        if count > 1 {
            head.push_str(&tn("proc.count", count as u64, &[]));
            head.push_str(" · ");
        }
        head.push_str(&tf(
            "proc.ids",
            &[("pid", &row.pid.to_string()), ("ppid", &row.ppid.to_string())],
        ));
        head.push_str(" · ");
        head.push_str(&state);
        let key = groups::key(row);
        let shown = self
            .details
            .as_ref()
            .filter(|(k, _)| *k == key)
            .map(|(_, d)| Arc::clone(d));
        let writable = shown
            .as_ref()
            .map_or(0, |d| d.modules.iter().filter(|m| m.user_writable).count());
        let finding = self.finding(row, cx);
        let weak = cx.entity().downgrade();
        let mut modules_label = t("proc.tabModules");
        if writable > 0 {
            modules_label = format!("{modules_label} ({writable})");
        }
        let tabs = ui::segmented(
            "proc-tab",
            t("proc.tabDetails"),
            vec![
                (Tab::Details, t("proc.tabDetails")),
                (Tab::Modules, modules_label),
                (Tab::Services, t("proc.tabServices")),
            ],
            self.tab,
            move |tab, _, cx| {
                let _ = weak.update(cx, |page, cx| page.set_tab(tab, cx));
            },
            &tk,
        );
        let body: AnyElement = match (self.tab, shown) {
            (Tab::Details, _) => div()
                .flex()
                .flex_col()
                .gap_1()
                .child(ui::fact(t("proc.path"), dash(&row.exe), true, &tk))
                .child(ui::fact(t("proc.commandLine"), dash(&row.cmdline), true, &tk))
                .child(ui::fact(t("proc.user"), dash(&row.user), false, &tk))
                .child(ui::fact(
                    t("proc.started"),
                    tf("proc.startedAgo", &[("age", &age(row.created_ms, now_ms()))]),
                    false,
                    &tk,
                ))
                .child(ui::fact(
                    t("proc.memory"),
                    tf(
                        "proc.memoryValue",
                        &[
                            ("private", &size(row.private_bytes as f64, 1)),
                            ("working", &size(row.working_set as f64, 1)),
                        ],
                    ),
                    false,
                    &tk,
                ))
                .child(ui::fact(
                    t("proc.threadsHandles"),
                    format!(
                        "{} · {}",
                        num(f64::from(row.threads), 0),
                        num(f64::from(row.handles), 0)
                    ),
                    false,
                    &tk,
                ))
                .into_any_element(),
            (Tab::Modules, None) => faint(
                if self.details_loading {
                    t("proc.readingModules")
                } else {
                    String::new()
                },
                &tk,
            ),
            (Tab::Modules, Some(details)) => match &details.modules_error {
                Some(error) => faint(format!("{error} {}", t("proc.modulesDenied")), &tk),
                None => {
                    let mut modules: Vec<_> = details.modules.iter().collect();
                    modules.sort_by_key(|m| !m.user_writable);
                    let mut line = tn("proc.modulesLoaded", modules.len() as u64, &[]);
                    if writable > 0 {
                        line.push_str(" · ");
                        line.push_str(&tn("proc.modulesWritable", writable as u64, &[]));
                    }
                    div()
                        .flex()
                        .flex_col()
                        .gap_1()
                        .child(faint(line, &tk))
                        .child(
                            div()
                                .id("modules")
                                .max_h(px(168.))
                                .overflow_y_scroll()
                                .border_1()
                                .border_color(tk.rule)
                                .rounded(RADIUS)
                                .children(modules.into_iter().take(400).map(|m| {
                                    div()
                                        .flex()
                                        .gap_3()
                                        .px_2()
                                        .h(px(24.))
                                        .items_center()
                                        .text_size(px(13.))
                                        .when(m.user_writable, |this| {
                                            this.text_color(tk.warn).font_weight(FontWeight::SEMIBOLD)
                                        })
                                        .child(
                                            div()
                                                .w(px(200.))
                                                .flex_none()
                                                .overflow_hidden()
                                                .text_ellipsis()
                                                .child(crate::ui::kit::plain(m.name.clone())),
                                        )
                                        .child(
                                            div()
                                                .flex_1()
                                                .min_w_0()
                                                .overflow_hidden()
                                                .text_ellipsis()
                                                .font_family(FONT_MONO)
                                                .text_size(px(12.))
                                                .child(m.path.clone()),
                                        )
                                        .child(div().w(px(80.)).flex_none().text_right().child(size(m.size as f64, 0)))
                                })),
                        )
                        .into_any_element()
                }
            },
            (Tab::Services, None) => faint(
                if self.details_loading {
                    t("proc.readingServices")
                } else {
                    String::new()
                },
                &tk,
            ),
            (Tab::Services, Some(details)) if details.services.is_empty() => faint(t("proc.noServices"), &tk),
            (Tab::Services, Some(details)) => div()
                .id("hosted")
                .max_h(px(168.))
                .overflow_y_scroll()
                .border_1()
                .border_color(tk.rule)
                .rounded(RADIUS)
                .children(details.services.iter().map(|s| {
                    div()
                        .flex()
                        .gap_3()
                        .px_2()
                        .h(px(24.))
                        .items_center()
                        .text_size(px(13.))
                        .child(
                            div()
                                .w(px(220.))
                                .flex_none()
                                .font_family(FONT_MONO)
                                .text_size(px(12.))
                                .child(s.name.clone()),
                        )
                        .child(
                            div()
                                .flex_1()
                                .overflow_hidden()
                                .text_ellipsis()
                                .child(crate::ui::kit::plain(s.display_name.clone())),
                        )
                }))
                .into_any_element(),
        };
        ui::card(&tk)
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_3()
                    .pb_1()
                    .child(div().font_weight(FontWeight::SEMIBOLD).child(label.to_string()))
                    .child(div().text_size(px(12.)).text_color(tk.ink3).child(head))
                    .when_some(finding, |this, verdict| {
                        this.child(
                            div()
                                .flex()
                                .items_center()
                                .gap_2()
                                .text_size(px(12.))
                                .child(div().w(px(8.)).h(px(8.)).rounded(px(4.)).bg(tk.verdict(&verdict)))
                                .child(t("proc.showFinding")),
                        )
                    })
                    .child(div().flex_1())
                    .child(tabs),
            )
            .child(body)
    }

    pub(super) fn read_details(&mut self, cx: &mut Context<Self>) {
        let Some((row, _, _)) = self.picked(cx) else { return };
        let key = groups::key(&row);
        if self.details.as_ref().is_some_and(|(k, _)| *k == key) || self.details_loading {
            return;
        }
        self.details_loading = true;
        let demo = self.ctx.demo();
        let pid = row.pid;
        common::read(
            cx,
            move || {
                if demo {
                    crate::demo::process_details(pid)
                } else {
                    vigil_core::inspect::process_details(pid)
                }
            },
            move |page, details, cx| {
                page.details_loading = false;
                page.details = Some((key, Arc::new(details)));
                page.selection_changed(cx);
            },
        );
    }
}
