//! Findings of the same rule, handled together.

use crate::i18n::{t, tf};
use crate::icons;
use crate::pages::common;
use crate::pages::labels::kind_label;
use crate::theme::tokens;
use crate::ui;
use crate::ui::kit::{self, J as _};
use gpui_kit::{Context, Div, ParentElement, Styled, div};
use serde_json::Value;
use std::collections::BTreeMap;

use super::FindingsPage;

/// Findings that share the rule that flagged them (a group of the same kind), when there are at
/// least this many: they can be shown or ignored together.
const GROUP_MIN: usize = 3;

/// Groups of open findings flagged by the same rule, largest first: (name, ids).
pub(crate) fn groups<'a>(items: impl IntoIterator<Item = &'a Value>, ignored: &[String]) -> Vec<(String, Vec<String>)> {
    let mut by_rule: BTreeMap<String, Vec<&Value>> = BTreeMap::new();
    for item in items {
        let id = item.s("id");
        if ignored.iter().any(|x| x == id) || item.b("trusted") || !matches!(item.s("verdict"), "review" | "no_signals")
        {
            continue;
        }
        let Some(code) = item.a("flags").first().map(|f| f.s("code").to_string()) else {
            continue;
        };
        if !code.is_empty() {
            by_rule
                .entry(format!("{}|{code}", item.s("kind")))
                .or_default()
                .push(item);
        }
    }
    let mut out: Vec<(String, Vec<String>)> = by_rule
        .into_values()
        .filter(|list| list.len() >= GROUP_MIN)
        .map(|list| {
            // The words every title starts with ("Scheduled task hidden from Task Scheduler"), or
            // the kind of finding.
            let first = list[0].s("title");
            let head = first.split_once(": ").map(|(h, _)| h).unwrap_or("");
            let name = if !head.is_empty() && list.iter().all(|i| i.s("title").starts_with(head)) {
                head.to_string()
            } else {
                kind_label(list[0].s("kind"))
            };
            (name, list.iter().map(|i| i.s("id").to_string()).collect())
        })
        .collect();
    out.sort_by_key(|g| std::cmp::Reverse(g.1.len()));
    out.truncate(3);
    out
}

impl FindingsPage {
    /// Ignores a group of findings at once (`value` false: stops ignoring them, the undo).
    fn ignore_group(&mut self, name: String, ids: Vec<String>, value: bool, cx: &mut Context<Self>) {
        let group = value.then(|| (name, ids.clone()));
        common::ignore(&self.ctx, ids, value, cx, |this, result, cx| match result {
            Ok(()) => {
                this.ignored_group = group;
                this.fill(cx);
            }
            Err(error) => this.acting.outcome = Some(crate::actions::Outcome::Failed(error)),
        });
    }

    /// The groups of findings flagged by the same rule, each with Show and Ignore all, and the
    /// undo of the last group ignored.
    pub(super) fn groups_panel(&self, all: &[Value], ignored: &[String], cx: &mut Context<Self>) -> Option<Div> {
        let tk = *tokens(cx);
        let groups = if self.ids.is_none() {
            groups(all, ignored)
        } else {
            Vec::new()
        };
        if groups.is_empty() && self.ignored_group.is_none() {
            return None;
        }
        let mut panel = div().flex().flex_col().gap_1();
        if let Some((name, ids)) = self.ignored_group.clone() {
            let weak = cx.entity().downgrade();
            panel = panel.child(
                kit::row()
                    .child(kit::colored(
                        tf(
                            "findings.groupIgnored",
                            &[("name", &name), ("count", &ids.len().to_string())],
                        ),
                        tk.ok,
                    ))
                    .child(kit::link(
                        "fi-group-undo",
                        t("findings.groupUndo"),
                        move |_, cx| {
                            let _ = weak.update(cx, |this, cx| this.ignore_group(name.clone(), ids.clone(), false, cx));
                        },
                        &tk,
                    )),
            );
        }
        for (index, (name, ids)) in groups.into_iter().enumerate() {
            let count = ids.len().to_string();
            let show = cx.entity().downgrade();
            let ignore = cx.entity().downgrade();
            let (show_ids, show_name) = (ids.clone(), name.clone());
            panel = panel.child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap_3()
                    .px_3()
                    .py_2()
                    .bg(tk.surface)
                    .border_1()
                    .border_color(tk.rule)
                    .rounded(crate::theme::RADIUS_CARD)
                    .child(icons::icon(icons::INFO, 14.0, tk.ink2))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .child(kit::body(tf("findings.group", &[("name", &name), ("count", &count)])))
                            .child(kit::faint(t("findings.groupNote"), &tk)),
                    )
                    .child(
                        ui::button(("fi-group-show", index), tf("findings.groupShow", &[("count", &count)])).on_click(
                            move |_, _, cx| {
                                let _ = show.update(cx, |this, cx| {
                                    this.ids = Some((show_ids.clone(), show_name.clone()));
                                    this.fill(cx);
                                });
                            },
                        ),
                    )
                    .child(
                        ui::button(
                            ("fi-group-ignore", index),
                            tf("findings.groupIgnore", &[("count", &count)]),
                        )
                        .glyph(icons::CHECK)
                        .tip(t("findings.groupIgnoreTip"))
                        .on_click(move |_, _, cx| {
                            let _ =
                                ignore.update(cx, |this, cx| this.ignore_group(name.clone(), ids.clone(), true, cx));
                        }),
                    ),
            );
        }
        Some(panel)
    }
}
