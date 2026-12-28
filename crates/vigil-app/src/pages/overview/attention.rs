//! "Needs your attention": what to do first, from the AI's summary or from the findings.

use gpui_kit::{AnyElement, Context, Div, ElementId, FontWeight, Hsla, IntoElement, ParentElement, Styled, div, px};
use serde_json::Value;

use super::{OverviewPage, verdict_glyph};
use crate::app::{Ctx, Focus};
use crate::i18n::{t, tf, tn};
use crate::icons;
use crate::pages::labels::verdict_label;
use crate::theme::Tokens;
use crate::ui;
use crate::ui::kit::{self, J as _};

/// One line of "Needs your attention": a tinted glyph, the title with its label, a line under it
/// and its buttons.
fn attention_row(
    glyph: char,
    color: Hsla,
    title: String,
    label: Option<String>,
    detail: String,
    buttons: Vec<AnyElement>,
    tk: &Tokens,
) -> AnyElement {
    div()
        .flex()
        .items_center()
        .gap(px(14.))
        .px(px(16.))
        .py(px(12.))
        .child(
            div()
                .w(px(36.))
                .h(px(36.))
                .flex_none()
                .flex()
                .items_center()
                .justify_center()
                .rounded(px(8.))
                .bg(color.opacity(0.14))
                .child(icons::icon(glyph, 16.0, color)),
        )
        .child(
            div()
                .flex_1()
                .min_w_0()
                .flex()
                .flex_col()
                .gap(px(2.))
                .child(
                    div()
                        .flex()
                        .flex_wrap()
                        .items_center()
                        .gap_2()
                        .child(div().font_weight(FontWeight::SEMIBOLD).child(kit::plain(title)))
                        .children(label.map(|label| {
                            div()
                                .px(px(6.))
                                .rounded(px(4.))
                                .text_size(px(11.))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(color)
                                .bg(color.opacity(0.14))
                                .child(label)
                        })),
                )
                .child(
                    div()
                        .text_size(px(13.))
                        .text_color(tk.ink2)
                        .whitespace_nowrap()
                        .overflow_hidden()
                        .text_ellipsis()
                        .child(kit::plain(detail)),
                ),
        )
        .child(div().flex_none().flex().gap_2().children(buttons))
        .into_any_element()
}

impl OverviewPage {
    /// The section, with the link to every finding.
    pub(super) fn attention(
        &self,
        analysis: &Value,
        visible: &[&Value],
        ignored: &[String],
        cx: &Context<Self>,
        tk: &Tokens,
    ) -> Div {
        let priority = analysis.at("summary").a("priority_actions");
        let mut rows = if priority.is_empty() {
            self.top_findings(visible, ignored, cx, tk)
        } else {
            priority_actions(&self.ctx, priority, analysis.a("items"), tk)
        };
        if rows.is_empty() {
            rows.push(kit::info_row(
                Some(kit::lead_glyph(icons::SUCCESS, tk.ok)),
                t("overview.nothing"),
                None,
                tk,
            ));
        }
        if let Some(undo) = self.undo_ignore(cx, tk) {
            rows.insert(0, undo);
        }
        let see_all = self.ctx.clone();
        kit::section(
            kit::section_head(t("overview.first"), tk)
                .child(div().flex_1())
                .child(kit::link(
                    "ov-see-all",
                    t("overview.seeAll"),
                    move |window, cx| see_all.go("findings", window, cx),
                    tk,
                )),
            kit::group(rows, tk),
        )
    }

    /// The findings that need a decision. Those flagged by the same rule come as one line, to see or
    /// ignore together; the others one by one, each with its button.
    fn top_findings(&self, visible: &[&Value], ignored: &[String], cx: &Context<Self>, tk: &Tokens) -> Vec<AnyElement> {
        let ctx = &self.ctx;
        let mut first: Vec<AnyElement> = Vec::new();
        let top: Vec<&Value> = visible
            .iter()
            .copied()
            .filter(|i| matches!(i.s("verdict"), "remove" | "disable" | "review") && !i.b("trusted"))
            .take(8)
            .collect();
        if top.is_empty() {
            return first;
        }
        let groups = crate::pages::findings::groups(visible.iter().copied(), ignored);
        let grouped: Vec<&str> = groups
            .iter()
            .flat_map(|(_, ids)| ids.iter().map(String::as_str))
            .collect();
        let weak = cx.entity().downgrade();
        for (i, (name, ids)) in groups.iter().take(2).enumerate() {
            let count = ids.len().to_string();
            let show = ctx.clone();
            let (show_ids, show_name) = (ids.clone(), name.clone());
            let ignore = weak.clone();
            let (ignore_ids, ignore_name) = (ids.clone(), name.clone());
            first.push(attention_row(
                icons::INFO,
                tk.verdict("review"),
                tf("findings.group", &[("name", name), ("count", &count)]),
                Some(verdict_label("review")),
                t("findings.groupNote"),
                vec![
                    ui::button(("ov-group-show", i), tf("findings.groupShow", &[("count", &count)]))
                        .on_click(move |_, window, cx| {
                            show.find(Focus::Items(show_ids.clone(), show_name.clone()), window, cx)
                        })
                        .into_any_element(),
                    ui::button(("ov-group-ignore", i), tf("findings.groupIgnore", &[("count", &count)]))
                        .glyph(icons::CHECK)
                        .tip(t("findings.groupIgnoreTip"))
                        .on_click(move |_, _, cx| {
                            let _ = ignore.update(cx, |this, cx| {
                                this.ignore_group(ignore_name.clone(), ignore_ids.clone(), true, cx)
                            });
                        })
                        .into_any_element(),
                ],
                tk,
            ));
        }
        let singles: Vec<&&Value> = top
            .iter()
            .filter(|i| !grouped.contains(&i.s("id")))
            .take(6usize.saturating_sub(first.len()))
            .collect();
        for (i, item) in singles.into_iter().enumerate() {
            let id = item.s("id").to_string();
            let c = ctx.clone();
            let v = item.s("verdict");
            let detail = if item.has("reason") {
                item.s("reason")
            } else {
                item.s("subtitle")
            };
            first.push(attention_row(
                verdict_glyph(v),
                tk.verdict(v),
                item.s("title").to_string(),
                Some(verdict_label(v)),
                detail.to_string(),
                vec![
                    ui::FButton::new(
                        ("ov-top", i),
                        if v == "review" {
                            ui::Kind::Standard
                        } else {
                            ui::Kind::Accent
                        },
                    )
                    .label(t("overview.see"))
                    .on_click(move |_, window, cx| c.find(Focus::Item(id.clone()), window, cx))
                    .into_any_element(),
                ],
                tk,
            ));
        }
        first
    }

    /// The last group ignored from here, and the way back.
    fn undo_ignore(&self, cx: &Context<Self>, tk: &Tokens) -> Option<AnyElement> {
        let (name, ids) = self.ignored_group.clone()?;
        let undo = cx.entity().downgrade();
        let count = ids.len().to_string();
        Some(
            div()
                .flex()
                .items_center()
                .gap_3()
                .px(px(16.))
                .py(px(10.))
                .child(kit::colored(
                    tf("findings.groupIgnored", &[("name", &name), ("count", &count)]),
                    tk.ok,
                ))
                .child(kit::link(
                    "ov-group-undo",
                    t("findings.groupUndo"),
                    move |_, cx| {
                        let _ = undo.update(cx, |this, cx| this.ignore_group(name.clone(), ids.clone(), false, cx));
                    },
                    tk,
                ))
                .into_any_element(),
        )
    }
}

/// What the AI review says to do first; each line opens its findings.
fn priority_actions(ctx: &Ctx, priority: &[Value], items: &[Value], tk: &Tokens) -> Vec<AnyElement> {
    let mut first: Vec<AnyElement> = Vec::new();
    for (i, action) in priority.iter().enumerate() {
        let ids: Vec<String> = action
            .strs("ids")
            .into_iter()
            .filter(|id| items.iter().any(|it| it.s("id") == *id))
            .map(str::to_string)
            .collect();
        let title = action.s("title").to_string();
        let detail = action.s("detail").to_string();
        if ids.is_empty() {
            first.push(kit::info_row(
                Some(kit::lead_number(i + 1, tk)),
                title,
                Some(detail),
                tk,
            ));
            continue;
        }
        let n = ids.len() as u64;
        let c = ctx.clone();
        let name = title.clone();
        first.push(
            kit::NavRow::new(ElementId::NamedInteger("ov-pa".into(), i as u64), title)
                .subtitle(detail)
                .lead(kit::lead_number(i + 1, tk))
                .trail(tn("overview.showItems", n, &[]), tk.ink3)
                .build(
                    move |window, cx| c.find(Focus::Items(ids.clone(), name.clone()), window, cx),
                    tk,
                ),
        );
    }
    first
}
