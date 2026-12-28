//! Around the page: the section's title with its tabs, and the status bar.

use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::{
    ClickEvent, Context, ElementId, FontWeight, InteractiveElement, IntoElement, ParentElement, Role,
    StatefulInteractiveElement, Styled, div, px,
};

use super::{Shell, count_pill};
use crate::i18n::{t, tf};
use crate::nav::{self, Sampling};
use crate::theme::tokens;
use crate::ui::{self, Kind};

impl Shell {
    /// The status bar along the bottom of the window: the watch, the last live figures and the keys
    /// worth knowing.
    pub(super) fn render_status(&self, cx: &mut Context<Self>) -> gpui_kit::AnyElement {
        let tk = *tokens(cx);
        let (dot, watch) = match self.watcher.as_ref().map(|w| w.status()) {
            Some(status) if !status.owner => (tk.ink3, t("watch.otherWindow")),
            Some(status) if status.watching => (tk.ok, t("app.watchOn")),
            Some(_) => (tk.warn, t("watch.paused")),
            None if self.demo => (tk.ok, t("app.watchOn")),
            None => (tk.ink3, t("watch.paused")),
        };
        // The figures of the sampler, only while it samples: an old number would pass for a live one.
        let live = self.live.read(cx);
        let snapshot = live.snapshot.as_ref().filter(|_| self.page.sampling != Sampling::Off);
        let figures = snapshot.map(|s| {
            let memory = if s.memory.total > 0 {
                s.memory.used as f64 / s.memory.total as f64 * 100.0
            } else {
                0.0
            };
            tf(
                "status.figures",
                &[
                    ("cpu", &crate::format::pct(f64::from(s.cpu), 0)),
                    ("memory", &crate::format::pct(memory, 0)),
                ],
            )
        });
        div()
            .flex_none()
            .flex()
            .flex_wrap()
            .items_center()
            .gap(px(18.))
            .min_h(px(28.))
            .px(px(16.))
            .border_t_1()
            .border_color(tk.rule)
            .text_size(px(12.))
            .text_color(tk.ink2)
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(6.))
                    .child(div().w(px(7.)).h(px(7.)).rounded(px(4.)).bg(dot))
                    .child(watch),
            )
            .children(figures)
            .child(div().flex_1())
            .child(t("status.keys"))
            .into_any_element()
    }

    /// The section's title over the content, and its pages as tabs (when it has more than one).
    pub(super) fn render_header(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let tk = *tokens(cx);
        let section = nav::section_of(self.page);
        let title = section.title();
        let tabs = (section.pages.len() > 1).then(|| {
            let mut row = div()
                .id("section-tabs")
                .role(Role::TabList)
                .aria_label(title.clone())
                .flex()
                .flex_wrap()
                .gap(px(4.))
                .border_b_1()
                .border_color(tk.rule);
            for page in section.pages {
                let selected = self.page.key == page.key;
                let label = page.title();
                let count = self.waiting(page, cx);
                let name = if count > 0 {
                    format!("{label} ({count})")
                } else {
                    label.clone()
                };
                row = row.child(
                    gpui_kit::base::Button::new(ElementId::Name(format!("tab-{}", page.key).into()))
                        .role(Role::Tab)
                        .accessibility_label(name)
                        .aria_selected(selected)
                        .relative()
                        .flex()
                        .items_center()
                        .gap(px(6.))
                        .h(px(36.))
                        .px(px(10.))
                        .rounded_t(px(4.))
                        .text_size(px(14.))
                        .when(selected, |this| {
                            this.text_color(tk.ink).font_weight(FontWeight::SEMIBOLD).child(
                                div()
                                    .absolute()
                                    .bottom(px(-1.))
                                    .left(px(10.))
                                    .right(px(10.))
                                    .h(px(3.))
                                    .rounded(px(2.))
                                    .bg(tk.brand),
                            )
                        })
                        .when(!selected, move |this| {
                            this.text_color(tk.ink2).hover(move |s| s.bg(tk.hover))
                        })
                        .on_click(
                            cx.listener(move |this, _: &ClickEvent, window, cx| this.open(page, None, window, cx)),
                        )
                        .child(label)
                        .children((count > 0).then(|| count_pill(count, false, &tk))),
                );
            }
            row
        });
        div()
            .flex_none()
            .flex()
            .flex_col()
            .gap(px(8.))
            .px(px(28.))
            .pt(px(18.))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(12.))
                    .child(
                        div()
                            .font_family(crate::theme::FONT_DISPLAY)
                            .text_size(px(28.))
                            .line_height(px(36.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(title),
                    )
                    .child(div().flex_1())
                    .when(self.page.key != nav::ASSISTANT, |this| {
                        this.child(
                            ui::FButton::new("ask-assistant", Kind::Standard)
                                .glyph(nav::glyph(nav::ASSISTANT))
                                .label(t("assistant.ask"))
                                .tip(t("assistant.askTip"))
                                .on_click(cx.listener(|this, _: &ClickEvent, window, cx| this.ask(window, cx))),
                        )
                    }),
            )
            .children(tabs)
    }
}
