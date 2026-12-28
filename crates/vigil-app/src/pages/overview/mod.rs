//! Home: live tiles (processor, memory, graphics, system drive), the scan in progress, the
//! report's verdict with a bar of its findings by verdict, then sections of grouped rows: what to
//! do first, good habits, the Watching section, what changed since the last scan, the security
//! state and the scan's coverage notes.

use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::{
    Context, Div, InteractiveElement as _, IntoElement, ParentElement, Render, StatefulInteractiveElement as _, Styled,
    Subscription, Window, div, px,
};
use serde_json::Value;

use crate::app::{Ctx, Focus, Scan};
use crate::data::{self, Src};
use crate::i18n::t;
use crate::icons;
use crate::pages::Page;
use crate::pages::common;
use crate::pages::watchui;
use crate::theme::{Tokens, tokens};
use crate::ui;
use crate::ui::kit::{self, J as _};

mod attention;
mod side;
mod tiles;
mod verdict;

pub struct OverviewPage {
    ctx: Ctx,
    drive: Option<Value>,
    /// The security posture's score (Security posture page), for the ring on the verdict card.
    posture: Option<Value>,
    /// The last group of findings ignored from here, so it can be undone.
    ignored_group: Option<(String, Vec<String>)>,
    _subscriptions: Vec<Subscription>,
}

impl Page for OverviewPage {
    fn build(ctx: Ctx, _: &mut Window, cx: &mut Context<Self>) -> Self {
        let subscriptions = vec![
            cx.observe(&ctx.report, |_, _, cx| cx.notify()),
            cx.observe(&ctx.scan, |_, _, cx| cx.notify()),
            cx.observe(&ctx.background, |_, _, cx| cx.notify()),
            cx.observe(&ctx.live, |_, _, cx| cx.notify()),
        ];
        Self {
            ctx,
            drive: None,
            posture: None,
            ignored_group: None,
            _subscriptions: subscriptions,
        }
    }

    fn opened(&mut self, _: Option<Focus>, _: &mut Window, cx: &mut Context<Self>) {
        let core = self.ctx.core.clone();
        common::read(
            cx,
            move || data::fetch(core.as_ref(), Src::Volumes).unwrap_or(Value::Null),
            |this: &mut Self, volumes, _| {
                let list = volumes.as_array().cloned().unwrap_or_default();
                this.drive = list
                    .iter()
                    .find(|v| v.s("mount").to_uppercase().starts_with("C:"))
                    .or(list.first())
                    .cloned();
            },
        );
        let core = self.ctx.core.clone();
        common::read(
            cx,
            move || data::fetch(core.as_ref(), Src::Posture).unwrap_or(Value::Null),
            |this: &mut Self, posture, _| {
                let score = posture.at("score");
                this.posture = score.is_object().then(|| score.clone());
            },
        );
    }
}

impl OverviewPage {
    /// Ignores (or, with `value` false, brings back) a group of findings, as Findings does.
    fn ignore_group(&mut self, name: String, ids: Vec<String>, value: bool, cx: &mut Context<Self>) {
        let group = value.then(|| (name, ids.clone()));
        common::ignore(&self.ctx, ids, value, cx, |this, result, _| {
            if result.is_ok() {
                this.ignored_group = group;
            }
        });
    }
}

/// The glyph that stands for a verdict in a list (with its colour, never the colour alone).
fn verdict_glyph(verdict: &str) -> char {
    match verdict {
        "remove" => icons::ERROR,
        "disable" => icons::WARNING,
        "safe" | "trusted" => icons::SUCCESS,
        _ => icons::INFO,
    }
}

/// The scan in progress: its log and, while it collects, how to stop it.
fn scan_panel(ctx: &Ctx, scan: &Scan, tk: &Tokens) -> Div {
    let stop = ctx.clone();
    kit::panel(tk)
        .child(
            kit::row()
                .child(kit::h2(t(scan.title)))
                .child(div().flex_1())
                .when(scan.collecting, |this| {
                    this.child(
                        ui::button("ov-stop", t(if scan.stopped { "scan.stopping" } else { "scan.stop" }))
                            .glyph(icons::STOP)
                            .disabled(scan.stopped)
                            .on_click(move |_, _, cx| stop.stop_scan(cx)),
                    )
                }),
        )
        .child(kit::busy_bar("ov-busy", tk))
        .child(
            div().id("ov-log").max_h(px(200.)).overflow_y_scroll().child(
                kit::sel("ov-log-text", scan.log.join("\n"))
                    .font_family(crate::theme::FONT_MONO)
                    .text_size(px(12.)),
            ),
        )
}

/// No report yet: what a scan does and how to start it.
fn empty(ctx: &Ctx, tk: &Tokens) -> Div {
    let first = ctx.clone();
    kit::panel(tk)
        .p(px(20.))
        .gap_3()
        .child(kit::h2(t("overview.emptyTitle")))
        .child(kit::muted(t("overview.emptyBody"), tk))
        .child(
            div().flex().child(
                ui::accent_button("ov-first", t("overview.firstScan"))
                    .glyph(icons::SCAN)
                    .on_click(move |_, window, cx| first.scan_dialog(window, cx)),
            ),
        )
}

impl Render for OverviewPage {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let tk = *tokens(cx);
        let ctx = &self.ctx;
        let report = ctx.report.read(cx);
        let scan = ctx.scan.read(cx);
        // The page without the navigation pane and the margins.
        let width = f32::from(window.viewport_size().width) - 330.;
        let mut page = kit::page("overview")
            .child(ui::page_title(t("page.overview")))
            .child(tiles::grid(
                tiles::all(ctx, ctx.live.read(cx), self.drive.as_ref(), &tk),
                width,
            ))
            .when(scan.running, |this| this.child(scan_panel(ctx, scan, &tk)));
        if let Some(error) = scan.error.as_ref().or(report.error.as_ref()) {
            page = page.child(ui::info_bar("ov-error", ui::Severity::Error, error.clone(), None, &tk));
        }
        let watch = ctx.watch_status().map(|w| watchui::watch_card(ctx, &w, &tk));
        let Some(analysis) = report.analysis.as_deref() else {
            return page.when(report.loaded && !scan.running, |this| {
                this.child(empty(ctx, &tk))
                    .children(watch.map(|card| div().max_w(px(560.)).child(card)))
            });
        };
        let visible = report.visible();
        page = page.child(verdict::card(
            ctx,
            analysis,
            &visible,
            self.posture.as_ref(),
            scan.running,
            &tk,
        ));

        let mut left = div().flex().flex_col().gap(px(20.)).min_w_0().child(self.attention(
            analysis,
            &visible,
            &report.ignored,
            cx,
            &tk,
        ));
        let habits = analysis.at("summary").strs("good_practices");
        if !habits.is_empty() {
            left = left.child(kit::section(
                kit::section_head(t("overview.habits"), &tk),
                kit::group(
                    habits
                        .iter()
                        .map(|h| kit::info_row(Some(kit::lead_glyph(icons::CHECK, tk.ink3)), h.to_string(), None, &tk))
                        .collect(),
                    &tk,
                ),
            ));
        }
        let changes = analysis.get("changes").filter(|c| c.is_object());
        let notes = analysis.a("notes");
        let right = div()
            .flex()
            .flex_col()
            .gap(px(20.))
            .min_w_0()
            .child(side::quick_actions(ctx, &tk))
            .children(watch)
            .children(changes.map(|c| side::since(ctx, c, analysis.a("items"), &report.ignored, &tk)))
            .child(side::security(ctx, analysis.at("posture"), &tk))
            .when(!notes.is_empty(), |this| this.child(side::coverage(notes, &tk)));
        page.child(kit::columns(0.58, left, right, window))
    }
}
