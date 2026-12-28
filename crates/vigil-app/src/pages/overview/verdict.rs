//! The verdict card: how the computer is, what the scan was, and its findings by verdict.

use gpui_kit::base::Button as BaseButton;
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::{
    AnyElement, Div, ElementId, FontWeight, Hsla, InteractiveElement as _, IntoElement, ParentElement, Role,
    SharedString, StatefulInteractiveElement as _, Styled, div, px,
};
use serde_json::Value;

use crate::app::{Ctx, Focus};
use crate::format::pct;
use crate::i18n::{t, tf, tn};
use crate::icons;
use crate::pages::common::when;
use crate::pages::labels::{VERDICT_ORDER, risk_color, risk_label, verdict_label};
use crate::theme::{FONT_DISPLAY, Hero, RADIUS_CARD, Tokens};
use crate::ui;
use crate::ui::kit::{self, J as _};

/// How far the logo's waves reach into the card from its right edge.
const ART: f32 = 224.;

/// A ring `fraction` full: the track, then the arc from the top, clockwise.
fn ring(fraction: f32, track: Hsla, color: Hsla, size: f32, width: f32) -> impl IntoElement {
    gpui_kit::canvas(
        |_, _, _| {},
        move |bounds: gpui_kit::Bounds<gpui_kit::Pixels>, _, window, _| {
            let side = f32::from(bounds.size.width).min(f32::from(bounds.size.height));
            let cx0 = f32::from(bounds.origin.x) + side / 2.0;
            let cy0 = f32::from(bounds.origin.y) + side / 2.0;
            let r = side / 2.0 - width / 2.0 - 1.0;
            let arc = |from: f32, to: f32| {
                let mut path = gpui_kit::PathBuilder::stroke(px(width));
                let steps = 96;
                for i in 0..=steps {
                    let a = from + (to - from) * i as f32 / steps as f32;
                    let at = gpui_kit::point(px(cx0 + r * a.cos()), px(cy0 + r * a.sin()));
                    if i == 0 {
                        path.move_to(at);
                    } else {
                        path.line_to(at);
                    }
                }
                path.build().ok()
            };
            let start = -std::f32::consts::FRAC_PI_2;
            let full = std::f32::consts::TAU;
            if let Some(path) = arc(start, start + full) {
                window.paint_path(path, track);
            }
            let fraction = fraction.clamp(0.0, 1.0);
            if fraction > 0.0
                && let Some(path) = arc(start, start + full * fraction)
            {
                window.paint_path(path, color);
            }
        },
    )
    .w(px(size))
    .h(px(size))
}

/// The card. `visible` are the findings the person did not ignore; `posture` the score of the
/// security posture, once read.
pub fn card(
    ctx: &Ctx,
    analysis: &Value,
    visible: &[&Value],
    posture: Option<&Value>,
    scanning: bool,
    tk: &Tokens,
) -> Div {
    let brand = crate::theme::hero();
    let summary = analysis.at("summary");
    let level = summary.s("risk_level");
    let counts: Vec<(&'static str, usize)> = VERDICT_ORDER
        .iter()
        .map(|v| (*v, visible.iter().filter(|i| i.s("verdict") == *v).count()))
        .filter(|(_, n)| *n > 0)
        .collect();
    div()
        // The page is a column that scrolls: without this, a card that hides its overflow
        // shrinks to nothing when the page is taller than the window.
        .flex_none()
        .relative()
        .overflow_hidden()
        .flex()
        .flex_col()
        .gap_4()
        .p(px(24.))
        .bg(brand.fill)
        .text_color(brand.ink)
        .rounded(RADIUS_CARD)
        // The logo's waves, in the corner: the card is the logo's own teal.
        .child(
            div()
                .absolute()
                .right(px(ART - 260.))
                .bottom(px(-60.))
                .w(px(260.))
                .h(px(260.))
                .opacity(0.55)
                .child(gpui_kit::img(crate::shell::logo()).size_full()),
        )
        // The drawing starts at a straight edge: it comes out of the card's colour instead.
        .child(
            div()
                .absolute()
                .right(px(ART - 140.))
                .bottom_0()
                .w(px(141.))
                .h(px(200.))
                .bg(gpui_kit::linear_gradient(
                    90.,
                    gpui_kit::linear_color_stop(brand.fill, 0.),
                    gpui_kit::linear_color_stop(brand.fill.opacity(0.), 1.),
                )),
        )
        .child(
            div()
                .flex()
                .items_center()
                .gap(px(24.))
                .pr(px(ART - 24.))
                .child(lead(ctx, posture, brand))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .flex()
                        .flex_col()
                        .gap(px(2.))
                        .child(
                            div()
                                .text_size(px(12.))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(brand.mint)
                                .flex()
                                .items_center()
                                .gap_2()
                                .child(kit::dot(Some(risk_color(level, tk))))
                                .child(risk_label(level)),
                        )
                        .child(
                            div()
                                .font_family(FONT_DISPLAY)
                                .text_size(px(24.))
                                .line_height(px(32.))
                                .font_weight(FontWeight::SEMIBOLD)
                                .child(kit::plain(headline(summary, visible))),
                        )
                        .when(summary.has("summary"), |this| {
                            this.child(kit::body(summary.s("summary").to_string()).text_color(brand.ink2))
                        })
                        .child(
                            div()
                                .pt_1()
                                .text_size(px(12.))
                                .text_color(brand.ink2)
                                .child(scan_line(analysis)),
                        ),
                ),
        )
        .child(buttons(ctx, visible, scanning, brand))
        .children(bar(ctx, &counts, tk))
        .children(legend(ctx, &counts, brand, tk))
}

/// The AI's headline, or one from the local rules when there was no AI review.
fn headline(summary: &Value, visible: &[&Value]) -> String {
    if summary.has("headline") {
        return summary.s("headline").to_string();
    }
    let open: Vec<&&Value> = visible.iter().filter(|i| !i.b("trusted")).collect();
    let critical = open.iter().filter(|i| i.s("level") == "critical").count();
    let suspicious = open.iter().filter(|i| i.s("level") == "suspicious").count();
    if critical > 0 {
        tn("overview.headlineCritical", critical as u64, &[])
    } else if suspicious > 0 {
        tn("overview.headlineSuspicious", suspicious as u64, &[])
    } else {
        t("overview.headlineClean")
    }
}

/// When the scan ran, with which rights and who reviewed it.
fn scan_line(analysis: &Value) -> String {
    let meta = analysis.at("meta");
    let ai = analysis.at("ai");
    let mut parts = Vec::new();
    let started = when(meta.s("started"));
    if !started.is_empty() {
        parts.push(tf("overview.scanned", &[("when", &started)]));
    }
    parts.push(t(if meta.b("is_admin") {
        "overview.asAdmin"
    } else {
        "overview.notAdmin"
    }));
    if ai.has("with_verdict") {
        parts.push(tf("overview.aiBy", &[("model", ai.s("model"))]));
    } else if ai.has("reason") {
        parts.push(tf("overview.aiSkipped", &[("reason", ai.s("reason"))]));
    }
    parts.join(" · ")
}

/// The posture's score in a ring (it opens Security posture), or the shield while it is read.
fn lead(ctx: &Ctx, posture: Option<&Value>, brand: Hero) -> AnyElement {
    match posture {
        Some(score) if score.n("counted") > 0.0 => {
            let percent = score.n("percent");
            let open = ctx.clone();
            BaseButton::new("ov-posture-ring")
                .role(Role::Button)
                .accessibility_label(tf("overview.postureRing", &[("pct", &pct(percent, 0))]))
                .relative()
                .flex_none()
                .w(px(112.))
                .h(px(112.))
                .rounded(px(56.))
                .hover(move |s| s.bg(brand.hover))
                .on_click(move |_, window, cx| open.go("posture", window, cx))
                .child(div().absolute().top_0().left_0().child(ring(
                    (percent / 100.0) as f32,
                    brand.hover,
                    brand.mint,
                    112.,
                    10.,
                )))
                .child(
                    div()
                        .absolute()
                        .top_0()
                        .left_0()
                        .size_full()
                        .flex()
                        .flex_col()
                        .items_center()
                        .justify_center()
                        .child(
                            div()
                                .font_family(FONT_DISPLAY)
                                .text_size(px(28.))
                                .line_height(px(30.))
                                .font_weight(FontWeight::BOLD)
                                .child(pct(percent, 0)),
                        )
                        .child(
                            div()
                                .text_size(px(11.))
                                .text_color(brand.ink2)
                                .child(t("overview.posture")),
                        ),
                )
                .into_any_element()
        }
        _ => div()
            .w(px(56.))
            .h(px(56.))
            .flex_none()
            .flex()
            .items_center()
            .justify_center()
            .rounded(px(12.))
            .bg(brand.hover)
            .child(icons::icon(icons::SHIELD_PLAIN, 28.0, brand.mint))
            .into_any_element(),
    }
}

/// The two things to do from here: look at what matters, or scan again.
fn buttons(ctx: &Ctx, visible: &[&Value], scanning: bool, brand: Hero) -> Div {
    let review_verdict = ["remove", "disable", "review"]
        .into_iter()
        .find(|v| visible.iter().any(|i| i.s("verdict") == *v && !i.b("trusted")));
    let review = ctx.clone();
    let again = ctx.clone();
    div()
        .flex()
        .flex_wrap()
        .gap_2()
        .when_some(review_verdict, |this, verdict| {
            this.child(
                ui::FButton::new("ov-review", ui::Kind::Standard)
                    .label(t("overview.reviewNow"))
                    .glyph(icons::CHEVRON_RIGHT)
                    .colors(brand.mint, brand.on_mint, brand.mint.opacity(0.85))
                    .font_weight(FontWeight::SEMIBOLD)
                    .on_click(move |_, window, cx| review.find(Focus::Verdict(verdict.to_string()), window, cx)),
            )
        })
        .child(
            ui::FButton::new("ov-again", ui::Kind::Standard)
                .label(t("overview.scanAgain"))
                .glyph(icons::REFRESH)
                .colors(brand.hover, brand.ink, brand.ink.opacity(0.24))
                .disabled(scanning)
                .on_click(move |_, window, cx| again.scan_dialog(window, cx)),
        )
}

/// One bar for the open findings, a segment per verdict.
fn bar(ctx: &Ctx, counts: &[(&'static str, usize)], tk: &Tokens) -> Option<Div> {
    let open: Vec<(&'static str, usize)> = counts.iter().copied().filter(|(v, _)| *v != "trusted").collect();
    if open.is_empty() {
        return None;
    }
    Some(
        div()
            .flex()
            // Beside the drawing, not over it.
            .mr(px(ART - 24.))
            .h(px(8.))
            .gap(px(2.))
            .children(open.iter().map(|(v, n)| {
                let v = *v;
                let label = format!("{n} {}", verdict_label(v));
                let tip = label.clone();
                let c = ctx.clone();
                div()
                    .id(ElementId::Name(format!("ov-bar-{v}").into()))
                    .role(Role::Button)
                    .aria_label(SharedString::from(label))
                    .h_full()
                    .flex_basis(gpui_kit::relative(0.))
                    .flex_grow(*n as f32)
                    .min_w(px(6.))
                    .rounded(px(2.))
                    .bg(tk.verdict(v))
                    .hover(|s| s.opacity(0.8))
                    .tooltip(move |window, cx| {
                        gpui_kit::component::tooltip::Tooltip::new(tip.clone()).build(window, cx)
                    })
                    .on_click(move |_, window, cx| c.find(Focus::Verdict(v.to_string()), window, cx))
            })),
    )
}

/// How many findings have each verdict; each count opens them.
fn legend(ctx: &Ctx, counts: &[(&'static str, usize)], brand: Hero, tk: &Tokens) -> Option<Div> {
    if counts.is_empty() {
        return None;
    }
    Some(
        div()
            .flex()
            .flex_wrap()
            .items_center()
            .gap_2()
            .ml(px(-8.))
            .children(counts.iter().map(|(v, n)| {
                let v = *v;
                let c = ctx.clone();
                BaseButton::new(ElementId::Name(format!("ov-count-{v}").into()))
                    .role(Role::Button)
                    .accessibility_label(format!("{n} {}", verdict_label(v)))
                    .flex()
                    .items_center()
                    .gap_2()
                    .px(px(8.))
                    .py(px(3.))
                    .rounded(px(4.))
                    .text_size(px(13.))
                    .hover(move |s| s.bg(brand.hover))
                    .on_click(move |_, window, cx| c.find(Focus::Verdict(v.to_string()), window, cx))
                    .child(kit::dot(Some(tk.verdict(v))))
                    .child(div().font_weight(FontWeight::SEMIBOLD).child(n.to_string()))
                    .child(div().text_color(brand.ink2).child(verdict_label(v)))
            })),
    )
}
