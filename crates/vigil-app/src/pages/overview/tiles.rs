//! The live tiles: processor, memory, graphics and system drive.

use gpui_kit::base::Button as BaseButton;
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::{
    AnyElement, Div, FontWeight, Hsla, InteractiveElement as _, IntoElement, ParentElement, Role, SharedString,
    StatefulInteractiveElement as _, Styled, div, px,
};
use serde_json::Value;

use crate::app::{Ctx, Focus};
use crate::format::{pct, size};
use crate::i18n::{t, tf, tn};
use crate::live::Live;
use crate::pages::performance::{Line, chart};
use crate::theme::{FONT_DISPLAY, RADIUS_CARD, Tokens};
use crate::ui::kit::{self, J as _};

struct Tile {
    id: &'static str,
    title: String,
    value: String,
    detail: String,
    level: Option<Hsla>,
    series: Option<(Vec<f64>, Hsla)>,
    /// A share of a whole, drawn as a meter at the bottom (the drive's used space).
    meter: Option<(f64, Hsla)>,
    page: &'static str,
    focus: Option<String>,
}

/// A live tile: its name, the figure, a detail line and, along the bottom, its recent history or
/// a meter. The whole tile opens its page.
fn tile(t: Tile, ctx: &Ctx, tk: &Tokens) -> AnyElement {
    let ctx = ctx.clone();
    let name: SharedString = format!("{} {}", t.title, t.value).into();
    let tk = *tk;
    BaseButton::new(t.id)
        .role(Role::Button)
        .accessibility_label(name)
        .flex()
        .flex_col()
        .items_start()
        .justify_start()
        .h(px(128.))
        .pt(px(12.))
        .px(px(14.))
        .pb(px(12.))
        .bg(tk.surface)
        .border_1()
        .border_color(tk.rule)
        .rounded(RADIUS_CARD)
        .overflow_hidden()
        .hover(move |s| s.bg(tk.control_hover))
        .active(move |s| s.bg(tk.surface2))
        .on_click(move |_, window, cx| {
            ctx.go_to(t.page, t.focus.clone().map(Focus::Resource), window, cx);
        })
        .child(div().text_size(px(12.)).text_color(tk.ink2).child(t.title))
        .child(
            div()
                .font_family(FONT_DISPLAY)
                .text_size(px(24.))
                .line_height(px(32.))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(t.level.unwrap_or(tk.ink))
                .child(t.value),
        )
        .child(
            div()
                .w_full()
                .text_size(px(12.))
                .text_color(tk.ink3)
                .whitespace_nowrap()
                .overflow_hidden()
                .text_ellipsis()
                .child(t.detail),
        )
        .when_some(t.series, |this, (values, hue)| {
            let values = values[values.len().saturating_sub(60)..].to_vec();
            this.child(div().w_full().flex_1().min_h(px(20.)).mt(px(6.)).child(chart(
                vec![Line { values, dashed: false }],
                100.0,
                60,
                hue,
                tk,
                false,
            )))
        })
        .when_some(t.meter, |this, (share, color)| {
            this.child(div().flex_1())
                .child(kit::meter(share, color, None, 6., &tk))
        })
        .into_any_element()
}

/// The tiles of this computer. `drive` is the system drive, once read.
pub fn all(ctx: &Ctx, live: &Live, drive: Option<&Value>, tk: &Tokens) -> Vec<AnyElement> {
    let snap = live.snapshot.as_ref();
    let dash = "—".to_string();
    let mut tiles: Vec<AnyElement> = Vec::new();
    tiles.push(tile(
        Tile {
            id: "ov-cpu",
            title: t("res.cpu"),
            value: snap.map(|s| pct(f64::from(s.cpu), 0)).unwrap_or(dash.clone()),
            detail: snap
                .map(|s| tn("overview.logical", s.per_core.len() as u64, &[]))
                .unwrap_or_default(),
            level: None,
            series: Some((live.cpu.iter().map(|v| f64::from(*v)).collect(), tk.chart_cpu)),
            meter: None,
            page: "performance",
            focus: Some("cpu".into()),
        },
        ctx,
        tk,
    ));
    tiles.push(tile(
        Tile {
            id: "ov-memory",
            title: t("res.memory"),
            value: snap
                .filter(|s| s.memory.total > 0)
                .map(|s| pct(s.memory.used as f64 / s.memory.total as f64 * 100.0, 0))
                .unwrap_or(dash.clone()),
            detail: snap
                .map(|s| tf("overview.available", &[("size", &size(s.memory.available as f64, 1))]))
                .unwrap_or_default(),
            level: None,
            series: Some((live.memory.iter().map(|v| f64::from(*v)).collect(), tk.chart_memory)),
            meter: None,
            page: "performance",
            focus: Some("memory".into()),
        },
        ctx,
        tk,
    ));
    if let Some(gpu) = snap.and_then(|s| s.gpus.iter().max_by_key(|g| g.dedicated_total)) {
        let key = format!("gpu:{}", gpu.luid);
        tiles.push(tile(
            Tile {
                id: "ov-gpu",
                title: t("res.gpu"),
                value: pct(f64::from(gpu.utilization), 0),
                detail: tf(
                    "overview.vram",
                    &[
                        ("used", &size(gpu.dedicated_used as f64, 1)),
                        ("total", &size(gpu.dedicated_total as f64, 0)),
                    ],
                ),
                level: None,
                series: live
                    .series
                    .get(&key)
                    .map(|s| (s.iter().copied().collect(), tk.chart_gpu)),
                meter: None,
                page: "performance",
                focus: Some(key),
            },
            ctx,
            tk,
        ));
    }
    if let Some(d) = drive {
        let total = d.n("total");
        let free = d.n("free");
        let share = if total > 0.0 { free / total * 100.0 } else { 0.0 };
        let level = if share < 5.0 {
            Some(tk.bad)
        } else if share < 12.0 {
            Some(tk.warn)
        } else {
            None
        };
        tiles.push(tile(
            Tile {
                id: "ov-drive",
                title: tf("overview.drive", &[("drive", d.s("mount").trim_end_matches('\\'))]),
                value: tf("overview.free", &[("size", &size(free, 0))]),
                detail: tf(
                    "overview.freeShare",
                    &[("pct", &pct(share, 0)), ("total", &size(total, 1))],
                ),
                level,
                series: None,
                meter: (total > 0.0).then(|| (1.0 - free / total, level.unwrap_or(tk.chart_disk))),
                page: "storage",
                focus: None,
            },
            ctx,
            tk,
        ));
    }
    tiles
}

/// How many tiles go in a row of `width`: as many as fit without leaving a last row half empty.
fn per_row(count: usize, width: f32) -> usize {
    let fit = (width / 210.).floor().clamp(1., 4.) as usize;
    (1..=fit.min(count).max(1))
        .rev()
        .find(|n| count.is_multiple_of(*n))
        .unwrap_or(1)
}

/// The tiles in rows of the same width.
pub fn grid(tiles: Vec<AnyElement>, width: f32) -> Div {
    let basis = 0.95 / per_row(tiles.len(), width) as f32;
    div().flex().flex_wrap().gap_3().children(
        tiles
            .into_iter()
            .map(|t| div().flex_basis(gpui_kit::relative(basis)).flex_grow(1.).child(t)),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_row_of_tiles_is_left_half_empty() {
        assert_eq!(per_row(4, 940.), 4);
        assert_eq!(per_row(4, 700.), 2);
        assert_eq!(per_row(4, 300.), 1);
        assert_eq!(per_row(3, 940.), 3);
        assert_eq!(per_row(3, 500.), 1);
        assert_eq!(per_row(0, 940.), 1);
    }
}
