//! The treemap: areas as squares as the box allows.

use crate::format::size;
use crate::i18n::t;
use crate::theme::Tokens;
use crate::ui::kit::{self, J as _};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::{
    Div, ElementId, FontWeight, InteractiveElement as _, ParentElement, Role, SharedString,
    StatefulInteractiveElement as _, Styled, Window, div, px, relative,
};
use serde_json::Value;
use std::sync::Arc;

/// Opens child `index` of the folder shown.
type Open = Arc<dyn Fn(usize, &mut Window, &mut gpui_kit::App)>;

/// One tile of the treemap: a child of the folder (`None`: the small entries grouped as "other"),
/// its size and its rectangle in a 1.6 × 1 box.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Tile {
    pub(super) child: Option<usize>,
    bytes: f64,
    pub(super) rect: (f64, f64, f64, f64),
}

/// What the space analysis shows of one folder: its children largest first (indexes into
/// `children`) and the treemap's tiles. Computed once per folder, not every frame.
#[derive(Debug, Clone, Default, PartialEq)]
pub(super) struct Layout {
    pub(super) order: Vec<usize>,
    pub(super) tiles: Vec<Tile>,
}

/// The box the treemap is laid out in (the usual shape of the panel); tiles are placed by fractions.
pub(super) const TREEMAP_BOX: (f64, f64) = (1.6, 1.0);

impl Layout {
    pub(super) fn of(node: &Value) -> Layout {
        let children = node.a("children");
        let mut order: Vec<usize> = (0..children.len()).collect();
        order.sort_by(|&a, &b| children[b].n("size").total_cmp(&children[a].n("size")));
        let mut entries: Vec<(f64, Option<usize>)> = order
            .iter()
            .filter(|&&i| children[i].n("size") > 0.0)
            .map(|&i| (children[i].n("size"), Some(i)))
            .collect();
        if node.n("other") > 0.0 {
            entries.push((node.n("other"), None));
        }
        entries.sort_by(|a, b| b.0.total_cmp(&a.0));
        let total: f64 = entries.iter().map(|e| e.0).sum();
        let tiles = if total > 0.0 {
            let (w, h) = TREEMAP_BOX;
            let areas: Vec<f64> = entries.iter().map(|e| e.0 * w * h / total).collect();
            squarify(&areas, w, h)
                .into_iter()
                .zip(entries)
                .map(|(rect, (bytes, child))| Tile { child, bytes, rect })
                .collect()
        } else {
            Vec::new()
        };
        Layout { order, tiles }
    }
}

/// A squarified treemap of a folder's children (and what was merged as "Other").
pub(super) fn treemap(node: &Value, layout: &Layout, open: Open, tk: &Tokens) -> gpui_kit::Stateful<Div> {
    let frame = div()
        .id("treemap")
        .role(Role::Group)
        .aria_label(t("storage.tabSpace"))
        .relative()
        .w_full()
        .h(px(360.))
        .rounded(px(7.))
        .bg(tk.sunken)
        .border_1()
        .border_color(tk.rule)
        .overflow_hidden();
    if layout.tiles.is_empty() {
        return frame
            .flex()
            .items_center()
            .justify_center()
            .child(kit::faint(t("treemap.empty"), tk));
    }
    let (w, h) = TREEMAP_BOX;
    let children = node.a("children");
    let mut map = frame;
    for (index, tile) in layout.tiles.iter().enumerate() {
        let (x, y, rw, rh) = tile.rect;
        let bytes = tile.bytes;
        let child = tile.child.and_then(|i| children.get(i));
        let fill = match child {
            None => tk.ink3.opacity(0.35),
            Some(c) if !c.b("isDir") => tk.chart2.opacity(0.55),
            Some(_) => tk.chart_cpu.opacity(0.78 - (index % 5) as f32 * 0.08),
        };
        let name = child
            .map(|c| vigil_core::display::shown_line(c.s("name")))
            .unwrap_or_else(|| t("treemap.other"));
        let tip = format!(
            "{}\n{}",
            child
                .map(|c| vigil_core::display::shown(c.s("path")))
                .unwrap_or_else(|| t("treemap.other")),
            size(bytes, 1)
        );
        let drill = tile
            .child
            .filter(|_| child.is_some_and(|c| c.b("isDir") && !c.a("children").is_empty()));
        let open = open.clone();
        let wide = rw / w > 0.07;
        let tall = rh / h > 0.08;
        map = map.child(
            div()
                .id(ElementId::NamedInteger("tm".into(), index as u64))
                .absolute()
                .left(relative((x / w) as f32))
                .top(relative((y / h) as f32))
                .w(relative((rw / w) as f32))
                .h(relative((rh / h) as f32))
                .bg(fill)
                .border_1()
                .border_color(tk.surface)
                .px(px(6.))
                .py(px(4.))
                .overflow_hidden()
                .text_size(px(12.))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(tk.ink)
                .hover(|s| s.opacity(0.85))
                .role(Role::Button)
                .aria_label(SharedString::from(tip.replace('\n', " ")))
                .tooltip(move |window, cx| gpui_kit::component::tooltip::Tooltip::new(tip.clone()).build(window, cx))
                .when_some(drill, |this, child| {
                    this.on_click(move |_, window, cx| open(child, window, cx))
                })
                .when(wide && tall, |this| {
                    this.child(div().overflow_hidden().text_ellipsis().whitespace_nowrap().child(name))
                        .when(rh / h > 0.13, |this| {
                            this.child(div().font_weight(FontWeight::NORMAL).opacity(0.9).child(size(bytes, 1)))
                        })
                }),
        );
    }
    map
}

/// Squarified treemap (Bruls, Huizing, van Wijk): rectangles (x, y, w, h) for `areas` (largest
/// first) filling a `w` × `h` box.
pub(super) fn squarify(areas: &[f64], w: f64, h: f64) -> Vec<(f64, f64, f64, f64)> {
    let mut out = Vec::with_capacity(areas.len());
    let (mut x, mut y, mut w, mut h) = (0.0, 0.0, w, h);
    let mut i = 0;
    while i < areas.len() {
        let side = w.min(h);
        let worst = |row: &[f64]| -> f64 {
            let sum: f64 = row.iter().sum();
            let max = row.iter().cloned().fold(f64::MIN, f64::max);
            let min = row.iter().cloned().fold(f64::MAX, f64::min);
            if sum <= 0.0 || min <= 0.0 {
                return f64::MAX;
            }
            (side * side * max / (sum * sum)).max(sum * sum / (side * side * min))
        };
        let mut end = i + 1;
        while end < areas.len() && worst(&areas[i..=end]) <= worst(&areas[i..end]) {
            end += 1;
        }
        let row = &areas[i..end];
        let sum: f64 = row.iter().sum();
        let thickness = if side > 0.0 { sum / side } else { 0.0 };
        let mut offset = 0.0;
        for area in row {
            let length = if thickness > 0.0 { area / thickness } else { 0.0 };
            if w >= h {
                out.push((x, y + offset, thickness, length));
            } else {
                out.push((x + offset, y, length, thickness));
            }
            offset += length;
        }
        if w >= h {
            x += thickness;
            w -= thickness;
        } else {
            y += thickness;
            h -= thickness;
        }
        i = end;
    }
    out
}
