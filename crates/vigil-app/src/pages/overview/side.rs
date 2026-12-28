//! The right column: quick actions, what changed since the last scan, the security state and the
//! scan's coverage notes.

use gpui_kit::{
    AnyElement, Div, ElementId, FontWeight, InteractiveElement as _, IntoElement, ParentElement, Role, Styled, div, px,
};
use serde_json::Value;

use super::verdict_glyph;
use crate::app::{Ctx, Focus};
use crate::i18n::{t, tf, tn};
use crate::icons;
use crate::pages::common::when;
use crate::pages::labels::by_verdict;
use crate::theme::Tokens;
use crate::ui::content_button;
use crate::ui::kit::{self, J as _, Readout};

/// The tasks people open Vigil for, one click away.
pub fn quick_actions(ctx: &Ctx, tk: &Tokens) -> Div {
    let hover = tk.hover;
    let quick: Vec<AnyElement> = [
        ("storage", "overview.quickStorage", "overview.quickStorageNote"),
        ("startup", "overview.quickStartup", "overview.quickStartupNote"),
        ("protection", "overview.quickDefender", "overview.quickDefenderNote"),
        ("restore", "overview.quickRestore", "overview.quickRestoreNote"),
        ("assistant", "overview.quickAsk", "overview.quickAskNote"),
    ]
    .into_iter()
    .enumerate()
    .map(|(i, (target, title, note))| {
        let c = ctx.clone();
        let glyph = crate::nav::glyph(target);
        let color = match target {
            "storage" => tk.chart_disk,
            "startup" => tk.chart_net,
            "protection" => tk.ok,
            "restore" => tk.chart_memory,
            _ => tk.brand,
        };
        div()
            .flex_basis(gpui_kit::relative(0.45))
            .flex_grow(1.)
            .min_w(px(160.))
            .child(
                content_button(ElementId::NamedInteger("ov-quick".into(), i as u64))
                    .role(Role::Button)
                    .accessibility_label(t(title))
                    .w_full()
                    .h_full()
                    .flex()
                    .flex_col()
                    .items_start()
                    .justify_start()
                    .gap(px(6.))
                    .p(px(12.))
                    .rounded(px(8.))
                    .bg(tk.surface)
                    .border_1()
                    .border_color(tk.rule)
                    .hover(move |s| s.bg(hover))
                    .on_click(move |_, window, cx| c.go(target, window, cx))
                    .child(
                        div()
                            .w(px(32.))
                            .h(px(32.))
                            .flex()
                            .items_center()
                            .justify_center()
                            .rounded(px(8.))
                            .bg(color.opacity(0.14))
                            .child(icons::icon(glyph, 16.0, color)),
                    )
                    .child(div().font_weight(FontWeight::SEMIBOLD).child(t(title)))
                    .child(kit::faint(t(note), tk)),
            )
            .into_any_element()
    })
    .collect();
    kit::section(
        kit::section_head(t("overview.quick"), tk),
        div().flex().flex_wrap().gap_2().children(quick),
    )
}

/// What changed since the previous scan in the same folder: a section with the tally in its
/// header and the new, changed and vanished items in one group.
pub fn since(ctx: &Ctx, changes: &Value, items: &[Value], ignored: &[String], tk: &Tokens) -> Div {
    let previous = changes.at("previous");
    let started = when(previous.s("started"));
    let title = if started.is_empty() {
        t("overview.sinceUndated")
    } else {
        tf("overview.since", &[("when", &started)])
    };
    let find = |id: &str| {
        items
            .iter()
            .find(|i| i.s("id") == id && !ignored.iter().any(|x| x == id))
    };
    let mut fresh: Vec<&Value> = changes.strs("new").into_iter().filter_map(find).collect();
    fresh.sort_by(|a, b| by_verdict(a, b));
    let mut altered: Vec<(&Value, Vec<String>)> = changes
        .a("changed")
        .iter()
        .filter_map(|c| find(c.s("id")).map(|i| (i, c.strs("what").into_iter().map(str::to_string).collect())))
        .collect();
    altered.sort_by(|a, b| by_verdict(a.0, b.0));
    let gone = changes.a("gone");
    let posture = changes.strs("posture");
    let mut tally = Vec::new();
    for (key, n) in [
        ("overview.sinceNew", changes.a("new").len()),
        ("overview.sinceGone", gone.len()),
        ("overview.sinceChanged", changes.a("changed").len()),
        ("overview.sinceSettings", posture.len()),
    ] {
        if n > 0 {
            tally.push(tn(key, n as u64, &[]));
        }
    }
    let head = kit::section_head(title, tk);
    let mut rows: Vec<AnyElement> = Vec::new();
    if tally.is_empty() {
        rows.push(kit::note_row(t("overview.sinceNothing"), tk));
        return kit::section(head, kit::group(rows, tk));
    }
    rows.push(kit::note_row(tally.join(" · "), tk));
    for (i, item) in fresh.iter().take(5).enumerate() {
        let c = ctx.clone();
        let id = item.s("id").to_string();
        let v = item.s("verdict");
        rows.push(
            kit::NavRow::new(
                ElementId::NamedInteger("ov-new".into(), i as u64),
                item.s("title").to_string(),
            )
            .lead(kit::lead_glyph(verdict_glyph(v), tk.verdict(v)))
            .trail(t("overview.sinceNewTitle"), tk.ink3)
            .build(move |window, cx| c.find(Focus::Item(id.clone()), window, cx), tk),
        );
    }
    for (i, (item, what)) in altered.iter().take(4).enumerate() {
        let c = ctx.clone();
        let id = item.s("id").to_string();
        let v = item.s("verdict");
        rows.push(
            kit::NavRow::new(
                ElementId::NamedInteger("ov-chg".into(), i as u64),
                item.s("title").to_string(),
            )
            .subtitle(what.join(" · "))
            .lead(kit::lead_glyph(verdict_glyph(v), tk.verdict(v)))
            .trail(t("overview.sinceChangedTitle"), tk.ink3)
            .build(move |window, cx| c.find(Focus::Item(id.clone()), window, cx), tk),
        );
    }
    if altered.len() > 4 {
        rows.push(kit::note_row(
            tn("overview.sinceMore", (altered.len() - 4) as u64, &[]),
            tk,
        ));
    }
    if !posture.is_empty() {
        rows.push(kit::info_row(
            Some(kit::lead_glyph(icons::SETTINGS, tk.ink2)),
            t("overview.sinceSettingsTitle"),
            Some(posture.iter().take(8).copied().collect::<Vec<_>>().join(" · ")),
            tk,
        ));
    }
    if !gone.is_empty() {
        let names: Vec<String> = gone.iter().take(4).map(|g| g.s("title").to_string()).collect();
        let mut line = names.join(" · ");
        if gone.len() > 4 {
            line = format!("{line} · {}", tn("overview.sinceMore", (gone.len() - 4) as u64, &[]));
        }
        rows.push(kit::info_row(
            Some(kit::lead_glyph(icons::DELETE, tk.ink3)),
            t("overview.sinceGoneTitle"),
            Some(line),
            tk,
        ));
    }
    if fresh.len() > 1 {
        let c = ctx.clone();
        let ids: Vec<String> = fresh.iter().map(|i| i.s("id").to_string()).collect();
        rows.push(kit::footer_row(vec![
            kit::link(
                "ov-new-all",
                tn("overview.sinceShowNew", fresh.len() as u64, &[]),
                move |window, cx| c.find(Focus::Items(ids.clone(), t("findings.newSince")), window, cx),
                tk,
            )
            .into_any_element(),
        ]));
    }
    kit::section(head, kit::group(rows, tk))
}

/// Microsoft Defender, the firewall, UAC and the system as the scan read them, with the way to
/// their pages.
pub fn security(ctx: &Ctx, posture: &Value, tk: &Tokens) -> Div {
    let open_protection = ctx.clone();
    let open_posture = ctx.clone();
    kit::section(
        kit::section_head(t("overview.security"), tk),
        kit::group(
            vec![
                div()
                    .px(px(16.))
                    .py(px(4.))
                    .child(kit::readouts("ov-sec", security_rows(posture, tk), 180., tk))
                    .into_any_element(),
                kit::footer_row(vec![
                    kit::link(
                        "ov-protection",
                        t("overview.openProtection"),
                        move |window, cx| open_protection.go("protection", window, cx),
                        tk,
                    )
                    .into_any_element(),
                    kit::link(
                        "ov-posture",
                        t("overview.openPosture"),
                        move |window, cx| open_posture.go("posture", window, cx),
                        tk,
                    )
                    .into_any_element(),
                ]),
            ],
            tk,
        ),
    )
}

/// What the scan could not read.
pub fn coverage(notes: &[Value], tk: &Tokens) -> Div {
    kit::section(
        kit::section_head(t("overview.coverage"), tk),
        kit::group(
            notes
                .iter()
                .take(12)
                .map(|n| kit::note_row(format!("{}: {}", kit::humanize(n.s("area")), n.s("message")), tk))
                .collect(),
            tk,
        ),
    )
}

/// The security state: what the scan read of Defender, the firewall, UAC and the system.
fn security_rows(posture: &Value, tk: &Tokens) -> Vec<Readout> {
    let mut entries: Vec<(String, Value)> = Vec::new();
    let Some(map) = posture.as_object() else {
        return Vec::new();
    };
    for key in ["system", "computer"] {
        if let Some(v) = map.get(key) {
            entries.push((key.to_string(), v.clone()));
        }
    }
    if let Some(defender) = map.get("defender").and_then(Value::as_object) {
        for key in [
            "realtime_protection",
            "tamper_protection",
            "signature_age_days",
            "last_quick_scan",
            "last_full_scan",
        ] {
            if let Some(v) = defender.get(key) {
                entries.push((key.to_string(), v.clone()));
            }
        }
    }
    for (key, v) in map {
        if !matches!(key.as_str(), "system" | "computer" | "defender") {
            entries.push((key.clone(), v.clone()));
        }
    }
    entries
        .into_iter()
        .take(24)
        .map(|(key, v)| {
            let name = crate::i18n::t_or(&format!("posture.{key}"), &kit::humanize(&key));
            let status = match key.as_str() {
                "realtime_protection" | "tamper_protection" | "is_administrator" => {
                    v.as_bool().map(|b| if b { tk.ok } else { tk.bad })
                }
                "firewall" => v.as_object().map(|o| {
                    if o.values().all(|x| x.as_bool() == Some(true)) {
                        tk.ok
                    } else {
                        tk.bad
                    }
                }),
                "uac" => Some(if v.as_str() == Some("enabled") { tk.ok } else { tk.bad }),
                "remote_desktop" => Some(if v.as_str() == Some("enabled") { tk.warn } else { tk.ok }),
                "last_full_scan" => Some(if matches!(v.as_str(), Some("never") | Some("")) {
                    tk.warn
                } else {
                    tk.ok
                }),
                "signature_age_days" => v.as_f64().map(|d| {
                    if d <= 7.0 {
                        tk.ok
                    } else if d <= 30.0 {
                        tk.warn
                    } else {
                        tk.bad
                    }
                }),
                _ => None,
            };
            Readout::new(name, fmt(&v)).status(status)
        })
        .collect()
}

/// A posture word the scan writes in English ("enabled", "never"), in the window's language.
fn word(text: &str) -> String {
    match text {
        "enabled" => t("common.enabled"),
        "disabled" => t("common.disabled"),
        "never" => t("common.never"),
        other => other.to_string(),
    }
}

/// A posture value as text: yes / no, lists, "name: value · ..." pairs (names translated).
pub fn fmt(v: &Value) -> String {
    match v {
        Value::Bool(b) => t(if *b { "common.yes" } else { "common.no" }),
        Value::String(s) => word(s),
        Value::Array(items) if items.is_empty() => t("common.none"),
        Value::Array(items) => items.iter().map(kit::text).collect::<Vec<_>>().join(", "),
        Value::Object(map) if map.is_empty() => t("common.none"),
        Value::Object(map) => map
            .iter()
            .map(|(k, v)| {
                let name = crate::i18n::t_or(&format!("posture.part.{}", k.to_lowercase()), &kit::humanize(k));
                let value = match v {
                    Value::Bool(_) | Value::String(_) => fmt(v),
                    other => kit::text(other),
                };
                format!("{name}: {value}")
            })
            .collect::<Vec<_>>()
            .join(" · "),
        other => kit::text(other),
    }
}
