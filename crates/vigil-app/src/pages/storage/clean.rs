//! What can be cleaned, measured before it is offered.

use crate::data;
use crate::format::{num, size};
use crate::i18n::{t, tf, tn};
use crate::pages::common;
use crate::theme::Tokens;
use crate::ui;
use crate::ui::kit::{self, J as _};
use futures::StreamExt as _;
use futures::channel::mpsc;
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::{
    AppContext as _, Context, Div, ElementId, FontWeight, InteractiveElement as _, ParentElement,
    StatefulInteractiveElement as _, Styled, Window, div, px,
};
use serde_json::{Value, json};

use super::StoragePage;

impl StoragePage {
    fn usable(&self, target: &Value) -> bool {
        target.n("size") > 0.0 && (!target.b("admin") || self.ctx.elevated)
    }

    pub(super) fn measure(&mut self, cx: &mut Context<Self>) {
        if self.measuring {
            return;
        }
        self.measuring = true;
        self.status = t("storage.looking");
        let (tx, mut rx) = mpsc::unbounded::<String>();
        let core = self.ctx.core.clone();
        let task = cx.background_spawn(async move {
            match core {
                Some(st) => serde_json::to_value(vigil_core::api::cleanup_measure(&st, &|line| {
                    let _ = tx.unbounded_send(line.to_string());
                }))
                .map_err(|e| e.to_string()),
                None => Ok(data::demo("cleanup")),
            }
        });
        cx.spawn(async move |this, cx| {
            let follow = this.clone();
            let mut cx2 = cx.clone();
            let progress = async move {
                while let Some(line) = rx.next().await {
                    let _ = follow.update(&mut cx2, |page, cx| {
                        page.status = line;
                        cx.notify();
                    });
                }
            };
            let (result, ()) = futures::join!(task, progress);
            let _ = this.update(cx, |page, cx| {
                page.measuring = false;
                match result {
                    Ok(v) => {
                        page.targets = v.as_array().cloned().unwrap_or_default();
                        page.checked = page
                            .targets
                            .iter()
                            .filter(|x| x.b("selected") && page.usable(x))
                            .map(|x| x.s("key").to_string())
                            .collect();
                        let total: f64 = page
                            .targets
                            .iter()
                            .filter(|x| !x.b("admin") || page.ctx.elevated)
                            .map(|x| x.n("size"))
                            .sum();
                        page.status = tn(
                            "storage.measured",
                            page.targets.len() as u64,
                            &[("size", &size(total, 1))],
                        );
                    }
                    Err(e) => page.status = tf("storage.measureFailed", &[("error", &e)]),
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub(super) fn clean_tab(&self, cx: &mut Context<Self>, window: &Window, tk: &Tokens) -> Div {
        let mut groups: Vec<(String, Vec<&Value>)> = Vec::new();
        for target in &self.targets {
            let g = target.s("group").to_string();
            match groups.iter_mut().find(|(name, _)| *name == g) {
                Some((_, list)) => list.push(target),
                None => groups.push((g, vec![target])),
            }
        }
        let mut list = div().flex().flex_col();
        for (g, mut members) in groups {
            members.sort_by(|a, b| b.n("size").total_cmp(&a.n("size")));
            let total: f64 = members.iter().map(|m| m.n("size")).sum();
            list = list.child(
                div()
                    .flex()
                    .px_2()
                    .py_1()
                    .bg(tk.surface2)
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_size(px(13.))
                    .child(div().flex_1().child(g))
                    .child(div().w(px(110.)).child(size(total, 1)))
                    .child(div().w(px(90.))),
            );
            for target in members {
                let key = target.s("key").to_string();
                let usable = self.usable(target);
                let mut tip = target.s("description").to_string();
                if target.has("note") {
                    tip = format!("{tip}\n{}", vigil_core::display::shown(target.s("note")));
                }
                if target.b("admin") && !self.ctx.elevated {
                    tip = format!("{tip}\n{}", t("storage.needsAdmin"));
                }
                let weak = cx.entity().downgrade();
                let focus = cx.entity().downgrade();
                let check_key = key.clone();
                let focus_key = key.clone();
                list = list.child(
                    div()
                        .id(ElementId::Name(format!("st-t-{key}").into()))
                        .flex()
                        .items_center()
                        .px_2()
                        .h(px(28.))
                        .text_size(px(13.))
                        .when(self.focus_key.as_deref() == Some(key.as_str()), |this| {
                            this.bg(tk.table_select)
                        })
                        .when(!usable, |this| this.text_color(tk.ink3))
                        .tooltip(move |window, cx| {
                            gpui_kit::component::tooltip::Tooltip::new(tip.clone()).build(window, cx)
                        })
                        .on_click(move |_, _, cx| {
                            let _ = focus.update(cx, |this, cx| {
                                this.focus_key = Some(focus_key.clone());
                                cx.notify();
                            });
                        })
                        .child(div().flex_1().child(ui::check_box(
                            ElementId::Name(format!("st-c-{key}").into()),
                            self.checked.contains(&key),
                            !usable,
                            target.s("label").to_string(),
                            move |on, _, cx| {
                                let _ = weak.update(cx, |this, cx| {
                                    if on {
                                        this.checked.insert(check_key.clone());
                                    } else {
                                        this.checked.remove(&check_key);
                                    }
                                    this.focus_key = Some(check_key.clone());
                                    cx.notify();
                                });
                            },
                            tk,
                        )))
                        .child(div().w(px(110.)).child(size(target.n("size"), 1)))
                        .child(div().w(px(90.)).text_color(tk.ink3).child(if target.n("files") > 0.0 {
                            num(target.n("files"), 0)
                        } else {
                            String::new()
                        })),
                );
            }
        }
        let focused = self
            .focus_key
            .as_ref()
            .and_then(|k| self.targets.iter().find(|x| x.s("key") == k));
        let chosen: Vec<&Value> = self
            .targets
            .iter()
            .filter(|x| self.checked.contains(x.s("key")) && self.usable(x))
            .collect();
        let chosen_total: f64 = chosen.iter().map(|x| x.n("size")).sum();
        let keys: Vec<String> = chosen.iter().map(|x| x.s("key").to_string()).collect();
        // What is chosen, in large type, with the one button that frees it: the first thing seen.
        let summary = div()
            .flex()
            .flex_wrap()
            .items_center()
            .gap_4()
            .p_4()
            .rounded(crate::theme::RADIUS_CARD)
            .bg(tk.brand_soft)
            .border_1()
            .border_color(tk.rule)
            .child(
                div()
                    .flex_1()
                    .min_w(px(220.))
                    .flex()
                    .flex_col()
                    .gap_1()
                    .child(kit::faint(t("storage.chosenTitle"), tk))
                    .child(
                        div()
                            .font_family(crate::theme::FONT_DISPLAY)
                            .text_size(px(28.))
                            .line_height(px(34.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(if chosen.is_empty() {
                                t("storage.nothingSelected")
                            } else {
                                size(chosen_total, 1)
                            }),
                    )
                    .child(kit::faint(t("storage.chosenNote"), tk)),
            )
            .child(
                ui::accent_button("st-clean", t("storage.clean"))
                    .disabled(keys.is_empty() || self.measuring || self.acting.busy)
                    .on_click(cx.listener(move |this, _, window, cx| {
                        if this.acting.busy {
                            return;
                        }
                        this.last = "clean";
                        common::send_json(this, json!({"kind": "cleanup", "keys": keys}), window, cx);
                    })),
            );
        let mut left = kit::panel(tk)
            .child(
                kit::row()
                    .child(kit::h2(t("storage.junk")))
                    .child(div().flex_1())
                    .child(
                        ui::button("st-again", t("storage.scanAgain"))
                            .disabled(self.measuring)
                            .on_click(cx.listener(|this, _, _, cx| this.measure(cx))),
                    ),
            )
            .child(kit::muted(self.status.clone(), tk))
            .child(summary)
            .child(list);
        if let Some(f) = focused {
            let mut text = format!("{} {}", f.s("description"), f.s("note")).trim().to_string();
            if f.n("minAgeHours") > 0.0 {
                text = format!("{text} {}", tn("storage.minAge", f.n("minAgeHours") as u64, &[]));
            }
            left = left.child(kit::body(text));
            let roots = f.strs("roots");
            if !roots.is_empty() {
                let mut paths = roots.iter().take(4).copied().collect::<Vec<_>>().join("; ");
                if roots.len() > 4 {
                    paths.push_str(" …");
                }
                left = left.child(kit::faint(tf("storage.location", &[("paths", &paths)]), tk));
            }
        }
        let disabled = !self.ctx.elevated || self.acting.busy;
        let right = kit::panel(tk)
            .child(kit::h2(t("storage.deeper")))
            .child(kit::h3(t("storage.componentStore")))
            .child(kit::muted(t("storage.componentStoreNote"), tk))
            .child(
                div().flex().child(
                    ui::button("st-component", t("storage.componentStoreClean"))
                        .disabled(disabled)
                        .on_click(cx.listener(|this, _, window, cx| {
                            if this.acting.busy {
                                return;
                            }
                            this.last = "";
                            common::send_json(
                                this,
                                json!({"kind": "tuning", "op": "disk.component_cleanup", "params": {}}),
                                window,
                                cx,
                            );
                        })),
                ),
            )
            .child(kit::h3(t("storage.diskCleanup")))
            .child(kit::muted(t("storage.diskCleanupNote"), tk))
            .child(div().flex().child(
                ui::button("st-cleanmgr", t("storage.diskCleanupOpen")).on_click(cx.listener(|this, _, window, cx| {
                    if this.acting.busy {
                        return;
                    }
                    this.last = "";
                    common::send_json(
                        this,
                        json!({"kind": "shell", "op": "tool", "name": "cleanmgr.exe"}),
                        window,
                        cx,
                    );
                })),
            ))
            .child(kit::h3(t("storage.settings")))
            .child(kit::muted(t("storage.settingsNote"), tk))
            .child(
                div()
                    .flex()
                    .child(ui::button("st-sense", t("storage.settingsOpen")).on_click(cx.listener(
                        |this, _, window, cx| {
                            if this.acting.busy {
                                return;
                            }
                            this.last = "";
                            common::send_json(
                                this,
                                json!({"kind": "shell", "op": "url", "url": "ms-settings:storagesense"}),
                                window,
                                cx,
                            );
                        },
                    ))),
            )
            .child(kit::faint(t("storage.hibernationHint"), tk));
        kit::columns(0.6, left, right, window)
    }
}
