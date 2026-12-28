//! Optimize: memory, gaming, drives, Windows' own tools, and the way to what starts with Windows.
//! Every change is a tuning or shell request through the action service; nothing here lowers security.

use std::sync::Arc;

use gpui_kit::{
    Context, Div, ElementId, FontWeight, IntoElement, ParentElement, Render, Styled, Subscription, Window, div, px,
};
use serde_json::{Value, json};
use vigil_core::state::AppState;

use crate::app::{Ctx, Focus};
use crate::data::{self, Src};
use crate::format::{pct, size};
use crate::i18n::{t, tf};
use crate::pages::Page;
use crate::pages::common::{self, Acting, Acts};
use crate::theme::{Tokens, tokens};
use crate::ui;
use crate::ui::kit::{self, J as _, Readout};

pub struct OptimizePage {
    ctx: Ctx,
    tuning: Option<Value>,
    hardware: Option<Value>,
    gpu_exe: Option<String>,
    acting: Acting,
    _subscriptions: Vec<Subscription>,
}

impl Acts for OptimizePage {
    fn acting(&mut self) -> &mut Acting {
        &mut self.acting
    }
    fn core(&self) -> Option<Arc<AppState>> {
        self.ctx.core.clone()
    }
    fn after(&mut self, _: &mut Window, cx: &mut Context<Self>) {
        self.reload(cx);
    }
}

impl Page for OptimizePage {
    fn build(ctx: Ctx, _: &mut Window, cx: &mut Context<Self>) -> Self {
        let subscriptions = vec![cx.observe(&ctx.live, |_, _, cx| cx.notify())];
        Self {
            ctx,
            tuning: None,
            hardware: None,
            gpu_exe: None,
            acting: Acting::default(),
            _subscriptions: subscriptions,
        }
    }

    fn opened(&mut self, _: Option<Focus>, _: &mut Window, cx: &mut Context<Self>) {
        self.reload(cx);
        let core = self.ctx.core.clone();
        common::read(
            cx,
            move || data::fetch(core.as_ref(), Src::Hardware(false)).ok(),
            |this: &mut Self, hardware, _| this.hardware = hardware,
        );
    }

    fn closed(&mut self, _: &mut Context<Self>) {
        self.acting.seen();
    }
}

impl OptimizePage {
    fn reload(&mut self, cx: &mut Context<Self>) {
        let core = self.ctx.core.clone();
        common::read(
            cx,
            move || data::fetch(core.as_ref(), Src::Tuning).ok(),
            |this: &mut Self, tuning, _| this.tuning = tuning,
        );
    }

    fn tune(&mut self, op: &str, params: Value, window: &mut Window, cx: &mut Context<Self>) {
        common::send_json(self, json!({"kind": "tuning", "op": op, "params": params}), window, cx);
    }

    /// What starts on its own is managed on the pages that list it.
    fn starts_card(&self, tk: &Tokens) -> Div {
        let rows = ["startup", "services", "tasks"]
            .into_iter()
            .map(|page| {
                let ctx = self.ctx.clone();
                kit::NavRow::new(
                    ElementId::Name(format!("op-go-{page}").into()),
                    t(&format!("page.{page}")),
                )
                .lead(kit::glyph(crate::nav::glyph(page), 16., tk.ink2).into_any_element())
                .build(move |window, cx| ctx.go(page, window, cx), tk)
            })
            .collect();
        kit::panel(tk)
            .child(kit::h2(t("optimize.starts")))
            .child(kit::muted(t("optimize.startsNote"), tk))
            .child(kit::group(rows, tk))
    }

    fn memory_card(&self, cx: &mut Context<Self>, tk: &Tokens) -> Div {
        let mut card = kit::panel(tk).child(kit::h2(t("res.memory")));
        let live = self.ctx.live.read(cx);
        match live.snapshot.as_ref().map(|s| s.memory.clone()) {
            Some(m) if m.total > 0 => {
                let hue = tk.chart_memory;
                let parts = vec![
                    (t("perf.inUse"), m.used.saturating_sub(m.modified) as f64, hue),
                    (t("perf.modified"), m.modified as f64, hue.opacity(0.6)),
                    (t("perf.standby"), m.standby as f64, hue.opacity(0.25)),
                    (t("perf.free"), m.free as f64, tk.sunken),
                ];
                let commit = if m.commit_limit > 0 {
                    m.commit as f64 / m.commit_limit as f64 * 100.0
                } else {
                    0.0
                };
                let state = if commit >= 90.0 {
                    t("optimize.memoryTight")
                } else if commit < 70.0 {
                    t("optimize.memoryPlenty")
                } else {
                    t("optimize.memoryModerate")
                };
                card = card
                    .child(kit::stacked_bar(&parts, m.total as f64, 36., tk))
                    .child(kit::row().gap_3().children(parts.iter().map(|(name, value, color)| {
                        kit::row()
                            .gap_1()
                            .child(div().w(px(10.)).h(px(10.)).bg(*color).border_1().border_color(tk.rule))
                            .child(kit::faint(name.clone(), tk))
                            .child(kit::body(size(*value, 1)).font_weight(FontWeight::SEMIBOLD))
                    })))
                    .child(kit::muted(
                        format!(
                            "{} {state}",
                            tf(
                                "optimize.memoryState",
                                &[
                                    ("available", &size(m.available as f64, 1)),
                                    ("total", &size(m.total as f64, 1)),
                                    ("commit", &size(m.commit as f64, 1)),
                                    ("limit", &size(m.commit_limit as f64, 1)),
                                    ("pct", &pct(commit, 0)),
                                ],
                            )
                        ),
                        tk,
                    ));
            }
            _ => card = card.child(kit::muted(t("optimize.readingMemory"), tk)),
        }
        let disabled = !self.ctx.elevated || self.acting.busy;
        card.child(kit::faint(t("optimize.standbyNote"), tk)).child(
            kit::row()
                .child(ui::button("op-purge", t("optimize.purge")).disabled(disabled).on_click(
                    cx.listener(|this, _, window, cx| this.tune("memory.purge_standby", json!({}), window, cx)),
                ))
                .child(
                    ui::button("op-trim", t("optimize.trimAll"))
                        .disabled(disabled)
                        .on_click(
                            cx.listener(|this, _, window, cx| this.tune("memory.trim_all", json!({}), window, cx)),
                        ),
                ),
        )
    }

    fn gaming_card(&self, cx: &mut Context<Self>, tk: &Tokens) -> Div {
        let tuning = self.tuning.clone().unwrap_or(Value::Null);
        let game = tuning.b("gameMode");
        let hags = tuning.at("hags").as_bool();
        let rows = vec![
            Readout::new(t("optimize.gameMode"), t(if game { "common.on" } else { "common.off" }))
                .status(game.then_some(tk.ok))
                .tip(t("optimize.gameModeTip")),
            Readout::new(
                t("optimize.hags"),
                match hags {
                    Some(true) => t("common.on"),
                    Some(false) => t("common.off"),
                    None => t("optimize.notSet"),
                },
            )
            .status((hags == Some(true)).then_some(tk.ok)),
        ];
        let busy = self.acting.busy;
        let mut card = kit::panel(tk)
            .child(kit::h2(t("optimize.gaming")))
            .child(kit::readouts("op-gaming", rows, 220., tk))
            .child(
                kit::row()
                    .child(
                        ui::button(
                            "op-game",
                            t(if game {
                                "optimize.gameModeOff"
                            } else {
                                "optimize.gameModeOn"
                            }),
                        )
                        .disabled(busy)
                        .on_click(cx.listener(move |this, _, window, cx| {
                            this.tune("gaming.game_mode", json!({"on": !game}), window, cx)
                        })),
                    )
                    .child(
                        ui::button(
                            "op-hags",
                            t(if hags == Some(true) {
                                "optimize.hagsOff"
                            } else {
                                "optimize.hagsOn"
                            }),
                        )
                        .disabled(!self.ctx.elevated || busy)
                        .on_click(cx.listener(move |this, _, window, cx| {
                            this.tune("gaming.hags", json!({"on": hags != Some(true)}), window, cx)
                        })),
                    ),
            )
            .child(kit::h3(t("optimize.gpuPerApp")))
            .child(kit::faint(t("optimize.gpuPerAppNote"), tk));
        let prefs = tuning.a("gpuPreferences");
        if !prefs.is_empty() {
            let rows = prefs
                .iter()
                .take(12)
                .map(|p| {
                    let value = match p.i("preference") {
                        0 => t("optimize.gpuAuto"),
                        1 => t("optimize.gpuSaving"),
                        2 => t("optimize.gpuHigh"),
                        n => n.to_string(),
                    };
                    Readout::new(kit::base_name(p.s("exe")), value).tip(p.s("exe"))
                })
                .collect();
            card = card.child(kit::readouts("op-gpu", rows, 220., tk));
        }
        card = card.child(
            div().flex().child(
                ui::button("op-choose", t("optimize.chooseApp"))
                    .disabled(self.ctx.demo())
                    .on_click(cx.listener(|this, _, window, cx| this.choose_exe(window, cx))),
            ),
        );
        if let Some(exe) = self.gpu_exe.clone() {
            let mut row = kit::row();
            for (pref, key) in [
                (0, "optimize.gpuAuto"),
                (1, "optimize.gpuSaving"),
                (2, "optimize.gpuHigh"),
            ] {
                let exe = exe.clone();
                row = row.child(
                    ui::button(ElementId::NamedInteger("op-pref".into(), pref), t(key))
                        .disabled(busy)
                        .on_click(cx.listener(move |this, _, window, cx| {
                            this.tune("gpu.preference", json!({"exe": exe, "preference": pref}), window, cx);
                            this.gpu_exe = None;
                        })),
                );
            }
            card = card
                .child(row)
                .child(kit::faint(tf("optimize.forApp", &[("app", kit::base_name(&exe))]), tk));
        }
        card
    }

    fn choose_exe(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let picked = cx.prompt_for_paths(gpui_kit::PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some(t("optimize.chooseApp").into()),
        });
        cx.spawn_in(window, async move |this, cx| {
            let Ok(Ok(Some(paths))) = picked.await else { return };
            let Some(path) = paths.into_iter().next() else { return };
            let text = path.display().to_string();
            if !text.to_lowercase().ends_with(".exe") {
                return;
            }
            let _ = this.update(cx, |this, cx| {
                this.gpu_exe = Some(text);
                cx.notify();
            });
        })
        .detach();
    }

    fn other_cards(&self, cx: &mut Context<Self>, tk: &Tokens) -> Vec<Div> {
        let busy = self.acting.busy;
        let elevated = self.ctx.elevated;
        let mut drives: Vec<(String, String)> = Vec::new();
        if let Some(hw) = &self.hardware {
            for disk in hw.a("disks") {
                let media = disk.s("media").to_uppercase();
                if media != "SSD" && media != "HDD" {
                    continue;
                }
                for letter in disk.strs("letters") {
                    drives.push((letter.trim_end_matches(':').to_string(), media.clone()));
                }
            }
        }
        drives.sort();
        let mut drive_card = kit::panel(tk)
            .child(kit::h2(t("optimize.drives")))
            .child(kit::faint(t("optimize.drivesNote"), tk));
        if drives.is_empty() {
            drive_card = drive_card.child(kit::muted(
                t(if self.hardware.is_some() {
                    "optimize.noDrives"
                } else {
                    "optimize.readingDrives"
                }),
                tk,
            ));
        }
        for (letter, media) in drives {
            let action = if media == "SSD" {
                t("optimize.trim")
            } else {
                t("optimize.defrag")
            };
            let params = json!({"drive": letter, "media": media});
            drive_card = drive_card.child(
                kit::row()
                    .child(kit::muted(format!("{letter}: {media}"), tk))
                    .child(div().flex_1())
                    .child(
                        ui::button(
                            ElementId::Name(format!("op-drive-{letter}").into()),
                            format!("{letter}: {action}"),
                        )
                        .disabled(!elevated || busy)
                        .on_click(cx.listener(move |this, _, window, cx| {
                            this.tune("disk.optimize", params.clone(), window, cx)
                        })),
                    ),
            );
        }
        let mut tools = kit::panel(tk)
            .child(kit::h2(t("optimize.tools")))
            .child(kit::faint(t("optimize.toolsNote"), tk));
        let mut row = kit::row();
        for (key, name) in [
            ("optimize.toolPerformance", "SystemPropertiesPerformance.exe"),
            ("optimize.toolResmon", "resmon.exe"),
            ("optimize.toolDefrag", "dfrgui.exe"),
            ("optimize.toolMsinfo", "msinfo32.exe"),
        ] {
            row = row.child(
                ui::button(ElementId::Name(format!("op-tool-{name}").into()), t(key)).on_click(cx.listener(
                    move |this, _, window, cx| {
                        common::send_json(this, json!({"kind": "shell", "op": "tool", "name": name}), window, cx)
                    },
                )),
            );
        }
        tools = tools.child(row);
        vec![drive_card, tools]
    }
}

impl Render for OptimizePage {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let tk = *tokens(cx);
        let mut cards = vec![
            self.memory_card(cx, &tk),
            self.gaming_card(cx, &tk),
            self.starts_card(&tk),
        ];
        cards.extend(self.other_cards(cx, &tk));
        let wide = f32::from(window.viewport_size().width) >= 1100.;
        let mut grid = div().flex().gap_3().items_start();
        if wide {
            let mut left = div().flex_1().min_w_0().flex().flex_col().gap_3();
            let mut right = div().flex_1().min_w_0().flex().flex_col().gap_3();
            for (i, card) in cards.into_iter().enumerate() {
                if i % 2 == 0 {
                    left = left.child(card);
                } else {
                    right = right.child(card);
                }
            }
            grid = grid.child(left).child(right);
        } else {
            grid = grid.flex_col().children(cards);
        }
        kit::page("optimize")
            .child(ui::page_title(t("page.optimize")))
            .child(kit::muted(t("optimize.lead"), &tk))
            .children(self.acting.bar("op-result", &tk))
            .child(grid)
    }
}
