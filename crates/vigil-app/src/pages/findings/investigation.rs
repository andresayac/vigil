//! The AI investigation of one finding.

use crate::data;
use crate::i18n::{t, tf, tn};
use crate::icons;
use crate::pages::labels::verdict_label;
use crate::theme::{FONT_MONO, tokens};
use crate::ui;
use crate::ui::kit::{self, J as _};
use futures::StreamExt as _;
use futures::channel::mpsc;
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::{Context, Div, ElementId, FontWeight, ParentElement, Styled, Window, div, px};
use serde_json::Value;

use super::FindingsPage;

#[derive(Default)]
pub(super) struct Investigation {
    running: bool,
    read: Vec<String>,
    result: Option<Value>,
    message: Option<String>,
    show_calls: bool,
}

impl FindingsPage {
    fn investigate(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(id) = self.current.clone() else { return };
        self.investigation = Investigation {
            running: true,
            ..Investigation::default()
        };
        cx.notify();
        let (tx, mut rx) = mpsc::unbounded::<String>();
        let done = match self.ctx.core.clone() {
            Some(core) => crate::actions::investigate(core, id.clone(), crate::win::hwnd(window), tx),
            None => {
                let (done_tx, done_rx) = futures::channel::oneshot::channel();
                std::thread::spawn(move || {
                    for line in ["read_item (2.1 KB)", "file_info (840 B)", "startup_entries (3.4 KB)"] {
                        let _ = tx.unbounded_send(line.to_string());
                        std::thread::sleep(std::time::Duration::from_millis(500));
                    }
                    let _ = done_tx.send(Ok(Some(data::demo("investigation"))));
                });
                done_rx
            }
        };
        cx.spawn(async move |this, cx| {
            let follow = this.clone();
            let mut cx2 = cx.clone();
            let progress = async move {
                while let Some(line) = rx.next().await {
                    let _ = follow.update(&mut cx2, |page, cx| {
                        let inv = &mut page.investigation;
                        if inv.running {
                            if inv.read.len() >= 8 {
                                inv.read.remove(0);
                            }
                            inv.read.push(line);
                            cx.notify();
                        }
                    });
                }
            };
            let (result, ()) = futures::join!(done, progress);
            let _ = this.update(cx, |page, cx| {
                if page.current.as_deref() != Some(id.as_str()) {
                    return;
                }
                let inv = &mut page.investigation;
                inv.running = false;
                match result {
                    Ok(Ok(Some(view))) => inv.result = Some(view),
                    Ok(Ok(None)) => inv.message = Some(t("investigate.notStarted")),
                    Ok(Err(error)) => inv.message = Some(tf("investigate.error", &[("error", &error)])),
                    Err(_) => inv.message = Some(t("investigate.notStarted")),
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub(super) fn investigation(&self, cx: &mut Context<Self>) -> Div {
        let tk = *tokens(cx);
        let inv = &self.investigation;
        let mut pane = div()
            .flex()
            .flex_col()
            .gap_2()
            .pt_3()
            .mt_2()
            .border_t_1()
            .border_color(tk.rule);
        if inv.running {
            pane = pane
                .child(
                    kit::row()
                        .child(kit::body(t("investigate.running")))
                        .child(div().flex_1())
                        .child(
                            ui::button("inv-stop", t("investigate.stop"))
                                .glyph(icons::CANCEL)
                                .on_click(|_, _, _| vigil_core::investigate::cancel()),
                        ),
                )
                .child(kit::busy_bar("inv-busy", &tk))
                .children(
                    inv.read.iter().map(|line| {
                        kit::faint(tf("investigate.reading", &[("tool", line)]), &tk).font_family(FONT_MONO)
                    }),
                );
            return pane;
        }
        let Some(result) = &inv.result else {
            return pane
                .child(
                    div().flex().child(
                        ui::accent_button("inv-start", t("investigate.button"))
                            .glyph(icons::SEARCH)
                            .on_click(cx.listener(|this, _, window, cx| this.investigate(window, cx))),
                    ),
                )
                .child(kit::faint(t("investigate.note"), &tk))
                .children(inv.message.clone().map(|m| kit::muted(m, &tk)));
        };
        let verdict = result.s("verdict");
        let conf = t(&format!("investigate.conf.{}", result.s("confidence")));
        pane = pane
            .child(kit::h3(t("investigate.title")))
            .child(
                kit::row()
                    .child(
                        div()
                            .pl_2()
                            .border_l_4()
                            .border_color(tk.verdict(verdict))
                            .text_color(tk.verdict(verdict))
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(verdict_label(verdict)),
                    )
                    .child(kit::faint(tf("investigate.confidence", &[("level", &conf)]), &tk)),
            )
            .when(result.has("guardNote"), |this| {
                this.child(kit::colored(result.s("guardNote").to_string(), tk.warn))
            })
            .child(kit::sel("inv-conclusion", result.s("conclusion").to_string()).text_size(px(13.)));
        let evidence = result.a("evidence");
        if !evidence.is_empty() {
            pane = pane.child(kit::h4(t("investigate.evidence"), &tk));
            for (i, e) in evidence.iter().enumerate() {
                pane = pane.child(kit::body(format!("• {}", e.s("text"))));
                if e.has("page") {
                    let page = e.s("page").to_string();
                    let ctx = self.ctx.clone();
                    pane = pane.child(kit::link(
                        ElementId::NamedInteger("inv-ev".into(), i as u64),
                        tf("investigate.open", &[("page", &t(&format!("page.{page}")))]),
                        move |window, cx| ctx.go(&page, window, cx),
                        &tk,
                    ));
                }
            }
        }
        if result.has("suggestedAction") {
            pane = pane
                .child(kit::h4(t("investigate.suggested"), &tk))
                .child(kit::body(result.s("suggestedAction").to_string()))
                .child(kit::faint(t("investigate.suggestedNote"), &tk));
        }
        let questions = result.strs("openQuestions");
        if !questions.is_empty() {
            pane = pane
                .child(kit::h4(t("investigate.questions"), &tk))
                .children(questions.iter().map(|q| kit::body(format!("• {q}"))));
        }
        pane = pane.child(kit::faint(
            tf("investigate.destination", &[("destination", result.s("destination"))]),
            &tk,
        ));
        if result.b("local") {
            pane = pane.child(kit::faint(t("investigate.local"), &tk));
        }
        if result.b("anonymized") {
            pane = pane.child(kit::faint(t("investigate.anonymized"), &tk));
        }
        if result.has("limit") {
            pane = pane.child(kit::faint(
                tf("investigate.limit", &[("limit", &kit::text(result.at("limit")))]),
                &tk,
            ));
        }
        let calls = result.a("calls");
        let open = inv.show_calls;
        pane = pane.child(
            ui::button("inv-calls", tn("investigate.calls", calls.len() as u64, &[]))
                .glyph(if open {
                    icons::CHEVRON_DOWN
                } else {
                    icons::CHEVRON_RIGHT
                })
                .on_click(cx.listener(|this, _, _, cx| {
                    this.investigation.show_calls = !this.investigation.show_calls;
                    cx.notify();
                })),
        );
        if open {
            for c in calls {
                let bytes = c.n("bytes");
                let size = if bytes >= 1024.0 {
                    format!("{:.1} KB", bytes / 1024.0)
                } else {
                    format!("{bytes} B")
                };
                let mut meta = format!("{size} · {} ms", kit::text(c.at("ms")));
                if !c.b("ok") {
                    meta = format!("{meta} · {}", t("investigate.failedCall"));
                }
                pane = pane.child(
                    div()
                        .flex()
                        .gap_2()
                        .text_size(px(12.))
                        .child(kit::mono(c.s("name").to_string()).when(!c.b("ok"), |this| this.text_color(tk.warn)))
                        .child(
                            kit::mono(c.at("input").to_string())
                                .flex_1()
                                .min_w_0()
                                .overflow_hidden()
                                .text_ellipsis()
                                .whitespace_nowrap()
                                .text_color(tk.ink3),
                        )
                        .child(kit::faint(meta, &tk)),
                );
            }
        }
        pane.child(
            div().flex().child(
                ui::button("inv-again", t("investigate.button"))
                    .glyph(icons::REFRESH)
                    .on_click(cx.listener(|this, _, window, cx| this.investigate(window, cx))),
            ),
        )
    }
}
