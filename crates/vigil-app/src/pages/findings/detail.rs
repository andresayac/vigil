//! One finding: what it is, why it is here and what can be done.

use crate::i18n::{t, tf, tn};
use crate::pages::common::when;
use crate::pages::labels::{kind_label, verdict_label};
use crate::theme::tokens;
use crate::ui;
use crate::ui::kit::{self, J as _};
use gpui_kit::{ClipboardItem, Context, Div, ElementId, FontWeight, ParentElement, Styled, div, px};
use serde_json::Value;

use super::FindingsPage;

pub(super) fn presence(item: &Value) -> String {
    let roles = item.a("roles");
    let running = roles.iter().any(|r| r.s("kind") == "process");
    let autostart = roles.iter().any(|r| r.b("persistent") && r.b("active"));
    match (running, autostart) {
        (true, true) => t("findings.runningAutostart"),
        (true, false) => t("findings.running"),
        (false, true) => t("findings.autostart"),
        _ => String::new(),
    }
}

/// A file's signature in words.
fn signature(file: &Value) -> String {
    if file.at("exists").as_bool() == Some(false) {
        return t("detail.sigMissing");
    }
    let status = file.s("sig_status");
    let key = match status {
        "Valid" => "detail.sigValid",
        "NotSigned" => "detail.sigNotSigned",
        "HashMismatch" => "detail.sigBroken",
        "NotTrusted" => "detail.sigUntrusted",
        "UnknownError" => "detail.sigUnknown",
        "" => return String::new(),
        other => return other.to_string(),
    };
    let mut text = t(key);
    if !matches!(status, "NotSigned" | "HashMismatch") && file.has("signer") {
        text = format!("{text} · {}", file.s("signer"));
    }
    text
}

/// A fact's value as text, cut to 600 characters.
pub(super) fn show(v: &Value) -> String {
    let text = match v {
        Value::Array(items) => items
            .iter()
            .take(20)
            .map(|i| match i.as_object() {
                Some(o) => o
                    .iter()
                    .map(|(k, v)| format!("{k}: {}", kit::text(v)))
                    .collect::<Vec<_>>()
                    .join(", "),
                None => kit::text(i),
            })
            .collect::<Vec<_>>()
            .join(", "),
        Value::Object(o) => o
            .iter()
            .take(12)
            .map(|(k, v)| format!("{k}: {}", kit::text(v)))
            .collect::<Vec<_>>()
            .join("; "),
        other => kit::text(other),
    };
    text.chars().take(600).collect()
}

impl FindingsPage {
    fn copy(&mut self, item: &Value, cx: &mut Context<Self>) {
        let mut lines = vec![
            format!("{} [{}]", item.s("title"), verdict_label(item.s("verdict"))),
            item.s("subtitle").to_string(),
        ];
        for (key, field) in [
            ("detail.what", "what"),
            ("detail.why", "reason"),
            ("detail.recommendation", "action"),
            ("detail.path", "path"),
        ] {
            if item.has(field) {
                lines.push(format!("{}: {}", t(key), item.s(field)));
            }
        }
        if item.has("sha256") {
            lines.push(format!("SHA-256: {}", item.s("sha256")));
        }
        let signals: Vec<&str> = item
            .a("flags")
            .iter()
            .filter(|f| f.n("weight") > 0.0)
            .map(|f| f.s("text"))
            .collect();
        if !signals.is_empty() {
            lines.push(format!("{}: {}", t("detail.signals"), signals.join("; ")));
        }
        for role in item.a("roles") {
            lines.push(format!("- {}", role.s("label")));
        }
        for command in item.strs("commands") {
            lines.push(format!("> {command}"));
        }
        lines.retain(|l| !l.is_empty());
        cx.write_to_clipboard(ClipboardItem::new_string(lines.join("\n")));
        self.copied = true;
        cx.notify();
        cx.spawn(async move |this, cx| {
            cx.background_executor()
                .timer(std::time::Duration::from_millis(1500))
                .await;
            let _ = this.update(cx, |this, cx| {
                this.copied = false;
                cx.notify();
            });
        })
        .detach();
    }

    pub(super) fn detail(&self, item: &Value, cx: &mut Context<Self>) -> Div {
        let tk = *tokens(cx);
        let ignored = self.ctx.report.read(cx).is_ignored(item.s("id"));
        let changes = self
            .ctx
            .report
            .read(cx)
            .analysis
            .as_ref()
            .map(|a| a.at("changes").clone())
            .unwrap_or(Value::Null);
        let id = item.s("id");
        let since: Option<(bool, Vec<String>)> = if changes.strs("new").contains(&id) {
            Some((true, Vec::new()))
        } else {
            changes
                .a("changed")
                .iter()
                .find(|c| c.s("id") == id)
                .map(|c| (false, c.strs("what").into_iter().map(str::to_string).collect()))
        };
        let verdict = item.s("verdict");
        let mut pane = div()
            .flex()
            .flex_col()
            .gap_2()
            .child(kit::h2(item.s("title").to_string()));
        if item.has("subtitle") && item.s("subtitle") != item.s("title") {
            pane = pane.child(kit::muted(item.s("subtitle").to_string(), &tk));
        }
        let source = match item.s("verdict_source") {
            "ai" => t("detail.sourceAi"),
            "heuristic" | "" => t("detail.sourceRules"),
            "automatic" => t("detail.sourceAuto"),
            other => other.to_string(),
        };
        let mut pills = kit::row()
            .child(kit::pill(verdict_label(verdict), tk.verdict(verdict), true, &tk))
            .child(kit::pill(kind_label(item.s("kind")), tk.ink2, false, &tk))
            .child(kit::pill(source, tk.ink3, false, &tk));
        if item.has("confidence") {
            let key = match item.s("confidence") {
                "high" => "detail.confidenceHigh",
                "low" => "detail.confidenceLow",
                _ => "detail.confidenceMedium",
            };
            pills = pills.child(kit::pill(t(key), tk.ink3, false, &tk));
        }
        if item.has("score") {
            pills = pills.child(kit::pill(
                tf("detail.score", &[("score", &kit::text(item.at("score")))]),
                tk.ink3,
                false,
                &tk,
            ));
        }
        pane = pane.child(pills);
        if item.s("verdict_source") == "ai" && item.has("score") {
            let score = item.n("score");
            let shown = crate::format::num(score, 0);
            let key = if score < 15.0 {
                "detail.aiOverrideLittle"
            } else {
                "detail.aiOverride"
            };
            pane = pane.child(kit::muted(
                tf(key, &[("verdict", &verdict_label(verdict)), ("score", &shown)]),
                &tk,
            ));
        }
        if item.has("what") {
            pane = pane.child(kit::sel("fd-what", item.s("what").to_string()).text_size(px(13.)));
        }
        for (key, field, sid) in [
            ("detail.why", "reason", "fd-why"),
            ("detail.recommendation", "action", "fd-action"),
        ] {
            if item.has(field) {
                pane = pane
                    .child(kit::h4(t(key), &tk))
                    .child(kit::sel(sid, item.s(field).to_string()).text_size(px(13.)));
            }
        }
        if let Some((is_new, what)) = since {
            pane = pane.child(kit::h4(t("detail.since"), &tk));
            if is_new {
                pane = pane.child(kit::muted(t("detail.sinceNew"), &tk));
            }
            pane = pane.children(what.into_iter().map(|w| kit::body(format!("• {w}"))));
        }

        // Actions.
        let busy = self.acting.busy;
        let elevated = self.ctx.elevated;
        if !self.plans.is_empty() || !item.b("trusted") {
            pane = pane.child(kit::h4(t("detail.actions"), &tk));
            if !elevated && self.plans.iter().any(|s| s.b("admin")) {
                pane = pane.child(kit::faint(t("detail.needsAdmin"), &tk));
            }
            for (index, spec) in self.plans.iter().enumerate() {
                if spec.a("steps").is_empty() {
                    continue;
                }
                let disabled = busy || (spec.b("admin") && !elevated);
                pane = pane
                    .child(
                        div().flex().child(
                            ui::accent_button(
                                ElementId::NamedInteger("fd-plan".into(), index as u64),
                                spec.s("label").to_string(),
                            )
                            .disabled(disabled)
                            .tip(spec.s("explain").to_string())
                            .on_click(cx.listener(move |this, _, window, cx| this.act(index, window, cx))),
                        ),
                    )
                    .child(kit::faint(spec.s("explain").to_string(), &tk));
            }
            for (group, caption) in [
                ("contain", "detail.groupContain"),
                ("disable", "detail.groupDisable"),
                ("remove", "detail.groupRemove"),
                ("fix", "detail.groupFix"),
                ("inspect", "detail.groupInspect"),
            ] {
                let members: Vec<(usize, &Value)> = self
                    .plans
                    .iter()
                    .enumerate()
                    .filter(|(_, s)| s.s("group") == group && s.a("steps").is_empty())
                    .collect();
                if members.is_empty() && group != "inspect" {
                    continue;
                }
                let mut buttons = kit::row().flex_1();
                for (index, spec) in members {
                    let mut tip = spec.s("explain").to_string();
                    if !spec.b("reversible") {
                        tip = format!("{tip}  {}", t("detail.cannotUndo"));
                    }
                    buttons = buttons.child(
                        ui::button(
                            ElementId::NamedInteger("fd-act".into(), index as u64),
                            spec.s("label").to_string(),
                        )
                        .danger(spec.b("destructive"))
                        .disabled(busy || (spec.b("admin") && !elevated))
                        .tip(tip)
                        .on_click(cx.listener(move |this, _, window, cx| this.act(index, window, cx))),
                    );
                }
                if group == "inspect" {
                    let copy_item = item.clone();
                    buttons = buttons
                        .child(
                            ui::button(
                                "fd-ignore",
                                t(if ignored { "detail.unignore" } else { "detail.ignore" }),
                            )
                            .on_click(cx.listener(|this, _, _, cx| this.toggle_ignored(cx))),
                        )
                        .child(
                            ui::button("fd-copy", t(if self.copied { "common.copied" } else { "detail.copy" }))
                                .on_click(cx.listener(move |this, _, _, cx| this.copy(&copy_item, cx))),
                        );
                }
                pane = pane.child(
                    div()
                        .flex()
                        .gap_2()
                        .items_start()
                        .child(
                            div()
                                .w(px(84.))
                                .flex_none()
                                .pt(px(6.))
                                .text_size(px(12.))
                                .text_color(tk.ink3)
                                .child(t(caption)),
                        )
                        .child(buttons),
                );
            }
            pane = pane.children(self.acting.bar("fd-result", &tk));
        }
        let taken = item.a("actions_taken");
        if !taken.is_empty() {
            pane = pane.child(kit::h4(t("detail.alreadyDone"), &tk));
            for a in taken.iter().rev().take(12).collect::<Vec<_>>().into_iter().rev() {
                let state = t(if a.b("ok") { "detail.done" } else { "detail.failed" });
                pane = pane.child(kit::muted(
                    format!("{state} · {} · {}", a.s("label"), when(a.s("time"))),
                    &tk,
                ));
                if a.has("message") {
                    pane = pane.child(kit::faint(a.s("message").to_string(), &tk));
                }
            }
        }
        let mut flags: Vec<&Value> = item.a("flags").iter().filter(|f| f.n("weight") > 0.0).collect();
        flags.sort_by(|a, b| b.n("weight").total_cmp(&a.n("weight")));
        if !flags.is_empty() {
            pane = pane
                .child(kit::h4(t("detail.signals"), &tk))
                .children(flags.iter().map(|f| {
                    div()
                        .flex()
                        .gap_2()
                        .text_size(px(13.))
                        .child(
                            div()
                                .w(px(36.))
                                .flex_none()
                                .flex()
                                .justify_end()
                                .text_color(tk.ink3)
                                .child(format!("+{}", kit::text(f.at("weight")))),
                        )
                        .child(div().flex_1().child(kit::plain(f.s("text").to_string())))
                }));
        }
        let roles = item.a("roles");
        if !roles.is_empty() {
            pane = pane
                .child(kit::h4(t("detail.where"), &tk))
                .children(roles.iter().take(24).map(|r| kit::body(format!("• {}", r.s("label")))));
        }
        let file = item.at("file");
        if item.has("path") || file.is_object() {
            pane = pane.child(kit::h4(t("detail.file"), &tk));
            if item.has("path") {
                pane = pane.child(kit::code("fd-path", item.s("path").to_string(), &tk));
            }
            let mut facts: Vec<(String, String)> = Vec::new();
            if file.is_object() {
                facts.push((t("detail.signature"), signature(file)));
                for (key, field) in [
                    ("detail.publisher", "company"),
                    ("detail.description", "description"),
                    ("detail.product", "product"),
                    ("detail.version", "version"),
                    ("detail.originalName", "original"),
                ] {
                    facts.push((t(key), file.s(field).to_string()));
                }
                if file.has("size") {
                    facts.push((
                        t("detail.size"),
                        tf("unit.bytes", &[("n", &crate::format::num(file.n("size"), 0))]),
                    ));
                }
                facts.push((t("detail.created"), file.s("created").to_string()));
                facts.push((t("detail.modified"), file.s("modified").to_string()));
            }
            facts.push(("SHA-256".into(), item.s("sha256").to_string()));
            facts.push(("VirusTotal".into(), item.at("vt").s("summary").to_string()));
            for (i, (label, value)) in facts.into_iter().filter(|(_, v)| !v.is_empty()).enumerate() {
                pane = pane.child(kit::kv_text(
                    ElementId::NamedInteger("fd-fact".into(), i as u64),
                    label,
                    value,
                    false,
                    130.,
                    &tk,
                ));
            }
        }
        let commands = item.strs("commands");
        if !commands.is_empty() {
            pane = pane.child(kit::h4(tn("detail.commandLines", commands.len() as u64, &[]), &tk));
            for (i, c) in commands.iter().enumerate() {
                pane = pane.child(kit::code(
                    ElementId::NamedInteger("fd-cmd".into(), i as u64),
                    c.to_string(),
                    &tk,
                ));
            }
        }
        for (i, d) in item.a("decoded").iter().enumerate() {
            pane = pane.child(kit::h4(t("detail.decoded"), &tk)).child(kit::code(
                ElementId::NamedInteger("fd-dec".into(), i as u64),
                kit::text(d),
                &tk,
            ));
        }
        let network = item.at("network");
        if network.as_object().is_some_and(|o| !o.is_empty()) {
            pane = pane.child(kit::h4(t("detail.network"), &tk));
            let mut connected = network.strs("remote").join(", ");
            let more = network.n("remote_total") as usize;
            if more > network.a("remote").len() {
                connected = format!(
                    "{connected} {}",
                    tn("detail.more", (more - network.a("remote").len()) as u64, &[])
                );
            }
            for (i, (key, value)) in [
                ("detail.listening", network.strs("listen").join(", ")),
                ("detail.reachable", network.strs("exposed").join(", ")),
                ("detail.connected", connected.trim().to_string()),
            ]
            .into_iter()
            .filter(|(_, v)| !v.is_empty())
            .enumerate()
            {
                pane = pane.child(kit::kv_text(
                    ElementId::NamedInteger("fd-net".into(), i as u64),
                    t(key),
                    value,
                    true,
                    130.,
                    &tk,
                ));
            }
        }
        let members = item.a("members");
        if !members.is_empty() {
            pane = pane
                .child(kit::h4(tn("detail.components", members.len() as u64, &[]), &tk))
                .children(members.iter().take(60).map(|m| {
                    div()
                        .flex()
                        .flex_col()
                        .child(kit::body(m.s("name").to_string()).font_weight(FontWeight::SEMIBOLD))
                        .child(kit::faint(m.s("path").to_string(), &tk))
                }));
        }
        let facts: Vec<(String, String)> = item
            .at("facts")
            .as_object()
            .map(|o| {
                o.iter()
                    .filter(|(k, v)| {
                        !matches!(k.as_str(), "topic" | "uninstall" | "registry_key" | "folder") && kit::truthy(v)
                    })
                    .take(24)
                    .map(|(k, v)| (kit::humanize(k), show(v)))
                    .collect()
            })
            .unwrap_or_default();
        if !facts.is_empty() {
            pane = pane.child(kit::h4(t("detail.details"), &tk));
            for (i, (k, v)) in facts.into_iter().enumerate() {
                pane = pane.child(kit::kv_text(
                    ElementId::NamedInteger("fd-x".into(), i as u64),
                    k,
                    v,
                    false,
                    130.,
                    &tk,
                ));
            }
        }
        let steps: Vec<&Value> = item
            .a("remediation")
            .iter()
            .filter(|s| s.has("note") || s.has("command"))
            .take(10)
            .collect();
        if !steps.is_empty() {
            pane = pane.child(kit::h4(t("detail.manual"), &tk));
            for (i, s) in steps.into_iter().enumerate() {
                pane = pane.child(kit::body(s.s("title").to_string()));
                if s.has("command") {
                    pane = pane.child(kit::code(
                        ElementId::NamedInteger("fd-rm".into(), i as u64),
                        s.s("command").to_string(),
                        &tk,
                    ));
                }
                if s.has("note") {
                    pane = pane.child(kit::faint(s.s("note").to_string(), &tk));
                }
            }
        }
        pane
    }
}
