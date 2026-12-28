//! The AI review: the provider, its address, model, effort and key, and what leaves the computer.

use gpui_kit::component::input::Input;
use gpui_kit::component::menu::{DropdownMenu as _, PopupMenuItem};
use gpui_kit::{Context, Div, FontWeight, IntoElement, ParentElement, Styled, Window, div, px};
use serde_json::Value;
use vigil_core::settings::View;

use crate::data::{self, Src};
use crate::dialogs::provider_name;
use crate::i18n::{t, tf, tn};
use crate::icons;
use crate::pages::common::{self};
use crate::theme::{FONT_MONO, Tokens};
use crate::ui::kit::{self, J as _};
use crate::ui::{self, FButton, Kind};

use super::*;

impl SettingsView {
    fn provider(&self) -> Option<&Value> {
        let id = self.draft.as_ref()?.ai.provider.as_str();
        self.providers.iter().find(|p| p.s("id") == id)
    }

    fn set_provider(&mut self, id: String, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(draft) = &mut self.draft {
            draft.ai.provider = id;
            draft.ai.model.clear();
            draft.ai.endpoint.clear();
        }
        self.models.clear();
        self.models_note = None;
        self.endpoint.update(cx, |s, cx| s.set_value("", window, cx));
        self.model.update(cx, |s, cx| s.set_value("", window, cx));
        cx.notify();
    }

    fn fetch_models(&mut self, cx: &mut Context<Self>) {
        let Some(provider) = self.provider().map(|p| p.s("id").to_string()) else {
            return;
        };
        let endpoint = self.endpoint.read(cx).value().trim().to_string();
        let endpoint = if endpoint.is_empty() {
            self.provider()
                .map(|p| p.s("defaultEndpoint").to_string())
                .unwrap_or_default()
        } else {
            endpoint
        };
        self.fetching = true;
        let core = self.ctx.core.clone();
        common::read(
            cx,
            move || data::fetch(core.as_ref(), Src::AiModels(provider, endpoint)),
            |this: &mut Self, result, _| {
                this.fetching = false;
                match result {
                    Ok(v) => {
                        this.models = v
                            .as_array()
                            .map(|a| a.iter().filter_map(|m| m.as_str().map(str::to_string)).collect())
                            .unwrap_or_default();
                        this.models_note = Some(if this.models.is_empty() {
                            t("settings.ai.noModels")
                        } else {
                            tn("settings.ai.modelsFound", this.models.len() as u64, &[])
                        });
                    }
                    Err(e) => this.models_note = Some(e),
                }
            },
        );
    }

    /// The AI review: who answers, what leaves the computer, and the settings of that provider.
    pub(super) fn ai(&self, draft: &View, cx: &mut Context<Self>, tk: &Tokens) -> Div {
        let provider = self.provider().cloned();
        let id = draft.ai.provider.as_str();
        let name = provider_name(provider.as_ref(), id);
        let mut body = column()
            .child(kit::h3(t("settings.ai.title")))
            .child(self.provider_row(id, &name, cx, tk));
        if id != "off" {
            body = body.child(self.destination(provider.as_ref(), id, &name, cx, tk));
        }
        if let Some(p) = &provider {
            if p.b("needsEndpoint") {
                body = body.child(self.endpoint_row(p, cx, tk));
            }
            if !matches!(p.s("kind"), "auto" | "off") {
                body = body.child(self.model_row(p, cx, tk));
            }
            if p.has("secret") {
                let id: &'static str = match p.s("secret") {
                    "anthropic-compatible" => "anthropic-compatible",
                    _ => "openai-compatible",
                };
                body = body.child(self.secret(id, t("settings.ai.apiKey"), Some(t("settings.ai.apiKeyNote")), cx, tk));
            }
            if p.b("supportsEffort") {
                body = body.child(self.effort_row(draft, cx, tk));
            }
        }
        if id != "off" {
            body = body.child(self.switch(
                "se-redact",
                (t("settings.ai.anonymize"), t("settings.ai.anonymizeNote")),
                draft.ai.redact,
                Self::draft_set(cx, |d, on| d.ai.redact = on),
                tk,
            ));
        }
        body
    }

    /// Who answers: automatic, an API, a local agent, or nobody.
    fn provider_row(&self, provider_id: &str, name: &str, cx: &mut Context<Self>, tk: &Tokens) -> Div {
        let weak = cx.entity().downgrade();
        let providers = self.providers.clone();
        let menu_current = provider_id.to_string();
        self.row(
            t("settings.ai.provider"),
            Some(t("settings.ai.providerNote")),
            FButton::new("se-provider", Kind::Standard)
                .label(name.to_string())
                .accessible_name(t("settings.ai.provider"))
                .chevron()
                .dropdown_menu(move |menu, _, _| {
                    let mut menu = menu;
                    let pick = |id: String, label: String, menu: gpui_kit::component::menu::PopupMenu| {
                        let weak = weak.clone();
                        let on = menu_current == id;
                        menu.item(PopupMenuItem::new(label).checked(on).on_click(move |_, window, cx| {
                            let id = id.clone();
                            let _ = weak.update(cx, |this, cx| this.set_provider(id, window, cx));
                        }))
                    };
                    menu = pick("auto".into(), t("ai.automatic"), menu);
                    for (kind, title) in [("api", "settings.ai.apis"), ("local-agent", "settings.ai.localAgents")] {
                        let group: Vec<&Value> = providers.iter().filter(|p| p.s("kind") == kind).collect();
                        if group.is_empty() {
                            continue;
                        }
                        menu = menu.separator().label(t(title));
                        for p in group {
                            let mut label = p.s("name").to_string();
                            if !p.b("available") {
                                label = format!("{label} — {}", t("settings.ai.notAvailableShort"));
                            }
                            menu = pick(p.s("id").to_string(), label, menu);
                        }
                    }
                    pick("off".into(), t("ai.off"), menu.separator())
                })
                .into_any_element(),
            tk,
        )
    }

    /// Whether that provider can be used now, and where the data would go.
    fn destination(
        &self,
        provider: Option<&Value>,
        provider_id: &str,
        name: &str,
        cx: &mut Context<Self>,
        tk: &Tokens,
    ) -> Div {
        let status = match provider {
            None if self.providers.is_empty() => (tk.ink3, t("settings.ai.checking"), String::new()),
            Some(p) if p.b("available") => (tk.ok, t("settings.ai.available"), p.s("note").to_string()),
            Some(p) => (tk.warn, t("settings.ai.notAvailable"), p.s("note").to_string()),
            None => (tk.ink3, String::new(), String::new()),
        };
        let endpoint_text = {
            let typed = self.endpoint.read(cx).value().trim().to_string();
            if typed.is_empty() {
                provider
                    .as_ref()
                    .map(|p| p.s("defaultEndpoint").to_string())
                    .unwrap_or_default()
            } else {
                typed
            }
        };
        let local = provider.is_some_and(|p| p.s("kind") == "api") && is_local(&endpoint_text);
        let privacy = if local {
            kit::row()
                .child(kit::glyph(icons::SHIELD, 14., tk.ok))
                .child(kit::colored(t("settings.ai.staysLocal"), tk.ok).font_weight(FontWeight::SEMIBOLD))
        } else if provider_id == "auto" {
            kit::row()
                .child(kit::glyph('\u{E774}', 14., tk.ink2))
                .child(kit::body(t("settings.ai.sentAuto")))
        } else {
            kit::row()
                .child(kit::glyph('\u{E774}', 14., tk.ink2))
                .child(kit::body(tf("settings.ai.sentTo", &[("destination", name)])))
        };
        let mut line = kit::row().child(kit::dot(Some(status.0))).child(kit::body(status.1));
        if !status.2.is_empty() {
            line = line.child(kit::faint(format!("· {}", status.2), tk));
        }
        div().px_4().flex().flex_col().gap_1().child(line).child(privacy)
    }

    /// The address of an API.
    fn endpoint_row(&self, p: &Value, cx: &mut Context<Self>, tk: &Tokens) -> Div {
        let mut body = column();
        let example = match p.s("id") {
            "openai-compatible" => {
                "https://api.openai.com/v1 · http://localhost:11434/v1 (Ollama) · http://localhost:1234/v1 (LM Studio)"
                    .to_string()
            }
            "anthropic-compatible" => "https://api.anthropic.com · http://localhost:11434 (Ollama)".to_string(),
            _ => p.s("defaultEndpoint").to_string(),
        };
        let typed = self.endpoint.read(cx).value().trim().to_string();
        let insecure = typed.starts_with("http://") && !is_local(&typed);
        body = body.child(
            self.row(
                t("settings.ai.endpoint"),
                Some(example),
                div()
                    .w(px(300.))
                    .font_family(FONT_MONO)
                    .child(Input::new(&self.endpoint).aria_label(t("settings.ai.endpoint")))
                    .into_any_element(),
                tk,
            ),
        );
        if insecure {
            body = body.child(kit::colored(t("settings.ai.insecure"), tk.warn).px_4());
        }
        body
    }

    /// The model, with the ones the provider suggests or offers.
    fn model_row(&self, p: &Value, cx: &mut Context<Self>, tk: &Tokens) -> Div {
        let typed = self.endpoint.read(cx).value().trim().to_string();
        let default_applies = p.has("defaultModel") && (typed.is_empty() || typed == p.s("defaultEndpoint"));
        let note = if default_applies {
            tf("settings.ai.modelDefault", &[("model", p.s("defaultModel"))])
        } else if p.s("kind") == "api" {
            t("settings.ai.modelRequired")
        } else {
            t("settings.ai.modelNote")
        };
        let mut suggestions: Vec<String> = p.strs("suggestedModels").into_iter().map(str::to_string).collect();
        for m in &self.models {
            if !suggestions.contains(m) {
                suggestions.push(m.clone());
            }
        }
        let model_input = self.model.clone();
        let mut control = kit::row().child(
            div()
                .w(px(220.))
                .font_family(FONT_MONO)
                .child(Input::new(&self.model).aria_label(t("settings.ai.model"))),
        );
        if !suggestions.is_empty() {
            control = control.child(
                FButton::new("se-models", Kind::Standard)
                    .glyph(icons::CHEVRON_DOWN)
                    .accessible_name(t("settings.ai.model"))
                    .dropdown_menu(move |menu, _, _| {
                        let mut menu = menu;
                        for m in suggestions.clone() {
                            let input = model_input.clone();
                            menu = menu.item(PopupMenuItem::new(m.clone()).on_click(move |_, window, cx| {
                                input.update(cx, |s, cx| s.set_value(m.clone(), window, cx));
                            }));
                        }
                        menu
                    }),
            );
        }
        if p.b("needsEndpoint") {
            control = control.child(
                ui::button(
                    "se-refresh-models",
                    t(if self.fetching {
                        "settings.ai.refreshing"
                    } else {
                        "settings.ai.refreshModels"
                    }),
                )
                .tip(t("settings.ai.refreshModelsTip"))
                .disabled(self.fetching)
                .on_click(cx.listener(|this, _, _, cx| this.fetch_models(cx))),
            );
        }
        let note = match &self.models_note {
            Some(n) => format!("{note} {n}"),
            None => note,
        };
        self.row(t("settings.ai.model"), Some(note), control.into_any_element(), tk)
    }

    /// How long the model thinks, where the provider supports it.
    fn effort_row(&self, draft: &View, cx: &mut Context<Self>, tk: &Tokens) -> Div {
        let current: &'static str = match draft.ai.effort.as_str() {
            "low" => "low",
            "high" => "high",
            "xhigh" => "xhigh",
            "max" => "max",
            _ => "medium",
        };
        self.row(
            t("settings.ai.effort"),
            Some(t("settings.ai.effortNote")),
            ui::segmented(
                "se-effort",
                t("settings.ai.effort"),
                ["low", "medium", "high", "xhigh", "max"]
                    .iter()
                    .map(|e| (*e, t(&format!("effort.{e}"))))
                    .collect(),
                current,
                Self::draft_set(cx, |d, v: &'static str| d.ai.effort = v.to_string()),
                tk,
            )
            .into_any_element(),
            tk,
        )
    }
}

fn is_local(endpoint: &str) -> bool {
    let Some(rest) = endpoint
        .strip_prefix("http://")
        .or_else(|| endpoint.strip_prefix("https://"))
    else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = match authority.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or(""),
        None => authority.split(':').next().unwrap_or(""),
    };
    host.eq_ignore_ascii_case("localhost") || host.starts_with("127.") || host == "::1"
}
