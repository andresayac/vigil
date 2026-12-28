//! Settings, in sections: general (appearance, newer versions, the process list), the AI review, the
//! scan and its safety, the background watch, and Vigil's tools for other AI agents. Keys never come
//! back from the core: the dialog only knows whether one is stored.

mod agents;
mod ai;
mod general;
mod rows;
mod scan;
mod watch;

use std::collections::HashMap;
use std::sync::Arc;

use gpui_kit::base::Selectable as _;
use gpui_kit::component::WindowExt as _;
use gpui_kit::component::input::InputState;
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::{
    App, AppContext as _, Context, Div, ElementId, Entity, InteractiveElement as _, IntoElement, ParentElement, Render,
    Role, StatefulInteractiveElement as _, Styled, Window, div, px,
};
use serde_json::Value;
use vigil_core::settings::View;
use vigil_core::state::AppState;
use vigil_core::watch::WatchSettings;

use rows::Secret;
use watch::valid_time;

use crate::app::Ctx;
use crate::data::{self, Src};
use crate::i18n::t;
use crate::icons;
use crate::pages::common::{Acting, Acts};
use crate::theme::{Tokens, tokens};
use crate::ui::kit::{self, J as _};
use crate::ui::{self, FButton, Kind};

/// A section of Settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Section {
    General,
    Ai,
    Scan,
    Watch,
    Agents,
}

impl Section {
    const ALL: [Section; 5] = [
        Section::General,
        Section::Ai,
        Section::Scan,
        Section::Watch,
        Section::Agents,
    ];

    /// Its name on the command line (`--dialog settings=watch`).
    fn key(self) -> &'static str {
        match self {
            Section::General => "general",
            Section::Ai => "ai",
            Section::Scan => "scan",
            Section::Watch => "watch",
            Section::Agents => "agents",
        }
    }

    pub fn parse(key: &str) -> Option<Section> {
        Section::ALL.into_iter().find(|s| s.key() == key)
    }

    fn title(self) -> String {
        t(match self {
            Section::General => "settings.general",
            Section::Ai => "settings.ai.title",
            Section::Scan => "settings.scan",
            Section::Watch => "settings.watch.title",
            Section::Agents => "settings.mcp.short",
        })
    }

    fn glyph(self) -> char {
        match self {
            Section::General => icons::SETTINGS,
            Section::Ai => icons::ROBOT,
            Section::Scan => icons::SHIELD,
            Section::Watch => icons::BELL,
            Section::Agents => icons::CODE,
        }
    }
}

pub struct SettingsView {
    ctx: Ctx,
    section: Section,
    draft: Option<View>,
    watch: Option<WatchSettings>,
    autostart: bool,
    providers: Vec<Value>,
    endpoint: Entity<InputState>,
    model: Entity<InputState>,
    keys: HashMap<String, Entity<InputState>>,
    /// The time of the automatic scan ("HH:MM").
    scan_time: Entity<InputState>,
    modes: HashMap<String, Secret>,
    models: Vec<String>,
    models_note: Option<String>,
    fetching: bool,
    error: Option<String>,
    saving: bool,
    acting: Acting,
    /// "Check now" for a newer Vigil is asking.
    update_checking: bool,
    /// What "Check now" found: the newer release, nothing newer, or why it failed.
    update_result: Option<Result<Option<vigil_core::version_check::Latest>, String>>,
}

impl Acts for SettingsView {
    fn acting(&mut self) -> &mut Acting {
        &mut self.acting
    }
    fn core(&self) -> Option<Arc<AppState>> {
        self.ctx.core.clone()
    }
    fn after(&mut self, _: &mut Window, cx: &mut Context<Self>) {
        self.read_watch();
        cx.notify();
    }
}

impl SettingsView {
    fn new(ctx: Ctx, section: Section, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let endpoint = cx.new(|cx| InputState::new(window, cx));
        let model = cx.new(|cx| InputState::new(window, cx));
        let scan_time = cx.new(|cx| InputState::new(window, cx).placeholder("12:30"));
        let keys = ["openai-compatible", "anthropic-compatible", "virustotal"]
            .iter()
            .map(|id| {
                let input = cx.new(|cx| {
                    InputState::new(window, cx)
                        .masked(true)
                        .placeholder(t("settings.pasteKey"))
                });
                (id.to_string(), input)
            })
            .collect();
        let mut view = Self {
            ctx,
            section,
            draft: None,
            watch: None,
            autostart: false,
            providers: Vec::new(),
            endpoint,
            model,
            keys,
            scan_time,
            modes: HashMap::new(),
            models: Vec::new(),
            models_note: None,
            fetching: false,
            error: None,
            saving: false,
            acting: Acting::default(),
            update_checking: false,
            update_result: None,
        };
        view.read_watch();
        if let Some(time) = view.watch.as_ref().map(|w| w.scan_time.clone()) {
            view.scan_time.update(cx, |s, cx| s.set_value(time, window, cx));
        }
        let core = view.ctx.core.clone();
        let weak = cx.entity().downgrade();
        let task = cx.background_spawn(async move {
            let settings = data::fetch(core.as_ref(), Src::Settings).ok();
            let providers = data::fetch(core.as_ref(), Src::AiProviders).ok();
            (settings, providers)
        });
        window
            .spawn(cx, async move |cx| {
                let (settings, providers) = task.await;
                let _ = cx.update(|window, cx| {
                    let _ = weak.update(cx, |this, cx| {
                        this.providers = providers.and_then(|v| v.as_array().cloned()).unwrap_or_default();
                        this.draft = settings.and_then(|v| serde_json::from_value::<View>(v).ok());
                        if let Some(draft) = &this.draft {
                            let (endpoint, model) = (draft.ai.endpoint.clone(), draft.ai.model.clone());
                            this.endpoint.update(cx, |s, cx| s.set_value(endpoint, window, cx));
                            this.model.update(cx, |s, cx| s.set_value(model, window, cx));
                        }
                        cx.notify();
                    });
                });
            })
            .detach();
        view
    }

    fn read_watch(&mut self) {
        match &self.ctx.watcher {
            Some(w) => {
                let status = w.status();
                self.watch = Some(status.settings.clone());
                self.autostart = status.autostart;
            }
            None if self.ctx.demo() => {
                let status = data::demo("watchStatus");
                self.watch = serde_json::from_value(status.at("settings").clone()).ok();
                self.autostart = status.b("autostart");
            }
            None => self.watch = None,
        }
    }

    fn save(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(mut draft) = self.draft.clone() else { return };
        // A time that is not one is said, in its section, instead of being left out in silence.
        let time = self.scan_time.read(cx).value().trim().to_string();
        if let Some(settings) = &mut self.watch
            && settings.scan_schedule != "off"
        {
            if !valid_time(&time) {
                self.section = Section::Watch;
                self.error = Some(t("settings.watch.badTime"));
                cx.notify();
                return;
            }
            settings.scan_time = time;
        }
        draft.ai.endpoint = self.endpoint.read(cx).value().trim().to_string();
        draft.ai.model = self.model.read(cx).value().trim().to_string();
        let mut secrets: HashMap<String, Option<String>> = HashMap::new();
        for (id, input) in &self.keys {
            match self.mode(id) {
                Secret::Remove => {
                    secrets.insert(id.clone(), Some(String::new()));
                }
                Secret::Replace => {
                    let value = input.read(cx).value().trim().to_string();
                    if !value.is_empty() {
                        secrets.insert(id.clone(), Some(value));
                    }
                }
                Secret::Keep => {}
            }
        }
        self.saving = true;
        let language = match &self.ctx.core {
            Some(core) => match vigil_core::api::settings_set(core, &draft, &secrets) {
                Ok((_, language)) => language.to_string(),
                Err(e) => {
                    self.saving = false;
                    self.error = Some(e);
                    cx.notify();
                    return;
                }
            },
            None => vigil_i18n::set_language(&draft.language).to_string(),
        };
        if let (Some(watcher), Some(settings)) = (&self.ctx.watcher, self.watch.clone()) {
            watcher.set_language(&language);
            let _ = watcher.apply_settings(settings);
        }
        let theme = crate::theme::Choice::parse(&draft.theme);
        let _ = self
            .ctx
            .shell
            .update(cx, |shell, cx| shell.apply_settings(theme, window, cx));
        crate::platform::Tray::refresh();
        window.close_dialog(cx);
    }
}

/// A column of rows.
fn column() -> Div {
    div().flex().flex_col().gap_2()
}

impl SettingsView {
    /// The list of sections, beside the one shown.
    fn sections(&self, cx: &mut Context<Self>, tk: &Tokens) -> impl IntoElement {
        div()
            .id("se-sections")
            .role(Role::List)
            .aria_label(t("settings.title"))
            .flex()
            .flex_col()
            .flex_none()
            .gap(px(2.))
            .w(px(200.))
            .children(Section::ALL.map(|section| {
                let on = section == self.section;
                FButton::new(ElementId::Name(format!("se-{}", section.key()).into()), Kind::Subtle)
                    .glyph(section.glyph())
                    .label(section.title())
                    .selected(on)
                    .relative()
                    .w_full()
                    .h(px(36.))
                    .justify_start()
                    .gap(px(12.))
                    .px(px(12.))
                    .text_color(tk.ink)
                    .when(on, |this| this.child(ui::selected_mark(tk)))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.section = section;
                        cx.notify();
                    }))
            }))
    }
}

impl Render for SettingsView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let tk = *tokens(cx);
        let Some(draft) = self.draft.clone() else {
            return div().p_4().child(kit::faint(t("common.reading"), &tk));
        };
        let body = match self.section {
            Section::General => self.general(&draft, cx, &tk),
            Section::Ai => self.ai(&draft, cx, &tk),
            Section::Scan => self.scan(&draft, cx, &tk),
            Section::Watch => match self.watch.clone() {
                Some(settings) => self.watching(&settings, cx, &tk),
                None => column().child(kit::faint(t("settings.watch.none"), &tk)),
            },
            Section::Agents => self.agents(&tk),
        };
        // The dialog keeps one height, whatever the section, and always fits the window.
        let height = (f32::from(window.viewport_size().height) - 240.).clamp(260., 560.);
        div()
            .flex()
            .flex_col()
            .gap_3()
            .child(
                div().flex().gap_4().h(px(height)).child(self.sections(cx, &tk)).child(
                    div()
                        .id(ElementId::Name(format!("se-body-{}", self.section.key()).into()))
                        .flex_1()
                        .min_w_0()
                        .h_full()
                        .overflow_y_scroll()
                        .pr_2()
                        .child(body),
                ),
            )
            .children(self.error.clone().map(|e| kit::colored(e, tk.bad)))
            .child(
                div()
                    .flex()
                    .justify_end()
                    .gap_2()
                    .child(
                        ui::button("se-cancel", t("common.cancel"))
                            .min_w(px(120.))
                            .on_click(|_, window, cx| window.close_dialog(cx)),
                    )
                    .child(
                        ui::accent_button("se-save", t("common.save"))
                            .min_w(px(120.))
                            .disabled(self.saving)
                            .on_click(cx.listener(|this, _, window, cx| this.save(window, cx))),
                    ),
            )
    }
}

/// Opens Settings on a section.
pub fn open(ctx: Ctx, section: Section, window: &mut Window, cx: &mut App) {
    let view = cx.new(|cx| SettingsView::new(ctx, section, window, cx));
    window.open_dialog(cx, move |dialog, window, cx| {
        let width = (f32::from(window.viewport_size().width) - 40.).clamp(640., 900.);
        dialog
            .bg(tokens(cx).flyout)
            .title(t("settings.title"))
            .w(px(width))
            .child(view.clone())
    });
}

#[cfg(test)]
mod tests {
    use super::Section;
    use super::watch::valid_time;

    #[test]
    fn times() {
        assert!(valid_time("07:05"));
        assert!(valid_time("23:59"));
        assert!(!valid_time("24:00"));
        assert!(!valid_time("7:5"));
        assert!(!valid_time("noon"));
    }

    #[test]
    fn every_section_is_found_by_its_key() {
        for section in Section::ALL {
            assert_eq!(Section::parse(section.key()), Some(section));
        }
        assert_eq!(Section::parse("other"), None);
    }

    /// The smoke test opens every section (the first one with `settings` alone).
    #[test]
    fn the_smoke_test_opens_every_section() {
        let script = include_str!("../../../../installer/smoke-window.ps1");
        for section in &Section::ALL[1..] {
            let name = format!("\"settings={}\"", section.key());
            assert!(script.contains(&name), "{name} is missing in smoke-window.ps1");
        }
    }
}
