//! The rows every section is made of: a label with its control, switches, and keys that are only ever
//! written, never read back.

use gpui_kit::component::input::Input;
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::{AnyElement, App, Context, Div, ElementId, IntoElement, ParentElement, Styled, Window, div, px};
use vigil_core::settings::View;
use vigil_core::watch::WatchSettings;

use crate::i18n::t;
use crate::icons;
use crate::theme::Tokens;
use crate::ui::kit::{self};
use crate::ui::{self};

use super::*;

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Secret {
    Keep,
    Replace,
    Remove,
}

impl SettingsView {
    pub(super) fn row(&self, label: String, note: Option<String>, control: AnyElement, tk: &Tokens) -> Div {
        div()
            .flex()
            .gap_4()
            .items_center()
            .min_h(px(56.))
            .px_4()
            .py_2()
            .bg(tk.surface)
            .border_1()
            .border_color(tk.rule)
            .rounded(px(6.))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .child(kit::body(label))
                    .children(note.map(|n| kit::faint(n, tk))),
            )
            .child(div().flex_none().max_w(px(380.)).child(control))
    }

    /// What a control does when its value changes: `set` on the settings being edited.
    pub(super) fn draft_set<T: 'static>(
        cx: &mut Context<Self>,
        set: impl Fn(&mut View, T) + 'static,
    ) -> impl Fn(T, &mut Window, &mut App) + 'static {
        let weak = cx.entity().downgrade();
        move |value, _, cx| {
            let _ = weak.update(cx, |this, cx| {
                if let Some(draft) = &mut this.draft {
                    set(draft, value);
                }
                cx.notify();
            });
        }
    }

    /// `draft_set` for the settings of the background watch.
    pub(super) fn watch_set<T: 'static>(
        cx: &mut Context<Self>,
        set: impl Fn(&mut WatchSettings, T) + 'static,
    ) -> impl Fn(T, &mut Window, &mut App) + 'static {
        let weak = cx.entity().downgrade();
        move |value, _, cx| {
            let _ = weak.update(cx, |this, cx| {
                if let Some(settings) = &mut this.watch {
                    set(settings, value);
                }
                cx.notify();
            });
        }
    }

    /// A row with a switch.
    pub(super) fn switch(
        &self,
        id: &'static str,
        text: (String, String),
        value: bool,
        set: impl Fn(bool, &mut Window, &mut App) + 'static,
        tk: &Tokens,
    ) -> Div {
        let name = t(if value { "common.on" } else { "common.off" });
        let control = ui::toggle_switch(id, value, false, name, set, tk);
        self.row(text.0, Some(text.1), control.into_any_element(), tk)
    }

    pub(super) fn mode(&self, id: &str) -> Secret {
        self.modes.get(id).copied().unwrap_or_else(|| {
            if self
                .draft
                .as_ref()
                .is_some_and(|d| d.secrets.get(id).copied().unwrap_or(false))
            {
                Secret::Keep
            } else {
                Secret::Replace
            }
        })
    }

    pub(super) fn secret(
        &self,
        id: &'static str,
        label: String,
        note: Option<String>,
        cx: &mut Context<Self>,
        tk: &Tokens,
    ) -> Div {
        let stored = self
            .draft
            .as_ref()
            .is_some_and(|d| d.secrets.get(id).copied().unwrap_or(false));
        let note = format!("{} {}", note.unwrap_or_default(), t("settings.secretNote"))
            .trim()
            .to_string();
        let set = |mode: Secret| {
            cx.listener(move |this: &mut Self, _, window: &mut Window, cx: &mut Context<Self>| {
                this.modes.insert(id.to_string(), mode);
                if mode != Secret::Replace
                    && let Some(input) = this.keys.get(id)
                {
                    input.update(cx, |s, cx| s.set_value("", window, cx));
                }
                cx.notify();
            })
        };
        let control: AnyElement = match self.mode(id) {
            Secret::Keep => kit::row()
                .child(kit::glyph(icons::CHECK, 14., tk.ok))
                .child(kit::colored(t("settings.saved"), tk.ok))
                .child(
                    ui::button(
                        ElementId::Name(format!("se-replace-{id}").into()),
                        t("settings.replace"),
                    )
                    .on_click(set(Secret::Replace)),
                )
                .child(
                    ui::button(ElementId::Name(format!("se-remove-{id}").into()), t("settings.remove"))
                        .on_click(set(Secret::Remove)),
                )
                .into_any_element(),
            Secret::Remove => kit::row()
                .child(kit::faint(t("settings.willRemove"), tk))
                .child(
                    ui::button(ElementId::Name(format!("se-undo-{id}").into()), t("settings.undo"))
                        .on_click(set(Secret::Keep)),
                )
                .into_any_element(),
            Secret::Replace => {
                let input = self.keys.get(id).cloned();
                kit::row()
                    .children(input.map(|i| {
                        div()
                            .w(px(240.))
                            .child(Input::new(&i).aria_label(t("settings.ai.apiKey")))
                    }))
                    .when(stored, |this| {
                        this.child(
                            ui::button(ElementId::Name(format!("se-cancel-{id}").into()), t("common.cancel"))
                                .on_click(set(Secret::Keep)),
                        )
                    })
                    .into_any_element()
            }
        };
        self.row(label, Some(note), control, tk)
    }
}
