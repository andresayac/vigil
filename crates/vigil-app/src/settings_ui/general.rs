//! General: appearance, the check for a newer Vigil and the process list.

use gpui_kit::component::menu::{DropdownMenu as _, PopupMenuItem};
use gpui_kit::{AppContext as _, Context, Div, IntoElement, ParentElement, Styled, Window, div};

use vigil_core::settings::View;
use vigil_core::watch::WatchSettings;

use crate::data::{self};
use crate::i18n::{t, tf};
use crate::theme::Tokens;
use crate::ui::kit::{self, J as _};
use crate::ui::{self, FButton, Kind};

use super::*;

const LANGUAGES: [(&str, &str); 5] = [
    ("en", "English"),
    ("es", "Español"),
    ("fr", "Français"),
    ("pt", "Português (Brasil)"),
    ("zh", "简体中文"),
];

impl SettingsView {
    /// General: how Vigil looks, whether it asks about newer versions, the process list and where its data is.
    pub(super) fn general(&self, draft: &View, cx: &mut Context<Self>, tk: &Tokens) -> Div {
        column()
            .child(self.appearance(draft, cx, tk))
            .children(self.watch.as_ref().map(|w| self.updates(w, cx, tk)))
            .child(self.processes(draft, cx, tk))
    }

    /// The theme and the language.
    fn appearance(&self, draft: &View, cx: &mut Context<Self>, tk: &Tokens) -> Div {
        let mut body = column();
        body = body.child(kit::h3(t("settings.appearance")));
        body = body.child(
            self.row(
                t("settings.theme"),
                None,
                ui::segmented(
                    "se-theme",
                    t("settings.theme"),
                    vec![
                        ("system", t("settings.themeSystem")),
                        ("light", t("settings.themeLight")),
                        ("dark", t("settings.themeDark")),
                    ],
                    match draft.theme.as_str() {
                        "light" => "light",
                        "dark" => "dark",
                        _ => "system",
                    },
                    Self::draft_set(cx, |d, v: &'static str| d.theme = v.to_string()),
                    tk,
                )
                .into_any_element(),
                tk,
            ),
        );
        let weak = cx.entity().downgrade();
        let current = draft.language.clone();
        let label = if current == "auto" {
            t("settings.languageAuto")
        } else {
            LANGUAGES
                .iter()
                .find(|(c, _)| *c == current)
                .map(|(_, n)| n.to_string())
                .unwrap_or(current.clone())
        };
        body = body.child(
            self.row(
                t("settings.language"),
                Some(t("settings.languageNote")),
                FButton::new("se-language", Kind::Standard)
                    .label(label)
                    .accessible_name(t("settings.language"))
                    .chevron()
                    .dropdown_menu(move |menu, _, _| {
                        let mut menu = menu;
                        for (code, name) in std::iter::once(("auto", t("settings.languageAuto")))
                            .chain(LANGUAGES.iter().map(|(c, n)| (*c, n.to_string())))
                        {
                            let weak = weak.clone();
                            menu = menu.item(PopupMenuItem::new(name).checked(current == code).on_click(
                                move |_, _, cx| {
                                    let _ = weak.update(cx, |this, cx| {
                                        if let Some(d) = &mut this.draft {
                                            d.language = code.to_string();
                                        }
                                        cx.notify();
                                    });
                                },
                            ));
                        }
                        menu
                    })
                    .into_any_element(),
                tk,
            ),
        );
        body
    }

    /// The opt-in check for a newer Vigil, and "Check now".
    fn updates(&self, w: &WatchSettings, cx: &mut Context<Self>, tk: &Tokens) -> Div {
        let mut body = column();
        body = body.child(kit::h3(t("settings.update.title")));
        body = body.child(self.switch(
            "se-update",
            (t("settings.update.check"), t("settings.update.checkNote")),
            w.update_check,
            Self::watch_set(cx, |s, on| s.update_check = on),
            tk,
        ));
        let newer = matches!(&self.update_result, Some(Ok(Some(_))));
        let line = self.update_line();
        let mut control = div().flex().gap_2().items_center().child(
            ui::button(
                "se-update-now",
                t(if self.update_checking {
                    "settings.update.checking"
                } else {
                    "settings.update.now"
                }),
            )
            .disabled(self.update_checking)
            .on_click(cx.listener(|this, _, window, cx| this.check_update(window, cx))),
        );
        if let Some(Ok(Some(latest))) = &self.update_result {
            let url = latest.url.clone();
            let shell = self.ctx.shell.clone();
            control = control.child(ui::accent_button("se-update-open", t("update.openRelease")).on_click(
                move |_, window, cx| {
                    let _ = shell.update(cx, |shell, cx| shell.open_release(&url, window, cx));
                },
            ));
        }
        let note = if newer {
            kit::colored(line, tk.accent)
        } else {
            kit::faint(line, tk)
        };
        body = body.child(
            self.row(
                t("settings.update.nowLabel"),
                None,
                div()
                    .flex()
                    .flex_col()
                    .items_end()
                    .gap_1()
                    .child(control)
                    .child(note)
                    .into_any_element(),
                tk,
            ),
        );
        body
    }

    /// The process list, and where Vigil keeps its data.
    fn processes(&self, draft: &View, cx: &mut Context<Self>, tk: &Tokens) -> Div {
        let mut body = column();
        body = body.child(kit::h3(t("settings.processes")));
        body = body.child(self.switch(
            "se-auto",
            (t("settings.autoRefresh"), t("settings.autoRefreshNote")),
            draft.auto_refresh,
            Self::draft_set(cx, |d, on| d.auto_refresh = on),
            tk,
        ));
        let data_dir = self
            .ctx
            .core
            .as_ref()
            .map(|c| c.root.display().to_string())
            .unwrap_or_else(|| data::demo("appInfo").s("dataDir").to_string());
        body = body.child(kit::faint(tf("settings.dataDir", &[("path", &data_dir)]), tk));
        body
    }

    /// "Check now": asks GitHub once for a newer Vigil (also when the daily check is off). The
    /// demo never goes online.
    fn check_update(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.ctx.demo() {
            self.update_result = Some(Err(t("settings.update.demo")));
            cx.notify();
            return;
        }
        self.update_checking = true;
        cx.notify();
        let watcher = self.ctx.watcher.clone();
        let task = cx.background_spawn(async move { vigil_core::version_check::check_now(watcher.as_deref()) });
        let weak = cx.entity().downgrade();
        window
            .spawn(cx, async move |cx| {
                let result = task.await;
                let _ = cx.update(|_, cx| {
                    let _ = weak.update(cx, |this, cx| {
                        this.update_checking = false;
                        if let Ok(latest) = &result {
                            let latest = latest.clone();
                            let _ = this.ctx.shell.update(cx, |shell, cx| shell.set_update(latest, cx));
                        }
                        this.update_result = Some(result);
                        cx.notify();
                    });
                });
            })
            .detach();
    }

    /// The line under "Check now": the last check and what it found.
    fn update_line(&self) -> String {
        match &self.update_result {
            Some(Ok(Some(latest))) => tf("update.available", &[("version", &latest.version)]),
            Some(Ok(None)) => tf(
                "settings.update.upToDate",
                &[("version", vigil_core::version_check::current())],
            ),
            Some(Err(problem)) => tf("settings.update.failed", &[("problem", problem)]),
            None => {
                let last = self.ctx.watcher.as_ref().map(|w| w.last_update_check()).unwrap_or(0);
                if last > 0 {
                    tf(
                        "settings.update.lastCheck",
                        &[("when", &crate::pages::watchui::clock(last))],
                    )
                } else {
                    t("settings.update.never")
                }
            }
        }
    }
}
