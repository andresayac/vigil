//! The background watch: what it looks at, automatic scans and notifications.

use gpui_kit::component::input::Input;
use gpui_kit::component::menu::{DropdownMenu as _, PopupMenuItem};
use gpui_kit::{Context, Div, ElementId, IntoElement, ParentElement, Styled, div, px};
use serde_json::json;
use vigil_core::watch::WatchSettings;

use crate::i18n::t;
use crate::pages::common::{self};
use crate::theme::Tokens;
use crate::ui::kit::{self};
use crate::ui::{self, FButton, Kind};

use super::*;

impl SettingsView {
    /// The background watch: what it looks at, when it scans and what it tells about.
    pub(super) fn watching(&self, w: &WatchSettings, cx: &mut Context<Self>, tk: &Tokens) -> Div {
        let mut body = column();
        body = body.child(kit::h3(t("settings.watch.title")));
        body = body.child(self.switch(
            "se-w-watching",
            (t("settings.watch.watching"), t("settings.watch.watchingNote")),
            w.watching,
            Self::watch_set(cx, |s, on| s.watching = on),
            tk,
        ));
        body = body.child(
            self.row(
                t("settings.watch.close"),
                Some(t("settings.watch.closeNote")),
                ui::segmented(
                    "se-w-close",
                    t("settings.watch.close"),
                    vec![
                        (true, t("settings.watch.closeTray")),
                        (false, t("settings.watch.closeQuit")),
                    ],
                    w.close_to_tray,
                    Self::watch_set(cx, |s, v| s.close_to_tray = v),
                    tk,
                )
                .into_any_element(),
                tk,
            ),
        );
        body = body.child(self.schedule_row(w, cx, tk));
        let on = self.autostart;
        let busy = self.acting.busy;
        let auto = ui::toggle_switch(
            "se-w-autostart",
            on,
            busy,
            t(if on { "common.on" } else { "common.off" }),
            {
                let weak = cx.entity().downgrade();
                move |value, window, cx| {
                    let _ = weak.update(cx, |this, cx| {
                        common::send_json(
                            this,
                            json!({"kind": "tuning", "op": "vigil.autostart", "params": {"on": value}}),
                            window,
                            cx,
                        );
                    });
                }
            },
            tk,
        );
        body = body.child(self.row(
            t("settings.watch.autostart"),
            Some(t("settings.watch.autostartNote")),
            auto.into_any_element(),
            tk,
        ));
        if let Some(bar) = self.acting.bar("se-autostart-result", tk) {
            body = body.child(bar);
        }
        type Set = fn(&mut WatchSettings, bool);
        let notify: [(&'static str, bool, Set); 7] = [
            ("settings.watch.notifyStartup", w.notify_startup, |s, on| {
                s.notify_startup = on
            }),
            ("settings.watch.notifyServices", w.notify_services, |s, on| {
                s.notify_services = on
            }),
            ("settings.watch.notifyTasks", w.notify_tasks, |s, on| {
                s.notify_tasks = on
            }),
            ("settings.watch.notifySecurity", w.notify_security, |s, on| {
                s.notify_security = on
            }),
            ("settings.watch.notifyPorts", w.notify_ports, |s, on| {
                s.notify_ports = on
            }),
            ("settings.watch.notifyHooks", w.notify_hooks, |s, on| {
                s.notify_hooks = on
            }),
            ("settings.watch.notifyEvents", w.notify_events, |s, on| {
                s.notify_events = on
            }),
        ];
        let mut checks = div().flex().flex_col().gap_1();
        for (label, value, set) in notify {
            checks = checks.child(ui::check_box(
                ElementId::Name(format!("se-{label}").into()),
                value,
                false,
                t(label),
                Self::watch_set(cx, set),
                tk,
            ));
        }
        body = body.child(self.row(
            t("settings.watch.notify"),
            Some(t("settings.watch.notifyNote")),
            checks.into_any_element(),
            tk,
        ));
        body
    }

    /// Automatic scans: off, every day or every week, the day and the time.
    fn schedule_row(&self, w: &WatchSettings, cx: &mut Context<Self>, tk: &Tokens) -> Div {
        let schedule: &'static str = match w.scan_schedule.as_str() {
            "daily" => "daily",
            "weekly" => "weekly",
            _ => "off",
        };
        let mut control = div().flex().flex_col().gap_2().child(ui::segmented(
            "se-w-scan",
            t("settings.watch.scan"),
            vec![
                ("off", t("settings.watch.scanOff")),
                ("daily", t("settings.watch.scanDaily")),
                ("weekly", t("settings.watch.scanWeekly")),
            ],
            schedule,
            Self::watch_set(cx, |s, v: &'static str| s.scan_schedule = v.to_string()),
            tk,
        ));
        if schedule == "weekly" {
            const DAYS: [&str; 7] = [
                "monday",
                "tuesday",
                "wednesday",
                "thursday",
                "friday",
                "saturday",
                "sunday",
            ];
            let day = w.scan_day.clamp(1, 7);
            let weak = cx.entity().downgrade();
            control = control.child(
                FButton::new("se-w-day", Kind::Standard)
                    .label(crate::pages::dates::weekday(DAYS[usize::from(day) - 1], false))
                    .accessible_name(t("settings.watch.scanDay"))
                    .chevron()
                    .dropdown_menu(move |menu, _, _| {
                        let mut menu = menu;
                        for (i, key) in DAYS.iter().enumerate() {
                            let weak = weak.clone();
                            let value = i as u8 + 1;
                            menu = menu.item(
                                PopupMenuItem::new(crate::pages::dates::weekday(key, false))
                                    .checked(value == day)
                                    .on_click(move |_, _, cx| {
                                        let _ = weak.update(cx, |this, cx| {
                                            if let Some(s) = &mut this.watch {
                                                s.scan_day = value;
                                            }
                                            cx.notify();
                                        });
                                    }),
                            );
                        }
                        menu
                    }),
            );
        }
        if schedule != "off" {
            control = control.child(
                kit::row().child(kit::faint(t("settings.watch.scanTime"), tk)).child(
                    div()
                        .w(px(90.))
                        .child(Input::new(&self.scan_time).aria_label(t("settings.watch.scanTime"))),
                ),
            );
        }
        self.row(
            t("settings.watch.scan"),
            Some(t("settings.watch.scanNote")),
            control.into_any_element(),
            tk,
        )
    }
}

/// "HH:MM" with a real hour and minute.
pub(super) fn valid_time(text: &str) -> bool {
    let Some((h, m)) = text.split_once(':') else {
        return false;
    };
    h.len() <= 2 && m.len() == 2 && h.parse::<u8>().is_ok_and(|h| h < 24) && m.parse::<u8>().is_ok_and(|m| m < 60)
}
