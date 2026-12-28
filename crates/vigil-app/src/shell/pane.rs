//! The navigation pane: the sections with what waits in each, the scan button, the rights this copy
//! has, and the More menu.

use gpui_kit::base::Selectable as _;
use gpui_kit::component::menu::{DropdownMenu as _, PopupMenuItem};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::{
    App, ClickEvent, Context, ElementId, FontWeight, InteractiveElement, IntoElement, ParentElement, Role,
    StatefulInteractiveElement, Styled, Window, div, px,
};

use super::{Shell, count_pill, logo};
use crate::i18n::{t, tf};
use crate::icons;
use crate::nav::{self, Page};
use crate::theme::tokens;
use crate::ui::kit::J as _;
use crate::ui::{self, FButton, Kind};

impl Shell {
    /// How many things wait for the person on a page: findings to act on, alerts not read yet.
    pub(super) fn waiting(&self, page: &Page, cx: &App) -> usize {
        match page.key {
            "findings" => self
                .report
                .read(cx)
                .visible()
                .iter()
                .filter(|i| matches!(i.s("verdict"), "remove" | "disable"))
                .count(),
            "alerts" => match &self.watcher {
                Some(watcher) => watcher.status().unread,
                None if self.demo => crate::data::demo("watchAlerts")
                    .as_array()
                    .map_or(0, |a| a.iter().filter(|x| !x.b("read")).count()),
                None => 0,
            },
            _ => 0,
        }
    }

    pub(super) fn render_nav(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let tk = *tokens(cx);
        let compact = self.compact;
        // The scan in progress, and when the loaded report was made.
        let (scanning, last_scan) = {
            let last = match self.report.read(cx).analysis.as_ref().map(|a| a.at("meta")) {
                Some(meta) => {
                    let key = if meta.b("is_admin") {
                        "nav.lastScan"
                    } else {
                        "nav.lastScanReadOnly"
                    };
                    tf(key, &[("when", &crate::pages::common::when(meta.s("started")))])
                }
                None => t("nav.noScanYet"),
            };
            (self.scan.read(cx).running, last)
        };
        let item = |id: ElementId, glyph: char, label: String, active: bool| {
            let mut button = FButton::new(id, Kind::Subtle)
                .glyph(glyph)
                .role(Role::Button)
                .selected(active)
                .relative()
                .flex_none()
                .w_full()
                .h(px(36.))
                .justify_start()
                .gap(px(14.))
                .pl(px(14.))
                .pr(px(12.))
                .text_color(tk.ink);
            if compact {
                button = button.accessible_name(label);
            } else {
                button = button.label(label);
            }
            button.when(active, |this| {
                this.child(
                    div()
                        .absolute()
                        .left(px(0.))
                        .top(px(10.))
                        .w(px(3.))
                        .h(px(16.))
                        .rounded(px(2.))
                        .bg(tk.brand),
                )
            })
        };

        let mut list = div()
            .id("nav-list")
            .role(Role::List)
            .aria_label(t("nav.navigation"))
            .flex()
            .flex_col()
            .gap(px(2.))
            .flex_1()
            .min_h_0()
            .overflow_y_scroll();
        // A section opens on the page it showed last. Its pages are the tabs over the content.
        let current = nav::section_of(self.page).id;
        for section in &nav::SECTIONS {
            if section.id == nav::HISTORY {
                list = list.child(div().h(px(1.)).mx(px(10.)).my(px(6.)).bg(tk.rule).flex_none());
            }
            let title = section.title();
            let count: usize = section.pages.iter().map(|page| self.waiting(page, cx)).sum();
            let name = if count > 0 {
                format!("{title} ({count})")
            } else {
                title.clone()
            };
            let entry = item(
                ElementId::Name(format!("nav-{}", section.id).into()),
                section.glyph,
                title,
                current == section.id,
            )
            .accessible_name(name)
            .when(count > 0, |this| {
                this.child(if compact {
                    // No room for a number: a dot on the icon's corner says something waits.
                    div()
                        .absolute()
                        .left(px(28.))
                        .top(px(8.))
                        .w(px(8.))
                        .h(px(8.))
                        .rounded(px(4.))
                        .bg(tk.accent)
                } else {
                    div().ml_auto().child(count_pill(count, true, &tk))
                })
            });
            list = list.child(entry.on_click(cx.listener(move |this, _: &ClickEvent, window, cx| {
                let page = this.last.get(section.id).copied().unwrap_or(&section.pages[0]);
                this.open(page, None, window, cx);
            })));
        }

        let status = (!compact).then(|| {
            let (color, title, note) = if self.elevated {
                (tk.ok, t("nav.administrator"), t("nav.administratorNote"))
            } else {
                (tk.warn, t("nav.readOnly"), t("nav.readOnlyNote"))
            };
            // One compact line for the state (its explanation is the tooltip), so the page list keeps
            // its room on short windows.
            let shell = cx.entity().downgrade();
            let tip_note: gpui_kit::SharedString = note.into();
            div()
                .flex()
                .flex_col()
                .gap(px(4.))
                .px(px(14.))
                .pt(px(6.))
                .pb(px(6.))
                .border_t_1()
                .border_color(tk.rule)
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap_2()
                        .child(
                            div()
                                .id("nav-state")
                                .flex()
                                .flex_none()
                                .items_center()
                                .gap_2()
                                .text_size(px(13.))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(color)
                                .tooltip(move |window, cx| {
                                    gpui_kit::component::tooltip::Tooltip::new(tip_note.clone()).build(window, cx)
                                })
                                .child(icons::icon(icons::SHIELD, 14.0, color))
                                .child(title),
                        )
                        .child(div().flex_1())
                        .when(!self.elevated && !self.demo, |this| {
                            this.child(ui::kit::link(
                                "restart-elevated",
                                t("nav.restartShort"),
                                move |_, cx| {
                                    let _ = shell.update(cx, |this, cx| this.restart_elevated(cx));
                                },
                                &tk,
                            ))
                        }),
                )
                .when(self.demo, |this| {
                    let demo_note: gpui_kit::SharedString = t("app.demo").into();
                    this.child(
                        div()
                            .id("nav-demo")
                            .text_size(px(12.))
                            .text_color(tk.ink3)
                            .tooltip(move |window, cx| {
                                gpui_kit::component::tooltip::Tooltip::new(demo_note.clone()).build(window, cx)
                            })
                            .child(t("app.demoShort")),
                    )
                })
        });

        div()
            .flex()
            .flex_col()
            .flex_none()
            .w(px(if compact { 56. } else { 260. }))
            .h_full()
            .p_1()
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(6.))
                    .h(px(44.))
                    .child(
                        ui::icon_button(
                            "hamburger",
                            icons::HAMBURGER,
                            t(if compact { "nav.expand" } else { "nav.collapse" }),
                        )
                        .w(px(40.))
                        .h(px(36.))
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.compact = !this.compact;
                            cx.notify();
                        })),
                    )
                    .when(!compact, |this| {
                        this.child(gpui_kit::img(logo()).w(px(18.)).h(px(18.)).flex_none())
                            .child(
                                div()
                                    .text_size(px(14.))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(tk.ink)
                                    .child("Vigil"),
                            )
                            .child(div().flex_1())
                            .child(
                                ui::icon_button("nav-search", icons::SEARCH, t("palette.button"))
                                    .tip(t("palette.button"))
                                    .w(px(40.))
                                    .h(px(36.))
                                    .on_click(cx.listener(|this, _, window, cx| this.open_palette(window, cx))),
                            )
                    }),
            )
            .when(compact, |this| {
                this.child(
                    div().pb_1().child(
                        ui::icon_button("nav-search", icons::SEARCH, t("palette.button"))
                            .tip(t("palette.button"))
                            .w(px(40.))
                            .h(px(36.))
                            .on_click(cx.listener(|this, _, window, cx| this.open_palette(window, cx))),
                    ),
                )
            })
            .child(div().px_1().pb_2().flex().child({
                let label = t(if scanning { "nav.scanning" } else { "nav.newScan" });
                let mut scan = FButton::new("new-scan", Kind::Accent)
                    .glyph(icons::SCAN)
                    .disabled(scanning)
                    .flex_1()
                    .h(px(34.));
                if compact {
                    scan = scan.accessible_name(label).tip(last_scan.clone());
                } else {
                    scan = scan.label(label);
                }
                scan.on_click(cx.listener(|this, _, window, cx| {
                    this.open(nav::home(), None, window, cx);
                    this.scan_dialog(window, cx);
                }))
            }))
            .when(!compact, |this| {
                this.child(
                    div()
                        .px_2()
                        .pb_2()
                        .text_size(px(12.))
                        .text_color(tk.ink3)
                        .child(last_scan.clone()),
                )
            })
            .child(list)
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(2.))
                    .pt(px(6.))
                    .children(status)
                    .child(self.more_menu(cx))
                    .child(
                        item("nav-settings".into(), icons::SETTINGS, t("nav.settings"), false)
                            .on_click(cx.listener(|this, _, window, cx| this.open_settings(window, cx))),
                    ),
            )
    }

    fn more_menu(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let compact = self.compact;
        let tk = *tokens(cx);
        let shell = cx.entity().downgrade();
        let mut button = FButton::new("nav-more", Kind::Subtle)
            .glyph(icons::MORE)
            .w_full()
            .justify_start()
            .gap(px(14.))
            .pl(px(14.))
            .text_color(tk.ink);
        if !compact {
            button = button.label(t("nav.more"));
        }
        button.dropdown_menu(move |menu, _, _| {
            let item = |label: String, run: fn(&mut Shell, &mut Window, &mut Context<Shell>)| {
                let shell = shell.clone();
                PopupMenuItem::new(label).on_click(move |_, window, cx| {
                    let _ = shell.update(cx, |shell, cx| run(shell, window, cx));
                })
            };
            menu.item(item(t("menu.openReport"), |s, w, cx| s.open_report(w, cx)))
                .item(item(t("menu.exportHtml"), |s, w, cx| s.export_html(w, cx)))
                .separator()
                .item(item(t("menu.restorePoint"), |s, w, cx| {
                    s.tool("system.restore_point", w, cx)
                }))
                .item(item(t("menu.defenderFullScan"), |s, w, cx| {
                    s.tool("defender.full_scan", w, cx)
                }))
                .item(item(t("menu.defenderUpdate"), |s, w, cx| {
                    s.tool("defender.update", w, cx)
                }))
                .separator()
                .item(item(t("menu.windowsSecurity"), |s, w, cx| {
                    s.shell_request("url", Some("windowsdefender://"), None, w, cx)
                }))
                .item(item(t("menu.taskScheduler"), |s, w, cx| {
                    s.shell_request("console", None, Some("taskschd.msc"), w, cx)
                }))
                .item(item(t("menu.services"), |s, w, cx| {
                    s.shell_request("console", None, Some("services.msc"), w, cx)
                }))
                .item(item(t("menu.eventViewer"), |s, w, cx| {
                    s.shell_request("console", None, Some("eventvwr.msc"), w, cx)
                }))
                .separator()
                .item(item(t("menu.welcome"), |s, w, cx| {
                    let ctx = s.ctx(cx);
                    crate::welcome::open(ctx, w, cx);
                }))
                .item(item(t("menu.about"), |_, w, cx| crate::dialogs::about(w, cx)))
        })
    }
}
