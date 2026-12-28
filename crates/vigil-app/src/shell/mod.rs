//! The window's content: a Windows 11 NavigationView (`pane.rs`) over the Mica base, and the content
//! layer with a rounded top-left corner, the section's tabs and the status bar (`frame.rs`). It
//! opens and keeps the pages (`nav.rs` lists them), and carries out what the tray, a notification
//! or a second copy asks ([`Command`]).

mod find;
mod frame;
mod pane;
mod reports;

use std::collections::HashMap;
use std::sync::Arc;

use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::{
    App, AppContext, Context, Entity, FontWeight, IntoElement, ParentElement, Render, Styled, Subscription, Window,
    div, px,
};
use vigil_core::requests::Request;
use vigil_core::state::AppState;
use vigil_core::watch::Watcher;

use crate::app::{Background, Ctx, Focus, Report, Scan};
use crate::i18n::{t, tf};
use crate::live::Live;
use crate::nav::{self, Kept, Page};
use crate::pages::common::{self, Acting, Acts};
use crate::palette::Palette;
use crate::platform::Command;
use crate::settings_ui::Section;
use crate::theme::{self, Choice, FONT_BODY, Tokens, tokens};
use crate::ui::{self, Severity};

/// How the window starts (from the command line).
pub struct Options {
    pub page: &'static Page,
    /// What the page shows first (`--pid`, `--item`).
    pub focus: Option<Focus>,
    /// `--dialog`: a dialog to open at start (settings, scan, run), for previews.
    pub dialog: Option<String>,
    pub demo: bool,
    pub choice: Choice,
    pub mica: bool,
    pub watcher: Option<Arc<Watcher>>,
}

pub struct Shell {
    page: &'static Page,
    /// The page each section showed last: a section opens on it again.
    last: HashMap<&'static str, &'static Page>,
    /// The pages opened so far, by key.
    kept: HashMap<&'static str, Kept>,
    compact: bool,
    pub live: Entity<Live>,
    core: Option<Arc<AppState>>,
    demo: bool,
    elevated: bool,
    choice: Choice,
    /// The theme and the language on screen, to tell when they change.
    dark: Option<bool>,
    language: &'static str,
    mica: bool,
    watcher: Option<Arc<Watcher>>,
    pub report: Entity<Report>,
    scan: Entity<Scan>,
    background: Entity<Background>,
    acting: Acting,
    /// An InfoBar over the content (an exported report, a refused restart).
    notice: Option<(Severity, String)>,
    /// The command palette (Ctrl+K) while it is open.
    palette: Option<Entity<Palette>>,
    /// A newer Vigil the update check found (Settings > General), until dismissed.
    update: Option<vigil_core::version_check::Latest>,
    _subscriptions: Vec<Subscription>,
}

impl Acts for Shell {
    fn acting(&mut self) -> &mut Acting {
        &mut self.acting
    }
    fn core(&self) -> Option<Arc<AppState>> {
        self.core.clone()
    }
    fn after(&mut self, _: &mut Window, _: &mut Context<Self>) {}
}

impl Shell {
    pub fn new(options: Options, core: Option<Arc<AppState>>, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let Options {
            page,
            focus,
            dialog,
            demo,
            choice,
            mica,
            watcher,
        } = options;
        let live = Live::start(demo, cx);
        let report = cx.new(|cx| {
            let mut report = Report::default();
            if demo {
                report.set_analysis(Some(crate::data::demo("analysis")));
                report.loaded = true;
            } else {
                Report::reload(core.clone(), cx);
            }
            report
        });
        let scan = cx.new(|_| Scan::default());
        let background = cx.new(|_| Background::default());
        // Defender scans Vigil started report their progress (the Protection page shows it).
        if core.is_some() {
            let (tx, mut rx) = futures::channel::mpsc::unbounded::<serde_json::Value>();
            vigil_core::protection::start_monitor(move |event| {
                let _ = tx.unbounded_send(serde_json::to_value(event).unwrap_or_default());
            });
            let target = background.clone();
            cx.spawn(async move |_, cx| {
                use futures::StreamExt as _;
                while let Some(event) = rx.next().await {
                    target.update(cx, |b, cx| {
                        b.defender_scan = Some(event);
                        cx.notify();
                    });
                }
            })
            .detach();
        }
        // Windows changed its theme: GPUI has just painted the title bar in Windows' theme, so
        // apply Vigil's again (it may be a fixed light or dark), with Windows' accent colour.
        let subscriptions = vec![
            cx.observe_window_appearance(window, |this, window, cx| {
                if this.apply_theme(window, cx) {
                    this.open(this.page, None, window, cx);
                }
            }),
            cx.observe(&report, |_, _, cx| cx.notify()),
            cx.observe(&scan, |_, _, cx| cx.notify()),
            cx.observe(&background, |_, _, cx| cx.notify()),
            // Minimized (not presented): the live pages stop sampling until it is shown again.
            cx.observe_window_visibility(window, |this, visibility, _, cx| {
                let shown = visibility.is_visible();
                this.live.update(cx, |live, cx| live.set_minimized(!shown, cx));
            }),
            {
                // Ctrl+K anywhere in the window, and the palette's keys while it is open (its text
                // box would otherwise keep Up, Down and Enter), before any control sees them.
                let shell = cx.entity().downgrade();
                cx.intercept_keystrokes(move |event, window, cx| {
                    let keystroke = event.keystroke.clone();
                    let used = shell
                        .update(cx, |shell, cx| shell.palette_key(&keystroke, window, cx))
                        .unwrap_or(false);
                    if used {
                        cx.stop_propagation();
                    }
                })
            },
        ];
        // The demo shows the administrator view (its actions still never run). An elevated copy
        // whose data folder could not be made private is read-only: the standard view.
        let elevated = demo
            || core
                .as_ref()
                .map_or_else(vigil_sys::elevation::is_elevated, |c| c.admin);
        let mut shell = Self {
            page,
            last: HashMap::new(),
            kept: HashMap::new(),
            compact: false,
            live,
            core,
            demo,
            elevated,
            choice,
            dark: None,
            language: vigil_i18n::language(),
            mica,
            watcher,
            report,
            scan,
            background,
            acting: Acting::default(),
            notice: None,
            palette: None,
            update: None,
            _subscriptions: subscriptions,
        };
        // The data folder could not be fully restricted to administrators: say so.
        shell.notice = shell
            .core
            .as_ref()
            .and_then(|c| c.warning.clone())
            .map(|w| (Severity::Warning, w));
        shell.apply_theme(window, cx);
        shell.open(page, focus, window, cx);
        // A newer Vigil found by an earlier check (in this copy or the tray copy).
        if !shell.demo {
            shell.update = shell
                .watcher
                .as_ref()
                .and_then(|w| vigil_core::version_check::offered(w));
        }
        // The first-run welcome, once (not when a dialog was asked for on the command line).
        let welcome_shown = shell.watcher.as_ref().is_none_or(|w| w.settings().welcome_shown);
        if dialog.is_none() && crate::welcome::show_at_start(shell.demo, welcome_shown) {
            cx.defer_in(window, |shell, window, cx| {
                let ctx = shell.ctx(cx);
                crate::welcome::open(ctx, window, cx);
            });
        }
        if let Some(dialog) = dialog {
            cx.defer_in(window, move |shell, window, cx| match dialog.as_str() {
                // `settings` or `settings=<section>`: Settings, on that section.
                other if other == "settings" || other.starts_with("settings=") => {
                    let section = other.strip_prefix("settings=").and_then(Section::parse);
                    shell.open_settings(section.unwrap_or(Section::General), window, cx);
                }
                "scan" => shell.scan_dialog(window, cx),
                // `welcome` or `welcome=N`: the welcome, at step N (previews of each step).
                other if other == "welcome" || other.starts_with("welcome=") => {
                    let step = other
                        .strip_prefix("welcome=")
                        .and_then(|n| n.parse::<usize>().ok())
                        .map_or(0, |n| n.saturating_sub(1));
                    let ctx = shell.ctx(cx);
                    crate::welcome::open_at(ctx, step, window, cx);
                }
                "run" => {
                    let ctx = shell.ctx(cx);
                    crate::dialogs::run_task(ctx, window, cx);
                }
                // `search` or `search=<text>`: the command palette, with that text typed.
                other if other == "search" || other.starts_with("search=") => {
                    shell.open_palette(window, cx);
                    if let (Some(text), Some(palette)) = (other.strip_prefix("search="), shell.palette.clone()) {
                        let text = text.to_string();
                        palette.update(cx, |palette, cx| palette.set_query(&text, window, cx));
                    }
                }
                _ => {}
            });
        }
        shell
    }

    /// Applies the theme the settings and Windows ask for. True when it is another one: the pages'
    /// tables hold colours, so the page in view must read again.
    fn apply_theme(&mut self, window: &mut Window, cx: &mut Context<Self>) -> bool {
        let dark = match self.choice {
            Choice::Dark => true,
            Choice::Light => false,
            Choice::System => matches!(
                window.appearance(),
                gpui_kit::WindowAppearance::Dark | gpui_kit::WindowAppearance::VibrantDark
            ),
        };
        // Vigil's own palette (its logo's), not the Windows accent: the window looks the same on every
        // computer, and a wallpaper or accent colour cannot clash with the verdict colours.
        let tokens = if dark {
            Tokens::dark(self.mica)
        } else {
            Tokens::light(self.mica)
        };
        theme::apply(tokens, cx);
        crate::win::set_dark_title_bar(window, dark);
        window.refresh();
        self.dark.replace(dark).is_some_and(|before| before != dark)
    }

    /// What a page needs from the app.
    pub fn ctx(&self, cx: &mut Context<Self>) -> Ctx {
        Ctx {
            core: self.core.clone(),
            elevated: self.elevated,
            watcher: self.watcher.clone(),
            report: self.report.clone(),
            scan: self.scan.clone(),
            background: self.background.clone(),
            live: self.live.clone(),
            shell: cx.entity().downgrade(),
        }
    }

    /// The New scan dialog (not while a scan runs).
    pub fn scan_dialog(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.scan.read(cx).running {
            return;
        }
        let ctx = self.ctx(cx);
        crate::dialogs::scan(ctx, window, cx);
    }

    /// Opens `page`, on `focus` when something in particular was asked for. A page is built the
    /// first time and kept, so it comes back as it was left.
    pub fn open(&mut self, page: &'static Page, focus: Option<Focus>, window: &mut Window, cx: &mut Context<Self>) {
        if self.page.key != page.key
            && let Some(left) = self.kept.get(self.page.key)
        {
            left.closed(cx);
        }
        self.page = page;
        self.last.insert(nav::section_of(page).id, page);
        if !self.kept.contains_key(page.key) {
            let kept = (page.build)(self.ctx(cx), window, cx);
            self.kept.insert(page.key, kept);
        }
        // Before the page opens: a live page finds the sampler already on.
        self.live.update(cx, |live, cx| live.set_sampling(page.sampling, cx));
        if let Some(kept) = self.kept.get(page.key) {
            kept.opened(focus, window, cx);
        }
        cx.notify();
    }

    /// Opens the Assistant with a question about the page in view.
    fn ask(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let from = self.page.key;
        if from != nav::ASSISTANT {
            self.open(nav::named(nav::ASSISTANT), Some(Focus::About(from)), window, cx);
        }
    }

    /// Shows an InfoBar over the content.
    fn say(&mut self, severity: Severity, text: String, cx: &mut Context<Self>) {
        self.notice = Some((severity, text));
        cx.notify();
    }

    /// Carries out what the tray, a notification or a second copy asked.
    pub fn command(&mut self, command: Command, window: &mut Window, cx: &mut Context<Self>) {
        match command {
            Command::Open => self.show(window, cx),
            Command::OpenPage(page) => {
                self.show(window, cx);
                self.open(nav::named(&page), None, window, cx);
            }
            Command::Scan => {
                self.show(window, cx);
                self.open(nav::home(), None, window, cx);
                self.scan_dialog(window, cx);
            }
            Command::ToggleWatching => {
                if let Some(watcher) = &self.watcher
                    && watcher.set_watching(None)
                {
                    watcher.check_soon();
                }
                crate::platform::Tray::refresh();
            }
            Command::ToggleNotifications => {
                if let Some(watcher) = &self.watcher {
                    watcher.pause_notifications(!watcher.notifications_paused());
                }
                crate::platform::Tray::refresh();
            }
            Command::Quit => {
                crate::platform::remove_icon();
                // A running automatic scan stops at its next step.
                vigil_core::autoscan::cancel();
                cx.quit();
            }
            Command::Refresh => self.background.update(cx, |b, cx| {
                b.watch_tick += 1;
                cx.notify();
            }),
        }
    }

    /// Shows and focuses the window (it may be hidden in the tray); live pages sample again.
    fn show(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        crate::win::show(window);
        window.activate_window();
        self.live.update(cx, |live, cx| live.set_visible(true, cx));
    }

    /// The close button: hides the window and keeps watching in the tray when the settings say
    /// so (this copy owns the watch). Returns whether the window may close.
    pub fn should_close(&mut self, window: &mut Window, cx: &mut Context<Self>) -> bool {
        let Some(watcher) = self.watcher.clone() else {
            return true;
        };
        let settings = watcher.settings();
        if !watcher.owner() || !settings.close_to_tray {
            crate::platform::remove_icon();
            vigil_core::autoscan::cancel();
            return true;
        }
        crate::win::hide(window);
        self.live.update(cx, |live, cx| live.set_visible(false, cx));
        if !settings.tray_notice_shown {
            watcher.tray_notice_shown();
            let language = watcher.language();
            vigil_core::watch::in_language(&language, || {
                crate::platform::notify(
                    &vigil_i18n::tr!("Vigil keeps watching in the tray"),
                    &vigil_i18n::tr!(
                        "Open it or quit from its icon in the notification area. You can change this in Settings."
                    ),
                    "overview",
                );
            });
        }
        false
    }

    /// Asks Windows for administrator rights (UAC); on success the elevated copy starts and this
    /// one quits. Declining keeps this copy as it is.
    pub(crate) fn restart_elevated(&mut self, cx: &mut Context<Self>) {
        if self.demo {
            self.say(Severity::Info, t("app.demoNoActions"), cx);
            return;
        }
        // The elevated copy waits for this one (`--after`), so it never finds the window taken.
        let me = std::process::id().to_string();
        match vigil_sys::elevation::relaunch_elevated(&["--elevated", "--after", &me]) {
            Ok(true) => {
                crate::platform::release_window_mutex();
                crate::platform::remove_icon();
                // A running automatic scan stops at its next step.
                vigil_core::autoscan::cancel();
                cx.quit();
            }
            Ok(false) => {}
            Err(error) => self.say(Severity::Error, error.to_string(), cx),
        }
    }

    fn tool(&mut self, op: &str, window: &mut Window, cx: &mut Context<Self>) {
        let request = Request::Tuning {
            op: op.into(),
            params: serde_json::json!({}),
        };
        common::send(self, request, window, cx);
    }

    fn shell_request(
        &mut self,
        op: &str,
        url: Option<&str>,
        name: Option<&str>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let request = Request::Shell {
            op: op.into(),
            path: None,
            url: url.map(str::to_string),
            name: name.map(str::to_string),
        };
        common::send(self, request, window, cx);
    }

    pub(crate) fn open_settings(&mut self, section: Section, window: &mut Window, cx: &mut Context<Self>) {
        let ctx = self.ctx(cx);
        crate::settings_ui::open(ctx, section, window, cx);
    }

    /// Shows (or hides) the bar about a newer Vigil (after "Check now" in Settings).
    pub fn set_update(&mut self, latest: Option<vigil_core::version_check::Latest>, cx: &mut Context<Self>) {
        self.update = latest;
        cx.notify();
    }

    /// Opens a release page of Vigil in the browser (the core checks the address again).
    pub fn open_release(&mut self, url: &str, window: &mut Window, cx: &mut Context<Self>) {
        self.shell_request("url", Some(url), None, window, cx);
    }

    /// Settings were saved: the theme and the language apply now. The pages hold texts of the
    /// language they were built in, so another one builds them again (all but the Assistant's
    /// conversation).
    pub fn apply_settings(&mut self, choice: Choice, window: &mut Window, cx: &mut Context<Self>) {
        self.choice = choice;
        self.apply_theme(window, cx);
        if std::mem::replace(&mut self.language, vigil_i18n::language()) != self.language {
            self.kept.retain(|key, _| *key == nav::ASSISTANT);
        }
        self.open(self.page, None, window, cx);
    }
}

/// Vigil's logo, decoded once (the window's own file, built into the program).
pub(crate) fn logo() -> std::sync::Arc<gpui_kit::Image> {
    static LOGO: std::sync::OnceLock<std::sync::Arc<gpui_kit::Image>> = std::sync::OnceLock::new();
    LOGO.get_or_init(|| {
        std::sync::Arc::new(gpui_kit::Image::from_bytes(
            gpui_kit::ImageFormat::Png,
            include_bytes!("../../icons/icon.png").to_vec(),
        ))
    })
    .clone()
}

impl Render for Shell {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let tk = *tokens(cx);
        let body = self.kept.get(self.page.key).map(|kept| kept.view.clone());
        // Notices sit above the page and push it down: they never cover what the page shows.
        let notice = self.notice.clone().map(|(severity, text)| {
            div().child(ui::info_bar(
                "shell-notice",
                severity,
                text,
                Some(Box::new({
                    let shell = cx.entity().downgrade();
                    move |_, cx: &mut App| {
                        let _ = shell.update(cx, |shell, cx| {
                            shell.notice = None;
                            cx.notify();
                        });
                    }
                })),
                &tk,
            ))
        });
        // A newer Vigil: its version, a link to the release page, and a close button.
        let update = self.update.clone().map(|latest| {
            let shell = cx.entity().downgrade();
            let open = {
                let shell = shell.clone();
                let url = latest.url.clone();
                Box::new(move |window: &mut Window, cx: &mut App| {
                    let _ = shell.update(cx, |shell, cx| shell.open_release(&url, window, cx));
                }) as ui::OnClose
            };
            div().child(ui::info_bar_with(
                "shell-update",
                Severity::Info,
                tf("update.available", &[("version", &latest.version)]),
                Some((t("update.openRelease").into(), open)),
                Some(Box::new(move |_, cx: &mut App| {
                    let _ = shell.update(cx, |shell, cx| {
                        shell.update = None;
                        cx.notify();
                    });
                })),
                &tk,
            ))
        });
        let acting = self
            .acting
            .bar("shell-result", &tk)
            .map(|bar| div().absolute().bottom(px(16.)).right(px(20.)).w(px(560.)).child(bar));
        let palette = self.palette.clone();
        let status = self.render_status(cx);
        div()
            .relative()
            .size_full()
            .flex()
            .flex_col()
            .bg(tk.canvas)
            .text_color(tk.ink)
            .font_family(FONT_BODY)
            .text_size(px(14.))
            .line_height(px(20.))
            .child(
                div().flex_1().min_h_0().flex().child(self.render_nav(cx)).child(
                    div()
                        .relative()
                        .flex_1()
                        .min_w_0()
                        .h_full()
                        .bg(tk.layer)
                        .border_t_1()
                        .border_l_1()
                        .border_color(tk.layer_stroke)
                        .rounded_tl(px(8.))
                        .overflow_hidden()
                        .flex()
                        .flex_col()
                        .when(notice.is_some() || update.is_some(), |this| {
                            this.child(
                                div()
                                    .flex_none()
                                    .flex()
                                    .flex_col()
                                    .gap_2()
                                    .px(px(28.))
                                    .pt(px(12.))
                                    .children(notice)
                                    .children(update),
                            )
                        })
                        .child(self.render_header(cx))
                        .child(div().flex_1().min_h_0().children(body))
                        .children(acting),
                ),
            )
            .child(status)
            .children(palette)
    }
}

/// The little count beside a section or a tab; `strong`: it asks for attention.
fn count_pill(count: usize, strong: bool, tk: &Tokens) -> gpui_kit::Div {
    let tk = *tk;
    div()
        .flex_none()
        .px(px(7.))
        .rounded(px(9.))
        .text_size(px(11.))
        .line_height(px(18.))
        .font_weight(FontWeight::SEMIBOLD)
        .when(strong, |this| this.bg(tk.accent).text_color(tk.on_accent))
        .when(!strong, |this| this.bg(tk.hover).text_color(tk.ink2))
        .child(count.to_string())
}
