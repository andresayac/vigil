//! The command palette in the window: what it searches, its keys, and opening what was picked.

use gpui_kit::{AppContext as _, Context, Window};

use super::Shell;
use crate::nav;
use crate::palette::Palette;
use crate::search::{self as find, Entry, Target};
use crate::ui::kit::J as _;

impl Shell {
    /// What the palette can find now: the pages, the processes of the last live sample, the loaded
    /// report's findings, the watch's alerts, and what the pages read last (see `search.rs`).
    fn search_entries(&self, cx: &mut Context<Self>) -> (Vec<Entry>, Vec<find::Kind>) {
        let mut entries = Vec::new();
        for page in nav::pages() {
            let english = vigil_i18n::with_language("en", || page.title());
            entries.push(Entry::new(
                find::Kind::Page,
                &page.title(),
                "",
                &[&english, page.words],
                Target::page(page.key),
            ));
        }
        for p in &self.live.read(cx).processes {
            let title = if p.description.is_empty() {
                &p.name
            } else {
                &p.description
            };
            entries.push(Entry::new(
                find::Kind::Process,
                title,
                &format!("{} PID {}", p.name, p.pid),
                &[&p.exe, &p.user],
                Target::process(p.pid),
            ));
        }
        if let Some(analysis) = &self.report.read(cx).analysis {
            for item in analysis.a("items") {
                let detail = if item.has("path") {
                    item.s("path")
                } else {
                    item.s("subtitle")
                };
                entries.push(Entry::new(
                    find::Kind::Finding,
                    item.s("title"),
                    detail,
                    &[item.s("subtitle"), item.s("kind"), item.s("sha256")],
                    Target::finding(item.s("id")),
                ));
            }
        }
        if let Some(alerts) = self.ctx(cx).watch_alerts().as_array() {
            for alert in alerts.iter().take(200) {
                entries.push(Entry::new(
                    find::Kind::Alert,
                    alert.s("title"),
                    alert.s("detail"),
                    &[alert.s("target")],
                    Target::page("alerts"),
                ));
            }
        }
        let (mut remembered, missing) = find::remembered();
        entries.append(&mut remembered);
        (entries, missing)
    }

    /// Opens the command palette (Ctrl+K or the search button).
    pub(super) fn open_palette(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.palette.is_some() {
            return;
        }
        let (entries, missing) = self.search_entries(cx);
        let shell = cx.entity().downgrade();
        let closing = shell.clone();
        let on_pick: crate::palette::OnPick = std::rc::Rc::new(move |target, window, cx| {
            let _ = shell.update(cx, |shell, cx| shell.pick(target, window, cx));
        });
        let on_close: crate::palette::OnClose = std::rc::Rc::new(move |_, cx| {
            let _ = closing.update(cx, |shell, cx| {
                shell.palette = None;
                cx.notify();
            });
        });
        self.palette = Some(cx.new(|cx| Palette::new(entries, missing, on_pick, on_close, window, cx)));
        cx.notify();
    }

    /// Ctrl+K opens (or closes) the palette; while it is open, Up, Down, Page Up, Page Down, Enter
    /// and Escape are its. True when the key was used.
    pub(super) fn palette_key(
        &mut self,
        keystroke: &gpui_kit::Keystroke,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> bool {
        let m = &keystroke.modifiers;
        if keystroke.key == "k" && m.control && !m.alt && !m.shift && !m.platform {
            if self.palette.take().is_some() {
                cx.notify();
            } else {
                self.open_palette(window, cx);
            }
            return true;
        }
        // Ctrl+J: the Assistant, with a question about the page in view.
        if keystroke.key == "j" && m.control && !m.alt && !m.shift && !m.platform {
            self.palette = None;
            self.ask(window, cx);
            return true;
        }
        let Some(palette) = self.palette.clone() else {
            return false;
        };
        if m.control || m.alt || m.platform {
            return false;
        }
        match keystroke.key.as_str() {
            "escape" => {
                self.palette = None;
                cx.notify();
                true
            }
            "enter" => {
                let target = palette.read(cx).selected_target();
                if let Some(target) = target {
                    self.pick(target, window, cx);
                }
                true
            }
            key => palette.update(cx, |palette, cx| palette.key(key, cx)),
        }
    }

    /// Opens a palette result on its page. Nothing runs: it only shows the item.
    fn pick(&mut self, target: Target, window: &mut Window, cx: &mut Context<Self>) {
        self.palette = None;
        self.open(nav::named(target.page), target.focus, window, cx);
    }
}
