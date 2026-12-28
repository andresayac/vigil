//! The window's sections and pages, once: what the navigation pane, the tabs, the palette, the
//! command line, the notifications and the README checks go by. To add a page, write its module in
//! `pages/`, implement [`pages::Page`] and add one entry here (its title is the text `page.{key}`).

use gpui_kit::{AnyView, App, AppContext as _, Window};

use crate::app::{Ctx, Focus};
use crate::i18n::t;
use crate::pages;

/// What a page reads from the live sampler while it is open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sampling {
    Off,
    /// The figures (CPU, memory…) every second, and the process list now and then.
    Figures,
    /// The figures and the process list, every second.
    Processes,
}

type Opened = Box<dyn Fn(Option<Focus>, &mut Window, &mut App)>;
type Closed = Box<dyn Fn(&mut App)>;

/// A page as the shell keeps it: built once, told when it opens and when another page replaces it.
pub struct Kept {
    pub view: AnyView,
    opened: Opened,
    closed: Closed,
}

impl Kept {
    /// The page shows, on `focus` when something in particular was asked for.
    pub fn opened(&self, focus: Option<Focus>, window: &mut Window, cx: &mut App) {
        (self.opened)(focus, window, cx);
    }

    /// Another page shows.
    pub fn closed(&self, cx: &mut App) {
        (self.closed)(cx);
    }
}

fn keep<P: pages::Page>(ctx: Ctx, window: &mut Window, cx: &mut App) -> Kept {
    let page = cx.new(|cx| P::build(ctx, window, cx));
    let (opened, closed) = (page.clone(), page.clone());
    Kept {
        view: page.into(),
        opened: Box::new(move |focus, window, cx| {
            opened.update(cx, |page, cx| {
                page.opened(focus, window, cx);
                cx.notify();
            });
        }),
        closed: Box::new(move |cx| closed.update(cx, |page, cx| page.closed(cx))),
    }
}

pub struct Page {
    /// Names the page everywhere: `--page`, the watch's notifications, the title `page.{key}`.
    pub key: &'static str,
    pub glyph: char,
    pub sampling: Sampling,
    /// English names and other words that find the page in the palette, besides its title in the
    /// current language and in English.
    pub words: &'static str,
    pub build: fn(Ctx, &mut Window, &mut App) -> Kept,
}

impl Page {
    pub fn title(&self) -> String {
        t(&format!("page.{}", self.key))
    }
}

pub struct Section {
    /// Its title is the text `section.{id}`.
    pub id: &'static str,
    pub glyph: char,
    /// The pages, shown as tabs when there is more than one; a section opens on the first.
    pub pages: &'static [Page],
}

impl Section {
    pub fn title(&self) -> String {
        t(&format!("section.{}", self.id))
    }
}

/// The sections of the navigation pane, in order.
pub static SECTIONS: [Section; 8] = [
    Section {
        id: "home",
        glyph: '\u{E80F}',
        pages: &[Page {
            key: "overview",
            glyph: '\u{E80F}',
            sampling: Sampling::Figures,
            words: "overview summary dashboard verdict",
            build: keep::<pages::overview::OverviewPage>,
        }],
    },
    Section {
        id: "assistant",
        glyph: '\u{E8F2}',
        pages: &[Page {
            key: ASSISTANT,
            glyph: '\u{E8F2}',
            sampling: Sampling::Off,
            words: "ai chat ask question help agent mcp",
            build: keep::<pages::assistant::AssistantPage>,
        }],
    },
    Section {
        id: "security",
        glyph: '\u{EA18}',
        pages: &[
            Page {
                key: "findings",
                glyph: '\u{EA18}',
                sampling: Sampling::Off,
                words: "scan results threats malware suspicious",
                build: keep::<pages::findings::FindingsPage>,
            },
            Page {
                key: "alerts",
                glyph: '\u{EA8F}',
                sampling: Sampling::Off,
                words: "notifications watch background",
                build: keep::<pages::alerts::AlertsPage>,
            },
            Page {
                key: "protection",
                glyph: '\u{F760}',
                sampling: Sampling::Off,
                words: "defender antivirus threats exclusions",
                build: keep::<pages::protection::ProtectionPage>,
            },
            Page {
                key: "posture",
                glyph: '\u{E9D5}',
                sampling: Sampling::Off,
                words: "hardening secure boot tpm bitlocker uac smb memory integrity",
                build: keep::<pages::posture::PosturePage>,
            },
            Page {
                key: "firewall",
                glyph: '\u{E83D}',
                sampling: Sampling::Off,
                words: "rules ports blocked allowed",
                build: keep::<pages::firewall::FirewallPage>,
            },
            Page {
                key: "accounts",
                glyph: '\u{E77B}',
                sampling: Sampling::Off,
                words: "users sign-ins logins administrators sessions passwords",
                build: keep::<pages::accounts::AccountsPage>,
            },
        ],
    },
    Section {
        id: "live",
        glyph: '\u{E9D9}',
        pages: &[
            Page {
                key: "processes",
                glyph: '\u{E7C4}',
                sampling: Sampling::Processes,
                words: "task manager running apps pid end task",
                build: keep::<pages::processes::ProcessesPage>,
            },
            Page {
                key: "performance",
                glyph: '\u{E9D9}',
                sampling: Sampling::Processes,
                words: "cpu memory ram gpu disk network usage",
                build: keep::<pages::performance::PerformancePage>,
            },
            Page {
                key: "network",
                glyph: '\u{E774}',
                sampling: Sampling::Off,
                words: "connections ports listening internet",
                build: keep::<pages::network::NetworkPage>,
            },
        ],
    },
    Section {
        id: "apps",
        glyph: '\u{ECAA}',
        pages: &[
            Page {
                key: "programs",
                glyph: '\u{E71D}',
                sampling: Sampling::Off,
                words: "installed apps uninstall software",
                build: keep::<pages::programs::ProgramsPage>,
            },
            Page {
                key: "extensions",
                glyph: '\u{EA86}',
                sampling: Sampling::Off,
                words: "browser add-ons chrome edge firefox brave policies",
                build: keep::<pages::extensions::ExtensionsPage>,
            },
            Page {
                key: "startup",
                glyph: '\u{E7E8}',
                sampling: Sampling::Off,
                words: "autorun run key sign-in login boot",
                build: keep::<pages::startup::StartupPage>,
            },
            Page {
                key: "services",
                glyph: '\u{E9F5}',
                sampling: Sampling::Off,
                words: "svchost start stop",
                build: keep::<pages::services::ServicesPage>,
            },
            Page {
                key: "tasks",
                glyph: '\u{E787}',
                sampling: Sampling::Off,
                words: "scheduled task scheduler",
                build: keep::<pages::tasks::TasksPage>,
            },
        ],
    },
    Section {
        id: "maintenance",
        glyph: '\u{EA99}',
        pages: &[
            Page {
                key: "storage",
                glyph: '\u{EDA2}',
                sampling: Sampling::Off,
                words: "disk space cleanup junk files duplicates treemap",
                build: keep::<pages::storage::StoragePage>,
            },
            Page {
                key: "optimize",
                glyph: '\u{EC4A}',
                sampling: Sampling::Figures,
                words: "game mode tuning speed memory visual effects",
                build: keep::<pages::optimize::OptimizePage>,
            },
            Page {
                key: "power",
                glyph: '\u{E83F}',
                sampling: Sampling::Off,
                words: "power plan battery sleep hibernation wake timers",
                build: keep::<pages::power::PowerPage>,
            },
        ],
    },
    Section {
        id: "system",
        glyph: '\u{E7F4}',
        pages: &[
            Page {
                key: "system",
                glyph: '\u{E950}',
                sampling: Sampling::Figures,
                words: "hardware drives memory bios battery",
                build: keep::<pages::system::SystemPage>,
            },
            Page {
                key: "updates",
                glyph: '\u{E895}',
                sampling: Sampling::Off,
                words: "windows update kb patches",
                build: keep::<pages::updates::UpdatesPage>,
            },
            Page {
                key: "reliability",
                glyph: '\u{E95E}',
                sampling: Sampling::Off,
                words: "crashes blue screen bsod hangs errors",
                build: keep::<pages::reliability::ReliabilityPage>,
            },
        ],
    },
    Section {
        id: HISTORY,
        glyph: '\u{E81C}',
        pages: &[
            Page {
                key: "history",
                glyph: '\u{E81C}',
                sampling: Sampling::Off,
                words: "undo journal changes activity",
                build: keep::<pages::history::HistoryPage>,
            },
            Page {
                key: "quarantine",
                glyph: '\u{E7B8}',
                sampling: Sampling::Off,
                words: "isolated restore deleted files",
                build: keep::<pages::quarantine::QuarantinePage>,
            },
            Page {
                key: "restore",
                glyph: '\u{E777}',
                sampling: Sampling::Off,
                words: "system restore point rstrui undo go back",
                build: keep::<pages::restore::RestorePage>,
            },
        ],
    },
];

/// The page asked about the others (Ctrl+J, "Ask").
pub const ASSISTANT: &str = "assistant";
/// The section with what Vigil changed and how to undo it: the pane sets it apart.
pub const HISTORY: &str = "history";

/// Every page, in the order of the sections and their tabs.
pub fn pages() -> impl Iterator<Item = &'static Page> {
    SECTIONS.iter().flat_map(|section| section.pages)
}

pub fn page(key: &str) -> Option<&'static Page> {
    pages().find(|page| page.key == key)
}

/// The section `page` belongs to.
pub fn section_of(page: &Page) -> &'static Section {
    SECTIONS
        .iter()
        .find(|section| section.pages.iter().any(|p| p.key == page.key))
        .unwrap_or(&SECTIONS[0])
}

pub fn home() -> &'static Page {
    &SECTIONS[0].pages[0]
}

/// The page a notification, a finding or the watch names (unknown: Alerts).
pub fn named(key: &str) -> &'static Page {
    page(key).or_else(|| page("alerts")).unwrap_or_else(home)
}

/// The glyph of a page, for a button or a result that leads to it.
pub fn glyph(key: &str) -> char {
    page(key).map_or(crate::icons::FILE, |page| page.glyph)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_open_known_pages_only() {
        assert_eq!(named("startup").key, "startup");
        assert_eq!(named("posture").key, "posture");
        assert_eq!(named("<script>").key, "alerts");
        assert_eq!(home().key, "overview");
        assert!(page(ASSISTANT).is_some());
        assert!(SECTIONS.iter().any(|s| s.id == HISTORY));
    }

    #[test]
    fn every_page_is_listed_once_with_a_title_a_glyph_and_words() {
        let mut keys: Vec<&str> = pages().map(|p| p.key).collect();
        let listed = keys.len();
        keys.sort_unstable();
        keys.dedup();
        assert_eq!(keys.len(), listed, "a page is listed twice");
        vigil_i18n::with_language("en", || {
            for section in &SECTIONS {
                assert_ne!(section.title(), format!("section.{}", section.id), "no title");
                assert!(!section.pages.is_empty());
            }
            for page in pages() {
                assert_ne!(page.title(), format!("page.{}", page.key), "no title");
                assert!(!page.words.is_empty(), "{} has no search words", page.key);
                assert_ne!(page.glyph, crate::icons::FILE);
            }
        });
    }

    #[test]
    fn a_page_knows_its_section() {
        for section in &SECTIONS {
            for page in section.pages {
                assert_eq!(section_of(page).id, section.id);
            }
        }
    }

    /// The window's smoke test (CI) opens every page: its list is this one.
    #[test]
    fn the_smoke_test_opens_every_page_in_order() {
        let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../installer/smoke-window.ps1");
        let text = std::fs::read_to_string(script).expect("the smoke test");
        let list = text
            .split_once("$pages = @(")
            .and_then(|(_, rest)| rest.split_once(')'))
            .expect("the smoke test's pages")
            .0;
        let listed: Vec<&str> = list.split('"').skip(1).step_by(2).collect();
        assert_eq!(listed, pages().map(|p| p.key).collect::<Vec<_>>());
    }
}
