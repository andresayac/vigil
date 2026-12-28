//! Storage: the drives, cleanup of what Windows and apps leave behind (measured first, cleaned
//! through the action service), and the space analysis of a drive or folder with a treemap and
//! the largest files (sent to the Recycle Bin through the action service), and duplicate files
//! (copies chosen here go to the Recycle Bin after the core checks them again).

use std::collections::BTreeSet;
use std::sync::Arc;

use gpui_kit::base::Button as BaseButton;
use gpui_kit::{
    Context, Div, ElementId, FontWeight, InteractiveElement as _, IntoElement, ParentElement, Render, Role,
    SharedString, Styled, Window, div, px,
};
use serde_json::Value;
use vigil_core::state::AppState;

use crate::app::{Ctx, Focus};
use crate::data::{self, Src};
use crate::format::size;
use crate::i18n::{t, tf};
use crate::pages::Page;
use crate::pages::common::{self, Acting, Acts};
use crate::theme::{RADIUS_CARD, Tokens, tokens};
use crate::ui;
use crate::ui::kit::{self, J as _};

mod clean;
mod duplicates;
mod space;
#[cfg(test)]
mod tests;
mod treemap;

use treemap::Layout;

pub struct StoragePage {
    ctx: Ctx,
    drives: Vec<Value>,
    tab_space: bool,
    targets: Vec<Value>,
    checked: BTreeSet<String>,
    focus_key: Option<String>,
    measuring: bool,
    status: String,
    root: String,
    scan: Option<Value>,
    /// The folders opened in the space analysis, the scan's root first. Shared: a frame clones the
    /// handle, not the tree.
    path: Vec<Arc<Value>>,
    /// The layout of the open folder (its children by size and the treemap's rectangles), kept
    /// until another folder opens.
    layout: Option<(usize, Arc<Layout>)>,
    scanning: bool,
    scan_status: String,
    files: BTreeSet<String>,
    removed: BTreeSet<String>,
    acting: Acting,
    /// What the last request was, so the page reads what it changed.
    last: &'static str,
    /// The Duplicates tab is open (it takes precedence over `tab_space`).
    tab_dupes: bool,
    dup_root: String,
    /// Files smaller than this many MB are not compared.
    dup_min_mb: u64,
    dup_scan: Option<Value>,
    dup_scanning: bool,
    dup_status: String,
    /// The copies chosen for the Recycle Bin.
    dup_checked: BTreeSet<String>,
    /// Copies already sent to the Recycle Bin (hidden until the next search).
    dup_removed: BTreeSet<String>,
}

impl Acts for StoragePage {
    fn acting(&mut self) -> &mut Acting {
        &mut self.acting
    }
    fn core(&self) -> Option<Arc<AppState>> {
        self.ctx.core.clone()
    }
    fn after(&mut self, _: &mut Window, cx: &mut Context<Self>) {
        match self.last {
            "clean" => {
                self.load_drives(cx);
                self.measure(cx);
            }
            "recycle" => {
                self.removed.extend(std::mem::take(&mut self.files));
                self.load_drives(cx);
            }
            "duplicates" => {
                self.dup_removed.extend(std::mem::take(&mut self.dup_checked));
                self.load_drives(cx);
            }
            _ => {}
        }
    }
}

impl Page for StoragePage {
    fn build(ctx: Ctx, _: &mut Window, _: &mut Context<Self>) -> Self {
        let dup_root = if ctx.core.is_some() {
            vigil_core::duplicates::default_folder()
        } else {
            data::demo("duplicates").s("root").to_string()
        };
        Self {
            ctx,
            drives: Vec::new(),
            tab_space: false,
            targets: Vec::new(),
            checked: BTreeSet::new(),
            focus_key: None,
            measuring: false,
            status: String::new(),
            root: String::new(),
            scan: None,
            path: Vec::new(),
            layout: None,
            scanning: false,
            scan_status: t("storage.chooseHint"),
            files: BTreeSet::new(),
            removed: BTreeSet::new(),
            acting: Acting::default(),
            last: "",
            tab_dupes: false,
            dup_root,
            dup_min_mb: 1,
            dup_scan: None,
            dup_scanning: false,
            dup_status: t("dupes.hint"),
            dup_checked: BTreeSet::new(),
            dup_removed: BTreeSet::new(),
        }
    }

    fn opened(&mut self, _: Option<Focus>, _: &mut Window, cx: &mut Context<Self>) {
        self.load_drives(cx);
        if self.targets.is_empty() {
            self.measure(cx);
        }
    }

    fn closed(&mut self, _: &mut Context<Self>) {
        self.acting.seen();
    }
}

impl StoragePage {
    fn load_drives(&mut self, cx: &mut Context<Self>) {
        let core = self.ctx.core.clone();
        common::read(
            cx,
            move || data::fetch(core.as_ref(), Src::Volumes),
            |this: &mut Self, result, _| {
                this.drives = result.ok().and_then(|v| v.as_array().cloned()).unwrap_or_default();
                if this.root.is_empty()
                    && let Some(first) = this.drives.first()
                {
                    this.root = first.s("mount").to_string();
                }
            },
        );
    }

    fn drive_cards(&self, cx: &mut Context<Self>, tk: &Tokens) -> Div {
        let mut row = div().flex().flex_wrap().gap_3();
        for (i, d) in self.drives.iter().take(6).enumerate() {
            let mount = d.s("mount").to_string();
            let total = d.n("total");
            let fraction = if total > 0.0 { d.n("used") / total } else { 0.0 };
            let weak = cx.entity().downgrade();
            let target = mount.clone();
            let tk2 = *tk;
            row = row.child(
                BaseButton::new(ElementId::NamedInteger("st-drive".into(), i as u64))
                    .role(Role::Button)
                    .accessibility_label(SharedString::from(tf("storage.analyzeDrive", &[("drive", &mount)])))
                    .w(px(280.))
                    .flex()
                    .flex_col()
                    .items_start()
                    .gap_1()
                    .p_3()
                    .bg(tk.surface)
                    .border_1()
                    .border_color(tk.rule)
                    .rounded(RADIUS_CARD)
                    .hover(move |s| s.bg(tk2.hover))
                    .on_click(move |_, _, cx| {
                        let _ = weak.update(cx, |this, cx| {
                            this.tab_space = true;
                            this.tab_dupes = false;
                            this.analyze(target.clone(), cx);
                        });
                    })
                    .child(
                        div()
                            .w_full()
                            .flex()
                            .gap_2()
                            .child(
                                div()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .child(mount.trim_end_matches('\\').to_string()),
                            )
                            .child(kit::muted(d.s("label").to_string(), tk))
                            .child(div().flex_1())
                            .child(kit::faint(tf("overview.free", &[("size", &size(d.n("free"), 1))]), tk)),
                    )
                    .child(kit::usage_bar(fraction, tk))
                    .child(kit::faint(
                        format!(
                            "{} · {}",
                            tf(
                                "storage.used",
                                &[("used", &size(d.n("used"), 1)), ("total", &size(total, 1))]
                            ),
                            d.s("fs")
                        ),
                        tk,
                    )),
            );
        }
        row
    }
}

impl Render for StoragePage {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let tk = *tokens(cx);
        let weak = cx.entity().downgrade();
        let weak2 = cx.entity().downgrade();
        let weak3 = cx.entity().downgrade();
        let body = if self.tab_dupes {
            self.dupes_tab(cx, &tk)
        } else if self.tab_space {
            self.space_tab(cx, window, &tk)
        } else {
            self.clean_tab(cx, window, &tk)
        };
        kit::page("storage")
            .child(ui::page_title(t("page.storage")))
            .child(self.drive_cards(cx, &tk))
            .child(
                kit::row()
                    .child(kit::chip(
                        "st-tab-clean",
                        t("storage.tabClean"),
                        None,
                        !self.tab_space && !self.tab_dupes,
                        false,
                        move |_, cx| {
                            let _ = weak.update(cx, |this, cx| {
                                this.tab_space = false;
                                this.tab_dupes = false;
                                cx.notify();
                            });
                        },
                        &tk,
                    ))
                    .child(kit::chip(
                        "st-tab-space",
                        t("storage.tabSpace"),
                        None,
                        self.tab_space && !self.tab_dupes,
                        false,
                        move |_, cx| {
                            let _ = weak2.update(cx, |this, cx| {
                                this.tab_space = true;
                                this.tab_dupes = false;
                                cx.notify();
                            });
                        },
                        &tk,
                    ))
                    .child(kit::chip(
                        "st-tab-dupes",
                        t("dupes.tab"),
                        None,
                        self.tab_dupes,
                        false,
                        move |_, cx| {
                            let _ = weak3.update(cx, |this, cx| {
                                this.tab_dupes = true;
                                cx.notify();
                            });
                        },
                        &tk,
                    )),
            )
            .children(self.acting.bar("st-result", &tk))
            .child(body)
    }
}
