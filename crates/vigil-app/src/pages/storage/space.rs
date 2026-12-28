//! Where the space goes: the analysis of a drive or a folder.

use crate::data;
use crate::format::{num, pct, size};
use crate::i18n::{t, tf, tn};
use crate::pages::common::{self, when};
use crate::theme::Tokens;
use crate::ui::kit::{self, J as _};
use crate::ui::{self, FButton, Kind};
use futures::StreamExt as _;
use futures::channel::mpsc;
use gpui_kit::component::menu::{DropdownMenu as _, PopupMenuItem};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::{
    AppContext as _, Context, Div, ElementId, InteractiveElement as _, ParentElement, StatefulInteractiveElement as _,
    Styled, Window, div, px,
};
use serde_json::{Value, json};
use std::sync::Arc;

use super::StoragePage;
use super::treemap::{Layout, treemap};

impl StoragePage {
    pub(super) fn analyze(&mut self, target: String, cx: &mut Context<Self>) {
        if self.scanning || target.is_empty() {
            return;
        }
        self.scanning = true;
        self.root = target.clone();
        self.scan_status = tf("storage.reading", &[("target", &target)]);
        let (tx, mut rx) = mpsc::unbounded::<String>();
        let core = self.ctx.core.clone();
        let task = cx.background_spawn(async move {
            match core {
                Some(st) => vigil_core::api::space_scan(&st, &target, &|line| {
                    let _ = tx.unbounded_send(line.to_string());
                })
                .and_then(|scan| serde_json::to_value(scan).map_err(|e| e.to_string())),
                None => Ok(data::demo("space")),
            }
        });
        cx.spawn(async move |this, cx| {
            let follow = this.clone();
            let mut cx2 = cx.clone();
            let progress = async move {
                while let Some(line) = rx.next().await {
                    let _ = follow.update(&mut cx2, |page, cx| {
                        page.scan_status = line;
                        cx.notify();
                    });
                }
            };
            let (result, ()) = futures::join!(task, progress);
            let _ = this.update(cx, |page, cx| {
                page.scanning = false;
                match result {
                    Ok(scan) => {
                        let root = scan.at("root");
                        let mut parts = vec![tf(
                            "storage.scanSummary",
                            &[
                                ("files", &num(scan.n("files"), 0)),
                                ("folders", &num(scan.n("folders"), 0)),
                                ("size", &size(root.n("size"), 1)),
                                ("seconds", &num(scan.n("seconds"), 1)),
                            ],
                        )];
                        if scan.b("cancelled") {
                            parts.push(t("storage.stoppedEarly"));
                        }
                        if scan.n("errors") > 0.0 {
                            parts.push(tn("storage.unreadable", scan.n("errors") as u64, &[]));
                        }
                        if scan.n("mergedBelow") > 0.0 {
                            parts.push(tf("storage.grouped", &[("size", &size(scan.n("mergedBelow"), 0))]));
                        }
                        page.scan_status = parts.join(" · ");
                        page.path = vec![Arc::new(root.clone())];
                        page.files.clear();
                        page.removed.clear();
                        page.scan = Some(scan);
                    }
                    Err(e) => page.scan_status = tf("storage.analyzeFailed", &[("error", &e)]),
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn choose_folder(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let picked = cx.prompt_for_paths(gpui_kit::PathPromptOptions {
            files: false,
            directories: true,
            multiple: false,
            prompt: Some(t("storage.chooseFolder").into()),
        });
        cx.spawn_in(window, async move |this, cx| {
            let Ok(Ok(Some(paths))) = picked.await else { return };
            let Some(path) = paths.into_iter().next() else { return };
            let _ = this.update(cx, |this, cx| this.analyze(path.display().to_string(), cx));
        })
        .detach();
    }

    pub(super) fn space_tab(&mut self, cx: &mut Context<Self>, window: &Window, tk: &Tokens) -> Div {
        let drives: Vec<(String, String)> = self
            .drives
            .iter()
            .filter(|d| !d.b("network"))
            .map(|d| {
                (
                    d.s("mount").to_string(),
                    format!("{} {}", d.s("mount").trim_end_matches('\\'), d.s("label")),
                )
            })
            .collect();
        let mut options = drives.clone();
        if !self.root.is_empty() && !drives.iter().any(|(m, _)| *m == self.root) {
            options.push((self.root.clone(), self.root.clone()));
        }
        let label = options
            .iter()
            .find(|(m, _)| *m == self.root)
            .map(|(_, l)| l.clone())
            .unwrap_or_default();
        let weak = cx.entity().downgrade();
        let root = self.root.clone();
        let controls = kit::row()
            .child(
                FButton::new("st-root", Kind::Standard)
                    .label(label)
                    .accessible_name(t("storage.driveOrFolder"))
                    .chevron()
                    .min_w(px(200.))
                    .dropdown_menu(move |menu, _, _| {
                        let mut menu = menu;
                        for (mount, label) in options.clone() {
                            let weak = weak.clone();
                            let on = mount == root;
                            menu = menu.item(PopupMenuItem::new(label).checked(on).on_click(move |_, _, cx| {
                                let _ = weak.update(cx, |this, cx| {
                                    this.root = mount.clone();
                                    cx.notify();
                                });
                            }));
                        }
                        menu
                    }),
            )
            .child(
                ui::button("st-choose", t("storage.chooseFolder"))
                    .disabled(self.scanning)
                    .on_click(cx.listener(|this, _, window, cx| this.choose_folder(window, cx))),
            )
            .child(
                ui::accent_button("st-analyze", t("storage.analyze"))
                    .disabled(self.scanning)
                    .on_click(cx.listener(|this, _, _, cx| {
                        let root = this.root.clone();
                        this.analyze(root, cx)
                    })),
            )
            .child(
                ui::button("st-stop", t("storage.stop"))
                    .disabled(!self.scanning)
                    .on_click(cx.listener(|this, _, _, _| {
                        if let Some(core) = &this.ctx.core {
                            vigil_core::api::space_cancel(core);
                        }
                    })),
            )
            .child(
                kit::faint(self.scan_status.clone(), tk)
                    .flex_1()
                    .min_w_0()
                    .overflow_hidden()
                    .text_ellipsis()
                    .whitespace_nowrap(),
            );
        let mut tab = div().flex().flex_col().gap_3().child(controls);
        let Some(node) = self.path.last().cloned() else {
            return tab;
        };
        let layout = self.layout_of(&node);
        let crumb = node.s("path").to_string();
        tab = tab.child(
            kit::row()
                .child(
                    ui::button("st-up", t("storage.up"))
                        .disabled(self.path.len() < 2)
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.path.pop();
                            cx.notify();
                        })),
                )
                .child(kit::muted(crumb, tk)),
        );
        let weak = cx.entity().downgrade();
        let map = treemap(
            &node,
            &layout,
            Arc::new(move |index: usize, _, cx| {
                let _ = weak.update(cx, |this, cx| this.open_child(index, cx));
            }),
            tk,
        );
        let total = node.n("size").max(1.0);
        let children: Vec<(usize, &Value)> = layout
            .order
            .iter()
            .filter_map(|&index| node.a("children").get(index).map(|child| (index, child)))
            .collect();
        let mut table = div()
            .id("st-children")
            .max_h(px(360.))
            .overflow_y_scroll()
            .flex()
            .flex_col()
            .text_size(px(13.))
            .child(
                div()
                    .flex()
                    .px_2()
                    .text_size(px(12.))
                    .text_color(tk.ink3)
                    .child(div().flex_1().child(t("storage.name")))
                    .child(div().w(px(90.)).child(t("storage.size")))
                    .child(div().w(px(64.)).child(t("storage.share")))
                    .child(div().w(px(80.)).child(t("storage.files"))),
            );
        for (i, &(index, child)) in children.iter().enumerate() {
            let dir = child.b("isDir");
            let drill = dir && !child.a("children").is_empty();
            let weak = cx.entity().downgrade();
            let tip = vigil_core::display::shown(child.s("path"));
            table = table.child(
                div()
                    .id(ElementId::NamedInteger("st-child".into(), i as u64))
                    .flex()
                    .px_2()
                    .h(px(26.))
                    .items_center()
                    .when(i % 2 == 1, |this| this.bg(tk.surface2))
                    .tooltip(move |window, cx| {
                        gpui_kit::component::tooltip::Tooltip::new(tip.clone()).build(window, cx)
                    })
                    .when(drill, |this| {
                        this.on_click(move |event, _, cx| {
                            if event.click_count() >= 2 {
                                let _ = weak.update(cx, |this, cx| this.open_child(index, cx));
                            }
                        })
                    })
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .overflow_hidden()
                            .text_ellipsis()
                            .whitespace_nowrap()
                            .child(vigil_core::display::shown_line(&format!(
                                "{}{}",
                                child.s("name"),
                                if dir { "\\" } else { "" }
                            ))),
                    )
                    .child(div().w(px(90.)).child(size(child.n("size"), 1)))
                    .child(div().w(px(64.)).child(pct(child.n("size") / total * 100.0, 1)))
                    .child(
                        div()
                            .w(px(80.))
                            .child(if dir { num(child.n("files"), 0) } else { String::new() }),
                    ),
            );
        }
        if node.n("other") > 0.0 {
            table = table.child(
                div()
                    .flex()
                    .px_2()
                    .h(px(26.))
                    .items_center()
                    .child(div().flex_1().child(t("treemap.other")))
                    .child(div().w(px(90.)).child(size(node.n("other"), 1)))
                    .child(div().w(px(64.)).child(pct(node.n("other") / total * 100.0, 1)))
                    .child(div().w(px(80.))),
            );
        }
        tab = tab.child(kit::columns(0.6, map, kit::panel(tk).p_2().child(table), window));

        // The largest files.
        let files: Vec<Value> = self
            .scan
            .as_ref()
            .map(|s| {
                s.a("largestFiles")
                    .iter()
                    .filter(|f| !self.removed.contains(f.s("path")))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        let one = (self.files.len() == 1)
            .then(|| self.files.iter().next().cloned())
            .flatten();
        let chosen: Vec<String> = self.files.iter().cloned().collect();
        let mut panel = kit::panel(tk).child(
            kit::row()
                .child(kit::h3(t("storage.largest")))
                .child(div().flex_1())
                .child(
                    ui::button("st-location", t("proc.location"))
                        .disabled(one.is_none() || self.acting.busy)
                        .on_click(cx.listener(move |this, _, window, cx| {
                            if let Some(path) = &one {
                                if this.acting.busy {
                                    return;
                                }
                                this.last = "";
                                common::send_json(
                                    this,
                                    json!({"kind": "shell", "op": "location", "path": path}),
                                    window,
                                    cx,
                                );
                            }
                        })),
                )
                .child(
                    ui::button("st-recycle", t("storage.recycle"))
                        .danger(true)
                        .disabled(chosen.is_empty() || self.acting.busy)
                        .on_click(cx.listener(move |this, _, window, cx| {
                            if this.acting.busy {
                                return;
                            }
                            this.last = "recycle";
                            common::send_json(this, json!({"kind": "recycle", "paths": chosen}), window, cx);
                        })),
                ),
        );
        let mut list = div()
            .id("st-files")
            .max_h(px(320.))
            .overflow_y_scroll()
            .flex()
            .flex_col();
        for (i, f) in files.iter().enumerate() {
            let path = f.s("path").to_string();
            // Names come from the disk: invisible and direction-changing characters are shown.
            let (folder, name) = path
                .rsplit_once('\\')
                .map(|(a, b)| (vigil_core::display::shown_line(a), vigil_core::display::shown_line(b)))
                .unwrap_or_default();
            let weak = cx.entity().downgrade();
            let key = path.clone();
            list = list.child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .h(px(28.))
                    .text_size(px(13.))
                    .child(ui::check_box(
                        ElementId::NamedInteger("st-file".into(), i as u64),
                        self.files.contains(&path),
                        false,
                        size(f.n("size"), 1),
                        move |on, _, cx| {
                            let _ = weak.update(cx, |this, cx| {
                                if on {
                                    this.files.insert(key.clone());
                                } else {
                                    this.files.remove(&key);
                                }
                                cx.notify();
                            });
                        },
                        tk,
                    ))
                    .child(
                        div()
                            .w(px(200.))
                            .flex_none()
                            .overflow_hidden()
                            .text_ellipsis()
                            .whitespace_nowrap()
                            .child(name),
                    )
                    .child(
                        kit::faint(folder, tk)
                            .flex_1()
                            .min_w_0()
                            .overflow_hidden()
                            .text_ellipsis()
                            .whitespace_nowrap(),
                    )
                    .child(
                        kit::faint(
                            if f.i("modifiedMs") > 0 {
                                when(&kit::local_iso(f.i("modifiedMs")))
                            } else {
                                String::new()
                            },
                            tk,
                        )
                        .w(px(130.)),
                    ),
            );
        }
        panel = panel.child(list);
        tab.child(panel)
    }

    /// Opens child `index` of the open folder (a folder with something inside). Only now is that
    /// subtree copied, once.
    fn open_child(&mut self, index: usize, cx: &mut Context<Self>) {
        let Some(node) = self.path.last() else { return };
        let Some(child) = node.a("children").get(index) else {
            return;
        };
        if child.b("isDir") && !child.a("children").is_empty() {
            let child = Arc::new(child.clone());
            self.path.push(child);
            cx.notify();
        }
    }

    /// The layout of `node`, computed once per opened folder.
    fn layout_of(&mut self, node: &Arc<Value>) -> Arc<Layout> {
        let key = Arc::as_ptr(node) as usize;
        match &self.layout {
            Some((cached, layout)) if *cached == key => Arc::clone(layout),
            _ => {
                let layout = Arc::new(Layout::of(node));
                self.layout = Some((key, Arc::clone(&layout)));
                layout
            }
        }
    }
}
