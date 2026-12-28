//! Findings: every item of the report with filters by verdict, novelty and kind, a search, and the
//! selected finding's details: its actions (planned and checked by the core, confirmed natively),
//! ignore, copy, what is known about its file, roles, signals and commands, and the AI
//! investigation (consent, progress, result).

use std::collections::BTreeMap;
use std::sync::Arc;

use gpui_kit::component::input::InputState;
use gpui_kit::component::menu::{DropdownMenu as _, PopupMenuItem};
use gpui_kit::component::table::TableState;
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::{
    AnyElement, Context, ElementId, Entity, FocusHandle, InteractiveElement as _, IntoElement, ParentElement, Render,
    StatefulInteractiveElement as _, Styled, Subscription, Window, div, px,
};
use serde_json::{Value, json};
use vigil_core::state::AppState;

use crate::app::{Ctx, Focus, Report};
use crate::data::{self, Src};
use crate::i18n::{t, tf};
use crate::pages::Page;
use crate::pages::common::{self, Acting, Acts};
use crate::pages::labels::{KINDS, VERDICT_ORDER, kind_label, verdict_label, verdict_rank};
use crate::theme::tokens;
use crate::ui::grid::{self, Grid, GridCell, GridCol, GridRow};
use crate::ui::kit::{self, J as _};
use crate::ui::{self, FButton, Kind};

mod detail;
mod export;
mod groups;
mod investigation;
#[cfg(test)]
mod tests;

use detail::presence;
pub(crate) use groups::groups;
use investigation::Investigation;

pub struct FindingsPage {
    ctx: Ctx,
    table: Entity<TableState<Grid>>,
    search: Entity<InputState>,
    verdicts: BTreeMap<&'static str, bool>,
    kind: String,
    show_ignored: bool,
    only_new: bool,
    ids: Option<(Vec<String>, String)>,
    /// The finding to select once the report has it.
    first: Option<String>,
    /// The finding the details show, and its planned actions.
    current: Option<String>,
    plans: Vec<Value>,
    /// The report's items, copied once per report revision (not every frame).
    items: (u64, std::sync::Arc<Vec<Value>>),
    copied: bool,
    investigation: Investigation,
    acting: Acting,
    /// The Export menu's "replace names" choice.
    export_anonymize: bool,
    /// The last export: how it went and, when it was saved, the file.
    export_note: Option<(ui::Severity, String, Option<String>)>,
    focus: FocusHandle,
    /// The last group ignored at once: its name and findings, so it can be undone.
    ignored_group: Option<(String, Vec<String>)>,
    _subscriptions: Vec<Subscription>,
}

impl Acts for FindingsPage {
    fn acting(&mut self) -> &mut Acting {
        &mut self.acting
    }
    fn core(&self) -> Option<Arc<AppState>> {
        self.ctx.core.clone()
    }
    fn after(&mut self, _: &mut Window, cx: &mut Context<Self>) {
        let core = self.ctx.core.clone();
        self.ctx.report.update(cx, |_, cx| Report::reload(core, cx));
    }
}

/// The verdicts a fresh Findings page shows: everything but what the scan trusts.
fn default_verdicts() -> BTreeMap<&'static str, bool> {
    VERDICT_ORDER.iter().map(|v| (*v, *v != "trusted")).collect()
}

impl Page for FindingsPage {
    fn build(ctx: Ctx, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let cols = vec![
            GridCol::new("verdict", t("findings.verdict"), 150.),
            GridCol::new("score", t("findings.score"), 96.).numeric(),
            GridCol::new("name", t("findings.name"), 300.),
            GridCol::new("type", t("findings.type"), 110.),
            GridCol::new("presence", t("findings.presence"), 150.),
        ];
        let table = grid::new_state(t("findings.runScan"), cols, window, cx);
        let (search, searching) = grid::search(&table, t("findings.search"), window, cx);
        let subscriptions = vec![
            searching,
            cx.observe(&table, |this, _, cx| this.selection_changed(cx)),
            cx.observe(&ctx.report, |this, _, cx| {
                this.fill(cx);
                this.load_plans(cx);
            }),
        ];
        Self {
            ctx,
            table,
            search,
            verdicts: default_verdicts(),
            kind: String::new(),
            show_ignored: false,
            ignored_group: None,
            only_new: false,
            ids: None,
            first: None,
            current: None,
            plans: Vec::new(),
            items: (u64::MAX, std::sync::Arc::new(Vec::new())),
            copied: false,
            investigation: Investigation::default(),
            acting: Acting::default(),
            export_anonymize: false,
            export_note: None,
            focus: cx.focus_handle(),
            _subscriptions: subscriptions,
        }
    }

    fn opened(&mut self, focus: Option<Focus>, window: &mut Window, cx: &mut Context<Self>) {
        if focus.is_some() {
            // Something in particular: earlier filters must not hide it.
            self.verdicts = default_verdicts();
            self.kind.clear();
            self.only_new = false;
            self.ids = None;
            self.search.update(cx, |s, cx| s.set_value("", window, cx));
            self.table.update(cx, |table, _| table.delegate_mut().set_filter(""));
        }
        match focus {
            Some(Focus::Items(ids, caption)) => {
                self.first = ids.first().cloned();
                self.ids = Some((ids, caption));
            }
            Some(Focus::Item(id)) => self.first = Some(id),
            Some(Focus::Verdict(v)) => {
                for (key, on) in self.verdicts.iter_mut() {
                    *on = *key == v;
                }
            }
            _ => {}
        }
        window.focus(&self.focus, cx);
        self.fill(cx);
    }

    fn closed(&mut self, _: &mut Context<Self>) {
        self.acting.seen();
        self.export_note = None;
    }
}

impl FindingsPage {
    fn new_ids(&self, cx: &gpui_kit::App) -> Vec<String> {
        let report = self.ctx.report.read(cx);
        report
            .analysis
            .as_ref()
            .map(|a| a.at("changes").strs("new").into_iter().map(str::to_string).collect())
            .unwrap_or_default()
    }

    fn fill(&mut self, cx: &mut Context<Self>) {
        let report = self.ctx.report.read(cx);
        let Some(analysis) = report.analysis.clone() else {
            grid::fill(&self.table, Vec::new(), cx);
            return;
        };
        let ignored = report.ignored.clone();
        if let Some(verdict) = self
            .first
            .as_ref()
            .and_then(|id| analysis.a("items").iter().find(|i| i.s("id") == id))
            .map(|i| i.s("verdict"))
            && let Some(key) = VERDICT_ORDER.iter().find(|k| **k == verdict)
        {
            self.verdicts.insert(key, true);
        }
        let tk = *tokens(cx);
        let changes = analysis.at("changes");
        let new_ids = changes.strs("new");
        let changed: Vec<&str> = changes.a("changed").iter().map(|c| c.s("id")).collect();
        let mut items: Vec<&Value> = analysis
            .a("items")
            .iter()
            .filter(|i| {
                let id = i.s("id");
                if let Some((ids, _)) = &self.ids {
                    return ids.iter().any(|x| x == id);
                }
                let shown = if self.only_new {
                    new_ids.contains(&id)
                } else {
                    self.verdicts.get(i.s("verdict")).copied().unwrap_or(true)
                };
                shown
                    && (self.kind.is_empty() || i.s("kind") == self.kind)
                    && (self.show_ignored || !ignored.iter().any(|x| x == id))
            })
            .collect();
        items.sort_by(|a, b| crate::pages::labels::by_verdict(a, b));
        let rows = items
            .into_iter()
            .map(|i| {
                let id = i.s("id");
                let verdict = i.s("verdict");
                let mut label = verdict_label(verdict);
                // The AI review can set a verdict the local score alone wouldn't ("Remove" at 0):
                // the list says where the verdict came from.
                if i.s("verdict_source") == "ai" {
                    label = format!("{label} · {}", t("findings.byAi"));
                }
                if i.a("actions_taken").iter().any(|a| a.b("ok")) {
                    label = format!("{label} · {}", t("findings.handled"));
                }
                if ignored.iter().any(|x| x == id) {
                    label = format!("{label} · {}", t("findings.ignored"));
                }
                let mut name = i.s("title").to_string();
                if new_ids.contains(&id) {
                    name = format!("{name}  [{}]", t("findings.badgeNew"));
                } else if changed.contains(&id) {
                    name = format!("{name}  [{}]", t("findings.badgeChanged"));
                }
                let score = i.n("score");
                let score_color = if score >= 70.0 {
                    tk.verdict_remove
                } else if score >= 40.0 {
                    tk.verdict_disable
                } else if score >= 15.0 {
                    tk.verdict_review
                } else {
                    tk.verdict_no_signals
                };
                let roles: Vec<&str> = i.a("roles").iter().map(|r| r.s("label")).collect();
                let search = format!(
                    "{} {} {} {} {} {} {} {id}",
                    i.s("title"),
                    i.s("subtitle"),
                    i.s("path"),
                    i.s("what"),
                    i.s("reason"),
                    i.strs("commands").join(" "),
                    roles.join(" ")
                );
                let cells = vec![
                    GridCell::text(label)
                        .ranked(verdict_rank(verdict) as f64 * 1000.0 - score)
                        .color(tk.verdict(verdict))
                        .glyph('\u{E91F}', tk.verdict(verdict)),
                    GridCell::num(crate::format::num(score, 0), score).color(score_color),
                    GridCell::text(name),
                    GridCell::text(kind_label(i.s("kind"))),
                    GridCell::text(presence(i)),
                ];
                let mut row = GridRow::new(id.to_string(), cells, search);
                row.cells[0].strong = true;
                row
            })
            .collect();
        self.table.update(cx, |table, _| {
            table.delegate_mut().set_empty(t("findings.select"));
        });
        grid::fill(&self.table, rows, cx);
        if let Some(first) = self.first.take() {
            grid::select(&self.table, Some(first), cx);
            self.selection_changed(cx);
        }
    }

    fn selection_changed(&mut self, cx: &mut Context<Self>) {
        let selected = grid::selected(&self.table, cx);
        if selected != self.current {
            self.current = selected;
            self.plans.clear();
            self.copied = false;
            self.investigation = Investigation::default();
            self.acting = Acting::default();
            self.load_plans(cx);
        }
        cx.notify();
    }

    fn load_plans(&mut self, cx: &mut Context<Self>) {
        let Some(id) = self.current.clone() else { return };
        let core = self.ctx.core.clone();
        let asked = id.clone();
        common::read(
            cx,
            move || data::fetch(core.as_ref(), Src::Plans(asked)),
            move |this: &mut Self, plans, _| {
                if this.current.as_deref() == Some(id.as_str()) {
                    this.plans = plans.ok().and_then(|p| p.as_array().cloned()).unwrap_or_default();
                }
            },
        );
    }

    /// Asks for action `index` of the selected finding, naming the op and target the page shows:
    /// the core refuses it if the report changed meanwhile.
    fn act(&mut self, index: usize, window: &mut Window, cx: &mut Context<Self>) {
        let Some(id) = self.current.clone() else { return };
        let Some(spec) = self.plans.get(index) else { return };
        let (op, target) = (spec.s("op").to_string(), spec.s("target").to_string());
        common::send_json(
            self,
            json!({"kind": "finding", "itemId": id, "index": index, "op": op, "target": target}),
            window,
            cx,
        );
    }

    fn toggle_ignored(&mut self, cx: &mut Context<Self>) {
        let Some(id) = self.current.clone() else { return };
        let value = !self.ctx.report.read(cx).is_ignored(&id);
        common::ignore(&self.ctx, vec![id], value, cx, |this, result, _| {
            if let Err(error) = result {
                this.acting.outcome = Some(crate::actions::Outcome::Failed(error));
            }
        });
    }
}

impl Render for FindingsPage {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let tk = *tokens(cx);
        let report = self.ctx.report.read(cx);
        let has_report = report.analysis.is_some();
        // A report the tray copy saved where any program can change it: shown to read only.
        let view_only = report.analysis.as_ref().is_some_and(|a| a.b("viewOnly"));
        if self.items.0 != report.revision {
            let items = report
                .analysis
                .as_ref()
                .map(|a| a.a("items").to_vec())
                .unwrap_or_default();
            self.items = (report.revision, std::sync::Arc::new(items));
        }
        let all = std::sync::Arc::clone(&self.items.1);
        let ignored = report.ignored.clone();
        let counted: Vec<&Value> = all
            .iter()
            .filter(|i| self.show_ignored || !ignored.iter().any(|x| x == i.s("id")))
            .collect();
        let new_ids = self.new_ids(cx);
        let new_count = all.iter().filter(|i| new_ids.iter().any(|x| x == i.s("id"))).count();
        let shown = self.table.read(cx).delegate().row_count();

        let mut chips = kit::row();
        for v in VERDICT_ORDER {
            let n = counted.iter().filter(|i| i.s("verdict") == v).count();
            let on = self.verdicts.get(v).copied().unwrap_or(false) && self.ids.is_none() && !self.only_new;
            let weak = cx.entity().downgrade();
            chips = chips.child(kit::chip(
                ElementId::Name(format!("fi-chip-{v}").into()),
                verdict_label(v),
                Some(n),
                on,
                false,
                move |_, cx| {
                    let _ = weak.update(cx, |this, cx| {
                        this.ids = None;
                        this.only_new = false;
                        if let Some(state) = this.verdicts.get_mut(v) {
                            *state = !*state;
                        }
                        this.fill(cx);
                    });
                },
                &tk,
            ));
        }
        if !new_ids.is_empty() {
            let weak = cx.entity().downgrade();
            chips = chips.child(kit::chip(
                "fi-chip-new",
                t("findings.newSince"),
                Some(new_count),
                self.only_new && self.ids.is_none(),
                false,
                move |_, cx| {
                    let _ = weak.update(cx, |this, cx| {
                        this.ids = None;
                        this.only_new = !this.only_new;
                        this.fill(cx);
                    });
                },
                &tk,
            ));
        }
        chips = chips.child(div().flex_1());
        if let Some((_, caption)) = &self.ids {
            let weak = cx.entity().downgrade();
            chips = chips.child(kit::faint(caption.clone(), &tk)).child(kit::link(
                "fi-all",
                t("findings.showAll"),
                move |_, cx| {
                    let _ = weak.update(cx, |this, cx| {
                        this.ids = None;
                        this.fill(cx);
                    });
                },
                &tk,
            ));
        }
        let kind_name = if self.kind.is_empty() {
            t("findings.allTypes")
        } else {
            kind_label(&self.kind)
        };
        let weak = cx.entity().downgrade();
        let current_kind = self.kind.clone();
        chips = chips
            .child(
                FButton::new("fi-kind", Kind::Standard)
                    .label(kind_name)
                    .accessible_name(t("findings.type"))
                    .chevron()
                    .dropdown_menu(move |menu, _, _| {
                        let mut menu = menu;
                        for k in std::iter::once("").chain(KINDS) {
                            let weak = weak.clone();
                            let label = if k.is_empty() {
                                t("findings.allTypes")
                            } else {
                                kind_label(k)
                            };
                            menu = menu.item(PopupMenuItem::new(label).checked(current_kind == k).on_click(
                                move |_, _, cx| {
                                    let _ = weak.update(cx, |this, cx| {
                                        this.kind = k.to_string();
                                        this.fill(cx);
                                    });
                                },
                            ));
                        }
                        menu
                    }),
            )
            .child(ui::check_box(
                "fi-ignored",
                self.show_ignored,
                false,
                t("findings.showIgnored"),
                {
                    let weak = cx.entity().downgrade();
                    move |on, _, cx| {
                        let _ = weak.update(cx, |this, cx| {
                            this.show_ignored = on;
                            this.fill(cx);
                        });
                    }
                },
                &tk,
            ));

        let current = self
            .current
            .as_ref()
            .and_then(|id| all.iter().find(|i| i.s("id") == id).cloned());
        let side: AnyElement = match current {
            Some(item) => div()
                .id("fi-detail")
                .size_full()
                .overflow_y_scroll()
                .p_4()
                .child(self.detail(&item, cx))
                .child(self.investigation(cx))
                .into_any_element(),
            None => div()
                .p_4()
                .child(kit::muted(
                    t(if has_report {
                        "findings.select"
                    } else {
                        "findings.runScan"
                    }),
                    &tk,
                ))
                .into_any_element(),
        };
        let groups_panel = self.groups_panel(&all, &ignored, cx);
        let wide = f32::from(window.viewport_size().width) >= 1100.;
        let body = div()
            .flex_1()
            .min_h_0()
            .flex()
            .gap_3()
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .child(grid::sort_row(&self.table, cx))
                    .child(grid::frame(&tk).child(grid::table(&self.table, t("page.findings"))))
                    .child(kit::faint(
                        tf(
                            "findings.shown",
                            &[("shown", &shown.to_string()), ("total", &all.len().to_string())],
                        ),
                        &tk,
                    )),
            )
            .child(
                div()
                    .w(px(if wide { 460. } else { 380. }))
                    .flex_none()
                    .min_h_0()
                    .bg(tk.surface)
                    .border_1()
                    .border_color(tk.rule)
                    .rounded(crate::theme::RADIUS_CARD)
                    .child(side),
            );
        let root = div()
            .track_focus(&self.focus)
            .size_full()
            .flex()
            .flex_col()
            .gap_2()
            .px(px(20.))
            .pt(px(12.))
            .pb(px(12.));
        common::list_keys(root, |p: &FindingsPage| p.table.clone(), cx)
            .child(
                kit::row()
                    .child(ui::page_title(t("page.findings")))
                    .child(div().flex_1())
                    .child(self.export_menu(has_report, cx))
                    .child(div().w(px(320.)).child(ui::search_box(&self.search, &tk))),
            )
            .when_some(self.export_bar(cx), |this, bar| this.child(bar))
            .when(view_only, |this| {
                this.child(ui::info_bar(
                    "fi-view-only",
                    ui::Severity::Warning,
                    t("findings.viewOnly"),
                    None,
                    &tk,
                ))
            })
            .child(chips)
            .when_some(groups_panel, |this, panel| this.child(panel))
            .child(body)
    }
}
