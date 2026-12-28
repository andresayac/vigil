//! The table: columns, grouping, sorting, the filter and what each cell shows.

use crate::format::{age, now_ms, num, pct};
use crate::groups::{self, SECTIONS, Section};
use crate::i18n::{t, tf};
use crate::icons;
use crate::theme::{FONT_DISPLAY, RADIUS, tokens};
use crate::ui::grid;
use gpui_kit::component::menu::PopupMenu;
use gpui_kit::component::table::{Column, ColumnSort, TableDelegate, TableState};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::{
    App, ClickEvent, Context, Div, FontWeight, Image, InteractiveElement, IntoElement, ObjectFit, ParentElement,
    SharedString, Stateful, StatefulInteractiveElement, Styled, StyledImage, WeakEntity, Window, div, img, px,
};
use std::collections::{HashMap, HashSet};
use std::ops::Range;
use std::sync::Arc;
use vigil_sys::metrics::GpuUse;
use vigil_sys::process::{ProcessRow, ProcessStatus};

use super::ProcessesPage;

const MB: f64 = 1_048_576.0;

/// 100 MB/s reads as a busy disk.
const DISK_SCALE: f64 = 100.0 * MB;

pub(super) const ROW_HEIGHT: f32 = 28.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum View {
    Grouped,
    Tree,
    List,
}

/// Whole-computer use in percent, shown above the column labels.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct Totals {
    pub(super) cpu: f64,
    pub(super) memory: f64,
    pub(super) disk: f64,
    pub(super) gpu: f64,
    pub(super) vram: f64,
}

#[derive(Debug, Clone, Copy, Default)]
pub(super) struct Values {
    cpu: f64,
    mem: f64,
    io: f64,
    gpu: f64,
    vram: f64,
    suspended: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Twisty {
    None,
    Open,
    Closed,
}

#[derive(Debug, Clone)]
pub(super) enum Item {
    Section(String),
    Row {
        key: String,
        depth: usize,
        label: String,
        /// Index into the rows of the last sample.
        row: usize,
        /// Processes this line stands for (more than one for a group).
        members: Vec<usize>,
        twisty: Twisty,
        values: Values,
    },
}

impl Item {
    pub(super) fn key(&self) -> &str {
        match self {
            Item::Section(label) => label,
            Item::Row { key, .. } => key,
        }
    }
}

/// A column: its key, title, width and how its cells read.
pub(super) struct Col {
    pub(super) key: &'static str,
    pub(super) title: &'static str,
    width: f32,
    numeric: bool,
}

pub(super) const COLS: [Col; 11] = [
    Col {
        key: "name",
        title: "table.name",
        width: 300.0,
        numeric: false,
    },
    Col {
        key: "status",
        title: "table.status",
        width: 92.0,
        numeric: false,
    },
    Col {
        key: "pid",
        title: "table.pid",
        width: 68.0,
        numeric: true,
    },
    Col {
        key: "cpu",
        title: "table.cpu",
        width: 76.0,
        numeric: true,
    },
    Col {
        key: "mem",
        title: "table.memory",
        width: 100.0,
        numeric: true,
    },
    Col {
        key: "io",
        title: "table.disk",
        width: 88.0,
        numeric: true,
    },
    Col {
        key: "gpu",
        title: "table.gpu",
        width: 64.0,
        numeric: true,
    },
    Col {
        key: "vram",
        title: "table.vram",
        width: 96.0,
        numeric: true,
    },
    Col {
        key: "user",
        title: "table.user",
        width: 128.0,
        numeric: false,
    },
    Col {
        key: "started",
        title: "table.started",
        width: 76.0,
        numeric: true,
    },
    Col {
        key: "path",
        title: "table.path",
        width: 340.0,
        numeric: false,
    },
];

/// What a column holds, for the sort menu: the start time is a date (newest first).
pub(super) fn sort_kind(col: &Col) -> grid::SortKind {
    match (col.key, col.numeric) {
        ("started", _) => grid::SortKind::Date,
        (_, true) => grid::SortKind::Number,
        (_, false) => grid::SortKind::Text,
    }
}

/// The table's data: the last sample, the view, the sort and the selection (by process key, so
/// it follows the process when rows move).
pub struct ProcTable {
    pub(super) rows: Vec<ProcessRow>,
    pub(super) gpu: HashMap<u32, GpuUse>,
    pub(super) items: Vec<Item>,
    pub(super) view: View,
    pub(super) filter: String,
    pub(super) sort: Option<(usize, bool)>,
    group_open: HashMap<String, bool>,
    tree_closed: HashSet<String>,
    pub(super) selected: Option<String>,
    /// The pointer is over the rows: existing rows keep their order, values stay live.
    pub(super) hold: bool,
    pub(super) ranks: Option<HashMap<String, usize>>,
    pub(super) totals: Option<Totals>,
    pub(super) memory_total: f64,
    pub(super) vram_total: f64,
    /// Findings of the last scan whose file runs now: lower-case exe -> verdict.
    pub(super) marks: HashMap<String, String>,
    pub(super) now: i64,
    /// Program icons by lower-case path (`None`: the file has none).
    pub(super) icons: HashMap<String, Option<Arc<Image>>>,
    /// The page, for the rows' context menu.
    pub(super) page: Option<WeakEntity<ProcessesPage>>,
}

impl ProcTable {
    pub(super) fn new(marks: HashMap<String, String>) -> Self {
        Self {
            rows: Vec::new(),
            gpu: HashMap::new(),
            items: Vec::new(),
            view: View::Grouped,
            filter: String::new(),
            sort: None,
            group_open: HashMap::new(),
            tree_closed: HashSet::new(),
            selected: None,
            hold: false,
            ranks: None,
            totals: None,
            memory_total: 0.0,
            vram_total: 0.0,
            marks,
            now: now_ms(),
            icons: HashMap::new(),
            page: None,
        }
    }

    /// Moves the selection by `delta` lines (`isize::MIN` / `MAX`: first / last), skipping the
    /// section headings; the selection stays on the same process when rows move. Returns the
    /// line to scroll to.
    pub(super) fn step(&mut self, delta: isize) -> Option<usize> {
        let lines: Vec<usize> = (0..self.items.len())
            .filter(|&ix| matches!(self.items[ix], Item::Row { .. }))
            .collect();
        if lines.is_empty() {
            return None;
        }
        let current = self
            .selected
            .as_deref()
            .and_then(|key| lines.iter().position(|&ix| self.items[ix].key() == key));
        let next = match (current, delta) {
            (_, isize::MIN) => 0,
            (_, isize::MAX) => lines.len() - 1,
            (None, d) if d < 0 => lines.len() - 1,
            (None, _) => 0,
            (Some(at), d) => (at as isize + d).clamp(0, lines.len() as isize - 1) as usize,
        };
        let ix = lines[next];
        self.selected = Some(self.items[ix].key().to_string());
        Some(ix)
    }

    fn values(&self, members: &[usize]) -> Values {
        let mut v = Values {
            suspended: !members.is_empty(),
            ..Default::default()
        };
        for &m in members {
            let row = &self.rows[m];
            let gpu = self.gpu.get(&row.pid);
            v.cpu += f64::from(row.cpu);
            v.mem += row.private_bytes as f64;
            v.io += row.io_bps;
            v.gpu += gpu.map_or(0.0, |g| f64::from(g.utilization));
            v.vram += gpu.map_or(0.0, |g| g.dedicated as f64);
            v.suspended &= row.status == ProcessStatus::Suspended;
        }
        v.gpu = v.gpu.min(100.0);
        v
    }

    /// The value a column sorts by.
    fn sort_value(&self, item: &Item, col: usize) -> SortValue {
        let Item::Row { row, values, label, .. } = item else {
            return SortValue::Num(0.0);
        };
        let r = &self.rows[*row];
        match COLS[col].key {
            "name" => SortValue::Text(label.to_lowercase()),
            "status" => SortValue::Num(if values.suspended { 1.0 } else { 0.0 }),
            "pid" => SortValue::Num(f64::from(r.pid)),
            "cpu" => SortValue::Num(values.cpu),
            "mem" => SortValue::Num(values.mem),
            "io" => SortValue::Num(values.io),
            "gpu" => SortValue::Num(values.gpu),
            "vram" => SortValue::Num(values.vram),
            "user" => SortValue::Text(r.user.to_lowercase()),
            // A date: descending (its first order) puts the newest process first.
            "started" => SortValue::Num(r.created_ms as f64),
            _ => SortValue::Text(r.exe.to_lowercase()),
        }
    }

    fn compare(&self, a: &Item, b: &Item) -> std::cmp::Ordering {
        if self.hold
            && let Some(ranks) = &self.ranks
        {
            match (ranks.get(a.key()), ranks.get(b.key())) {
                (Some(x), Some(y)) => return x.cmp(y),
                (Some(_), None) => return std::cmp::Ordering::Less,
                (None, Some(_)) => return std::cmp::Ordering::Greater,
                (None, None) => {}
            }
        }
        let (col, descending) = self.sort.unwrap_or((0, false));
        let order = self
            .sort_value(a, col)
            .cmp_with(&self.sort_value(b, col))
            .then_with(|| self.pid_of(a).cmp(&self.pid_of(b)));
        if descending { order.reverse() } else { order }
    }

    pub(super) fn pid_of(&self, item: &Item) -> u32 {
        match item {
            Item::Row { row, .. } => self.rows[*row].pid,
            Item::Section(_) => 0,
        }
    }

    fn matches(&self, row: &ProcessRow, words: &[String]) -> bool {
        if words.is_empty() {
            return true;
        }
        let text = format!("{} {} {} {} {}", row.name, row.description, row.pid, row.user, row.exe).to_lowercase();
        words.iter().all(|w| text.contains(w.as_str()))
    }

    fn single(&self, index: usize, depth: usize, label: String, twisty: Twisty) -> Item {
        Item::Row {
            key: groups::key(&self.rows[index]),
            depth,
            label,
            row: index,
            members: vec![index],
            twisty,
            values: self.values(&[index]),
        }
    }

    /// Sorts by a column (or back to the original order), even while the pointer holds the rows.
    pub(super) fn set_sort(&mut self, sort: Option<(usize, bool)>) {
        self.sort = sort;
        self.ranks = None;
        let held = self.hold;
        self.hold = false;
        self.rebuild();
        self.hold = held;
    }

    /// Rebuilds the visible lines from the last sample, the view, the filter and the sort.
    pub(super) fn rebuild(&mut self) {
        let words: Vec<String> = self.filter.split_whitespace().map(str::to_lowercase).collect();
        let mut out: Vec<Item> = Vec::new();
        match self.view {
            View::List => {
                let mut items: Vec<Item> = (0..self.rows.len())
                    .filter(|&i| self.matches(&self.rows[i], &words))
                    .map(|i| self.single(i, 0, self.rows[i].name.clone(), Twisty::None))
                    .collect();
                items.sort_by(|a, b| self.compare(a, b));
                out = items;
            }
            View::Grouped => {
                let entries = groups::group(&self.rows);
                for section in SECTIONS {
                    let mut lines: Vec<(Item, Vec<Item>)> = Vec::new();
                    for entry in entries.iter().filter(|e| e.section == section) {
                        let shown: Vec<usize> = entry
                            .members
                            .iter()
                            .copied()
                            .filter(|&m| self.matches(&self.rows[m], &words))
                            .collect();
                        if shown.is_empty() {
                            continue;
                        }
                        let group = entry.members.len() > 1;
                        let open = group && self.group_open.get(&entry.key).copied().unwrap_or(!words.is_empty());
                        let label = if group {
                            tf(
                                "table.withCount",
                                &[("name", &entry.label), ("count", &num(entry.members.len() as f64, 0))],
                            )
                        } else {
                            entry.label.clone()
                        };
                        let item = Item::Row {
                            key: entry.key.clone(),
                            depth: 0,
                            label,
                            row: entry.main,
                            members: entry.members.clone(),
                            twisty: match (group, open) {
                                (false, _) => Twisty::None,
                                (true, true) => Twisty::Open,
                                (true, false) => Twisty::Closed,
                            },
                            values: self.values(&entry.members),
                        };
                        let mut members: Vec<Item> = if open {
                            shown
                                .iter()
                                .map(|&m| self.single(m, 1, groups::display_name(&self.rows[m]), Twisty::None))
                                .collect()
                        } else {
                            Vec::new()
                        };
                        members.sort_by(|a, b| self.compare(a, b));
                        lines.push((item, members));
                    }
                    if lines.is_empty() {
                        continue;
                    }
                    let name = t(match section {
                        Section::Apps => "proc.groupApps",
                        Section::Background => "proc.groupBackground",
                        Section::Windows => "proc.groupWindows",
                    });
                    out.push(Item::Section(tf(
                        "table.withCount",
                        &[("name", &name), ("count", &num(lines.len() as f64, 0))],
                    )));
                    lines.sort_by(|a, b| self.compare(&a.0, &b.0));
                    for (item, members) in lines {
                        out.push(item);
                        out.extend(members);
                    }
                }
            }
            View::Tree => {
                let by_pid: HashMap<u32, usize> = self.rows.iter().enumerate().map(|(i, r)| (r.pid, i)).collect();
                let mut kids: HashMap<usize, Vec<usize>> = HashMap::new();
                let mut roots: Vec<usize> = Vec::new();
                for (i, r) in self.rows.iter().enumerate() {
                    match by_pid.get(&r.ppid) {
                        Some(&p) if self.rows[p].pid != r.pid && self.rows[p].created_ms <= r.created_ms => {
                            kids.entry(p).or_default().push(i);
                        }
                        _ => roots.push(i),
                    }
                }
                let mut visible: HashMap<usize, bool> = HashMap::new();
                fn check(
                    table: &ProcTable,
                    i: usize,
                    depth: usize,
                    kids: &HashMap<usize, Vec<usize>>,
                    words: &[String],
                    visible: &mut HashMap<usize, bool>,
                ) -> bool {
                    if let Some(&known) = visible.get(&i) {
                        return known;
                    }
                    if depth > 64 {
                        return false;
                    }
                    let mut show = table.matches(&table.rows[i], words);
                    for &child in kids.get(&i).map(Vec::as_slice).unwrap_or(&[]) {
                        show = check(table, child, depth + 1, kids, words, visible) || show;
                    }
                    visible.insert(i, show);
                    show
                }
                for &r in &roots {
                    check(self, r, 0, &kids, &words, &mut visible);
                }
                // Depth-first, each level sorted, at most 64 levels deep.
                let mut ordered: Vec<Item> = Vec::new();
                fn walk(
                    table: &ProcTable,
                    list: &[usize],
                    depth: usize,
                    kids: &HashMap<usize, Vec<usize>>,
                    visible: &HashMap<usize, bool>,
                    words: &[String],
                    out: &mut Vec<Item>,
                ) {
                    if depth > 64 {
                        return;
                    }
                    let mut items: Vec<(Item, Vec<usize>, bool)> = list
                        .iter()
                        .copied()
                        .filter(|i| visible.get(i).copied().unwrap_or(false))
                        .map(|i| {
                            let shown: Vec<usize> = kids
                                .get(&i)
                                .map(Vec::as_slice)
                                .unwrap_or(&[])
                                .iter()
                                .copied()
                                .filter(|c| visible.get(c).copied().unwrap_or(false))
                                .collect();
                            let key = groups::key(&table.rows[i]);
                            let open = !table.tree_closed.contains(&key) || !words.is_empty();
                            let twisty = match (shown.is_empty(), open) {
                                (true, _) => Twisty::None,
                                (false, true) => Twisty::Open,
                                (false, false) => Twisty::Closed,
                            };
                            (table.single(i, depth, table.rows[i].name.clone(), twisty), shown, open)
                        })
                        .collect();
                    items.sort_by(|a, b| table.compare(&a.0, &b.0));
                    for (item, shown, open) in items {
                        out.push(item);
                        if !shown.is_empty() && open {
                            walk(table, &shown, depth + 1, kids, visible, words, out);
                        }
                    }
                }
                walk(self, &roots, 0, &kids, &visible, &words, &mut ordered);
                out = ordered;
            }
        }
        if !self.hold {
            self.ranks = Some(
                out.iter()
                    .enumerate()
                    .map(|(i, item)| (item.key().to_string(), i))
                    .collect(),
            );
        }
        self.items = out;
    }

    pub(super) fn selected_item(&self) -> Option<&Item> {
        let key = self.selected.as_deref()?;
        self.items.iter().find(|item| item.key() == key)
    }

    fn toggle(&mut self, key: &str, twisty: Twisty) {
        match self.view {
            View::Grouped => {
                self.group_open.insert(key.to_string(), twisty == Twisty::Closed);
            }
            View::Tree => {
                if twisty == Twisty::Open {
                    self.tree_closed.insert(key.to_string());
                } else {
                    self.tree_closed.remove(key);
                }
            }
            View::List => {}
        }
        self.ranks = None;
        self.rebuild();
    }

    fn heat(share: f64) -> usize {
        if share >= 0.4 {
            4
        } else if share >= 0.15 {
            3
        } else if share >= 0.05 {
            2
        } else if share >= 0.01 {
            1
        } else {
            0
        }
    }

    /// The share of the computer a column's value stands for (None: not a resource column).
    fn share(&self, col: usize, v: &Values) -> Option<f64> {
        Some(match COLS[col].key {
            "cpu" => v.cpu / 100.0,
            "mem" if self.memory_total > 0.0 => v.mem / self.memory_total,
            "mem" => 0.0,
            "io" => v.io / DISK_SCALE,
            "gpu" => v.gpu / 100.0,
            "vram" if self.vram_total > 0.0 => v.vram / self.vram_total,
            "vram" => 0.0,
            _ => return None,
        })
    }

    fn total(&self, col: usize) -> Option<f64> {
        let totals = self.totals?;
        Some(match COLS[col].key {
            "cpu" => totals.cpu,
            "mem" => totals.memory,
            "io" => totals.disk,
            "gpu" => totals.gpu,
            "vram" => totals.vram,
            _ => return None,
        })
    }

    fn cell_text(&self, item: &Item, col: usize) -> String {
        let Item::Row {
            row,
            values: v,
            members,
            ..
        } = item
        else {
            return String::new();
        };
        let r = &self.rows[*row];
        let zero = |unit: &str| format!("{} {}", num(0.0, 0), t(unit));
        match COLS[col].key {
            "status" if v.suspended => t("table.suspended"),
            "status" => String::new(),
            "pid" if members.len() > 1 => String::new(),
            "pid" => r.pid.to_string(),
            "cpu" if v.cpu >= 0.05 => pct(v.cpu, 1),
            "cpu" => pct(0.0, 0),
            "mem" => format!("{} {}", num(v.mem / MB, 1), t("unit.MB")),
            "io" if v.io / MB >= 0.05 => format!("{} {}", num(v.io / MB, 1), t("unit.MBps")),
            "io" => zero("unit.MBps"),
            "gpu" => pct(v.gpu, 0),
            "vram" if v.vram > 0.0 => format!("{} {}", num(v.vram / MB, 1), t("unit.MB")),
            "vram" => zero("unit.MB"),
            "user" => r.user.rsplit('\\').next().unwrap_or("").to_string(),
            "started" => age(r.created_ms, self.now),
            "path" => r.exe.clone(),
            _ => String::new(),
        }
    }
}

enum SortValue {
    Num(f64),
    Text(String),
}

impl SortValue {
    fn cmp_with(&self, other: &SortValue) -> std::cmp::Ordering {
        match (self, other) {
            (SortValue::Num(a), SortValue::Num(b)) => a.total_cmp(b),
            (SortValue::Text(a), SortValue::Text(b)) => a.cmp(b),
            (SortValue::Num(_), SortValue::Text(_)) => std::cmp::Ordering::Less,
            (SortValue::Text(_), SortValue::Num(_)) => std::cmp::Ordering::Greater,
        }
    }
}

impl TableDelegate for ProcTable {
    fn columns_count(&self, _cx: &App) -> usize {
        COLS.len()
    }

    fn rows_count(&self, _cx: &App) -> usize {
        self.items.len()
    }

    fn column(&self, col_ix: usize, _cx: &App) -> Column {
        let col = &COLS[col_ix];
        let column = Column::new(col.key, t(col.title))
            .width(px(col.width))
            .min_width(px(if col_ix == 0 { 200.0 } else { 48.0 }))
            .p_0()
            .movable(false)
            .sort(ColumnSort::Default);
        if col.numeric { column.text_right() } else { column }
    }

    fn perform_sort(
        &mut self,
        col_ix: usize,
        _: ColumnSort,
        _window: &mut Window,
        _cx: &mut Context<TableState<Self>>,
    ) {
        // Number columns show the largest first on the first click, as Task Manager does.
        let first = COLS.get(col_ix).is_some_and(|c| sort_kind(c).descending_first());
        self.set_sort(grid::next_sort(self.sort, col_ix, first));
    }

    /// Two lines over a resource column, as in Task Manager: the computer's total, then the name.
    fn render_th(
        &mut self,
        col_ix: usize,
        _window: &mut Window,
        cx: &mut Context<TableState<Self>>,
    ) -> impl IntoElement {
        let tk = *tokens(cx);
        let col = &COLS[col_ix];
        let sorted = self.sort.is_some_and(|(c, _)| c == col_ix);
        div()
            .w_full()
            .px_2()
            .flex()
            .flex_col()
            .justify_end()
            .when(col.numeric, |this| this.items_end())
            .when_some(self.total(col_ix), |this, total| {
                this.child(
                    div()
                        .text_size(px(15.))
                        .font_family(FONT_DISPLAY)
                        .text_color(tk.ink)
                        .child(pct(total, 0)),
                )
            })
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_1()
                    .text_size(px(12.))
                    .text_color(if sorted { tk.ink } else { tk.ink2 })
                    .when(sorted, |this| this.font_weight(gpui_kit::FontWeight::SEMIBOLD))
                    .children(
                        self.sort
                            .filter(|(c, _)| *c == col_ix)
                            .map(|(_, descending)| crate::ui::grid::sort_arrow(descending, tk.accent)),
                    )
                    .child(div().overflow_hidden().text_ellipsis().child(t(col.title))),
            )
    }

    fn render_tr(&mut self, row_ix: usize, _window: &mut Window, cx: &mut Context<TableState<Self>>) -> Stateful<Div> {
        let tk = *tokens(cx);
        let selected = self
            .items
            .get(row_ix)
            .is_some_and(|item| self.selected.as_deref() == Some(item.key()));
        let section = matches!(self.items.get(row_ix), Some(Item::Section(_)));
        div()
            .id(("proc-row", row_ix))
            .when(selected, |this| this.bg(tk.table_select))
            .when(section, |this| this.bg(tk.surface.opacity(0.)))
            .on_click(
                cx.listener(move |table: &mut TableState<ProcTable>, _: &ClickEvent, _, cx| {
                    let delegate = table.delegate_mut();
                    if let Some(Item::Row { key, .. }) = delegate.items.get(row_ix) {
                        delegate.selected = Some(key.clone());
                        cx.notify();
                    }
                }),
            )
    }

    fn render_td(
        &mut self,
        row_ix: usize,
        col_ix: usize,
        _window: &mut Window,
        cx: &mut Context<TableState<Self>>,
    ) -> impl IntoElement {
        let tk = *tokens(cx);
        let Some(item) = self.items.get(row_ix).cloned() else {
            return div().into_any_element();
        };
        match &item {
            Item::Section(label) => {
                if col_ix != 0 {
                    return div().into_any_element();
                }
                div()
                    .size_full()
                    .flex()
                    .items_center()
                    .px_2()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_size(px(13.))
                    .text_color(tk.ink)
                    .child(label.clone())
                    .into_any_element()
            }
            Item::Row {
                key,
                depth,
                label,
                row,
                twisty,
                values,
                ..
            } => {
                let numeric = COLS[col_ix].numeric;
                let cell = div()
                    .size_full()
                    .flex()
                    .items_center()
                    .px_2()
                    .text_size(px(13.))
                    .text_color(tk.ink)
                    .overflow_hidden()
                    .when(numeric, |this| this.justify_end().font_family(FONT_DISPLAY));
                if col_ix == 0 {
                    let mark = self
                        .marks
                        .get(&self.rows[*row].exe.to_lowercase())
                        .map(|verdict| tk.verdict(verdict));
                    let key = key.clone();
                    let twisty = *twisty;
                    let chevron = match twisty {
                        Twisty::Open => Some(icons::CHEVRON_DOWN),
                        Twisty::Closed => Some(icons::CHEVRON_RIGHT),
                        Twisty::None => None,
                    };
                    return cell
                        .gap_1()
                        .pl(px(8.0 + 18.0 * *depth as f32))
                        .child(
                            div()
                                .id(("twisty", row_ix))
                                .w(px(16.))
                                .h(px(16.))
                                .flex()
                                .items_center()
                                .justify_center()
                                .rounded(RADIUS)
                                .when_some(chevron, |this, glyph| {
                                    this.hover(|s| s.bg(tk.hover))
                                        .child(icons::icon(glyph, 10.0, tk.ink2))
                                        .on_click(cx.listener(
                                            move |table: &mut TableState<ProcTable>, _: &ClickEvent, _, cx| {
                                                cx.stop_propagation();
                                                table.delegate_mut().toggle(&key, twisty);
                                                table.refresh(cx);
                                                cx.notify();
                                            },
                                        ))
                                }),
                        )
                        .child(
                            match self.icons.get(&self.rows[*row].exe.to_lowercase()).cloned().flatten() {
                                Some(image) => img(image)
                                    .w(px(16.))
                                    .h(px(16.))
                                    .flex_none()
                                    .object_fit(ObjectFit::Contain)
                                    .into_any_element(),
                                None => icons::icon(icons::APP, 14.0, tk.ink3).into_any_element(),
                            },
                        )
                        .when_some(mark, |this, color| {
                            this.child(div().w(px(8.)).h(px(8.)).rounded(px(4.)).bg(color))
                        })
                        .child(
                            div()
                                .overflow_hidden()
                                .text_ellipsis()
                                .child(crate::ui::kit::plain(label.clone())),
                        )
                        .into_any_element();
                }
                let text = self.cell_text(&item, col_ix);
                let heat = self.share(col_ix, values).map(Self::heat);
                cell.when_some(heat, |this, level| {
                    this.bg(tk.heat[level]).border_l_1().border_color(tk.heat_rule)
                })
                .when(COLS[col_ix].key == "path", |this| this.text_color(tk.ink2))
                .child(
                    div()
                        .overflow_hidden()
                        .text_ellipsis()
                        .child(crate::ui::kit::plain(text)),
                )
                .into_any_element()
            }
        }
    }

    /// Right-click: the row becomes the selection and gets Task Manager's menu.
    fn context_menu(
        &mut self,
        row_ix: usize,
        menu: PopupMenu,
        _window: &mut Window,
        cx: &mut Context<TableState<Self>>,
    ) -> PopupMenu {
        let Some(Item::Row { key, row, .. }) = self.items.get(row_ix) else {
            return menu;
        };
        self.selected = Some(key.clone());
        let row = self.rows[*row].clone();
        let Some(page) = self.page.clone() else {
            return menu;
        };
        let (elevated, busy) = page
            .upgrade()
            .map(|p| {
                let p = p.read(cx);
                (p.ctx.elevated, p.acting.busy)
            })
            .unwrap_or((false, true));
        let mut menu = menu;
        for item in ProcessesPage::menu_items(page, "context", Some(&row), elevated, busy) {
            menu = menu.item(item);
        }
        menu
    }

    fn cell_label(&self, row_ix: usize, col_ix: usize, _cx: &App) -> Option<SharedString> {
        let item = self.items.get(row_ix)?;
        Some(match item {
            Item::Section(label) if col_ix == 0 => label.clone().into(),
            Item::Section(_) => return None,
            Item::Row { label, .. } if col_ix == 0 => crate::ui::kit::plain(label.clone()),
            Item::Row { .. } => crate::ui::kit::plain(self.cell_text(item, col_ix)),
        })
    }

    fn visible_rows_changed(
        &mut self,
        _range: Range<usize>,
        _window: &mut Window,
        _cx: &mut Context<TableState<Self>>,
    ) {
    }
}
