use crate::ui::grid;
use std::collections::HashMap;
use vigil_sys::process::ProcessRow;

use super::table::*;

fn table_with(rows: Vec<ProcessRow>, view: View) -> ProcTable {
    let mut table = ProcTable::new(HashMap::new());
    table.rows = rows;
    table.view = view;
    table.rebuild();
    table
}

fn row(pid: u32, ppid: u32, name: &str, exe: &str, window: bool, cpu: f32) -> ProcessRow {
    let mut r = crate::demo::processes(0, 0)[0].clone();
    r.pid = pid;
    r.ppid = ppid;
    r.name = name.into();
    r.exe = exe.into();
    r.window = window;
    r.cpu = cpu;
    r.created_ms = i64::from(pid);
    r.description = String::new();
    r
}

#[test]
fn grouped_view_has_sections_and_groups() {
    let rows = crate::demo::processes(0, 10_000_000);
    let table = table_with(rows, View::Grouped);
    let sections: Vec<&Item> = table.items.iter().filter(|i| matches!(i, Item::Section(_))).collect();
    assert_eq!(sections.len(), 3);
    assert!(matches!(table.items.first(), Some(Item::Section(_))));
}

#[test]
fn sorting_by_cpu_puts_the_busiest_first() {
    let rows = vec![
        row(10, 0, "a.exe", r"C:\Program Files\Contoso\a.exe", false, 1.0),
        row(11, 0, "b.exe", r"C:\Program Files\Contoso\b.exe", false, 9.0),
        row(12, 0, "c.exe", r"C:\Program Files\Contoso\c.exe", false, 4.0),
    ];
    let mut table = table_with(rows, View::List);
    table.sort = Some((3, true));
    table.rebuild();
    let pids: Vec<u32> = table.items.iter().map(|i| table.pid_of(i)).collect();
    assert_eq!(pids, [11, 12, 10]);
}

#[test]
fn sorting_by_start_time_puts_the_newest_first() {
    let rows = vec![
        row(10, 0, "a.exe", r"C:\Program Files\Contoso\a.exe", false, 0.0),
        row(12, 0, "c.exe", r"C:\Program Files\Contoso\c.exe", false, 0.0),
        row(11, 0, "b.exe", r"C:\Program Files\Contoso\b.exe", false, 0.0),
    ];
    let mut table = table_with(rows, View::List);
    let started = COLS
        .iter()
        .position(|c| c.key == "started")
        .expect("the Started column");
    assert!(sort_kind(&COLS[started]).descending_first());
    table.set_sort(grid::next_sort(None, started, true));
    let pids: Vec<u32> = table.items.iter().map(|i| table.pid_of(i)).collect();
    assert_eq!(
        pids,
        [12, 11, 10],
        "row() starts each process at its pid, so a higher pid is newer"
    );
}

#[test]
fn the_order_holds_while_pointed_at() {
    let rows = vec![
        row(10, 0, "a.exe", r"C:\Program Files\Contoso\a.exe", false, 1.0),
        row(11, 0, "b.exe", r"C:\Program Files\Contoso\b.exe", false, 9.0),
    ];
    let mut table = table_with(rows, View::List);
    table.sort = Some((3, true));
    table.rebuild();
    table.hold = true;
    table.rows[0].cpu = 50.0;
    table.rebuild();
    let pids: Vec<u32> = table.items.iter().map(|i| table.pid_of(i)).collect();
    assert_eq!(pids, [11, 10], "rows keep their place while the pointer is over them");
    table.hold = false;
    table.rebuild();
    let pids: Vec<u32> = table.items.iter().map(|i| table.pid_of(i)).collect();
    assert_eq!(pids, [10, 11]);
}

#[test]
fn the_filter_matches_every_word() {
    let rows = crate::demo::processes(0, 10_000_000);
    let mut table = table_with(rows, View::List);
    table.filter = "contoso mail".into();
    table.rebuild();
    assert!(!table.items.is_empty());
    assert!(
        table
            .items
            .iter()
            .all(|i| matches!(i, Item::Row { label, .. } if label == "ContosoMail.exe"))
    );
}

#[test]
fn the_tree_nests_children_under_parents() {
    let rows = vec![
        row(10, 0, "parent.exe", r"C:\Program Files\Contoso\parent.exe", false, 0.0),
        row(11, 10, "child.exe", r"C:\Program Files\Contoso\child.exe", false, 0.0),
    ];
    let table = table_with(rows, View::Tree);
    let depths: Vec<usize> = table
        .items
        .iter()
        .filter_map(|i| match i {
            Item::Row { depth, .. } => Some(*depth),
            Item::Section(_) => None,
        })
        .collect();
    assert_eq!(depths, [0, 1]);
}
