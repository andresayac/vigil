//! Live samples: the rows, the marks of the findings and the programs' icons.

use crate::format::now_ms;
use crate::groups;
use crate::pages::common;
use gpui_kit::{Context, Image, ImageFormat};
use std::collections::HashMap;
use std::sync::Arc;
use vigil_sys::metrics::GpuUse;

use super::ProcessesPage;
use super::table::{Totals, View};

/// Findings of the last scan to mark in the list: lower-case exe path -> verdict.
fn finding_marks(analysis: Option<&serde_json::Value>) -> HashMap<String, String> {
    let items = analysis
        .and_then(|a| a.get("items"))
        .and_then(serde_json::Value::as_array);
    items
        .into_iter()
        .flatten()
        .filter_map(|item| {
            let text = |key: &str| item.get(key).and_then(serde_json::Value::as_str).unwrap_or("");
            let verdict = text("verdict");
            let path = text("path");
            (!path.is_empty() && matches!(verdict, "remove" | "disable" | "review"))
                .then(|| (path.to_lowercase(), verdict.to_string()))
        })
        .collect()
}

impl ProcessesPage {
    /// Marks in the list the programs the loaded report has findings about.
    pub(super) fn mark_findings(&mut self, cx: &mut Context<Self>) {
        let marks = finding_marks(self.ctx.report.read(cx).analysis.as_deref());
        self.table.update(cx, |table, cx| {
            table.delegate_mut().marks = marks;
            cx.notify();
        });
    }

    pub(super) fn on_sample(&mut self, cx: &mut Context<Self>) {
        let live = self.ctx.live.read(cx);
        if !self.open || live.generation == self.seen {
            return;
        }
        self.seen = live.generation;
        let rows = live.processes.clone();
        let (totals, memory_total, vram_total, gpu) = match &live.snapshot {
            Some(snap) => {
                let vram_total: f64 = snap.gpus.iter().map(|g| g.dedicated_total as f64).sum();
                let vram_used: f64 = snap.gpus.iter().map(|g| g.dedicated_used as f64).sum();
                let totals = Totals {
                    cpu: f64::from(snap.cpu),
                    memory: if snap.memory.total > 0 {
                        snap.memory.used as f64 / snap.memory.total as f64 * 100.0
                    } else {
                        0.0
                    },
                    disk: snap.disks.iter().map(|d| f64::from(d.active)).fold(0.0, f64::max),
                    gpu: snap.gpus.iter().map(|g| f64::from(g.utilization)).fold(0.0, f64::max),
                    vram: if vram_total > 0.0 {
                        vram_used / vram_total * 100.0
                    } else {
                        0.0
                    },
                };
                let gpu: HashMap<u32, GpuUse> = snap.gpu_by_pid.iter().map(|g| (g.pid, g.clone())).collect();
                (Some(totals), snap.memory.total as f64, vram_total, gpu)
            }
            None => (None, 0.0, 0.0, HashMap::new()),
        };
        let new_paths: Vec<String> = rows
            .iter()
            .filter(|r| !r.exe.is_empty())
            .map(|r| r.exe.clone())
            .filter(|p| !self.icons_asked.contains(&p.to_lowercase()))
            .collect();
        let pending = self.pending_pid;
        let mut found = false;
        self.table.update(cx, |table, cx| {
            let delegate = table.delegate_mut();
            if let Some(row) = pending.and_then(|pid| rows.iter().find(|r| r.pid == pid)) {
                // A single process, even when it belongs to a group: show it in the list view.
                delegate.selected = Some(groups::key(row));
                delegate.view = View::List;
                found = true;
            }
            delegate.rows = rows;
            delegate.gpu = gpu;
            delegate.totals = totals;
            delegate.memory_total = memory_total;
            delegate.vram_total = vram_total;
            delegate.now = now_ms();
            delegate.rebuild();
            let reveal = found
                .then(|| {
                    let key = delegate.selected.as_deref()?;
                    delegate.items.iter().position(|item| item.key() == key)
                })
                .flatten();
            table.refresh(cx);
            if let Some(index) = reveal {
                table.scroll_to_row(index, cx);
            }
            cx.notify();
        });
        if found {
            self.pending_pid = None;
        }
        self.read_icons(new_paths, cx);
        cx.notify();
    }

    /// Reads the icons of programs not seen yet, in the background (each is read once).
    fn read_icons(&mut self, mut paths: Vec<String>, cx: &mut Context<Self>) {
        paths.sort_by_key(|p| p.to_lowercase());
        paths.dedup_by_key(|p| p.to_lowercase());
        if paths.is_empty() {
            return;
        }
        for path in &paths {
            self.icons_asked.insert(path.to_lowercase());
        }
        let demo = self.ctx.demo();
        common::read(
            cx,
            move || {
                paths
                    .into_iter()
                    .take(512)
                    .map(|path| {
                        let image = if demo {
                            None
                        } else {
                            vigil_sys::apps::icon_data_url(&path)
                                .and_then(|url| crate::format::data_url_bytes(&url))
                                .map(|bytes| Arc::new(Image::from_bytes(ImageFormat::Png, bytes)))
                        };
                        (path.to_lowercase(), image)
                    })
                    .collect::<Vec<_>>()
            },
            |page, found, cx| {
                page.table.update(cx, |table, cx| {
                    table.delegate_mut().icons.extend(found);
                    cx.notify();
                });
            },
        );
    }
}
