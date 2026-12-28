//! Incidents, the programs that fail most, and what to look at.

use std::collections::{BTreeMap, HashMap};

use super::codes::{generic_module, is_gpu_module, parse_code, stop_code};
use super::{AppGroup, CATEGORIES, Hint, Reliability, ReliabilityEvent, SAME_INCIDENT_MS};

/// Sorts, drops the records that repeat another record of the same incident, groups the programs,
/// counts the categories and draws the hints.
pub fn summarize(mut events: Vec<ReliabilityEvent>, days: u32, since_ms: i64, read_ms: i64) -> Reliability {
    events.retain(|e| e.time_ms >= since_ms);
    events.sort_by(|a, b| b.time_ms.cmp(&a.time_ms).then(b.record_id.cmp(&a.record_id)));
    let events = drop_repeats(events);
    let mut counts: BTreeMap<&'static str, usize> = CATEGORIES.iter().map(|c| (*c, 0)).collect();
    for event in &events {
        *counts.entry(event.category).or_default() += 1;
    }
    let crashing_apps = group_apps(&events, "app_crash");
    let hanging_apps = group_apps(&events, "app_hang");
    let hints = hints(&events, &crashing_apps);
    Reliability {
        days,
        since_ms,
        read_ms,
        events,
        counts,
        crashing_apps,
        hanging_apps,
        hints,
        ..Reliability::default()
    }
}

/// One incident is often logged twice: a blue screen by BugCheck 1001 and by Kernel-Power 41, an
/// unexpected shutdown by Kernel-Power 41 and by EventLog 6008, an MSI install by 1033 and 11707.
/// The more detailed record stays.
fn drop_repeats(events: Vec<ReliabilityEvent>) -> Vec<ReliabilityEvent> {
    let near = |a: &ReliabilityEvent, b: &ReliabilityEvent, window: i64| (a.time_ms - b.time_ms).abs() <= window;
    let keep: Vec<bool> = events
        .iter()
        .map(|event| match (event.category, event.kind) {
            ("bluescreen", "kernel_power") => !events
                .iter()
                .any(|o| o.kind == "bugcheck" && near(o, event, SAME_INCIDENT_MS)),
            ("shutdown", "unexpected") => !events.iter().any(|o| {
                (o.category == "bluescreen" || (o.category == "shutdown" && o.kind != "unexpected"))
                    && near(o, event, SAME_INCIDENT_MS)
            }),
            ("install", _) if matches!(event.event_id, 11707 | 11724) => !events.iter().any(|o| {
                matches!(o.event_id, 1033 | 1034)
                    && o.kind
                        .starts_with(if event.kind == "installed" { "install" } else { "remove" })
                    && near(o, event, 120_000)
                    && (event.subject.is_empty() || o.subject.eq_ignore_ascii_case(&event.subject))
            }),
            _ => true,
        })
        .collect();
    events
        .into_iter()
        .zip(keep)
        .filter_map(|(event, keep)| keep.then_some(event))
        .collect()
}

fn group_apps(events: &[ReliabilityEvent], category: &str) -> Vec<AppGroup> {
    let mut groups: Vec<AppGroup> = Vec::new();
    let mut modules: Vec<HashMap<String, (String, usize)>> = Vec::new();
    // `events` is newest first, so the first event of a group is its latest.
    for event in events.iter().filter(|e| e.category == category) {
        let key = event.subject.to_lowercase();
        let index = match groups.iter().position(|g| g.key == key) {
            Some(index) => index,
            None => {
                groups.push(AppGroup {
                    key: key.clone(),
                    name: event.subject.clone(),
                    last_ms: event.time_ms,
                    ..AppGroup::default()
                });
                modules.push(HashMap::new());
                groups.len() - 1
            }
        };
        let group = &mut groups[index];
        group.count += 1;
        group.first_ms = event.time_ms;
        if group.path.is_empty() {
            group.path = event.path.clone();
        }
        if !event.version.is_empty() && !group.versions.contains(&event.version) && group.versions.len() < 5 {
            group.versions.push(event.version.clone());
        }
        group.events.push(event.id.clone());
        if !event.module.is_empty() {
            let entry = modules[index]
                .entry(event.module.to_lowercase())
                .or_insert_with(|| (event.module.clone(), 0));
            entry.1 += 1;
        }
    }
    for (group, found) in groups.iter_mut().zip(&modules) {
        if let Some((name, count)) = found
            .values()
            .max_by(|a, b| a.1.cmp(&b.1).then_with(|| b.0.to_lowercase().cmp(&a.0.to_lowercase())))
        {
            group.top_module = name.clone();
            group.top_module_count = *count;
        }
    }
    groups.sort_by(|a, b| b.count.cmp(&a.count).then(b.last_ms.cmp(&a.last_ms)));
    groups
}

fn hint(code: &'static str, severity: &'static str, subject: &str, events: &[&ReliabilityEvent]) -> Hint {
    Hint {
        code,
        severity,
        subject: subject.to_string(),
        count: events.len(),
        detail: String::new(),
        events: events.iter().take(50).map(|e| e.id.clone()).collect(),
        ..Hint::default()
    }
}

/// Plain-language pointers, most useful first. They only say what the logs show; none of them is
/// a diagnosis.
pub fn hints(events: &[ReliabilityEvent], crashing_apps: &[AppGroup]) -> Vec<Hint> {
    let mut out = Vec::new();
    let of = |category: &'static str| events.iter().filter(move |e| e.category == category);
    let family = |e: &ReliabilityEvent| {
        parse_code(&e.code, false)
            .map(stop_code)
            .map_or("", |(_, family)| family)
    };
    let stops: Vec<&ReliabilityEvent> = of("bluescreen").collect();

    // Hardware: machine-check and other WHEA errors, or the stop code they cause.
    let fatal: Vec<&ReliabilityEvent> = of("hardware").filter(|e| e.kind == "fatal").collect();
    let corrected: Vec<&ReliabilityEvent> = of("hardware").filter(|e| e.kind == "corrected").collect();
    let whea_stops: Vec<&ReliabilityEvent> = stops.iter().copied().filter(|e| family(e) == "hardware").collect();
    if !fatal.is_empty() || !whea_stops.is_empty() || corrected.len() >= 3 {
        let all: Vec<&ReliabilityEvent> = events
            .iter()
            .filter(|e| e.category == "hardware" || (e.category == "bluescreen" && family(e) == "hardware"))
            .collect();
        let severity = if fatal.is_empty() && whea_stops.is_empty() {
            "info"
        } else {
            "warn"
        };
        out.push(hint("hardware_errors", severity, "", &all));
    }

    // Graphics driver: display stop codes, or programs crashing inside the driver's modules.
    let graphics: Vec<&ReliabilityEvent> = events
        .iter()
        .filter(|e| {
            (e.category == "bluescreen" && family(e) == "graphics")
                || (e.category == "app_crash" && is_gpu_module(&e.module))
        })
        .collect();
    if let Some(first) = graphics.first() {
        let subject = if first.category == "bluescreen" {
            &first.subject
        } else {
            &first.module
        };
        out.push(hint("graphics_driver", "warn", subject, &graphics));
    }

    // Memory: stop codes that faulty memory (or a driver corrupting it) causes.
    let memory: Vec<&ReliabilityEvent> = stops.iter().copied().filter(|e| family(e) == "memory").collect();
    if let Some(first) = memory.first() {
        out.push(hint("memory_stop_codes", "warn", &first.subject, &memory));
    }

    // Disks: read and write errors, file system damage, or the stop codes they cause.
    let disk: Vec<&ReliabilityEvent> = events
        .iter()
        .filter(|e| {
            (e.category == "disk" && e.kind != "retried") || (e.category == "bluescreen" && family(e) == "storage")
        })
        .collect();
    if let Some(first) = disk.first() {
        out.push(hint("disk_errors", "warn", &first.subject, &disk));
    } else {
        let retried: Vec<&ReliabilityEvent> = of("disk").filter(|e| e.kind == "retried").collect();
        if retried.len() >= 5 {
            let subject = most_common(retried.iter().map(|e| e.subject.as_str()));
            out.push(hint("disk_retries", "info", &subject, &retried));
        }
    }

    // The same stop code again and again (families above already have their own hint).
    let mut by_code: BTreeMap<String, Vec<&ReliabilityEvent>> = BTreeMap::new();
    for stop in &stops {
        if matches!(family(stop), "" | "driver" | "system") {
            by_code.entry(stop.code.clone()).or_default().push(stop);
        }
    }
    let mut repeated: Vec<Vec<&ReliabilityEvent>> = by_code.into_values().filter(|list| list.len() >= 2).collect();
    repeated.sort_by_key(|list| std::cmp::Reverse(list.len()));
    for list in repeated.into_iter().take(2) {
        let mut found = hint("repeated_stop_code", "warn", &list[0].subject, &list);
        found.detail = list[0].code.clone();
        out.push(found);
    }

    let manual: Vec<&ReliabilityEvent> = stops.iter().copied().filter(|e| family(e) == "manual").collect();
    if !manual.is_empty() {
        out.push(hint("manual_crash", "info", &manual[0].subject, &manual));
    }

    // Shutdowns without a blue screen.
    let lost: Vec<&ReliabilityEvent> = of("shutdown").filter(|e| e.kind == "power_loss").collect();
    if !lost.is_empty() {
        out.push(hint("power_loss", "info", "", &lost));
    }
    let pressed: Vec<&ReliabilityEvent> = of("shutdown").filter(|e| e.kind == "power_button").collect();
    if !pressed.is_empty() {
        out.push(hint("power_button", "info", "", &pressed));
    }

    // A module (not the program itself, not one every crash passes through) that several programs
    // crash in.
    let mut module_apps: BTreeMap<String, (String, Vec<String>, Vec<&ReliabilityEvent>)> = BTreeMap::new();
    for crash in of("app_crash") {
        let module = crash.module.to_lowercase();
        if generic_module(&module) || is_gpu_module(&module) || module == crash.subject.to_lowercase() {
            continue;
        }
        let entry = module_apps
            .entry(module)
            .or_insert_with(|| (crash.module.clone(), Vec::new(), Vec::new()));
        let app = crash.subject.to_lowercase();
        if !entry.1.contains(&app) {
            entry.1.push(app);
        }
        entry.2.push(crash);
    }
    let mut shared: Vec<_> = module_apps
        .into_values()
        .filter(|(_, apps, _)| apps.len() >= 2)
        .collect();
    shared.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then(b.2.len().cmp(&a.2.len())));
    if let Some((module, apps, list)) = shared.first() {
        let mut found = hint("shared_module", "warn", module, list);
        found.detail = apps.len().to_string();
        out.push(found);
    }

    // Programs that crash again and again.
    for group in crashing_apps.iter().filter(|g| g.count >= 3).take(2) {
        let list: Vec<&ReliabilityEvent> = of("app_crash")
            .filter(|e| e.subject.eq_ignore_ascii_case(&group.name))
            .collect();
        out.push(hint("app_repeat", "info", &group.name, &list));
    }

    // An update that keeps failing.
    let mut updates: BTreeMap<String, Vec<&ReliabilityEvent>> = BTreeMap::new();
    for failure in of("update").filter(|e| !crate::updates::store_retry(&e.code)) {
        updates.entry(failure.subject.to_lowercase()).or_default().push(failure);
    }
    let mut failing: Vec<Vec<&ReliabilityEvent>> = updates.into_values().filter(|l| l.len() >= 3).collect();
    failing.sort_by_key(|list| std::cmp::Reverse(list.len()));
    if let Some(list) = failing.first() {
        let mut found = hint("update_repeat", "info", &list[0].subject, list);
        found.detail = list[0].code.clone();
        out.push(found);
    }
    // Store apps that could not update while they were open: benign, Windows retries.
    let retried: Vec<&ReliabilityEvent> = of("update").filter(|e| crate::updates::store_retry(&e.code)).collect();
    if !retried.is_empty() {
        let mut names: Vec<&str> = Vec::new();
        for e in &retried {
            if names.len() < 3 && !names.iter().any(|n| n.eq_ignore_ascii_case(&e.subject)) {
                names.push(&e.subject);
            }
        }
        out.push(hint("store_retry", "info", &names.join(", "), &retried));
    }

    // A service that keeps crashing.
    let mut services: BTreeMap<String, Vec<&ReliabilityEvent>> = BTreeMap::new();
    for crash in of("service").filter(|e| e.kind == "crashed") {
        services.entry(crash.subject.to_lowercase()).or_default().push(crash);
    }
    let mut crashing: Vec<Vec<&ReliabilityEvent>> = services.into_values().filter(|l| l.len() >= 3).collect();
    crashing.sort_by_key(|list| std::cmp::Reverse(list.len()));
    if let Some(list) = crashing.first() {
        out.push(hint("service_repeat", "info", &list[0].subject, list));
    }
    out
}

fn most_common<'a>(values: impl Iterator<Item = &'a str>) -> String {
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for value in values {
        *counts.entry(value).or_default() += 1;
    }
    counts
        .into_iter()
        .max_by(|a, b| a.1.cmp(&b.1).then(b.0.cmp(a.0)))
        .map(|(value, _)| value.to_string())
        .unwrap_or_default()
}
