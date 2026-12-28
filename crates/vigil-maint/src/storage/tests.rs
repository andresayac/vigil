//! Cleanup targets, measuring, the folder size scan, volumes and the Recycle Bin (read-only checks).
//! Everything runs on fake trees in temporary folders.

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::PathBuf;

use vigil_testkit::{FakeProfile, TempTree};

use super::measure::glob_match;
use super::space::scan_space_with_budget;
use super::targets::*;
use super::*;

fn targets_of(fake: &FakeProfile) -> BTreeMap<String, CleanupTarget> {
    cleanup_targets(Some(&fake.env))
        .into_iter()
        .map(|t| (t.key.clone(), t))
        .collect()
}

fn built() -> (FakeProfile, BTreeMap<String, CleanupTarget>) {
    let mut fake = FakeProfile::new();
    fake.build();
    let targets = targets_of(&fake);
    (fake, targets)
}

fn measure_fake(fake: &FakeProfile, targets: &mut [CleanupTarget]) {
    measure_at(targets, fake.now(), &no_progress, &NeverCancel);
}

fn forced(key: &str, roots: Vec<String>) -> CleanupTarget {
    CleanupTarget {
        key: key.to_string(),
        label: "x".to_string(),
        description: "x".to_string(),
        group: "Graphics".to_string(),
        roots,
        kind: TargetKind::Files,
        size: 0,
        files: 0,
        admin: false,
        selected: true,
        note: String::new(),
        min_age_hours: 0,
        patterns: Vec::new(),
    }
}

// --------------------------------------------------------------------------- targets

#[test]
fn targets_found_and_defaults() {
    let (_fake, targets) = built();
    for key in [
        "user_temp",
        "windows_temp",
        "update_cache",
        "thumbnails",
        "wer_user",
        "wer_system",
        "crash_dumps_user",
        "crash_dumps_system",
        "d3d_cache",
        "nvidia_cache",
        "browser_chrome",
        "browser_firefox",
        "app_discord",
    ] {
        assert!(targets.contains_key(key), "{key}");
    }
    for key in ["amd_cache", "intel_cache", "browser_edge", "app_teams"] {
        assert!(!targets.contains_key(key), "{key}: nothing on disk");
    }
    // System-wide targets cleaned through Windows itself are never offered for a fake environment.
    assert!(!targets.contains_key("recycle_bin"));
    assert!(!targets.contains_key("delivery_optimization"));
    let selected: BTreeSet<&str> = targets
        .values()
        .filter(|t| t.selected)
        .map(|t| t.key.as_str())
        .collect();
    let expected: BTreeSet<&str> = [
        "user_temp",
        "windows_temp",
        "update_cache",
        "thumbnails",
        "wer_user",
        "wer_system",
        "crash_dumps_user",
        "crash_dumps_system",
    ]
    .into();
    assert_eq!(selected, expected);
    assert!(targets["windows_temp"].admin && targets["crash_dumps_system"].admin);
    assert!(!targets["user_temp"].admin);
    let chrome = &targets["browser_chrome"].roots;
    assert!(chrome.iter().any(|r| r.ends_with(r"Default\Cache\Cache_Data")));
    assert!(chrome.iter().any(|r| r.ends_with(r"Profile 1\GPUCache")));
    assert!(
        !chrome.iter().any(|r| r.contains("System Profile")),
        "no Preferences: not a profile"
    );
}

#[test]
fn empty_variables_never_become_relative_paths() {
    let env = HashMap::from([
        ("TEMP".to_string(), String::new()),
        ("LOCALAPPDATA".to_string(), r"relative\path".to_string()),
    ]);
    assert_eq!(cleanup_targets(Some(&env)), Vec::new());
}

#[test]
fn variable_names_are_case_insensitive() {
    let fake = FakeProfile::new();
    fake.tree.file(&fake.temp.join("a.tmp"), 10);
    let env = HashMap::from([("temp".to_string(), fake.temp.to_string_lossy().into_owned())]);
    assert!(cleanup_targets(Some(&env)).iter().any(|t| t.key == "user_temp"));
}

#[test]
fn a_linked_root_is_not_offered() {
    let mut fake = FakeProfile::new();
    let keep = fake.tree.file(&fake.outside.join("keep.bin"), 100);
    let (link, outside) = (fake.local.join("D3DSCache"), fake.outside.clone());
    let link = fake.tree.junction(&link, &outside);
    assert!(!targets_of(&fake).contains_key("d3d_cache"));
    let mut targets = vec![forced("d3d_cache", vec![link.to_string_lossy().into_owned()])];
    measure_fake(&fake, &mut targets);
    assert_eq!(targets[0].size, 0);
    assert!(root_identity(&link).is_none(), "never a root to clean");
    assert!(keep.exists());
}

#[test]
fn a_link_anywhere_above_the_root_is_refused() {
    let mut fake = FakeProfile::new();
    let keep = fake.tree.file(&fake.outside.join(r"inner\keep.bin"), 100);
    let (link, outside) = (fake.local.join("Linked"), fake.outside.clone());
    fake.tree.junction(&link, &outside);
    let root = link.join("inner");
    assert!(has_link(&root));
    let mut targets = vec![forced("x", vec![root.to_string_lossy().into_owned()])];
    measure_fake(&fake, &mut targets);
    assert_eq!((targets[0].size, targets[0].files), (0, 0));
    assert!(root_identity(&root).is_none(), "never a root to clean");
    assert!(keep.exists());
}

// --------------------------------------------------------------------------- measure and clean

#[test]
fn measure_counts_only_what_would_be_removed() {
    let (fake, targets) = built();
    let mut targets: Vec<CleanupTarget> = targets.into_values().collect();
    measure_fake(&fake, &mut targets);
    let sizes: HashMap<String, (u64, u64)> = targets.iter().map(|t| (t.key.clone(), (t.size, t.files))).collect();
    assert_eq!(
        sizes["user_temp"],
        (1500, 2),
        "not the recent file, not through the junction"
    );
    assert_eq!(sizes["thumbnails"], (220, 2), "only thumbcache_*.db");
    assert_eq!(
        sizes["crash_dumps_system"],
        (9000, 1),
        "MEMORY.DMP is a single-file root"
    );
    assert_eq!(sizes["browser_chrome"], (3475, 4));
    assert_eq!(sizes["update_cache"], (4000, 1));
}

#[test]
fn deep_paths_are_measured() {
    let fake = FakeProfile::new();
    let mut deep = fake.temp.clone();
    for n in 0..12 {
        deep.push(format!("a-rather-long-folder-name-{n:02}"));
    }
    assert!(deep.as_os_str().len() > 300);
    let wide = crate::win::wide_path(&deep);
    let wide_text = String::from_utf16_lossy(&wide[..wide.len() - 1]);
    fs::create_dir_all(&wide_text).unwrap();
    fs::write(format!(r"{wide_text}\deep.bin"), [0u8; 64]).unwrap();
    let mut targets = vec![targets_of(&fake)["user_temp"].clone()];
    measure_fake(&fake, &mut targets);
    assert_eq!((targets[0].size, targets[0].files), (64, 1));
}

// --------------------------------------------------------------------------- space scan

fn check_consistent(node: &Node) {
    if !node.is_dir {
        return;
    }
    assert_eq!(
        node.size,
        node.children.iter().map(|c| c.size).sum::<u64>() + node.other,
        "{}",
        node.path
    );
    let sizes: Vec<u64> = node.children.iter().map(|c| c.size).collect();
    let mut sorted = sizes.clone();
    sorted.sort_by(|a, b| b.cmp(a));
    assert_eq!(sizes, sorted);
    for child in &node.children {
        check_consistent(child);
    }
}

fn count(node: &Node) -> usize {
    1 + node.children.iter().map(count).sum::<usize>()
}

fn wide_tree(tree: &TempTree) -> (PathBuf, u64) {
    let root = tree.base.join("wide");
    let mut expected = 0u64;
    for a in 0..6usize {
        for b in 0..6usize {
            for c in 0..3usize {
                let size = (a + 1) * 100 + b * 10 + c;
                tree.file(
                    &root
                        .join(format!("a{a}"))
                        .join(format!("b{b}"))
                        .join(format!("f{c}.bin")),
                    size,
                );
                expected += size as u64;
            }
        }
    }
    (root, expected)
}

#[test]
fn sizes_order_merge_and_largest_files() {
    let mut fake = FakeProfile::new();
    let root = fake.tree.base.join("scan");
    fake.tree.file(&root.join(r"a\one.bin"), 1000);
    fake.tree.file(&root.join(r"a\two.bin"), 10);
    fake.tree.file(&root.join(r"b\big.bin"), 5000);
    fake.tree.file(&root.join("c.bin"), 300);
    let outside = fake.outside.clone();
    fake.tree.file(&outside.join("huge.bin"), 99999);
    fake.tree.junction(&root.join("j"), &outside);
    let seen = Cell::new(0usize);
    let progress = |_: &str| seen.set(seen.get() + 1);
    let scan = scan_space(&root, &progress, &NeverCancel, 2, 2);
    assert_eq!((scan.root.size, scan.root.files, scan.files), (6310, 4, 4));
    let names: Vec<&str> = scan.root.children.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(names, ["b", "a"]);
    assert_eq!(scan.root.other, 300, "c.bin merged away");
    let names: Vec<&str> = scan.root.children[1].children.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(names, ["one.bin", "two.bin"]);
    let sizes: Vec<u64> = scan.largest_files.iter().map(|f| f.size).collect();
    assert_eq!(sizes, [5000, 1000]);
    assert!(scan.largest_files[0].path.ends_with("big.bin"));
    assert_eq!((scan.folders, scan.errors, scan.cancelled), (3, 0, false));
    assert_eq!(scan.root.path, root.to_string_lossy());
    assert!(scan.root.children[0].path.ends_with(r"scan\b"));
    assert!(scan.largest_files[0].modified_ms > 1_600_000_000_000);
    let json = serde_json::to_value(&scan).unwrap();
    assert!(json["root"]["isDir"].as_bool().unwrap());
    assert!(json["largestFiles"][0]["modifiedMs"].is_i64());
    assert!(json.get("mergedBelow").is_some());
}

#[test]
fn folders_read_in_parallel_add_up() {
    let tree = TempTree::new("vm-scan-");
    let (root, expected) = wide_tree(&tree);
    let scan = scan_space(&root, &no_progress, &NeverCancel, 500, 300);
    assert_eq!((scan.root.size, scan.files, scan.folders), (expected, 108, 1 + 6 + 36));
    check_consistent(&scan.root);
}

#[test]
fn large_trees_group_small_entries_but_keep_exact_totals() {
    let tree = TempTree::new("vm-scan-");
    let (root, expected) = wide_tree(&tree); // 151 nodes; files of 100..652 bytes
    let scan = scan_space_with_budget(&root, &no_progress, &NeverCancel, 5, 300, 40);
    assert!(scan.merged_below > 0);
    assert_eq!((scan.root.size, scan.root.files), (expected, 108), "totals stay exact");
    assert!(count(&scan.root) <= 40, "{}", count(&scan.root));
    check_consistent(&scan.root);
    let sizes: Vec<u64> = scan.largest_files.iter().map(|f| f.size).collect();
    assert_eq!(sizes, [652, 651, 650, 642, 641]);
}

#[test]
fn cancel_midway_keeps_totals_consistent() {
    let tree = TempTree::new("vm-scan-");
    let (root, expected) = wide_tree(&tree);
    let calls = Cell::new(0usize);
    let cancel = || {
        calls.set(calls.get() + 1);
        calls.get() > 10
    };
    let scan = scan_space(&root, &no_progress, &cancel, 500, 300);
    assert!(scan.cancelled);
    assert!(scan.root.size < expected);
    check_consistent(&scan.root);
}

#[test]
fn cancel_returns_partial_results() {
    let tree = TempTree::new("vm-scan-");
    let root = tree.base.join("scan");
    for n in 0..20 {
        tree.file(&root.join(format!("d{n}")).join("f.bin"), 10);
    }
    let scan = scan_space(&root, &no_progress, &|| true, 500, 300);
    assert!(scan.cancelled);
    assert_eq!(scan.files, 0);
}

#[test]
fn a_missing_root_reports_one_error() {
    let tree = TempTree::new("vm-scan-");
    let scan = scan_space(&tree.base.join("missing"), &no_progress, &NeverCancel, 500, 300);
    assert_eq!((scan.files, scan.folders, scan.errors, scan.root.size), (0, 1, 1, 0));
}

// --------------------------------------------------------------------------- this PC (read-only)

#[test]
fn volumes_include_the_system_drive() {
    let drive = format!(
        "{}\\",
        std::env::var("SystemDrive")
            .unwrap_or_else(|_| "C:".into())
            .to_uppercase()
    );
    let all = volumes();
    let system: Vec<&Volume> = all.iter().filter(|v| v.mount.to_uppercase() == drive).collect();
    assert_eq!(system.len(), 1);
    assert!(system[0].total > system[0].free);
    assert!(!system[0].network);
}

#[test]
fn recycle_bin_size_reads() {
    let (size, items) = recycle_bin_size();
    assert!(items > 0 || size == 0);
}

#[test]
fn real_targets_include_the_recycle_bin() {
    assert!(
        cleanup_targets(None)
            .iter()
            .any(|t| t.key == "recycle_bin" && t.kind == TargetKind::RecycleBin)
    );
}

#[test]
fn simple_globs() {
    assert!(glob_match("thumbcache_*.db", "thumbcache_256.db"));
    assert!(!glob_match("thumbcache_*.db", "iconcache_32.db"));
    assert!(glob_match("a?c*", "abcdef"));
    assert!(!glob_match("a?c", "ac"));
    assert!(glob_match("*", ""));
}

// --------------------------------------------------------------------------- golden data

const GOLDEN: &str = include_str!("../../tests/data/storage_golden.json");

/// The same fake tree, listed and measured: the recorded reference result (cleaning it is checked in
/// vigil-actions).
#[test]
fn cleanup_matches_the_reference() {
    let golden: serde_json::Value = serde_json::from_str(GOLDEN).unwrap();
    let mut fake = FakeProfile::new();
    fake.build();
    let prefix = format!("{}\\", fake.tree.base.display());
    let mut targets = cleanup_targets(Some(&fake.env));

    let listed: Vec<serde_json::Value> = targets
        .iter()
        .map(|t| {
            let roots: Vec<String> = t.roots.iter().map(|r| r.replace(&prefix, "")).collect();
            serde_json::json!({
                "key": t.key, "label": t.label, "description": t.description, "group": t.group, "roots": roots,
                "kind": t.kind, "size": t.size, "files": t.files, "admin": t.admin, "selected": t.selected,
                "note": t.note, "min_age_hours": t.min_age_hours, "patterns": t.patterns,
            })
        })
        .collect();
    assert_eq!(serde_json::Value::Array(listed), golden["targets"]);

    measure_fake(&fake, &mut targets);
    let measured: serde_json::Map<String, serde_json::Value> = targets
        .iter()
        .map(|t| (t.key.clone(), serde_json::json!([t.size, t.files])))
        .collect();
    assert_eq!(serde_json::Value::Object(measured), golden["measured"]);
}

#[test]
fn firefox_profiles_are_ordered_by_joined_path() {
    let fake = FakeProfile::new();
    let profiles = fake.local.join(r"Mozilla\Firefox\Profiles");
    fake.tree.file(&profiles.join(r"x.default\cache2\a"), 1);
    fake.tree.file(&profiles.join(r"x.default-release\cache2\b"), 1);
    let firefox = targets_of(&fake).remove("browser_firefox").unwrap();
    let names: Vec<&str> = firefox
        .roots
        .iter()
        .map(|r| r.rsplit('\\').nth(1).unwrap_or(""))
        .collect();
    assert_eq!(names, ["x.default-release", "x.default"]);
}

// --------------------------------------------------------------------------- root policy

#[test]
fn the_real_policy_protects_vigil_and_program_files() {
    let policy = RootPolicy::from_windows();
    let real = |p: PathBuf| crate::win::normcase(&p.to_string_lossy());
    assert!(!policy.allows(&real(vigil_sys::paths::program_data().join(r"Vigil\journal"))));
    assert!(!policy.allows(&real(vigil_sys::paths::program_files().join("Vendor"))));
    assert!(!policy.allows(&real(vigil_sys::paths::system_dir())));
    assert!(policy.allows(&real(vigil_sys::paths::windows_dir().join("Temp"))));
    assert!(!policy.allows(&real(vigil_sys::paths::windows_dir().join("Fonts"))));
    if let Some(local) = vigil_sys::paths::local_app_data() {
        assert!(!policy.allows(&real(local.join(r"Vigil\watch"))));
    }
}

#[test]
fn real_targets_take_their_folders_from_windows_not_the_environment() {
    // The user's temporary folder is LocalAppData\Temp, whatever TEMP says.
    let targets = cleanup_targets(None);
    if let (Some(temp), Some(local)) = (
        targets.iter().find(|t| t.key == "user_temp"),
        vigil_sys::paths::local_app_data(),
    ) {
        let expected = local.join("Temp").to_string_lossy().to_lowercase();
        assert!(
            temp.roots.iter().all(|r| r.to_lowercase() == expected),
            "{:?}",
            temp.roots
        );
    }
}
