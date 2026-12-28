//! Cleaning, the Recycle Bin's checks and duplicate copies, on fake trees in temporary folders:
//! nothing of the user's is touched, and nothing is sent to the real Recycle Bin.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use serde_json::json;
use vigil_maint::storage::{
    self, CleanupTarget, DupOptions, NeverCancel, RootPolicy, TargetKind, cleanup_targets, no_progress, now_seconds,
};
use vigil_sys::files::{lstat, read_folder};
use vigil_testkit::{FakeProfile, TempTree, junction};

use super::clean::{CleanResult, clean_at, clean_with};
use super::duplicates::recycle_copies;
use super::recycle::{allows_delete, send_to_recycle_bin};
use crate::error::Result;
use crate::params::Params;
use crate::store::Store;

const HOUR: f64 = 3600.0;
const GOLDEN: &str = include_str!("../../../vigil-maint/tests/data/storage_golden.json");

fn targets_of(fake: &FakeProfile) -> BTreeMap<String, CleanupTarget> {
    cleanup_targets(Some(&fake.env))
        .into_iter()
        .map(|t| (t.key.clone(), t))
        .collect()
}

fn clean_fake(fake: &FakeProfile, targets: &[CleanupTarget]) -> CleanResult {
    clean_at(targets, fake.now(), &no_progress, &NeverCancel)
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

// --------------------------------------------------------------------------- cleaning

#[test]
fn clean_removes_selected_old_files_only() {
    let mut fake = FakeProfile::new();
    let targets: Vec<CleanupTarget> = {
        fake.build();
        cleanup_targets(Some(&fake.env))
    };
    let messages = std::cell::RefCell::new(Vec::new());
    let progress = |m: &str| messages.borrow_mut().push(m.to_string());
    let result = clean_at(&targets, fake.now(), &progress, &NeverCancel);
    let gone: BTreeSet<&str> = fake
        .files
        .iter()
        .filter(|(_, p)| !p.exists())
        .map(|(n, _)| *n)
        .collect();
    let expected: BTreeSet<&str> = [
        "temp_old",
        "temp_nested",
        "wintemp",
        "update",
        "thumb",
        "thumb_idx",
        "wer_user",
        "wer_system",
        "dump_user",
        "memory_dmp",
    ]
    .into();
    assert_eq!(gone, expected);
    for path in fake.keep.values() {
        assert!(path.exists(), "{}", path.display());
    }
    assert!(fake.temp.is_dir(), "the root folder stays");
    assert!(!fake.temp.join("setup-123").exists(), "an old folder left empty goes");
    assert!(
        lstat(&fake.temp.join("link-to-outside")).is_ok(),
        "links are left alone"
    );
    assert_eq!(result.freed, 1500 + 300 + 4000 + 220 + 60 + 70 + 800 + 9000);
    assert_eq!(result.per_target["user_temp"], 1500);
    assert_eq!(result.per_target["thumbnails"], 220);
    assert!(!result.per_target.contains_key("browser_chrome"));
    assert_eq!(result.errors, Vec::<String>::new());
    assert!(!messages.borrow().is_empty());
    let _ = &mut fake;
}

#[test]
fn browser_cache_keeps_sign_ins_and_history() {
    let mut fake = FakeProfile::new();
    fake.build();
    let targets = targets_of(&fake);
    let mut chrome = targets["browser_chrome"].clone();
    chrome.selected = true;
    let result = clean_fake(&fake, &[chrome]);
    assert_eq!(result.freed, 3475);
    for name in ["chrome_cache", "chrome_code", "chrome_p1", "chrome_shader"] {
        assert!(!fake.files[name].exists(), "{name}");
    }
    for name in ["cookies", "history", "prefs", "prefs1", "no_profile"] {
        assert!(fake.keep[name].exists(), "{name}");
    }
}

#[test]
fn read_only_files_are_removed() {
    let fake = FakeProfile::new();
    let path = fake.tree.file(&fake.temp.join("ro.tmp"), 10);
    let mut permissions = fs::metadata(&path).unwrap().permissions();
    permissions.set_readonly(true);
    fs::set_permissions(&path, permissions).unwrap();
    let result = clean_fake(&fake, &[targets_of(&fake)["user_temp"].clone()]);
    assert!(!path.exists());
    assert_eq!(result.deleted, 1);
}

#[test]
fn files_in_use_are_skipped() {
    let fake = FakeProfile::new();
    let path = fake.tree.file(&fake.temp.join("busy.tmp"), 10);
    fake.tree.file(&fake.temp.join("free.tmp"), 10);
    // Opened without delete sharing, as most programs open files.
    let busy = fs::File::options().read(true).share_mode(0x1).open(&path).unwrap();
    let result = clean_fake(&fake, &[targets_of(&fake)["user_temp"].clone()]);
    drop(busy);
    assert!(path.exists());
    assert_eq!((result.deleted, result.skipped), (1, 1));
    assert_eq!(result.errors, Vec::<String>::new());
}

#[test]
fn cancel_stops_early() {
    let fake = FakeProfile::new();
    for n in 0..300 {
        fake.tree.file(&fake.temp.join(format!("f{n:03}.tmp")), 1);
    }
    let calls = Cell::new(0usize);
    let cancel = || {
        calls.set(calls.get() + 1);
        calls.get() > 40
    };
    let result = clean_at(
        &[targets_of(&fake)["user_temp"].clone()],
        fake.now(),
        &no_progress,
        &cancel,
    );
    let remaining = fs::read_dir(&fake.temp).unwrap().count();
    assert!(remaining > 200, "{remaining}");
    assert!(result.deleted < 60, "{}", result.deleted);
}

#[test]
fn unselected_targets_are_untouched() {
    let mut fake = FakeProfile::new();
    let mut targets: Vec<CleanupTarget> = {
        fake.build();
        targets_of(&fake).into_values().collect()
    };
    for target in &mut targets {
        target.selected = false;
    }
    let result = clean_fake(&fake, &targets);
    assert_eq!((result.freed, result.deleted, result.per_target.len()), (0, 0, 0));
    assert!(fake.files.values().all(|p| p.exists()));
}

#[test]
fn send_to_recycle_bin_checks_every_path_first() {
    let tree = TempTree::new("vm-recycle-");
    let keep = tree.file(&tree.base.join("keep.txt"), 1);
    send_to_recycle_bin(&[]).unwrap();
    let error = send_to_recycle_bin(&[keep.clone(), PathBuf::from("relative.txt")]).unwrap_err();
    assert!(error.message().contains("not a full path"), "{error}");
    let error = send_to_recycle_bin(&[tree.base.join("missing.txt")]).unwrap_err();
    assert!(error.message().contains("does not exist"), "{error}");
    let error = send_to_recycle_bin(&[PathBuf::from(r"\\server\share\file.txt")]).unwrap_err();
    assert!(error.message().contains("network location"), "{error}");
    assert!(keep.exists(), "validation failed before anything moved");
}

#[test]
fn only_recycling_is_allowed_never_a_permanent_delete() {
    use windows::Win32::UI::Shell::TSF_DELETE_RECYCLE_IF_POSSIBLE;
    let recycle = TSF_DELETE_RECYCLE_IF_POSSIBLE.0 as u32;
    assert!(allows_delete(recycle));
    assert!(allows_delete(recycle | 0x1));
    // The shell plans a permanent deletion (too large for the bin, bin turned off): refused.
    assert!(!allows_delete(0));
    assert!(!allows_delete(0x1 | 0x2));
    // Paths are checked before anything moves: a missing one stops the whole request.
    let missing = std::env::temp_dir().join("vigil-missing-for-the-recycle-test.bin");
    assert!(send_to_recycle_bin(&[missing]).is_err());
}

#[test]
fn cleanup_never_deletes_outside_the_folders_windows_names() {
    let mut tree = TempTree::new("vigil-roots-");
    let allowed = tree.base.join("Profile");
    let protected = allowed.join(r"AppData\Local\Vigil");
    let elsewhere = tree.base.join("ProgramFiles");
    let policy = RootPolicy::new(std::slice::from_ref(&allowed), std::slice::from_ref(&protected));
    // A root redirected (through a changed environment, say) into a protected folder or out of
    // every allowed one is refused; the files there stay.
    let kept_protected = tree.file(&protected.join("journal.jsonl"), 10);
    let kept_elsewhere = tree.file(&elsewhere.join("agent.exe"), 10);
    let cleaned = tree.file(&allowed.join(r"AppData\Local\Temp\old.tmp"), 10);
    // A root that is a junction to a protected folder is refused before the policy is asked.
    let link = allowed.join(r"AppData\Local\LinkedTemp");
    tree.junction(&link, &protected);
    let text = |p: &Path| p.to_string_lossy().into_owned();
    let targets = vec![
        forced("protected", vec![text(&protected)]),
        forced("elsewhere", vec![text(&elsewhere)]),
        forced("link", vec![text(&link)]),
        forced("temp", vec![text(&allowed.join(r"AppData\Local\Temp"))]),
    ];
    let result = clean_with(
        &targets,
        now_seconds() + 72.0 * HOUR,
        &policy,
        &no_progress,
        &NeverCancel,
    );
    assert!(kept_protected.exists() && kept_elsewhere.exists());
    assert!(!cleaned.exists(), "the allowed root is still cleaned");
    assert_eq!(result.deleted, 1);
    assert!(
        result.errors.iter().filter(|e| e.contains("outside")).count() >= 2,
        "{:?}",
        result.errors
    );
    assert!(result.errors.iter().any(|e| e.contains("link")), "{:?}", result.errors);
}

#[test]
fn a_linked_root_is_never_cleaned() {
    let mut fake = FakeProfile::new();
    let keep = fake.tree.file(&fake.outside.join(r"inner\keep.bin"), 100);
    let (link, outside) = (fake.local.join("D3DSCache"), fake.outside.clone());
    let link = fake.tree.junction(&link, &outside);
    // The root itself is a link, and a folder above the root is one.
    for root in [link.clone(), link.join("inner")] {
        let targets = [forced("d3d_cache", vec![root.to_string_lossy().into_owned()])];
        let result = clean_fake(&fake, &targets);
        assert_eq!(result.deleted, 0);
        assert!(result.errors.iter().any(|e| e.contains("link")), "{:?}", result.errors);
        assert!(keep.exists());
    }
}

#[test]
fn deep_paths_are_cleaned() {
    let fake = FakeProfile::new();
    let mut deep = fake.temp.clone();
    for n in 0..12 {
        deep.push(format!("a-rather-long-folder-name-{n:02}"));
    }
    let wide = vigil_sys::files::wide_path(&deep);
    let wide_text = String::from_utf16_lossy(&wide[..wide.len() - 1]);
    fs::create_dir_all(&wide_text).unwrap();
    fs::write(format!(r"{wide_text}\deep.bin"), [0u8; 64]).unwrap();
    let result = clean_fake(&fake, &[targets_of(&fake)["user_temp"].clone()]);
    assert_eq!(result.deleted, 1);
    assert!(
        !fake.temp.join("a-rather-long-folder-name-00").exists(),
        "the emptied folders go too"
    );
}

/// The recorded result of cleaning the fake profile (the listing and the sizes are checked in vigil-maint).
#[test]
fn cleaning_matches_the_reference() {
    let golden: serde_json::Value = serde_json::from_str(GOLDEN).unwrap();
    let mut fake = FakeProfile::new();
    fake.build();
    let prefix = format!("{}\\", fake.tree.base.display());
    let targets = cleanup_targets(Some(&fake.env));
    let result = clean_fake(&fake, &targets);
    let clean = serde_json::json!({
        "freed": result.freed, "deleted": result.deleted, "skipped": result.skipped, "errors": result.errors,
        "per_target": result.per_target,
    });
    assert_eq!(clean, golden["clean"]);
    let gone: Vec<&str> = fake
        .files
        .iter()
        .filter(|(_, p)| !p.exists())
        .map(|(n, _)| *n)
        .collect();
    assert_eq!(serde_json::json!(gone), golden["gone"]);
    let kept: Vec<&str> = fake.keep.iter().filter(|(_, p)| p.exists()).map(|(n, _)| *n).collect();
    assert_eq!(serde_json::json!(kept), golden["kept"]);

    // Folders left behind (not the link, nothing reached through it).
    let mut left = Vec::new();
    let mut stack = vec![fake.tree.base.clone()];
    while let Some(folder) = stack.pop() {
        for entry in read_folder(&folder).unwrap_or_default() {
            if entry.is_dir() && !entry.is_reparse() && entry.path != fake.outside {
                left.push(entry.path.to_string_lossy().replace(&prefix, ""));
                stack.push(entry.path);
            }
        }
    }
    left.sort();
    assert_eq!(serde_json::json!(left), golden["folders_left"]);
}

// --------------------------------------------------------------------------- duplicates

/// A temporary folder and a journal store of its own.
struct Temp {
    tree: TempTree,
    store: Store,
}

impl Temp {
    fn new() -> Self {
        let tree = TempTree::new("vigil-dup-op-");
        fs::create_dir_all(tree.base.join("files")).unwrap();
        let store = Store::open(&tree.base.join("data")).unwrap();
        Self { tree, store }
    }

    fn file(&self, name: &str, data: &[u8]) -> String {
        let path = self.tree.base.join("files").join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, data).unwrap();
        path.to_string_lossy().into_owned()
    }
}

#[test]
fn copies_move_only_while_identical_to_a_kept_copy() {
    let temp = Temp::new();
    let data = vec![7u8; 4096];
    let keep = temp.file("keep.bin", &data);
    let copy = temp.file(r"sub\copy.bin", &data);
    let (size, sha) = storage::file_sha256(Path::new(&keep)).unwrap();
    let moved: RefCell<Vec<PathBuf>> = RefCell::new(Vec::new());
    let fake = |paths: &[PathBuf]| -> Result<()> {
        moved.borrow_mut().extend(paths.iter().cloned());
        Ok(())
    };
    let params = json!({"groups": [{"size": size, "sha256": sha, "keep": [keep], "remove": [copy]}]});
    let outcome = recycle_copies(Params::new(&params), &temp.store, &fake).unwrap();
    assert!(outcome.message.contains("Recycle Bin"), "{}", outcome.message);
    assert_eq!(moved.borrow().as_slice(), &[PathBuf::from(&copy)]);

    // The copy changed after the search: nothing moves.
    moved.borrow_mut().clear();
    fs::write(&copy, vec![8u8; 4096]).unwrap();
    assert!(recycle_copies(Params::new(&params), &temp.store, &fake).is_err());
    // The kept copy is gone: removing the other would lose the content.
    fs::write(&copy, &data).unwrap();
    fs::remove_file(&keep).unwrap();
    assert!(recycle_copies(Params::new(&params), &temp.store, &fake).is_err());
    assert!(moved.borrow().is_empty());
    // A copy named as both kept and removed.
    let both = json!({"groups": [{"size": size, "sha256": sha, "keep": [copy], "remove": [copy]}]});
    assert!(recycle_copies(Params::new(&both), &temp.store, &fake).is_err());
}

#[test]
fn links_and_protected_folders_are_refused() {
    let temp = Temp::new();
    let data = vec![3u8; 2048];
    let keep = temp.file("keep.bin", &data);
    let (size, sha) = storage::file_sha256(Path::new(&keep)).unwrap();
    let fake = |_: &[PathBuf]| -> Result<()> { panic!("nothing may move") };
    // A junction named as a copy.
    let target = temp.tree.base.join("target");
    fs::create_dir_all(&target).unwrap();
    let link = temp.tree.base.join(r"files\link");
    junction(&link, &target);
    let params = json!({"groups": [{"size": size, "sha256": sha, "keep": [keep], "remove": [link.to_string_lossy()]}]});
    assert!(recycle_copies(Params::new(&params), &temp.store, &fake).is_err());
    let _ = fs::remove_dir(&link);

    // A parent folder swapped for a junction after the search: the copy's real path changes.
    let outside = temp.tree.base.join("outside");
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("same.bin"), &data).unwrap();
    let swapped = temp.tree.base.join(r"files\swapped");
    junction(&swapped, &outside);
    let through = swapped.join("same.bin").to_string_lossy().into_owned();
    let params = json!({"groups": [{"size": size, "sha256": sha, "keep": [keep], "remove": [through]}]});
    let error = recycle_copies(Params::new(&params), &temp.store, &fake).unwrap_err();
    assert!(error.to_string().contains("link"), "{error}");
    let _ = fs::remove_dir(&swapped);

    // Another name (a hard link) of the copy that stays.
    let linked = temp.tree.base.join(r"files\linked.bin");
    fs::hard_link(&keep, &linked).unwrap();
    let params =
        json!({"groups": [{"size": size, "sha256": sha, "keep": [keep], "remove": [linked.to_string_lossy()]}]});
    assert!(
        recycle_copies(Params::new(&params), &temp.store, &fake).is_err(),
        "a hard link of the kept copy"
    );
    let _ = fs::remove_file(&linked);

    // Windows' folder, Vigil's data folder and a drive root.
    let windows = PathBuf::from(std::env::var("SystemRoot").unwrap()).join(r"System32\notepad.exe");
    let own = temp.store.root().join("journal.jsonl");
    for path in [
        windows.to_string_lossy().into_owned(),
        own.to_string_lossy().into_owned(),
        r"C:\".into(),
    ] {
        let params = json!({"groups": [{"size": size, "sha256": sha, "keep": [keep], "remove": [path]}]});
        assert!(
            recycle_copies(Params::new(&params), &temp.store, &fake).is_err(),
            "{path}"
        );
    }
    assert!(
        storage::find_duplicates(
            &PathBuf::from(std::env::var("SystemRoot").unwrap()),
            &DupOptions::default(),
            &|_| {},
            &NeverCancel
        )
        .is_err()
    );
}
