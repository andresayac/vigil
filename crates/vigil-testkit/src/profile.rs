//! A fake user profile with everything disk cleanup looks for.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::tree::TempTree;

const HOUR: f64 = 3600.0;

/// A fake user profile and Windows folder. Every cleanup location points inside it, and the
/// clock is moved three days ahead so that files created now count as old.
pub struct FakeProfile {
    pub tree: TempTree,
    pub local: PathBuf,
    pub roaming: PathBuf,
    pub temp: PathBuf,
    pub windir: PathBuf,
    pub programdata: PathBuf,
    pub outside: PathBuf,
    pub env: HashMap<String, String>,
    pub real_now: f64,
    pub files: BTreeMap<&'static str, PathBuf>,
    pub keep: BTreeMap<&'static str, PathBuf>,
}

impl FakeProfile {
    pub fn new() -> Self {
        let tree = TempTree::new("vm-storage-");
        let base = tree.base.clone();
        let (local, roaming) = (base.join("Local"), base.join("Roaming"));
        let (temp, windir) = (local.join("Temp"), base.join("Windows"));
        let (programdata, outside) = (base.join("ProgramData"), base.join("Outside"));
        let text = |p: &Path| p.to_string_lossy().into_owned();
        let env = HashMap::from([
            ("LOCALAPPDATA".to_string(), text(&local)),
            ("APPDATA".to_string(), text(&roaming)),
            ("TEMP".to_string(), text(&temp)),
            ("SystemRoot".to_string(), text(&windir)),
            ("ProgramData".to_string(), text(&programdata)),
            ("USERPROFILE".to_string(), text(&base.join("User"))),
        ]);
        Self {
            tree,
            local,
            roaming,
            temp,
            windir,
            programdata,
            outside,
            env,
            real_now: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs_f64())
                .unwrap_or_default(),
            files: BTreeMap::new(),
            keep: BTreeMap::new(),
        }
    }

    /// The shifted clock: three days ahead.
    pub fn now(&self) -> f64 {
        self.real_now + 72.0 * HOUR
    }

    /// Fills the profile: caches to clean, files to keep and a junction out of it.
    pub fn build(&mut self) {
        let (local, roaming, temp, windir, pd) = (
            self.local.clone(),
            self.roaming.clone(),
            self.temp.clone(),
            self.windir.clone(),
            self.programdata.clone(),
        );
        let explorer = local.join(r"Microsoft\Windows\Explorer");
        let user_data = local.join(r"Google\Chrome\User Data");
        let t = &self.tree;
        let files: Vec<(&'static str, PathBuf, usize)> = vec![
            ("temp_old", temp.join("old.tmp"), 1000),
            ("temp_nested", temp.join(r"setup-123\data.bin"), 500),
            ("wintemp", windir.join(r"Temp\svc.log"), 300),
            ("update", windir.join(r"SoftwareDistribution\Download\abc\kb.cab"), 4000),
            ("thumb", explorer.join("thumbcache_256.db"), 200),
            ("thumb_idx", explorer.join("thumbcache_idx.db"), 20),
            ("iconcache", explorer.join("iconcache_32.db"), 30),
            ("explorer_log", explorer.join("ExplorerStartupLog.etl"), 40),
            (
                "wer_user",
                local.join(r"Microsoft\Windows\WER\ReportArchive\r1\Report.wer"),
                60,
            ),
            ("wer_system", pd.join(r"Microsoft\Windows\WER\ReportQueue\q\a.wer"), 70),
            ("dump_user", local.join(r"CrashDumps\app.exe.123.dmp"), 800),
            ("memory_dmp", windir.join("MEMORY.DMP"), 9000),
            ("d3d", local.join(r"D3DSCache\abc\shader.bin"), 111),
            ("nvidia", local.join(r"NVIDIA\DXCache\n.bin"), 222),
            (
                "chrome_cache",
                user_data.join(r"Default\Cache\Cache_Data\f_000001"),
                3000,
            ),
            ("chrome_code", user_data.join(r"Default\Code Cache\js\x"), 400),
            ("chrome_p1", user_data.join(r"Profile 1\GPUCache\data_0"), 50),
            ("chrome_shader", user_data.join(r"ShaderCache\s"), 25),
            (
                "firefox",
                local.join(r"Mozilla\Firefox\Profiles\ab.default\cache2\entries\E1"),
                700,
            ),
            ("discord", roaming.join(r"discord\Cache\Cache_Data\d"), 90),
        ];
        for (name, path, size) in files {
            let path = t.file(&path, size);
            self.files.insert(name, path);
        }
        let recent = t.recent_file(&temp.join("recent.tmp"), 70, self.real_now);
        self.files.insert("temp_recent", recent);
        let keep: Vec<(&'static str, PathBuf, usize)> = vec![
            ("cookies", user_data.join(r"Default\Network\Cookies"), 10),
            ("history", user_data.join(r"Default\History"), 10),
            ("prefs", user_data.join(r"Default\Preferences"), 10),
            ("prefs1", user_data.join(r"Profile 1\Preferences"), 10),
            ("no_profile", user_data.join(r"System Profile\Cache\Cache_Data\f"), 10),
            ("outside", self.outside.join("precious.txt"), 5000),
        ];
        for (name, path, size) in keep {
            let path = t.file(&path, size);
            self.keep.insert(name, path);
        }
        let (link, outside) = (temp.join("link-to-outside"), self.outside.clone());
        self.tree.junction(&link, &outside);
    }
}

impl Default for FakeProfile {
    fn default() -> Self {
        Self::new()
    }
}
