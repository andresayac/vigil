//! Runs the embedded PowerShell collectors: through standard input and output, without a window, in a
//! process tree that ends with the scan.

use crate::lenient::{last, strip};
use crate::ntpath::WINDIR;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, mpsc};
use std::time::{Duration, Instant};
use vigil_i18n::tr;

pub(super) const SCRIPTS: &[(&str, &str)] = &[
    ("_common", include_str!("../../ps/_common.ps1")),
    ("events", include_str!("../../ps/events.ps1")),
];

/// The line each collector uses to load the shared helpers; replaced by the helpers themselves.
pub(super) const INCLUDE_LINE: &str = ". \"$PSScriptRoot\\_common.ps1\"";

/// The marker in front of a collector's result on its standard output.
const RESULT_MARKER: &[u8] = b"VIGIL-JSON:";

/// A mark on the collectors' own command line and scripts (`VigilCollector-<hash of the
/// scripts>`): events.ps1 leaves PowerShell activity that carries it out of the findings.
pub(crate) fn self_mark() -> String {
    static MARK: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    MARK.get_or_init(|| {
        let mut digest = Sha256::new();
        for (name, body) in SCRIPTS {
            digest.update(name.as_bytes());
            digest.update(body.as_bytes());
        }
        let tag: String = digest.finalize().iter().take(6).map(|b| format!("{b:02x}")).collect();
        format!("VigilCollector-{tag}")
    })
    .clone()
}

/// The text of one collector with the shared helpers in place of its include line.
pub(super) fn collector_text(script: &str) -> Result<String, String> {
    let body = SCRIPTS
        .iter()
        .find(|(name, _)| *name == script)
        .map(|(_, body)| *body)
        .ok_or_else(|| tr!("could not prepare the collectors: {0}", script))?;
    let common = SCRIPTS
        .iter()
        .find(|(name, _)| *name == "_common")
        .map(|(_, body)| *body)
        .unwrap_or_default();
    if !body.contains(INCLUDE_LINE) {
        return Err(tr!("could not prepare the collectors: {0}", script));
    }
    Ok(format!("# {}\n{}", self_mark(), body.replacen(INCLUDE_LINE, common, 1)))
}

/// The `-Command` that runs a collector from standard input (ASCII). Named values arrive as
/// `PC_ARG_<name>` environment variables and become the script's parameters. Single quotes only:
/// the text travels as one command-line argument.
pub(super) fn bootstrap() -> String {
    format!(
        "$VigilMark='{mark}';$t=[Console]::In.ReadToEnd();$a=@{{}};\
         Get-ChildItem Env:PC_ARG_* | ForEach-Object {{$a[$_.Name.Substring(7)]=$_.Value}};\
         $null=& ([scriptblock]::Create($t)) @a",
        mark = self_mark(),
    )
}

/// The arguments Vigil starts every collector with, after PowerShell's path.
const COLLECTOR_FLAGS: [&str; 6] = [
    "-NoLogo",
    "-NoProfile",
    "-NonInteractive",
    "-ExecutionPolicy",
    "Bypass",
    "-Command",
];

/// What events.ps1 leaves out as Vigil's own: SHA-256 (hex) of the collectors' exact command line
/// (after PowerShell's path, with an empty mark) and of the exact text of the bootstrap and of
/// every collector as PowerShell compiles it (line ends as LF, trailing blanks removed), and the
/// same of the published versions whose events a log may still hold.
pub(super) fn own_hashes() -> Vec<String> {
    let hash = |text: &str| {
        let normal = text.replace("\r\n", "\n");
        let digest = Sha256::digest(normal.trim_end().as_bytes());
        digest.iter().map(|b| format!("{b:02x}")).collect::<String>()
    };
    let command = format!("{} {}", COLLECTOR_FLAGS.join(" "), bootstrap()).replace(&self_mark(), "");
    let mut out = vec![hash(&command), hash(&bootstrap())];
    for (name, _) in SCRIPTS.iter().filter(|(name, _)| *name != "_common") {
        if let Ok(text) = collector_text(name) {
            out.push(hash(&text));
        }
    }
    out.extend(PUBLISHED_HASHES.iter().map(|h| (*h).to_string()));
    out
}

/// [`own_hashes`] of the published versions, for the weeks their events stay in the log. When a
/// release changes a script or the bootstrap, the ones of the release before it are added here
/// (`cargo test -p vigil-scan --lib own_hashes -- --nocapture` at its tag prints them).
const PUBLISHED_HASHES: [&str; 9] = [
    // 2.6.0: command line, bootstrap, events, network, processes, services, signatures, system, tasks.
    "bf8a3939deea050666c6ffbc463ac3bf167514eb4a792486d674d834358d1991",
    "eddf3d34ce7f2c0a388ed595523202f46281f1f8d61107d9ef3a081a1ced55f3",
    "160dd1451b9faba66f124e981e00ee3f4e89ccf3a6e3a5596d428d8559724616",
    "65fcc164cbf7b0a1403b89dbcbc71f11ce4f1a413298a34cf998ea67c86d87c2",
    "587da1aa58b7970d641f86ec12c93df7fe042e700300f660f09561d8807530c6",
    "d2dc6636b7903d0dba0525df2a8a3f508996613826c648b95beb7e73c454d81f",
    "924ddb1dfd7290abe7ad48fd2706fccb6d53d027ec97d0c78f6dcb1729efe409",
    "31e382b57f2ee8005fa47639f131304dabe2e7906933bd0257ec51fb5b6ee28f",
    "46daa8d765bb888cb3caadf5c3d8684be85f4959047d56672cbda1b7aae0774a",
];

/// The collectors of the versions that ran them as files, from `%TEMP%\vigil-scan`, are left out
/// only when they ran before this date: a program imitating them now is reported, and events
/// cannot be backdated.
pub(super) const FILE_COLLECTORS_BEFORE: &str = "2026-11-24T00:00:00Z";

/// The JSON of a collector's result: the last line of its standard output that starts with the
/// marker. The result is one line, so the marker further along it is only text it quotes (a script
/// in the event log can contain it, and must not hide the rest of the log).
pub(super) fn result_json(stdout: &[u8]) -> Option<&[u8]> {
    let json = stdout
        .split(|&b| b == b'\n')
        .rev()
        .find_map(|line| line.strip_prefix(RESULT_MARKER))?;
    Some(json.strip_suffix(b"\r").unwrap_or(json))
}

/// Absolute path of Windows PowerShell (never resolved through PATH or the current directory).
pub(crate) fn powershell_path() -> PathBuf {
    // A 32-bit process on 64-bit Windows would see the 32-bit PowerShell and a redirected System32.
    let sysnative = Path::new(&*WINDIR).join("Sysnative");
    let native = if cfg!(target_pointer_width = "32") && sysnative.is_dir() {
        "Sysnative"
    } else {
        "System32"
    };
    Path::new(&*WINDIR)
        .join(native)
        .join("WindowsPowerShell")
        .join("v1.0")
        .join("powershell.exe")
}

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

pub(crate) fn hide_window(command: &mut Command) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    #[cfg(not(windows))]
    let _ = (command, CREATE_NO_WINDOW);
}

/// Output of a finished child process.
pub(crate) struct Finished {
    pub(crate) code: Option<i32>,
    pub(crate) stdout: Vec<u8>,
    pub(crate) stderr: Vec<u8>,
}

/// Why a child process did not finish.
pub(crate) enum ChildError {
    Spawn(std::io::Error),
    Timeout,
    Cancelled,
}

/// How long the pipe readers may take to finish once the child has exited or been killed. A
/// grandchild that kept the pipes open (and escaped the job) cannot hold the caller forever.
const READER_GRACE: Duration = Duration::from_secs(3);

/// A Windows job object holding a child and everything it starts. Ending it (or dropping it, as
/// the job kills its processes when its last handle closes) ends the whole tree: a `.cmd` shim
/// that starts `node`, which starts the real agent, is stopped as one.
struct ProcessTree {
    #[cfg(windows)]
    job: Option<windows::Win32::Foundation::HANDLE>,
}

impl ProcessTree {
    #[cfg(windows)]
    fn adopt(child: &std::process::Child) -> Self {
        use std::os::windows::io::AsRawHandle;
        use windows::Win32::Foundation::{CloseHandle, HANDLE};
        use windows::Win32::System::JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation, SetInformationJobObject,
        };
        // SAFETY: an unnamed job with default security; the handle is owned by the returned value.
        let Ok(job) = (unsafe { CreateJobObjectW(None, None) }) else {
            return Self { job: None };
        };
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        // SAFETY: `limits` is a valid JOBOBJECT_EXTENDED_LIMIT_INFORMATION of the size passed.
        let set = unsafe {
            SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                std::ptr::from_ref(&limits).cast(),
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        };
        // SAFETY: the child's process handle stays valid while `child` is alive (it is borrowed).
        let assigned = set.is_ok() && unsafe { AssignProcessToJobObject(job, HANDLE(child.as_raw_handle())) }.is_ok();
        if !assigned {
            // SAFETY: `job` came from CreateJobObjectW above and is closed once.
            unsafe {
                let _ = CloseHandle(job);
            }
            return Self { job: None };
        }
        Self { job: Some(job) }
    }

    #[cfg(not(windows))]
    fn adopt(_: &std::process::Child) -> Self {
        Self {}
    }

    /// Ends every process in the tree.
    fn kill(&self) {
        #[cfg(windows)]
        if let Some(job) = self.job {
            // SAFETY: `job` is the open job handle this value owns.
            unsafe {
                let _ = windows::Win32::System::JobObjects::TerminateJobObject(job, 1);
            }
        }
    }
}

impl Drop for ProcessTree {
    fn drop(&mut self) {
        #[cfg(windows)]
        if let Some(job) = self.job.take() {
            // SAFETY: closes the job handle this value owns, once; KILL_ON_JOB_CLOSE ends any process
            // of the tree that is still running.
            unsafe {
                let _ = windows::Win32::Foundation::CloseHandle(job);
            }
        }
    }
}

/// What a child writes to one of its pipes, read on a thread of its own as it arrives: a pipe some
/// other process keeps open delays the end, but does not lose what was already written.
pub(super) struct Output {
    read: Arc<Mutex<Vec<u8>>>,
    ended: mpsc::Receiver<()>,
}

impl Output {
    pub(super) fn read(pipe: Option<impl Read + Send + 'static>) -> Self {
        let read = Arc::new(Mutex::new(Vec::new()));
        let (send, ended) = mpsc::channel();
        if let Some(mut pipe) = pipe {
            let into = Arc::clone(&read);
            std::thread::spawn(move || {
                let mut chunk = vec![0u8; 64 * 1024];
                while let Ok(n) = pipe.read(&mut chunk)
                    && n > 0
                {
                    into.lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .extend_from_slice(&chunk[..n]);
                }
                let _ = send.send(());
            });
        }
        Self { read, ended }
    }

    /// Everything written, waiting `grace` at most for the pipe to close.
    pub(super) fn finish(self, grace: Duration) -> Vec<u8> {
        let _ = self.ended.recv_timeout(grace);
        std::mem::take(&mut self.read.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

/// Runs a command with an optional stdin text, a timeout and cancellation. The child and every
/// process it starts run in one job: on timeout or cancellation the whole tree is ended, and once
/// the child exits anything it left running is ended too. Reading its output never waits more
/// than [`READER_GRACE`] after that.
pub(crate) fn run_child(
    mut command: Command,
    input: Option<&str>,
    timeout: Duration,
    cancel: &AtomicBool,
) -> Result<Finished, ChildError> {
    command
        .stdin(if input.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    hide_window(&mut command);
    let mut child = command.spawn().map_err(ChildError::Spawn)?;
    let tree = ProcessTree::adopt(&child);
    let writer = input.zip(child.stdin.take()).map(|(text, mut stdin)| {
        let text = text.to_string();
        std::thread::spawn(move || {
            use std::io::Write;
            let _ = stdin.write_all(text.as_bytes());
        })
    });
    let stdout = Output::read(child.stdout.take());
    let stderr = Output::read(child.stderr.take());
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Ok(status),
            Ok(None) => {}
            Err(error) => break Err(ChildError::Spawn(error)),
        }
        if cancel.load(Ordering::Relaxed) {
            break Err(ChildError::Cancelled);
        }
        if Instant::now() >= deadline {
            break Err(ChildError::Timeout);
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    if status.is_err() {
        tree.kill();
        let _ = child.kill();
        let _ = child.wait();
    }
    // Whatever the child left running (it exited, or was ended above) goes with the job, so the
    // pipes close and the readers finish.
    tree.kill();
    drop(tree);
    if let Some(writer) = writer {
        let _ = writer.join();
    }
    let (stdout, stderr) = (stdout.finish(READER_GRACE), stderr.finish(READER_GRACE));
    let status = status?;
    Ok(Finished {
        code: status.code(),
        stdout,
        stderr,
    })
}

/// Text of a UTF-8 file without its byte-order mark.
pub(crate) fn read_text(path: &Path) -> std::io::Result<String> {
    let bytes = fs::read(path)?;
    let bytes = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&bytes);
    Ok(String::from_utf8_lossy(bytes).into_owned())
}

/// Runs one collector and returns the JSON it prints. The script goes through PowerShell's
/// standard input and the result comes back on its standard output, so nothing is written to a
/// folder: an elevated scan runs exactly the script built into Vigil, and its result cannot be
/// swapped on the way. `params` become the script's named parameters (through
/// environment variables, never inside the script text).
pub(super) fn run_collector(
    script: &str,
    params: &[(&str, String)],
    timeout: u64,
    cancel: &AtomicBool,
) -> Result<Value, String> {
    let payload = collector_text(script)?;
    let mut command = Command::new(powershell_path());
    // The child environment first: elevated, only what Windows reports (a `COR_PROFILER` DLL
    // named by the user's environment would otherwise load into this elevated PowerShell).
    #[cfg(windows)]
    vigil_sys::paths::apply_child_env(&mut command);
    // -ExecutionPolicy only affects this child process: without it, the "Restricted" policy
    // prevents loading the Windows modules the collectors use.
    command.args(COLLECTOR_FLAGS).arg(bootstrap());
    for (name, _) in std::env::vars_os() {
        if name.to_string_lossy().to_uppercase().starts_with("PC_ARG_") {
            command.env_remove(name);
        }
    }
    for (name, value) in params {
        command.env(format!("PC_ARG_{name}"), value);
    }
    // Windows' own module folder and folders: a module in the user's Documents could otherwise
    // replace the cmdlets the collectors call.
    #[cfg(windows)]
    for (name, value) in vigil_sys::paths::powershell_env() {
        command.env(name, value);
    }
    let finished = match run_child(command, Some(&payload), Duration::from_secs(timeout), cancel) {
        Ok(finished) => finished,
        Err(ChildError::Timeout) => return Err(tr!("{0}: timed out after {1}s", script, timeout)),
        Err(ChildError::Cancelled) => return Err(format!("{script}: cancelled")),
        Err(ChildError::Spawn(error)) => return Err(tr!("{0}: could not run PowerShell ({1})", script, error)),
    };
    let Some(json) = result_json(&finished.stdout) else {
        let detail = if finished.stderr.is_empty() {
            &finished.stdout
        } else {
            &finished.stderr
        };
        let detail = String::from_utf8_lossy(detail);
        let code = finished.code.map_or_else(|| "?".to_string(), |c| c.to_string());
        return Err(tr!(
            "{0}: no output (exit code {1}). {2}",
            script,
            code,
            last(strip(&detail), 600)
        ));
    };
    let text = String::from_utf8_lossy(json);
    serde_json::from_str(&text).map_err(|e| tr!("{0}: invalid JSON ({1})", script, e))
}
