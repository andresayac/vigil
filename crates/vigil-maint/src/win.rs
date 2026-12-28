//! What the modules share: the file primitives of `vigil_sys::files` and hidden child processes.

use std::io::{Read, Write};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use crate::error::{MaintError, MaintErrorKind};
use vigil_i18n::tr;

pub(crate) use vigil_sys::files::*;

/// Windows PowerShell by absolute path, never resolved through PATH or the current folder. A
/// 32-bit process on 64-bit Windows would get the redirected 32-bit System32: use Sysnative.
pub(crate) fn powershell_path() -> PathBuf {
    let windir = vigil_sys::paths::windows_dir();
    let native = if cfg!(target_pointer_width = "32") && windir.join("Sysnative").is_dir() {
        "Sysnative"
    } else {
        "System32"
    };
    windir
        .join(native)
        .join("WindowsPowerShell")
        .join("v1.0")
        .join("powershell.exe")
}

/// Output of a hidden child process.
pub(crate) struct Output {
    pub code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Runs a program without a window, feeding `stdin`, and kills it after `timeout`.
pub(crate) fn run_hidden(
    program: &Path,
    args: &[&str],
    env: &[(&str, &str)],
    stdin: Option<&[u8]>,
    timeout: Duration,
) -> Result<Output, MaintError> {
    let mut command = Command::new(program);
    // The child environment first: elevated, only what Windows reports, so a profiler DLL the
    // user's environment names never loads into the tool with administrator rights.
    vigil_sys::paths::apply_child_env(&mut command);
    command
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // PowerShell gets Windows' own module folder and folders, whatever the user's environment
    // says: a module in the user's Documents could otherwise replace the cmdlets it calls.
    let is_powershell = program
        .file_name()
        .is_some_and(|n| n.to_string_lossy().eq_ignore_ascii_case("powershell.exe"));
    if is_powershell {
        for (name, value) in vigil_sys::paths::powershell_env() {
            command.env(name, value);
        }
    }
    for (name, value) in env {
        command.env(name, value);
    }
    let name = program
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let mut child = command
        .spawn()
        .map_err(|e| MaintError::new(MaintErrorKind::Collector, tr!("could not run {0}: {1}", name, e)))?;
    if let (Some(data), Some(mut pipe)) = (stdin, child.stdin.take()) {
        let data = data.to_vec();
        thread::spawn(move || {
            let _ = pipe.write_all(&data);
        });
    }
    let mut out_pipe = child.stdout.take();
    let mut err_pipe = child.stderr.take();
    let out_reader = thread::spawn(move || {
        let mut buffer = Vec::new();
        if let Some(pipe) = out_pipe.as_mut() {
            let _ = pipe.read_to_end(&mut buffer);
        }
        buffer
    });
    let err_reader = thread::spawn(move || {
        let mut buffer = Vec::new();
        if let Some(pipe) = err_pipe.as_mut() {
            let _ = pipe.read_to_end(&mut buffer);
        }
        buffer
    });
    let deadline = Instant::now() + timeout;
    let code = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status.code(),
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(MaintError::new(
                    MaintErrorKind::Collector,
                    tr!("{0} did not finish within {1} seconds", name, timeout.as_secs()),
                ));
            }
            Ok(None) => thread::sleep(Duration::from_millis(25)),
            Err(e) => {
                return Err(MaintError::new(MaintErrorKind::Collector, format!("{name}: {e}")));
            }
        }
    };
    let stdout = out_reader.join().unwrap_or_default();
    let stderr = err_reader.join().unwrap_or_default();
    Ok(Output { code, stdout, stderr })
}
