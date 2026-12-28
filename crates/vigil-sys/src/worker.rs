//! Work on a thread of its own: a time limit for what Windows may never answer, and COM for what
//! needs it without touching the caller's thread.

use std::sync::mpsc;
use std::time::Duration;

use windows::Win32::System::Com::{
    COINIT, COINIT_APARTMENTTHREADED, COINIT_MULTITHREADED, CoInitializeEx, CoUninitialize,
};

/// COM on the current thread for as long as this value lives. Declare it first: every interface
/// must be released before it goes.
pub(crate) struct Com(bool);

impl Com {
    pub(crate) fn multithreaded() -> Self {
        Self::start(COINIT_MULTITHREADED)
    }

    pub(crate) fn apartment() -> Self {
        Self::start(COINIT_APARTMENTTHREADED)
    }

    fn start(model: COINIT) -> Self {
        // SAFETY: initializes COM for this thread only; `drop` balances it when it succeeded.
        Self(unsafe { CoInitializeEx(None, model) }.is_ok())
    }
}

impl Drop for Com {
    fn drop(&mut self) {
        if self.0 {
            // SAFETY: balances the successful CoInitializeEx of `start`, on the same thread (the
            // value is never sent to another one).
            unsafe { CoUninitialize() };
        }
    }
}

/// Why a worker gave no answer.
pub(crate) enum NoAnswer {
    NotStarted(std::io::Error),
    Timeout,
    /// It ended without answering.
    Failed,
}

/// Starts `work` on its own thread; the receiver gets its result (nothing when it could not start).
pub(crate) fn background<T: Send + 'static>(
    name: &str,
    work: impl FnOnce() -> T + Send + 'static,
) -> mpsc::Receiver<T> {
    start(name, work).unwrap_or_else(|_| mpsc::channel().1)
}

/// Runs `work` on its own thread and waits for it, `timeout` at most. A worker that does not answer
/// in time is left to end by itself.
pub(crate) fn run<T: Send + 'static>(
    name: &str,
    timeout: Duration,
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, NoAnswer> {
    start(name, work)
        .map_err(NoAnswer::NotStarted)?
        .recv_timeout(timeout)
        .map_err(|e| match e {
            mpsc::RecvTimeoutError::Timeout => NoAnswer::Timeout,
            mpsc::RecvTimeoutError::Disconnected => NoAnswer::Failed,
        })
}

fn start<T: Send + 'static>(
    name: &str,
    work: impl FnOnce() -> T + Send + 'static,
) -> std::io::Result<mpsc::Receiver<T>> {
    let (tx, rx) = mpsc::channel();
    std::thread::Builder::new().name(name.to_string()).spawn(move || {
        let _ = tx.send(work());
    })?;
    Ok(rx)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_worker_answers_is_late_or_fails() {
        assert!(matches!(
            run("vigil-test", Duration::from_secs(10), || {
                let _com = Com::multithreaded();
                7
            }),
            Ok(7)
        ));
        let late = run("vigil-test", Duration::from_millis(20), || {
            std::thread::sleep(Duration::from_millis(400));
        });
        assert!(matches!(late, Err(NoAnswer::Timeout)));
        let failed = run("vigil-test", Duration::from_secs(10), || {
            // Ends the worker without an answer, without a panic message in the test's output.
            std::panic::resume_unwind(Box::new(()));
        });
        assert!(matches!(failed, Err(NoAnswer::Failed)));
    }
}
