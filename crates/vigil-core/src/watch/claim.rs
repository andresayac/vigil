//! One copy of Vigil watches: named mutexes decide which.

use std::sync::atomic::{AtomicBool, Ordering};

/// What happened when this copy asked for the watch's named mutex.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Claim {
    /// It was free: this copy watches.
    Created,
    /// Another program holds the name (or it can't be opened).
    Taken,
}

/// Whether a copy that found the mutex taken watches anyway, under the fallback name: only when no
/// other copy of this Vigil is running, i.e. the name is held by some other program (squatting it
/// would otherwise silence the watch for good).
pub fn watch_anyway(claim: Claim, another_vigil: bool) -> bool {
    claim == Claim::Taken && !another_vigil
}

/// Holds the named mutex that makes this copy the one that watches (and shows the tray icon).
/// Another copy of Vigil (elevated or not) finds it taken. The mutex grants access to SYSTEM,
/// Administrators and this user only. When the name is taken but no other copy of this Vigil is
/// running, another program holds it: this copy says so and watches under a fallback name for its
/// integrity level, so a squatter cannot stop the watch.
pub fn claim_watch() -> bool {
    use windows::core::w;
    static HELD: AtomicBool = AtomicBool::new(false);
    if HELD.load(Ordering::Acquire) {
        return true;
    }
    if create_watch_mutex(w!("Local\\Vigil.Watch")) == Claim::Created {
        HELD.store(true, Ordering::Release);
        return true;
    }
    if !watch_anyway(Claim::Taken, another_vigil_running()) {
        return false;
    }
    eprintln!("the watch's name is held by a program that is not Vigil; watching under a fallback name");
    let elevated = vigil_sys::elevation::is_elevated();
    let private = if elevated { create_private_watch_mutex() } else { None };
    let standard = if elevated {
        Claim::Taken
    } else {
        create_watch_mutex(w!("Local\\Vigil.Watch.Standard"))
    };
    let watching = watch_after_squat(elevated, private, standard);
    if watching {
        HELD.store(true, Ordering::Release);
    }
    watching
}

/// After the shared name turned out to be held by another program: whether this copy watches.
/// An elevated copy uses a mutex in a private namespace only administrators can create (`private`;
/// a program without rights cannot take that name first), and watches anyway when even that can't
/// be made (`None`): a squatter never stops the elevated watch. A copy without rights uses its own
/// fallback name (`standard`).
pub fn watch_after_squat(elevated: bool, private: Option<Claim>, standard: Claim) -> bool {
    if elevated {
        private != Some(Claim::Taken)
    } else {
        standard == Claim::Created
    }
}

/// The elevated copy's watch mutex, inside a private namespace whose boundary is the
/// Administrators group: only a process with that group enabled can create or open it, so a
/// program running with the user's normal rights cannot create the name first. `None` when the
/// namespace can't be made. The namespace and the mutex stay open for the life of the process.
fn create_private_watch_mutex() -> Option<Claim> {
    use windows::Win32::Foundation::{ERROR_ALREADY_EXISTS, GetLastError, HLOCAL, LocalFree};
    use windows::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
    use windows::Win32::Security::{
        CreateWellKnownSid, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES, WinBuiltinAdministratorsSid,
    };
    use windows::Win32::System::Threading::{
        AddSIDToBoundaryDescriptor, CreateBoundaryDescriptorW, CreateMutexW, CreatePrivateNamespaceW,
        OpenPrivateNamespaceW,
    };
    use windows::core::w;
    // SECURITY_MAX_SID_SIZE.
    let mut sid = [0u8; 68];
    let mut size = sid.len() as u32;
    // SAFETY: `sid` is writable for `size` bytes; a built-in group needs no domain SID.
    unsafe {
        CreateWellKnownSid(
            WinBuiltinAdministratorsSid,
            None,
            Some(PSID(sid.as_mut_ptr().cast())),
            &mut size,
        )
    }
    .ok()?;
    // SAFETY: a static NUL-terminated name. The descriptor is kept for the life of the process,
    // which the namespace needs.
    let mut boundary = unsafe { CreateBoundaryDescriptorW(w!("Vigil.Watch"), 0) };
    if boundary.is_invalid() {
        return None;
    }
    // SAFETY: `boundary` is the descriptor just created; the API copies the SID from `sid`.
    unsafe { AddSIDToBoundaryDescriptor(&mut boundary, PSID(sid.as_mut_ptr().cast())) }.ok()?;
    let text: Vec<u16> = "D:P(A;;GA;;;SY)(A;;GA;;;BA)"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut sd = PSECURITY_DESCRIPTOR::default();
    // SAFETY: `text` is NUL-terminated; the descriptor is LocalAlloc'd and freed below.
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(windows::core::PCWSTR(text.as_ptr()), 1, &mut sd, None)
    }
    .ok()?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.0,
        bInheritHandle: false.into(),
    };
    // SAFETY: `attributes` and the boundary live for the call; the alias is static.
    let mut namespace =
        unsafe { CreatePrivateNamespaceW(Some(&attributes), boundary.0.cast_const(), w!("VigilWatch")) };
    if namespace.is_invalid() {
        // Another elevated copy made it first (the same boundary): open it.
        // SAFETY: as above.
        namespace = unsafe { OpenPrivateNamespaceW(boundary.0.cast_const(), w!("VigilWatch")) };
    }
    // SAFETY: the descriptor came from the conversion above and is freed once.
    unsafe {
        let _ = LocalFree(Some(HLOCAL(sd.0)));
    }
    if namespace.is_invalid() {
        return None;
    }
    // SAFETY: a static name in the private namespace; the handle is kept when the mutex is created.
    let handle = unsafe { CreateMutexW(None, false, w!("VigilWatch\\Watch")) };
    // SAFETY: reads this thread's last error, set by CreateMutexW above.
    let existed = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
    match handle {
        Ok(handle) if !handle.is_invalid() && !existed => Some(Claim::Created),
        Ok(_) => Some(Claim::Taken),
        Err(_) => None,
    }
}

/// Creates the named mutex with a DACL for SYSTEM, Administrators and this user; the handle is
/// kept open for the life of the process on purpose (closing it would let another copy watch).
fn create_watch_mutex(name: windows::core::PCWSTR) -> Claim {
    use windows::Win32::Foundation::{ERROR_ALREADY_EXISTS, GetLastError, HLOCAL, LocalFree};
    use windows::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
    use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows::Win32::System::Threading::CreateMutexW;
    let user = vigil_sys::accounts::token_user_sid().unwrap_or_default();
    let sddl = if user.starts_with("S-1-") {
        format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{user})")
    } else {
        "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;IU)".to_string()
    };
    let text: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
    let mut sd = PSECURITY_DESCRIPTOR::default();
    // SAFETY: `text` is NUL-terminated; the descriptor is LocalAlloc'd and freed below.
    let converted = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(windows::core::PCWSTR(text.as_ptr()), 1, &mut sd, None)
    };
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.0,
        bInheritHandle: false.into(),
    };
    // SAFETY: the name is a static NUL-terminated string; `attributes` (and its descriptor) live
    // for the call. The handle is deliberately never closed when the mutex is created.
    let handle = unsafe {
        CreateMutexW(
            converted.is_ok().then_some(std::ptr::from_ref(&attributes)),
            false,
            name,
        )
    };
    // SAFETY: GetLastError reads this thread's last error, set by CreateMutexW above.
    let existed = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
    if converted.is_ok() {
        // SAFETY: the descriptor came from the conversion above and is freed once.
        unsafe {
            let _ = LocalFree(Some(HLOCAL(sd.0)));
        }
    }
    match handle {
        Ok(handle) if !handle.is_invalid() && !existed => Claim::Created,
        Ok(handle) => {
            if !handle.is_invalid() {
                // SAFETY: the handle was just returned by CreateMutexW and is not used again.
                let _ = unsafe { windows::Win32::Foundation::CloseHandle(handle) };
            }
            Claim::Taken
        }
        // Access denied: a copy (or a program) with other rights created it.
        Err(_) => Claim::Taken,
    }
}

/// Another process runs this same `vigil.exe` (same path).
fn another_vigil_running() -> bool {
    let Ok(exe) = std::env::current_exe() else { return true };
    let own = std::process::id();
    vigil_actions::find_processes(Some(&exe.to_string_lossy()), &[], &[], None)
        .iter()
        .any(|p| p.pid != own)
}
