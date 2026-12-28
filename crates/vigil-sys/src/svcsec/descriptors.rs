//! Security descriptors of files, keys and services.

use std::collections::HashSet;
use std::path::Path;
use windows::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SUCCESS, HANDLE, HLOCAL, LocalFree,
};
use windows::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, GetNamedSecurityInfoW,
    GetSecurityInfo, SE_FILE_OBJECT, SE_OBJECT_TYPE,
};

use windows::Win32::Security::{
    ACE_HEADER, ACL, DACL_SECURITY_INFORMATION, GetAce, GetSecurityDescriptorDacl, GetSecurityDescriptorOwner,
    OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
};
use windows::Win32::System::Services::{
    CloseServiceHandle, ENUM_SERVICE_STATUS_PROCESSW, ENUM_SERVICE_TYPE, EnumServicesStatusExW, OpenSCManagerW,
    OpenServiceW, QueryServiceObjectSecurity, SC_ENUM_PROCESS_INFO, SC_HANDLE, SERVICE_QUERY_STATUS, SERVICE_STATE_ALL,
};

use crate::util::wide;
use windows::core::{BOOL, PCWSTR, PWSTR};

use super::rights::{Ace, Dacl, INHERIT_ONLY_ACE, READ_CONTROL};

/// Owns a security descriptor Windows allocated with LocalAlloc.
struct LocalSd(PSECURITY_DESCRIPTOR);

impl Drop for LocalSd {
    fn drop(&mut self) {
        if !self.0.0.is_null() {
            // SAFETY: the descriptor was allocated by the API that returned it and is freed once.
            unsafe {
                let _ = LocalFree(Some(HLOCAL(self.0.0)));
            }
        }
    }
}

fn sid_string(sid: PSID) -> String {
    let mut out = PWSTR::null();
    // SAFETY: `sid` points inside a live ACE; `out` receives a LocalAlloc'd string freed below.
    if unsafe { ConvertSidToStringSidW(sid, &mut out) }.is_err() {
        return String::new();
    }
    // SAFETY: Windows returned a NUL-terminated string.
    let text = unsafe { out.to_string() }.unwrap_or_default();
    // SAFETY: allocated by ConvertSidToStringSidW, freed once.
    unsafe {
        let _ = LocalFree(Some(HLOCAL(out.0.cast())));
    }
    text
}

/// The DACL of a security descriptor; `None` when it cannot be read.
fn sd_dacl(sd: PSECURITY_DESCRIPTOR) -> Option<Dacl> {
    let mut present = BOOL(0);
    let mut defaulted = BOOL(0);
    let mut acl: *mut ACL = std::ptr::null_mut();
    // SAFETY: `sd` is a valid descriptor for the call; the out values are locals.
    unsafe { GetSecurityDescriptorDacl(sd, &mut present, &mut acl, &mut defaulted) }.ok()?;
    if !present.as_bool() || acl.is_null() {
        return Some(Dacl::Null);
    }
    acl_entries(acl).map(Dacl::Aces)
}

/// The entries of an ACL. Object and conditional ACEs (other than the plain callback kinds) do not
/// grant or deny the rights checked here and are skipped.
fn acl_entries(acl: *const ACL) -> Option<Vec<Ace>> {
    // SAFETY: `acl` points to a valid ACL inside a live security descriptor.
    let count = unsafe { (*acl).AceCount };
    let mut out = Vec::with_capacity(count as usize);
    for index in 0..u32::from(count) {
        let mut entry: *mut core::ffi::c_void = std::ptr::null_mut();
        // SAFETY: `index` is below the ACE count; `entry` receives a pointer inside the ACL.
        unsafe { GetAce(acl, index, &mut entry) }.ok()?;
        if entry.is_null() {
            continue;
        }
        // SAFETY: every ACE starts with an ACE_HEADER.
        let header = unsafe { *(entry as *const ACE_HEADER) };
        // 0 allowed, 1 denied, 9 allowed callback, 10 denied callback: header, mask, SID.
        let allow = match header.AceType {
            0 | 9 => true,
            1 | 10 => false,
            _ => continue,
        };
        if header.AceSize < 12 {
            continue;
        }
        // SAFETY: these ACE kinds hold the access mask right after the 4-byte header and the SID
        // right after the mask, inside the ACE's declared size (checked above for the mask).
        let mask = unsafe { std::ptr::read_unaligned((entry as *const u8).add(4) as *const u32) };
        // SAFETY: as above; the SID starts at offset 8 of the ACE.
        let sid = sid_string(PSID(unsafe { (entry as *mut u8).add(8) }.cast()));
        out.push(Ace {
            allow,
            sid,
            mask,
            inherit_only: header.AceFlags & INHERIT_ONLY_ACE != 0,
        });
    }
    Some(out)
}

/// The DACL described by an SDDL string (tests build their descriptors this way).
pub fn parse_sddl(sddl: &str) -> Option<Dacl> {
    let text = wide(sddl);
    let mut sd = PSECURITY_DESCRIPTOR::default();
    // SAFETY: `text` is NUL-terminated; `sd` receives a LocalAlloc'd descriptor owned by `LocalSd`.
    unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(PCWSTR(text.as_ptr()), 1, &mut sd, None) }.ok()?;
    let owned = LocalSd(sd);
    sd_dacl(owned.0)
}

/// The owner (SID string) and DACL of an object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Descriptor {
    /// Empty when the descriptor has no owner.
    pub owner: String,
    pub dacl: Dacl,
}

fn sd_descriptor(sd: PSECURITY_DESCRIPTOR) -> Option<Descriptor> {
    let mut owner = PSID::default();
    let mut defaulted = BOOL(0);
    // SAFETY: `sd` is a valid descriptor for the call; `owner` points inside it afterwards.
    unsafe { GetSecurityDescriptorOwner(sd, &mut owner, &mut defaulted) }.ok()?;
    let owner = if owner.is_invalid() {
        String::new()
    } else {
        sid_string(owner)
    };
    Some(Descriptor {
        owner,
        dacl: sd_dacl(sd)?,
    })
}

/// The owner and DACL described by an SDDL string (tests build their descriptors this way).
pub fn parse_descriptor(sddl: &str) -> Option<Descriptor> {
    let text = wide(sddl);
    let mut sd = PSECURITY_DESCRIPTOR::default();
    // SAFETY: `text` is NUL-terminated; `sd` receives a LocalAlloc'd descriptor owned by `LocalSd`.
    unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(PCWSTR(text.as_ptr()), 1, &mut sd, None) }.ok()?;
    let owned = LocalSd(sd);
    sd_descriptor(owned.0)
}

/// The owner and DACL of a file or folder; `None` when they cannot be read. Windows follows a
/// junction at `path`, so callers that care refuse reparse points first.
pub fn file_descriptor(path: &Path) -> Option<Descriptor> {
    let text = wide(&path.to_string_lossy());
    let mut sd = PSECURITY_DESCRIPTOR::default();
    // SAFETY: `text` is NUL-terminated; the descriptor returned in `sd` is owned (and freed) by
    // `LocalSd`. Reading a descriptor changes nothing.
    let status = unsafe {
        GetNamedSecurityInfoW(
            PCWSTR(text.as_ptr()),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            None,
            None,
            None,
            None,
            &mut sd,
        )
    };
    if status != ERROR_SUCCESS {
        return None;
    }
    let owned = LocalSd(sd);
    sd_descriptor(owned.0)
}

/// The owner and DACL of an open file or folder (the handle needs `READ_CONTROL`). Unlike
/// [`file_descriptor`], nothing is looked up by name, so a link swapped in afterwards changes nothing.
pub fn handle_descriptor(handle: HANDLE) -> Option<Descriptor> {
    let mut sd = PSECURITY_DESCRIPTOR::default();
    // SAFETY: the caller keeps `handle` open for the call; the descriptor returned in `sd` is
    // owned (and freed) by `LocalSd`. Reading a descriptor changes nothing.
    let status = unsafe {
        GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            None,
            None,
            None,
            None,
            Some(&mut sd),
        )
    };
    if status != ERROR_SUCCESS {
        return None;
    }
    let owned = LocalSd(sd);
    sd_descriptor(owned.0)
}

/// The DACL of a file, folder or registry key (`MACHINE\SYSTEM\...` for keys).
pub(super) fn named_dacl(name: &str, kind: SE_OBJECT_TYPE) -> Option<Dacl> {
    let text = wide(name);
    let mut sd = PSECURITY_DESCRIPTOR::default();
    // SAFETY: `text` is NUL-terminated; only the DACL is requested and the descriptor returned in
    // `sd` is owned (and freed) by `LocalSd`. Reading a descriptor changes nothing.
    let status = unsafe {
        GetNamedSecurityInfoW(
            PCWSTR(text.as_ptr()),
            kind,
            DACL_SECURITY_INFORMATION,
            None,
            None,
            None,
            None,
            &mut sd,
        )
    };
    if status != ERROR_SUCCESS {
        return None;
    }
    let owned = LocalSd(sd);
    sd_dacl(owned.0)
}

pub(super) struct ScHandle(SC_HANDLE);

impl Drop for ScHandle {
    fn drop(&mut self) {
        // SAFETY: the handle came from OpenSCManagerW/OpenServiceW and is closed once.
        unsafe {
            let _ = CloseServiceHandle(self.0);
        }
    }
}

pub(super) fn manager(access: u32) -> Option<ScHandle> {
    // SAFETY: plain call; the handle is owned by `ScHandle`.
    unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), access) }
        .ok()
        .map(ScHandle)
}

/// The DACL of a service object; `None` when it cannot be read.
pub(super) fn service_dacl(manager: &ScHandle, name: &str) -> Option<Dacl> {
    let text = wide(name);
    // SAFETY: `text` is NUL-terminated; READ_CONTROL only reads the descriptor.
    let service = ScHandle(unsafe { OpenServiceW(manager.0, PCWSTR(text.as_ptr()), READ_CONTROL) }.ok()?);
    let mut needed = 0u32;
    // SAFETY: a size query with no buffer.
    let _ = unsafe { QueryServiceObjectSecurity(service.0, DACL_SECURITY_INFORMATION.0, None, 0, &mut needed) };
    if needed == 0 || needed > 64 * 1024 {
        return None;
    }
    // 8-byte aligned storage for the self-relative descriptor.
    let mut buffer = vec![0u64; (needed as usize).div_ceil(8)];
    // SAFETY: the buffer holds `needed` bytes and outlives the parsing below.
    unsafe {
        QueryServiceObjectSecurity(
            service.0,
            DACL_SECURITY_INFORMATION.0,
            Some(PSECURITY_DESCRIPTOR(buffer.as_mut_ptr().cast())),
            needed,
            &mut needed,
        )
    }
    .ok()?;
    sd_dacl(PSECURITY_DESCRIPTOR(buffer.as_mut_ptr().cast()))
}

/// How the Service Control Manager answers for a name found in the registry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Presence {
    /// It can be opened: listed.
    Listed,
    /// It exists but its security descriptor refuses even a status query.
    Denied,
    /// The SCM does not know it: written to the registry after Windows started, without the SCM.
    Unknown,
    /// Another error.
    Error,
}

pub(super) fn presence(manager: &ScHandle, name: &str) -> Presence {
    let text = wide(name);
    // SAFETY: `text` is NUL-terminated; the handle (if any) is closed right away.
    match unsafe { OpenServiceW(manager.0, PCWSTR(text.as_ptr()), SERVICE_QUERY_STATUS) } {
        Ok(handle) => {
            drop(ScHandle(handle));
            Presence::Listed
        }
        Err(e) if e.code() == ERROR_ACCESS_DENIED.to_hresult() => Presence::Denied,
        Err(e) if e.code() == ERROR_SERVICE_DOES_NOT_EXIST.to_hresult() => Presence::Unknown,
        Err(_) => Presence::Error,
    }
}

/// The names (lower case) of every service and driver the SCM lists to this account.
pub(super) fn listed_services(manager: &ScHandle) -> Option<HashSet<String>> {
    // SERVICE_TYPE_ALL includes user and package services; older systems only know the first six
    // bits.
    for kind in [0x3FF_u32, 0x3F] {
        if let Some(names) = enumerate(manager, ENUM_SERVICE_TYPE(kind)) {
            return Some(names);
        }
    }
    None
}

fn enumerate(manager: &ScHandle, kind: ENUM_SERVICE_TYPE) -> Option<HashSet<String>> {
    let mut buffer: Vec<u64> = vec![0; 256 * 1024 / 8];
    let mut names = HashSet::new();
    let mut resume = 0u32;
    for _ in 0..64 {
        let (mut needed, mut count) = (0u32, 0u32);
        let bytes = buffer.len() * 8;
        // SAFETY: the buffer is writable for `bytes` bytes and 8-byte aligned; out values are locals.
        let result = unsafe {
            EnumServicesStatusExW(
                manager.0,
                SC_ENUM_PROCESS_INFO,
                kind,
                SERVICE_STATE_ALL,
                Some(std::slice::from_raw_parts_mut(buffer.as_mut_ptr().cast::<u8>(), bytes)),
                &mut needed,
                &mut count,
                Some(&mut resume),
                None,
            )
        };
        // SAFETY: the buffer starts with `count` entries whose strings point inside it.
        let entries = unsafe {
            std::slice::from_raw_parts(buffer.as_ptr().cast::<ENUM_SERVICE_STATUS_PROCESSW>(), count as usize)
        };
        for entry in entries {
            // SAFETY: a NUL-terminated string inside the buffer.
            if let Ok(name) = unsafe { entry.lpServiceName.to_string() } {
                names.insert(name.to_lowercase());
            }
        }
        match result {
            Ok(()) => return Some(names),
            Err(e) if e.code() == windows::Win32::Foundation::ERROR_MORE_DATA.to_hresult() => {
                if needed as usize > bytes {
                    buffer = vec![0; (needed as usize).div_ceil(8) + 1024];
                }
            }
            Err(_) => return None,
        }
    }
    None
}
