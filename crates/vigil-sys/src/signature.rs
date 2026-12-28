//! The digital signature of a file, with its version information: who signed it, whether Windows
//! trusts that signature, and whether the file is part of Windows. Read-only, on this computer.
//!
//! Windows signs most of its own files in catalogs rather than in the files themselves, so asking
//! `WinVerifyTrust` about the file alone is not enough. `WTGetSignatureInfo` looks in both places: it
//! is what `Get-AuthenticodeSignature` calls, and the answers here are the same ones, with the same
//! words (`Valid`, `NotSigned`, `HashMismatch`…). It has no public header, so it is looked up when
//! needed; without it only the signature inside the file counts.

use std::fs::{File, Metadata};
use std::io::ErrorKind;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use serde::{Deserialize, Serialize};
use windows::Win32::Foundation::{
    CRYPT_E_BAD_MSG, HANDLE, HWND, INVALID_HANDLE_VALUE, NTE_BAD_ALGID, TRUST_E_BAD_DIGEST, TRUST_E_EXPLICIT_DISTRUST,
    TRUST_E_NOSIGNATURE, TRUST_E_PROVIDER_UNKNOWN,
};
use windows::Win32::Security::Cryptography::{
    CERT_CONTEXT, CERT_NAME_ISSUER_FLAG, CERT_NAME_RDN_TYPE, CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_NAME_STR_REVERSE_FLAG,
    CERT_X500_NAME_STR, CertFreeCertificateContext, CertGetNameStringW,
};
use windows::Win32::Security::WinTrust::{
    WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO, WTD_CHOICE_BLOB,
    WTD_CHOICE_FILE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
    WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData, WinVerifyTrust,
};
use windows::Win32::Storage::FileSystem::{FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE};
use windows::Win32::System::LibraryLoader::{GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW};
use windows::core::{HRESULT, PCWSTR, s, w};

use crate::util::{from_wide, local_iso, wide};
use crate::version::VersionInfo;

/// Signature and version information of one file.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all(serialize = "camelCase", deserialize = "snake_case"))]
pub struct SignatureInfo {
    pub path: String,
    /// `None` when it could not be checked (access denied).
    pub exists: Option<bool>,
    pub is_dir: bool,
    pub size: Option<u64>,
    pub created: Option<String>,
    pub modified: Option<String>,
    pub company: Option<String>,
    pub description: Option<String>,
    pub product: Option<String>,
    pub version: Option<String>,
    pub original: Option<String>,
    /// `Valid`, `NotSigned`, `HashMismatch`, `Error`...
    pub sig_status: Option<String>,
    /// `Authenticode` (inside the file), `Catalog` or `None`.
    pub sig_type: Option<String>,
    /// Part of Windows itself.
    pub os_binary: bool,
    pub signer: Option<String>,
    pub signer_subject: Option<String>,
    pub issuer: Option<String>,
    pub cert_not_after: Option<String>,
    pub error: Option<String>,
}

const MICROSOFT_SIGNERS: [&str; 10] = [
    "microsoft windows",
    "microsoft corporation",
    "microsoft windows publisher",
    "microsoft windows kits publisher",
    ".net",
    "microsoft windows early launch anti-malware publisher",
    "microsoft windows tcb publisher",
    "microsoft windows software compatibility publisher",
    "microsoft azure code sign",
    "microsoft dynamic code publisher",
];

/// A valid Microsoft signature on Microsoft's own software. Microsoft also signs other makers'
/// drivers and components ("Microsoft Windows Hardware Compatibility Publisher"): those signers are
/// not in the list, since the signature does not make Microsoft their author.
pub fn is_microsoft(status: &str, os_binary: bool, signer: &str, issuer: &str) -> bool {
    status == "Valid"
        && (os_binary
            || (MICROSOFT_SIGNERS.contains(&signer.to_lowercase().as_str())
                && issuer.to_lowercase().starts_with("microsoft")))
}

impl SignatureInfo {
    /// See [`is_microsoft`].
    pub fn is_microsoft(&self) -> bool {
        let text = |value: &Option<String>| value.clone().unwrap_or_default();
        is_microsoft(
            &text(&self.sig_status),
            self.os_binary,
            &text(&self.signer),
            &text(&self.issuer),
        )
    }
}

/// Reads one file's signature and version information now.
pub fn read(path: &str) -> SignatureInfo {
    let mut info = SignatureInfo {
        path: path.to_string(),
        ..SignatureInfo::default()
    };
    // A relative name means nothing here, and a device (`\\.\pipe\x`) is not a file.
    if !Path::new(path).is_absolute() || path.starts_with(r"\\.\") {
        info.exists = Some(false);
        return info;
    }
    let found = match std::fs::metadata(path) {
        Ok(found) => found,
        Err(error) if matches!(error.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
            info.exists = Some(false);
            return info;
        }
        Err(error) => {
            info.error = Some(error.to_string());
            return info;
        }
    };
    info.exists = Some(true);
    if found.is_dir() {
        info.is_dir = true;
        return info;
    }
    describe(&mut info, &found);
    match verify(path) {
        Ok(verdict) => {
            info.sig_status = Some(status_name(verdict.result).into());
            info.sig_type = Some(verdict.kind.into());
            info.os_binary = verdict.os_binary;
            if let Some(signer) = verdict.signer {
                info.signer = Some(signer.name);
                info.signer_subject = Some(signer.subject);
                info.issuer = Some(signer.issuer);
                info.cert_not_after = signer.not_after;
            }
        }
        Err(error) => {
            info.sig_status = Some("Error".into());
            info.error = Some(error.to_string());
        }
    }
    info
}

/// The most files checked at the same time.
const MAX_WORKERS: usize = 12;

/// [`read`] for many files at once, in the same order. `None` for the ones left when `cancel` was set.
pub fn read_many(paths: &[String], cancel: &AtomicBool) -> Vec<Option<SignatureInfo>> {
    let next = AtomicUsize::new(0);
    let processors = std::thread::available_parallelism().map_or(4, usize::from);
    let workers = processors.min(MAX_WORKERS).min(paths.len());
    let mut out: Vec<Option<SignatureInfo>> = vec![None; paths.len()];
    std::thread::scope(|scope| {
        let handles: Vec<_> = (0..workers)
            .map(|_| {
                scope.spawn(|| {
                    let mut done = Vec::new();
                    loop {
                        let index = next.fetch_add(1, Ordering::Relaxed);
                        let Some(path) = paths.get(index).filter(|_| !cancel.load(Ordering::Relaxed)) else {
                            return done;
                        };
                        done.push((index, read(path)));
                    }
                })
            })
            .collect();
        for (index, info) in handles.into_iter().filter_map(|h| h.join().ok()).flatten() {
            out[index] = Some(info);
        }
    });
    out
}

fn describe(info: &mut SignatureInfo, found: &Metadata) {
    let time = |raw: u64| i64::try_from(raw).ok().and_then(local_iso);
    info.size = Some(found.len());
    info.created = time(found.creation_time());
    info.modified = time(found.last_write_time());
    if let Some(version) = VersionInfo::read(&info.path) {
        info.company = version.text("CompanyName");
        info.description = version.text("FileDescription");
        info.product = version.text("ProductName");
        info.version = version.text("FileVersion");
        info.original = version.text("OriginalFilename");
    }
}

// --------------------------------------------------------------------------- verification

struct Signer {
    name: String,
    subject: String,
    issuer: String,
    not_after: Option<String>,
}

struct Verdict {
    /// S_OK when Windows trusts the signature, why not otherwise.
    result: HRESULT,
    kind: &'static str,
    os_binary: bool,
    signer: Option<Signer>,
}

/// The word `Get-AuthenticodeSignature` uses for a result.
fn status_name(result: HRESULT) -> &'static str {
    match result {
        HRESULT(0) => "Valid",
        NTE_BAD_ALGID => "Incompatible",
        TRUST_E_NOSIGNATURE => "NotSigned",
        TRUST_E_BAD_DIGEST => "HashMismatch",
        TRUST_E_PROVIDER_UNKNOWN => "NotSupportedFileFormat",
        TRUST_E_EXPLICIT_DISTRUST => "NotTrusted",
        _ => "UnknownError",
    }
}

fn verify(path: &str) -> std::io::Result<Verdict> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .share_mode((FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE).0)
        .open(path)?;
    let name = wide(path);
    // The catalogs and the file itself first; whatever is not valid that way is judged by the file's
    // own signature, which also says who signed it.
    match everywhere(&name, &file) {
        Some(verdict) if verdict.result.is_ok() => Ok(verdict),
        _ => Ok(embedded(&name, &file)),
    }
}

/// `SIGNATURE_INFO`: what `WTGetSignatureInfo` fills in. The texts and the hash are not asked for.
#[repr(C)]
struct Found {
    size: u32,
    state: i32,
    kind: i32,
    signature_available: u32,
    available: u32,
    display_name: *mut u16,
    display_name_len: u32,
    publisher: *mut u16,
    publisher_len: u32,
    more_info: *mut u16,
    more_info_len: u32,
    hash: *mut u8,
    hash_len: u32,
    os_binary: i32,
}

/// Look in the catalogs, then in the file, verify what is found and say whether it is part of Windows
/// (`SIF_CATALOG_SIGNED | SIF_CATALOG_FIRST | SIF_AUTHENTICODE_SIGNED | SIF_CHECK_OS_BINARY |
/// SIF_BASE_VERIFICATION`).
const LOOK_FOR: u32 = 0x2 | 0x2000 | 0x1 | 0x800 | 0x1000;

type GetSignatureInfo = unsafe extern "system" fn(
    file: PCWSTR,
    handle: HANDLE,
    flags: u32,
    found: *mut Found,
    certificate: *mut *const CERT_CONTEXT,
    state: *mut HANDLE,
) -> HRESULT;

fn get_signature_info() -> Option<GetSignatureInfo> {
    static FUNCTION: OnceLock<Option<GetSignatureInfo>> = OnceLock::new();
    *FUNCTION.get_or_init(|| {
        // SAFETY: a system DLL, from System32 only; it stays loaded for the life of the process.
        let module = unsafe { LoadLibraryExW(w!("wintrust.dll"), None, LOAD_LIBRARY_SEARCH_SYSTEM32) }.ok()?;
        // SAFETY: a valid module and a NUL-terminated name.
        let address = unsafe { GetProcAddress(module, s!("WTGetSignatureInfo")) }?;
        // SAFETY: the function of that name has this signature on every Windows since 8.1 (it is how
        // PowerShell declares it).
        Some(unsafe { std::mem::transmute::<unsafe extern "system" fn() -> isize, GetSignatureInfo>(address) })
    })
}

/// The signature inside the file or in a catalog; `None` when Windows cannot answer.
fn everywhere(name: &[u16], file: &File) -> Option<Verdict> {
    let get = get_signature_info()?;
    let mut found = Found {
        size: size_of::<Found>() as u32,
        state: 0,
        kind: 0,
        signature_available: 0,
        available: 0,
        display_name: std::ptr::null_mut(),
        display_name_len: 0,
        publisher: std::ptr::null_mut(),
        publisher_len: 0,
        more_info: std::ptr::null_mut(),
        more_info_len: 0,
        hash: std::ptr::null_mut(),
        hash_len: 0,
        os_binary: 0,
    };
    let mut certificate: *const CERT_CONTEXT = std::ptr::null();
    let mut state = HANDLE::default();
    // SAFETY: `name` is NUL-terminated and the file handle is open for the whole call; `found` says its
    // own size and the out pointers are locals.
    let result = unsafe {
        get(
            PCWSTR(name.as_ptr()),
            HANDLE(file.as_raw_handle()),
            LOOK_FOR,
            &mut found,
            &mut certificate,
            &mut state,
        )
    };
    // SAFETY: the certificate, when there is one, was handed to us and is freed below.
    let signer = unsafe { signer_from(certificate) };
    if !certificate.is_null() {
        // SAFETY: frees the reference WTGetSignatureInfo gave, once.
        let _ = unsafe { CertFreeCertificateContext(Some(certificate)) };
    }
    close(state);
    result.ok().ok()?;
    Some(Verdict {
        result: match found.state {
            // Intact and trusted (`SIGNATURE_STATE_VALID`, `_TRUSTED`).
            5 | 6 => HRESULT(0),
            3 => TRUST_E_BAD_DIGEST,
            4 => CRYPT_E_BAD_MSG,
            7 => TRUST_E_EXPLICIT_DISTRUST,
            _ => TRUST_E_NOSIGNATURE,
        },
        kind: match found.kind {
            1 if signer.is_some() => "Authenticode",
            2 if signer.is_some() => "Catalog",
            _ => "None",
        },
        os_binary: found.os_binary == 1 && signer.is_some(),
        signer,
    })
}

/// The signature inside the file, as `WinVerifyTrust` judges it.
fn embedded(name: &[u16], file: &File) -> Verdict {
    let mut subject = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: PCWSTR(name.as_ptr()),
        hFile: HANDLE(file.as_raw_handle()),
        ..WINTRUST_FILE_INFO::default()
    };
    let mut data = WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 { pFile: &mut subject },
        dwStateAction: WTD_STATEACTION_VERIFY,
        ..WINTRUST_DATA::default()
    };
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    // SAFETY: `data` and the file description it points to, with its NUL-terminated name and open
    // handle, outlive the call; no window and no questions.
    let result = unsafe { WinVerifyTrust(HWND(INVALID_HANDLE_VALUE.0), &mut action, (&raw mut data).cast()) };
    let state = data.hWVTStateData;
    let mut signer = None;
    if !state.is_invalid() {
        // SAFETY: the state is the one WinVerifyTrust just opened; what these calls return lives as
        // long as it does, and is only read before it is closed below.
        unsafe {
            let provider = WTHelperProvDataFromStateData(state);
            if !provider.is_null() {
                let chain = WTHelperGetProvSignerFromChain(provider, 0, false, 0);
                if !chain.is_null() && (*chain).csCertChain > 0 && !(*chain).pasCertChain.is_null() {
                    signer = signer_from((*(*chain).pasCertChain).pCert);
                }
            }
        }
    }
    close(state);
    Verdict {
        result: HRESULT(result),
        kind: if signer.is_some() { "Authenticode" } else { "None" },
        os_binary: false,
        signer,
    }
}

/// Ends a verification, freeing what Windows kept for it.
fn close(state: HANDLE) {
    if state.is_invalid() {
        return;
    }
    let mut data = WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        dwUnionChoice: WTD_CHOICE_BLOB,
        dwStateAction: WTD_STATEACTION_CLOSE,
        hWVTStateData: state,
        ..WINTRUST_DATA::default()
    };
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    // SAFETY: closes a state opened by the calls above, once.
    unsafe { WinVerifyTrust(HWND(INVALID_HANDLE_VALUE.0), &mut action, (&raw mut data).cast()) };
}

/// # Safety
/// `certificate` must be null or a live certificate context.
unsafe fn signer_from(certificate: *const CERT_CONTEXT) -> Option<Signer> {
    if certificate.is_null() {
        return None;
    }
    // SAFETY: a live certificate context (caller's contract), whose information lives as long as it.
    let not_after = unsafe { (*certificate).pCertInfo.as_ref() }.and_then(|info| {
        let time = info.NotAfter;
        local_iso((i64::from(time.dwHighDateTime) << 32) | i64::from(time.dwLowDateTime))
    });
    // SAFETY: as above.
    unsafe {
        Some(Signer {
            name: simple_name(certificate, false),
            subject: certificate_name(certificate, CERT_NAME_RDN_TYPE, 0),
            issuer: simple_name(certificate, true),
            not_after,
        })
    }
}

/// The name people know a certificate's subject (or issuer) by.
///
/// # Safety
/// `certificate` must be a live certificate context.
pub(crate) unsafe fn simple_name(certificate: *const CERT_CONTEXT, issuer: bool) -> String {
    let flags = if issuer { CERT_NAME_ISSUER_FLAG } else { 0 };
    // SAFETY: the caller's contract.
    unsafe { certificate_name(certificate, CERT_NAME_SIMPLE_DISPLAY_TYPE, flags) }
}

/// # Safety
/// `certificate` must be a live certificate context.
unsafe fn certificate_name(certificate: *const CERT_CONTEXT, kind: u32, flags: u32) -> String {
    // How a whole name is written (`CN=…, O=…`); the other kinds do not read it.
    let order = CERT_X500_NAME_STR.0 | CERT_NAME_STR_REVERSE_FLAG;
    let order = Some((&raw const order).cast());
    // SAFETY: a live certificate; the first call asks for the length, the second fills a buffer of it.
    unsafe {
        let len = CertGetNameStringW(certificate, kind, flags, order, None);
        if len <= 1 {
            return String::new();
        }
        let mut buffer = vec![0u16; len as usize];
        CertGetNameStringW(certificate, kind, flags, order, Some(&mut buffer));
        from_wide(&buffer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn system_file(name: &str) -> String {
        crate::paths::system_dir().join(name).display().to_string()
    }

    #[test]
    fn microsofts_own_signature_is_not_the_one_it_gives_others() {
        let valid = |signer: &str, issuer: &str| is_microsoft("Valid", false, signer, issuer);
        assert!(valid("Microsoft Corporation", "Microsoft Code Signing PCA 2011"));
        assert!(!valid(
            "Microsoft Windows Hardware Compatibility Publisher",
            "Microsoft Windows Third Party Component CA 2012"
        ));
        assert!(!valid("Microsoft Corporation", "Fake CA"));
        assert!(!valid("Vendor Inc.", "DigiCert"));
        assert!(!is_microsoft("HashMismatch", true, "Microsoft Windows", "Microsoft"));
        assert!(is_microsoft("Valid", true, "", ""));
    }

    #[test]
    fn windows_files_are_signed_by_windows() {
        let info = read(&system_file("notepad.exe"));
        assert_eq!(info.exists, Some(true));
        assert_eq!(info.sig_status.as_deref(), Some("Valid"), "{info:?}");
        assert!(info.os_binary && info.is_microsoft());
        assert!(info.signer.as_deref().is_some_and(|s| s.starts_with("Microsoft")));
        assert!(info.signer_subject.as_deref().is_some_and(|s| s.starts_with("CN=")));
        assert!(info.cert_not_after.as_deref().is_some_and(|d| d.len() == 19));
        assert!(info.size.is_some_and(|n| n > 0) && info.version.is_some());
    }

    /// Bytes changed after signing, no signature at all, a folder, and a file that is not there.
    #[test]
    fn a_changed_file_is_not_valid() {
        let dir = std::env::temp_dir().join(format!("vigil-signature-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("folder");
        let at = |name: &str| dir.join(name).display().to_string();
        // PowerShell's own program carries its signature inside the file.
        let source = crate::paths::system_dir().join(r"WindowsPowerShell\v1.0\powershell.exe");
        let mut bytes = std::fs::read(source).expect("powershell.exe");
        std::fs::write(at("same.exe"), &bytes).expect("copy");
        let middle = bytes.len() / 2;
        bytes[middle] ^= 0xFF;
        std::fs::write(at("changed.exe"), &bytes).expect("copy");
        std::fs::write(at("plain.exe"), b"MZ not a program").expect("file");
        std::fs::write(at("empty.exe"), b"").expect("file");
        let names = ["same.exe", "changed.exe", "plain.exe", "empty.exe", "missing.exe"];
        let mut paths: Vec<String> = names.iter().map(|n| at(n)).collect();
        paths.push(dir.display().to_string());
        let found: Vec<SignatureInfo> = read_many(&paths, &AtomicBool::new(false))
            .into_iter()
            .map(|info| info.expect("checked"))
            .collect();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            found.iter().zip(&paths).all(|(info, path)| info.path == *path),
            "same order"
        );
        // Its hash is in a catalog or its signature inside: valid either way.
        assert_eq!(found[0].sig_status.as_deref(), Some("Valid"), "{:?}", found[0]);
        for info in &found[1..4] {
            assert!(info.sig_status.as_deref().is_some_and(|s| s != "Valid"), "{info:?}");
            assert!(!info.is_microsoft());
        }
        assert_eq!((found[4].exists, found[4].sig_status.as_deref()), (Some(false), None));
        assert!(found[5].is_dir && found[5].sig_status.is_none());
    }

    #[test]
    fn only_whole_paths_of_files_are_checked() {
        assert_eq!(read("notepad.exe").exists, Some(false));
        assert_eq!(read(r"\\.\pipe\vigil-test").exists, Some(false));
        assert_eq!(read("").exists, Some(false));
        let cancelled = read_many(&[system_file("notepad.exe")], &AtomicBool::new(true));
        assert_eq!(cancelled, [None]);
    }
}
