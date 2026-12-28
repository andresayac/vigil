//! The blocklist: Microsoft's policy file, its signature and its rules.

use crate::util::from_wide;
use serde::Serialize;
use std::collections::HashSet;
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::UNIX_EPOCH;
use windows::Win32::Security::Cryptography::{
    CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL, CERT_CHAIN_CONTEXT, CERT_CHAIN_PARA, CERT_CONTEXT,
    CERT_FIND_EXT_ONLY_ENHKEY_USAGE_FLAG, CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_OPEN_STORE_FLAGS, CERT_STORE_PROV_PKCS7,
    CRYPT_INTEGER_BLOB, CRYPT_VERIFY_MESSAGE_PARA, CTL_USAGE, CertCloseStore, CertFreeCertificateChain,
    CertFreeCertificateContext, CertGetCertificateChain, CertGetEnhancedKeyUsage, CertGetNameStringW, CertOpenStore,
    CryptVerifyMessageSignature, HCERTSTORE, PKCS_7_ASN_ENCODING, X509_ASN_ENCODING,
};

use super::drivers::hex;
use super::hashes::AuthHashes;
use super::{MAX_HASH_BYTES, MAX_NAME_BYTES, MAX_POLICY_BYTES, MAX_RULES, POLICY_FILE};

/// The rules of the blocklist that Vigil can check, and what the policy says about itself.
#[derive(Debug, Clone, Default)]
pub struct Rules {
    /// SIPolicy format version (11 on current Windows).
    pub format: u32,
    /// The policy's own version ("10.0.27600.0").
    pub version: String,
    /// File rules in the policy (every kind).
    pub file_rules: u32,
    /// Deny rules by hash (Authenticode and page hashes, SHA-1 and SHA-256).
    pub hash_rules: usize,
    /// Deny rules by original file name that cover every version (checked).
    pub name_rules: usize,
    /// Deny rules by original file name limited to some versions (counted, not checked).
    pub versioned_name_rules: usize,
    /// File attributes used by signer rules (not checked).
    pub attribute_rules: usize,
    /// Signer rules (not checked).
    pub signer_rules: u32,
    sha1: HashSet<[u8; 20]>,
    pub(super) sha256: HashSet<[u8; 32]>,
    names: HashSet<String>,
}

/// How a driver matched the blocklist.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Hit {
    /// Its Authenticode hash is listed: this exact file is a known vulnerable driver.
    Hash,
    /// Its original file name is listed for every version of that file.
    Name,
}

impl Rules {
    /// Whether a driver with these hashes and this original file name is on the list.
    pub fn check(&self, hashes: &AuthHashes, original_name: Option<&str>) -> Option<Hit> {
        if self.sha256.contains(&hashes.sha256) || self.sha1.contains(&hashes.sha1) {
            return Some(Hit::Hash);
        }
        original_name
            .map(|n| n.trim().to_lowercase())
            .filter(|n| !n.is_empty() && self.names.contains(n))
            .map(|_| Hit::Name)
    }

    /// Whether the policy names files by original file name (only then is a file's version
    /// resource worth reading).
    pub fn has_name_rules(&self) -> bool {
        !self.names.is_empty()
    }
}

/// A little-endian reader that never reads past the end.
struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl Reader<'_> {
    fn bytes(&mut self, n: usize) -> Option<&[u8]> {
        let end = self.pos.checked_add(n)?;
        let out = self.data.get(self.pos..end)?;
        self.pos = end;
        Some(out)
    }

    fn u16(&mut self) -> Option<u16> {
        self.bytes(2).map(|b| u16::from_le_bytes([b[0], b[1]]))
    }

    fn u32(&mut self) -> Option<u32> {
        self.bytes(4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    /// `n` bytes, then the padding that keeps the next field on a 4-byte boundary.
    fn padded(&mut self, n: u32) -> Option<&[u8]> {
        let n = n as usize;
        let start = self.pos;
        self.bytes(n)?;
        self.bytes((4 - n % 4) % 4)?;
        self.data.get(start..start + n)
    }
}

/// The rules of a binary SIPolicy (the content of the `.p7b`); `None` when it does not have the
/// expected layout, rather than half-reading it.
pub fn parse_policy(bin: &[u8]) -> Option<Rules> {
    let mut r = Reader { data: bin, pos: 0 };
    let format = r.u32()?;
    if !(1..=64).contains(&format) {
        return None;
    }
    r.bytes(32)?; // policy type and platform GUIDs
    let _options = r.u32()?;
    let ekus = r.u32()?;
    let files = r.u32()?;
    let signers = r.u32()?;
    let _scenarios = r.u32()?;
    let (revision, build, minor, major) = (r.u16()?, r.u16()?, r.u16()?, r.u16()?);
    let _header_length = r.u32()?;
    if ekus > MAX_RULES || files > MAX_RULES || signers > MAX_RULES {
        return None;
    }
    for _ in 0..ekus {
        let n = r.u32()?;
        if n > MAX_NAME_BYTES {
            return None;
        }
        r.padded(n)?;
    }
    let mut rules = Rules {
        format,
        version: format!("{major}.{minor}.{build}.{revision}"),
        file_rules: files,
        signer_rules: signers,
        ..Rules::default()
    };
    for _ in 0..files {
        let kind = r.u32()?;
        let name_len = r.u32()?;
        if name_len > MAX_NAME_BYTES || name_len % 2 != 0 {
            return None;
        }
        let name_bytes = r.padded(name_len)?;
        let name = String::from_utf16_lossy(
            &name_bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes(*c))
                .collect::<Vec<_>>(),
        );
        let _reserved = r.u32()?;
        // The file version (revision, build, minor, major); all 65535 means every version.
        let every_version = r.bytes(8)?.iter().all(|b| *b == 0xff);
        let hash_len = r.u32()?;
        if hash_len > MAX_HASH_BYTES {
            return None;
        }
        let hash = r.padded(hash_len)?;
        // Only the sizes of SHA-1, SHA-256, SHA-384 and SHA-512 appear in a real policy.
        if !matches!(hash.len(), 0 | 20 | 32 | 48 | 64) || kind > 3 {
            return None;
        }
        match kind {
            0 => {
                if let Ok(h) = <[u8; 20]>::try_from(hash) {
                    rules.sha1.insert(h);
                    rules.hash_rules += 1;
                } else if let Ok(h) = <[u8; 32]>::try_from(hash) {
                    rules.sha256.insert(h);
                    rules.hash_rules += 1;
                } else if hash.is_empty() && !name.trim().is_empty() && name.trim() != "*" {
                    if every_version {
                        rules.names.insert(name.trim().to_lowercase());
                        rules.name_rules += 1;
                    } else {
                        rules.versioned_name_rules += 1;
                    }
                }
            }
            2 => rules.attribute_rules += 1,
            _ => {}
        }
    }
    Some(rules)
}

/// One DER element: its tag, where its content starts and how long it is.
fn element(buf: &[u8], pos: usize) -> Option<(u8, usize, usize)> {
    let tag = *buf.get(pos)?;
    let first = *buf.get(pos + 1)?;
    let (len, start) = if first & 0x80 == 0 {
        (first as usize, pos + 2)
    } else {
        let count = (first & 0x7f) as usize;
        if count == 0 || count > 4 {
            return None;
        }
        let bytes = buf.get(pos + 2..pos + 2 + count)?;
        (
            bytes.iter().fold(0usize, |acc, b| (acc << 8) | *b as usize),
            pos + 2 + count,
        )
    };
    (start.checked_add(len)? <= buf.len()).then_some((tag, start, len))
}

/// `1.2.840.113549.1.7.2`, PKCS#7 signed data.
pub(super) const SIGNED_DATA: [u8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];

/// One DER element of `tag` at `pos` that ends within `end` (its parent's end): where its content
/// starts and where it ends.
pub(super) fn child(buf: &[u8], pos: usize, end: usize, tag: u8) -> Option<(usize, usize)> {
    let (found, start, len) = element(buf, pos)?;
    let stop = start.checked_add(len)?;
    (found == tag && stop <= end).then_some((start, stop))
}

/// The content of a PKCS#7 signed message (`ContentInfo` → `SignedData` → encapsulated content);
/// `None` when the structure is not exactly that. Every element must lie within its parent.
///
/// This walk does not verify anything: it is only used to tell the version and counts of a policy
/// whose signature does not verify. The rules Vigil checks drivers against come from the content
/// the signature check itself returns (see [`verify`]).
pub fn pkcs7_content(der: &[u8]) -> Option<&[u8]> {
    let (outer, outer_end) = child(der, 0, der.len(), 0x30)?;
    let (oid, oid_end) = child(der, outer, outer_end, 0x06)?;
    if der.get(oid..oid_end)? != SIGNED_DATA {
        return None;
    }
    let (explicit, explicit_end) = child(der, oid_end, outer_end, 0xa0)?;
    let (signed, signed_end) = child(der, explicit, explicit_end, 0x30)?;
    let (_, version_end) = child(der, signed, signed_end, 0x02)?;
    let (_, algorithms_end) = child(der, version_end, signed_end, 0x31)?;
    let (info, info_end) = child(der, algorithms_end, signed_end, 0x30)?;
    let (_, content_type_end) = child(der, info, info_end, 0x06)?;
    let (wrapped, wrapped_end) = child(der, content_type_end, info_end, 0xa0)?;
    let (content, content_end) = child(der, wrapped, wrapped_end, 0x04)?;
    der.get(content..content_end)
}

/// Microsoft's product root certificates (SHA-1 thumbprints) that Windows and its code integrity
/// policies chain to. The development, test, time-stamping and identity roots are left out on
/// purpose: a policy signed under them is not Windows' own list.
const MICROSOFT_ROOTS: [(&str, &str); 5] = [
    (
        "3b1efd3a66ea28b16697394703a72ca340a05bd5",
        "Microsoft Root Certificate Authority 2010",
    ),
    (
        "8f43288ad272f3103b6fb1428485ea3014c0bcfe",
        "Microsoft Root Certificate Authority 2011",
    ),
    (
        "cdd4eeae6000ac7f40c3802c171e30148030c072",
        "Microsoft Root Certificate Authority",
    ),
    ("a43489159a520f0d93d032ccaf37e7fe20a8b419", "Microsoft Root Authority"),
    (
        "06f1aa330b927b753a40e68cdf22e34bcbef3352",
        "Microsoft ECC Product Root Certificate Authority 2018",
    ),
];

/// Chain errors that do not make a Microsoft signature less Microsoft's: an expired certificate
/// (policies are signed with certificates that later expire), and revocation that cannot be
/// checked offline. Anything else (a partial chain, an untrusted or unknown root, a bad signature
/// between certificates, a revoked certificate) refuses the list.
const TOLERATED_CHAIN_ERRORS: u32 = 0x0000_0001 // CERT_TRUST_IS_NOT_TIME_VALID
    | 0x0000_0002 // CERT_TRUST_IS_NOT_TIME_NESTED
    | 0x0000_0040 // CERT_TRUST_REVOCATION_STATUS_UNKNOWN
    | 0x0100_0000; // CERT_TRUST_IS_OFFLINE_REVOCATION

/// What the signature of the policy shows.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Signature {
    /// "microsoft": the signature verifies, its chain is complete offline and ends at one of
    /// Microsoft's product roots, and the signer is Microsoft's: the list is used.
    /// "intact": the signature verifies against the certificate the message carries, but no such
    /// chain could be built offline (an intermediate is missing, the root is unknown, untrusted or
    /// not a Microsoft product root, or the signer is not Microsoft's). A self-signed message is
    /// "intact" too: the list is not used.
    /// "invalid": the signature does not verify, or nobody signed the message: not used.
    /// "unknown": the check could not run: not used.
    pub state: String,
    /// The signing certificate's name ("Microsoft Windows").
    pub signer: String,
    /// The root the chain ended at ("Microsoft Root Certificate Authority 2010"), when one was
    /// built.
    pub root: String,
    /// Why the list was not used, in short English (empty when it was).
    pub reason: String,
}

impl Signature {
    fn refused(state: &str, signer: String, root: String, reason: &str) -> Self {
        Signature {
            state: state.into(),
            signer,
            root,
            reason: reason.into(),
        }
    }
}

/// A certificate's display name.
///
/// # Safety
/// `cert` must be a live certificate context.
unsafe fn cert_name(cert: *const CERT_CONTEXT) -> String {
    let mut name = [0u16; 256];
    // SAFETY: the caller passes a live context; `name` is writable for its length.
    let len = unsafe { CertGetNameStringW(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, None, Some(&mut name)) };
    from_wide(&name[..(len as usize).saturating_sub(1).min(name.len())])
}

/// The SHA-1 thumbprint (hex, lower case) of a certificate.
///
/// # Safety
/// `cert` must be a live certificate context.
unsafe fn thumbprint(cert: *const CERT_CONTEXT) -> String {
    // SAFETY: a live context holds `cbCertEncoded` readable bytes at `pbCertEncoded`.
    let encoded = unsafe {
        if (*cert).pbCertEncoded.is_null() {
            return String::new();
        }
        std::slice::from_raw_parts((*cert).pbCertEncoded, (*cert).cbCertEncoded as usize)
    };
    let mut sha1 = sha1_smol::Sha1::new();
    sha1.update(encoded);
    hex(&sha1.digest().bytes())
}

/// What the chain of `signer` shows, built offline with the message's own certificates as the
/// additional store (Windows' `.p7b` policies carry their intermediate certificate). Returns the
/// root's name and thumbprint and the chain's error bits, or `None` when no chain could be built.
///
/// # Safety
/// `signer` must be a live certificate context from a verified message, and `message` the open
/// store of that message's certificates.
unsafe fn offline_chain(signer: *const CERT_CONTEXT, message: HCERTSTORE) -> Option<(String, String, u32)> {
    // SAFETY: the caller passes a live context and an open store.
    unsafe { chain_with(signer, message) }
}

/// One offline chain of `signer` with `store` as the additional store.
///
/// # Safety
/// `signer` must be a live certificate context and `store` an open store.
unsafe fn chain_with(signer: *const CERT_CONTEXT, store: HCERTSTORE) -> Option<(String, String, u32)> {
    let chain_para = CERT_CHAIN_PARA {
        cbSize: std::mem::size_of::<CERT_CHAIN_PARA>() as u32,
        ..Default::default()
    };
    let mut chain: *mut CERT_CHAIN_CONTEXT = std::ptr::null_mut();
    // SAFETY: `signer` and `store` are live (caller); cache-only retrieval keeps the call offline;
    // `chain` is freed below.
    let built = unsafe {
        CertGetCertificateChain(
            None,
            signer,
            None,
            Some(store),
            &chain_para,
            CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL,
            None,
            &mut chain,
        )
    };
    if built.is_err() || chain.is_null() {
        return None;
    }
    // SAFETY: `chain` is the live context built above; its first simple chain and that chain's
    // elements are owned by it and read before it is freed.
    let found = unsafe {
        let errors = (*chain).TrustStatus.dwErrorStatus;
        let simple = if (*chain).cChain == 0 || (*chain).rgpChain.is_null() {
            std::ptr::null_mut()
        } else {
            *(*chain).rgpChain
        };
        if simple.is_null() || (*simple).cElement == 0 || (*simple).rgpElement.is_null() {
            None
        } else {
            let last = *(*simple).rgpElement.add((*simple).cElement as usize - 1);
            if last.is_null() || (*last).pCertContext.is_null() {
                None
            } else {
                let root = (*last).pCertContext;
                Some((cert_name(root), thumbprint(root), errors))
            }
        }
    };
    // SAFETY: `chain` came from CertGetCertificateChain and is not used afterwards.
    unsafe { CertFreeCertificateChain(chain) };
    found
}

/// The certificates a PKCS#7 message carries, as a store (closed by the caller).
fn message_store(der: &[u8]) -> Option<HCERTSTORE> {
    let blob = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(der.len()).ok()?,
        pbData: der.as_ptr().cast_mut(),
    };
    // SAFETY: `blob` points into `der`, which outlives the call; the store copies what it needs.
    unsafe {
        CertOpenStore(
            CERT_STORE_PROV_PKCS7,
            X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
            None,
            CERT_OPEN_STORE_FLAGS(0),
            Some((&raw const blob).cast()),
        )
    }
    .ok()
}

/// Windows System Component Verification: the extended key usage of the certificates that sign
/// Windows' own components, code integrity policies among them.
pub(super) const WINDOWS_COMPONENT_EKU: &str = "1.3.6.1.4.1.311.10.3.6";

/// The extended key usages a certificate lists in its own extension (empty when it has none).
///
/// # Safety
/// `cert` must be a live certificate context.
pub(super) unsafe fn ekus(cert: *const CERT_CONTEXT) -> Vec<String> {
    let mut size = 0u32;
    // SAFETY: the caller passes a live context; first only the size is asked for.
    if unsafe { CertGetEnhancedKeyUsage(cert, CERT_FIND_EXT_ONLY_ENHKEY_USAGE_FLAG.0, None, &mut size) }.is_err()
        || size == 0
    {
        return Vec::new();
    }
    let mut buffer = vec![0u64; (size as usize).div_ceil(8)];
    let usage = buffer.as_mut_ptr().cast::<CTL_USAGE>();
    // SAFETY: `buffer` is 8-byte aligned and at least `size` bytes; the usage it receives points
    // into the same buffer and is read before the buffer is dropped.
    unsafe {
        if CertGetEnhancedKeyUsage(cert, CERT_FIND_EXT_ONLY_ENHKEY_USAGE_FLAG.0, Some(usage), &mut size).is_err() {
            return Vec::new();
        }
        let count = (*usage).cUsageIdentifier as usize;
        if count == 0 || (*usage).rgpszUsageIdentifier.is_null() {
            return Vec::new();
        }
        (0..count)
            .filter_map(|i| {
                let oid = *(*usage).rgpszUsageIdentifier.add(i);
                (!oid.is_null()).then(|| oid.to_string().unwrap_or_default())
            })
            .collect()
    }
}

/// The decision on a chain: "microsoft" only when nothing but tolerated errors is set, the root is
/// one of Microsoft's product roots and the signer is Microsoft's. Separate from the Windows calls
/// so it can be tested.
pub(super) fn judge_chain(
    signer: &str,
    signer_ekus: &[String],
    root_thumbprint: &str,
    errors: u32,
) -> Result<(), &'static str> {
    if errors & !TOLERATED_CHAIN_ERRORS != 0 {
        return Err(if errors & 0x0001_0000 != 0 {
            "the certificate chain could not be completed offline"
        } else if errors & 0x0000_0020 != 0 {
            "the certificate chain ends at a root this computer does not trust"
        } else {
            "the certificate chain does not verify"
        });
    }
    if !MICROSOFT_ROOTS
        .iter()
        .any(|(thumb, _)| thumb.eq_ignore_ascii_case(root_thumbprint))
    {
        return Err("the certificate chain does not end at a Microsoft product root");
    }
    if !signer.starts_with("Microsoft ") {
        return Err("the signer is not Microsoft");
    }
    // A signer whose certificate names its uses must be allowed to sign Windows' components.
    if !signer_ekus.is_empty() && !signer_ekus.iter().any(|eku| eku == WINDOWS_COMPONENT_EKU) {
        return Err("the signer's certificate is not one that signs Windows components");
    }
    Ok(())
}

/// Verifies a PKCS#7 signed message and returns what its signature shows, with the content the
/// signature covers. Only the certificates in the message and the local stores are used: no URL is
/// ever fetched. The content is returned whenever the signature itself verifies; whether it may be
/// trusted is `state == "microsoft"`.
pub fn verify(der: &[u8]) -> (Signature, Option<Vec<u8>>) {
    let para = CRYPT_VERIFY_MESSAGE_PARA {
        cbSize: std::mem::size_of::<CRYPT_VERIFY_MESSAGE_PARA>() as u32,
        dwMsgAndCertEncodingType: (X509_ASN_ENCODING | PKCS_7_ASN_ENCODING).0,
        ..Default::default()
    };
    // First the size of the signed content, then the content itself.
    let mut size = 0u32;
    // SAFETY: `para` and `der` outlive the call; only the decoded size is asked for.
    let sized = unsafe { CryptVerifyMessageSignature(&para, 0, der, None, Some(&mut size), None) };
    if sized.is_err() || size as u64 > MAX_POLICY_BYTES {
        return (
            Signature::refused("invalid", String::new(), String::new(), "the signature does not verify"),
            None,
        );
    }
    let mut content = vec![0u8; size as usize];
    let mut signer: *mut CERT_CONTEXT = std::ptr::null_mut();
    // SAFETY: `content` is writable for `size` bytes, which is passed in `size`; `signer`
    // receives a certificate context that is freed below.
    let verified = unsafe {
        CryptVerifyMessageSignature(
            &para,
            0,
            der,
            Some(content.as_mut_ptr()),
            Some(&mut size),
            Some(&mut signer),
        )
    };
    if verified.is_err() || signer.is_null() {
        return (
            Signature::refused("invalid", String::new(), String::new(), "the signature does not verify"),
            None,
        );
    }
    content.truncate(size as usize);
    // A content type other than plain data comes back as its DER OCTET STRING: the policy is its
    // bytes. Unwrapped only when that element is exactly the whole content.
    if let Some((0x04, start, len)) = element(&content, 0)
        && start.checked_add(len) == Some(content.len())
    {
        content = content[start..].to_vec();
    }
    // SAFETY: `signer` is the live context returned above.
    let signer_name = unsafe { cert_name(signer) };
    // SAFETY: as above.
    let signer_ekus = unsafe { ekus(signer) };
    let chain = message_store(der).and_then(|store| {
        // SAFETY: `signer` is live and `store` open; the store is closed right after.
        let chain = unsafe { offline_chain(signer, store) };
        // SAFETY: `store` came from `message_store` and is not used afterwards.
        unsafe {
            let _ = CertCloseStore(Some(store), 0);
        }
        chain
    });
    // SAFETY: `signer` came from CryptVerifyMessageSignature and is not used afterwards.
    unsafe {
        let _ = CertFreeCertificateContext(Some(signer));
    }
    let signature = match chain {
        None => Signature::refused(
            "unknown",
            signer_name,
            String::new(),
            "no certificate chain could be built",
        ),
        Some((root, thumb, errors)) => match judge_chain(&signer_name, &signer_ekus, &thumb, errors) {
            Ok(()) => Signature {
                state: "microsoft".into(),
                signer: signer_name,
                root,
                reason: String::new(),
            },
            Err(reason) => Signature::refused("intact", signer_name, root, reason),
        },
    };
    (signature, Some(content))
}

/// What the signature of a message shows (see [`verify`]).
pub fn signature(der: &[u8]) -> Signature {
    verify(der).0
}

/// What the scan says about the installed policy.
#[derive(Debug, Clone, Default, Serialize)]
pub struct PolicyInfo {
    pub path: String,
    pub version: String,
    pub format: u32,
    pub modified_ms: i64,
    /// What the policy's signature shows.
    pub signature: Signature,
    /// Whether its rules were used to check drivers (only when the signature is "microsoft").
    pub used: bool,
    pub file_rules: u32,
    pub hash_rules: usize,
    pub name_rules: usize,
    /// Deny-by-name rules limited to some versions (counted, not checked).
    pub versioned_name_rules: usize,
    pub attribute_rules: usize,
    pub signer_rules: u32,
}

/// The installed policy: its rules and what is known about it.
#[derive(Debug, Clone)]
pub struct Policy {
    pub info: PolicyInfo,
    pub rules: Rules,
}

impl Policy {
    /// The rules to check drivers against: only those of a list signed by Microsoft. A policy whose
    /// signature is not "microsoft" never accuses a driver.
    pub fn trusted_rules(&self) -> Option<&Rules> {
        self.info.used.then_some(&self.rules)
    }
}

/// The Windows folder, from Windows itself (`GetSystemWindowsDirectoryW`), never from the
/// `SystemRoot` / `windir` variables a user's environment can override.
pub fn windows_dir() -> String {
    crate::paths::windows_dir().display().to_string()
}

pub(super) fn modified_ms(meta: &std::fs::Metadata) -> i64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// Reads, checks and parses the blocklist Windows keeps. `Ok(None)` when there is none.
pub fn read_policy() -> Result<Option<Policy>, String> {
    read_policy_at(&Path::new(&windows_dir()).join(POLICY_FILE))
}

/// [`read_policy`] for a given file (tests use a temporary one).
pub fn read_policy_at(path: &Path) -> Result<Option<Policy>, String> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.to_string()),
    };
    if !meta.is_file() || meta.len() > MAX_POLICY_BYTES {
        return Err("not a regular file of a plausible size".into());
    }
    let mut der = Vec::new();
    File::open(path)
        .and_then(|f| f.take(MAX_POLICY_BYTES).read_to_end(&mut der))
        .map_err(|e| e.to_string())?;
    Ok(Some(policy_from(&der, path, modified_ms(&meta))?))
}

/// The policy in a `.p7b` file's bytes. The rules come from the content the signature check
/// returns; a message whose signature does not verify is still described (version, counts) from
/// its raw content, but never used.
pub(super) fn policy_from(der: &[u8], path: &Path, modified_ms: i64) -> Result<Policy, String> {
    let (signature, signed) = verify(der);
    let rules = match &signed {
        Some(content) => parse_policy(content),
        None => pkcs7_content(der).and_then(parse_policy),
    }
    .ok_or_else(|| {
        if signed.is_some() || pkcs7_content(der).is_some() {
            "the policy has a layout Vigil does not know".to_string()
        } else {
            "not a signed policy".to_string()
        }
    })?;
    Ok(Policy {
        info: info_of(&rules, path, modified_ms, signature),
        rules,
    })
}

fn info_of(rules: &Rules, path: &Path, modified_ms: i64, signature: Signature) -> PolicyInfo {
    PolicyInfo {
        path: path.display().to_string(),
        version: rules.version.clone(),
        format: rules.format,
        modified_ms,
        used: signature.state == "microsoft",
        signature,
        file_rules: rules.file_rules,
        hash_rules: rules.hash_rules,
        name_rules: rules.name_rules,
        versioned_name_rules: rules.versioned_name_rules,
        attribute_rules: rules.attribute_rules,
        signer_rules: rules.signer_rules,
    }
}

/// The installed policy as last read, by the file's modification time: a policy that could not be
/// read is remembered too, so the watch does not read and verify a broken file every round.
type PolicyCacheEntry = (i64, Option<Arc<Policy>>);

static POLICY_CACHE: Mutex<Option<PolicyCacheEntry>> = Mutex::new(None);

/// The installed policy, parsed once and again only when the file changes (for the watch). `None`
/// when there is none or it cannot be read.
pub fn installed_policy() -> Option<Arc<Policy>> {
    let path = Path::new(&windows_dir()).join(POLICY_FILE);
    let stamp = std::fs::metadata(&path).ok().map(|m| modified_ms(&m))?;
    let mut cache = POLICY_CACHE.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some((when, policy)) = cache.as_ref()
        && *when == stamp
    {
        return policy.clone();
    }
    let policy = read_policy_at(&path).ok().flatten().map(Arc::new);
    *cache = Some((stamp, policy.clone()));
    policy
}
