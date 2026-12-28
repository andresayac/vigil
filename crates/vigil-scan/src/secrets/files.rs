//! Reads the files worth a look, within limits, and says what each holds.

use crate::lenient::rx;
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use super::kinds::{ENV_LINE, capture_ok, line_kinds, placeholder};
use super::{
    ATTR_OFFLINE, ATTR_RECALL_ON_DATA_ACCESS, ATTR_RECALL_ON_OPEN, FILE_LIMIT, MAX_BYTES, MAX_ENTRIES, MAX_FILES,
    MAX_LINES,
};

/// What a file holds: the kinds found and the line numbers (empty when only the end was read).
#[derive(Debug, Default, Clone, PartialEq)]
pub(crate) struct Found {
    pub kinds: Vec<&'static str>,
    pub lines: Vec<usize>,
    pub count: usize,
}

impl Found {
    pub(super) fn add(&mut self, kinds: &[&'static str], line: Option<usize>) {
        if kinds.is_empty() {
            return;
        }
        self.count += 1;
        for kind in kinds {
            if !self.kinds.contains(kind) {
                self.kinds.push(kind);
            }
        }
        if let Some(line) = line
            && self.lines.len() < MAX_LINES
        {
            self.lines.push(line);
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.kinds.is_empty()
    }
}

/// Every line checked with `check`; line numbers only when `numbered` (the text is the whole file).
pub(super) fn scan_lines(text: &str, numbered: bool, check: impl Fn(&str) -> Vec<&'static str>) -> Found {
    let mut found = Found::default();
    for (index, line) in text.lines().enumerate() {
        let kinds = check(line);
        found.add(&kinds, numbered.then_some(index + 1));
    }
    found
}

/// A `.env` line `NAME=value` whose name says it is a secret, or any known token.
fn env_kinds(line: &str) -> Vec<&'static str> {
    let mut kinds = line_kinds(line);
    if let Some(caps) = ENV_LINE.captures(line) {
        let value = caps.get(2).map(|m| m.as_str()).unwrap_or("");
        let value = value.split(" #").next().unwrap_or("").trim();
        if !placeholder(value) && !kinds.contains(&"secret") && !kinds.contains(&"password") {
            kinds.push("secret");
        }
    }
    kinds
}

/// Windows setup answer files: `<Password><Value>…` (AutoLogon, AdministratorPassword, local
/// accounts) and sysprep.inf's `AdminPassword`. After setup Windows replaces the value with
/// `*SENSITIVE*DATA*DELETED*`, which is not a secret.
pub(crate) fn unattend_found(text: &str) -> Found {
    rx!(
        XML_VALUE,
        r"(?is)<(?:AdministratorPassword|Password)>\s*<Value>([^<]*)</Value>"
    );
    rx!(INF_VALUE, r#"(?im)^\s*AdminPassword\s*=\s*"?([^"\r\n]*)"?"#);
    let mut found = Found::default();
    let mut offset = 0;
    while let Some(caps) = XML_VALUE.captures(&text[offset..]) {
        let (Some(all), Some(value)) = (caps.get(0), caps.get(1)) else {
            break;
        };
        if !placeholder(value.as_str()) {
            let line = text[..offset + all.start()].matches('\n').count() + 1;
            found.add(&["unattend_password"], Some(line));
        }
        offset += all.end();
    }
    for (index, line) in text.lines().enumerate() {
        if INF_VALUE
            .captures(line)
            .and_then(|c| c.get(1))
            .is_some_and(|v| !placeholder(v.as_str()))
        {
            found.add(&["unattend_password"], Some(index + 1));
        }
    }
    found
}

/// Group Policy preference files: a non-empty `cpassword` (encrypted with a key Microsoft published).
pub(crate) fn gpp_found(text: &str) -> Found {
    rx!(CPASSWORD, r#"(?i)\bcpassword="([^"]+)""#);
    scan_lines(text, true, |line| {
        if CPASSWORD
            .captures(line)
            .and_then(|c| c.get(1))
            .is_some_and(|v| !v.as_str().trim().is_empty())
        {
            vec!["gpp_cpassword"]
        } else {
            Vec::new()
        }
    })
}

/// A PEM, OpenSSH or PuTTY private key that is not protected by a passphrase.
pub(crate) fn private_key_found(text: &str) -> bool {
    if text.contains("PuTTY-User-Key-File-") {
        return text.lines().any(|l| l.trim().eq_ignore_ascii_case("Encryption: none"));
    }
    let Some(start) = text.find("-----BEGIN ") else {
        return false;
    };
    let header = text[start..].lines().next().unwrap_or("");
    if !header.contains("PRIVATE KEY-----") || header.contains("ENCRYPTED") || text.contains("Proc-Type: 4,ENCRYPTED") {
        return false;
    }
    if header.contains("OPENSSH PRIVATE KEY") {
        // openssh-key-v1\0, then the cipher name as a length-prefixed string: "none" = no passphrase.
        let body: String = text[start..]
            .lines()
            .skip(1)
            .take_while(|l| !l.starts_with("-----END"))
            .collect::<String>();
        let bytes = base64_decode(&body[..body.len().min(200)]);
        let magic = b"openssh-key-v1\0";
        let Some(rest) = bytes.strip_prefix(magic.as_slice()) else {
            return false;
        };
        let Some(len) = rest
            .get(..4)
            .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize)
        else {
            return false;
        };
        return rest.get(4..4 + len) == Some(b"none".as_slice());
    }
    true
}

/// Standard base64 (no padding needed); stops at the first character outside the alphabet.
fn base64_decode(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buffer = 0u32;
    let mut bits = 0;
    for c in text.bytes() {
        let value = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'\r' | b'\n' | b' ' => continue,
            _ => break,
        };
        buffer = (buffer << 6) | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
            buffer &= (1 << bits) - 1;
        }
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum FileKind {
    Rdp,
    Env,
    Kdbx,
    Key,
    AwsCredentials,
    GitCredentials,
    Npmrc,
    Pypirc,
    Connections,
    Docker,
    AzureTokens,
    ConfigText,
    PasswordList,
}

const TEXT_EXTENSIONS: &[&str] = &[
    "txt", "csv", "md", "json", "xml", "ini", "conf", "cfg", "yml", "yaml", "toml",
];

const LIST_WORDS: &[&str] = &[
    "password",
    "passwd",
    "contraseña",
    "contrasena",
    "credential",
    "secrets",
    "logins",
    "claves",
    "senha",
    "motdepasse",
    "mots de passe",
    "mot de passe",
    "密码",
];

/// Which files are worth opening, from their name and folder alone.
pub(crate) fn file_kind(path: &Path) -> Option<FileKind> {
    let name = path.file_name()?.to_string_lossy().to_lowercase();
    let parent = path
        .parent()
        .and_then(|p| p.file_name())
        .map(|n| n.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    let in_folder = |folder: &str| {
        path.ancestors().skip(1).any(|a| {
            a.file_name()
                .is_some_and(|n| n.to_string_lossy().eq_ignore_ascii_case(folder))
        })
    };
    let extension = path
        .extension()
        .map(|e| e.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    Some(match () {
        _ if extension == "rdp" => FileKind::Rdp,
        _ if name == ".env" || name.starts_with(".env.") || extension == "env" => FileKind::Env,
        _ if extension == "kdbx" => FileKind::Kdbx,
        _ if matches!(name.as_str(), "id_rsa" | "id_dsa" | "id_ecdsa" | "id_ed25519")
            || matches!(extension.as_str(), "pem" | "key" | "ppk") =>
        {
            FileKind::Key
        }
        _ if name == "credentials" && parent == ".aws" => FileKind::AwsCredentials,
        _ if name == ".git-credentials" => FileKind::GitCredentials,
        _ if name == ".npmrc" => FileKind::Npmrc,
        _ if name == ".pypirc" => FileKind::Pypirc,
        _ if name == "web.config" || (name.starts_with("appsettings") && extension == "json") => FileKind::Connections,
        _ if name == "config.json" && parent == ".docker" => FileKind::Docker,
        _ if in_folder(".azure") && matches!(name.as_str(), "accesstokens.json" | "msal_token_cache.json") => {
            FileKind::AzureTokens
        }
        _ if in_folder(".config") && TEXT_EXTENSIONS.contains(&extension.as_str()) => FileKind::ConfigText,
        _ if TEXT_EXTENSIONS.contains(&extension.as_str()) && LIST_WORDS.iter().any(|w| name.contains(w)) => {
            FileKind::PasswordList
        }
        _ => return None,
    })
}

/// What a file of that kind holds (text already read).
pub(crate) fn file_found(kind: FileKind, text: &str) -> Found {
    rx!(RDP_PASSWORD, r"(?i)^\s*password 51:b:\s*[0-9A-F]{8,}");
    rx!(
        AWS_SECRET,
        r"(?i)^\s*aws_(?:secret_access_key|session_token)\s*=\s*\S{8,}"
    );
    rx!(GIT_LINE, r"(?i)^[a-z][a-z0-9+.-]*://[^:/\s]+:[^@\s]{3,}@");
    rx!(NPM_LINE, r"(?i)(?:_authToken|_auth|_password)\s*=\s*(\S+)");
    rx!(PYPI_LINE, r"(?i)^\s*password\s*[:=]\s*(\S+)");
    rx!(DOCKER_AUTH, r#"(?i)"auth"\s*:\s*"([A-Za-z0-9+/=]{8,})""#);
    rx!(
        AZURE_TOKEN,
        r#"(?i)"(?:accessToken|refresh_token|secret)"\s*:\s*"[^"]{20,}""#
    );
    let only = |kind: &'static str, matched: bool| if matched { vec![kind] } else { Vec::new() };
    match kind {
        FileKind::Rdp => scan_lines(text, true, |l| only("rdp_password", RDP_PASSWORD.is_match(l))),
        FileKind::Env => scan_lines(text, true, env_kinds),
        FileKind::Kdbx => {
            let mut found = Found::default();
            found.add(&["password_database"], None);
            found
        }
        FileKind::Key => {
            let mut found = Found::default();
            if private_key_found(text) {
                found.add(&["private_key"], None);
            }
            found
        }
        FileKind::AwsCredentials => scan_lines(text, true, |l| only("aws_credentials", AWS_SECRET.is_match(l))),
        FileKind::GitCredentials => scan_lines(text, true, |l| only("git_credentials", GIT_LINE.is_match(l))),
        FileKind::Npmrc => scan_lines(text, true, |l| {
            only("npm_token", capture_ok(NPM_LINE.captures(l), &[1]))
        }),
        FileKind::Pypirc => scan_lines(text, true, |l| {
            only("pypi_password", capture_ok(PYPI_LINE.captures(l), &[1]))
        }),
        FileKind::Connections => scan_lines(text, true, |l| {
            let mut kinds = line_kinds(l);
            kinds.retain(|k| *k != "secret");
            kinds
        }),
        FileKind::Docker => scan_lines(text, true, |l| only("docker_credentials", DOCKER_AUTH.is_match(l))),
        FileKind::AzureTokens => scan_lines(text, true, |l| only("azure_tokens", AZURE_TOKEN.is_match(l))),
        FileKind::ConfigText => scan_lines(text, true, line_kinds),
        FileKind::PasswordList => {
            let mut found = scan_lines(text, true, line_kinds);
            if !text.trim().is_empty() {
                found.add(&["password_list"], None);
                found.count = found.count.max(1);
            }
            found
        }
    }
}

/// What one scan may still read, and what it skipped.
#[derive(Debug, Default)]
pub(crate) struct Budget {
    pub entries: usize,
    pub files: usize,
    pub bytes: u64,
    pub skipped_links: usize,
    pub skipped_cloud: usize,
    pub exhausted: bool,
}

impl Budget {
    pub(super) fn entry(&mut self) -> bool {
        if self.entries >= MAX_ENTRIES {
            self.exhausted = true;
            return false;
        }
        self.entries += 1;
        true
    }

    pub(super) fn can_read(&mut self) -> bool {
        if self.files >= MAX_FILES || self.bytes >= MAX_BYTES {
            self.exhausted = true;
            return false;
        }
        true
    }
}

#[cfg(windows)]
fn attributes(meta: &fs::Metadata) -> u32 {
    use std::os::windows::fs::MetadataExt;
    meta.file_attributes()
}

#[cfg(not(windows))]
fn attributes(_: &fs::Metadata) -> u32 {
    0
}

/// Counts and refuses links and cloud placeholders. `meta` must not follow links.
///
/// A link is a symbolic link or a junction (a name-surrogate reparse point, which is what
/// `is_symlink` tests on Windows). OneDrive files are reparse points too, but with a cloud tag:
/// those that are on disk are read like any file; those that are not (recall on open or on data
/// access, offline) are skipped, so nothing is downloaded.
pub(super) fn openable(meta: &fs::Metadata, budget: &mut Budget) -> bool {
    if meta.file_type().is_symlink() {
        budget.skipped_links += 1;
        return false;
    }
    let attrs = attributes(meta);
    if attrs & (ATTR_OFFLINE | ATTR_RECALL_ON_OPEN | ATTR_RECALL_ON_DATA_ACCESS) != 0 {
        budget.skipped_cloud += 1;
        return false;
    }
    true
}

/// Reads a whole file up to the limit, or its last `FILE_LIMIT` bytes when `tail` and it is longer.
/// Returns the text and whether it is complete (line numbers are only true then).
pub(super) fn read_text(path: &Path, tail: bool, budget: &mut Budget) -> Option<(String, bool)> {
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.is_file() || !openable(&meta, budget) || !budget.can_read() {
        return None;
    }
    let size = meta.len();
    if size > FILE_LIMIT && !tail {
        return None;
    }
    let mut file = fs::File::open(path).ok()?;
    let complete = size <= FILE_LIMIT;
    if !complete {
        file.seek(SeekFrom::Start(size - FILE_LIMIT)).ok()?;
    }
    let mut bytes = Vec::new();
    file.take(FILE_LIMIT).read_to_end(&mut bytes).ok()?;
    budget.files += 1;
    budget.bytes += bytes.len() as u64;
    Some((crate::persist::decode(&bytes), complete))
}

/// Files under `root` (down to `depth` folder levels) whose name is worth opening.
pub(super) fn candidates(root: &Path, depth: usize, budget: &mut Budget, out: &mut Vec<(PathBuf, FileKind)>) {
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    let mut folders = Vec::new();
    for entry in entries.flatten() {
        if !budget.entry() {
            return;
        }
        // DirEntry::metadata does not follow links on Windows (it comes from the directory listing).
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        let path = entry.path();
        if meta.file_type().is_symlink() {
            budget.skipped_links += 1;
        } else if meta.is_dir() {
            let name = entry.file_name().to_string_lossy().to_lowercase();
            if depth > 0
                && !matches!(name.as_str(), "node_modules" | ".git" | "$recycle.bin" | "appdata")
                && openable(&meta, budget)
            {
                folders.push(path);
            }
        } else if let Some(kind) = file_kind(&path) {
            out.push((path, kind));
        }
    }
    folders.sort();
    for folder in folders {
        candidates(&folder, depth - 1, budget, out);
    }
}
