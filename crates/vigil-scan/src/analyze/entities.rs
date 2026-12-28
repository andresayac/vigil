//! One item per file or command: its signature, its roles, the rules that match and the score.

use crate::cmdline::{ParsedCommand, SCRIPT_EXTS, is_system_only_host};
use crate::ip;
use crate::lenient::{Get, int_of, is_false, is_true, list, lower, or_empty, rx, str_of, strip, text, truthy};
use crate::model::{Flag, Item, Role};
use crate::ntpath::{basename, ext, isabs};
use crate::privacy::{clip, scrub_secrets};
use crate::rules::{
    file_exists, in_microsoft_home, is_microsoft_signed, is_user_writable, label_flags, location_flags, name_flags,
    scan_command,
};
use serde_json::{Map, Value, json};
use std::collections::{BTreeSet, HashMap, HashSet};
use vigil_i18n::tr;

use super::references::{Entity, PURE_HOSTS, Ref, SCRIPT_HOSTS, com_hijack_flag, hook_label, shell_extension_flag};
use super::{Files, map};

#[derive(Default)]
pub(crate) struct NetEntry {
    listen: BTreeSet<String>,
    exposed: BTreeSet<String>,
    remote: BTreeSet<String>,
}

pub(crate) fn network_by_pid(raw: &Value) -> HashMap<i64, NetEntry> {
    let net = raw.at("network");
    let mut out: HashMap<i64, NetEntry> = HashMap::new();
    for conn in list(net.at("tcp")) {
        let pid = int_of(conn.at("pid"));
        if conn.at("state").as_str() == Some("Listen") {
            let endpoint = format!("tcp {}:{}", str_of(conn.at("laddr")), str_of(conn.at("lport")));
            let entry = out.entry(pid).or_default();
            entry.listen.insert(endpoint.clone());
            if !ip::is_loopback_text(&text(conn.at("laddr"))) {
                entry.exposed.insert(endpoint);
            }
        } else if ip::is_public(&text(conn.at("raddr"))) {
            let remote = format!("{}:{}", str_of(conn.at("raddr")), str_of(conn.at("rport")));
            out.entry(pid).or_default().remote.insert(remote);
        }
    }
    for endpoint in list(net.at("udp")) {
        // Ephemeral UDP ports (>= 49152) are noise: only the fixed ones matter.
        if int_of(endpoint.at("lport")) < 49152 && !ip::is_loopback_text(&text(endpoint.at("laddr"))) {
            let text = format!("udp {}:{}", str_of(endpoint.at("laddr")), str_of(endpoint.at("lport")));
            let entry = out.entry(int_of(endpoint.at("pid"))).or_default();
            entry.listen.insert(text.clone());
            entry.exposed.insert(text);
        }
    }
    out
}

rx!(WHITESPACE_RUN, r"\s+");

pub(super) fn command_key(raw_command: &str) -> String {
    lower(strip(&WHITESPACE_RUN.replace_all(raw_command, " ")))
}

pub(crate) fn file_info<'a>(files: &'a Files, path: &str) -> Option<&'a Map<String, Value>> {
    files.get(&lower(path)).and_then(Value::as_object)
}

/// The program is a Microsoft binary in one of its usual folders.
fn is_windows_binary(program: Option<&str>, files: &Files) -> bool {
    match program {
        Some(p) if !p.is_empty() && isabs(p) => is_microsoft_signed(file_info(files, p)) && in_microsoft_home(p),
        _ => true, // bare unresolved name: treated as the system interpreter
    }
}

fn entity_key(r: &Ref, files: &Files) -> (&'static str, String, Option<String>) {
    let parsed = &r.parsed;
    if parsed.host.is_some() {
        if let Some(payload) = parsed.payload.as_deref()
            && !payload.is_empty()
            && isabs(payload)
            && !parsed.compound
        {
            return ("file", lower(payload), Some(payload.to_string()));
        }
        // No payload file: with a Windows interpreter what counts is the command. With a
        // third-party interpreter (Git bash, python, node...) what must be judged is the
        // binary itself, unless it starts automatically with inline code.
        let persistent_code = r.role.persistent
            && (parsed.inline.as_deref().is_some_and(|i| !i.is_empty()) || !strip(&parsed.args).is_empty());
        if is_windows_binary(parsed.program.as_deref(), files) || persistent_code {
            return ("cmd", command_key(&parsed.raw), None);
        }
    }
    if let Some(program) = parsed.program.as_deref().filter(|p| !p.is_empty()) {
        return ("file", lower(program), Some(program.to_string()));
    }
    ("cmd", command_key(&parsed.raw), None)
}

fn signature_text_of(info: Option<&Map<String, Value>>) -> String {
    let Some(info) = info.filter(|i| !i.is_empty()) else {
        return tr!("not checked");
    };
    if is_false(info.at("exists")) {
        return tr!("the file does not exist");
    }
    let signer = text(info.at("signer"));
    match info.at("sig_status") {
        Value::String(s) if s == "Valid" => {
            if signer.is_empty() {
                "valid".into()
            } else {
                format!("valid · {signer}")
            }
        }
        Value::String(s) if s == "NotSigned" => "unsigned".into(),
        Value::String(s) if s == "HashMismatch" => tr!("BROKEN (file modified after signing) · {0}", signer),
        Value::String(s) if s == "NotTrusted" => tr!("untrusted (unknown issuer) · {0}", signer),
        Value::Null => tr!("unverifiable (no access)"),
        other => format!("unverifiable ({})", str_of(other)),
    }
}

/// Checks that the Windows interpreter launching the command is the original binary.
fn host_flag(parsed: &ParsedCommand, files: &Files) -> Option<Flag> {
    let host = parsed.host.as_deref()?;
    let program = parsed.program.as_deref().filter(|p| !p.is_empty())?;
    if !is_system_only_host(host) || !isabs(program) {
        return None;
    }
    let info = file_info(files, program)?;
    if !is_true(info.at("exists")) {
        return None;
    }
    if !is_microsoft_signed(Some(info)) {
        return Some(Flag::new(
            "fake_host",
            70,
            tr!(
                "\"{0}\" is not the original Windows binary (possible impersonation)",
                host
            ),
        ));
    }
    if !in_microsoft_home(program) {
        return Some(Flag::new(
            "misplaced_host",
            35,
            tr!(
                "copy of \"{0}\" outside the Windows folders (possible DLL side-loading)",
                host
            ),
        ));
    }
    None
}

// MSIX/Store packages: the files carry no individual signature, the whole package is signed
// and Windows protects the folder. 8wekyb3d8bbwe and cw5n1h2txyewy are Microsoft's publisher IDs.
rx!(
    MSIX_RE,
    r"(?i)^[a-z]:\\program files\\windowsapps\\(?P<name>[^\\_]+)_[^\\_]*_[^\\_]*_[^\\_]*_(?P<pub>[a-z0-9]{13})\\"
);

const MS_PACKAGE_PUBLISHERS: &[&str] = &["8wekyb3d8bbwe", "cw5n1h2txyewy"];

/// Signature status in plain language.
pub fn signature_text(item: &Item) -> String {
    let info = item.file.as_ref();
    let not_signed = info.is_some_and(|i| i.at("sig_status").as_str() == Some("NotSigned"));
    if truthy(item.facts.at("msix_package")) && not_signed {
        return tr!(
            "signed at MSIX package level ({0})",
            str_of(item.facts.at("msix_package"))
        );
    }
    if let Some(i) = info.filter(|i| !i.is_empty())
        && is_true(i.at("exists"))
        && let Some(path) = item.path.as_deref().filter(|p| !p.is_empty())
        && SCRIPT_EXTS.iter().any(|e| lower(path).ends_with(e))
        && i.at("sig_status").as_str() != Some("Valid")
    {
        return tr!("unsigned script (normal for scripts)");
    }
    signature_text_of(info)
}

/// Signals that depend on how it is invoked (valid for files and commands).
fn common_flags(item: &mut Item, refs: &[Ref], files: &Files) {
    for r in refs {
        let parsed = &r.parsed;
        for flag in &r.flags {
            item.add_flag(flag.clone());
        }
        for flag in scan_command(&[Some(&parsed.raw), parsed.inline.as_deref(), parsed.decoded.as_deref()]) {
            item.add_flag(flag);
        }
        if parsed.hidden {
            item.add_flag(Flag::new("hidden_window", 15, tr!("runs with a hidden window")));
        }
        if parsed.decoded.as_deref().is_some_and(|d| !d.is_empty()) {
            item.add_flag(Flag::new(
                "encoded_powershell",
                20,
                tr!("PowerShell command encoded in Base64"),
            ));
        }
        if parsed.payload_url.as_deref().is_some_and(|u| !u.is_empty()) {
            item.add_flag(Flag::new("remote_payload", 50, tr!("runs content directly from a URL")));
        }
        if let Some(flag) = host_flag(parsed, files) {
            item.add_flag(flag);
        }
        if parsed.host.as_deref().is_some_and(|h| SCRIPT_HOSTS.contains(&h)) && r.role.persistent && r.role.active {
            item.add_flag(Flag::new(
                "startup_script",
                15,
                tr!("script launched automatically by a Windows script host"),
            ));
        }
    }
}

fn collect_roles(item: &mut Item, refs: &[Ref], network: &HashMap<i64, NetEntry>) {
    let process_refs: Vec<&Ref> = refs.iter().filter(|r| r.role.kind == "process").collect();
    if !process_refs.is_empty() {
        let parents: Vec<String> = process_refs
            .iter()
            .filter_map(|r| r.parent.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .take(4)
            .collect();
        let names: Vec<String> = process_refs
            .iter()
            .map(|r| text(r.role.detail.at("name")))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let count = process_refs.len();
        let mut label = if count == 1 {
            tr!("{0} running process", count)
        } else {
            tr!("{0} running processes", count)
        };
        if !parents.is_empty() {
            label.push_str(&tr!(" (launched by {0})", parents.join(", ")));
        }
        let pids: Vec<Value> = process_refs.iter().map(|r| json!(r.pid)).take(10).collect();
        item.roles.push(Role::new(
            "process",
            label,
            map(vec![
                ("pids", Value::Array(pids)),
                ("count", json!(count)),
                ("names", json!(names)),
                ("parents", json!(parents)),
            ]),
        ));
        let (mut listen, mut exposed, mut remote) = (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
        for r in &process_refs {
            let pid = r.pid.filter(|&p| p != 0).unwrap_or(-1);
            if let Some(entry) = network.get(&pid) {
                listen.extend(entry.listen.iter().cloned());
                exposed.extend(entry.exposed.iter().cloned());
                remote.extend(entry.remote.iter().cloned());
            }
        }
        if !listen.is_empty() || !remote.is_empty() {
            let first = |set: &BTreeSet<String>, n: usize| set.iter().take(n).cloned().collect::<Vec<_>>();
            item.network = map(vec![
                ("listen", json!(first(&listen, 12))),
                ("exposed", json!(first(&exposed, 12))),
                ("remote", json!(first(&remote, 10))),
                ("remote_total", json!(remote.len())),
            ]);
        }
    }
    let mut seen: HashSet<&str> = HashSet::new();
    for r in refs {
        if r.role.kind == "process" || seen.contains(r.role.label.as_str()) {
            continue;
        }
        seen.insert(&r.role.label);
        item.roles.push(r.role.clone());
    }

    let mut commands: Vec<String> = Vec::new();
    let mut ordered: Vec<&Ref> = refs.iter().collect();
    ordered.sort_by_key(|r| (r.flags.is_empty(), r.role.kind == "process"));
    let path_lower = lower(item.path.as_deref().unwrap_or(""));
    for r in ordered {
        let text = strip(&scrub_secrets(&r.parsed.raw)).to_string();
        if !text.is_empty() && !commands.contains(&text) && lower(&text) != path_lower {
            commands.push(text);
        }
        if let Some(decoded) = r.parsed.decoded.as_deref() {
            let decoded = strip(&scrub_secrets(decoded)).to_string();
            if !decoded.is_empty() && !item.decoded.contains(&decoded) {
                item.decoded.push(decoded);
            }
        }
    }
    if commands.len() > 4 {
        item.facts
            .insert("other_command_lines".into(), json!(commands.len() - 4));
    }
    commands.truncate(4);
    item.commands = commands;
    item.decoded.truncate(2);
}

struct Ctx {
    network: HashMap<i64, NetEntry>,
    detected_paths: HashSet<String>,
    exclusions: Vec<String>,
    /// Privileged services' programs whose real permissions were read: whether standard users can
    /// change the program or its folder (`svcsec.rs`).
    acl_writable: HashMap<String, bool>,
    /// Driver files on Microsoft's vulnerable driver blocklist, by lower-case path (`vulndrv.rs`).
    vulnerable_drivers: HashMap<String, Value>,
}

fn evaluate_file(entity: &Entity, files: &Files, ctx: &Ctx) -> Item {
    let path = entity.path.clone().unwrap_or_else(|| entity.key.clone());
    let info = file_info(files, &path);
    let base = basename(&path).to_string();
    let extension = lower(ext(&base));
    let is_script = SCRIPT_EXTS.contains(&extension.as_str());
    let valid = info.is_some_and(|i| !i.is_empty() && i.at("sig_status").as_str() == Some("Valid"));
    let ms_signed = is_microsoft_signed(info);

    let description = info.map(|i| text(i.at("description"))).unwrap_or_default();
    let company = info.map(|i| text(i.at("company"))).unwrap_or_default();
    let subtitle = [description.as_str(), company.as_str()]
        .into_iter()
        .filter(|x| !x.is_empty())
        .collect::<Vec<_>>()
        .join(" · ");
    let mut item = Item::new(
        "executable",
        base.clone(),
        if subtitle.is_empty() { path.clone() } else { subtitle },
    );
    item.path = Some(path.clone());
    item.file = info.cloned();
    let msix = MSIX_RE.captures(&path);
    let has_info = info.is_some_and(|i| !i.is_empty());
    let package_signed =
        msix.is_some() && has_info && info.is_some_and(|i| i.at("sig_status").as_str() == Some("NotSigned"));
    let ms_package = msix
        .as_ref()
        .and_then(|m| m.name("pub"))
        .is_some_and(|p| MS_PACKAGE_PUBLISHERS.contains(&lower(p.as_str()).as_str()));
    if let Some(name) = msix.as_ref().and_then(|m| m.name("name")) {
        item.facts.insert("msix_package".into(), json!(name.as_str()));
    }
    collect_roles(&mut item, &entity.refs, &ctx.network);
    let hosts: BTreeSet<String> = entity
        .refs
        .iter()
        .filter_map(|r| r.parsed.host.clone())
        .filter(|h| !h.is_empty())
        .collect();
    if !hosts.is_empty() {
        item.facts
            .insert("launched_by".into(), json!(hosts.into_iter().collect::<Vec<_>>()));
    }

    let is_running = entity.refs.iter().any(|r| r.role.kind == "process");
    let has_persistent = entity.refs.iter().any(|r| r.role.persistent && r.role.active);

    // --- existence and signature
    match info {
        None => item.add_flag(Flag::new("not_found", 0, tr!("the file it runs could not be located"))),
        Some(i) if is_false(i.at("exists")) => {
            if is_running {
                item.add_flag(Flag::new(
                    "process_without_file",
                    25,
                    tr!("the process is still alive but its file no longer exists on disk"),
                ));
            } else if entity.refs.iter().all(|r| r.parsed.certain) {
                item.add_flag(Flag::new(
                    "orphan",
                    5,
                    tr!("points to a file that no longer exists (leftover of an uninstalled program)"),
                ));
            } else {
                item.add_flag(Flag::new("not_found", 0, tr!("the file it runs could not be located")));
            }
        }
        Some(i) if i.at("exists").is_null() => {
            item.add_flag(Flag::new(
                "unverifiable",
                0,
                tr!("no access to verify the file (requires administrator)"),
            ));
        }
        Some(i) => {
            let status = i.at("sig_status");
            match status.as_str() {
                Some("HashMismatch") => item.add_flag(Flag::new(
                    "broken_signature",
                    60,
                    tr!("the digital signature does not match: the file was modified after it was signed"),
                )),
                Some("NotTrusted") => item.add_flag(Flag::new(
                    "untrusted_signature",
                    35,
                    tr!("signed with a certificate that Windows does not trust"),
                )),
                Some("NotSigned") => {
                    if extension == ".sys" {
                        item.add_flag(Flag::new(
                            "unsigned_driver",
                            50,
                            tr!("kernel driver without a digital signature"),
                        ));
                    } else if !is_script && !package_signed {
                        // Only an administrator can write to Program Files: it weighs less than in a user folder.
                        item.add_flag(Flag::new(
                            "unsigned",
                            if is_user_writable(&path) { 20 } else { 10 },
                            tr!("no digital signature"),
                        ));
                    }
                }
                Some("Valid") => {}
                _ if !is_script => item.add_flag(Flag::new(
                    "unverifiable_signature",
                    10,
                    tr!("the signature could not be verified ({0})", str_of(status)),
                )),
                _ => {}
            }
            if !is_script
                && !valid
                && !package_signed
                && company.is_empty()
                && description.is_empty()
                && is_user_writable(&path)
            {
                item.add_flag(Flag::new(
                    "no_metadata",
                    10,
                    tr!("the file declares no publisher or description"),
                ));
            }
        }
    }

    // --- location and name
    for flag in location_flags(&path) {
        if valid {
            // Signed installers and updaters routinely use temporary folders.
            if flag.weight >= 30 {
                item.add_flag(Flag::new(flag.code, flag.weight.div_euclid(2), flag.text));
            }
        } else {
            item.add_flag(flag);
        }
    }
    for flag in name_flags(&path, ms_signed || ms_package, valid || package_signed) {
        item.add_flag(flag);
    }

    common_flags(&mut item, &entity.refs, files);

    let product = info.map(|i| text(i.at("product"))).unwrap_or_default();
    let mut names = vec![path.clone(), description.clone(), product];
    for r in &entity.refs {
        for key in ["name", "display", "task_name", "value"] {
            names.push(text(r.role.detail.at(key)));
        }
    }
    for flag in label_flags(&names.iter().map(String::as_str).collect::<Vec<_>>()) {
        item.add_flag(flag);
    }

    // --- privileges and persistence
    // For a privileged service's program the real permissions, when they were read, replace the
    // guess from the folder name.
    let service_writable = ctx
        .acl_writable
        .get(&lower(&path))
        .copied()
        .unwrap_or_else(|| is_user_writable(&path));
    if !valid
        && file_exists(info)
        && service_writable
        && entity
            .refs
            .iter()
            .any(|r| r.role.kind == "service" && r.role.privileged && r.role.active)
    {
        item.add_flag(Flag::new(
            "system_service_user_path",
            25,
            tr!("service with SYSTEM privileges whose file is in a user-writable folder"),
        ));
    }
    if !valid && file_exists(info) && is_user_writable(&path) {
        if entity
            .refs
            .iter()
            .any(|r| r.role.kind == "task" && r.role.privileged && r.role.active)
        {
            item.add_flag(Flag::new(
                "elevated_task_user_path",
                20,
                tr!("task with highest privileges whose file is in a user-writable folder"),
            ));
        }
        if has_persistent && !is_script {
            item.add_flag(Flag::new(
                "unsigned_autostart_user_path",
                10,
                tr!("starts automatically, is unsigned and lives in a user folder"),
            ));
        }
    }
    // A DLL registered in a Windows hook (spooler, LSA, Winsock, profilers...) runs inside a
    // Windows process: there an unsigned file matters wherever it lives, and a folder standard
    // users can change matters even when it is signed (the file can be swapped).
    let hook = entity.refs.iter().find_map(|r| {
        let source = r.role.detail.get("source").and_then(Value::as_str)?;
        crate::hooks::HOOK_SOURCES.contains(&source).then_some((source, r))
    });
    if let Some((source, r)) = hook
        && file_exists(info)
    {
        if !valid && !package_signed {
            item.add_flag(Flag::new(
                "unsigned_hook_dll",
                40,
                tr!("DLL without a valid signature loaded into a Windows process"),
            ));
        }
        if source == "amsi_provider"
            && valid
            && !ms_signed
            && !crate::svcsec::is_security_vendor(&info.map(|i| text(i.at("signer"))).unwrap_or_default())
        {
            item.add_flag(Flag::new(
                "amsi_unknown_vendor",
                20,
                tr!("AMSI provider from a publisher that is not a known security vendor: it sees every script before it runs"),
            ));
        }
        if is_user_writable(&path) && !matches!(source, "ifeo_verifier" | "clr_profiler") {
            let flag = if source == "network_provider" {
                Flag::new(
                    "hook_user_folder",
                    60,
                    tr!(
                        "receives your password in clear text every time you sign in, from a folder standard users can change"
                    ),
                )
            } else {
                let name = text(r.role.detail.at("value"));
                let (_, host) = hook_label(source, &name, "");
                Flag::new(
                    "hook_user_folder",
                    45,
                    tr!("DLL loaded by {0} from a folder standard users can change", host),
                )
            };
            item.add_flag(flag);
        }
    }
    if let Some(flag) = com_hijack_flag(&entity.refs, info, &path, valid || package_signed) {
        item.add_flag(flag);
    }
    if let Some(flag) = shell_extension_flag(&entity.refs, info, &path, valid || package_signed) {
        item.add_flag(flag);
    }
    if let Some(flag) = crate::svcsec::hidden_flag(&entity.refs, info, &path) {
        item.add_flag(flag);
    }
    if !valid && truthy(item.network.at("exposed")) {
        item.add_flag(Flag::new(
            "network_listener",
            10,
            tr!("accepts network connections from other computers and is unsigned"),
        ));
    }

    let low = lower(&path);
    if let Some(found) = ctx.vulnerable_drivers.get(&low) {
        item.add_flag(crate::vulndrv::flag(found));
    }
    if ctx.detected_paths.contains(&low) {
        item.add_flag(Flag::new(
            "defender_detected",
            60,
            tr!("Microsoft Defender detected this same file before"),
        ));
    }
    for excluded in &ctx.exclusions {
        if &low == excluded || low.starts_with(&format!("{}\\", excluded.trim_end_matches('\\'))) {
            item.add_flag(Flag::new(
                "defender_excluded",
                30,
                tr!("is inside an antivirus exclusion (Defender does not scan it)"),
            ));
            break;
        }
    }

    item.rescore();
    let weighted = item.flags.iter().any(|f| f.weight > 0);
    let clean_invocation = !entity.refs.iter().any(|r| r.parsed.compound);
    let genuine_microsoft = (ms_signed && in_microsoft_home(&path)) || (ms_package && (valid || package_signed));
    item.trusted = genuine_microsoft && !weighted && clean_invocation;
    if item.trusted {
        item.what = tr!("Microsoft component with a valid signature");
    }
    item
}

fn evaluate_command(entity: &Entity, files: &Files, ctx: &Ctx) -> Item {
    let first = &entity.refs[0].parsed;
    let host = match &first.host {
        Some(h) if !h.is_empty() => h.clone(),
        _ => match first.program.as_deref().filter(|p| !p.is_empty()) {
            Some(program) => lower(basename(program)),
            None => "command".into(),
        },
    };
    let raw = strip(&scrub_secrets(&first.raw)).to_string();
    let title = clip(&raw, 110);
    let mut item = Item::new(
        "command",
        if title.is_empty() { host.clone() } else { title },
        tr!("command run by {0}", host),
    );
    item.facts.insert("host".into(), json!(host));
    if !first.chain.is_empty() {
        let mut chain = vec![host.clone()];
        chain.extend(first.chain.iter().cloned());
        item.facts.insert("chain".into(), json!(chain));
    }
    collect_roles(&mut item, &entity.refs, &ctx.network);
    if item.commands.is_empty() && !raw.is_empty() {
        item.commands = vec![raw];
    }
    common_flags(&mut item, &entity.refs, files);
    if let Some(flag) = crate::svcsec::hidden_flag(&entity.refs, None, "") {
        item.add_flag(flag);
    }
    let mut names = vec![first.raw.clone()];
    for r in &entity.refs {
        for key in ["name", "task_name", "value"] {
            names.push(text(r.role.detail.at(key)));
        }
    }
    for flag in label_flags(&names.iter().map(String::as_str).collect::<Vec<_>>()) {
        item.add_flag(flag);
    }
    if let Some(program) = first.program.as_deref()
        && !program.is_empty()
        && !isabs(program)
        && first.host.is_none()
    {
        item.add_flag(Flag::new(
            "not_found",
            0,
            tr!("the program it runs could not be located"),
        ));
    }
    item.rescore();

    let weighted = item.flags.iter().any(|f| f.weight > 0);
    // An interpreter process without any signal adds nothing; those that start automatically are still reviewed.
    item.trusted = !weighted && (!item.persistent() || PURE_HOSTS.contains(&host.as_str()));
    if item.trusted {
        item.what = tr!("Windows interpreter process with no risk signals");
    }
    item
}

/// Groups by publisher the binaries that have a valid signature and no signals.
fn group_signed(items: Vec<Item>) -> Vec<Item> {
    let mut groups: Vec<(String, Vec<Item>)> = Vec::new();
    let mut rest = Vec::new();
    for item in items {
        let signer = item
            .file
            .as_ref()
            .map(|i| strip(&text(i.at("signer"))).to_string())
            .unwrap_or_default();
        let valid = item
            .file
            .as_ref()
            .is_some_and(|i| i.at("sig_status").as_str() == Some("Valid"));
        if item.kind == "executable" && !item.trusted && item.score == 0 && valid && !signer.is_empty() {
            match groups.iter_mut().find(|(s, _)| *s == signer) {
                Some((_, members)) => members.push(item),
                None => groups.push((signer, vec![item])),
            }
        } else {
            rest.push(item);
        }
    }

    for (signer, mut members) in groups {
        if members.len() == 1 {
            rest.extend(members);
            continue;
        }
        members.sort_by_key(|m| lower(m.path.as_deref().unwrap_or("")));
        let mut group = Item::new(
            "group",
            signer,
            tr!("{0} components with a valid signature", members.len()),
        );
        for member in &members {
            let info = member.file.clone().unwrap_or_default();
            group.members.push(json!({
                "name": member.title, "path": member.path,
                "description": or_empty(info.at("description")), "company": or_empty(info.at("company")),
                "roles": member.roles.iter().map(|r| r.label.clone()).collect::<Vec<_>>(),
                "network": member.network,
            }));
            group
                .roles
                .extend(member.roles.iter().filter(|r| r.kind != "process").cloned());
            for flag in &member.flags {
                group.add_flag(flag.clone());
            }
        }
        let running = members
            .iter()
            .filter(|m| m.roles.iter().any(|r| r.kind == "process"))
            .count();
        group.facts.insert("running".into(), json!(running));
        group.rescore();
        rest.push(group);
    }
    rest
}

rx!(
    DETECTION_RESOURCE,
    r"(?i)^(?:file|containerfile|process):_?(.+?)(?:->.*)?$"
);

pub(crate) fn evaluate_entities(raw: &Value, refs: Vec<Ref>, files: &Files) -> Vec<Item> {
    let mut entities: Vec<Entity> = Vec::new();
    let mut index: HashMap<(&'static str, String), usize> = HashMap::new();
    for r in refs {
        let (kind, key, path) = entity_key(&r, files);
        if key.is_empty() {
            continue;
        }
        match index.get(&(kind, key.clone())) {
            Some(&i) => entities[i].refs.push(r),
            None => {
                index.insert((kind, key.clone()), entities.len());
                entities.push(Entity {
                    kind,
                    key,
                    path,
                    refs: vec![r],
                });
            }
        }
    }

    let system = raw.at("system");
    let mut detected = HashSet::new();
    for detection in list(system.at("defender_detections")) {
        for resource in list(detection.at("resources")) {
            if let Some(caps) = DETECTION_RESOURCE.captures(&str_of(resource))
                && let Some(found) = caps.get(1)
            {
                detected.insert(lower(strip(found.as_str())));
            }
        }
    }
    let exclusions = list(system.at("defender_pref").at("exclusion_path"))
        .iter()
        .filter(|p| truthy(p) && !str_of(p).starts_with("N/A"))
        .map(|p| lower(&str_of(p)))
        .collect();
    let ctx = Ctx {
        network: network_by_pid(raw),
        detected_paths: detected,
        exclusions,
        acl_writable: crate::svcsec::acl_writable(raw),
        vulnerable_drivers: crate::vulndrv::matches_by_path(raw),
    };

    let items = entities
        .iter()
        .map(|entity| {
            if entity.kind == "file" {
                evaluate_file(entity, files, &ctx)
            } else {
                evaluate_command(entity, files, &ctx)
            }
        })
        .collect();
    group_signed(items)
}
