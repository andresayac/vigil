//! Which files each process, service, driver, task and startup entry runs, and why each looks odd.

use crate::cmdline::{
    ParsedCommand, expand_env, is_file, is_host, is_remote_path, normalize_path, parse_command, resolve_program,
    split_command,
};
use crate::lenient::{Get, int_of, list, lower, or_empty, rx, str_of, strip, take, text, truthy};
use crate::model::{Flag, Role};
use crate::ntpath::{SYSTEM32, ext, isabs, join};
use crate::privacy::{clip, scrub_secrets};
use crate::rules::{file_exists, is_microsoft_signed};
use serde_json::{Map, Value, json};
use std::collections::{BTreeSet, HashMap, HashSet};
use vigil_i18n::tr;

use super::map;

fn start_label(start: &str) -> String {
    match start {
        "Auto" => "automatic".into(),
        "Manual" => "manual".into(),
        "Disabled" => "disabled".into(),
        "Boot" => "boot".into(),
        "System" => "system".into(),
        "Unknown" => "unknown".into(),
        other => lower(other),
    }
}

fn state_label(state: &str) -> String {
    match state {
        "Running" => "running".into(),
        "Stopped" => "stopped".into(),
        other => lower(other),
    }
}

fn trigger_label(trigger: &Value) -> String {
    let name = match trigger {
        Value::Null => return tr!("other"),
        Value::String(s) => s.as_str(),
        other => return if truthy(other) { str_of(other) } else { tr!("other") },
    };
    match name {
        "Logon" => tr!("at logon"),
        "Boot" => tr!("at startup"),
        "Daily" => tr!("daily"),
        "Weekly" => tr!("weekly"),
        "Monthly" => tr!("monthly"),
        "Time" => tr!("scheduled"),
        "Event" => tr!("on an event"),
        "Idle" => tr!("when idle"),
        "Registration" => tr!("on registration"),
        "SessionStateChange" => tr!("on session change"),
        "" => tr!("other"),
        other => other.to_string(),
    }
}

/// Pure hosts: what they do is defined by another entry (the service DLL, the COM object).
pub(super) const PURE_HOSTS: &[&str] = &["svchost.exe", "dllhost.exe"];

pub(super) const SCRIPT_HOSTS: &[&str] = &["wscript.exe", "cscript.exe", "mshta.exe"];

fn lsa_defaults(name: &str) -> &'static [&'static str] {
    match name {
        "Authentication Packages" => &["msv1_0"],
        "Notification Packages" => &["scecli", "rassfm"],
        "Security Packages" => &[
            "kerberos", "msv1_0", "schannel", "wdigest", "tspkg", "pku2u", "cloudap", "livessp",
        ],
        _ => &[],
    }
}

/// One concrete occurrence of a command on the system.
#[derive(Clone, Debug)]
pub(crate) struct Ref {
    pub(crate) role: Role,
    pub(crate) parsed: ParsedCommand,
    pub(crate) flags: Vec<Flag>,
    pub(crate) pid: Option<i64>,
    pub(crate) parent: Option<String>,
}

impl Ref {
    pub(crate) fn new(role: Role, parsed: ParsedCommand) -> Self {
        Self {
            role,
            parsed,
            flags: Vec::new(),
            pid: None,
            parent: None,
        }
    }

    fn with_flags(mut self, flags: Vec<Flag>) -> Self {
        self.flags = flags;
        self
    }
}

/// Auxiliary data gathered while building the references.
#[derive(Clone, Debug, Default)]
pub(crate) struct Aux {
    /// Processes whose file could not be determined: (pid, name).
    pub(crate) pathless: Vec<(i64, String)>,
    pub(crate) unresolved_com: i64,
    /// Configuration findings from the startup entries (modified BootExecute...).
    pub(crate) config: Vec<Map<String, Value>>,
}

pub(super) struct Entity {
    pub(super) kind: &'static str,
    pub(super) key: String,
    pub(super) path: Option<String>,
    pub(super) refs: Vec<Ref>,
}

fn is_system_account(account: &str) -> bool {
    matches!(
        lower(strip(account)).as_str(),
        "localsystem" | "nt authority\\system" | "system" | "s-1-5-18"
    )
}

/// Discards Windows sentinel dates (1999-11-30 = "never").
pub(super) fn valid_date(value: &Value) -> Value {
    match value {
        Value::String(s) if !s.is_empty() && take(s, 4) >= "2000" => value.clone(),
        Value::String(_) | Value::Null => Value::Null,
        other if !truthy(other) => Value::Null,
        other => other.clone(),
    }
}

/// PIDs of the scan itself and of its child processes, so that it does not analyze itself.
fn own_tree(processes: &[Value], self_pid: i64) -> HashSet<i64> {
    let mut own = HashSet::new();
    if self_pid == 0 {
        return own;
    }
    let mut children: HashMap<i64, Vec<i64>> = HashMap::new();
    for proc in processes {
        children
            .entry(int_of(proc.at("ppid")))
            .or_default()
            .push(int_of(proc.at("pid")));
    }
    let mut stack = vec![self_pid];
    while let Some(pid) = stack.pop() {
        if !own.insert(pid) {
            continue;
        }
        if let Some(kids) = children.get(&pid) {
            stack.extend(kids);
        }
    }
    own
}

pub(super) fn process_refs(raw: &Value) -> (Vec<Ref>, Vec<(i64, String)>) {
    let processes = list(raw.at("processes"));
    let mut by_pid: HashMap<i64, &Value> = HashMap::new();
    for p in processes {
        by_pid.insert(int_of(p.at("pid")), p);
    }
    let self_pid = int_of(raw.at("meta").at("self_pid"));
    let own = own_tree(processes, self_pid);
    // The consoles the scan was launched from (cmd, PowerShell...) belong to the user.
    let mut launchers: HashSet<i64> = HashSet::new();
    let ppid_of = |pid: i64| by_pid.get(&pid).map_or(0, |p| int_of(p.at("ppid")));
    let mut pid = ppid_of(self_pid);
    while pid != 0 && !launchers.contains(&pid) && launchers.len() < 12 {
        launchers.insert(pid);
        pid = ppid_of(pid);
    }

    let mut refs = Vec::new();
    let mut pathless = Vec::new();
    for proc in processes {
        let pid = int_of(proc.at("pid"));
        if own.contains(&pid) || pid == 0 || pid == 4 {
            continue;
        }
        let name = text(proc.at("name"));
        if !truthy(proc.at("path")) {
            pathless.push((pid, name));
            continue;
        }
        if launchers.contains(&pid) && is_host(&lower(&name)) {
            continue;
        }
        let path = normalize_path(&str_of(proc.at("path")));
        let cmd = text(proc.at("cmd"));
        let args = if cmd.is_empty() {
            String::new()
        } else {
            split_command(&cmd, None).1
        };
        // The path reported by the system is the reliable one; only the arguments are taken
        // from the command line.
        let mut parsed = parse_command(strip(&format!("\"{path}\" {args}")), None);
        parsed.raw = if cmd.is_empty() { path.clone() } else { cmd.clone() };
        let parent = by_pid
            .get(&int_of(proc.at("ppid")))
            .map(|p| p.at("name"))
            .filter(|n| truthy(n))
            .map(str_of);
        let detail = map(vec![
            ("pid", json!(pid)),
            ("name", or_empty(proc.at("name"))),
            ("started", proc.at("started").clone()),
            ("session", proc.at("session").clone()),
        ]);
        let mut role = Role::new("process", format!("process \"{name}\""), detail);
        role.command = cmd;
        let mut reference = Ref::new(role, parsed);
        reference.pid = Some(pid);
        reference.parent = parent;
        refs.push(reference);
    }
    (refs, pathless)
}

fn service_refs(raw: &Value) -> Vec<Ref> {
    let mut refs = Vec::new();
    for svc in list(raw.at("services")) {
        let name = text(svc.at("name"));
        let command = strip(&text(svc.at("path"))).to_string();
        if command.is_empty() {
            continue;
        }
        let (start, state, account) = (text(svc.at("start")), text(svc.at("state")), text(svc.at("account")));
        let label = format!(
            "service \"{name}\" ({} start, {}{})",
            start_label(&start),
            state_label(&state),
            if account.is_empty() {
                String::new()
            } else {
                format!(", account {account}")
            }
        );
        let detail = map(vec![
            ("name", or_empty(svc.at("name"))),
            ("display", svc.at("display").clone()),
            ("start", json!(start)),
            ("state", json!(state)),
            ("account", json!(account)),
            ("description", svc.at("desc").clone()),
        ]);
        let mut role = Role::new("service", label, detail);
        role.command = command.clone();
        role.persistent = matches!(start.as_str(), "Auto" | "Boot" | "System");
        role.privileged = is_system_account(&account);
        role.active = start != "Disabled";
        let mut parsed = parse_command(&command, None);
        let dll = normalize_path(&text(svc.at("dll")));
        if !dll.is_empty() {
            // Service hosted in svchost: what matters is its DLL.
            if parsed.host.is_none() {
                parsed.host = Some("svchost.exe".into());
            }
            parsed.payload = Some(if isabs(&dll) {
                dll
            } else {
                resolve_program(&dll, None).0
            });
        }
        refs.push(Ref::new(role, parsed));
    }
    refs
}

fn driver_refs(raw: &Value) -> Vec<Ref> {
    let mut refs = Vec::new();
    for drv in list(raw.at("drivers")) {
        let path = normalize_path(&text(drv.at("path")));
        if path.is_empty() {
            continue;
        }
        let (name, start, state) = (text(drv.at("name")), text(drv.at("start")), text(drv.at("state")));
        let label = format!(
            "driver \"{name}\" ({} start, {})",
            start_label(&start),
            state_label(&state)
        );
        let detail = map(vec![
            ("name", or_empty(drv.at("name"))),
            ("display", drv.at("display").clone()),
            ("start", json!(start)),
            ("state", json!(state)),
        ]);
        let mut role = Role::new("driver", label, detail);
        role.command = path.clone();
        role.persistent = matches!(start.as_str(), "Auto" | "Boot" | "System");
        role.privileged = true;
        role.active = start != "Disabled";
        let parsed = ParsedCommand {
            program: Some(path.clone()),
            certain: true,
            ..ParsedCommand::new(&path)
        };
        refs.push(Ref::new(role, parsed));
    }
    refs
}

rx!(TASK_EXEC_EXT, r"(?i)\.(exe|com|bat|cmd|vbs|js|ps1|msi|scr)$");

fn task_refs(raw: &Value) -> (Vec<Ref>, i64) {
    let mut refs = Vec::new();
    let mut unresolved_com = 0;
    for task in list(raw.at("tasks")) {
        let task_path = text(task.at("path"));
        let full = format!(
            "{}{}",
            if task_path.is_empty() { "\\" } else { &task_path },
            text(task.at("name"))
        );
        let state = text(task.at("state"));
        let triggers: BTreeSet<String> = list(task.at("triggers")).iter().map(trigger_label).collect();
        let user = {
            let u = text(task.at("user"));
            if u.is_empty() { text(task.at("group")) } else { u }
        };
        let highest = text(task.at("runlevel")) == "Highest";
        let is_ms_path = lower(&full).starts_with("\\microsoft\\");
        let triggers_text = triggers.into_iter().collect::<Vec<_>>().join(", ");
        let triggers_text = if triggers_text.is_empty() {
            tr!("no trigger")
        } else {
            triggers_text
        };
        let user_text = if user.is_empty() { tr!("unknown") } else { user.clone() };
        let highest_text = if highest {
            tr!("; highest privileges")
        } else {
            String::new()
        };
        let disabled_text = if state == "Disabled" {
            tr!("; disabled")
        } else {
            String::new()
        };
        let label = tr!(
            "scheduled task \"{0}\" ({1}; as {2}{3}{4})",
            full,
            triggers_text,
            user_text,
            highest_text,
            disabled_text
        );
        let detail = map(vec![
            ("task_path", task.at("path").clone()),
            ("task_name", task.at("name").clone()),
            ("author", task.at("author").clone()),
            ("date", task.at("date").clone()),
            ("last_run", valid_date(task.at("last_run"))),
            ("hidden", json!(truthy(task.at("hidden")))),
            ("description", task.at("desc").clone()),
        ]);
        for action in list(task.at("actions")) {
            let (command, parsed) = match action.at("type").as_str() {
                Some("exec") => {
                    let mut exe = strip(&text(action.at("exe"))).to_string();
                    let args = strip(&text(action.at("args"))).to_string();
                    if exe.is_empty() {
                        continue;
                    }
                    // "Program" and "arguments" are separate fields: when the whole field is a path
                    // (it exists, or it ends in an executable extension) there is no ambiguity.
                    if exe.contains(' ')
                        && !exe.starts_with('"')
                        && (is_file(&expand_env(&exe)) || TASK_EXEC_EXT.is_match(&exe))
                    {
                        exe = format!("\"{exe}\"");
                    }
                    let command = if args.is_empty() { exe } else { format!("{exe} {args}") };
                    let cwd = text(action.at("cwd"));
                    let parsed = parse_command(&command, if cwd.is_empty() { None } else { Some(&cwd) });
                    (command, parsed)
                }
                Some("com") => {
                    let server = strip(&text(action.at("server"))).to_string();
                    if server.is_empty() {
                        if is_ms_path {
                            unresolved_com += 1;
                            continue;
                        }
                        let command = tr!("COM object {0} (not registered)", str_of(action.at("clsid")));
                        let parsed = ParsedCommand::new(&command);
                        (command, parsed)
                    } else {
                        let parsed = parse_command(&server, None);
                        (server, parsed)
                    }
                }
                _ => continue,
            };
            let mut role = Role::new("task", label.clone(), detail.clone());
            role.command = command;
            role.persistent = state != "Disabled";
            role.privileged = highest || is_system_account(&user);
            role.active = state != "Disabled";
            let mut flags = Vec::new();
            if truthy(task.at("hidden")) && !is_ms_path {
                flags.push(Flag::new("hidden_task", 10, tr!("scheduled task marked as hidden")));
            }
            refs.push(Ref::new(role, parsed).with_flags(flags));
        }
    }
    (refs, unresolved_com)
}

rx!(LIST_PART, r#""[^"]+"|[^\s,]+"#);

rx!(ACTIVE_SETUP_COMMAND, r"[\\.]");

/// Splits lists of paths (commas or spaces) while respecting quotes.
pub(super) fn split_list(value: &str) -> Vec<String> {
    LIST_PART
        .find_all(value)
        .into_iter()
        .map(|p| p.trim_matches('"').to_string())
        .filter(|p| !p.is_empty())
        .collect()
}

/// The label of a DLL hook and the program that loads it.
pub(super) fn hook_label(source: &str, name: &str, location: &str) -> (String, String) {
    match source {
        "print_monitor" => (
            tr!("print monitor \"{0}\" ({1})", name, location),
            tr!("the Print Spooler"),
        ),
        "print_processor" => (
            tr!("print processor \"{0}\" ({1})", name, location),
            tr!("the Print Spooler"),
        ),
        "time_provider" => (
            tr!("time provider \"{0}\" ({1})", name, location),
            tr!("the Windows Time service"),
        ),
        "netsh_helper" => (tr!("netsh helper \"{0}\" ({1})", name, location), "netsh".to_string()),
        "network_provider" => (
            tr!("network provider \"{0}\" ({1})", name, location),
            tr!("the sign-in process"),
        ),
        "winsock_provider" => (
            tr!("Winsock provider {0} ({1})", name, location),
            tr!("every program that uses the network"),
        ),
        "known_dll" => (
            tr!("KnownDLLs entry \"{0}\" ({1})", name, location),
            tr!("every program"),
        ),
        "ifeo_verifier" => (
            tr!("verifier DLL attached to \"{0}\" ({1})", name, location),
            name.to_string(),
        ),
        "amsi_provider" => (
            tr!("AMSI provider \"{0}\" ({1})", name, location),
            tr!("every program that runs scripts"),
        ),
        _ => (tr!(".NET profiler \"{0}\" ({1})", name, location), tr!(".NET programs")),
    }
}

// Folders no program installs into, anywhere in the path.
rx!(
    COM_ODD_FOLDER,
    r"(?i)\\(temp|tmp|downloads|desktop|documents)\\|^[a-z]:\\users\\public\\"
);

// A file put straight into AppData or ProgramData, outside any program's own folder.
rx!(
    COM_ODD_ROOT,
    r"(?i)^[a-z]:\\programdata\\[^\\]+$|\\appdata\\(roaming|local|locallow)\\[^\\]+$"
);

/// The signal of a per-user COM class that shadows one Windows registers, once its file is known.
/// A signed vendor server in its own folder gives none (per-user installs of signed apps register
/// COM classes too); an unsigned file, a signed file in a folder no program installs into, or a
/// missing file does. Classes Explorer or a Windows task load (`crate::com::KNOWN_TARGETS`) weigh
/// more.
pub(super) fn com_hijack_flag(
    refs: &[Ref],
    info: Option<&Map<String, Value>>,
    path: &str,
    signed: bool,
) -> Option<Flag> {
    let r = refs
        .iter()
        .find(|r| r.role.detail.get("source").and_then(Value::as_str) == Some("com_hijack"))?;
    let target = text(r.role.detail.at("target"));
    let known = !target.is_empty();
    if !file_exists(info) {
        return Some(Flag::new(
            "com_hijack",
            if known { 45 } else { 30 },
            tr!(
                "replaces a class Windows registers with a file that does not exist: the object no longer works, and any file put there later would be loaded"
            ),
        ));
    }
    if !signed {
        return Some(Flag::new(
            "com_hijack",
            if known { 70 } else { 50 },
            if known {
                tr!("unsigned file loaded in place of {0} for your account", target)
            } else {
                tr!("unsigned file loaded in place of a class Windows registers, for your account")
            },
        ));
    }
    if COM_ODD_FOLDER.is_match(path) || COM_ODD_ROOT.is_match(path) {
        return Some(Flag::new(
            "com_hijack",
            if known { 45 } else { 30 },
            tr!("loaded in place of a class Windows registers, from a folder no program installs into"),
        ));
    }
    if known && !is_microsoft_signed(info) {
        return Some(Flag::new(
            "com_hijack",
            20,
            tr!("signed file loaded in place of {0} for your account", target),
        ));
    }
    None
}

/// What an Explorer extension does, for its label.
fn shell_extension_kind(kind: &str) -> String {
    match kind {
        "context_menu" => tr!("context menu handler"),
        "property_sheet" => tr!("property page"),
        "drag_drop" => tr!("drag-and-drop handler"),
        "copy_hook" => tr!("copy hook"),
        "column_handler" => tr!("column handler"),
        "icon_overlay" => tr!("icon overlay"),
        "thumbnail_provider" => tr!("thumbnail provider"),
        "preview_handler" => tr!("preview handler"),
        "shell_service_object" => tr!("shell service object"),
        "delay_load" => tr!("delay-loaded shell service object"),
        "shared_task_scheduler" => tr!("shared task scheduler object"),
        "execute_hook" => tr!("ShellExecute hook"),
        "browser_helper" => tr!("browser helper object"),
        _ => tr!("extension"),
    }
}

/// The signal of an Explorer extension, once its DLL is known. Microsoft-signed DLLs and signed
/// vendor DLLs in their own folders give none (cloud drives, archivers, Git clients, Office and
/// graphics panels all register these). Objects Explorer loads when it starts (shell service
/// objects, SharedTaskScheduler, ShellExecute hooks) weigh more: they run for every user at every
/// sign-in without anyone opening a menu.
pub(super) fn shell_extension_flag(
    refs: &[Ref],
    info: Option<&Map<String, Value>>,
    path: &str,
    signed: bool,
) -> Option<Flag> {
    let mine: Vec<&Ref> = refs
        .iter()
        .filter(|r| r.role.detail.get("source").and_then(Value::as_str) == Some(crate::shellext::SOURCE))
        .collect();
    let first = mine.first()?;
    let startup = mine.iter().any(|r| truthy(r.role.detail.at("startup")));
    let what = shell_extension_kind(&text(first.role.detail.at("kind")));
    if !file_exists(info) {
        return Some(Flag::new(
            "shell_extension_missing",
            5,
            tr!(
                "Explorer {0} whose DLL is gone: a leftover of an uninstalled program",
                what
            ),
        ));
    }
    if !signed {
        return Some(Flag::new(
            "shell_extension_unsigned",
            if startup { 50 } else { 30 },
            if startup {
                tr!("unsigned DLL Explorer loads when it starts ({0})", what)
            } else {
                tr!("unsigned DLL loaded into Explorer ({0})", what)
            },
        ));
    }
    if crate::rules::is_user_writable(path) {
        return Some(Flag::new(
            "shell_extension_user_folder",
            if startup { 45 } else { 25 },
            tr!(
                "DLL loaded into Explorer ({0}) from a folder standard users can change: another program could replace it",
                what
            ),
        ));
    }
    if mine.iter().any(|r| truthy(r.role.detail.at("shadowed"))) && !is_microsoft_signed(info) {
        return Some(Flag::new(
            "shell_extension_replaced",
            20,
            tr!(
                "your account's registration replaces the DLL the computer registers for this Explorer {0}",
                what
            ),
        ));
    }
    None
}

/// Vigil's own entry: the user's Run value `Vigil` holding exactly that command. It is left out of
/// the inventory like Vigil's own processes; the same name with any other command is analyzed.
fn own_autostart(location: &str, name: &str, command: &str) -> bool {
    location.to_ascii_uppercase().starts_with("HKCU\\")
        && name.eq_ignore_ascii_case("Vigil")
        && std::env::current_exe().is_ok_and(|exe| {
            command
                .trim()
                .eq_ignore_ascii_case(&vigil_sys::startup::own_command(&exe))
        })
}

/// Startup-entry references and configuration findings (modified BootExecute...).
pub(super) fn autorun_refs(raw: &Value) -> (Vec<Ref>, Vec<Map<String, Value>>) {
    let mut refs = Vec::new();
    let mut config = Vec::new();
    let mut shortcuts: HashMap<String, &Value> = HashMap::new();
    for s in list(raw.at("system").at("shortcuts")) {
        let key = s.get("lnk").map(str_of).unwrap_or_default();
        shortcuts.insert(lower(&key), s);
    }
    let userinit_default = lower(&join(&SYSTEM32, &["userinit.exe"]));

    // BITS jobs with a notify command line come from `sysconfig.bits`.
    let bits = crate::bits::autoruns(raw.at("sysconfig").at(crate::bits::SECTION));
    for entry in list(raw.at("autoruns")).iter().chain(bits.iter()) {
        let source_value = entry.at("source").clone();
        let source = source_value.as_str().unwrap_or("");
        let name = text(entry.at("name"));
        let command = strip(&text(entry.at("command"))).to_string();
        let location = text(entry.at("location"));
        let enabled = entry.get("enabled").is_none_or(truthy);
        let off = if enabled { String::new() } else { tr!(" (disabled)") };
        let privileged = (location.starts_with("HKLM")
            && (matches!(
                source,
                "winlogon"
                    | "appinit_dlls"
                    | "boot_execute"
                    | "lsa_package"
                    | "appcert_dlls"
                    | "service_failure"
                    | "rdp_initial_program"
            ) || crate::hooks::HOOK_SOURCES.contains(&source)))
            || source == "class_hijack";

        let mut add = |cmd: &str,
                       label: String,
                       flags: Vec<Flag>,
                       detail: Option<Map<String, Value>>,
                       parsed: Option<ParsedCommand>| {
            let detail = detail.unwrap_or_else(|| {
                map(vec![
                    ("source", source_value.clone()),
                    ("reg_key", json!(location)),
                    ("value", or_empty(entry.at("name"))),
                ])
            });
            let mut role = Role::new("startup", label, detail);
            role.command = cmd.to_string();
            role.persistent = true;
            role.active = enabled;
            role.privileged = privileged;
            let parsed = parsed.unwrap_or_else(|| parse_command(cmd, None));
            refs.push(Ref::new(role, parsed).with_flags(flags));
        };

        match source {
            "run" if own_autostart(&location, &name, &command) => {}
            "run" => add(
                &command,
                tr!("startup entry \"{0}\" in {1}{2}", name, location, off),
                vec![],
                None,
                None,
            ),
            "startup_folder" => {
                let file_path = text(entry.at("file"));
                let detail = map(vec![
                    ("source", source_value.clone()),
                    ("file", or_empty(entry.at("file"))),
                ]);
                match shortcuts
                    .get(&lower(&file_path))
                    .filter(|s| truthy(s) && truthy(s.at("target")))
                {
                    Some(shortcut) => {
                        let cmd = strip(&format!(
                            "\"{}\" {}",
                            str_of(shortcut.at("target")),
                            text(shortcut.at("args"))
                        ))
                        .to_string();
                        add(
                            &cmd,
                            tr!("shortcut \"{0}\" in the Startup folder{1}", name, off),
                            vec![],
                            Some(detail),
                            None,
                        );
                    }
                    None => add(
                        &format!("\"{file_path}\""),
                        tr!("file \"{0}\" in the Startup folder{1}", name, off),
                        vec![],
                        Some(detail),
                        None,
                    ),
                }
            }
            "active_setup" => {
                // Some Windows components store a marker here ("U", "/UserInstall"), not a command.
                if ACTIVE_SETUP_COMMAND.is_match(&command) && !command.starts_with('/') {
                    add(&command, tr!("Active Setup \"{0}\"", name), vec![], None, None);
                }
            }
            "winlogon" => {
                if name == "Shell" {
                    if lower(&command) == "explorer.exe" && location.starts_with("HKLM") {
                        continue;
                    }
                    let flag = Flag::new(
                        "winlogon_modified",
                        70,
                        tr!("the Winlogon Shell is modified: it runs at every logon"),
                    );
                    for part in command.split(',') {
                        let part = strip(part);
                        if !part.is_empty() {
                            add(
                                part,
                                tr!("Winlogon Shell ({0})", location),
                                vec![flag.clone()],
                                None,
                                None,
                            );
                        }
                    }
                } else if name == "Userinit" {
                    for part in command.split(',') {
                        let part = strip(part);
                        if part.is_empty() || lower(&resolve_program(part, None).0) == userinit_default {
                            continue;
                        }
                        add(
                            part,
                            tr!("Winlogon Userinit ({0})", location),
                            vec![Flag::new(
                                "winlogon_modified",
                                70,
                                tr!("Winlogon Userinit launches an additional program at every logon"),
                            )],
                            None,
                            None,
                        );
                    }
                } else if name == "VmApplet" && lower(&command).starts_with("systempropertiesperformance.exe") {
                    continue;
                } else {
                    add(
                        &command,
                        format!("Winlogon {name} ({location})"),
                        vec![Flag::new(
                            "winlogon_modified",
                            60,
                            tr!("Winlogon value \"{0}\" is set (normally empty)", name),
                        )],
                        None,
                        None,
                    );
                }
            }
            "appinit_dlls" => {
                let weight = if enabled { 60 } else { 30 };
                for dll in split_list(&command) {
                    let path = normalize_path(&dll);
                    let parsed = ParsedCommand {
                        program: Some(path),
                        certain: true,
                        ..ParsedCommand::new(&dll)
                    };
                    add(
                        &dll,
                        tr!(
                            "AppInit_DLLs ({0}){1}",
                            location,
                            if enabled {
                                String::new()
                            } else {
                                tr!(" (loading disabled)")
                            }
                        ),
                        vec![Flag::new(
                            "appinit_dll",
                            weight,
                            tr!("DLL injected into every program with a graphical interface"),
                        )],
                        None,
                        Some(parsed),
                    );
                }
            }
            "appcert_dlls" => {
                let path = normalize_path(&command);
                let parsed = ParsedCommand {
                    program: Some(path),
                    certain: true,
                    ..ParsedCommand::new(&command)
                };
                add(
                    &command,
                    format!("AppCertDlls \"{name}\""),
                    vec![Flag::new(
                        "appcert_dll",
                        60,
                        tr!("DLL injected into every process that creates other processes"),
                    )],
                    None,
                    Some(parsed),
                );
            }
            "ifeo_debugger" => {
                // On an accessibility program it is the classic sign-in screen backdoor: it runs
                // with SYSTEM rights before anyone signs in.
                let backdoor = crate::hooks::ACCESSIBILITY
                    .iter()
                    .any(|(program, _)| lower(&name) == *program);
                add(
                    &command,
                    tr!("debugger attached to \"{0}\" ({1})", name, location),
                    vec![if backdoor {
                        Flag::new(
                            "debugger_hook",
                            75,
                            tr!(
                                "runs instead of \"{0}\", which Windows starts from the sign-in screen with SYSTEM rights",
                                name
                            ),
                        )
                    } else {
                        Flag::new(
                            "debugger_hook",
                            50,
                            tr!("runs instead of \"{0}\" every time that program is opened", name),
                        )
                    }],
                    None,
                    None,
                );
            }
            "boot_execute" => {
                // BootExecute holds "autocheck autochk *" on every Windows; SetupExecute and
                // Execute are empty.
                if !(name == "BootExecute" && lower(&command).starts_with("autocheck autochk")) {
                    let title = if name == "BootExecute" {
                        tr!("BootExecute modified")
                    } else {
                        tr!("Session Manager value \"{0}\" set", name)
                    };
                    config.push(map(vec![
                        ("topic", json!("boot_execute")),
                        ("title", json!(title)),
                        ("score", json!(50)),
                        ("detail", json!({"value": command, "key": location})),
                        ("text", json!(tr!("a native program runs before Windows starts"))),
                    ]));
                }
            }
            "lsa_package" => {
                if lsa_defaults(&name).contains(&lower(&command).as_str()) {
                    continue;
                }
                let dll = if ext(&command).is_empty() {
                    format!("{command}.dll")
                } else {
                    command.clone()
                };
                let path = if isabs(&dll) { dll } else { join(&SYSTEM32, &[&dll]) };
                let parsed = ParsedCommand {
                    program: Some(path),
                    certain: true,
                    ..ParsedCommand::new(&command)
                };
                add(
                    &command,
                    tr!("LSA security package \"{0}\" ({1})", command, name),
                    vec![Flag::new(
                        "custom_lsa_package",
                        50,
                        tr!("loaded inside the process that holds Windows credentials"),
                    )],
                    None,
                    Some(parsed),
                );
            }
            "logon_script" | "legacy_load" => add(
                &command,
                tr!("logon script ({0} → {1})", location, name),
                vec![Flag::new(
                    "legacy_autostart",
                    40,
                    tr!("old and unusual startup mechanism, used for persistence"),
                )],
                None,
                None,
            ),
            "class_hijack" => {
                if command.is_empty() {
                    // Only DelegateExecute: a COM object takes over the handler.
                    config.push(map(vec![
                        ("topic", json!("uac_bypass")),
                        ("title", json!(tr!("Per-user handler for \"{0}\"", name))),
                        ("score", json!(60)),
                        (
                            "detail",
                            json!({"key": location, "delegate_execute": text(entry.at("delegate"))}),
                        ),
                        (
                            "text",
                            json!(tr!(
                                "Windows programs that elevate without asking open this handler: a known way to bypass UAC"
                            )),
                        ),
                    ]));
                } else {
                    // File managers can register Folder for the user; the other classes are never
                    // set per user by normal software.
                    let weight = if name.eq_ignore_ascii_case("Folder") { 40 } else { 70 };
                    add(
                        &command,
                        tr!("per-user handler for \"{0}\" ({1})", name, location),
                        vec![Flag::new(
                            "uac_bypass",
                            weight,
                            tr!(
                                "Windows programs that elevate without asking run it with administrator rights: a known way to bypass UAC"
                            ),
                        )],
                        None,
                        None,
                    );
                }
            }
            "com_hijack" => {
                let kind = text(entry.at("kind"));
                let target = text(entry.at("target"));
                let detail = map(vec![
                    ("source", source_value.clone()),
                    ("reg_key", json!(location)),
                    ("value", or_empty(entry.at("name"))),
                    ("kind", json!(kind)),
                    ("target", json!(target)),
                    ("machine", entry.at("machine").clone()),
                ]);
                if kind == "scriptlet" {
                    // A scriptlet runs script code (often fetched from the internet) every time a
                    // program creates the object: no file to judge, always worth a look.
                    config.push(map(vec![
                        ("topic", json!("com_scriptlet")),
                        ("title", json!(tr!("Per-user COM class runs a script: {0}", name))),
                        ("score", json!(70)),
                        ("detail", Value::Object(detail)),
                        (
                            "text",
                            json!(tr!(
                                "a per-user registration replaces a class Windows registers and makes it run the script {0} whenever a program uses it",
                                command
                            )),
                        ),
                    ]));
                    continue;
                }
                let file = text(entry.at("file"));
                if file.is_empty() {
                    continue;
                }
                let label = if target.is_empty() {
                    tr!("per-user COM class {0} ({1})", name, location)
                } else {
                    tr!("per-user COM class {0}, {1} ({2})", name, target, location)
                };
                // Signed or not, and where the file lives, is judged with the file
                // (`evaluate_file`): per-user installs of signed apps register COM classes too.
                let parsed = ParsedCommand {
                    program: Some(file),
                    certain: true,
                    ..ParsedCommand::new(&command)
                };
                add(&command, label, vec![], Some(detail), Some(parsed));
            }
            "shell_extension" => {
                let file = text(entry.at("file"));
                if file.is_empty() {
                    continue;
                }
                let kind = text(entry.at("kind"));
                let detail = map(vec![
                    ("source", source_value.clone()),
                    ("reg_key", json!(location)),
                    ("value", or_empty(entry.at("name"))),
                    ("kind", json!(kind)),
                    ("clsid", or_empty(entry.at("clsid"))),
                    ("class_name", or_empty(entry.at("class_name"))),
                    ("startup", json!(truthy(entry.at("startup")))),
                    ("shadowed", json!(truthy(entry.at("shadowed")))),
                ]);
                let class = text(entry.at("class_name"));
                let shown = if class.is_empty() { name.clone() } else { class };
                let label = tr!(
                    "Explorer {0} \"{1}\" ({2})",
                    shell_extension_kind(&kind),
                    shown,
                    location
                );
                // Signed or not, and where the DLL lives, is judged with the file
                // (`shell_extension_flag`): cloud drives, archivers and Office register these too.
                let parsed = ParsedCommand {
                    program: Some(file),
                    certain: true,
                    ..ParsedCommand::new(&command)
                };
                add(&command, label, vec![], Some(detail), Some(parsed));
            }
            "print_monitor" | "print_processor" | "time_provider" | "netsh_helper" | "network_provider"
            | "winsock_provider" | "known_dll" | "ifeo_verifier" | "clr_profiler" | "amsi_provider" => {
                let file = text(entry.at("file"));
                if file.is_empty() {
                    continue;
                }
                let (label, _) = hook_label(source, &name, &location);
                // Where the DLL lives and whether it is signed are judged with the file
                // (`evaluate_file`): Windows keeps these in System32, vendors in Program Files.
                let mut flags = Vec::new();
                match source {
                    "ifeo_verifier" => flags.push(Flag::new(
                        "verifier_dll",
                        60,
                        tr!(
                            "DLL loaded into \"{0}\" every time it starts (Application Verifier hook)",
                            name
                        ),
                    )),
                    "clr_profiler" => flags.push(Flag::new(
                        "clr_profiler",
                        // Disabled (COR_ENABLE_PROFILING is not 1): only a leftover.
                        if enabled { 35 } else { 10 },
                        tr!("DLL loaded into .NET programs as a profiler"),
                    )),
                    _ => {}
                }
                let parsed = ParsedCommand {
                    program: Some(file.clone()),
                    certain: true,
                    ..ParsedCommand::new(&command)
                };
                add(&command, label, flags, None, Some(parsed));
            }
            "screensaver" => {
                let file = text(entry.at("file"));
                let flags = if lower(ext(&file)) == ".scr" {
                    vec![]
                } else {
                    vec![Flag::new(
                        "screensaver_not_scr",
                        40,
                        tr!(
                            "the screensaver is not a .scr file: Windows starts this program whenever the computer is idle"
                        ),
                    )]
                };
                add(&command, tr!("screensaver ({0})", location), flags, None, None);
            }
            "runonceex" => {
                // "C:\x.dll|Function|args" loads a DLL; anything else is a command.
                let parsed = command.split_once('|').map(|(dll, _)| ParsedCommand {
                    program: Some(normalize_path(dll)),
                    certain: true,
                    ..ParsedCommand::new(&command)
                });
                add(
                    &command,
                    tr!("RunOnceEx \"{0}\" ({1})", name, location),
                    // Some installers use it for a step after a restart; it deletes itself once run.
                    vec![Flag::new(
                        "runonceex",
                        25,
                        tr!("runs once at the next sign-in through RunOnceEx, an old mechanism abused to load DLLs"),
                    )],
                    None,
                    parsed,
                );
            }
            // Several Windows services set one: the program is judged like any other file.
            "service_failure" => add(
                &command,
                tr!("recovery program of the service \"{0}\"", name),
                vec![],
                None,
                None,
            ),
            "aedebug" => {
                let auto = truthy(entry.at("auto"));
                let flags = if auto {
                    vec![Flag::new(
                        "aedebug_auto",
                        20,
                        tr!("starts on its own every time a program crashes"),
                    )]
                } else {
                    vec![]
                };
                add(&command, tr!("crash debugger ({0})", location), flags, None, None);
            }
            "rdp_initial_program" => add(
                &command,
                tr!("Remote Desktop start program ({0})", location),
                vec![Flag::new(
                    "rdp_initial_program",
                    50,
                    tr!("runs instead of the desktop whenever someone signs in with Remote Desktop"),
                )],
                None,
                None,
            ),
            // A BITS job's notify command line: BITS runs it when the job finishes or fails, and
            // keeps the job across restarts. Few normal programs use it; the program is judged as a
            // file on top of this signal.
            "bits_notify" => {
                let detail = map(vec![
                    ("source", source_value.clone()),
                    ("job", or_empty(entry.at("job"))),
                    ("owner", or_empty(entry.at("owner"))),
                    ("value", or_empty(entry.at("name"))),
                ]);
                let file = text(entry.at("file"));
                let parsed = (!file.is_empty()).then(|| ParsedCommand {
                    program: Some(file.clone()),
                    certain: true,
                    ..ParsedCommand::new(&command)
                });
                add(
                    &command,
                    tr!("BITS job \"{0}\" runs it when it finishes ({1})", name, location),
                    vec![Flag::new(
                        "bits_notify",
                        30,
                        tr!(
                            "a background transfer (BITS) job runs this program when it finishes or fails; BITS keeps the job across restarts, which malware uses to start again"
                        ),
                    )],
                    Some(detail),
                    parsed,
                );
            }
            // Office: the DLL is judged as a file (signature, folder); a signed vendor add-in in
            // its own folder carries no signal of its own.
            "office_test" | "office_addin" | "office_startup" => {
                let file = text(entry.at("file"));
                if file.is_empty() {
                    continue;
                }
                let (label, flags) = match source {
                    "office_test" => (
                        tr!("\"Office test\" DLL ({0})", location),
                        vec![Flag::new(
                            "office_test",
                            70,
                            tr!(
                                "every Office program loads this DLL when it starts; Office itself never uses this key"
                            ),
                        )],
                    ),
                    "office_addin" => (tr!("Office add-in \"{0}\" ({1})", name, location), vec![]),
                    _ => (
                        tr!("Office add-in file \"{0}\" in {1}", name, location),
                        vec![Flag::new(
                            "office_startup_dll",
                            20,
                            tr!("Word or Excel loads this DLL every time it starts"),
                        )],
                    ),
                };
                let parsed = ParsedCommand {
                    program: Some(file.clone()),
                    certain: true,
                    ..ParsedCommand::new(&command)
                };
                add(&command, label, flags, None, Some(parsed));
            }
            _ => {}
        }
    }

    for consumer in list(raw.at("system").at("wmi").at("consumers")) {
        let class = text(consumer.at("class"));
        let cname = text(consumer.at("name"));
        if class == "CommandLineEventConsumer" {
            let cmd = {
                let c = text(consumer.at("command"));
                strip(&if c.is_empty() { text(consumer.at("exe")) } else { c }).to_string()
            };
            if cmd.is_empty() {
                continue;
            }
            let mut role = Role::new(
                "wmi",
                tr!("permanent WMI subscription \"{0}\"", cname),
                map(vec![("name", json!(cname)), ("class", json!(class))]),
            );
            role.command = cmd.clone();
            role.persistent = true;
            role.privileged = true;
            refs.push(Ref::new(role, parse_command(&cmd, None)).with_flags(vec![Flag::new(
                "wmi_persistence",
                50,
                tr!("runs through a permanent WMI subscription (low-visibility persistence)"),
            )]));
        } else if class == "ActiveScriptEventConsumer" {
            let script = {
                let s = text(consumer.at("script"));
                if s.is_empty() {
                    text(consumer.at("script_file"))
                } else {
                    s
                }
            };
            config.push(map(vec![
                ("topic", json!("wmi_script")),
                ("title", json!(tr!("Permanent WMI script \"{0}\"", cname))),
                ("score", json!(55)),
                (
                    "detail",
                    json!({"engine": consumer.at("engine"), "script": clip(&scrub_secrets(&script), 1500)}),
                ),
                (
                    "text",
                    json!(tr!("script that WMI runs on its own (low-visibility persistence)")),
                ),
                ("scan", json!(script)),
            ]));
        }
    }
    (refs, config)
}

/// Every occurrence of a command on the system, plus auxiliary data.
pub(crate) fn build_references(raw: &Value) -> (Vec<Ref>, Aux) {
    let (mut refs, pathless) = process_refs(raw);
    let (tasks, unresolved_com) = task_refs(raw);
    let (autoruns, config) = autorun_refs(raw);
    refs.extend(service_refs(raw));
    refs.extend(driver_refs(raw));
    refs.extend(tasks);
    refs.extend(autoruns);
    refs.extend(crate::svcsec::hidden_refs(raw));
    (
        refs,
        Aux {
            pathless,
            unresolved_com,
            config,
        },
    )
}

/// Files whose signature must be checked.
pub(crate) fn needed_paths(refs: &[Ref]) -> Vec<String> {
    let mut paths = BTreeSet::new();
    for r in refs {
        for candidate in [&r.parsed.program, &r.parsed.payload].into_iter().flatten() {
            // A file on another computer is never checked: opening it would connect to that
            // server and offer the user's credentials.
            if !candidate.is_empty() && isabs(candidate) && !is_remote_path(candidate) {
                paths.insert(candidate.clone());
            }
        }
    }
    paths.into_iter().collect()
}
