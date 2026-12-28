//! What this computer is and shares: Windows' edition and build, its maker and model, the last
//! update installed, the folders shared on the network and the permanent WMI subscriptions.
//! Read-only, through WMI, on a thread of its own with a time limit.

use std::time::Duration;

use vigil_i18n::tr;
use windows::Win32::Foundation::SYSTEMTIME;

use crate::SysError;
use crate::util::{iso, local_iso};
use crate::wmi::{Row, boolean, connect, local_time, query, query_any, text};
use crate::worker::{self, Com, NoAnswer};

const TIMEOUT: Duration = Duration::from_secs(60);
const CIM: &str = r"ROOT\CIMV2";

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Os {
    /// "Microsoft Windows 11 Pro".
    pub caption: String,
    pub version: String,
    pub build: String,
    pub arch: String,
    /// Local ISO times ("" when unknown).
    pub installed: String,
    pub last_boot: String,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Computer {
    pub manufacturer: String,
    pub model: String,
    pub domain_joined: bool,
}

/// A folder shared on the network, without the administrative ones Windows makes (`C$`, `IPC$`).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Share {
    pub name: String,
    pub path: String,
    pub description: String,
}

/// An installed Windows update.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Update {
    /// "KB5031354".
    pub id: String,
    /// The day it was installed, as local ISO time.
    pub installed: String,
}

/// A permanent WMI event filter: the event it waits for.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct EventFilter {
    pub name: String,
    pub query: String,
    pub namespace: String,
}

/// What a permanent subscription runs. Only the fields of its class are filled.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct EventConsumer {
    pub name: String,
    /// `CommandLineEventConsumer`, `ActiveScriptEventConsumer`…
    pub class: String,
    pub command: String,
    pub executable: String,
    pub script: String,
    pub script_file: String,
    pub engine: String,
}

/// Which consumer runs for which filter: their names, as `Class (Name = "…")`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Binding {
    pub filter: String,
    pub consumer: String,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Subscriptions {
    pub filters: Vec<EventFilter>,
    pub consumers: Vec<EventConsumer>,
    pub bindings: Vec<Binding>,
}

fn read<T: Send + 'static>(work: fn() -> Result<T, SysError>) -> Result<T, SysError> {
    worker::run("vigil-system", TIMEOUT, move || {
        let _com = Com::multithreaded();
        work()
    })
    .map_err(|error| match error {
        NoAnswer::NotStarted(e) => SysError::new(e.to_string(), 0),
        _ => SysError::new(tr!("WMI did not answer in time"), 0),
    })?
}

pub fn os() -> Result<Os, SysError> {
    read(|| {
        const PROPS: [&str; 6] = [
            "Caption",
            "Version",
            "BuildNumber",
            "OSArchitecture",
            "InstallDate",
            "LastBootUpTime",
        ];
        let rows = query(&connect(CIM)?, "Win32_OperatingSystem", &PROPS, 1)?;
        let row = rows.into_iter().next().unwrap_or_default();
        Ok(Os {
            caption: text(&row, "Caption"),
            version: text(&row, "Version"),
            build: text(&row, "BuildNumber"),
            arch: text(&row, "OSArchitecture"),
            installed: local_time(&row, "InstallDate").unwrap_or_default(),
            last_boot: local_time(&row, "LastBootUpTime").unwrap_or_default(),
        })
    })
}

pub fn computer() -> Result<Computer, SysError> {
    read(|| {
        let rows = query(
            &connect(CIM)?,
            "Win32_ComputerSystem",
            &["Manufacturer", "Model", "PartOfDomain"],
            1,
        )?;
        let row = rows.into_iter().next().unwrap_or_default();
        Ok(Computer {
            manufacturer: text(&row, "Manufacturer"),
            model: text(&row, "Model"),
            domain_joined: boolean(&row, "PartOfDomain").unwrap_or(false),
        })
    })
}

pub fn shares() -> Result<Vec<Share>, SysError> {
    read(|| {
        let services = connect(r"ROOT\Microsoft\Windows\SMB")?;
        let rows = query(
            &services,
            "MSFT_SmbShare",
            &["Name", "Path", "Description", "Special"],
            1000,
        )?;
        Ok(rows
            .iter()
            .filter(|row| boolean(row, "Special") != Some(true))
            .map(|row| Share {
                name: text(row, "Name"),
                path: text(row, "Path"),
                description: text(row, "Description"),
            })
            .collect())
    })
}

/// The newest update Windows lists as installed, if any says when.
pub fn last_update() -> Result<Option<Update>, SysError> {
    read(|| {
        let rows = query(
            &connect(CIM)?,
            "Win32_QuickFixEngineering",
            &["HotFixID", "InstalledOn"],
            2000,
        )?;
        Ok(newest(&rows))
    })
}

fn newest(rows: &[Row]) -> Option<Update> {
    rows.iter()
        .filter_map(|row| {
            Some(Update {
                id: text(row, "HotFixID"),
                installed: installed_on(&text(row, "InstalledOn"))?,
            })
        })
        .max_by(|a, b| a.installed.cmp(&b.installed))
}

/// `InstalledOn` as local ISO time: `12/9/2025` in every language, or a FILETIME in hexadecimal.
fn installed_on(raw: &str) -> Option<String> {
    if raw.len() == 16
        && let Ok(filetime) = i64::from_str_radix(raw, 16)
    {
        return local_iso(filetime);
    }
    let mut parts = raw.split('/').map(|part| part.trim().parse::<u16>().ok());
    let (month, day, year) = (parts.next()??, parts.next()??, parts.next()??);
    let valid = (1..=12).contains(&month) && (1..=31).contains(&day) && year > 1990;
    valid.then(|| {
        iso(&SYSTEMTIME {
            wYear: year,
            wMonth: month,
            wDay: day,
            ..Default::default()
        })
    })
}

/// The permanent subscriptions of `root\subscription`: programs WMI itself starts when something
/// happens, which no startup list shows.
pub fn subscriptions() -> Result<Subscriptions, SysError> {
    const MAX: usize = 1000;
    read(|| {
        let services = connect(r"ROOT\subscription")?;
        let filters = query(&services, "__EventFilter", &["Name", "Query", "EventNamespace"], MAX)?;
        // Each class of consumer has its own properties.
        let consumers = query_any(
            &services,
            "__EventConsumer",
            &[
                "__CLASS",
                "Name",
                "CommandLineTemplate",
                "ExecutablePath",
                "ScriptText",
                "ScriptFileName",
                "ScriptingEngine",
            ],
            MAX,
        )?;
        let bindings = query(&services, "__FilterToConsumerBinding", &["Filter", "Consumer"], MAX)?;
        Ok(Subscriptions {
            filters: filters
                .iter()
                .map(|row| EventFilter {
                    name: text(row, "Name"),
                    query: text(row, "Query"),
                    namespace: text(row, "EventNamespace"),
                })
                .collect(),
            consumers: consumers
                .iter()
                .map(|row| EventConsumer {
                    name: text(row, "Name"),
                    class: text(row, "__CLASS"),
                    command: text(row, "CommandLineTemplate"),
                    executable: text(row, "ExecutablePath"),
                    script: text(row, "ScriptText"),
                    script_file: text(row, "ScriptFileName"),
                    engine: text(row, "ScriptingEngine"),
                })
                .collect(),
            bindings: bindings
                .iter()
                .map(|row| Binding {
                    filter: named(&text(row, "Filter")),
                    consumer: named(&text(row, "Consumer")),
                })
                .collect(),
        })
    })
}

/// An object path (`\\.\root\subscription:__EventFilter.Name="x"`) as `__EventFilter (Name = "x")`.
fn named(path: &str) -> String {
    let own = path.rsplit_once("subscription:").map_or(path, |(_, own)| own);
    match own.split_once(".Name=") {
        Some((class, name)) => format!("{class} (Name = {name})"),
        None => own.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wmi::Val;

    #[test]
    fn the_newest_update_wins_whatever_its_date_looks_like() {
        assert_eq!(installed_on("12/9/2025").as_deref(), Some("2025-12-09T00:00:00"));
        assert!(installed_on("01dc6a0f3f1c0000").is_some_and(|t| t.starts_with("2025-")));
        for bad in ["", "13/1/2025", "soon", "1/2"] {
            assert_eq!(installed_on(bad), None, "{bad}");
        }
        let row = |id: &str, on: &str| {
            Row::from([
                ("HotFixID".to_string(), Val::Text(id.into())),
                ("InstalledOn".to_string(), Val::Text(on.into())),
            ])
        };
        let rows = [
            row("KB1", "2/3/2025"),
            row("KB2", "11/20/2025"),
            row("KB3", ""),
            row("KB4", "9/1/2025"),
        ];
        assert_eq!(newest(&rows).map(|u| u.id).as_deref(), Some("KB2"));
        assert_eq!(newest(&[]), None);
    }

    #[test]
    fn subscription_paths_become_names() {
        assert_eq!(
            named(r#"\\.\root\subscription:CommandLineEventConsumer.Name="Updater""#),
            r#"CommandLineEventConsumer (Name = "Updater")"#
        );
        assert_eq!(named(r#"__EventFilter.Name="x""#), r#"__EventFilter (Name = "x")"#);
        assert_eq!(named("odd"), "odd");
    }

    #[test]
    fn this_computer_answers() {
        let os = os().expect("Windows");
        assert!(os.caption.contains("Windows") && !os.build.is_empty());
        assert!(os.installed.len() == 19 && os.last_boot.len() == 19, "{os:?}");
        assert!(!computer().expect("computer").manufacturer.is_empty());
        shares().expect("shares");
        last_update().expect("updates");
    }
}
