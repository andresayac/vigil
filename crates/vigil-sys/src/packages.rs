//! The packaged apps (MSIX, Microsoft Store) installed for the current user, as Windows' package
//! manager lists them. Read-only.

use std::time::Duration;

use vigil_i18n::tr;
use windows::ApplicationModel::{Package as AppPackage, PackageSignatureKind};
use windows::Management::Deployment::PackageManager;
use windows::core::HSTRING;

use crate::SysError;
use crate::worker::{self, Com, NoAnswer};

const TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Package {
    pub name: String,
    /// Its certificate's subject ("CN=Contoso, O=Contoso, C=US").
    pub publisher: String,
    pub version: String,
    /// Where its signature comes from: "Store", "System", "Enterprise", "Developer" or "None".
    pub signature: String,
    /// The folder it is installed in ("" when unknown).
    pub location: String,
    /// A library other packages use, not an app.
    pub framework: bool,
    /// Registered from a folder in developer mode.
    pub development: bool,
}

pub fn list() -> Result<Vec<Package>, SysError> {
    worker::run("vigil-packages", TIMEOUT, || {
        let _com = Com::multithreaded();
        read().map_err(|e| SysError::from_windows(&tr!("the installed packages could not be read"), &e))
    })
    .map_err(|error| match error {
        NoAnswer::NotStarted(e) => SysError::new(e.to_string(), 0),
        _ => SysError::new(tr!("Windows did not list the installed packages in time"), 0),
    })?
}

fn read() -> windows::core::Result<Vec<Package>> {
    // An empty SID is the current user.
    let packages = PackageManager::new()?.FindPackagesByUserSecurityId(&HSTRING::new())?;
    Ok(packages.into_iter().filter_map(|p| package(&p).ok()).collect())
}

fn package(package: &AppPackage) -> windows::core::Result<Package> {
    let id = package.Id()?;
    let v = id.Version()?;
    Ok(Package {
        name: id.Name()?.to_string(),
        publisher: id.Publisher()?.to_string(),
        version: format!("{}.{}.{}.{}", v.Major, v.Minor, v.Build, v.Revision),
        signature: match package.SignatureKind()? {
            PackageSignatureKind::Store => "Store",
            PackageSignatureKind::System => "System",
            PackageSignatureKind::Enterprise => "Enterprise",
            PackageSignatureKind::Developer => "Developer",
            _ => "None",
        }
        .into(),
        location: package.InstalledPath().map(|p| p.to_string()).unwrap_or_default(),
        framework: package.IsFramework()?,
        development: package.IsDevelopmentMode().unwrap_or(false),
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn windows_lists_its_own_packages() {
        let found = super::list().expect("packages");
        assert!(
            found
                .iter()
                .all(|p| !p.name.is_empty() && p.version.matches('.').count() == 3)
        );
    }
}
