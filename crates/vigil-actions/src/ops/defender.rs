//! Microsoft Defender: scans, definitions, protection and exclusions.

use crate::cmdline::{basename, normalize_path};
use crate::engine::Outcome;
use crate::error::{Result, fail};
use crate::params::Params;
use crate::runner::{first_line, ps_ok, run};
use crate::store::Store;
use serde_json::json;
use std::path::Path;
use vigil_i18n::tr;

fn mpcmdrun() -> Result<String> {
    let path = crate::defender::mpcmdrun_path();
    if !Path::new(&path).is_file() {
        return fail(tr!("Microsoft Defender's command-line tool was not found"));
    }
    Ok(path)
}

pub(super) fn op_defender_scan_file(p: Params<'_>, _store: &Store, _id: &str) -> Result<Outcome> {
    let path = normalize_path(&p.req_str("path")?);
    if !Path::new(&path).exists() {
        return fail(tr!("the file no longer exists"));
    }
    let result = run(
        vec![
            mpcmdrun()?,
            "-Scan".into(),
            "-ScanType".into(),
            "3".into(),
            "-File".into(),
            path.clone(),
        ],
        1800,
    )?;
    match result.code {
        0 => Ok(Outcome::done(tr!(
            "Microsoft Defender found no threats in {0}",
            basename(&path)
        ))),
        2 => Ok(Outcome::done(tr!(
            "Microsoft Defender DETECTED a threat in {0} and handled it; see Windows Security → Protection history",
            basename(&path)
        ))),
        code => fail(tr!(
            "the Defender scan ended with code {0}: {1}",
            code,
            first_line(&result.out)
        )),
    }
}

/// One mechanism for every scan Vigil starts: the Protection page follows it (see `defender`).
pub(super) fn op_defender_full_scan(_p: Params<'_>, _store: &Store, _id: &str) -> Result<Outcome> {
    crate::defender::start_scan("full")
}

pub(super) fn op_defender_update(_p: Params<'_>, _store: &Store, _id: &str) -> Result<Outcome> {
    let result = run(vec![mpcmdrun()?, "-SignatureUpdate".into()], 900)?;
    if result.code != 0 {
        return fail(tr!(
            "the update ended with code {0}: {1}",
            result.code,
            first_line(&result.out)
        ));
    }
    Ok(Outcome::done(tr!("updated Microsoft Defender's security intelligence")))
}

pub(super) fn op_defender_realtime(_p: Params<'_>, _store: &Store, _id: &str) -> Result<Outcome> {
    ps_ok(
        "Set-MpPreference -DisableRealtimeMonitoring $false",
        &tr!("turning real-time protection on"),
        180,
        &[],
    )?;
    Ok(Outcome::done(tr!("turned Microsoft Defender real-time protection on")))
}

const EXCLUSION_PARAM: [(&str, &str); 3] = [
    ("path", "ExclusionPath"),
    ("process", "ExclusionProcess"),
    ("extension", "ExclusionExtension"),
];

pub(super) fn op_defender_remove_exclusion(p: Params<'_>, _store: &Store, _id: &str) -> Result<Outcome> {
    let kind_name = {
        let kind = p.str_or_empty("kind");
        if kind.is_empty() { "path".to_string() } else { kind }
    };
    let Some((_, kind)) = EXCLUSION_PARAM.iter().find(|(name, _)| *name == kind_name) else {
        return fail(tr!("unknown exclusion type"));
    };
    let value = p.req_str("value")?;
    ps_ok(
        &format!("Remove-MpPreference -{kind} $env:PC_VALUE"),
        &tr!("removing the exclusion"),
        180,
        &[("value", &value)],
    )?;
    Ok(Outcome::new(
        tr!("removed the Defender exclusion \"{0}\"", value),
        Some(json!({ "kind": kind, "value": value })),
    ))
}

pub(super) fn undo_defender_remove_exclusion(u: Params<'_>, _store: &Store) -> Result<String> {
    let saved = u.get("kind").as_str().unwrap_or("");
    let kind = EXCLUSION_PARAM
        .iter()
        .map(|(_, k)| *k)
        .find(|k| *k == saved)
        .unwrap_or("ExclusionPath");
    let value = u.req_str("value")?;
    ps_ok(
        &format!("Add-MpPreference -{kind} $env:PC_VALUE"),
        &tr!("adding the exclusion back"),
        180,
        &[("value", &value)],
    )?;
    Ok(tr!("added the Defender exclusion \"{0}\" back", value))
}
