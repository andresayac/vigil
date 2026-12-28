//! Firewall rules and the proxy.

use crate::cmdline::{basename, normalize_path};
use crate::engine::Outcome;
use crate::error::Result;
use crate::guards::guard_file;
use crate::params::{Params, text_of};
use crate::quarantine::new_id;
use crate::registry::{reg_delete, reg_read, reg_write};
use crate::runner::{ps, ps_ok};
use crate::store::Store;
use serde_json::{Map, Value, json};
use vigil_i18n::tr;

use super::INET_KEY;

const FIREWALL_BLOCK: &str = r#"
foreach ($d in @(@($env:PC_OUT, 'Outbound'), @($env:PC_IN, 'Inbound'))) {
    New-NetFirewallRule -Name $d[0] -DisplayName ("Vigil: block " + $env:PC_LABEL) -Direction $d[1] `
        -Program $env:PC_PATH -Action Block -Profile Any -Description 'Created by Vigil' | Out-Null
}
"#;

pub(super) fn op_firewall_block(p: Params<'_>, _store: &Store, _id: &str) -> Result<Outcome> {
    let path = normalize_path(&p.req_str("path")?);
    guard_file(&path, true)?;
    let rid: String = new_id().chars().take(12).collect();
    let names = [format!("Vigil-{rid}-out"), format!("Vigil-{rid}-in")];
    let label = basename(&path).to_string();
    ps_ok(
        FIREWALL_BLOCK,
        &tr!("creating the firewall rules"),
        180,
        &[
            ("out", &names[0]),
            ("in", &names[1]),
            ("path", &path),
            ("label", &label),
        ],
    )?;
    Ok(Outcome::new(
        tr!("blocked all network traffic of {0} with two firewall rules", label),
        Some(json!({ "rules": names })),
    ))
}

pub(super) fn undo_firewall_block(u: Params<'_>, _store: &Store) -> Result<String> {
    for rule in u.list("rules") {
        ps(
            "Remove-NetFirewallRule -Name $env:PC_NAME",
            180,
            &[("name", &text_of(rule))],
        )?;
    }
    Ok(tr!("removed the firewall rules"))
}

pub(super) fn op_firewall_enable(_p: Params<'_>, _store: &Store, _id: &str) -> Result<Outcome> {
    let out = ps_ok(
        "Get-NetFirewallProfile | ForEach-Object { '{0}={1}' -f $_.Name, [int][bool]$_.Enabled }",
        &tr!("reading the firewall profiles"),
        180,
        &[],
    )?;
    let mut previous: Vec<(String, bool)> = Vec::new();
    for line in out.lines() {
        let line = line.trim();
        let (name, enabled) = line.split_once('=').unwrap_or((line, ""));
        if name.is_empty() {
            continue;
        }
        match previous.iter_mut().find(|(n, _)| n == name) {
            Some(entry) => entry.1 = enabled == "1",
            None => previous.push((name.to_string(), enabled == "1")),
        }
    }
    let off: Vec<String> = previous
        .into_iter()
        .filter(|(_, on)| !on)
        .map(|(name, _)| name)
        .collect();
    if off.is_empty() {
        return Ok(Outcome::done(tr!("the firewall was already on for every profile")));
    }
    let profiles = off.join(",");
    ps_ok(
        "Set-NetFirewallProfile -Profile ($env:PC_PROFILES -split ',') -Enabled True",
        &tr!("turning the firewall on"),
        180,
        &[("profiles", &profiles)],
    )?;
    Ok(Outcome::new(
        tr!("turned the firewall on for: {0}", off.join(", ")),
        Some(json!({ "profiles": off })),
    ))
}

pub(super) fn undo_firewall_enable(u: Params<'_>, _store: &Store) -> Result<String> {
    u.req_str("profiles")?;
    let profiles: Vec<String> = u.list("profiles").into_iter().map(text_of).collect();
    ps_ok(
        "Set-NetFirewallProfile -Profile ($env:PC_PROFILES -split ',') -Enabled False",
        &tr!("turning the firewall off"),
        180,
        &[("profiles", &profiles.join(","))],
    )?;
    Ok(tr!("turned the firewall off again for: {0}", profiles.join(", ")))
}

pub(super) fn op_proxy_disable(_p: Params<'_>, _store: &Store, _id: &str) -> Result<Outcome> {
    let mut saved = Map::new();
    for name in ["ProxyEnable", "AutoConfigURL"] {
        saved.insert(name.into(), reg_read(INET_KEY, name)?.unwrap_or(Value::Null));
    }
    reg_write(INET_KEY, "ProxyEnable", &json!({ "type": "REG_DWORD", "data": 0 }))?;
    reg_delete(INET_KEY, "AutoConfigURL")?;
    Ok(Outcome::new(
        tr!("turned the proxy and the proxy script off for your account"),
        Some(json!({ "values": saved, "key": INET_KEY })),
    ))
}
