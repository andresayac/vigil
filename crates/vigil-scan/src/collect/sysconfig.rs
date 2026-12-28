//! Policies and system settings.

use crate::lenient::{strip, take};
use crate::ntpath::{WINDIR, join};
use crate::winreg::{self, Hive, RegData, View};
use serde_json::{Map, Value, json};
use std::fs;

use super::autoruns::text_of;
use super::is_admin;

const POLICY_KEYS: &[(&str, &str)] = &[
    ("Chrome", r"SOFTWARE\Policies\Google\Chrome"),
    ("Edge", r"SOFTWARE\Policies\Microsoft\Edge"),
    ("Brave", r"SOFTWARE\Policies\BraveSoftware\Brave"),
    ("Firefox", r"SOFTWARE\Policies\Mozilla\Firefox"),
];

fn policy_tree(hive: Hive, key: &str, depth: usize) -> Map<String, Value> {
    let mut tree: Map<String, Value> = winreg::values(hive, key, View::V64)
        .into_iter()
        .map(|(name, data)| (name, json!(take(&data.as_text(), 400))))
        .collect();
    if depth < 2 {
        for sub in winreg::subkeys(hive, key, View::V64).into_iter().take(40) {
            let child = policy_tree(hive, &format!("{key}\\{sub}"), depth + 1);
            if !child.is_empty() {
                tree.insert(format!("{sub}\\"), Value::Object(child));
            }
        }
    }
    tree
}

fn reg_json(hive: Hive, key: &str, name: &str) -> Value {
    winreg::value(hive, key, name, View::V64).map_or(Value::Null, |d| d.to_value())
}

pub(crate) fn collect_sysconfig() -> Value {
    let mut cfg = Map::new();

    let hosts_path = join(&WINDIR, &[r"System32\drivers\etc\hosts"]);
    let mut hosts = Vec::new();
    match fs::read(&hosts_path) {
        Ok(bytes) => {
            let text = String::from_utf8_lossy(&bytes)
                .replace("\r\n", "\n")
                .replace('\r', "\n");
            for line in text.split_inclusive('\n') {
                let line = strip(line.split('#').next().unwrap_or(""));
                let parts = crate::lenient::split_ws(line);
                if parts.len() >= 2 {
                    hosts.push(json!({"ip": parts[0], "names": parts[1..]}));
                }
            }
        }
        Err(error) => {
            cfg.insert("hosts_error".into(), json!(error.to_string()));
        }
    }
    cfg.insert("hosts".into(), json!(hosts));

    let inet = winreg::values(
        Hive::Hkcu,
        r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
        View::V64,
    );
    cfg.insert(
        "proxy".into(),
        json!({
            "enabled": winreg::get(&inet, "ProxyEnable").is_some_and(RegData::truthy),
            "server": text_of(winreg::get(&inet, "ProxyServer")),
            "pac_url": text_of(winreg::get(&inet, "AutoConfigURL")),
        }),
    );

    let policy = winreg::values(
        Hive::Hklm,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
        View::V64,
    );
    let as_json = |data: Option<&RegData>| data.map_or(Value::Null, RegData::to_value);
    cfg.insert(
        "uac".into(),
        json!({
            "enabled": winreg::get(&policy, "EnableLUA").is_none_or(|d| !d.eq_int(0)),
            "admin_prompt": as_json(winreg::get(&policy, "ConsentPromptBehaviorAdmin")),
            "secure_desktop": as_json(winreg::get(&policy, "PromptOnSecureDesktop")),
        }),
    );

    // Group policy wins over the local setting (Remote Desktop can be turned on by policy alone).
    let ts_policy = r"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services";
    let ts = r"SYSTEM\CurrentControlSet\Control\Terminal Server";
    let rdp_tcp = format!(r"{ts}\WinStations\RDP-Tcp");
    let deny = winreg::value(Hive::Hklm, ts_policy, "fDenyTSConnections", View::V64)
        .or_else(|| winreg::value(Hive::Hklm, ts, "fDenyTSConnections", View::V64))
        .unwrap_or(RegData::Int(1));
    let nla = match reg_json(Hive::Hklm, ts_policy, "UserAuthentication") {
        Value::Null => reg_json(Hive::Hklm, &rdp_tcp, "UserAuthentication"),
        set => set,
    };
    cfg.insert(
        "rdp".into(),
        json!({
            "enabled": deny.eq_int(0),
            "nla": nla,
            "port": reg_json(Hive::Hklm, &rdp_tcp, "PortNumber"),
        }),
    );

    let mut policies = Map::new();
    for (browser, key) in POLICY_KEYS {
        for hive in [Hive::Hklm, Hive::Hkcu] {
            let tree = policy_tree(hive, key, 0);
            if !tree.is_empty() {
                policies.insert(format!("{browser} ({})", hive.short()), Value::Object(tree));
            }
        }
    }
    cfg.insert("browser_policies".into(), Value::Object(policies));

    let mut defender_policy = Map::new();
    let base = r"SOFTWARE\Policies\Microsoft\Windows Defender";
    for sub in [
        "",
        r"\Real-Time Protection",
        r"\Spynet",
        r"\Exclusions\Paths",
        r"\Exclusions\Processes",
        r"\Exclusions\Extensions",
    ] {
        let values = winreg::values(Hive::Hklm, &format!("{base}{sub}"), View::V64);
        if !values.is_empty() {
            let name = sub.trim_start_matches('\\');
            let entries: Map<String, Value> = values
                .into_iter()
                .map(|(k, v)| (k, json!(take(&v.as_text(), 300))))
                .collect();
            defender_policy.insert(
                if name.is_empty() {
                    "(root)".into()
                } else {
                    name.to_string()
                },
                Value::Object(entries),
            );
        }
    }
    cfg.insert("defender_policy".into(), Value::Object(defender_policy));

    let update: Map<String, Value> = winreg::values(
        Hive::Hklm,
        r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU",
        View::V64,
    )
    .into_iter()
    .map(|(k, v)| (k, json!(v.as_text())))
    .collect();
    cfg.insert("windows_update_policy".into(), Value::Object(update));
    cfg.insert(
        "wdigest_cleartext".into(),
        json!(
            winreg::value(
                Hive::Hklm,
                r"SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest",
                "UseLogonCredential",
                View::V64
            )
            .is_some_and(|d| d.eq_int(1))
        ),
    );
    cfg.insert(
        "smartscreen".into(),
        json!(text_of(
            winreg::value(
                Hive::Hklm,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer",
                "SmartScreenEnabled",
                View::V64
            )
            .as_ref()
        )),
    );
    cfg.insert(
        "smartscreen_policy".into(),
        reg_json(
            Hive::Hklm,
            r"SOFTWARE\Policies\Microsoft\Windows\System",
            "EnableSmartScreen",
        ),
    );
    cfg.insert("hooks".into(), crate::hooks::collect_config());
    cfg.insert("evasion".into(), crate::hooks::collect_evasion());
    cfg.insert("persistence".into(), crate::persist::collect_config());
    cfg.insert("firewall_rules".into(), crate::firewall::collect());
    cfg.insert(crate::svcsec::SECTION.into(), crate::svcsec::collect(is_admin()));
    cfg.insert(crate::secrets::SECTION.into(), crate::secrets::collect(is_admin()));
    cfg.insert(crate::netcfg::SECTION.into(), crate::netcfg::collect());
    cfg.insert("com_classes".into(), crate::com::collect().1);
    cfg.insert(crate::shellext::SECTION.into(), crate::shellext::collect().1);
    cfg.insert("remote_agents".into(), crate::rmm::collect_config());
    cfg.insert(crate::certs::SECTION.into(), crate::certs::collect());
    cfg.insert(crate::amsi::SECTION.into(), crate::amsi::collect_config());
    cfg.insert(crate::bits::SECTION.into(), crate::bits::collect(is_admin()));
    Value::Object(cfg)
}
