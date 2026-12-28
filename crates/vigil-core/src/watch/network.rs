//! DNS servers per adapter and the proxies.

use vigil_i18n::tr;

use super::fingerprint::{DnsPrint, NetPrint};
use super::{Alert, alert};

/// Each connected adapter's DNS servers and the proxies; `None` when one of them cannot be read.
pub(super) fn network_print() -> Option<NetPrint> {
    let adapters = vigil_sys::netcfg::adapters_light()?;
    let winhttp = vigil_sys::netcfg::winhttp_proxy()?;
    let user = vigil_sys::netcfg::user_proxy()?;
    let dns = adapters
        .into_iter()
        .filter(|a| a.up && !a.dns.is_empty())
        .map(|a| {
            (
                a.guid.to_lowercase(),
                DnsPrint {
                    name: a.name,
                    servers: a.dns,
                    manual: !a.static_dns.is_empty(),
                },
            )
        })
        .collect();
    Some(NetPrint {
        dns,
        winhttp: winhttp.server,
        proxy: user.server,
        pac: user.pac_url,
    })
}

/// Changes of the DNS servers and proxies. A server list the network handed out (DHCP) changes
/// with the network, so it is information; one set by hand or by a program is worth a look, as
/// is any new proxy. An adapter that appears or goes away is a network change, not news.
pub fn network_alerts(old: &NetPrint, new: &NetPrint) -> Vec<Alert> {
    let mut out = Vec::new();
    for (guid, now) in &new.dns {
        let Some(before) = old.dns.get(guid) else {
            continue;
        };
        if before.servers == now.servers {
            continue;
        }
        let servers = now.servers.join(", ");
        let (severity, detail) = if now.manual {
            (
                "warning",
                tr!(
                    "Now: {0}. They were set by hand or by a program, not by the network.",
                    servers
                ),
            )
        } else {
            ("info", tr!("Now: {0}, as the network handed them out.", servers))
        };
        out.push(alert(
            "network",
            severity,
            "network",
            tr!("DNS servers changed on {0}", now.name),
            detail,
        ));
    }
    // (before, now, the title when it is set, the title when it is removed)
    type Proxy<'a> = (&'a String, &'a String, fn(&str) -> String, fn() -> String);
    let proxies: [Proxy; 3] = [
        (
            &old.winhttp,
            &new.winhttp,
            |now| tr!("Proxy for Windows services set: {0}", now),
            || tr!("Proxy for Windows services removed"),
        ),
        (
            &old.proxy,
            &new.proxy,
            |now| tr!("Proxy set: {0}", now),
            || tr!("Proxy removed"),
        ),
        (
            &old.pac,
            &new.pac,
            |now| tr!("Proxy script set: {0}", now),
            || tr!("Proxy script removed"),
        ),
    ];
    for (before, now, set, removed) in proxies {
        if before.eq_ignore_ascii_case(now) {
            continue;
        }
        if now.is_empty() {
            out.push(alert(
                "network",
                "info",
                "network",
                removed(),
                tr!("Web traffic no longer goes through {0}.", before),
            ));
        } else {
            out.push(alert(
                "network",
                "warning",
                "network",
                set(now),
                tr!(
                    "Web traffic now goes through {0}; whoever runs it sees and can change it.",
                    now
                ),
            ));
        }
    }
    out
}
