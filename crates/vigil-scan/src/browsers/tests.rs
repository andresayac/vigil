use std::path::{Path, PathBuf};

use super::chromium::*;
use super::firefox::*;
use super::policies::*;
use super::*;
use std::fs;

/// A folder in %TEMP%, deleted when dropped.
struct Temp(PathBuf);

impl Temp {
    fn new(name: &str) -> Temp {
        let path = std::env::temp_dir().join(format!("vigil-browsers-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("temp folder");
        Temp(path)
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn write(path: &Path, text: &str) {
    fs::create_dir_all(path.parent().expect("parent")).expect("folder");
    fs::write(path, text).expect("file");
}

const NOTES: &str = "aaaabbbbccccddddeeeeffffgggghhhh";
const COUPONS: &str = "ppppoooonnnnmmmmllllkkkkjjjjiiii";
const DEV: &str = "abcdefghijklmnopabcdefghijklmnop";
const DOCS: &str = "ghbmnnjooekpmoecnnnilnnbdlolhkhi";

/// One account with Chrome (two profiles), Opera and Firefox.
fn fake_home(base: &Path) -> Home {
    let local = base.join("Local");
    let roaming = base.join("Roaming");
    let chrome = local.join(r"Google\Chrome\User Data");
    write(
        &chrome.join("Local State"),
        r#"{"profile":{"info_cache":{"Default":{"name":"Person 1"},"Profile 1":{"name":"Work"}}}}"#,
    );
    let default = chrome.join("Default");
    // Contoso Notes: from the store, localized name, an icon, every site.
    let notes = default.join(format!(r"Extensions\{NOTES}"));
    write(
        &notes.join(r"1.9.0_0\manifest.json"),
        r#"{"name":"old","version":"1.9.0","manifest_version":3}"#,
    );
    write(
        &notes.join(r"1.10.0_0\manifest.json"),
        r#"{"name":"__MSG_appName__","description":"__MSG_appDesc__","version":"1.10.0","manifest_version":3,
            "default_locale":"en","permissions":["storage","tabs","history"],"host_permissions":["<all_urls>"],
            "icons":{"16":"img/16.png","48":"img/48.png","128":"img/128.png"},
            "update_url":"https://clients2.google.com/service/update2/crx"}"#,
    );
    write(
        &notes.join(r"1.10.0_0\_locales\en\messages.json"),
        r#"{"appName":{"message":"Contoso Notes"},"appDesc":{"message":"Takes notes."}}"#,
    );
    write(&notes.join(r"1.10.0_0\img\48.png"), "png");
    // Fabrikam Coupons: an old (MV2) extension added outside the store, web requests, turned off by the browser.
    let coupons = default.join(format!(r"Extensions\{COUPONS}\2.0.1_0"));
    write(
        &coupons.join("manifest.json"),
        r#"{"name":"Fabrikam Coupons","version":"2.0.1","manifest_version":2,
            "permissions":["webRequest","webRequestBlocking","*://*/*","cookies","nativeMessaging"],
            "update_url":"https://updates.fabrikam.example/crx"}"#,
    );
    let dev_dir = base.join("unpacked-dev");
    write(
        &dev_dir.join("manifest.json"),
        r#"{"name":"Dev Helper","version":"0.1","manifest_version":3,"permissions":["debugger"]}"#,
    );
    let prefs = format!(
        r#"{{"extensions":{{"settings":{{
            "{NOTES}":{{"location":1,"from_webstore":true,"state":1,"install_time":"13350000000000000"}},
            "{COUPONS}":{{"location":3,"disable_reasons":[1,128],"first_install_time":"13360000000000000"}},
            "{DEV}":{{"location":4,"path":{path},"disable_reasons":0}},
            "{DOCS}":{{"location":10,"manifest":{{"name":"Docs","version":"1"}}}}
        }}}}}}"#,
        path = serde_json::to_string(&dev_dir.to_string_lossy()).expect("json")
    );
    write(&default.join("Preferences"), &prefs);
    // Secure Preferences adds the store's verdict on the coupons extension.
    write(
        &default.join("Secure Preferences"),
        &format!(r#"{{"extensions":{{"settings":{{"{COUPONS}":{{"blacklist_state":4}}}}}}}}"#),
    );
    // Profile 1: forced by policy; a guest profile is ignored.
    let work = chrome.join("Profile 1");
    write(
        &work.join(format!(r"Extensions\{NOTES}\1.0_0\manifest.json")),
        r#"{"name":"Contoso Notes","version":"1.0","manifest_version":3}"#,
    );
    write(
        &work.join("Preferences"),
        &format!(r#"{{"extensions":{{"settings":{{"{NOTES}":{{"location":1,"from_webstore":true}}}}}}}}"#),
    );
    write(&chrome.join(r"Guest Profile\Preferences"), "{}");
    // Opera: its only profile is the user data folder.
    let opera = roaming.join(r"Opera Software\Opera Stable");
    write(
        &opera.join(format!(r"Extensions\{NOTES}\3_0\manifest.json")),
        r#"{"name":"Contoso Notes","version":"3","manifest_version":3}"#,
    );
    write(
        &opera.join("Preferences"),
        &format!(r#"{{"extensions":{{"settings":{{"{NOTES}":{{"location":1,"from_webstore":false}}}}}}}}"#),
    );
    // Firefox: one profile listed in profiles.ini.
    let firefox = roaming.join(r"Mozilla\Firefox");
    write(
        &firefox.join("profiles.ini"),
        "[General]\nStartWithLastProfile=1\n\n[Profile0]\nName=default-release\nIsRelative=1\nPath=Profiles/abcd1234.default-release\nDefault=1\n",
    );
    let profile = firefox.join(r"Profiles\abcd1234.default-release");
    write(
        &profile.join("extensions.json"),
        r#"{"addons":[
            {"id":"notes@contoso.example","type":"extension","location":"app-profile","active":true,"userDisabled":false,
             "signedState":2,"sourceURI":"https://addons.mozilla.org/firefox/downloads/file/1/notes.xpi","installDate":1767225600000,
             "version":"4.0","defaultLocale":{"name":"Contoso Notes","description":"Notes."},
             "userPermissions":{"permissions":["storage"],"origins":["<all_urls>"]},"path":"C:\\nowhere\\notes.xpi"},
            {"id":"helper@fabrikam.example","type":"extension","location":"winreg-app-global","active":false,"userDisabled":false,
             "appDisabled":true,"signedState":0,"version":"1.0","defaultLocale":{"name":"Fabrikam Helper"},
             "userPermissions":{"permissions":["proxy","management"],"origins":[]}},
            {"id":"forced@northwind.example","type":"extension","location":"app-profile","active":true,"signedState":2,
             "installTelemetryInfo":{"source":"enterprise-policy"},"version":"2.0","defaultLocale":{"name":"Northwind Agent"}},
            {"id":"screenshots@mozilla.org","type":"extension","location":"app-builtin","active":true,"signedState":3,"hidden":true,
             "defaultLocale":{"name":"Screenshots"}},
            {"id":"theme@contoso.example","type":"theme","location":"app-profile"}
        ]}"#,
    );
    Home {
        local,
        roaming,
        account: String::new(),
    }
}

fn find<'a>(data: &'a BrowserData, browser: &str, profile_dir: &str, id: &str) -> &'a Extension {
    data.extensions
        .iter()
        .find(|e| e.browser == browser && e.profile_dir == profile_dir && e.id == id)
        .unwrap_or_else(|| panic!("{browser} {profile_dir} {id}"))
}

fn has(ext: &Extension, flag: &str) -> bool {
    ext.flags.iter().any(|f| f == flag)
}

#[test]
fn chromium_and_firefox_profiles_are_read() {
    let temp = Temp::new("profiles");
    let home = fake_home(&temp.0);
    let data = read(&Sources {
        homes: vec![home],
        policy_roots: Vec::new(),
        firefox_dirs: Vec::new(),
    });
    assert!(!data.other_accounts);
    let names: Vec<(&str, usize, usize)> = data
        .browsers
        .iter()
        .map(|b| (b.name.as_str(), b.profiles, b.extensions))
        .collect();
    assert_eq!(names, [("Chrome", 2, 4), ("Firefox", 1, 3), ("Opera", 1, 1)]);

    let notes = find(&data, "Chrome", "Default", NOTES);
    assert_eq!(notes.name, "Contoso Notes", "__MSG_ names come from _locales");
    assert_eq!(notes.description, "Takes notes.");
    assert_eq!(notes.version, "1.10.0", "the newest version folder (1.10 after 1.9)");
    assert_eq!(notes.profile, "Person 1");
    assert_eq!(notes.key, format!("Chrome||Default|{NOTES}"));
    assert_eq!(notes.source, "store");
    assert!(notes.enabled && notes.disable_reasons.is_empty());
    assert_eq!(notes.installed_ms, 13_350_000_000_000 - 11_644_473_600_000);
    assert!(notes.icon.ends_with(r"img\48.png"), "{}", notes.icon);
    assert_eq!(notes.flags, ["all_sites", "history", "tabs"]);
    assert!(notes.path_exists && notes.path.ends_with("1.10.0_0"));

    let coupons = find(&data, "Chrome", "Default", COUPONS);
    assert_eq!(coupons.source, "external");
    assert!(!coupons.enabled);
    assert_eq!(coupons.disable_reasons, ["user", "flagged"]);
    assert_eq!(coupons.manifest_version, 2);
    for flag in [
        "store_flagged",
        "external",
        "outside_store",
        "all_sites",
        "cookies",
        "web_request",
        "native",
        "mv2",
    ] {
        assert!(has(coupons, flag), "{flag}: {:?}", coupons.flags);
    }
    assert!(coupons.hosts.contains(&"*://*/*".to_string()));
    assert!(!coupons.permissions.iter().any(|p| p.contains("://")));

    let dev = find(&data, "Chrome", "Default", DEV);
    assert_eq!(dev.source, "unpacked");
    assert!(has(dev, "unpacked") && has(dev, "debugger"));
    assert!(dev.path.ends_with("unpacked-dev"));

    let docs = find(&data, "Chrome", "Default", DOCS);
    assert!(docs.component && docs.source == "component");

    let work = find(&data, "Chrome", "Profile 1", NOTES);
    assert_eq!((work.profile.as_str(), work.version.as_str()), ("Work", "1.0"));
    assert!(!data.extensions.iter().any(|e| e.profile_dir == "Guest Profile"));

    let opera = find(&data, "Opera", "Opera Stable", NOTES);
    assert_eq!(opera.profile, "Default");
    assert_eq!(
        opera.source, "outside_store",
        "an Opera install without the store's mark"
    );

    let ff_notes = find(&data, "Firefox", "abcd1234.default-release", "notes@contoso.example");
    assert_eq!(ff_notes.profile, "default-release");
    assert_eq!(ff_notes.source, "store");
    assert_eq!(ff_notes.installed_ms, 1_767_225_600_000);
    assert_eq!(ff_notes.flags, ["all_sites"]);
    assert!(!ff_notes.path_exists);
    let helper = find(&data, "Firefox", "abcd1234.default-release", "helper@fabrikam.example");
    assert_eq!(helper.source, "external");
    assert!(!helper.enabled);
    assert_eq!(helper.disable_reasons, ["not_verified"]);
    for flag in ["external", "proxy", "management", "not_signed"] {
        assert!(has(helper, flag), "{flag}: {:?}", helper.flags);
    }
    let agent = find(&data, "Firefox", "abcd1234.default-release", "forced@northwind.example");
    assert_eq!(agent.source, "policy");
    assert!(has(agent, "policy"));
    assert!(find(&data, "Firefox", "abcd1234.default-release", "screenshots@mozilla.org").component);
    assert!(
        !data.extensions.iter().any(|e| e.id == "theme@contoso.example"),
        "themes are not extensions"
    );
}

/// What the report reads: the words `posture/inventory.rs` matches, and nothing of the browser itself.
#[test]
fn the_inventory_says_where_each_extension_came_from() {
    let temp = Temp::new("inventory");
    let data = read(&Sources {
        homes: vec![fake_home(&temp.0)],
        policy_roots: Vec::new(),
        firefox_dirs: Vec::new(),
    });
    let one = |profile_dir: &str, browser: &str, id: &str| record(find(&data, browser, profile_dir, id));
    let notes = one("Default", "Chrome", NOTES);
    assert_eq!(
        (&notes["origin"], &notes["version"]),
        (&json!("store"), &json!("1.10.0"))
    );
    assert_eq!(notes["from_webstore"], true);
    assert!(notes["origin"] == "store" && notes["hosts"].is_array());
    let coupons = one("Default", "Chrome", COUPONS);
    assert!(coupons["origin"].as_str().is_some_and(|o| o.starts_with("external")));
    assert_eq!(coupons["enabled"], false);
    assert_eq!(one("Default", "Chrome", DEV)["origin"], "unpacked (developer mode)");
    let firefox = "abcd1234.default-release";
    assert_eq!(
        one(firefox, "Firefox", "notes@contoso.example")["origin"],
        "signed by Mozilla"
    );
    assert_eq!(
        one(firefox, "Firefox", "helper@fabrikam.example")["origin"],
        "not signed by Mozilla"
    );
    assert_eq!(
        one(firefox, "Firefox", "forced@northwind.example")["origin"],
        "forced by policy"
    );
    assert_eq!(chrome_location(&Value::Null), "extensions folder");
    assert_eq!(chrome_location(&json!(42)), "unknown");
}

#[test]
fn other_accounts_get_their_own_keys() {
    let temp = Temp::new("accounts");
    let mut home = fake_home(&temp.0);
    home.account = "jdoe".into();
    let data = read(&Sources {
        homes: vec![home],
        ..Sources::default()
    });
    assert!(data.other_accounts);
    let notes = find(&data, "Chrome", "Default", NOTES);
    assert_eq!(notes.account, "jdoe");
    assert_eq!(notes.key, format!("Chrome|jdoe|Default|{NOTES}"));
}

#[test]
fn disable_reasons_and_sources_are_named() {
    assert_eq!(chromium_disable_reasons(0), Vec::<String>::new());
    assert_eq!(chromium_disable_reasons(1 | 64), ["user", "not_verified"]);
    assert_eq!(chromium_disable_reasons(1 << 14 | 1 << 3), ["policy", "other"]);
    assert_eq!(chromium_disable_reasons(1 << 19), ["unsupported_manifest"]);
    assert_eq!(chromium_disable_mask(&serde_json::json!([1, 128])), 129);
    assert_eq!(chromium_disable_mask(&serde_json::json!(6)), 6);
    assert_eq!(
        chromium_source(Some(1), false, "https://clients2.google.com/service/update2/crx"),
        "store"
    );
    assert_eq!(
        chromium_source(
            Some(1),
            false,
            "https://edge.microsoft.com/extensionwebstorebase/v1/crx"
        ),
        "store"
    );
    assert_eq!(chromium_source(Some(1), false, ""), "outside_store");
    assert_eq!(chromium_source(Some(9), true, ""), "policy");
    assert_eq!(chromium_source(Some(8), false, ""), "unpacked");
    assert_eq!(chromium_source(None, false, ""), "unknown");
    assert_eq!(firefox_source("app-profile", false, false, true, true), "store");
    assert_eq!(
        firefox_source("app-profile", false, false, true, false),
        "outside_store"
    );
    assert_eq!(firefox_source("app-temporary", false, false, false, false), "unpacked");
    assert_eq!(
        firefox_source("app-system-share", false, false, true, false),
        "external"
    );
    assert_eq!(firefox_source("app-builtin", false, false, true, false), "component");
    assert!(all_sites("<all_urls>") && all_sites("*://*/*") && all_sites("https://*/"));
    assert!(!all_sites("https://*.contoso.example/*") && !all_sites("file:///*"));
    assert_eq!(version_key("1.10.2_0"), [1, 10, 2, 0]);
    assert!(chrome_id(NOTES) && !chrome_id("zzzzbbbbccccddddeeeeffffgggghhhh") && !chrome_id("abc"));
    assert_eq!(expand_env("%VIGIL_TEST_NOT_SET%\\x"), "%VIGIL_TEST_NOT_SET%\\x");
}

#[test]
fn chromium_policies_are_classified() {
    let force = classify_chromium(
        "ExtensionInstallForcelist",
        "1",
        &format!("{COUPONS};https://updates.fabrikam.example/crx"),
        None,
    );
    assert_eq!(
        (force.kind, force.flagged, force.removable, force.store),
        ("force_install", true, true, false)
    );
    assert_eq!(force.extension_ids, [COUPONS]);
    let store = classify_chromium("ExtensionInstallForcelist", "2", NOTES, None);
    assert!(store.store, "no update address means the store");
    assert_eq!(
        classify_chromium("Recommended", "HomepageLocation", "https://contoso.example", None).kind,
        "homepage"
    );
    assert!(
        classify_chromium(
            "",
            "DefaultSearchProviderSearchURL",
            "https://search.example/?q={searchTerms}",
            None
        )
        .flagged
    );
    let enabled = classify_chromium("", "DefaultSearchProviderEnabled", "1", Some(1));
    assert!(!enabled.flagged && enabled.removable);
    assert!(classify_chromium("", "RestoreOnStartup", "4", Some(4)).flagged);
    assert!(!classify_chromium("", "RestoreOnStartup", "1", Some(1)).flagged);
    assert!(classify_chromium("RestoreOnStartupURLs", "1", "https://start.example", None).flagged);
    assert!(classify_chromium("", "ProxyMode", "fixed_servers", None).flagged);
    assert!(!classify_chromium("", "ProxyMode", "system", None).flagged);
    // Weakening values only: a policy that keeps protection on is neither flagged nor removable.
    let sb_off = classify_chromium("", "SafeBrowsingEnabled", "0", Some(0));
    assert!(sb_off.flagged && sb_off.removable && sb_off.kind == "safe_browsing");
    let sb_on = classify_chromium("", "SafeBrowsingEnabled", "1", Some(1));
    assert!(!sb_on.flagged && !sb_on.removable);
    assert!(classify_chromium("", "SmartScreenEnabled", "0", Some(0)).removable);
    assert!(classify_chromium("", "DeveloperToolsAvailability", "2", Some(2)).removable);
    assert!(!classify_chromium("", "DeveloperToolsAvailability", "1", Some(1)).removable);
    let settings = classify_chromium(
        "",
        "ExtensionSettings",
        &format!(
            r#"{{"*":{{"installation_mode":"blocked"}},"{COUPONS}":{{"installation_mode":"force_installed","update_url":"x"}}}}"#
        ),
        None,
    );
    assert!(settings.flagged && settings.removable);
    assert_eq!(settings.extension_ids, [COUPONS]);
    let blocks_only = classify_chromium(
        "",
        "ExtensionSettings",
        r#"{"*":{"installation_mode":"blocked"}}"#,
        None,
    );
    assert!(!blocks_only.flagged && !blocks_only.removable);
    let allow = classify_chromium("ExtensionInstallAllowlist", "1", NOTES, None);
    assert!(!allow.flagged && !allow.removable);
    assert_eq!(
        classify_chromium("", "PasswordManagerEnabled", "0", Some(0)),
        Class::of("other", false, false)
    );
    assert_eq!(
        policy_name("Recommended\\RestoreOnStartupURLs", "1"),
        "RestoreOnStartupURLs"
    );
    assert_eq!(policy_name("", "HomepageLocation"), "HomepageLocation");
    assert_eq!(policy_name("Homepage", "URL"), "Homepage.URL");
}

#[test]
fn firefox_policies_are_classified() {
    let install = classify_firefox("Extensions\\Install", "1", "https://addons.mozilla.org/x.xpi", None);
    assert!(install.flagged && install.removable && install.store);
    let locked = classify_firefox("Extensions\\Locked", "1", "helper@fabrikam.example", None);
    assert_eq!(locked.extension_ids, ["helper@fabrikam.example"]);
    assert!(classify_firefox("Homepage", "URL", "https://contoso.example", None).flagged);
    assert!(classify_firefox("SearchEngines", "Default", "Fabrikam Search", None).removable);
    let added = classify_firefox(
        "SearchEngines\\Add\\1",
        "URLTemplate",
        "https://search.example/?q={searchTerms}",
        None,
    );
    assert!(added.flagged && !added.removable);
    assert!(!classify_firefox("Proxy", "Mode", "system", None).flagged);
    assert!(classify_firefox("Proxy", "HTTPProxy", "203.0.113.5:8080", None).flagged);
    assert!(classify_firefox("", "DisableDeveloperTools", "1", Some(1)).removable);
    assert!(!classify_firefox("", "DisableDeveloperTools", "0", Some(0)).removable);
    assert_eq!(classify_firefox("", "DisableTelemetry", "1", Some(1)).kind, "other");
}

#[test]
fn policies_json_is_shown_but_never_removable() {
    let temp = Temp::new("policiesjson");
    let dir = temp.0.join("Mozilla Firefox");
    write(
        &dir.join(r"distribution\policies.json"),
        r#"{"policies":{
            "Extensions":{"Install":["https://addons.mozilla.org/notes.xpi","C:\\Users\\jdoe\\helper.xpi"],"Locked":["helper@fabrikam.example"]},
            "Homepage":{"URL":"https://start.fabrikam.example","Additional":["https://news.example"],"StartPage":"homepage"},
            "SearchEngines":{"Default":"Fabrikam Search","Add":[{"Name":"Fabrikam Search","URLTemplate":"https://search.example/?q={searchTerms}"}]},
            "Proxy":{"Mode":"manual","HTTPProxy":"203.0.113.5:8080"},
            "DisableDeveloperTools":true,
            "DisableTelemetry":true
        }}"#,
    );
    let found = read_policies(&[], &[dir]);
    assert!(
        found
            .iter()
            .all(|p| p.scope == "file" && !p.removable && p.browser == "Firefox")
    );
    let by = |value: &str| {
        found
            .iter()
            .find(|p| p.value == value)
            .unwrap_or_else(|| panic!("{value}"))
    };
    assert!(by("Extensions.Install[0]").store && by("Extensions.Install[0]").flagged);
    assert!(!by("Extensions.Install[1]").store);
    assert_eq!(by("Extensions.Locked[0]").extension_ids, ["helper@fabrikam.example"]);
    assert!(by("Homepage.URL").flagged && by("Homepage.Additional[0]").flagged && !by("Homepage.StartPage").flagged);
    assert!(by("SearchEngines.Default").flagged && by("SearchEngines.Add[0]").flagged);
    assert!(by("Proxy").flagged && by("DisableDeveloperTools").flagged);
    assert_eq!(by("DisableTelemetry").kind, "other");
    assert!(read_policies(&[], &[temp.0.join("missing")]).is_empty());
}

#[test]
fn forced_extensions_are_marked_for_their_browser_only() {
    let mut list = vec![
        Extension {
            browser: "Chrome".into(),
            id: COUPONS.into(),
            flags: vec!["all_sites".into()],
            ..Extension::default()
        },
        Extension {
            browser: "Edge".into(),
            id: COUPONS.into(),
            ..Extension::default()
        },
    ];
    let policy = Policy {
        browser: "Chrome".into(),
        kind: "force_install".into(),
        extension_ids: vec![COUPONS.to_uppercase()],
        ..Policy::default()
    };
    mark_forced(&mut list, &[policy]);
    assert_eq!(list[0].flags, ["policy", "all_sites"]);
    assert!(list[1].flags.is_empty());
}

/// Preferences, manifests, locale messages, Firefox's extensions.json and policies.json are
/// written by the browser, its extensions or anything running as the user: any content, even
/// broken JSON, deep nesting or huge numbers, must be read or skipped without a panic.
#[test]
fn hostile_profile_files_never_break_the_reader() {
    use vigil_testkit::fuzz::{Rng, check_text};
    let mut rng = Rng::new(28);
    let temp = Temp::new("fuzz");
    let tokens = &[
        "{",
        "}",
        "[",
        "]",
        "\"",
        ":",
        ",",
        "null",
        "1e999",
        "-1",
        "18446744073709551616",
        "\"extensions\"",
        "\"settings\"",
        "\"manifest\"",
        "\"__MSG_name__\"",
        "\"default_locale\"",
        "\"permissions\"",
        "\"<all_urls>\"",
        "\"location\"",
        "\"addons\"",
        "\"id\"",
        "[[[[[[[[",
        "\\u0000",
        "\"..\\\\..\\\\x\"",
    ];
    let prefs = r#"{"extensions":{"settings":{"aaaabbbbccccddddeeeeffffgggghhhh":{"location":1,"state":1,"disable_reasons":[1,2],"install_time":"13300000000000000","manifest":{"name":"__MSG_name__","version":"1.0","permissions":["<all_urls>","tabs"]}}}}}"#;
    let manifest = r#"{"name":"__MSG_name__","default_locale":"en","version":"1.0","manifest_version":2,"permissions":["<all_urls>"],"host_permissions":["*://*/*"],"icons":{"48":"i.png"}}"#;
    let messages = r#"{"name":{"message":"Contoso Notes"}}"#;
    let firefox = r#"{"addons":[{"id":"x@contoso","type":"extension","active":true,"location":"app-profile","defaultLocale":{"name":"Contoso"},"userPermissions":{"permissions":["tabs"],"origins":["<all_urls>"]},"signedState":2,"path":"C:\\x.xpi"}]}"#;
    let policies = r#"{"policies":{"ExtensionSettings":{"*":{"installation_mode":"force_installed","install_url":"https://example.com/x.xpi"}},"Proxy":{"Mode":"manual"}}}"#;
    for case in 0..120 {
        let dir = temp.0.join(format!("p{}", case % 4));
        let ext = dir.join("Extensions").join(NOTES).join("1.0_0");
        let mut pick = |sample: &str| {
            if rng.chance(30) {
                rng.text(30, tokens)
            } else {
                rng.mutate_text(sample, tokens)
            }
        };
        let files = [
            (dir.join("Preferences"), pick(prefs)),
            (dir.join("Secure Preferences"), pick(prefs)),
            (ext.join("manifest.json"), pick(manifest)),
            (ext.join("_locales").join("en").join("messages.json"), pick(messages)),
            (dir.join("extensions.json"), pick(firefox)),
            (dir.join("policies.json"), pick(policies)),
        ];
        for (path, text) in &files {
            write(path, text);
        }
        let shown: Vec<&str> = files.iter().map(|(_, text)| text.as_str()).collect();
        check_text("browser profile", &shown.join("\n"), || {
            let _ = chromium_profile("Chrome", &dir, "p", "Default", "jdoe");
            let _ = firefox_profile(&dir, "p", "default-release", "jdoe");
            let _ = firefox_file_policies(&dir.join("policies.json"));
        });
    }
}
