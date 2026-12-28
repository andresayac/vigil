use crate::lenient::Get;
use serde_json::json;

use super::availability::*;
use super::catalog::*;
use super::payload::*;
use super::provider::*;
use super::*;

#[test]
fn schemas_and_prompts_load() {
    assert!(verdict_schema().at("properties").at("findings").is_object());
    assert!(summary_schema().at("properties").at("risk_level").is_object());
    assert!(SYSTEM_PROMPT.starts_with("You are a security analyst"));
    assert!(SUMMARY_PROMPT.ends_with("plain English."));
}

#[test]
fn prompts_ask_for_the_user_language() {
    let english = vigil_i18n::with_language("en", system_prompt);
    assert_eq!(english, SYSTEM_PROMPT);
    let spanish = vigil_i18n::with_language("es", system_prompt);
    assert!(spanish.contains("plain Spanish"), "{spanish}");
    assert!(spanish.contains("exactly as specified, in English"));
    let chinese = vigil_i18n::with_language("zh", summary_prompt);
    assert!(chinese.contains("plain Simplified Chinese"));
}

#[test]
fn json_text_extraction() {
    assert_eq!(parse_json_text("```json\n{\"a\": 1}\n```"), Ok(json!({"a": 1})));
    assert_eq!(parse_json_text("noise {\"a\": [1]} more"), Ok(json!({"a": [1]})));
    assert!(parse_json_text("[1, 2]").is_err());
}

#[test]
fn trimming() {
    let long = "x".repeat(400);
    let trimmed = trim(&json!({"a": long, "b": null, "c": [1, 2, 3]}), 10, 2);
    assert_eq!(
        trimmed,
        json!({"a": "xxxxxxxxxx… (+390 characters)", "c": [1, 2, "(+1 more)"]})
    );
}

#[test]
fn model_names_are_checked() {
    for good in [
        "claude-opus-5-5",
        "qwen3:14b",
        "meta-llama/Llama-3.1-8B-Instruct",
        "gpt-5",
        "org/model@rev3+q4",
    ] {
        assert!(valid_model(good), "{good}");
    }
    for bad in ["", "model name", "x;rm", "a\"b", &"m".repeat(121)] {
        assert!(!valid_model(bad), "{bad}");
    }
}

struct FakeProbe {
    agents: Vec<&'static str>,
    keys: Vec<&'static str>,
    /// Providers whose local server answers.
    servers: Vec<&'static str>,
    /// The local server is Ollama, with these models installed on the computer.
    ollama: Option<Vec<&'static str>>,
    /// Vigil runs as administrator (the CI runner does: never ask Windows here).
    elevated: bool,
    /// The programs listening at a local endpoint (`None`: they could not be read).
    listeners: Option<Vec<LocalServer>>,
}

impl FakeProbe {
    fn new(agents: Vec<&'static str>, keys: Vec<&'static str>) -> Self {
        Self {
            agents,
            keys,
            servers: vec![],
            ollama: None,
            elevated: false,
            listeners: Some(vec![]),
        }
    }
}

impl Probe for FakeProbe {
    fn elevated(&self) -> bool {
        self.elevated
    }
    fn launcher(&self, provider: &str) -> Option<Launcher> {
        self.agents.contains(&provider).then(|| Launcher {
            program: std::path::PathBuf::from(r"C:\nowhere\agent.exe"),
            script: None,
        })
    }
    fn key(&self, secret: &str) -> Option<String> {
        self.keys.contains(&secret).then(|| "test-key".to_string())
    }
    fn reachable(&self, provider: &str, endpoint: &str) -> bool {
        is_loopback_url(endpoint) && self.servers.contains(&provider)
    }
    fn ollama_models(&self, endpoint: &str) -> Option<Result<Vec<String>, String>> {
        let models = self.ollama.as_ref().filter(|_| is_loopback_url(endpoint))?;
        Some(Ok(models.iter().map(|m| m.to_string()).collect()))
    }
    fn base_url(&self, _provider: &str) -> Option<String> {
        None
    }
    fn bearer_token(&self) -> Option<String> {
        None
    }
    fn local_servers(&self, endpoint: &str) -> Option<Vec<LocalServer>> {
        self.listeners.clone().filter(|_| is_loopback_url(endpoint))
    }
}

fn config(provider: &str) -> AiConfig {
    AiConfig {
        provider: provider.into(),
        ..AiConfig::default()
    }
}

fn configured(provider: &str, model: &str, endpoint: &str) -> AiConfig {
    AiConfig {
        provider: provider.into(),
        model: model.into(),
        endpoint: endpoint.into(),
        ..AiConfig::default()
    }
}

#[test]
fn the_catalog_has_two_standards_and_three_agents() {
    let ids: Vec<&str> = PROVIDERS.iter().map(|p| p.id).collect();
    assert_eq!(
        ids,
        [
            "auto",
            "openai-compatible",
            "anthropic-compatible",
            "claude-code",
            "codex-cli",
            "gemini-cli",
            "off"
        ]
    );
    for removed in ["openai", "anthropic", "gemini", "ollama"] {
        assert!(provider_info(removed).is_none(), "{removed}");
    }
}

#[test]
fn the_elevated_copy_ignores_the_environment() {
    let read = |name: &str| (name == "OPENAI_BASE_URL").then(|| " http://203.0.113.7/v1 ".to_string());
    assert_eq!(
        from_env(&["OPENAI_BASE_URL"], false, &read).as_deref(),
        Some("http://203.0.113.7/v1")
    );
    assert_eq!(from_env(&["OPENAI_BASE_URL"], true, &read), None);
    assert_eq!(env_hint("openai-compatible", false), ["OPENAI_API_KEY"]);
    assert!(env_hint("openai-compatible", true).is_empty());
    // Whatever the environment holds, the elevated copy reads no key from it.
    cli::set_elevated(Some(true));
    for secret in ["openai-compatible", "anthropic-compatible", "virustotal"] {
        assert_eq!(env_key(secret), None, "{secret}");
    }
    cli::set_elevated(None);
    // Elevated, the hints name no variable either.
    let mut probe = FakeProbe::new(vec![], vec![]);
    probe.elevated = true;
    let status = statuses(
        &configured("openai-compatible", "m", "https://api.example.com/v1"),
        &probe,
    )
    .into_iter()
    .find(|s| s.info.id == "openai-compatible")
    .expect("status");
    assert!(
        !status.available && !status.note.contains("OPENAI_API_KEY"),
        "{}",
        status.note
    );
}

#[test]
fn loopback_targets_name_the_port_and_the_address_family() {
    assert_eq!(
        net::loopback_target("http://localhost:11434/v1"),
        Some((11434, true, true))
    );
    assert_eq!(net::loopback_target("http://127.0.0.1/v1"), Some((80, true, false)));
    assert_eq!(net::loopback_target("https://[::1]:8443"), Some((8443, false, true)));
    assert_eq!(net::loopback_target("https://api.example.com/v1"), None);
    assert_eq!(net::loopback_target("http://localhost:99999"), None);
}

#[test]
fn only_program_files_counts_as_admin_only() {
    let roots = [std::path::PathBuf::from(r"C:\Program Files")];
    assert!(inside_any(r"C:\Program Files\Ollama\ollama.exe", &roots));
    assert!(inside_any(r"c:\program files\Ollama\ollama.exe", &roots));
    assert!(!inside_any(r"C:\Program FilesX\ollama.exe", &roots));
    assert!(!inside_any(r"C:\Program Files\..\Users\jdoe\ollama.exe", &roots));
    assert!(!inside_any(
        r"C:\Users\jdoe\AppData\Local\Programs\Ollama\ollama.exe",
        &roots
    ));
    assert!(!inside_any(r"C:\Program Files\x.exe", &[std::path::PathBuf::new()]));
}

#[test]
fn a_local_model_server_is_named_and_refused_when_a_user_could_have_planted_it() {
    let endpoint = "http://127.0.0.1:11434/v1";
    let user_copy = r"C:\Users\jdoe\AppData\Local\Programs\Ollama\ollama.exe";
    let server = |program: &str, signer: Option<&str>| LocalServer {
        pid: 4242,
        program: program.into(),
        signer: signer.map(str::to_string),
    };
    let probe_with = |elevated: bool, listeners: Option<Vec<LocalServer>>| {
        let mut probe = FakeProbe::new(vec![], vec![]);
        probe.servers = vec!["openai-compatible", "anthropic-compatible"];
        probe.elevated = elevated;
        probe.listeners = listeners;
        probe
    };
    let pick = |probe: &FakeProbe, provider: &str| pick_provider(&configured(provider, "m", endpoint), probe);
    let status = |probe: &FakeProbe| {
        statuses(&configured("openai-compatible", "m", endpoint), probe)
            .into_iter()
            .find(|s| s.info.id == "openai-compatible")
            .expect("status")
    };

    // Without administrator rights it is used, and the consent dialog names the program.
    let plain = probe_with(false, Some(vec![server(user_copy, None)]));
    let provider = pick(&plain, "openai-compatible").expect("used");
    assert!(provider.destination.contains(user_copy), "{}", provider.destination);
    assert!(provider.destination.contains("not signed"), "{}", provider.destination);
    assert!(status(&plain).available);

    // As administrator, an unsigned program in a user's folder gets nothing.
    let elevated = probe_with(true, Some(vec![server(user_copy, None)]));
    for provider in ["openai-compatible", "anthropic-compatible"] {
        let problem = pick(&elevated, provider).expect_err("refused");
        assert!(
            problem.contains(user_copy) && problem.contains("without administrator"),
            "{problem}"
        );
    }
    let refused = status(&elevated);
    assert!(
        !refused.available && refused.note.contains("without administrator"),
        "{}",
        refused.note
    );

    // A signed program passes, and its signer is shown.
    let signed = probe_with(true, Some(vec![server(user_copy, Some("Example Models Inc."))]));
    let provider = pick(&signed, "anthropic-compatible").expect("signed");
    assert!(
        provider.destination.contains("signed by Example Models Inc."),
        "{}",
        provider.destination
    );
    assert!(status(&signed).available);

    // So does an unsigned program in Program Files, which only administrators can change.
    #[cfg(windows)]
    {
        let installed = vigil_sys::paths::program_files()
            .join(r"Example\server.exe")
            .display()
            .to_string();
        let probe = probe_with(true, Some(vec![server(&installed, None)]));
        let provider = pick(&probe, "openai-compatible").expect("Program Files");
        assert!(provider.destination.contains(&installed), "{}", provider.destination);
    }

    // An unknown owner (HTTP.sys answers as System), an unreadable table, no listener, or a
    // second, planted listener next to a signed one: refused.
    let signed_one = server(user_copy, Some("Example Models Inc."));
    for listeners in [
        Some(vec![server("", None)]),
        None,
        Some(vec![]),
        Some(vec![
            signed_one.clone(),
            server(r"C:\Users\jdoe\Downloads\proxy.exe", None),
        ]),
    ] {
        let probe = probe_with(true, listeners.clone());
        assert!(pick(&probe, "openai-compatible").is_err(), "{listeners:?}");
    }

    // A remote endpoint is not about local programs.
    let mut remote = probe_with(true, None);
    remote.keys = vec!["openai-compatible"];
    let provider = pick_provider(
        &configured("openai-compatible", "m", "https://api.example.com/v1"),
        &remote,
    )
    .expect("remote");
    assert!(!provider.destination.contains("program"), "{}", provider.destination);
}

#[test]
fn local_agents_are_never_used_while_vigil_runs_as_administrator() {
    let mut probe = FakeProbe::new(vec!["claude-code", "codex-cli"], vec!["anthropic-compatible"]);
    probe.elevated = true;
    let all = statuses(&config("auto"), &probe);
    for id in ["claude-code", "codex-cli", "gemini-cli"] {
        let status = all.iter().find(|s| s.info.id == id).expect("status");
        assert!(!status.available, "{id}");
        assert!(status.note.contains("administrator"), "{}", status.note);
    }
    // "auto" skips them and takes the API that is set up.
    let picked = pick_provider(&config("auto"), &probe).expect("an API");
    assert_eq!(picked.id, "anthropic-compatible");
    // Chosen explicitly, an agent is refused rather than started.
    assert!(pick_provider(&config("claude-code"), &probe).is_err());
    // The CLI layer refuses on its own too, whatever chose it.
    cli::set_elevated(Some(true));
    assert!(cli::running_elevated());
    cli::set_elevated(Some(false));
    assert!(!cli::running_elevated());
    cli::set_elevated(None);
}

#[test]
fn auto_uses_agents_then_an_api_whose_model_is_known() {
    let none = FakeProbe::new(vec![], vec![]);
    let all = statuses(&config("auto"), &none);
    assert_eq!(all.len(), PROVIDERS.len());
    assert!(!all[0].available, "auto has nothing to use");
    assert!(all.iter().any(|s| s.info.id == "off" && s.available));
    assert!(pick_provider(&config("auto"), &none).is_err());

    // An Anthropic key: Anthropic's own address has a default model.
    let anthropic = FakeProbe::new(vec![], vec!["anthropic-compatible"]);
    let picked = pick_provider(&config("auto"), &anthropic).expect("anthropic standard");
    assert_eq!(
        (picked.id.as_str(), picked.model.as_str(), picked.local),
        ("anthropic-compatible", DEFAULT_MODEL, false)
    );
    assert!(
        statuses(&config("auto"), &anthropic)[0]
            .note
            .contains("Anthropic-compatible API")
    );

    // An OpenAI key alone does not tell which model to use: "auto" does not guess one.
    let openai = FakeProbe::new(vec![], vec!["openai-compatible"]);
    assert!(!statuses(&config("auto"), &openai)[0].available);
    assert!(pick_provider(&config("auto"), &openai).is_err());
}

#[test]
fn explicit_providers_explain_what_is_missing() {
    let none = FakeProbe::new(vec![], vec![]);
    assert!(pick_provider(&config("off"), &none).is_err());
    for unknown in ["sometimes", "openai", "ollama"] {
        let error = pick_provider(&config(unknown), &none).expect_err("unknown");
        assert!(error.contains("unknown AI provider"), "{error}");
    }
    let no_model = pick_provider(&config("openai-compatible"), &none).expect_err("model");
    assert!(no_model.contains("choose the model"), "{no_model}");
    // The OpenAI standard takes servers without a key; the server answers if it needs one.
    let keyless = pick_provider(&configured("openai-compatible", "gpt-5", ""), &none).expect("keyless");
    assert_eq!(
        keyless.destination,
        "The OpenAI-compatible API at api.openai.com (model gpt-5)"
    );
    let anthropic = pick_provider(&config("anthropic-compatible"), &none).expect_err("no key");
    assert!(anthropic.contains("ANTHROPIC_API_KEY"), "{anthropic}");
    let elsewhere = configured("anthropic-compatible", "", "https://llm.example.com/anthropic");
    let keys = FakeProbe::new(vec![], vec!["anthropic-compatible", "openai-compatible"]);
    assert!(
        pick_provider(&elsewhere, &keys)
            .expect_err("model")
            .contains("choose the model")
    );
    let codex = pick_provider(&config("codex-cli"), &none).expect_err("not installed");
    assert!(codex.contains("Codex CLI"), "{codex}");
    let bad_model = configured("openai-compatible", "gpt 5; x", "");
    assert!(
        pick_provider(&bad_model, &keys)
            .expect_err("bad model")
            .contains("not valid")
    );
    let remote_http = configured("openai-compatible", "m", "http://203.0.113.5:1234/v1");
    assert!(
        pick_provider(&remote_http, &keys)
            .expect_err("plain http")
            .contains("https")
    );
}

#[test]
fn local_servers_keep_the_data_on_the_computer() {
    let local = Provider::openai_compatible("m", None, "http://localhost:1234/v1");
    assert!(local.local && local.kind == "local-model");
    assert_eq!(local.batching(), (12, 1));
    assert!(local.destination.contains("this computer"));
    let remote = Provider::openai_compatible("m", Some("sk-test-secret-123"), "https://models.example.com/v1");
    assert!(!remote.local && remote.kind == "cloud");
    assert!(!format!("{remote:?}").contains("sk-test-secret-123"), "no key in Debug");
    let anthropic_local = Provider::anthropic("m", "high", ApiAuth::None, "http://127.0.0.1:11434");
    assert!(anthropic_local.local);

    let ollama = FakeProbe {
        agents: vec![],
        keys: vec![],
        servers: vec!["openai-compatible", "anthropic-compatible"],
        ollama: Some(vec!["llama3.1:8b", "qwen3:14b"]),
        elevated: false,
        listeners: Some(vec![]),
    };
    let here = "http://localhost:11434/v1";
    let status = statuses(&configured("openai-compatible", "qwen3:14b", here), &ollama)
        .into_iter()
        .find(|s| s.info.id == "openai-compatible")
        .expect("status");
    assert!(status.available, "{}", status.note);
    assert!(status.note.contains("stays on this computer") && status.note.contains("OLLAMA_NO_CLOUD=1"));
    assert!(status.note.contains("OLLAMA_CONTEXT_LENGTH"));
    let picked = pick_provider(&configured("openai-compatible", "qwen3:14b", here), &ollama).expect("local");
    assert!(picked.local && picked.model == "qwen3:14b");
    let first = pick_provider(&configured("openai-compatible", "", here), &ollama).expect("first local");
    assert_eq!(first.model, "llama3.1:8b");
    let keyless = pick_provider(
        &configured("anthropic-compatible", "qwen3:14b", "http://localhost:11434"),
        &ollama,
    );
    assert!(keyless.expect("no key needed on this computer").local);
    // Ollama on this computer also lists cloud models: they are refused.
    for cloud in ["kimi-k3:cloud", "gemma4:31b-cloud", "someone/relayed:latest"] {
        let error = pick_provider(&configured("openai-compatible", cloud, here), &ollama).expect_err(cloud);
        assert!(
            error.contains("not a model installed on this computer"),
            "{cloud}: {error}"
        );
    }
    // "auto" can use a local Ollama server reached through the OpenAI standard's environment address.
    let auto_local = AiConfig {
        endpoint: here.into(),
        ..config("openai-compatible")
    };
    assert!(auto_knows_model(
        provider_info("openai-compatible").expect("info"),
        &auto_local,
        &ollama
    ));
}

#[test]
fn a_cloud_model_is_refused_before_sending() {
    let relay = Provider::openai_compatible("glm-5.3:cloud", None, "http://127.0.0.1:9/v1").with_retries(0);
    let error = relay
        .complete("s", "inventory", &verdict_schema())
        .expect_err("refused");
    assert!(error.to_string().contains("Ollama cloud model"), "{error}");
}
