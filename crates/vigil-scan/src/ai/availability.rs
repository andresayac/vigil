//! Which providers can be used now, checked without sending anything.

use crate::privacy::clip;
use vigil_i18n::tr;

use super::catalog::{
    AUTO_ORDER, AiConfig, LocalServer, PROVIDERS, ProviderInfo, display_name, env_hint, from_env, provider_info,
};
use super::provider::ApiAuth;
use super::{API_BASE, Launcher, anthropic, check_endpoint, cli, is_loopback_url, net, ollama, openai};

/// What the selection needs to know about this computer (a fake in the tests).
pub trait Probe {
    /// How to start a local agent ("claude-code", "codex-cli", "gemini-cli"), if it is installed.
    fn launcher(&self, provider: &str) -> Option<Launcher>;
    /// Whether Vigil runs as administrator: local agents are then never started.
    fn elevated(&self) -> bool {
        cli::running_elevated()
    }
    /// A stored or environment secret.
    fn key(&self, secret: &str) -> Option<String>;
    /// Whether a model server answers at a local endpoint (only asked for loopback addresses).
    fn reachable(&self, provider: &str, endpoint: &str) -> bool;
    /// For an endpoint on this computer that is an Ollama server: the models that really run here
    /// (cloud models left out). `None` when the server is not Ollama.
    fn ollama_models(&self, endpoint: &str) -> Option<Result<Vec<String>, String>> {
        ollama::is_ollama(endpoint).then(|| ollama::local_models(endpoint))
    }
    /// The address an environment variable sets for a standard (`OPENAI_BASE_URL`,
    /// `ANTHROPIC_BASE_URL`), if any. Ignored while Vigil runs as administrator: only the stored
    /// settings choose where the findings go.
    fn base_url(&self, provider: &str) -> Option<String> {
        let name = match provider {
            "openai-compatible" => "OPENAI_BASE_URL",
            "anthropic-compatible" => "ANTHROPIC_BASE_URL",
            _ => return None,
        };
        from_env(&[name], self.elevated(), &|n| std::env::var(n).ok())
    }
    /// A bearer token for the Anthropic standard (`ANTHROPIC_AUTH_TOKEN`); never while Vigil runs
    /// as administrator.
    fn bearer_token(&self) -> Option<String> {
        from_env(&["ANTHROPIC_AUTH_TOKEN"], self.elevated(), &|n| std::env::var(n).ok())
    }
    /// For an endpoint on this computer: the programs listening at its port, with their signers.
    /// `None` when they could not be read.
    fn local_servers(&self, endpoint: &str) -> Option<Vec<LocalServer>>;
}

/// The real computer: CLIs on PATH, secrets from the given lookup, servers on the network.
pub struct SystemProbe<'a> {
    pub keys: &'a dyn Fn(&str) -> Option<String>,
    /// Who signed a program (a valid signature only), for telling the user which program serves a
    /// local model.
    pub signer: &'a dyn Fn(&str) -> Option<String>,
}

impl Probe for SystemProbe<'_> {
    fn launcher(&self, provider: &str) -> Option<Launcher> {
        match provider {
            "claude-code" => cli::find_claude(),
            "codex-cli" => cli::find_codex(),
            "gemini-cli" => cli::find_gemini(),
            _ => None,
        }
    }

    fn key(&self, secret: &str) -> Option<String> {
        (self.keys)(secret).filter(|k| !k.trim().is_empty())
    }

    fn reachable(&self, provider: &str, endpoint: &str) -> bool {
        if !is_loopback_url(endpoint) {
            return false;
        }
        match provider {
            "openai-compatible" => openai::reachable(endpoint, (self.keys)("openai-compatible").as_deref()),
            "anthropic-compatible" => {
                anthropic::models(endpoint, &ApiAuth::None).is_ok() || ollama::is_ollama(endpoint)
            }
            _ => false,
        }
    }

    fn local_servers(&self, endpoint: &str) -> Option<Vec<LocalServer>> {
        #[cfg(windows)]
        {
            let (port, v4, v6) = net::loopback_target(endpoint)?;
            let owners = vigil_sys::net::loopback_listeners(port, v4, v6).ok()?;
            Some(
                owners
                    .into_iter()
                    .map(|(pid, program)| {
                        let signer = if program.is_empty() {
                            None
                        } else {
                            (self.signer)(&program)
                        };
                        LocalServer { pid, program, signer }
                    })
                    .collect(),
            )
        }
        #[cfg(not(windows))]
        {
            let _ = endpoint;
            None
        }
    }
}

/// Whether `path` is inside one of `roots` (case-insensitive, whole folder names, no `..`).
pub(super) fn inside_any(path: &str, roots: &[std::path::PathBuf]) -> bool {
    if path.split(['\\', '/']).any(|part| part == "..") {
        return false;
    }
    let lower = path.to_lowercase();
    roots.iter().any(|root| {
        let root = root.display().to_string().trim_end_matches('\\').to_lowercase();
        !root.is_empty() && lower.strip_prefix(&root).is_some_and(|rest| rest.starts_with('\\'))
    })
}

/// The Program Files folders (from the known-folder API), which only administrators can change.
fn program_files_roots() -> Vec<std::path::PathBuf> {
    #[cfg(windows)]
    {
        vec![vigil_sys::paths::program_files(), vigil_sys::paths::program_files_x86()]
    }
    #[cfg(not(windows))]
    {
        Vec::new()
    }
}

/// Who answers at an endpoint on this computer, to show in the consent dialog. While Vigil runs as
/// administrator, a server a standard user's program could have started gets nothing: one Vigil
/// cannot identify, or an unsigned program outside Program Files (a folder the user can write).
pub(super) fn check_local_server(endpoint: &str, probe: &dyn Probe) -> Result<Vec<LocalServer>, String> {
    let servers = probe.local_servers(endpoint);
    if !probe.elevated() {
        return Ok(servers.unwrap_or_default());
    }
    let unknown = || {
        tr!(
            "Vigil cannot tell which program answers at {0}, so while it runs as administrator it sends nothing there. To use a local model, run Vigil without administrator rights.",
            endpoint
        )
    };
    let servers = servers.ok_or_else(unknown)?;
    if servers.is_empty() {
        return Err(tr!("No server answers at {0}.", endpoint));
    }
    let admin_only = program_files_roots();
    for server in &servers {
        if server.program.is_empty() {
            return Err(unknown());
        }
        if server.signer.is_none() && !inside_any(&server.program, &admin_only) {
            return Err(tr!(
                "{0} answers at {1}. It is not signed and is not in Program Files, so any program of yours could have put it there: while Vigil runs as administrator it sends it nothing. To use a local model, run Vigil without administrator rights.",
                clip(&server.program, 260),
                endpoint
            ));
        }
    }
    Ok(servers)
}

/// The programs serving a local model, for the destination shown in the consent dialog.
pub(super) fn served_by(destination: String, servers: &[LocalServer]) -> String {
    if servers.is_empty() {
        return destination;
    }
    let programs: Vec<String> = servers
        .iter()
        .map(|server| {
            let program = if server.program.is_empty() {
                tr!("an unknown program (PID {0})", server.pid)
            } else {
                clip(&server.program, 260)
            };
            match &server.signer {
                Some(signer) => tr!("{0}, signed by {1}", program, clip(signer, 120)),
                None => tr!("{0}, not signed", program),
            }
        })
        .collect();
    tr!(
        "{0}. The program answering there: {1}",
        destination,
        programs.join("; ")
    )
}

/// Whether a provider can be used now, and a short note for the user.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProviderStatus {
    pub info: &'static ProviderInfo,
    pub available: bool,
    pub note: String,
}

/// The endpoint a provider uses: the configured one (for the selected provider), the address of
/// the environment variable, or the standard's own address.
pub(super) fn endpoint_for(info: &ProviderInfo, config: &AiConfig, probe: &dyn Probe) -> String {
    if config.provider == info.id && !config.endpoint.trim().is_empty() {
        return config.endpoint.trim().trim_end_matches('/').to_string();
    }
    probe
        .base_url(info.id)
        .map(|b| b.trim().trim_end_matches('/').to_string())
        .unwrap_or_else(|| info.default_endpoint.unwrap_or("").to_string())
}

/// Whether "auto" can tell which model an API standard would use: Anthropic's own address has a
/// default model, and a local Ollama server has its first installed model. Elsewhere the user has to
/// choose the provider and the model explicitly.
pub(super) fn auto_knows_model(info: &ProviderInfo, config: &AiConfig, probe: &dyn Probe) -> bool {
    if info.kind != "api" {
        return true;
    }
    let endpoint = endpoint_for(info, config, probe);
    if info.id == "anthropic-compatible" && endpoint == API_BASE {
        return true;
    }
    is_loopback_url(&endpoint) && matches!(probe.ollama_models(&endpoint), Some(Ok(local)) if !local.is_empty())
}

/// The host of an endpoint, for telling the user where the data goes.
pub(super) fn host_of(endpoint: &str) -> String {
    let rest = endpoint.split_once("://").map_or(endpoint, |(_, r)| r);
    rest.split('/').next().unwrap_or(rest).to_string()
}

pub(super) fn status_of(info: &'static ProviderInfo, config: &AiConfig, probe: &dyn Probe) -> ProviderStatus {
    let (available, note) = match info.id {
        "off" => (true, tr!("Only the local rules judge the findings.")),
        "auto" => match AUTO_ORDER.iter().find_map(|id| {
            let other = provider_info(id)?;
            (status_of(other, config, probe).available && auto_knows_model(other, config, probe)).then_some(other)
        }) {
            Some(first) => (true, tr!("Uses {0}, the first one available.", display_name(first))),
            None => (
                false,
                tr!(
                    "No AI is available: install a local agent, or set up an OpenAI- or Anthropic-compatible API (a local server such as Ollama or LM Studio works too)."
                ),
            ),
        },
        "claude-code" | "codex-cli" | "gemini-cli" if probe.elevated() => (false, cli::elevated_refusal(info.name)),
        "claude-code" | "codex-cli" | "gemini-cli" => match probe.launcher(info.id) {
            Some(_) => (true, tr!("Uses the {0} session signed in on this computer.", info.name)),
            None => (false, tr!("{0} is not installed on this computer.", info.name)),
        },
        _ => {
            let endpoint = endpoint_for(info, config, probe);
            match check_endpoint(&endpoint) {
                Err(problem) => (false, problem),
                Ok(endpoint) if is_loopback_url(&endpoint) => {
                    let refused = || {
                        probe
                            .elevated()
                            .then(|| check_local_server(&endpoint, probe).err())
                            .flatten()
                    };
                    if !probe.reachable(info.id, &endpoint) {
                        (false, tr!("No server answers at {0}.", endpoint))
                    } else if let Some(problem) = refused() {
                        (false, problem)
                    } else if probe.ollama_models(&endpoint).is_some() {
                        (
                            true,
                            tr!(
                                "Ollama answers at {0}. Your data stays on this computer: Ollama cloud models are never used. Start Ollama with OLLAMA_NO_CLOUD=1 so that it does not contact ollama.com either, and with OLLAMA_CONTEXT_LENGTH=32768 so that long batches are not cut.",
                                endpoint
                            ),
                        )
                    } else {
                        (true, tr!("Answers at {0}. Your data stays on this computer.", endpoint))
                    }
                }
                Ok(endpoint) => {
                    let secret = info.secret.unwrap_or("");
                    let token = info.id == "anthropic-compatible" && probe.bearer_token().is_some();
                    if probe.key(secret).is_some() || token {
                        (
                            true,
                            tr!("API key saved. The findings to review go to {0}.", host_of(&endpoint)),
                        )
                    } else {
                        let names = env_hint(secret, probe.elevated());
                        let note = if names.is_empty() {
                            tr!("Add an API key in Settings.")
                        } else {
                            tr!("Add an API key in Settings (or set {0}).", names.join(" / "))
                        };
                        (false, note)
                    }
                }
            }
        }
    };
    ProviderStatus { info, available, note }
}

/// Every provider with its availability (in catalog order).
pub fn statuses(config: &AiConfig, probe: &dyn Probe) -> Vec<ProviderStatus> {
    PROVIDERS.iter().map(|info| status_of(info, config, probe)).collect()
}
