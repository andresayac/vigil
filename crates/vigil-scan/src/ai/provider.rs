//! A provider ready to be asked, and the models it offers.

use crate::lenient::round_to;
use crate::privacy::clip;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::fmt;
use std::sync::Mutex;
use vigil_i18n::tr;

use super::availability::{
    Probe, SystemProbe, auto_knows_model, check_local_server, endpoint_for, host_of, served_by, status_of,
};
use super::catalog::{
    AUTO_ORDER, AiConfig, LocalServer, PROVIDERS, ProviderInfo, display_name, env_hint, provider_info,
};
use super::{
    API_BASE, AiError, DEFAULT_EFFORT, EFFORTS, Launcher, anthropic, check_endpoint, cli, failed, is_loopback_url,
    ollama, openai, valid_model,
};

/// How an Anthropic-standard request authenticates.
#[derive(Clone)]
pub enum ApiAuth {
    /// `x-api-key`.
    Key(String),
    /// `Authorization: Bearer` (ANTHROPIC_AUTH_TOKEN).
    Bearer(String),
    /// No credentials (a server on this computer).
    None,
}

/// A function that answers like the model: `(system, user, schema) -> JSON object`.
pub type CompleteFn = dyn Fn(&str, &str, &Value) -> Result<Value, AiError> + Send + Sync;

pub(super) enum Backend {
    Anthropic {
        base: String,
        auth: ApiAuth,
        retries: u32,
    },
    OpenAi {
        base: String,
        key: Option<String>,
        retries: u32,
    },
    ClaudeCode {
        launcher: Launcher,
        flags: BTreeSet<String>,
    },
    CodexCli {
        launcher: Launcher,
        support: cli::CodexSupport,
    },
    GeminiCli {
        launcher: Launcher,
        flags: BTreeSet<String>,
    },
    Custom(Box<CompleteFn>),
}

#[derive(Default)]
struct Usage {
    calls: i64,
    input_tokens: i64,
    output_tokens: i64,
    cost_usd: f64,
}

/// Who answers the AI review. One interface for every provider: [`Provider::complete`].
pub struct Provider {
    /// The provider id ("openai-compatible", "claude-code"...), or the name of a custom provider.
    pub id: String,
    /// Display name ("OpenAI-compatible API", "Claude Code"...).
    pub name: String,
    /// "cloud", "local-agent", "local-model" or "custom".
    pub kind: String,
    pub model: String,
    pub effort: String,
    /// Where the data goes, for the user.
    pub destination: String,
    /// The data stays on this computer (a model served locally).
    pub local: bool,
    pub(super) backend: Backend,
    usage: Mutex<Usage>,
}

impl fmt::Debug for Provider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never prints credentials.
        f.debug_struct("Provider")
            .field("id", &self.id)
            .field("model", &self.model)
            .field("destination", &self.destination)
            .field("local", &self.local)
            .finish()
    }
}

impl Provider {
    fn new(
        id: &str,
        kind: &str,
        model: &str,
        effort: &str,
        destination: String,
        local: bool,
        backend: Backend,
    ) -> Self {
        let name = provider_info(id).map_or_else(|| id.to_string(), display_name);
        Self {
            id: id.into(),
            name,
            kind: kind.into(),
            model: model.into(),
            effort: effort.into(),
            destination,
            local,
            backend,
            usage: Mutex::new(Usage::default()),
        }
    }

    /// A server that speaks the Anthropic Messages API at `base` (Anthropic itself: [`API_BASE`]).
    pub fn anthropic(model: &str, effort: &str, auth: ApiAuth, base: &str) -> Self {
        let base = base.trim_end_matches('/').to_string();
        let local = is_loopback_url(&base);
        let destination = if local {
            tr!("The model server on this computer at {0} (model {1})", base, model)
        } else {
            tr!("The Anthropic-compatible API at {0} (model {1})", host_of(&base), model)
        };
        let backend = Backend::Anthropic { base, auth, retries: 2 };
        let kind = if local { "local-model" } else { "cloud" };
        Self::new("anthropic-compatible", kind, model, effort, destination, local, backend)
    }

    /// A server that speaks the OpenAI Chat Completions API at `base` (key optional).
    pub fn openai_compatible(model: &str, key: Option<&str>, base: &str) -> Self {
        let base = base.trim_end_matches('/').to_string();
        let local = is_loopback_url(&base);
        let destination = if local {
            tr!("The model server on this computer at {0} (model {1})", base, model)
        } else {
            tr!("The OpenAI-compatible API at {0} (model {1})", host_of(&base), model)
        };
        let backend = Backend::OpenAi {
            base,
            key: key.map(str::to_string),
            retries: 2,
        };
        let kind = if local { "local-model" } else { "cloud" };
        Self::new("openai-compatible", kind, model, "", destination, local, backend)
    }

    /// Claude Code (`claude -p`), using the session that is already signed in.
    pub fn claude_code(model: &str, effort: &str, launcher: Launcher) -> Result<Self, String> {
        let flags = cli::claude_flags(&launcher)?;
        let destination = tr!("Anthropic, through your Claude Code session (model {0})", model);
        let backend = Backend::ClaudeCode { launcher, flags };
        Ok(Self::new(
            "claude-code",
            "local-agent",
            model,
            effort,
            destination,
            false,
            backend,
        ))
    }

    /// Codex CLI (`codex exec`), using the session that is already signed in.
    pub fn codex_cli(model: &str, launcher: Launcher) -> Result<Self, String> {
        let support = cli::codex_support(&launcher)?;
        let destination = if model.is_empty() {
            tr!("OpenAI, through your Codex CLI session")
        } else {
            tr!("OpenAI, through your Codex CLI session (model {0})", model)
        };
        let backend = Backend::CodexCli { launcher, support };
        Ok(Self::new(
            "codex-cli",
            "local-agent",
            model,
            "",
            destination,
            false,
            backend,
        ))
    }

    /// Gemini CLI (`gemini -p`), using the session that is already signed in.
    pub fn gemini_cli(model: &str, launcher: Launcher) -> Result<Self, String> {
        let flags = cli::gemini_flags(&launcher)?;
        let destination = if model.is_empty() {
            tr!("Google, through your Gemini CLI session")
        } else {
            tr!("Google, through your Gemini CLI session (model {0})", model)
        };
        let backend = Backend::GeminiCli { launcher, flags };
        Ok(Self::new(
            "gemini-cli",
            "local-agent",
            model,
            "",
            destination,
            false,
            backend,
        ))
    }

    /// A provider backed by a function (tests, or another transport).
    pub fn custom(name: &str, model: &str, destination: &str, complete: Box<CompleteFn>) -> Self {
        let mut provider = Self::new(
            name,
            "custom",
            model,
            "",
            destination.to_string(),
            false,
            Backend::Custom(complete),
        );
        provider.name = name.to_string();
        provider
    }

    /// Marks a custom provider as running on this computer (tests of the local-model path).
    pub fn local(mut self, local: bool) -> Self {
        self.local = local;
        self
    }

    /// Retries after rate limits, overloads and connection errors (2 by default, HTTP providers).
    pub fn with_retries(mut self, retries: u32) -> Self {
        match &mut self.backend {
            Backend::Anthropic { retries: r, .. } | Backend::OpenAi { retries: r, .. } => {
                *r = retries;
            }
            _ => {}
        }
        self
    }

    /// Adds one call to the usage counters.
    pub fn record_usage(&self, tokens_in: i64, tokens_out: i64, cost: f64) {
        if let Ok(mut usage) = self.usage.lock() {
            usage.calls = usage.calls.saturating_add(1);
            usage.input_tokens = usage.input_tokens.saturating_add(tokens_in.max(0));
            usage.output_tokens = usage.output_tokens.saturating_add(tokens_out.max(0));
            usage.cost_usd = round_to(usage.cost_usd + if cost.is_finite() { cost.max(0.0) } else { 0.0 }, 4);
        }
    }

    /// `{"calls", "input_tokens", "output_tokens", "cost_usd"}`.
    pub fn usage(&self) -> Value {
        match self.usage.lock() {
            Ok(u) => {
                json!({"calls": u.calls, "input_tokens": u.input_tokens, "output_tokens": u.output_tokens, "cost_usd": u.cost_usd})
            }
            Err(_) => json!({"calls": 0, "input_tokens": 0, "output_tokens": 0, "cost_usd": 0.0}),
        }
    }

    /// Batch size and parallel requests that suit the provider: a local model works one request
    /// at a time on a short context; cloud APIs take larger batches in parallel.
    pub fn batching(&self) -> (usize, usize) {
        match self.kind.as_str() {
            "local-model" => (12, 1),
            "local-agent" => (45, 2),
            _ => (45, 3),
        }
    }

    /// One request: the system prompt, the user text and the JSON schema of the answer.
    pub fn complete(&self, system: &str, user: &str, schema: &Value) -> Result<Value, AiError> {
        // Last line of defence: a server on this computer may relay a cloud model (Ollama does);
        // the data must not leave the computer when the user was told it stays here.
        if self.local && ollama::is_cloud_name(&self.model) {
            return Err(failed(tr!(
                "{0} is an Ollama cloud model: it runs on ollama.com, not on this computer. Choose a model installed locally.",
                self.model
            )));
        }
        let answer = match &self.backend {
            Backend::Anthropic { base, auth, retries } => {
                anthropic::complete(self, base, auth, *retries, system, user, schema)
            }
            Backend::OpenAi { base, key, retries } => {
                openai::complete(self, base, key.as_deref(), *retries, system, user, schema)
            }
            Backend::ClaudeCode { launcher, flags } => {
                cli::claude_complete(self, launcher, flags, system, user, schema)
            }
            Backend::CodexCli { launcher, support } => {
                cli::codex_complete(self, launcher, support, system, user, schema)
            }
            Backend::GeminiCli { launcher, flags } => cli::gemini_complete(self, launcher, flags, system, user, schema),
            Backend::Custom(complete) => complete(system, user, schema),
        }?;
        if answer.is_object() {
            Ok(answer)
        } else {
            Err(failed(tr!("the AI did not return a JSON object")))
        }
    }
}

/// The Claude Code executable on PATH, if installed.
pub fn find_claude_cli() -> Option<Launcher> {
    cli::find_claude()
}

/// Builds the provider the configuration asks for. The error explains why there is none.
pub fn pick_provider(config: &AiConfig, probe: &dyn Probe) -> Result<Provider, String> {
    let id = config.provider.trim();
    let Some(info) = provider_info(id) else {
        let known: Vec<&str> = PROVIDERS.iter().map(|p| p.id).collect();
        return Err(tr!(
            "unknown AI provider \"{0}\" (use one of: {1})",
            id,
            known.join(", ")
        ));
    };
    match info.id {
        "off" => Err(tr!("the AI review is turned off")),
        "auto" => {
            let mut problems = Vec::new();
            for candidate in AUTO_ORDER {
                let Some(other) = provider_info(candidate) else {
                    continue;
                };
                let status = status_of(other, config, probe);
                if !status.available || !auto_knows_model(other, config, probe) {
                    continue;
                }
                // "auto" uses each provider's defaults, not the model typed for another one.
                let defaults = AiConfig {
                    provider: candidate.to_string(),
                    model: String::new(),
                    endpoint: String::new(),
                    effort: config.effort.clone(),
                };
                match build(other, &defaults, probe) {
                    Ok(provider) => return Ok(provider),
                    Err(problem) => problems.push(format!("{}: {problem}", display_name(other))),
                }
            }
            if problems.is_empty() {
                Err(tr!(
                    "No AI is available: install a local agent, or set up an OpenAI- or Anthropic-compatible API (a local server such as Ollama or LM Studio works too)."
                ))
            } else {
                Err(problems.join("; "))
            }
        }
        _ => build(info, config, probe),
    }
}

pub(super) fn build(info: &'static ProviderInfo, config: &AiConfig, probe: &dyn Probe) -> Result<Provider, String> {
    let model = {
        let typed = config.model.trim();
        if typed.is_empty() {
            info.default_model.to_string()
        } else {
            typed.to_string()
        }
    };
    if !model.is_empty() && !valid_model(&model) {
        return Err(tr!("the model name \"{0}\" is not valid", clip(&model, 60)));
    }
    let effort = if EFFORTS.contains(&config.effort.as_str()) {
        config.effort.clone()
    } else {
        DEFAULT_EFFORT.to_string()
    };
    let key = |secret: &str| probe.key(secret);
    let missing_key = |secret: &str| {
        let names = env_hint(secret, probe.elevated());
        if names.is_empty() {
            tr!("no API key is saved for {0}", display_name(info))
        } else {
            tr!(
                "no API key is saved for {0} (or set {1})",
                display_name(info),
                names.join(" / ")
            )
        }
    };
    let launcher = || {
        probe
            .launcher(info.id)
            .ok_or_else(|| tr!("{0} is not installed on this computer.", info.name))
    };
    // On this computer, an Ollama server may also list cloud models: only local ones are used.
    let keep_local = |endpoint: &str, model: &str| -> Result<(), String> {
        if !is_loopback_url(endpoint) {
            return Ok(());
        }
        let refused = || {
            tr!(
                "{0} is not a model installed on this computer (Ollama cloud models are not used, so the data never leaves it)",
                model
            )
        };
        if ollama::is_cloud_name(model) {
            return Err(refused());
        }
        match probe.ollama_models(endpoint) {
            Some(Ok(local)) if !local.iter().any(|m| m == model) => Err(refused()),
            Some(Err(problem)) => Err(problem),
            _ => Ok(()),
        }
    };
    // Who serves a model on this computer: shown with the destination, refused when elevated if a
    // standard user's program could have started it.
    let local_servers_of = |endpoint: &str| -> Result<Vec<LocalServer>, String> {
        if is_loopback_url(endpoint) {
            check_local_server(endpoint, probe)
        } else {
            Ok(Vec::new())
        }
    };
    match info.id {
        "openai-compatible" => {
            let endpoint = check_endpoint(&endpoint_for(info, config, probe))?;
            let model = if model.is_empty() {
                let first_local = is_loopback_url(&endpoint)
                    .then(|| probe.ollama_models(&endpoint))
                    .flatten()
                    .and_then(Result::ok)
                    .and_then(|local| local.into_iter().next());
                first_local.ok_or_else(|| tr!("choose the model the server should use"))?
            } else {
                model
            };
            keep_local(&endpoint, &model)?;
            let servers = local_servers_of(&endpoint)?;
            let mut provider = Provider::openai_compatible(&model, key("openai-compatible").as_deref(), &endpoint);
            provider.destination = served_by(provider.destination, &servers);
            Ok(provider)
        }
        "anthropic-compatible" => {
            let endpoint = check_endpoint(&endpoint_for(info, config, probe))?;
            // The default Claude model only makes sense on Anthropic's own address.
            if config.model.trim().is_empty() && endpoint != API_BASE {
                return Err(tr!("choose the model the server should use"));
            }
            keep_local(&endpoint, &model)?;
            let servers = local_servers_of(&endpoint)?;
            let auth = match key("anthropic-compatible") {
                Some(k) => ApiAuth::Key(k),
                None => match probe.bearer_token() {
                    Some(token) => ApiAuth::Bearer(token),
                    None if is_loopback_url(&endpoint) => ApiAuth::None,
                    None => return Err(missing_key("anthropic-compatible")),
                },
            };
            let mut provider = Provider::anthropic(&model, &effort, auth, &endpoint);
            provider.destination = served_by(provider.destination, &servers);
            Ok(provider)
        }
        "claude-code" => Provider::claude_code(&model, &effort, launcher()?),
        "codex-cli" => Provider::codex_cli(&model, launcher()?),
        "gemini-cli" => Provider::gemini_cli(&model, launcher()?),
        other => Err(tr!("unknown AI provider \"{0}\"", other)),
    }
}

/// The models a provider offers: what the server at the endpoint lists (only the models that run on
/// this computer for a local Ollama server), the suggestions otherwise.
pub fn list_models(
    provider: &str,
    endpoint: &str,
    keys: &dyn Fn(&str) -> Option<String>,
) -> Result<Vec<String>, String> {
    let info = provider_info(provider).ok_or_else(|| tr!("unknown AI provider \"{0}\"", provider))?;
    let suggestions = || Ok(info.suggested_models.iter().map(|m| m.to_string()).collect());
    if info.kind != "api" {
        return suggestions();
    }
    let probe = SystemProbe {
        keys,
        signer: &|_| None,
    };
    let config = AiConfig {
        provider: provider.to_string(),
        endpoint: endpoint.to_string(),
        ..AiConfig::default()
    };
    let endpoint = check_endpoint(&endpoint_for(info, &config, &probe))?;
    if let Some(local) = probe.ollama_models(&endpoint) {
        return local;
    }
    match info.id {
        "openai-compatible" => openai::models(&endpoint, keys("openai-compatible").as_deref()),
        _ => {
            let auth = match keys("anthropic-compatible") {
                Some(k) => ApiAuth::Key(k),
                None => probe.bearer_token().map_or(ApiAuth::None, ApiAuth::Bearer),
            };
            match anthropic::models(&endpoint, &auth) {
                Ok(models) if !models.is_empty() => Ok(models),
                Ok(_) => suggestions(),
                Err(_) if endpoint == API_BASE => suggestions(),
                Err(problem) => Err(problem),
            }
        }
    }
}
