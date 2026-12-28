//! The providers Vigil knows and the user's choice: the two API standards and the local agents.

use vigil_i18n::tr;

use super::{API_BASE, DEFAULT_MODEL, cli, openai};

/// Static facts about one provider, for the settings page and the selection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProviderInfo {
    /// "auto", "openai-compatible", "anthropic-compatible", "claude-code", "codex-cli", "gemini-cli",
    /// "off".
    pub id: &'static str,
    pub name: &'static str,
    /// "api", "local-agent", "auto", "off".
    pub kind: &'static str,
    /// The secret (API key) it can use: "openai-compatible" or "anthropic-compatible".
    pub secret: Option<&'static str>,
    pub needs_endpoint: bool,
    pub default_endpoint: Option<&'static str>,
    /// Empty: no default (the CLI's configured model, or a model the user chooses).
    pub default_model: &'static str,
    pub suggested_models: &'static [&'static str],
    pub supports_effort: bool,
}

const CLAUDE_MODELS: &[&str] = &["claude-opus-5-5", "claude-sonnet-5-5", "claude-haiku-5-5"];

/// Every provider, in the order the settings show them.
pub const PROVIDERS: [ProviderInfo; 7] = [
    ProviderInfo {
        id: "auto",
        name: "Automatic",
        kind: "auto",
        secret: None,
        needs_endpoint: false,
        default_endpoint: None,
        default_model: "",
        suggested_models: &[],
        supports_effort: false,
    },
    ProviderInfo {
        id: "openai-compatible",
        name: "OpenAI-compatible API",
        kind: "api",
        secret: Some("openai-compatible"),
        needs_endpoint: true,
        default_endpoint: Some(openai::DEFAULT_BASE),
        default_model: "",
        suggested_models: &[],
        supports_effort: false,
    },
    ProviderInfo {
        id: "anthropic-compatible",
        name: "Anthropic-compatible API",
        kind: "api",
        secret: Some("anthropic-compatible"),
        needs_endpoint: true,
        default_endpoint: Some(API_BASE),
        default_model: DEFAULT_MODEL,
        suggested_models: CLAUDE_MODELS,
        supports_effort: true,
    },
    ProviderInfo {
        id: "claude-code",
        name: "Claude Code",
        kind: "local-agent",
        secret: None,
        needs_endpoint: false,
        default_endpoint: None,
        default_model: DEFAULT_MODEL,
        suggested_models: CLAUDE_MODELS,
        supports_effort: true,
    },
    ProviderInfo {
        id: "codex-cli",
        name: "Codex CLI",
        kind: "local-agent",
        secret: None,
        needs_endpoint: false,
        default_endpoint: None,
        default_model: "",
        suggested_models: &["gpt-5-codex", "gpt-5"],
        supports_effort: false,
    },
    ProviderInfo {
        id: "gemini-cli",
        name: "Gemini CLI",
        kind: "local-agent",
        secret: None,
        needs_endpoint: false,
        default_endpoint: None,
        default_model: "",
        suggested_models: &["gemini-2.5-pro", "gemini-2.5-flash"],
        supports_effort: false,
    },
    ProviderInfo {
        id: "off",
        name: "Off",
        kind: "off",
        secret: None,
        needs_endpoint: false,
        default_endpoint: None,
        default_model: "",
        suggested_models: &[],
        supports_effort: false,
    },
];

/// The order "auto" tries: local agents first, then the two API standards when configured.
pub const AUTO_ORDER: [&str; 5] = [
    "claude-code",
    "codex-cli",
    "gemini-cli",
    "anthropic-compatible",
    "openai-compatible",
];

/// The catalog entry of a provider id.
pub fn provider_info(id: &str) -> Option<&'static ProviderInfo> {
    PROVIDERS.iter().find(|p| p.id == id)
}

/// The provider's display name in the current language (product names stay as they are).
pub fn display_name(info: &ProviderInfo) -> String {
    match info.id {
        "auto" => tr!("Automatic"),
        "off" => tr!("Off"),
        "openai-compatible" => tr!("OpenAI-compatible API"),
        "anthropic-compatible" => tr!("Anthropic-compatible API"),
        _ => info.name.to_string(),
    }
}

/// Environment variables that hold a secret when the credential store has none.
pub fn env_names(secret: &str) -> &'static [&'static str] {
    match secret {
        "anthropic-compatible" => &["ANTHROPIC_API_KEY"],
        "openai-compatible" => &["OPENAI_API_KEY"],
        "virustotal" => &["VT_API_KEY", "VIRUSTOTAL_API_KEY"],
        _ => &[],
    }
}

/// A secret from the environment (the fallback of the credential store). Never while Vigil runs as
/// administrator: a standard user's program can set the user's environment (HKCU\Environment), so
/// the elevated copy uses only the keys stored in the Credential Manager.
pub fn env_key(secret: &str) -> Option<String> {
    from_env(env_names(secret), cli::running_elevated(), &|name| {
        std::env::var(name).ok()
    })
}

/// The first non-blank value of `names` read through `read`, or `None` when elevated (see
/// [`env_key`]).
pub(super) fn from_env(names: &[&str], elevated: bool, read: &dyn Fn(&str) -> Option<String>) -> Option<String> {
    if elevated {
        return None;
    }
    names
        .iter()
        .filter_map(|name| read(name))
        .map(|v| v.trim().to_string())
        .find(|v| !v.is_empty())
}

/// The environment variables that can stand in for a stored secret, as a hint for the user: none
/// while Vigil runs as administrator, which ignores them.
pub(super) fn env_hint(secret: &str, elevated: bool) -> &'static [&'static str] {
    if elevated { &[] } else { env_names(secret) }
}

/// The program that answers at an endpoint on this computer (the owner of the listening socket).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalServer {
    pub pid: u32,
    /// Its image path; empty when it cannot be read (a protected process, or HTTP.sys's System).
    pub program: String,
    /// Who signed it, when it has a valid signature.
    pub signer: Option<String>,
}

/// What the user configured for the AI review.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AiConfig {
    pub provider: String,
    /// Empty: the provider's default.
    pub model: String,
    /// Empty: the provider's default endpoint (`OPENAI_BASE_URL` / `ANTHROPIC_BASE_URL` when Vigil
    /// does not run as administrator, then the standard's own address).
    pub endpoint: String,
    pub effort: String,
}
