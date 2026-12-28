//! AI review: an AI model classifies the findings the local rules could not clear and writes the
//! executive summary.
//!
//! The user chooses who answers, with no provider built in:
//!   * an API that speaks one of the two common standards, at the address the user gives: the OpenAI
//!     Chat Completions API (OpenAI, OpenRouter, Google's OpenAI endpoint, DeepSeek, Groq, and local
//!     servers such as Ollama, LM Studio, llama.cpp or vLLM) or the Anthropic Messages API (Anthropic
//!     and compatible services). On this computer (localhost) nothing leaves it;
//!   * a local agent already signed in on this computer: Claude Code, Codex CLI, Gemini CLI.
//!
//! Whatever the provider, the model only receives data and returns JSON validated against a schema:
//! it has no tools, so text inside the inventory cannot make it run anything. Its answers are data
//! too: verdicts outside the allowed set are ignored, and an item the local rules rate critical is
//! never downgraded to "safe".

pub mod agent;
mod anthropic;
mod cli;
pub mod net;
mod ollama;
mod openai;

use std::fmt;

use serde_json::Value;

use crate::lenient::strip;
use vigil_i18n::tr;

pub use anthropic::{API_BASE, DEFAULT_MODEL};
pub use cli::{Launcher, node_script_of_shim, toml_string};
pub use net::{check_endpoint, is_loopback_url};
pub use ollama::is_cloud_name;
pub use openai::DEFAULT_BASE as OPENAI_BASE;

mod availability;
mod catalog;
mod payload;
mod provider;
mod review;
#[cfg(test)]
mod tests;

pub use availability::{Probe, ProviderStatus, SystemProbe, statuses};
pub use catalog::{
    AUTO_ORDER, AiConfig, LocalServer, PROVIDERS, ProviderInfo, display_name, env_key, env_names, provider_info,
};
pub use payload::item_payload;
use provider::Backend;
pub use provider::{ApiAuth, CompleteFn, Provider, find_claude_cli, list_models, pick_provider};
pub use review::{Classification, ai_analyze, classify, summarize};

pub const DEFAULT_EFFORT: &str = "high";
pub const EFFORTS: [&str; 5] = ["low", "medium", "high", "xhigh", "max"];

pub const SYSTEM_PROMPT: &str = include_str!("ai/system-prompt.txt");
pub const SUMMARY_PROMPT: &str = include_str!("ai/summary-prompt.txt");

/// The classification instructions, asking for the free-text fields in the user's language.
pub fn system_prompt() -> String {
    localized_prompt(SYSTEM_PROMPT)
}

/// The summary instructions, asking for the free-text fields in the user's language.
pub fn summary_prompt() -> String {
    localized_prompt(SUMMARY_PROMPT)
}

fn localized_prompt(base: &str) -> String {
    let language = vigil_i18n::language_name(vigil_i18n::language());
    if language == "English" {
        return base.to_string();
    }
    format!(
        "{}\n- Keep every JSON key and every enumerated value (verdict, confidence, risk_level) exactly as specified, in English; only the free-text fields are written in {language}.",
        base.replace("plain English", &format!("plain {language}"))
    )
}

/// JSON schema of the classification answer.
pub fn verdict_schema() -> Value {
    serde_json::from_str(include_str!("ai/verdict-schema.json")).unwrap_or(Value::Null)
}

/// JSON schema of the executive summary.
pub fn summary_schema() -> Value {
    serde_json::from_str(include_str!("ai/summary-schema.json")).unwrap_or(Value::Null)
}

/// The call to the AI failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AiError {
    /// Credentials, network, invalid response...
    Failed(String),
    /// The model refused the request because of its safety filters.
    Refusal(String),
    /// The response was cut off by the token limit.
    Truncated(String),
}

impl fmt::Display for AiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Failed(m) | Self::Refusal(m) | Self::Truncated(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for AiError {}

pub(crate) fn failed(message: impl Into<String>) -> AiError {
    AiError::Failed(message.into())
}

/// The JSON object inside a model's text (code fences and chatter around it are ignored).
pub(crate) fn parse_json_text(text: &str) -> Result<Value, AiError> {
    let mut text = strip(text).to_string();
    if text.starts_with("```") {
        if let Some((_, rest)) = text.split_once('\n') {
            text = rest.to_string();
        }
        if let Some(end) = text.rfind("```") {
            text.truncate(end);
        }
    }
    let (Some(start), Some(end)) = (text.find('{'), text.rfind('}')) else {
        return Err(failed(tr!("the AI did not return a JSON object")));
    };
    if end <= start {
        return Err(failed(tr!("the AI did not return a JSON object")));
    }
    match serde_json::from_str::<Value>(&text[start..=end]) {
        Ok(value @ Value::Object(_)) => Ok(value),
        Ok(_) => Err(failed(tr!("the AI did not return a JSON object"))),
        Err(error) => Err(failed(tr!("the AI returned invalid JSON: {0}", error))),
    }
}

/// A model id the settings accept: letters, digits and `._:-@/[]+`, at most 120 characters.
pub fn valid_model(model: &str) -> bool {
    !model.is_empty()
        && model.len() <= 120
        && model
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._:-@/[]+".contains(c))
}
