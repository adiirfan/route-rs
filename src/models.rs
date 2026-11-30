//! Provider definitions, static model catalogs, and model-to-provider routing.

use serde::Serialize;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProviderId {
    Claude,
    Codex,
    Antigravity,
    CommandCode,
    OpencodeGo,
    OpencodeFree,
    Openrouter,
    /// Your own OpenAI-compatible servers (Strata, llama.cpp, vLLM, Ollama, LM Studio...). Each account is one server;
    /// its models are named `<server name>/<model>`.
    OpenaiCompatible,
    /// Your own Anthropic-compatible (Messages API) servers, named the same way.
    AnthropicCompatible,
}

impl ProviderId {
    pub const ALL: &'static [ProviderId] = &[
        ProviderId::Claude,
        ProviderId::Codex,
        ProviderId::Antigravity,
        ProviderId::CommandCode,
        ProviderId::OpencodeGo,
        ProviderId::OpencodeFree,
        ProviderId::Openrouter,
        ProviderId::OpenaiCompatible,
        ProviderId::AnthropicCompatible,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            ProviderId::Claude => "claude",
            ProviderId::Codex => "codex",
            ProviderId::Antigravity => "antigravity",
            ProviderId::CommandCode => "command-code",
            ProviderId::OpencodeGo => "opencode-go",
            ProviderId::OpencodeFree => "opencode-free",
            ProviderId::Openrouter => "openrouter",
            ProviderId::OpenaiCompatible => "openai-compatible",
            ProviderId::AnthropicCompatible => "anthropic-compatible",
        }
    }

    pub fn display_name(&self) -> &'static str {
        match self {
            ProviderId::Claude => "Claude",
            ProviderId::Codex => "Codex (OpenAI)",
            ProviderId::Antigravity => "Antigravity (Google)",
            ProviderId::CommandCode => "Command Code",
            ProviderId::OpencodeGo => "OpenCode Go",
            ProviderId::OpencodeFree => "OpenCode Free (Zen)",
            ProviderId::Openrouter => "OpenRouter",
            ProviderId::OpenaiCompatible => "OpenAI-Compatible Server",
            ProviderId::AnthropicCompatible => "Anthropic-Compatible Server",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "claude" | "cc" | "anthropic" => Some(ProviderId::Claude),
            "codex" | "cx" | "openai-codex" => Some(ProviderId::Codex),
            "antigravity" | "agy" | "ag" => Some(ProviderId::Antigravity),
            "command-code" | "commandcode" | "cmd" => Some(ProviderId::CommandCode),
            "opencode-go" | "oc-go" => Some(ProviderId::OpencodeGo),
            "opencode-free" | "opencode-zen" | "opencode" | "oc-free" | "zen" => {
                Some(ProviderId::OpencodeFree)
            }
            "openrouter" | "or" => Some(ProviderId::Openrouter),
            "openai-compatible" | "openai-compat" | "oai-compat" => Some(ProviderId::OpenaiCompatible),
            "anthropic-compatible" | "anthropic-compat" => Some(ProviderId::AnthropicCompatible),
            _ => None,
        }
    }

    pub fn supports_oauth(&self) -> bool {
        matches!(self, ProviderId::Claude | ProviderId::Codex | ProviderId::Antigravity)
    }

    pub fn default_base_url(&self) -> &'static str {
        match self {
            ProviderId::Claude => "https://api.anthropic.com/v1/messages",
            ProviderId::Codex => "https://chatgpt.com/backend-api/codex/responses",
            ProviderId::Antigravity => "https://daily-cloudcode-pa.googleapis.com",
            ProviderId::CommandCode => "https://api.commandcode.ai",
            ProviderId::OpencodeGo => "https://opencode.ai/zen/go/v1",
            ProviderId::OpencodeFree => "https://opencode.ai/inference/v1",
            ProviderId::Openrouter => "https://openrouter.ai/api/v1",
            // no default: every custom server has its own address
            ProviderId::OpenaiCompatible | ProviderId::AnthropicCompatible => "",
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct ModelInfo {
    pub id: String,
    pub provider: String,
    pub name: String,
    pub target_format: String, // "openai" | "claude" | "openai-responses" | "antigravity"
    pub context_length: u32,
}

pub fn static_models_for(provider: ProviderId) -> Vec<ModelInfo> {
    let p = provider.as_str().to_string();
    let m = |id: &str, name: &str, fmt: &str, ctx: u32| ModelInfo {
        id: id.to_string(),
        provider: p.clone(),
        name: name.to_string(),
        target_format: fmt.to_string(),
        context_length: ctx,
    };

    match provider {
        ProviderId::Claude => vec![
            m("claude-opus-4-7", "Claude Opus 4.7", "claude", 1_000_000),
            m("claude-opus-4-6", "Claude Opus 4.6", "claude", 1_000_000),
            m("claude-sonnet-4-6", "Claude Sonnet 4.6", "claude", 200_000),
            m("claude-sonnet-4-5-20250929", "Claude Sonnet 4.5", "claude", 200_000),
            m("claude-haiku-4-5-20251001", "Claude Haiku 4.5", "claude", 200_000),
        ],
        ProviderId::Codex => vec![
            m("gpt-6.2-sol", "GPT-6.2 Sol", "openai-responses", 500_000),
            m("gpt-6.2-astra", "GPT-6.2 Astra", "openai-responses", 272_000),
            m("gpt-6.1-terra", "GPT-6.1 Terra", "openai-responses", 500_000),
            m("gpt-6.1-sol", "GPT-6.1 Sol", "openai-responses", 500_000),
            m("gpt-6-astra", "GPT-6 Astra", "openai-responses", 272_000),
            m("gpt-6-sol", "GPT-6 Sol", "openai-responses", 272_000),
            m("gpt-6-luna", "GPT-6 Luna", "openai-responses", 272_000),
            m("gpt-5.6-sol", "GPT-5.6 Sol", "openai-responses", 272_000),
            m("gpt-5.6-terra", "GPT-5.6 Terra", "openai-responses", 272_000),
            m("gpt-5.6-luna", "GPT-5.6 Luna", "openai-responses", 272_000),
        ],
        ProviderId::Antigravity => vec![
            m("gemini-4-neon-high", "Gemini 4 Neon (High)", "antigravity", 1_048_576),
            m("gemini-4-neon-medium", "Gemini 4 Neon (Medium)", "antigravity", 1_048_576),
            m("gemini-4-hydrogen-high", "Gemini 4 Hydrogen (High)", "antigravity", 1_048_576),
            m("gemini-4-carbon-high", "Gemini 4 Carbon (High)", "antigravity", 1_048_576),
            m("gemini-4-argon-high", "Gemini 4 Argon (High)", "antigravity", 1_048_576),
            m("gemini-3.8-flash-high", "Gemini 3.8 Flash (High)", "antigravity", 1_048_576),
            m("gemini-3-flash", "Gemini 3 Flash", "antigravity", 1_048_576),
            m("claude-opus-5-5-high", "Claude Opus 5.5 (High)", "antigravity", 1_000_000),
            m("claude-sonnet-5-5-high", "Claude Sonnet 5.5 (High)", "antigravity", 1_000_000),
            m("gpt-oss-120b-medium", "GPT-OSS 120B (Medium)", "antigravity", 131_072),
        ],
        ProviderId::CommandCode => vec![
            m("claude-opus-4-7", "Claude Opus 4.7 (CC)", "openai", 200_000),
            m("claude-opus-4-6", "Claude Opus 4.6 (CC)", "openai", 200_000),
            m("claude-sonnet-4-6", "Claude Sonnet 4.6 (CC)", "openai", 200_000),
            m("gpt-5.4", "GPT-5.4 (CC)", "openai", 256_000),
            m("gpt-5.3-codex", "GPT-5.3 Codex (CC)", "openai", 256_000),
            m("deepseek/deepseek-v4-pro", "DeepSeek V4 Pro (CC)", "openai", 131_072),
        ],
        ProviderId::OpencodeGo => vec![
            m("glm-5.3", "GLM-5.3", "openai", 200_000),
            m("glm-5.3-flash", "GLM-5.3 Flash", "openai", 200_000),
            m("glm-5.2", "GLM-5.2", "openai", 200_000),
            m("kimi-k2.7-code", "Kimi K2.7 Code", "openai", 200_000),
            m("kimi-k3.1-pro", "Kimi K3.1 Pro", "openai", 1_048_576),
            m("qwen3.6-plus", "Qwen3.6 Plus", "claude", 200_000),
            m("minimax-m3", "MiniMax M3", "claude", 1_048_576),
            m("mimo-v2.5-pro", "MiMo-V2.5 Pro", "openai", 200_000),
        ],
        ProviderId::OpencodeFree => vec![
            m("big-pickle", "Big Pickle (Free)", "openai", 200_000),
            m("hy4-flash-free", "HY4 Flash Free", "openai", 200_000),
            m("deepseek-v4.1-flash-free", "DeepSeek V4.1 Flash Free", "openai", 200_000),
            m("mimo-v2.6-flash-free", "MiMo V2.6 Flash Free", "openai", 1_048_576),
            m("flint-40b-free", "Flint 40B Free", "openai", 200_000),
            m("nemotron-3.5-lightning-free", "Nemotron 3.5 Lightning Free", "openai", 200_000),
            m("iceman-free", "Iceman Free", "openai", 200_000),
            m("beam-free", "Beam Free", "openai", 200_000),
            m("seaglass-alpha-free", "Seaglass Alpha Free", "openai", 200_000),
        ],
        ProviderId::Openrouter => vec![
            m("anthropic/claude-sonnet-4", "Claude Sonnet 4 (OR)", "openai", 200_000),
            m("openai/gpt-4.1", "GPT-4.1 (OR)", "openai", 1_047_576),
            m("google/gemini-2.5-pro", "Gemini 2.5 Pro (OR)", "openai", 1_048_576),
            m("deepseek/deepseek-r1", "DeepSeek R1 (OR)", "openai", 163_840),
            m("qwen/qwen3-coder:free", "Qwen3 Coder Free (OR)", "openai", 262_144),
        ],
        // custom servers list their own models (fetched from each server)
        ProviderId::OpenaiCompatible | ProviderId::AnthropicCompatible => vec![],
    }
}

/// Parse a target string into `(ProviderId, model_id)`.
/// Supports explicit prefixes (`claude/claude-sonnet-4-6`, `cc/claude-opus-4-6`,
/// `cx/gpt-5.4`, `agy/gemini-3-flash`, `cmd/gpt-5.4`, `opencode-go/glm-5.3`,
/// `openrouter/anthropic/claude-sonnet-4`) or heuristic fallback. A custom server's `<server name>/<model>` is
/// resolved by the caller, which knows the servers; here it falls to the OpenRouter slug rule.
pub fn parse_provider_model(spec: &str) -> (ProviderId, String) {
    let trimmed = spec.trim();
    if let Some((prefix, rest)) = trimmed.split_once('/')
        && let Some(pid) = ProviderId::parse(prefix)
    {
        return (pid, rest.to_string());
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("claude-") {
        return (ProviderId::Claude, trimmed.to_string());
    }
    if lower.contains("codex") || lower.starts_with("gpt-5") || lower.starts_with("gpt-6") {
        return (ProviderId::Codex, trimmed.to_string());
    }
    if lower.starts_with("gemini-") {
        return (ProviderId::Antigravity, trimmed.to_string());
    }
    if lower == "big-pickle" || (lower.ends_with("-free") && !trimmed.contains('/')) {
        return (ProviderId::OpencodeFree, trimmed.to_string());
    }
    if lower.starts_with("glm-") || lower.starts_with("kimi-") || lower.starts_with("mimo-") {
        return (ProviderId::OpencodeGo, trimmed.to_string());
    }
    if trimmed.contains('/') {
        // Unrecognized `org/model` slug defaults to OpenRouter.
        return (ProviderId::Openrouter, trimmed.to_string());
    }
    // Plain model name with no known prefix: whichever custom OpenAI-compatible server lists it
    (ProviderId::OpenaiCompatible, trimmed.to_string())
}

/// A custom server's name as used in model names (`strata/qwen3.8`): lowercase letters, digits, `.`, `_` and `-`,
/// anything else turned into `-`.
pub fn server_slug(label: &str) -> String {
    let mut out = String::new();
    for c in label.trim().chars() {
        let c = c.to_ascii_lowercase();
        if c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-' {
            out.push(c);
        } else if !out.ends_with('-') {
            out.push('-');
        }
    }
    out.trim_matches('-').to_string()
}

/// True for providers whose accounts are the user's own servers, each named by its label.
pub fn is_custom_server(p: ProviderId) -> bool {
    matches!(p, ProviderId::OpenaiCompatible | ProviderId::AnthropicCompatible)
}

#[cfg(test)]
mod custom_server_tests {
    use super::*;

    #[test]
    fn server_names_become_model_prefixes() {
        assert_eq!(server_slug("Strata"), "strata");
        assert_eq!(server_slug("llama.cpp router :8194"), "llama.cpp-router-8194");
        assert_eq!(server_slug("  My Box  "), "my-box");
        assert_eq!(server_slug("!!!"), "");
    }

    #[test]
    fn custom_server_kinds_parse_and_bare_names_go_to_openai_compatible() {
        assert_eq!(ProviderId::parse("openai-compatible"), Some(ProviderId::OpenaiCompatible));
        assert_eq!(ProviderId::parse("anthropic-compatible"), Some(ProviderId::AnthropicCompatible));
        assert_eq!(ProviderId::parse("local-llm"), None);
        assert!(is_custom_server(ProviderId::AnthropicCompatible));
        assert!(!is_custom_server(ProviderId::Openrouter));
        assert_eq!(parse_provider_model("gemma4-31b"), (ProviderId::OpenaiCompatible, "gemma4-31b".into()));
        // a built-in prefix keeps its meaning
        assert_eq!(parse_provider_model("cmd/z-ai/glm-5.3-flash").0, ProviderId::CommandCode);
    }
}
