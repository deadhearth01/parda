//! AI services parda knows by name.
//!
//! A tool that lets you set its base URL reaches any of them through the
//! agent proxy: `http://127.0.0.1:8787/<name>/v1`. The name picks where the
//! filtered request goes; the tool's own API key passes through.

/// A named upstream of the agent proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Provider {
    /// First path segment (`/groq/v1/chat/completions`).
    pub name: &'static str,
    pub label: &'static str,
    /// The path after the name is appended to this.
    pub upstream: &'static str,
    /// What the tool's base URL ends in after the name.
    pub base_path: &'static str,
}

const fn p(
    name: &'static str,
    label: &'static str,
    upstream: &'static str,
    base_path: &'static str,
) -> Provider {
    Provider {
        name,
        label,
        upstream,
        base_path,
    }
}

/// Every named upstream, sorted by name.
pub const PROVIDERS: &[Provider] = &[
    p("anthropic", "Anthropic", "https://api.anthropic.com", ""),
    p("cerebras", "Cerebras", "https://api.cerebras.ai", "/v1"),
    p(
        "cohere",
        "Cohere",
        "https://api.cohere.ai/compatibility",
        "/v1",
    ),
    p(
        "codestral",
        "Mistral Codestral",
        "https://codestral.mistral.ai",
        "/v1",
    ),
    p(
        "deepinfra",
        "DeepInfra",
        "https://api.deepinfra.com/v1/openai",
        "",
    ),
    p("deepseek", "DeepSeek", "https://api.deepseek.com", "/v1"),
    p(
        "fireworks",
        "Fireworks AI",
        "https://api.fireworks.ai/inference",
        "/v1",
    ),
    p(
        "gemini",
        "Google Gemini",
        "https://generativelanguage.googleapis.com",
        "",
    ),
    p(
        "github",
        "GitHub Models",
        "https://models.github.ai/inference",
        "",
    ),
    p("groq", "Groq", "https://api.groq.com/openai", "/v1"),
    p(
        "huggingface",
        "Hugging Face",
        "https://router.huggingface.co",
        "/v1",
    ),
    p(
        "hyperbolic",
        "Hyperbolic",
        "https://api.hyperbolic.xyz",
        "/v1",
    ),
    p("kimi", "Moonshot Kimi", "https://api.moonshot.ai", "/v1"),
    p(
        "lmstudio",
        "LM Studio (local)",
        "http://127.0.0.1:1234",
        "/v1",
    ),
    p("mistral", "Mistral", "https://api.mistral.ai", "/v1"),
    p("nebius", "Nebius", "https://api.studio.nebius.ai", "/v1"),
    p("novita", "Novita", "https://api.novita.ai/v3/openai", ""),
    p(
        "nvidia",
        "NVIDIA NIM",
        "https://integrate.api.nvidia.com",
        "/v1",
    ),
    p("ollama", "Ollama (local)", "http://127.0.0.1:11434", "/v1"),
    p("openai", "OpenAI", "https://api.openai.com", "/v1"),
    p(
        "openrouter",
        "OpenRouter",
        "https://openrouter.ai/api",
        "/v1",
    ),
    p("perplexity", "Perplexity", "https://api.perplexity.ai", ""),
    p(
        "qwen",
        "Alibaba Qwen",
        "https://dashscope-intl.aliyuncs.com/compatible-mode",
        "/v1",
    ),
    p("sambanova", "SambaNova", "https://api.sambanova.ai", "/v1"),
    p("sarvam", "Sarvam AI", "https://api.sarvam.ai", "/v1"),
    p(
        "siliconflow",
        "SiliconFlow",
        "https://api.siliconflow.com",
        "/v1",
    ),
    p("together", "Together AI", "https://api.together.xyz", "/v1"),
    p(
        "vercel",
        "Vercel AI Gateway",
        "https://ai-gateway.vercel.sh",
        "/v1",
    ),
    p("xai", "xAI Grok", "https://api.x.ai", "/v1"),
    p("zai", "Z.ai GLM", "https://api.z.ai/api/paas/v4", ""),
];

/// The provider called `name`, ignoring ASCII case.
pub fn provider(name: &str) -> Option<&'static Provider> {
    PROVIDERS.iter().find(|p| p.name.eq_ignore_ascii_case(name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_unique_and_safe_path_segments() {
        let mut seen = std::collections::HashSet::new();
        for p in PROVIDERS {
            assert!(seen.insert(p.name), "{}", p.name);
            assert!(p.name.bytes().all(|b| b.is_ascii_lowercase()), "{}", p.name);
            // Never a segment an API path starts with.
            assert!(!["v1", "v1beta", "api", "openai/v1"].contains(&p.name));
            assert!(!p.upstream.ends_with('/'), "{}", p.name);
            assert!(p.base_path.is_empty() || p.base_path.starts_with('/'));
            let local = p.upstream.starts_with("http://127.0.0.1:");
            assert!(local || p.upstream.starts_with("https://"), "{}", p.name);
        }
        assert_eq!(provider("GROQ").unwrap().label, "Groq");
        assert!(provider("nope").is_none());
    }
}
