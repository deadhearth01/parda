//! Environment snippets that route agents through the proxy.

use parda_core::providers::{PROVIDERS, provider};
use parda_daemon::load_config;

pub fn proxy_url() -> anyhow::Result<String> {
    let p = super::paths()?;
    let listen = load_config(&p)?.proxy.listen;
    if listen.ends_with(":0") {
        anyhow::bail!(
            "proxy.listen = {listen:?} picks a new port at every start, so no tool can be pointed \
             at it; choose one with `parda config set proxy.listen 127.0.0.1:8787`"
        );
    }
    // A wildcard listen address is still reached over loopback.
    let host = listen
        .replace("0.0.0.0", "127.0.0.1")
        .replace("[::]", "127.0.0.1");
    Ok(format!("http://{host}"))
}

pub fn snippet(agent: &str, url: &str) -> String {
    match agent {
        "claude" | "anthropic" => format!(
            "# Claude Code / Anthropic SDKs\nexport ANTHROPIC_BASE_URL={url}\n\n\
             # or persist it for Claude Code in ~/.claude/settings.json:\n\
             #   {{ \"env\": {{ \"ANTHROPIC_BASE_URL\": \"{url}\" }} }}"
        ),
        "codex" => format!(
            "# Codex CLI: first line of ~/.codex/config.toml\n\
             openai_base_url = \"{url}/v1\"\n\n\
             # or for one run:\n\
             #   codex -c 'openai_base_url=\"{url}/v1\"'"
        ),
        "gemini" => format!("# Gemini CLI, Google GenAI SDKs\nexport GOOGLE_GEMINI_BASE_URL={url}"),
        "shell" | "all" => crate::apps::base_urls(url)
            .iter()
            .map(|(k, v)| format!("export {k}={v}"))
            .collect::<Vec<_>>()
            .join("\n"),
        "openai" => format!("# OpenAI SDKs and compatible tools\nexport OPENAI_BASE_URL={url}/v1"),
        name => match provider(name) {
            Some(p) => format!(
                "# {}: set your tool's base URL to\n{url}/{}{}\n# (your API key stays as it is; parda passes it on)",
                p.label, p.name, p.base_path
            ),
            None => String::new(),
        },
    }
}

pub fn run(agent: &str) -> anyhow::Result<()> {
    let agent = &agent.to_ascii_lowercase();
    if agent == "list" {
        println!("claude, codex, openai, gemini, shell, and these services:\n");
        for p in PROVIDERS {
            println!("  {:<14} {}", p.name, p.label);
        }
        return Ok(());
    }
    let known = matches!(
        agent.as_str(),
        "claude" | "codex" | "openai" | "gemini" | "shell" | "all" | "anthropic"
    ) || provider(agent).is_some();
    if !known {
        anyhow::bail!("nothing is called `{agent}`; `parda env list` shows what is");
    }
    println!("{}", snippet(agent, &proxy_url()?));
    Ok(())
}
