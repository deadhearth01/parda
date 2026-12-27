//! The AI tools parda knows, how to find them on this computer, and how
//! each one is protected.

use std::path::{Path, PathBuf};

/// How a tool's traffic gets to parda.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    /// `env.ANTHROPIC_BASE_URL` in Claude Code's own `settings.json`.
    ClaudeSettings,
    /// `openai_base_url` in Codex's `config.toml`.
    CodexConfig,
    /// Its name, typed in a terminal, runs it through `parda run`.
    Shell,
    /// The system's automatic proxy setting (`parda intercept`): browsers
    /// and apps that use it.
    Web,
    /// Not possible, and why.
    None(&'static str),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Cli,
    Editor,
    App,
    Browser,
}

impl Kind {
    pub fn label(self) -> &'static str {
        match self {
            Kind::Cli => "Command line",
            Kind::Editor => "Editors",
            Kind::App => "Desktop apps",
            Kind::Browser => "Browsers",
        }
    }
}

pub struct App {
    pub id: &'static str,
    pub name: &'static str,
    pub kind: Kind,
    pub route: Route,
    /// Programs on `PATH`.
    pub bins: &'static [&'static str],
    /// macOS bundles in `/Applications` or `~/Applications`.
    pub mac: &'static [&'static str],
    /// Folders below `%LOCALAPPDATA%`, `%LOCALAPPDATA%\Programs` or
    /// `%ProgramFiles%`.
    pub win: &'static [&'static str],
    /// Files or folders below the home directory.
    pub home: &'static [&'static str],
}

const CURSOR: &str = "its built-in models use a private binary protocol through Cursor's own \
servers; copy with paste-safe, or use your own API key with a base URL";

macro_rules! app {
    ($id:literal, $name:literal, $kind:ident, $route:expr, bins $bins:expr, mac $mac:expr, win $win:expr, home $home:expr) => {
        App {
            id: $id,
            name: $name,
            kind: Kind::$kind,
            route: $route,
            bins: &$bins,
            mac: &$mac,
            win: &$win,
            home: &$home,
        }
    };
}

pub static APPS: &[App] = &[
    // Coding agents and other command-line tools
    app!("claude", "Claude Code", Cli, Route::ClaudeSettings, bins ["claude"], mac [], win [], home [".claude/local/claude"]),
    app!("codex", "Codex CLI", Cli, Route::CodexConfig, bins ["codex"], mac [], win [], home []),
    app!("gemini", "Gemini CLI", Cli, Route::Shell, bins ["gemini"], mac [], win [], home []),
    app!("aider", "Aider", Cli, Route::Shell, bins ["aider"], mac [], win [], home []),
    app!("opencode", "OpenCode", Cli, Route::Shell, bins ["opencode"], mac [], win [], home [".opencode/bin/opencode"]),
    app!("goose", "Goose", Cli, Route::Shell, bins ["goose"], mac [], win [], home []),
    app!("llm", "llm", Cli, Route::Shell, bins ["llm"], mac [], win [], home []),
    app!("crush", "Crush", Cli, Route::Shell, bins ["crush"], mac [], win [], home []),
    app!("qwen", "Qwen Code", Cli, Route::Shell, bins ["qwen"], mac [], win [], home []),
    app!("amp", "Amp", Cli, Route::None("it talks to its own servers in its own format; use paste-safe"), bins ["amp"], mac [], win [], home []),
    app!("cursor-agent", "Cursor CLI", Cli, Route::None(CURSOR), bins ["cursor-agent"], mac [], win [], home []),
    app!("copilot", "GitHub Copilot CLI", Cli, Route::Shell, bins ["copilot"], mac [], win [], home []),
    app!("ollama", "Ollama", Cli, Route::None("models run on this computer; nothing leaves it"), bins ["ollama"], mac ["Ollama.app"], win ["Ollama"], home []),
    app!(
        "lmstudio",
        "LM Studio",
        App,
        Route::None("models run on this computer; nothing leaves it"),
        bins["lms"],
        mac["LM Studio.app"],
        win["LM Studio"],
        home[".lmstudio"]
    ),
    // Editors
    app!("vscode", "VS Code (Copilot, Continue, Cline …)", Editor, Route::Web, bins ["code"], mac ["Visual Studio Code.app"], win ["Microsoft VS Code"], home []),
    app!("cursor", "Cursor", Editor, Route::None(CURSOR), bins ["cursor"], mac ["Cursor.app"], win ["cursor"], home []),
    app!("windsurf", "Windsurf", Editor, Route::None("it sends code in a private binary protocol; use paste-safe"), bins ["windsurf"], mac ["Windsurf.app"], win ["Windsurf"], home []),
    app!("zed", "Zed", Editor, Route::Web, bins ["zed", "zeditor"], mac ["Zed.app"], win ["Zed"], home []),
    app!("jetbrains", "JetBrains IDEs", Editor, Route::Web, bins ["idea", "pycharm", "webstorm", "goland"], mac ["IntelliJ IDEA.app", "PyCharm.app", "WebStorm.app", "GoLand.app"], win ["JetBrains"], home []),
    // Desktop apps
    app!("chatgpt-app", "ChatGPT", App, Route::Web, bins [], mac ["ChatGPT.app"], win ["Packages\\OpenAI.ChatGPT-Desktop_2p2nqsd0c76g0"], home []),
    app!("claude-app", "Claude", App, Route::Web, bins ["claude-desktop"], mac ["Claude.app"], win ["AnthropicClaude"], home []),
    app!("perplexity-app", "Perplexity", App, Route::Web, bins [], mac ["Perplexity.app"], win ["Perplexity"], home []),
    app!("copilot-app", "Microsoft Copilot", App, Route::Web, bins [], mac ["Copilot.app"], win ["Packages\\Microsoft.Copilot_8wekyb3d8bbwe"], home []),
    app!("grok-app", "Grok", App, Route::Web, bins [], mac ["Grok.app"], win [], home []),
    app!("deepseek-app", "DeepSeek", App, Route::Web, bins [], mac ["DeepSeek.app"], win [], home []),
    app!("raycast", "Raycast AI", App, Route::None("it sends chats through its own servers; use paste-safe"), bins [], mac ["Raycast.app"], win [], home []),
    // Browsers, for every AI website
    app!("chrome", "Google Chrome", Browser, Route::Web, bins ["google-chrome", "google-chrome-stable"], mac ["Google Chrome.app"], win ["Google\\Chrome"], home []),
    app!("chromium", "Chromium", Browser, Route::Web, bins ["chromium", "chromium-browser"], mac ["Chromium.app"], win ["Chromium"], home []),
    app!("edge", "Microsoft Edge", Browser, Route::Web, bins ["microsoft-edge", "microsoft-edge-stable"], mac ["Microsoft Edge.app"], win ["Microsoft\\Edge"], home []),
    app!("brave", "Brave", Browser, Route::Web, bins ["brave", "brave-browser"], mac ["Brave Browser.app"], win ["BraveSoftware"], home []),
    app!("arc", "Arc", Browser, Route::Web, bins [], mac ["Arc.app"], win ["Arc"], home []),
    app!("vivaldi", "Vivaldi", Browser, Route::Web, bins ["vivaldi", "vivaldi-stable"], mac ["Vivaldi.app"], win ["Vivaldi"], home []),
    app!("firefox", "Firefox", Browser, Route::Web, bins ["firefox"], mac ["Firefox.app"], win ["Mozilla Firefox"], home []),
    app!("safari", "Safari", Browser, Route::Web, bins [], mac ["Safari.app"], win [], home []),
];

/// The app called `id` (or its display name), ignoring case.
pub fn find(id: &str) -> Option<&'static App> {
    APPS.iter()
        .find(|a| a.id.eq_ignore_ascii_case(id) || a.name.eq_ignore_ascii_case(id))
}

/// Where to look for programs and files. Tests use a made-up machine.
pub struct Machine {
    pub home: PathBuf,
    /// Folders searched for programs.
    pub path: Vec<PathBuf>,
    /// Folders holding macOS bundles.
    pub bundles: Vec<PathBuf>,
    /// Folders holding installed Windows programs.
    pub programs: Vec<PathBuf>,
}

impl Machine {
    pub fn current() -> anyhow::Result<Machine> {
        let home = directories::BaseDirs::new()
            .map(|b| b.home_dir().to_path_buf())
            .ok_or_else(|| anyhow::anyhow!("cannot determine the home directory"))?;
        let mut path: Vec<PathBuf> = std::env::var_os("PATH")
            .map(|p| std::env::split_paths(&p).collect())
            .unwrap_or_default();
        // Installers put tools here without every shell knowing.
        for d in [
            ".local/bin",
            ".npm-global/bin",
            ".bun/bin",
            ".cargo/bin",
            ".deno/bin",
            ".volta/bin",
            "Library/pnpm",
            ".local/share/pnpm",
            "AppData/Roaming/npm",
        ] {
            path.push(home.join(d));
        }
        if cfg!(unix) {
            path.extend(["/opt/homebrew/bin", "/usr/local/bin"].map(PathBuf::from));
        }
        let mut bundles = Vec::new();
        if cfg!(target_os = "macos") {
            bundles.push(PathBuf::from("/Applications"));
            bundles.push(PathBuf::from("/System/Cryptexes/App/System/Applications"));
            bundles.push(home.join("Applications"));
        }
        let mut programs = Vec::new();
        if cfg!(windows) {
            for v in ["LOCALAPPDATA", "ProgramFiles", "ProgramFiles(x86)"] {
                if let Some(d) = std::env::var_os(v).map(PathBuf::from) {
                    programs.push(d.join("Programs"));
                    programs.push(d);
                }
            }
        }
        Ok(Machine {
            home,
            path,
            bundles,
            programs,
        })
    }

    /// Where `app` is installed, if it is.
    pub fn locate(&self, app: &App) -> Option<PathBuf> {
        let exists = |p: PathBuf| p.exists().then_some(p);
        app.bins
            .iter()
            .find_map(|b| self.program(b))
            .or_else(|| {
                let found = |dirs: &[PathBuf], names: &[&str]| {
                    dirs.iter()
                        .flat_map(|d| names.iter().map(|n| d.join(n)))
                        .find(|p| p.exists())
                };
                found(&self.bundles, app.mac).or_else(|| found(&self.programs, app.win))
            })
            .or_else(|| app.home.iter().find_map(|h| exists(self.home.join(h))))
    }

    /// The program `name` on the search path.
    pub fn program(&self, name: &str) -> Option<PathBuf> {
        let names: Vec<String> = if cfg!(windows) {
            ["exe", "cmd", "bat"]
                .iter()
                .map(|e| format!("{name}.{e}"))
                .collect()
        } else {
            vec![name.to_string()]
        };
        self.path
            .iter()
            .flat_map(|d| names.iter().map(move |n| d.join(n)))
            .find(|p| is_program(p))
    }
}

fn is_program(p: &Path) -> bool {
    let Ok(m) = std::fs::metadata(p) else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        m.is_file() && m.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    m.is_file()
}

/// The variables AI tools and SDKs read their API address from, pointing at
/// the proxy on `url`.
pub fn base_urls(url: &str) -> Vec<(&'static str, String)> {
    vec![
        ("ANTHROPIC_BASE_URL", url.to_string()),
        ("OPENAI_BASE_URL", format!("{url}/v1")),
        // Aider, LiteLLM, older SDKs
        ("OPENAI_API_BASE", format!("{url}/v1")),
        ("GROQ_BASE_URL", format!("{url}/groq")),
    ]
}

/// The variable of Google's SDKs. Not one of [`base_urls`]: Gemini CLI
/// refuses to start with it unless its settings name a sign-in method, and
/// ignores it when signed in with Google.
pub const GEMINI_BASE_URL: &str = "GOOGLE_GEMINI_BASE_URL";

/// The installed programs that need `parda run`.
pub fn wrapped(machine: &Machine) -> Vec<&'static str> {
    APPS.iter()
        .filter(|a| a.route == Route::Shell && machine.locate(a).is_some())
        .flat_map(|a| a.bins)
        .copied()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    fn machine(dir: &Path) -> Machine {
        Machine {
            home: dir.join("home"),
            path: vec![dir.join("bin")],
            bundles: vec![dir.join("Applications")],
            programs: vec![dir.join("Programs")],
        }
    }

    #[test]
    fn ids_are_unique_and_every_route_says_something() {
        let mut seen = std::collections::HashSet::new();
        for a in APPS {
            assert!(seen.insert(a.id), "{}", a.id);
            assert!(
                !(a.bins.is_empty() && a.mac.is_empty() && a.win.is_empty() && a.home.is_empty()),
                "{} cannot be found",
                a.id
            );
            if let Route::None(why) = a.route {
                assert!(why.len() > 10, "{}", a.id);
            }
        }
        assert_eq!(find("CODEX").unwrap().name, "Codex CLI");
        assert_eq!(find("claude code").unwrap().id, "claude");
        assert!(find("nope").is_none());
    }

    #[test]
    #[cfg(unix)]
    fn finds_programs_bundles_and_home_files() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let m = machine(d.path());
        for p in [
            "bin",
            "home/.lmstudio",
            "Applications/Claude.app",
            "Programs/Zed",
        ] {
            std::fs::create_dir_all(d.path().join(p)).unwrap();
        }
        let exe = d.path().join("bin/codex");
        std::fs::write(&exe, "#!/bin/sh\n").unwrap();
        assert!(m.locate(find("codex").unwrap()).is_none(), "not executable");
        std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(m.locate(find("codex").unwrap()), Some(exe));
        // A folder of that name is no program.
        std::fs::create_dir_all(d.path().join("bin/gemini")).unwrap();
        assert!(m.locate(find("gemini").unwrap()).is_none());
        for id in ["claude-app", "zed", "lmstudio"] {
            assert!(m.locate(find(id).unwrap()).is_some(), "{id}");
        }
        assert!(m.locate(find("firefox").unwrap()).is_none());
    }
}
