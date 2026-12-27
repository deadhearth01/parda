//! `parda apps`, `parda protect`, `parda unprotect`: find the AI tools on
//! this computer and send what they send through parda.

use std::io::IsTerminal;

use dialoguer::Confirm;
use parda_core::Config;
use parda_daemon::sysproxy::{self, Platform, SystemRunner};
use parda_daemon::{Paths, ca_store, cert_trust, load_config, service, write_private};
use parda_ipc::Request;
use serde_json::json;

use super::{ca, daemon_client, env, intercept, paths, start};
use crate::apps::{APPS, App, Kind, Machine, Route, base_urls, find, wrapped};
use crate::wire::{self, ShellSetup, Wired};

/// Is `app` protected right now?
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Yes,
    No,
    /// Nothing can or needs to be done.
    Na,
}

struct View {
    machine: Machine,
    proxy: String,
    web: bool,
    shell: bool,
}

impl View {
    fn new(p: &Paths) -> anyhow::Result<View> {
        let machine = Machine::current()?;
        let config = load_config(p)?;
        let web = config.intercept.enabled
            && intercept::pac_url(&config.intercept.listen).is_ok_and(|pac| {
                sysproxy::inspect(&mut SystemRunner, Platform::current(), &pac)
                    .is_ok_and(|v| v.iter().any(|c| c.parda))
            });
        let shell = wire::shell_files(&machine.home)
            .iter()
            .any(|(f, _)| wire::has_block(f));
        Ok(View {
            proxy: env::proxy_url()?,
            machine,
            web,
            shell,
        })
    }

    fn state(&self, app: &App) -> State {
        let on = match app.route {
            Route::ClaudeSettings => {
                self.shell
                    || wire::claude_base(&wire::claude_file(&self.machine.home)).as_deref()
                        == Some(&self.proxy)
            }
            Route::CodexConfig => {
                wire::codex_base(&wire::codex_file(&self.machine.home))
                    == Some(format!("{}/v1", self.proxy))
            }
            Route::Shell => wire::shell_files(&self.machine.home)
                .iter()
                .any(|(f, _)| app.bins.iter().any(|b| wire::wraps(f, b))),
            Route::Web => self.web,
            Route::None(_) => return State::Na,
        };
        if on { State::Yes } else { State::No }
    }
}

pub fn list(all: bool, as_json: bool) -> anyhow::Result<()> {
    let p = paths()?;
    let v = View::new(&p)?;
    let running = daemon_client(&p)?.is_some();
    let found: Vec<(&App, Option<std::path::PathBuf>)> = APPS
        .iter()
        .map(|a| (a, v.machine.locate(a)))
        .filter(|(_, at)| all || at.is_some())
        .collect();
    if as_json {
        let out: Vec<_> = found
            .iter()
            .map(|(a, at)| {
                json!({
                    "id": a.id, "name": a.name, "kind": a.kind.label(),
                    "installed": at.is_some(), "path": at,
                    "protected": match v.state(a) { State::Yes => json!(running), State::No => json!(false), State::Na => json!(null) },
                    "note": match a.route { Route::None(why) => json!(why), _ => json!(null) },
                })
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(());
    }
    if found.is_empty() {
        println!("No AI tools or browsers found. `parda run COMMAND` protects any program.");
        return Ok(());
    }
    let mut open = 0;
    for kind in [Kind::Cli, Kind::Editor, Kind::App, Kind::Browser] {
        let rows: Vec<_> = found.iter().filter(|(a, _)| a.kind == kind).collect();
        if rows.is_empty() {
            continue;
        }
        println!("{}", kind.label());
        for (a, at) in rows {
            let missing = if at.is_none() { " (not installed)" } else { "" };
            let line = match (v.state(a), a.route) {
                (State::Yes, _) => "✓ protected".to_string(),
                (State::No, _) => {
                    open += usize::from(at.is_some());
                    "✗ not protected".to_string()
                }
                (State::Na, Route::None(why)) => format!("– {why}"),
                (State::Na, _) => "–".into(),
            };
            println!("  {:<36} {line}{missing}", a.name);
        }
    }
    println!();
    if !running {
        println!("parda is not running, so protected tools cannot reach their AI: `parda start`");
    }
    if open > 0 {
        println!("Protect them all with `parda protect`, or one program with `parda run COMMAND`.");
    }
    Ok(())
}

fn say(done: &str, detail: impl std::fmt::Display) {
    println!("  ✓ {done:<22} {detail}");
}

fn note(what: &str, detail: impl std::fmt::Display) {
    println!("  ! {what:<22} {detail}");
}

fn ask(question: &str, yes: bool) -> anyhow::Result<bool> {
    if yes || !std::io::stdin().is_terminal() {
        return Ok(yes);
    }
    Ok(Confirm::new()
        .with_prompt(question)
        .default(true)
        .interact()?)
}

/// Read-modify-write of the configuration, through the daemon if it runs.
fn change_config(p: &Paths, f: impl FnOnce(&mut Config)) -> anyhow::Result<()> {
    match daemon_client(p)? {
        Some(mut c) => {
            let v = c.call(Request::ConfigGet)?;
            let mut config = Config::from_toml_str(v["toml"].as_str().unwrap_or_default())?;
            f(&mut config);
            c.call(Request::ConfigSet {
                toml: config.to_toml_string()?,
            })?;
        }
        None => {
            let mut config = load_config(p)?;
            f(&mut config);
            write_private(&p.config_file(), &config.to_toml_string()?)?;
        }
    }
    Ok(())
}

pub struct Options {
    /// App ids; empty means everything found.
    pub apps: Vec<String>,
    pub yes: bool,
    /// Leave browsers and desktop apps out.
    pub no_web: bool,
    pub no_service: bool,
}

pub fn protect(o: &Options) -> anyhow::Result<()> {
    let p = paths()?;
    p.ensure()?;
    let wanted: Vec<&App> = o
        .apps
        .iter()
        .map(|id| {
            find(id).ok_or_else(|| {
                anyhow::anyhow!("no tool is called `{id}`; `parda apps --all` lists them")
            })
        })
        .collect::<anyhow::Result<_>>()?;
    for a in &wanted {
        if let Route::None(why) = a.route {
            anyhow::bail!("{} cannot be protected this way: {why}", a.name);
        }
    }
    let route = |r: Route| wanted.is_empty() || wanted.iter().any(|a| a.route == r);

    println!("Turning protection on");
    if !p.config_file().exists() {
        write_private(&p.config_file(), &Config::default().to_toml_string()?)?;
    }
    change_config(&p, |c| c.protection.enabled = true)?;
    if !o.no_service && service::installed()?.is_none() && ask("Start parda at login?", o.yes)? {
        match std::env::current_exe()
            .map_err(anyhow::Error::from)
            .and_then(|exe| service::install(&exe, &p))
        {
            Ok(_) => say("start at login", "on"),
            Err(e) => note("start at login", format!("not set up: {e:#}")),
        }
    }
    start::ensure_running(&p)?;
    say("background service", "running");

    let machine = Machine::current()?;
    let proxy = env::proxy_url()?;
    let installed = |id: &str| {
        find(id).is_some_and(|a| wanted.iter().any(|w| w.id == a.id) || machine.locate(a).is_some())
    };
    if route(Route::ClaudeSettings) && installed("claude") {
        let f = wire::claude_file(&machine.home);
        // A gateway the user had set stays the destination.
        let before = wire::claude_base(&f).filter(|b| *b != proxy);
        match wire::claude(&p, &f, &proxy) {
            Ok(_) => {
                if let Some(gateway) = before {
                    change_config(&p, |c| {
                        c.proxy.anthropic_upstream = gateway.trim_end_matches('/').to_string();
                    })?;
                    say("Claude Code", format!("{} (via {gateway})", f.display()));
                } else {
                    say("Claude Code", f.display());
                }
            }
            Err(e) => note("Claude Code", format!("{e:#}")),
        }
    }
    if route(Route::CodexConfig) && installed("codex") {
        let f = wire::codex_file(&machine.home);
        match wire::codex(&p, &f, &proxy) {
            Ok(_) => say("Codex CLI", f.display()),
            Err(e) => note("Codex CLI", format!("{e:#}")),
        }
    }
    if route(Route::Shell) {
        let vars = base_urls(&proxy);
        if cfg!(windows) {
            for (k, v) in &vars {
                set_user_variable(k, v)?;
            }
            say(
                "terminals",
                "user environment variables (open a new terminal)",
            );
            for w in wrapped(&machine) {
                note(w, format!("start it as `parda run {w}`"));
            }
        } else {
            let setup = ShellSetup {
                vars,
                wrap: wrapped(&machine),
                parda: match machine.program("parda") {
                    Some(_) => "parda".into(),
                    None => std::env::current_exe()?.display().to_string(),
                },
            };
            for (f, dialect) in wire::shell_files(&machine.home) {
                match wire::shell(&p, &f, dialect, &setup) {
                    Ok(Wired::Done) => say(
                        "terminals",
                        format!("{} (open a new terminal)", f.display()),
                    ),
                    Ok(Wired::Already) => say("terminals", f.display()),
                    Err(e) => note("terminals", format!("{e:#}")),
                }
            }
        }
    }
    if route(Route::Web) && !o.no_web {
        web(&p, o.yes)?;
    }
    println!("\nDone. `parda apps` shows what is protected, `parda` opens the dashboard,");
    println!("and `parda unprotect` puts everything back.");
    Ok(())
}

/// Browsers and desktop apps: certificate and system proxy setting.
fn web(p: &Paths, yes: bool) -> anyhow::Result<()> {
    if !ask(
        "Filter AI websites and apps too? Your system will ask you to trust parda's certificate",
        yes,
    )? {
        note("websites and apps", "left out (`parda protect` asks again)");
        return Ok(());
    }
    let mut runner = SystemRunner;
    let platform = Platform::current();
    let res = (|| {
        if !ca_store::ca_exists(p) {
            let keyring = load_config(p)?.vault.use_keyring;
            ca_store::create_ca(p, keyring, false)?;
        }
        if !cert_trust::is_trusted(&mut runner, platform, &ca_store::ca_cert_path(p)) {
            ca::install()?;
        }
        intercept::with_system(intercept::on)
    })();
    match res {
        Ok(()) => say("websites and apps", "on (restart your browser once)"),
        Err(e) => {
            note("websites and apps", format!("not set up: {e:#}"));
            println!(
                "    Meanwhile: `parda run google-chrome`, or copy and press the paste-safe hotkey."
            );
        }
    }
    Ok(())
}

/// Windows keeps per-user variables in the registry; `setx` writes one and
/// tells running programs.
fn set_user_variable(key: &str, value: &str) -> anyhow::Result<()> {
    use parda_daemon::sysproxy::Runner;
    SystemRunner.run("setx", &[key, value])?;
    Ok(())
}

pub fn unprotect(ids: &[String]) -> anyhow::Result<()> {
    let p = paths()?;
    let proxy = env::proxy_url()?;
    let mut apps: Vec<&'static str> = Vec::new();
    let mut web = ids.is_empty();
    for id in ids {
        let a = find(id).ok_or_else(|| anyhow::anyhow!("no tool is called `{id}`"))?;
        match a.route {
            Route::ClaudeSettings => apps.push("claude"),
            Route::CodexConfig => apps.push("codex"),
            Route::Shell => apps.push("shell"),
            Route::Web => web = true,
            Route::None(_) => anyhow::bail!("{} is not protected by a setting", a.name),
        }
    }
    let mut failed = false;
    if ids.is_empty() || !apps.is_empty() {
        for (c, res) in wire::undo(&p, &apps, &proxy)? {
            match res {
                Ok(true) => {
                    say(&c.app, format!("{} is as before", c.file.display()));
                    if let (Some(old), "claude") = (&c.previous, c.app.as_str()) {
                        let old = old.trim_end_matches('/').to_string();
                        change_config(&p, |cfg| {
                            if cfg.proxy.anthropic_upstream == old {
                                cfg.proxy.anthropic_upstream =
                                    Config::default().proxy.anthropic_upstream;
                            }
                        })?;
                    }
                }
                Ok(false) => say(
                    &c.app,
                    format!("{} was changed since; left alone", c.file.display()),
                ),
                Err(e) => {
                    failed = true;
                    note(&c.app, format!("{e:#}"));
                }
            }
        }
        if cfg!(windows) && (ids.is_empty() || apps.contains(&"shell")) {
            use parda_daemon::sysproxy::Runner;
            for (k, _) in base_urls(&proxy) {
                let _ = SystemRunner.run("reg", &["delete", r"HKCU\Environment", "/v", k, "/f"]);
            }
        }
    }
    if web && (load_config(&p)?.intercept.enabled || sysproxy::load_state(&p)?.is_some()) {
        match intercept::with_system(|cx| intercept::off_with(cx, false)) {
            Ok(()) => say("websites and apps", "system proxy setting is as before"),
            Err(e) => {
                failed = true;
                note("websites and apps", format!("{e:#}"));
            }
        }
    }
    if failed {
        anyhow::bail!("not everything could be put back; fix the above and run it again");
    }
    println!("Open a new terminal (and restart your browser) for this to take effect.");
    Ok(())
}
