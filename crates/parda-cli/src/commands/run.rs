//! `parda run CMD …`: one program with everything it sends to an AI
//! filtered, whatever it is.
//!
//! The program is pointed at parda twice: base-URL variables for tools that
//! read them, and an HTTPS proxy with parda's certificate for the rest.
//! Nothing outside the program changes.

use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::Context;
use parda_core::Config;
use parda_daemon::{Paths, ca_store};
use parda_ipc::{Client, Request};

use super::{daemon_client, paths, start};
use crate::apps::{GEMINI_BASE_URL, Machine, base_urls};

/// Where the system keeps its root certificates, as one PEM file.
const SYSTEM_ROOTS: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
    "/etc/ssl/cert.pem",
];

fn daemon_config(c: &mut Client) -> anyhow::Result<Config> {
    let v = c.call(Request::ConfigGet)?;
    Ok(Config::from_toml_str(
        v["toml"].as_str().unwrap_or_default(),
    )?)
}

/// The address of the interception listener, started if need be. The
/// system's proxy setting is not touched.
fn listener(p: &Paths, c: &mut Client) -> anyhow::Result<String> {
    let mut config = daemon_config(c)?;
    if !ca_store::ca_exists(p) {
        ca_store::create_ca(p, config.vault.use_keyring, false)?;
    }
    if !config.intercept.enabled {
        config.intercept.enabled = true;
        c.call(Request::ConfigSet {
            toml: config.to_toml_string()?,
        })?;
    }
    for _ in 0..100 {
        let s = c.call(Request::Status)?;
        if let Some(a) = s["intercept"]["listening"].as_str() {
            return Ok(a.to_string());
        }
        std::thread::sleep(std::time::Duration::from_millis(30));
    }
    let s = c.call(Request::Status)?;
    anyhow::bail!(
        "{}",
        s["intercept"]["error"]
            .as_str()
            .unwrap_or("the interception listener did not start")
    )
}

/// One PEM file with the roots the program would trust anyway and parda's
/// own certificate. `None` when the system has no such file (Windows).
fn bundle(p: &Paths, env: impl Fn(&str) -> Option<String>) -> anyhow::Result<Option<PathBuf>> {
    let ours = std::fs::read_to_string(ca_store::ca_cert_path(p))?;
    let own = env("SSL_CERT_FILE").filter(|f| Path::new(f).is_file());
    let Some(roots) = own.or_else(|| {
        SYSTEM_ROOTS
            .iter()
            .find(|f| Path::new(f).is_file())
            .map(|f| f.to_string())
    }) else {
        return Ok(None);
    };
    let mut pem = std::fs::read_to_string(&roots).with_context(|| format!("reading {roots}"))?;
    if let Some(extra) = env("NODE_EXTRA_CA_CERTS")
        && let Ok(t) = std::fs::read_to_string(extra)
    {
        pem = format!("{pem}\n{t}");
    }
    if !pem.contains(ours.trim()) {
        pem = format!("{pem}\n{ours}");
    }
    let file = p.data_dir.join("ca-bundle.pem");
    parda_daemon::write_private(&file, &pem)?;
    Ok(Some(file))
}

/// The environment that sends a program's AI traffic through parda.
pub fn environment(
    p: &Paths,
    proxy: Option<&str>,
    listener: Option<&str>,
    env: impl Fn(&str) -> Option<String>,
) -> anyhow::Result<Vec<(String, String)>> {
    let mut v: Vec<(String, String)> = Vec::new();
    if let Some(a) = proxy {
        for (k, x) in base_urls(&format!("http://{a}")) {
            // An address the user chose stays: the HTTPS proxy covers it.
            // (Not one that names the service's usual address.)
            let own = env(k).filter(|o| {
                !(o.is_empty()
                    || o.contains("127.0.0.1")
                    || o.contains("://api.anthropic.com")
                    || o.contains("://api.openai.com"))
            });
            if listener.is_none() || own.is_none() {
                v.push((k.into(), x));
            }
        }
        if listener.is_none() {
            v.push((GEMINI_BASE_URL.into(), format!("http://{a}")));
        }
    }
    if let Some(a) = listener {
        let url = format!("http://{a}");
        for k in ["HTTPS_PROXY", "https_proxy"] {
            v.push((k.into(), url.clone()));
        }
        let mut skip: Vec<String> = env("NO_PROXY")
            .or_else(|| env("no_proxy"))
            .map(|s| s.split(',').map(|x| x.trim().to_string()).collect())
            .unwrap_or_default();
        // `NO_PROXY=*` would send everything around parda.
        skip.retain(|s| s != "*" && !s.is_empty());
        for h in ["localhost", "127.0.0.1", "::1"] {
            if !skip.iter().any(|s| s == h) {
                skip.push(h.into());
            }
        }
        for k in ["NO_PROXY", "no_proxy"] {
            v.push((k.into(), skip.join(",")));
        }
        // Node reads proxy variables only when told to.
        v.push(("NODE_USE_ENV_PROXY".into(), "1".into()));
        let ca = ca_store::ca_cert_path(p).display().to_string();
        match bundle(p, env)? {
            Some(b) => {
                let b = b.display().to_string();
                for k in [
                    "NODE_EXTRA_CA_CERTS",
                    "SSL_CERT_FILE",
                    "REQUESTS_CA_BUNDLE",
                    "CURL_CA_BUNDLE",
                    "CODEX_CA_CERTIFICATE",
                    "AWS_CA_BUNDLE",
                    "DENO_CERT",
                ] {
                    v.push((k.into(), b.clone()));
                }
            }
            None => v.push(("NODE_EXTRA_CA_CERTS".into(), ca)),
        }
    }
    v.push(("PARDA_RUN".into(), "1".into()));
    Ok(v)
}

/// Arguments a tool needs besides its environment.
fn extra_args(program: &str, proxy: Option<&str>, listener: Option<&str>) -> Vec<String> {
    let name = Path::new(program)
        .file_stem()
        .map(|s| s.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    match (name.as_str(), proxy, listener) {
        // Codex reads its base URL from its configuration only.
        ("codex", Some(a), _) => vec!["-c".into(), format!("openai_base_url=\"http://{a}/v1\"")],
        // Browsers take a PAC, so only AI sites go through parda.
        (
            "google-chrome"
            | "google-chrome-stable"
            | "chrome"
            | "chromium"
            | "chromium-browser"
            | "microsoft-edge"
            | "microsoft-edge-stable"
            | "msedge"
            | "brave"
            | "brave-browser"
            | "vivaldi"
            | "vivaldi-stable"
            | "code"
            | "zed",
            _,
            Some(a),
        ) if name != "zed" => vec![format!("--proxy-pac-url=http://{a}/parda.pac")],
        _ => Vec::new(),
    }
}

pub fn run(command: &[String]) -> anyhow::Result<()> {
    let p = paths()?;
    if start::ensure_running(&p)? {
        eprintln!("parda: started in the background");
    }
    let mut c = daemon_client(&p)?.context("parda is not running")?;
    let status = c.call(Request::Status)?;
    if status["protection"].as_bool() == Some(false) {
        eprintln!("parda: protection is OFF — text is sent as typed (`parda on` to resume)");
    }
    let proxy = status["proxy"].as_str().map(String::from);
    let listener = match listener(&p, &mut c) {
        Ok(a) => Some(a),
        Err(e) if proxy.is_some() => {
            eprintln!("parda: only tools that read a base-URL variable are filtered here ({e:#})");
            None
        }
        Err(e) => return Err(e).context("parda cannot filter this program; it was not started"),
    };
    let (program, args) = command.split_first().context("which program?")?;
    let found = Machine::current()?.program(program);
    let mut cmd = Command::new(found.as_deref().unwrap_or(Path::new(program)));
    cmd.args(extra_args(program, proxy.as_deref(), listener.as_deref()))
        .args(args)
        .envs(environment(
            &p,
            proxy.as_deref(),
            listener.as_deref(),
            |k| std::env::var(k).ok(),
        )?);
    // An address of parda's from an older setup: the HTTPS proxy covers it.
    if listener.is_some() && std::env::var(GEMINI_BASE_URL).is_ok_and(|v| v.contains("127.0.0.1")) {
        cmd.env_remove(GEMINI_BASE_URL);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // Becomes the program: its terminal, signals and exit code are its
        // own. Only returns when it could not start.
        let e = cmd.exec();
        anyhow::bail!("cannot start `{program}`: {e}")
    }
    #[cfg(not(unix))]
    {
        let s = cmd
            .status()
            .with_context(|| format!("cannot start `{program}`"))?;
        std::process::exit(s.code().unwrap_or(1));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn home() -> (tempfile::TempDir, Paths) {
        let d = tempfile::tempdir().unwrap();
        let p = Paths::under(d.path().join("parda"));
        p.ensure().unwrap();
        ca_store::create_ca(&p, false, false).unwrap();
        (d, p)
    }

    fn get<'a>(v: &'a [(String, String)], k: &str) -> Option<&'a str> {
        v.iter().find(|(x, _)| x == k).map(|(_, x)| x.as_str())
    }

    #[test]
    fn the_environment_covers_base_urls_proxy_and_certificates() {
        let (d, p) = home();
        let corp = d.path().join("corp.pem");
        std::fs::write(&corp, "CORP ROOTS\n").unwrap();
        let env = |k: &str| match k {
            "NO_PROXY" => Some("*,internal.example".to_string()),
            "SSL_CERT_FILE" => Some(corp.display().to_string()),
            "GROQ_BASE_URL" => Some("https://my.gateway".to_string()),
            "OPENAI_BASE_URL" => Some("https://api.openai.com/v1".to_string()),
            _ => None,
        };
        let v = environment(&p, Some("127.0.0.1:8787"), Some("127.0.0.1:8788"), env).unwrap();
        assert_eq!(get(&v, "ANTHROPIC_BASE_URL"), Some("http://127.0.0.1:8787"));
        assert_eq!(get(&v, "OPENAI_BASE_URL"), Some("http://127.0.0.1:8787/v1"));
        assert_eq!(get(&v, "GROQ_BASE_URL"), None, "the user's own stays");
        assert_eq!(get(&v, "HTTPS_PROXY"), Some("http://127.0.0.1:8788"));
        assert_eq!(
            get(&v, "NO_PROXY"),
            Some("internal.example,localhost,127.0.0.1,::1")
        );
        let pem = std::fs::read_to_string(get(&v, "SSL_CERT_FILE").unwrap()).unwrap();
        assert!(pem.starts_with("CORP ROOTS"));
        assert_eq!(pem.matches("BEGIN CERTIFICATE").count(), 1);
        // Running inside `parda run` does not add the certificate again.
        let again = get(&v, "SSL_CERT_FILE").unwrap().to_string();
        let env2 = |k: &str| (k == "SSL_CERT_FILE").then(|| again.clone());
        let v = environment(&p, None, Some("127.0.0.1:8788"), env2).unwrap();
        let pem = std::fs::read_to_string(get(&v, "SSL_CERT_FILE").unwrap()).unwrap();
        assert_eq!(pem.matches("BEGIN CERTIFICATE").count(), 1);
        assert_eq!(get(&v, "OPENAI_BASE_URL"), None);
        // Without the listener only base URLs are left, even over the user's.
        let v = environment(&p, Some("127.0.0.1:8787"), None, env).unwrap();
        assert_eq!(get(&v, "GROQ_BASE_URL"), Some("http://127.0.0.1:8787/groq"));
        assert_eq!(get(&v, "HTTPS_PROXY"), None);
        assert_eq!(get(&v, GEMINI_BASE_URL), Some("http://127.0.0.1:8787"));
    }

    #[test]
    fn some_programs_need_arguments() {
        let (a, b) = (Some("127.0.0.1:1"), Some("127.0.0.1:2"));
        assert_eq!(
            extra_args("/usr/bin/codex", a, b),
            ["-c", "openai_base_url=\"http://127.0.0.1:1/v1\""]
        );
        assert_eq!(
            extra_args("chromium", a, b),
            ["--proxy-pac-url=http://127.0.0.1:2/parda.pac"]
        );
        assert!(extra_args("claude", a, b).is_empty());
        assert!(extra_args("chromium", a, None).is_empty());
    }
}
