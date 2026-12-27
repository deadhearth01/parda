//! The everyday commands, run as a user would, each in a home folder of its
//! own: nothing outside it is read or changed.
#![cfg(unix)]

use std::path::Path;

use assert_cmd::Command;
use predicates::prelude::*;
use predicates::str::contains;

struct Home(tempfile::TempDir);

impl Home {
    /// `port`: a fixed one per test, so tools can be pointed at it.
    fn new(port: u16) -> Home {
        let d = tempfile::tempdir().unwrap();
        for p in ["home/.codex", "parda", "bin"] {
            std::fs::create_dir_all(d.path().join(p)).unwrap();
        }
        let h = Home(d);
        std::fs::write(
            h.path("parda/config.toml"),
            format!(
                "[proxy]\nlisten = \"127.0.0.1:{port}\"\n[intercept]\nlisten = \"127.0.0.1:0\"\n\
                 [vault]\nuse_keyring = false\n[clipboard]\nenabled = false\n"
            ),
        )
        .unwrap();
        h
    }

    fn path(&self, p: &str) -> std::path::PathBuf {
        self.0.path().join(p)
    }

    /// A program on this home's search path.
    fn install(&self, name: &str, script: &str) {
        use std::os::unix::fs::PermissionsExt;
        let f = self.path("bin").join(name);
        std::fs::write(&f, format!("#!/bin/sh\n{script}\n")).unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn parda(&self, args: &[&str]) -> Command {
        let mut c = Command::cargo_bin("parda").unwrap();
        c.args(args)
            .env("HOME", self.path("home"))
            .env("PARDA_HOME", self.path("parda"))
            .env(
                "PATH",
                format!("{}:/usr/bin:/bin", self.path("bin").display()),
            )
            .env("SHELL", "/bin/bash")
            .env_remove("CLAUDE_CONFIG_DIR")
            .env_remove("CODEX_HOME")
            .env_remove("XDG_CONFIG_HOME")
            .timeout(std::time::Duration::from_secs(60));
        c
    }

    fn read(&self, p: &str) -> String {
        std::fs::read_to_string(self.path(p)).unwrap_or_default()
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = self.parda(&["stop"]).ok();
    }
}

fn files(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    v.sort();
    v
}

#[test]
fn protect_and_unprotect_leave_no_trace() {
    let h = Home::new(28711);
    h.install("claude", "true");
    h.install("codex", "true");
    h.install("gemini", "echo real gemini");
    let codex = "model = \"gpt-5\"\n\n[tui]\ntheme = \"x\"\n";
    std::fs::write(h.path("home/.codex/config.toml"), codex).unwrap();
    std::fs::write(h.path("home/.bashrc"), "alias ll='ls -l'\n").unwrap();

    h.parda(&["apps"])
        .assert()
        .success()
        .stdout(contains("Claude Code").and(contains("✗ not protected")))
        .stdout(contains("Ollama").not());
    h.parda(&["protect", "--yes", "--no-web", "--no-service"])
        .assert()
        .success()
        .stdout(contains("background service"));

    assert!(
        h.read("home/.claude/settings.json")
            .contains("127.0.0.1:28711")
    );
    assert!(h.read("home/.codex/config.toml").starts_with("model"));
    assert!(h.read("home/.codex/config.toml").contains("28711/v1"));
    assert!(h.read("home/.bashrc").contains("function gemini "));
    // Gemini CLI does not start with this one.
    assert!(!h.read("home/.bashrc").contains("GOOGLE_GEMINI_BASE_URL"));
    let out = h.parda(&["apps", "--json"]).assert().success();
    let v: serde_json::Value = serde_json::from_slice(&out.get_output().stdout).unwrap();
    for id in ["claude", "codex", "gemini"] {
        let a = v.as_array().unwrap().iter().find(|a| a["id"] == id);
        assert_eq!(a.unwrap()["protected"], true, "{id}");
    }

    // Twice changes nothing more.
    let before = h.read("home/.bashrc");
    h.parda(&["protect", "--yes", "--no-web", "--no-service"])
        .assert()
        .success();
    assert_eq!(h.read("home/.bashrc"), before);

    h.parda(&["unprotect"]).assert().success();
    assert_eq!(h.read("home/.codex/config.toml"), codex);
    assert_eq!(h.read("home/.bashrc"), "alias ll='ls -l'\n");
    assert!(!h.path("home/.claude/settings.json").exists());
    assert_eq!(
        files(&h.path("home/.codex")).len(),
        2,
        "the file and its backup"
    );
}

#[test]
fn protect_one_tool_and_say_no_to_impossible_ones() {
    let h = Home::new(28712);
    h.install("codex", "true");
    h.parda(&["protect", "codex", "--yes", "--no-service"])
        .assert()
        .success();
    assert!(h.read("home/.codex/config.toml").contains("28712"));
    assert!(!h.path("home/.claude").exists() && h.read("home/.bashrc").is_empty());
    for (id, why) in [("cursor", "private"), ("nonsense", "parda apps --all")] {
        h.parda(&["protect", id, "--yes"])
            .assert()
            .failure()
            .stderr(contains(why));
    }
}

#[test]
fn run_gives_a_program_its_environment_and_exit_code() {
    let h = Home::new(28713);
    h.install(
        "tool",
        "echo \"$1|$ANTHROPIC_BASE_URL|$HTTPS_PROXY|$NODE_USE_ENV_PROXY\"\n\
         grep -c 'BEGIN CERTIFICATE' \"$SSL_CERT_FILE\"\nexit 7",
    );
    h.parda(&["run", "tool", "--flag"])
        .assert()
        .code(7)
        .stdout(contains("--flag|http://127.0.0.1:28713|http://127.0.0.1:"))
        .stdout(predicate::str::is_match(r"\|1\n[1-9][0-9]*\n").unwrap());
    h.parda(&["run", "no-such-program"])
        .assert()
        .failure()
        .stderr(contains("no-such-program"));
    // Many at once share the certificate file.
    std::thread::scope(|s| {
        let all: Vec<_> = (0..6)
            .map(|_| s.spawn(|| h.parda(&["run", "tool", "x"]).assert().code(7)))
            .collect();
        all.into_iter().for_each(|t| {
            t.join().unwrap();
        });
    });
}

#[test]
fn check_shows_what_would_be_hidden() {
    let h = Home::new(28714);
    h.parda(&["check", "Ask Priya Sharma, 98765 43210"])
        .assert()
        .success()
        .stdout(contains("Priya Sharma  →  [NAME_1]"))
        .stdout(contains("Ask [NAME_1], [PHONE_1]"));
    h.parda(&["check", "what is the capital of France?"])
        .assert()
        .success()
        .stdout(contains("Nothing personal found"));
    h.parda(&["add", "Orchid Seven"]).assert().success();
    h.parda(&["check", "tell Orchid Seven"])
        .assert()
        .success()
        .stdout(contains("Orchid Seven  →"));
    h.parda(&["allow", "Priya Sharma"]).assert().success();
    h.parda(&["check", "ask Priya Sharma"])
        .assert()
        .success()
        .stdout(contains("Nothing personal found"));
}

#[test]
fn settings_by_name_with_and_without_the_daemon() {
    let h = Home::new(28715);
    let get = |k: &str, v: &str| {
        h.parda(&["config", "get", k])
            .assert()
            .success()
            .stdout(format!("{v}\n"));
    };
    h.parda(&["config", "set", "detect.dates", "on"])
        .assert()
        .success();
    get("detect.dates", "true");
    h.parda(&["start"]).assert().success();
    get("detect.dates", "true");
    h.parda(&[
        "config",
        "set",
        "proxy.upstreams.work",
        "https://llm.example",
    ])
    .assert()
    .success()
    .stdout(contains("restart").not());
    h.parda(&["config", "set", "detect.execution_provider", "cpu"])
        .assert()
        .success()
        .stdout(contains("parda restart"));
    h.parda(&["config", "unset", "detect.dates"])
        .assert()
        .success();
    get("detect.dates", "false");
    h.parda(&["config", "list"])
        .assert()
        .success()
        .stdout(contains("* proxy.upstreams.work"))
        .stdout(contains("  detect.dates"));
    for (k, v, why) in [
        ("detect.mode", "loose", "detect.mode"),
        ("nope", "1", "there is no setting"),
        ("network.proxy", "http://127.0.0.1:28715", "parda itself"),
    ] {
        h.parda(&["config", "set", k, v])
            .assert()
            .failure()
            .stderr(contains(why));
    }
    h.parda(&["restart"]).assert().success();
    h.parda(&["status"])
        .assert()
        .success()
        .stdout(contains("running"));
    h.parda(&["logs", "-n", "5"])
        .assert()
        .success()
        .stdout(contains("INFO"));
}

#[test]
fn a_taken_port_is_reported_not_waited_for() {
    let h = Home::new(28716);
    let _other = std::net::TcpListener::bind("127.0.0.1:28716").unwrap();
    h.parda(&["start"])
        .assert()
        .failure()
        .stderr(contains("parda daemon"));
}

#[test]
fn completions_and_service_addresses() {
    let h = Home::new(28717);
    for sh in ["bash", "zsh", "fish"] {
        h.parda(&["completions", sh])
            .assert()
            .success()
            .stdout(contains("protect"));
    }
    h.parda(&["env", "openrouter"])
        .assert()
        .success()
        .stdout(contains("http://127.0.0.1:28717/openrouter"));
    h.parda(&["env", "list"])
        .assert()
        .success()
        .stdout(contains("groq"));
    h.parda(&["env", "nonsense"]).assert().failure();
}
