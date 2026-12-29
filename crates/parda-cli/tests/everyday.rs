//! The everyday commands, run as a user would, each in a home folder of its
//! own: nothing outside it is read or changed.
#![cfg(unix)]

use std::path::Path;

use assert_cmd::Command;
use predicates::prelude::*;
use predicates::str::contains;

struct Home(tempfile::TempDir);

/// Copy a program. Not in this process: a test starting something in the
/// meantime would inherit the open file, and Linux then refuses to run it.
fn copy_program(from: &Path, to: &Path) {
    let ok = std::process::Command::new("cp").arg(from).arg(to).status();
    assert!(ok.unwrap().success());
}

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
        let src = self.path(&format!("{name}.sh"));
        std::fs::write(&src, format!("#!/bin/sh\n{script}\n")).unwrap();
        std::fs::set_permissions(&src, std::fs::Permissions::from_mode(0o755)).unwrap();
        copy_program(&src, &self.path("bin").join(name));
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

/// GitHub, played on this computer: each answer goes to the first address
/// that ends like its name; anything else is a 404.
fn github(answers: Vec<(&'static str, String)>) -> String {
    use std::io::{BufRead, BufReader, Write};
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    std::thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.unwrap();
            let mut head = BufReader::new(s.try_clone().unwrap()).lines();
            let first = head.next().unwrap().unwrap();
            while head.next().is_some_and(|l| l.is_ok_and(|l| !l.is_empty())) {}
            let path = first.split(' ').nth(1).unwrap_or_default().to_string();
            let hit = answers.iter().find(|(end, _)| path.ends_with(end));
            let (code, body) = hit.map_or(("404 Not Found", "{}"), |(_, b)| ("200 OK", b));
            let _ = write!(
                s,
                "HTTP/1.1 {code}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    base
}

impl Home {
    /// parda where an installer would have put it.
    fn copy(&self) -> std::path::PathBuf {
        let to = self.path("bin/parda");
        copy_program(&assert_cmd::cargo::cargo_bin("parda"), &to);
        to
    }

    /// That copy, run like [`Home::parda`].
    fn installed(&self, args: &[&str]) -> Command {
        let like = self.parda(args);
        let mut c = Command::new(self.path("bin/parda"));
        c.args(args).timeout(std::time::Duration::from_secs(60));
        for (k, v) in like.get_envs() {
            match v {
                Some(v) => c.env(k, v),
                None => c.env_remove(k),
            };
        }
        c
    }
}

const NEW: &str =
    "case \"$1\" in --version) echo 'parda 9.9.9' ;; *) echo \"$@\" >> \"$HOME/new.log\" ;; esac";
const COMPARED: &str = r#"{"commits": [
    {"sha": "2222222222222222222222222222222222222222", "commit": {"message": "feat: finds more\n\nbody"}},
    {"sha": "3333333333333333333333333333333333333333", "commit": {"message": "Merge something"}}],
  "files": [{"filename": "crates/parda-detect/src/lib.rs"}]}"#;

/// A `cargo` that "builds" the program `new`.
fn fake_cargo(h: &Home, new: &str) {
    h.install("new-parda", new);
    h.install(
        "cargo",
        "[ \"$1\" = install ] || exit 0\necho \"$@\" > \"$HOME/cargo.log\"\n\
         while [ $# -gt 1 ]; do [ \"$1\" = --root ] && root=\"$2\"; shift; done\n\
         mkdir -p \"$root/bin\" && cp \"$(dirname \"$0\")/new-parda\" \"$root/bin/parda\"",
    );
}

#[test]
fn update_builds_beside_swaps_in_and_restarts() {
    let h = Home::new(18_961);
    let exe = h.copy();
    fake_cargo(&h, NEW);
    let web = github(vec![("/compare/1111...main", COMPARED.into())]);
    let update = |args: &[&str]| {
        let mut c = h.installed(args);
        c.env("PARDA_TEST_GITHUB", &web)
            .env("PARDA_TEST_COMMIT", "1111");
        c
    };
    let size = std::fs::metadata(&exe).unwrap().len();
    update(&["update", "--check"])
        .assert()
        .success()
        .stdout(contains("a newer parda (3333333)"))
        .stdout(contains("feat: finds more"))
        .stdout(contains("Merge something").not());
    assert_eq!(std::fs::metadata(&exe).unwrap().len(), size);
    assert_eq!(h.read("home/cargo.log"), "");

    h.installed(&["start"]).assert().success();
    update(&["update"])
        .assert()
        .success()
        .stdout(contains("parda 9.9.9 is installed"));
    assert!(
        h.read("home/cargo.log")
            .contains("--rev 3333333333333333333333333333333333333333 parda --locked")
    );
    assert_eq!(h.read("bin/parda"), h.read("bin/new-parda"));
    // The new program is told to take over from the running one.
    assert_eq!(h.read("home/new.log"), "restart\n");
    assert!(!h.path("parda/data/update").exists());
}

#[test]
fn update_builds_again_with_less_memory() {
    let h = Home::new(18_967);
    h.copy();
    fake_cargo(&h, NEW);
    // Like a computer that runs out of memory unless one piece is built at a time.
    let good = h.read("cargo.sh");
    h.install(
        "cargo",
        &format!("case \"$*\" in install*'-j 1'*|--version) ;; *) exit 101 ;; esac\n{good}"),
    );
    h.installed(&["update"])
        .env(
            "PARDA_TEST_GITHUB",
            github(vec![("...main", COMPARED.into())]),
        )
        .env("PARDA_TEST_COMMIT", "1111")
        .assert()
        .success()
        .stdout(contains("needs less memory"))
        .stdout(contains("parda 9.9.9 is installed"));
}

#[test]
fn update_changes_nothing_when_there_is_nothing_new_or_it_fails() {
    let h = Home::new(18_962);
    let exe = h.copy();
    let size = std::fs::metadata(&exe).unwrap().len();
    let same = |h: &Home| {
        assert_eq!(std::fs::metadata(h.path("bin/parda")).unwrap().len(), size);
        assert!(!h.path("parda/data/update").exists());
    };
    let run = |web: &str| {
        let mut c = h.installed(&["update"]);
        c.env("PARDA_TEST_GITHUB", web)
            .env("PARDA_TEST_COMMIT", "1111");
        c.assert()
    };
    // Only documentation changed.
    let docs = COMPARED.replace("crates/parda-detect/src/lib.rs", "README.md");
    run(&github(vec![("...main", docs)]))
        .success()
        .stdout(contains("is the newest version"));
    same(&h);
    // The new program does not start.
    fake_cargo(&h, "exit 1");
    let web = github(vec![("...main", COMPARED.into())]);
    run(&web).failure().stderr(contains("does not start"));
    same(&h);
    // The build fails.
    h.install("cargo", "[ \"$1\" = --version ]");
    run(&web)
        .failure()
        .stderr(contains("the parda you have is unchanged"));
    same(&h);
    // No network.
    run("http://127.0.0.1:9")
        .failure()
        .stderr(contains("GitHub cannot be reached"));
    same(&h);
}

#[test]
fn update_takes_a_finished_release_when_there_is_one() {
    let h = Home::new(18_963);
    h.copy();
    h.install("new-parda", NEW);
    let script = format!(
        "cp '{}' \"$PARDA_UNMANAGED_INSTALL/parda\"",
        h.path("bin/new-parda").display()
    );
    let web = github(vec![
        ("/releases/latest", r#"{"tag_name": "v9.9.9"}"#.into()),
        ("/releases/download/v9.9.9/parda-installer.sh", script),
    ]);
    h.installed(&["update"])
        .env("PARDA_TEST_GITHUB", &web)
        .assert()
        .success()
        .stdout(contains("There is parda 9.9.9"))
        .stdout(contains("parda 9.9.9 is installed"));
    assert_eq!(h.read("bin/parda"), h.read("bin/new-parda"));
}

#[test]
fn uninstall_puts_tools_back_and_keeps_your_data() {
    let h = Home::new(18_964);
    let exe = h.copy();
    h.install("codex", "exit 0");
    let codex = "model = \"gpt-5\"\n";
    std::fs::write(h.path("home/.codex/config.toml"), codex).unwrap();
    h.installed(&["protect", "--yes", "--no-web", "--no-service"])
        .assert()
        .success();
    assert!(h.read("home/.codex/config.toml").contains("127.0.0.1"));
    h.installed(&["add", "Zubeida Falk"]).assert().success();

    // Never without being asked.
    h.installed(&["uninstall"])
        .assert()
        .failure()
        .stderr(contains("--yes"));
    assert!(exe.exists());

    h.installed(&["uninstall", "--yes"])
        .assert()
        .success()
        .stdout(contains("To install parda again"));
    assert!(!exe.exists());
    assert_eq!(h.read("home/.codex/config.toml"), codex);
    assert!(h.read("parda/rules.toml").contains("Zubeida Falk"));
    h.parda(&["status"])
        .assert()
        .stdout(contains("not running"));
}

#[cfg(target_os = "linux")]
#[test]
fn uninstall_data_deletes_what_parda_stored() {
    let h = Home::new(18_965);
    h.copy();
    let conf = h.path("home/.config/parda");
    std::fs::create_dir_all(&conf).unwrap();
    std::fs::copy(h.path("parda/config.toml"), conf.join("config.toml")).unwrap();
    let run = |args: &[&str]| {
        let mut c = h.installed(args);
        for v in [
            "PARDA_HOME",
            "XDG_DATA_HOME",
            "XDG_RUNTIME_DIR",
            "XDG_STATE_HOME",
            "XDG_CACHE_HOME",
        ] {
            c.env_remove(v);
        }
        c
    };
    run(&["redact", "my aadhaar is 2345 6789 0124"])
        .assert()
        .success();
    let data = h.path("home/.local/share/parda");
    assert!(data.join("vault.db").exists());
    std::fs::write(h.path("home/mine.txt"), "x").unwrap();
    run(&["uninstall", "--data", "--yes"]).assert().success();
    assert!(!data.exists() && !conf.exists());
    assert!(h.path("home/mine.txt").exists());
}

#[test]
fn another_copy_of_parda_is_pointed_out() {
    let h = Home::new(18_966);
    h.install("parda", "exit 0");
    h.parda(&["doctor"])
        .assert()
        .stdout(contains("typing `parda` starts another copy"));
}
