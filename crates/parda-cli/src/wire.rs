//! Pointing tools at parda by editing their own settings, and putting
//! everything back.
//!
//! Before a file is changed for the first time a copy is kept beside it
//! (`settings.json.before-parda`), and `protect.json` in the data folder
//! records what stood there, so [`undo_all`] restores the old value and
//! leaves everything the user changed since alone.

use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use parda_daemon::{Paths, write_private};
use serde::{Deserialize, Serialize};
use serde_json::Value;

const STATE: &str = "protect.json";
const BEGIN: &str = "# >>> parda >>>";
const END: &str = "# <<< parda <<<";

/// One setting parda changed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Change {
    /// App id, or `shell`.
    pub app: String,
    pub file: PathBuf,
    /// What stood in place of parda's value.
    pub previous: Option<String>,
    /// The file did not exist.
    #[serde(default)]
    pub created: bool,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct State {
    changes: Vec<Change>,
}

fn state_file(p: &Paths) -> PathBuf {
    p.data_dir.join(STATE)
}

pub fn changes(p: &Paths) -> anyhow::Result<Vec<Change>> {
    match std::fs::read_to_string(state_file(p)) {
        Ok(s) => Ok(serde_json::from_str::<State>(&s)
            .with_context(|| format!("reading {}", state_file(p).display()))?
            .changes),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e).with_context(|| format!("reading {}", state_file(p).display())),
    }
}

fn save(p: &Paths, changes: &[Change]) -> anyhow::Result<()> {
    p.ensure()?;
    let s = State {
        changes: changes.to_vec(),
    };
    write_private(&state_file(p), &serde_json::to_string_pretty(&s)?)?;
    Ok(())
}

/// Remember `c` unless that file is already known (its first value counts).
fn remember(p: &Paths, c: Change) -> anyhow::Result<()> {
    let mut all = changes(p)?;
    if !all.iter().any(|x| x.app == c.app && x.file == c.file) {
        all.push(c);
        save(p, &all)?;
    }
    Ok(())
}

fn read(file: &Path) -> anyhow::Result<Option<String>> {
    match std::fs::read_to_string(file) {
        Ok(s) => Ok(Some(s)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("reading {}", file.display())),
    }
}

/// Replace `file` in one step, keeping its permissions and following a
/// symbolic link (dotfile managers link these files).
fn write(file: &Path, text: &str) -> anyhow::Result<()> {
    let target = std::fs::canonicalize(file).unwrap_or_else(|_| file.to_path_buf());
    let dir = target.parent().context("a settings file has a folder")?;
    std::fs::create_dir_all(dir)?;
    let tmp = dir.join(format!(
        ".{}.parda-{}",
        target.file_name().unwrap_or_default().to_string_lossy(),
        std::process::id()
    ));
    std::fs::write(&tmp, text).with_context(|| format!("writing {}", tmp.display()))?;
    if let Ok(m) = std::fs::metadata(&target) {
        let _ = std::fs::set_permissions(&tmp, m.permissions());
    }
    parda_daemon::patiently(|| std::fs::rename(&tmp, &target)).with_context(|| {
        let _ = std::fs::remove_file(&tmp);
        format!("replacing {}", target.display())
    })
}

/// Keep a copy of the file as it was before parda first touched it.
fn back_up(file: &Path, text: &str) {
    let mut name = file.as_os_str().to_owned();
    name.push(".before-parda");
    let copy = PathBuf::from(name);
    if !copy.exists() {
        let _ = std::fs::write(&copy, text);
    }
}

/// Does `url` point at this machine's proxy? (Any port: the listen address
/// may have changed since.)
fn ours(url: &str, proxy: &str) -> bool {
    url.trim_end_matches('/')
        .trim_end_matches("/v1")
        .trim_end_matches('/')
        == proxy
}

/// What [`claude`] and [`codex`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Wired {
    Done,
    /// It already points at parda.
    Already,
}

// --- Claude Code --------------------------------------------------------

pub fn claude_file(home: &Path) -> PathBuf {
    match std::env::var_os("CLAUDE_CONFIG_DIR").filter(|d| !d.is_empty()) {
        Some(d) => PathBuf::from(d).join("settings.json"),
        None => home.join(".claude/settings.json"),
    }
}

fn claude_json(file: &Path, text: &str) -> anyhow::Result<Value> {
    if text.trim().is_empty() {
        return Ok(serde_json::json!({}));
    }
    let v: Value = serde_json::from_str(text)
        .with_context(|| format!("{} is not valid JSON; fix it first", file.display()))?;
    if !v.is_object() {
        bail!("{} does not hold a JSON object", file.display());
    }
    Ok(v)
}

/// The base URL Claude Code uses now, if its settings name one.
pub fn claude_base(file: &Path) -> Option<String> {
    let v = claude_json(file, &read(file).ok()??).ok()?;
    Some(v["env"]["ANTHROPIC_BASE_URL"].as_str()?.to_string())
}

pub fn claude(p: &Paths, file: &Path, proxy: &str) -> anyhow::Result<Wired> {
    let text = read(file)?;
    let mut v = claude_json(file, text.as_deref().unwrap_or(""))?;
    let old = v["env"]["ANTHROPIC_BASE_URL"].as_str().map(String::from);
    if old.as_deref() == Some(proxy) {
        return Ok(Wired::Already);
    }
    if !v["env"].is_object() {
        v["env"] = serde_json::json!({});
    }
    v["env"]["ANTHROPIC_BASE_URL"] = proxy.into();
    if let Some(t) = &text {
        back_up(file, t);
    }
    remember(
        p,
        Change {
            app: "claude".into(),
            file: file.to_path_buf(),
            previous: old.filter(|o| !ours(o, proxy)),
            created: text.is_none(),
        },
    )?;
    write(file, &(serde_json::to_string_pretty(&v)? + "\n"))?;
    Ok(Wired::Done)
}

fn undo_claude(c: &Change, proxy: &str) -> anyhow::Result<bool> {
    let Some(text) = read(&c.file)? else {
        return Ok(false);
    };
    let mut v = claude_json(&c.file, &text)?;
    if v["env"]["ANTHROPIC_BASE_URL"].as_str() != Some(proxy) {
        return Ok(false);
    }
    match &c.previous {
        Some(old) => v["env"]["ANTHROPIC_BASE_URL"] = old.as_str().into(),
        None => {
            if let Some(env) = v["env"].as_object_mut() {
                env.shift_remove("ANTHROPIC_BASE_URL");
                if env.is_empty()
                    && let Some(o) = v.as_object_mut()
                {
                    o.shift_remove("env");
                }
            }
        }
    }
    if c.created && v.as_object().is_some_and(serde_json::Map::is_empty) {
        std::fs::remove_file(&c.file)?;
    } else {
        write(&c.file, &(serde_json::to_string_pretty(&v)? + "\n"))?;
    }
    Ok(true)
}

// --- Codex ---------------------------------------------------------------

const CODEX_KEY: &str = "openai_base_url";

pub fn codex_file(home: &Path) -> PathBuf {
    match std::env::var_os("CODEX_HOME").filter(|d| !d.is_empty()) {
        Some(d) => PathBuf::from(d).join("config.toml"),
        None => home.join(".codex/config.toml"),
    }
}

fn codex_doc(file: &Path, text: &str) -> anyhow::Result<toml_edit::DocumentMut> {
    text.parse()
        .with_context(|| format!("{} is not valid TOML; fix it first", file.display()))
}

pub fn codex_base(file: &Path) -> Option<String> {
    let d = codex_doc(file, &read(file).ok()??).ok()?;
    Some(d.get(CODEX_KEY)?.as_str()?.to_string())
}

pub fn codex(p: &Paths, file: &Path, proxy: &str) -> anyhow::Result<Wired> {
    let text = read(file)?;
    let mut d = codex_doc(file, text.as_deref().unwrap_or(""))?;
    let want = format!("{proxy}/v1");
    let old = d.get(CODEX_KEY).and_then(|i| i.as_str()).map(String::from);
    if old.as_deref() == Some(want.as_str()) {
        return Ok(Wired::Already);
    }
    d[CODEX_KEY] = toml_edit::value(&want);
    if let Some(t) = &text {
        back_up(file, t);
    }
    remember(
        p,
        Change {
            app: "codex".into(),
            file: file.to_path_buf(),
            previous: old.filter(|o| !ours(o, proxy)),
            created: text.is_none(),
        },
    )?;
    write(file, &d.to_string())?;
    Ok(Wired::Done)
}

fn undo_codex(c: &Change, proxy: &str) -> anyhow::Result<bool> {
    let Some(text) = read(&c.file)? else {
        return Ok(false);
    };
    let mut d = codex_doc(&c.file, &text)?;
    let now = d.get(CODEX_KEY).and_then(|i| i.as_str());
    if now != Some(format!("{proxy}/v1").as_str()) {
        return Ok(false);
    }
    match &c.previous {
        Some(old) => d[CODEX_KEY] = toml_edit::value(old),
        None => {
            d.remove(CODEX_KEY);
        }
    }
    let out = d.to_string();
    if c.created && out.trim().is_empty() {
        std::fs::remove_file(&c.file)?;
    } else {
        write(&c.file, &out)?;
    }
    Ok(true)
}

// --- Shells --------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dialect {
    /// Any POSIX shell.
    Sh,
    /// bash and zsh.
    Bash,
    Fish,
}

/// The start-up files of the shells this user has.
pub fn shell_files(home: &Path) -> Vec<(PathBuf, Dialect)> {
    let login = std::env::var("SHELL").unwrap_or_default();
    let mut v = Vec::new();
    let mut add = |file: &str, wanted: bool| {
        let f = home.join(file);
        if wanted || f.exists() {
            v.push((f, Dialect::Bash));
        }
    };
    add(".zshrc", login.ends_with("zsh"));
    add(".bashrc", login.ends_with("bash"));
    // Terminal.app starts bash as a login shell, which skips .bashrc.
    add(
        ".bash_profile",
        cfg!(target_os = "macos") && login.ends_with("bash"),
    );
    if login.ends_with("fish") || home.join(".config/fish").is_dir() {
        v.push((home.join(".config/fish/conf.d/parda.fish"), Dialect::Fish));
    }
    if v.is_empty() {
        v.push((home.join(".profile"), Dialect::Sh));
    }
    v
}

/// What a shell start-up file gets.
pub struct ShellSetup {
    pub vars: Vec<(&'static str, String)>,
    /// Programs that read no such variable (or stumble over it): typing
    /// their name runs them through `parda run`.
    pub wrap: Vec<&'static str>,
    /// How to call parda.
    pub parda: String,
}

/// The first words of the line that wraps `program`.
fn wrapper(program: &str) -> String {
    format!("function {program} ")
}

fn block(s: &ShellSetup, dialect: Dialect) -> String {
    let mut t = format!(
        "{BEGIN}\n# AI tools started from a terminal go through parda (undo: `parda unprotect`).\n"
    );
    for (k, v) in &s.vars {
        t += &if dialect == Dialect::Fish {
            format!("set -gx {k} \"{v}\"\n")
        } else {
            format!("export {k}=\"{v}\"\n")
        };
    }
    let p = &s.parda;
    for w in &s.wrap {
        let f = wrapper(w);
        // `function name` is not fooled by an alias of the same name.
        t += &match dialect {
            Dialect::Sh => continue,
            Dialect::Bash => format!(
                "{f}{{ if command -v \"{p}\" >/dev/null; then \"{p}\" run {w} \"$@\"; else command {w} \"$@\"; fi; }}\n"
            ),
            Dialect::Fish => format!(
                "{f}; if command -q \"{p}\"; \"{p}\" run {w} $argv; else; command {w} $argv; end; end\n"
            ),
        };
    }
    t + END + "\n"
}

/// Does a start-up file run `program` through parda?
pub fn wraps(file: &Path, program: &str) -> bool {
    has_block(file)
        && read(file)
            .ok()
            .flatten()
            .is_some_and(|t| t.lines().any(|l| l.starts_with(&wrapper(program))))
}

/// `text` without parda's block, and whether there was one.
fn without_block(text: &str) -> (String, bool) {
    let Some(a) = text.find(BEGIN) else {
        return (text.to_string(), false);
    };
    let Some(n) = text[a..].find(END) else {
        return (text.to_string(), false);
    };
    let mut b = a + n + END.len();
    if text[b..].starts_with('\n') {
        b += 1;
    }
    // The empty line put in front of it.
    let head = text[..a].strip_suffix("\n\n").map_or(&text[..a], |h| {
        // Keep the file's own last line break.
        &text[..h.len() + 1]
    });
    (format!("{head}{}", &text[b..]), true)
}

pub fn has_block(file: &Path) -> bool {
    read(file)
        .ok()
        .flatten()
        .is_some_and(|t| t.contains(BEGIN) && t.contains(END))
}

/// Put parda's variables into one shell start-up file.
pub fn shell(
    p: &Paths,
    file: &Path,
    dialect: Dialect,
    setup: &ShellSetup,
) -> anyhow::Result<Wired> {
    let text = read(file)?;
    let old = text.clone().unwrap_or_default();
    let (mut new, _) = without_block(&old);
    if !new.is_empty() {
        if !new.ends_with('\n') {
            new.push('\n');
        }
        new.push('\n');
    }
    new += &block(setup, dialect);
    if new == old {
        return Ok(Wired::Already);
    }
    if text.is_some() && !old.contains(BEGIN) {
        back_up(file, &old);
    }
    remember(
        p,
        Change {
            app: "shell".into(),
            file: file.to_path_buf(),
            previous: None,
            created: text.is_none(),
        },
    )?;
    write(file, &new)?;
    Ok(Wired::Done)
}

fn undo_shell(c: &Change) -> anyhow::Result<bool> {
    let Some(text) = read(&c.file)? else {
        return Ok(false);
    };
    let (new, had) = without_block(&text);
    if !had {
        return Ok(false);
    }
    if c.created && new.trim().is_empty() {
        std::fs::remove_file(&c.file)?;
    } else {
        write(&c.file, &new)?;
    }
    Ok(true)
}

/// Undo the changes made for `apps` (all of them when empty). Returns what
/// was put back; a file that cannot be read stays recorded for a retry.
pub fn undo(
    p: &Paths,
    apps: &[&str],
    proxy: &str,
) -> anyhow::Result<Vec<(Change, anyhow::Result<bool>)>> {
    let all = changes(p)?;
    let (mut keep, mut done) = (Vec::new(), Vec::new());
    for c in all {
        if !apps.is_empty() && !apps.contains(&c.app.as_str()) {
            keep.push(c);
            continue;
        }
        let res = match c.app.as_str() {
            "claude" => undo_claude(&c, proxy),
            "codex" => undo_codex(&c, proxy),
            _ => undo_shell(&c),
        };
        if res.is_err() {
            keep.push(c.clone());
        }
        done.push((c, res));
    }
    save(p, &keep)?;
    Ok(done)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROXY: &str = "http://127.0.0.1:8787";

    fn setup() -> (tempfile::TempDir, Paths, PathBuf) {
        let d = tempfile::tempdir().unwrap();
        let p = Paths::under(d.path().join("parda"));
        let home = d.path().join("home");
        std::fs::create_dir_all(&home).unwrap();
        (d, p, home)
    }

    fn undo_ok(p: &Paths) -> usize {
        let r = undo(p, &[], PROXY).unwrap();
        r.iter().filter(|(_, r)| *r.as_ref().unwrap()).count()
    }

    #[test]
    fn claude_settings_round_trip_exactly() {
        let (_d, p, home) = setup();
        let f = home.join("settings.json");
        let original = "{\n  \"model\": \"opus\",\n  \"env\": {\n    \"FOO\": \"1\"\n  },\n  \"permissions\": {\n    \"allow\": [\n      \"Bash\"\n    ]\n  }\n}\n";
        std::fs::write(&f, original).unwrap();
        assert_eq!(claude(&p, &f, PROXY).unwrap(), Wired::Done);
        assert_eq!(claude_base(&f).as_deref(), Some(PROXY));
        let v: Value = serde_json::from_str(&std::fs::read_to_string(&f).unwrap()).unwrap();
        assert_eq!(v["env"]["FOO"], "1");
        assert_eq!(v["permissions"]["allow"][0], "Bash");
        assert_eq!(claude(&p, &f, PROXY).unwrap(), Wired::Already);
        assert_eq!(undo_ok(&p), 1);
        assert_eq!(std::fs::read_to_string(&f).unwrap(), original);
        assert!(changes(&p).unwrap().is_empty());
    }

    #[test]
    fn a_company_gateway_comes_back_and_new_files_go_away() {
        let (_d, p, home) = setup();
        let f = home.join("a/settings.json");
        assert_eq!(claude(&p, &f, PROXY).unwrap(), Wired::Done);
        assert_eq!(undo_ok(&p), 1);
        assert!(!f.exists(), "parda made it, parda removes it");
        std::fs::write(
            &f,
            r#"{"env": {"ANTHROPIC_BASE_URL": "https://llm.corp.example"}}"#,
        )
        .unwrap();
        claude(&p, &f, PROXY).unwrap();
        assert_eq!(
            changes(&p).unwrap()[0].previous.as_deref(),
            Some("https://llm.corp.example")
        );
        undo_ok(&p);
        assert_eq!(claude_base(&f).as_deref(), Some("https://llm.corp.example"));
    }

    #[test]
    fn a_value_the_user_changed_since_is_left_alone() {
        let (_d, p, home) = setup();
        let f = home.join("settings.json");
        claude(&p, &f, PROXY).unwrap();
        std::fs::write(&f, r#"{"env": {"ANTHROPIC_BASE_URL": "https://mine"}}"#).unwrap();
        assert_eq!(undo_ok(&p), 0);
        assert_eq!(claude_base(&f).as_deref(), Some("https://mine"));
    }

    #[test]
    fn broken_settings_are_not_touched() {
        let (_d, p, home) = setup();
        let f = home.join("settings.json");
        for bad in ["{ not json", "[1]"] {
            std::fs::write(&f, bad).unwrap();
            assert!(claude(&p, &f, PROXY).is_err());
            assert_eq!(std::fs::read_to_string(&f).unwrap(), bad);
        }
        let f = home.join("config.toml");
        std::fs::write(&f, "a = = b").unwrap();
        assert!(codex(&p, &f, PROXY).is_err());
        assert_eq!(std::fs::read_to_string(&f).unwrap(), "a = = b");
        assert!(changes(&p).unwrap().is_empty());
    }

    #[test]
    fn codex_config_keeps_comments_and_tables() {
        let (_d, p, home) = setup();
        let f = home.join("config.toml");
        let original =
            "# my settings\nmodel = \"gpt-5\" # fast\n\n[mcp_servers.x]\ncommand = \"y\"\n";
        std::fs::write(&f, original).unwrap();
        assert_eq!(codex(&p, &f, PROXY).unwrap(), Wired::Done);
        let text = std::fs::read_to_string(&f).unwrap();
        // A key after a table header would belong to that table.
        assert!(text.find("openai_base_url").unwrap() < text.find("[mcp_servers").unwrap());
        assert!(text.contains("# my settings") && text.contains("# fast"));
        assert_eq!(codex_base(&f).as_deref(), Some("http://127.0.0.1:8787/v1"));
        assert_eq!(codex(&p, &f, PROXY).unwrap(), Wired::Already);
        assert_eq!(undo_ok(&p), 1);
        assert_eq!(std::fs::read_to_string(&f).unwrap(), original);
    }

    fn shell_setup(proxy: &str) -> ShellSetup {
        ShellSetup {
            vars: crate::apps::base_urls(proxy),
            wrap: vec!["gemini"],
            parda: "parda".into(),
        }
    }

    #[test]
    fn shell_blocks_go_in_and_out_without_a_trace() {
        let (_d, p, home) = setup();
        let vars = shell_setup(PROXY);
        for original in ["", "alias a=b\n", "alias a=b", "x\n\n", "\n"] {
            let f = home.join(".zshrc");
            std::fs::write(&f, original).unwrap();
            assert_eq!(shell(&p, &f, Dialect::Bash, &vars).unwrap(), Wired::Done);
            assert!(has_block(&f));
            assert_eq!(shell(&p, &f, Dialect::Bash, &vars).unwrap(), Wired::Already);
            // Another port replaces the block, never adds a second one.
            let other = shell_setup("http://127.0.0.1:9999");
            shell(&p, &f, Dialect::Bash, &other).unwrap();
            let t = std::fs::read_to_string(&f).unwrap();
            assert_eq!(t.matches(BEGIN).count(), 1);
            assert!(t.contains("9999") && !t.contains("8787"));
            // The user goes on editing below it.
            std::fs::write(&f, format!("{t}echo later\n")).unwrap();
            assert_eq!(undo_ok(&p), 1);
            let t = std::fs::read_to_string(&f).unwrap();
            assert!(!t.contains("parda"), "{t:?}");
            assert!(t.ends_with("echo later\n"));
            assert!(t.starts_with(original.trim_end()), "{original:?} {t:?}");
        }
    }

    /// Every shell found here reads the block, exports the variables and
    /// sends the wrapped program through parda, even over an alias.
    #[test]
    #[cfg(unix)]
    fn shells_really_read_the_block() {
        use std::os::unix::fs::PermissionsExt;
        let (d, p, home) = setup();
        let bin = d.path().join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        for (name, says) in [("gemini", "REAL"), ("parda", "PARDA")] {
            let f = bin.join(name);
            std::fs::write(&f, format!("#!/bin/sh\necho {says} \"$@\"\n")).unwrap();
            std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let path = format!("{}:/usr/bin:/bin", bin.display());
        for (sh, dialect) in [
            ("sh", Dialect::Sh),
            ("bash", Dialect::Bash),
            ("zsh", Dialect::Bash),
            ("fish", Dialect::Fish),
        ] {
            let f = home.join(format!("rc-{sh}"));
            if dialect == Dialect::Bash {
                std::fs::write(&f, "alias gemini='gemini --x'\n").unwrap();
            }
            shell(&p, &f, dialect, &shell_setup(PROXY)).unwrap();
            assert_eq!(wraps(&f, "gemini"), dialect != Dialect::Sh);
            let script = format!(
                ". '{}'; echo \"$OPENAI_BASE_URL\"; gemini -p 'a  b'",
                f.display()
            );
            let Ok(out) = std::process::Command::new(sh)
                .args(["-c", &script])
                .env("PATH", &path)
                .output()
            else {
                eprintln!("{sh} is not installed");
                continue;
            };
            let out = String::from_utf8(out.stdout).unwrap();
            let want = if dialect == Dialect::Sh {
                "REAL -p a  b"
            } else {
                "PARDA run gemini -p a  b"
            };
            assert_eq!(out, format!("http://127.0.0.1:8787/v1\n{want}\n"), "{sh}");
        }
    }

    #[test]
    #[cfg(unix)]
    fn linked_dotfiles_stay_links() {
        let (_d, p, home) = setup();
        let real = home.join("dotfiles-zshrc");
        std::fs::write(&real, "a\n").unwrap();
        let link = home.join(".zshrc");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        shell(&p, &link, Dialect::Bash, &shell_setup(PROXY)).unwrap();
        assert!(link.symlink_metadata().unwrap().is_symlink());
        assert!(has_block(&real));
        undo_ok(&p);
        assert_eq!(std::fs::read_to_string(&real).unwrap(), "a\n");
    }
}
