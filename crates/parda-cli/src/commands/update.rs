//! `parda update`: the newest version. It is downloaded or built beside the
//! running one and swapped in only once it starts, so parda keeps protecting
//! meanwhile and a failure changes nothing.
//!
//! This is the only time parda asks GitHub for anything, and only when told.

use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, bail};
use parda_core::Config;
use parda_daemon::{COMMIT, VERSION, load_config, network};
use serde_json::Value;

use super::{daemon_client, paths};

pub const INSTALL: &str =
    "cargo install --git https://github.com/deadhearth01/parda parda --locked";
const REPO: &str = "deadhearth01/parda";
const EXE: &str = if cfg!(windows) { "parda.exe" } else { "parda" };

/// Where to ask, and what this program was built from.
struct Origin {
    api: String,
    site: String,
    commit: Option<String>,
}

impl Origin {
    fn new() -> Origin {
        let mut o = Origin {
            api: "https://api.github.com".into(),
            site: "https://github.com".into(),
            commit: COMMIT.map(str::to_string),
        };
        // Tests play GitHub on this computer; a release build has no such door.
        if cfg!(debug_assertions) {
            if let Ok(base) = std::env::var("PARDA_TEST_GITHUB") {
                (o.api, o.site) = (base.clone(), base);
            }
            if let Ok(c) = std::env::var("PARDA_TEST_COMMIT") {
                o.commit = Some(c);
            }
        }
        o
    }
}

#[derive(Debug, PartialEq)]
enum Found {
    /// Nothing newer.
    Newest,
    /// A finished program, by its tag.
    Release { tag: String, changes: Vec<String> },
    /// Newer code without a release: built here.
    Code {
        commit: String,
        changes: Vec<String>,
    },
}

/// `0.2.0` or `v0.2.0` as numbers.
fn number(v: &str) -> Option<[u64; 3]> {
    let mut parts = v.trim_start_matches('v').split('.');
    let mut next = || parts.next()?.parse().ok();
    let n = [next()?, next()?, next()?];
    parts.next().is_none().then_some(n)
}

/// What changed between two commits: the last one, and the titles of the
/// changes. `None` when nothing that goes into the program did.
fn changes(compare: &Value) -> Option<(String, Vec<String>)> {
    let commits = compare["commits"].as_array()?;
    let files = compare["files"].as_array()?;
    let counts = |f: &Value| {
        f["filename"].as_str().is_some_and(|f| {
            f.starts_with("crates/") && !f.contains("/tests/")
                || f.starts_with("vendor/")
                || f.starts_with("Cargo.")
        })
    };
    // GitHub names at most 300 files.
    if commits.is_empty() || files.len() < 300 && !files.iter().any(counts) {
        return None;
    }
    let titles = commits
        .iter()
        .rev()
        .filter_map(|c| c["commit"]["message"].as_str()?.lines().next())
        .filter(|t| !t.starts_with("Merge "))
        .map(str::to_string)
        .collect();
    Some((commits.last()?["sha"].as_str()?.to_string(), titles))
}

fn get(url: &str, config: &Config) -> anyhow::Result<Option<String>> {
    match network::fetch(url, &config.network).context(
        "GitHub cannot be reached (in a company network, set network.proxy and network.extra_ca)",
    )? {
        (200, body) => Ok(Some(body)),
        (404, _) => Ok(None),
        (403 | 429, _) => bail!("GitHub asks to wait a while (too many questions from here)"),
        (code, _) => bail!("GitHub answered {code} to {url}"),
    }
}

fn get_json(url: &str, config: &Config) -> anyhow::Result<Option<Value>> {
    get(url, config)?
        .map(|b| serde_json::from_str(&b).context("GitHub's answer cannot be read"))
        .transpose()
}

fn newest(o: &Origin, config: &Config) -> anyhow::Result<Found> {
    let repo = format!("{}/repos/{REPO}", o.api);
    let compare = |to: &str| -> anyhow::Result<Option<Value>> {
        match &o.commit {
            Some(c) => get_json(&format!("{repo}/compare/{c}...{to}"), config),
            None => Ok(None),
        }
    };
    if let Some(r) = get_json(&format!("{repo}/releases/latest"), config)? {
        let tag = r["tag_name"].as_str().context("a release without a name")?;
        let (new, mine) = (number(tag), number(env!("CARGO_PKG_VERSION")));
        // The same number can still be older code: built before the release.
        let diff = compare(tag)?;
        let diff = diff.as_ref().and_then(changes);
        return Ok(if new > mine || new == mine && diff.is_some() {
            Found::Release {
                tag: tag.to_string(),
                changes: diff.map(|d| d.1).unwrap_or_default(),
            }
        } else {
            Found::Newest
        });
    }
    if let Some(c) = compare("main")? {
        return Ok(match changes(&c) {
            Some((commit, changes)) => Found::Code { commit, changes },
            None => Found::Newest,
        });
    }
    // Built from something GitHub does not know: offer what is there.
    let head = get_json(&format!("{repo}/commits/main"), config)?
        .context("the project is not on GitHub any more")?;
    let commit = head["sha"].as_str().context("a commit without a name")?;
    Ok(Found::Code {
        commit: commit.to_string(),
        changes: Vec::new(),
    })
}

/// The source folder this program was built in, if it was not installed.
pub fn source_folder(exe: &Path) -> Option<PathBuf> {
    exe.ancestors()
        .filter(|a| a.file_name().is_some_and(|n| n == "target"))
        .find_map(|t| t.parent().filter(|p| p.join("Cargo.toml").is_file()))
        .map(Path::to_path_buf)
}

/// This program's own file.
pub fn this_exe() -> anyhow::Result<PathBuf> {
    let exe = std::env::current_exe().context("finding this program")?;
    Ok(exe.canonicalize().unwrap_or(exe))
}

/// The parda that typing `parda` starts, when that is another copy.
pub fn other_copy(exe: &Path) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    let first = std::env::split_paths(&path)
        .map(|d| d.join(EXE))
        .find(|f| f.is_file())?;
    (first.canonicalize().ok()? != exe).then_some(first)
}

/// `cargo`, also when the search path does not have it.
pub fn cargo() -> Option<PathBuf> {
    let home = directories::BaseDirs::new()
        .map(|d| d.home_dir().join(".cargo/bin/cargo"))
        .filter(|c| c.with_extension(std::env::consts::EXE_EXTENSION).is_file());
    [Some(PathBuf::from("cargo")), home]
        .into_iter()
        .flatten()
        .find(|c| {
            Command::new(c)
                .arg("--version")
                .output()
                .is_ok_and(|o| o.status.success())
        })
}

/// Programs parda starts reach the network the way parda does.
fn with_network(c: &mut Command, config: &Config) {
    let n = &config.network;
    if !n.proxy.trim().is_empty() {
        c.env("HTTPS_PROXY", n.proxy.trim());
    }
    if !n.extra_ca.trim().is_empty() {
        c.env("CARGO_HTTP_CAINFO", n.extra_ca.trim())
            .env("CURL_CA_BUNDLE", n.extra_ca.trim());
    }
}

fn run(c: &mut Command, config: &Config, what: &str) -> anyhow::Result<()> {
    with_network(c, config);
    let status = c.status().with_context(|| format!("starting {what}"))?;
    if !status.success() {
        bail!("{what} did not succeed; the parda you have is unchanged");
    }
    Ok(())
}

/// The new program in `dir`.
fn download(o: &Origin, tag: &str, dir: &Path, config: &Config) -> anyhow::Result<()> {
    let (file, mut shell) = if cfg!(windows) {
        let mut c = Command::new("powershell");
        c.args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-File"]);
        ("parda-installer.ps1", c)
    } else {
        ("parda-installer.sh", Command::new("sh"))
    };
    let url = format!("{}/{REPO}/releases/download/{tag}/{file}", o.site);
    let script = get(&url, config)?.with_context(|| format!("{tag} has no {file}"))?;
    let path = dir.join(file);
    std::fs::write(&path, script)?;
    // Only into this folder: no change to the search path or to shell files.
    shell.arg(&path).env("PARDA_UNMANAGED_INSTALL", dir);
    run(&mut shell, config, "the installer")
}

fn build(o: &Origin, commit: &str, dir: &Path, config: &Config) -> anyhow::Result<()> {
    let cargo = cargo().context(
        "there is no finished program to download yet, so parda has to be built here, \
         and that needs Rust: https://rustup.rs",
    )?;
    println!("Building it on this computer. This takes 5 to 10 minutes; parda keeps running.");
    // Else cargo advises adding this passing folder to the search path.
    let path = std::env::var_os("PATH").unwrap_or_default();
    let path = std::iter::once(dir.join("bin")).chain(std::env::split_paths(&path));
    let path = std::env::join_paths(path).ok();
    let features: Vec<&str> = [
        (cfg!(feature = "coreml"), "coreml"),
        (cfg!(feature = "directml"), "directml"),
        (cfg!(feature = "cuda"), "cuda"),
    ]
    .into_iter()
    .filter_map(|(on, f)| on.then_some(f))
    .collect();
    let attempt = |jobs: &[&str]| {
        let mut c = Command::new(&cargo);
        c.args(["install", "--git", &format!("{}/{REPO}", o.site)])
            .args(["--rev", commit, "parda", "--locked", "--root"])
            .arg(dir)
            .args(jobs)
            // A place of its own, so a second attempt goes on from the first.
            .env("CARGO_TARGET_DIR", dir.join("target"));
        if let Some(path) = &path {
            c.env("PATH", path);
        }
        if !features.is_empty() {
            c.args(["--features", &features.join(",")]);
        }
        run(&mut c, config, "the build")
    };
    if attempt(&[]).is_ok() {
        return Ok(());
    }
    // Compiling many pieces at once can take more memory than there is.
    println!("That did not work. Trying once more, one piece at a time, which needs less memory.");
    attempt(&["-j", "1"])
}

/// Put `new` where `exe` is. The running program keeps its old file.
fn swap(new: &Path, exe: &Path) -> anyhow::Result<()> {
    let dir = exe.parent().context("this program has no folder")?;
    let beside = dir.join(format!("{EXE}.new"));
    std::fs::copy(new, &beside).with_context(|| format!("writing into {}", dir.display()))?;
    if cfg!(windows) {
        // A running program can be renamed there, but not replaced.
        let old = dir.join(format!("{EXE}.old"));
        let _ = std::fs::remove_file(&old);
        std::fs::rename(exe, &old)?;
        if let Err(e) = std::fs::rename(&beside, exe) {
            std::fs::rename(&old, exe)?;
            return Err(e).context("putting the new version in place");
        }
        return Ok(());
    }
    std::fs::rename(&beside, exe).context("putting the new version in place")
}

/// Can files be made next to `exe`? Better known before a long build.
fn writable(exe: &Path) -> anyhow::Result<()> {
    let dir = exe.parent().context("this program has no folder")?;
    let probe = dir.join(".parda-update");
    std::fs::write(&probe, "").with_context(|| {
        format!(
            "parda is in {}, where you may not write; update it the way it was installed",
            dir.display()
        )
    })?;
    std::fs::remove_file(&probe)?;
    Ok(())
}

pub fn update(check: bool) -> anyhow::Result<()> {
    let p = paths()?;
    let config = load_config(&p)?;
    let origin = Origin::new();
    let found = newest(&origin, &config)?;
    let (title, changes) = match &found {
        Found::Newest => {
            println!("✓ parda {VERSION} is the newest version");
            return Ok(());
        }
        Found::Release { tag, changes } => {
            (format!("parda {}", tag.trim_start_matches('v')), changes)
        }
        Found::Code { commit, changes } => (
            format!("a newer parda ({})", commit.get(..7).unwrap_or(commit)),
            changes,
        ),
    };
    println!("There is {title}. You have {VERSION}.");
    for c in changes.iter().take(8) {
        println!("  · {c}");
    }
    if changes.len() > 8 {
        println!("  · and {} more", changes.len() - 8);
    }
    if check {
        println!("Install it with `parda update`.");
        return Ok(());
    }
    let exe = this_exe()?;
    if let Some(src) = source_folder(&exe) {
        bail!(
            "this parda was built from source; update it there:\n  cd {} && git pull && cargo build --release -p parda",
            src.display()
        );
    }
    writable(&exe)?;
    p.ensure()?;
    let dir = p.data_dir.join("update");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;
    let done = (|| {
        match &found {
            Found::Release { tag, .. } => download(&origin, tag, &dir, &config)?,
            Found::Code { commit, .. } => build(&origin, commit, &dir, &config)?,
            Found::Newest => {}
        }
        let new = [dir.join("bin").join(EXE), dir.join(EXE)]
            .into_iter()
            .find(|f| f.is_file())
            .context("the new program is missing; the parda you have is unchanged")?;
        let says = Command::new(&new).arg("--version").output();
        let version = match &says {
            Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).trim().to_string(),
            _ => bail!("the new version does not start; the parda you have is unchanged"),
        };
        swap(&new, &exe)?;
        Ok(version)
    })();
    let _ = std::fs::remove_dir_all(&dir);
    println!("✓ {} is installed", done?);
    if !matches!(daemon_client(&p), Ok(None)) {
        let again = Command::new(&exe).arg("restart").status();
        if !again.is_ok_and(|s| s.success()) {
            println!("! it still runs the old version; run `parda restart`");
        }
    }
    if let Some(other) = other_copy(&exe) {
        println!(
            "! typing `parda` starts another copy, {}; delete that one",
            other.display()
        );
    }
    if cfg!(target_os = "macos") && config.vault.use_keyring {
        println!("  macOS may ask if parda may use its key in your keychain: choose Always Allow.");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn versions_compare_as_numbers() {
        assert!(number("v0.10.0") > number("0.9.12"));
        assert_eq!(number("v1.2.3"), number("1.2.3"));
        assert_eq!(number("1.2"), None);
        assert_eq!(number("nightly"), None);
    }

    #[test]
    fn only_changes_to_the_program_count() {
        let cmp = |file: &str| {
            json!({"commits": [{"sha": "a", "commit": {"message": "Merge pull request #1"}},
                               {"sha": "b", "commit": {"message": "fix: x\n\nbody"}}],
                   "files": [{"filename": "README.md"}, {"filename": file}]})
        };
        for f in [
            "crates/parda-cli/src/main.rs",
            "Cargo.lock",
            "vendor/gline-rs/src/lib.rs",
        ] {
            assert_eq!(
                changes(&cmp(f)),
                Some(("b".into(), vec!["fix: x".into()])),
                "{f}"
            );
        }
        for f in [
            "docs/faq.md",
            "crates/parda-cli/tests/everyday.rs",
            "assets/x.svg",
        ] {
            assert_eq!(changes(&cmp(f)), None, "{f}");
        }
        assert_eq!(changes(&json!({"commits": [], "files": []})), None);
    }

    #[test]
    fn the_new_program_takes_the_old_ones_place() {
        let d = tempfile::tempdir().unwrap();
        let (exe, new) = (d.path().join(EXE), d.path().join("fresh"));
        std::fs::write(&exe, "old").unwrap();
        std::fs::write(&new, "new").unwrap();
        writable(&exe).unwrap();
        swap(&new, &exe).unwrap();
        assert_eq!(std::fs::read_to_string(&exe).unwrap(), "new");
        assert!(!d.path().join(format!("{EXE}.new")).exists());
    }

    #[test]
    fn a_program_in_its_source_folder_is_recognised() {
        let d = tempfile::tempdir().unwrap();
        let exe = d.path().join("target/release/parda");
        assert_eq!(source_folder(&exe), None);
        std::fs::write(d.path().join("Cargo.toml"), "").unwrap();
        assert_eq!(source_folder(&exe).as_deref(), Some(d.path()));
        assert_eq!(source_folder(Path::new("/home/me/.cargo/bin/parda")), None);
    }
}
