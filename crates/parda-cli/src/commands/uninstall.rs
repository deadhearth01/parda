//! `parda uninstall`: everything back as it was, then the program itself.

use std::io::{ErrorKind, IsTerminal};
use std::path::Path;
use std::process::Command;

use anyhow::{Context, bail};
use dialoguer::Confirm;
use parda_daemon::ca_store::ca_cert_path;
use parda_daemon::sysproxy::{Platform, SystemRunner};
use parda_daemon::{Paths, cert_trust, load_config, service};

use super::update::{INSTALL, cargo, source_folder, this_exe};
use super::{paths, protect};

fn sure(question: &str, yes: bool) -> anyhow::Result<bool> {
    if yes {
        return Ok(true);
    }
    if !std::io::stdin().is_terminal() {
        bail!("add --yes to do this without being asked");
    }
    Ok(Confirm::new()
        .with_prompt(question)
        .default(false)
        .interact()?)
}

fn stop(p: &Paths) -> anyhow::Result<()> {
    if service::installed()?.is_some() {
        println!("{}", service::uninstall()?);
    }
    super::start::stop(p)
}

/// Settings, names, stored values, their key and the logs.
fn delete_data(p: &Paths) -> anyhow::Result<()> {
    let config = load_config(p).unwrap_or_default();
    parda_vault::delete_key(&p.data_dir, config.vault.use_keyring)
        .context("deleting the key of the stored values")?;
    if let Some(home) = &p.home {
        // A folder you chose may hold more than parda's files.
        println!("· the key is gone; delete {} yourself", home.display());
        return Ok(());
    }
    for dir in [&p.config_dir, &p.data_dir, &p.log_dir, &p.runtime_dir] {
        match std::fs::remove_dir_all(dir) {
            Ok(()) => println!("✓ deleted {}", dir.display()),
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(e).with_context(|| format!("deleting {}", dir.display())),
        }
    }
    Ok(())
}

/// Did `cargo install` put `exe` where it is?
fn from_cargo(exe: &Path) -> Option<&Path> {
    let root = exe.parent()?.parent()?;
    let list = std::fs::read_to_string(root.join(".crates.toml")).ok()?;
    list.lines()
        .any(|l| l.trim_start().starts_with("\"parda "))
        .then_some(root)
}

fn delete_program(exe: &Path) -> anyhow::Result<()> {
    if let Some(src) = source_folder(exe) {
        println!(
            "· this parda was built from source; delete {} if you like",
            src.display()
        );
        return Ok(());
    }
    if cfg!(windows) {
        // A running program cannot be deleted there.
        match from_cargo(exe) {
            Some(_) => println!("Last step: run `cargo uninstall parda`"),
            None => println!("Last step: delete {}", exe.display()),
        }
        return Ok(());
    }
    // Through cargo, so that it does not think parda is still installed.
    if let Some(root) = from_cargo(exe)
        && let Some(cargo) = cargo()
    {
        let _ = Command::new(cargo)
            .args(["uninstall", "--quiet", "parda", "--root"])
            .arg(root)
            .status();
    }
    match std::fs::remove_file(exe) {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("deleting {}", exe.display())),
    }
    println!("✓ deleted {}", exe.display());
    Ok(())
}

pub fn run(data: bool, yes: bool) -> anyhow::Result<()> {
    let p = paths()?;
    if !sure("Put your AI tools back as they were and remove parda?", yes)? {
        println!("nothing changed");
        return Ok(());
    }
    let data = data
        && sure(
            "Also delete your settings, your names and the stored real values? \
             Tags in old answers can then never be turned back",
            yes,
        )?;
    // While anything still points at parda, the program must stay: without
    // it those tools and sites would not work at all.
    protect::unprotect(&[]).context("parda stays installed until this is solved")?;
    let pem = ca_cert_path(&p);
    if pem.is_file() && cert_trust::is_trusted(&mut SystemRunner, Platform::current(), &pem) {
        super::ca::uninstall(true).context("parda stays installed until this is solved")?;
    }
    stop(&p)?;
    if data {
        delete_data(&p)?;
    }
    delete_program(&this_exe()?)?;
    if !data {
        println!("Kept: your settings, names and stored values, for when you come back.");
        println!("  {}", p.data_dir.display());
    }
    println!("To install parda again:\n  {INSTALL}");
    Ok(())
}
