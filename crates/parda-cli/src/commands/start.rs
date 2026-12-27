//! `parda start`: the background service, and starting it for other
//! commands that need it.

use std::time::{Duration, Instant};

use parda_daemon::{Paths, VERSION};
use parda_ipc::Request;

use super::{daemon_client, paths, tui};

/// How long a fresh daemon may take to answer (loading a model takes a few
/// seconds on a slow disk).
const READY: Duration = Duration::from_secs(60);

/// Make sure the daemon runs, and that it is this parda: after an update an
/// older one may still be there. Returns true if it had to be started.
pub fn ensure_running(p: &Paths) -> anyhow::Result<bool> {
    if let Some(mut c) = daemon_client(p)? {
        if c.call(Request::Status)?["build"].as_str() == Some(VERSION) {
            return Ok(false);
        }
        println!("An older parda is running; starting this one instead.");
        stop(p)?;
    }
    launch(p)?;
    Ok(true)
}

/// Stop the daemon and wait until it is gone.
pub fn stop(p: &Paths) -> anyhow::Result<()> {
    if daemon_client(p)?.is_none() {
        return Ok(());
    }
    super::status::stop()?;
    let deadline = Instant::now() + Duration::from_secs(20);
    while daemon_client(p).is_ok_and(|c| c.is_some()) {
        if Instant::now() > deadline {
            anyhow::bail!("the running daemon did not stop");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Ok(())
}

fn launch(p: &Paths) -> anyhow::Result<()> {
    let mut child = tui::start_daemon(p)?;
    let deadline = Instant::now() + READY;
    loop {
        // A daemon that is just binding its socket may refuse once.
        if let Ok(Some(_)) = daemon_client(p) {
            return Ok(());
        }
        if let Some(c) = &mut child
            && let Some(status) = c.try_wait()?
        {
            anyhow::bail!(
                "parda stopped at once ({status}); run `parda daemon` to see why, or look in {}",
                p.log_dir.display()
            );
        }
        if Instant::now() > deadline {
            anyhow::bail!(
                "parda was started but does not answer; see the log in {}",
                p.log_dir.display()
            );
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

pub fn run() -> anyhow::Result<()> {
    let p = paths()?;
    if ensure_running(&p)? {
        println!("✓ parda is running in the background");
    } else {
        println!("✓ parda is already running");
    }
    println!("  Protect your AI tools with `parda protect`; watch it work with `parda`.");
    Ok(())
}

pub fn restart() -> anyhow::Result<()> {
    let p = paths()?;
    stop(&p)?;
    launch(&p)?;
    println!("✓ parda restarted");
    Ok(())
}
