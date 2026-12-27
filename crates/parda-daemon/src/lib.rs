//! The parda daemon: one process that owns the engine (model, vault, cache),
//! the agent proxy, the clipboard service and the IPC endpoint the CLI and
//! TUI talk to.

pub mod ca_store;
pub mod cert_trust;
pub mod events;
pub mod logging;
pub mod network;
pub mod paths;
mod run;
pub mod service;
pub mod sysproxy;
pub mod system;

/// This build: the version, and the commit when it is known.
pub const VERSION: &str = env!("PARDA_VERSION");
/// The commit this program is built from.
pub const COMMIT: Option<&str> = option_env!("PARDA_COMMIT");

pub use paths::{Paths, load_config, load_rules, patiently, write_private};
pub use run::{Daemon, RunOptions, load_model, run, run_foreground};
