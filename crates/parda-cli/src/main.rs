//! `parda` — the command-line interface.

mod apps;
mod commands;
mod wire;

use std::io::IsTerminal;

use clap::{CommandFactory, Parser, Subcommand};

const HELP: &str = "\
{about}

Usage: parda [COMMAND]

Everyday
  parda                     the dashboard: watch it work, change settings
  parda protect             find your AI tools and browsers and protect them
  parda apps                which AI tools are protected
  parda on | off            resume or pause protection
  parda run CMD …           run one program protected (`parda run gemini`)
  parda check TEXT          what would be hidden in this text
  parda add NAME            always hide this person
  parda allow TERM          never hide this term

Running it
  parda start | stop | restart | status
  parda doctor              check the installation and explain problems
  parda logs [-f]           what parda has been doing (never your data)
  parda unprotect           put every setting back as it was
  parda update              get the newest version
  parda uninstall           put everything back and remove parda

Text on the command line
  parda redact | restore | scan [TEXT|-] [--json]
  parda paste-safe          paste a filtered version of the clipboard

Full control
  parda config list | get | set | unset | edit
  parda rules show | edit | add-person | allow
  parda model list | pull | use | import
  parda vault stats | wipe | reset
  parda service install | uninstall | status
  parda intercept on | off | status      parda ca create | install | …
  parda env TOOL            print settings for one tool
  parda completions SHELL   tab completion

{options}

`parda COMMAND --help` explains each one.
";

#[derive(Parser)]
#[command(
    name = "parda",
    version = parda_daemon::VERSION,
    about = "parda keeps personal data out of AI: names, contacts, IDs and secrets are \
replaced on this computer before anything is sent, and put back in the answers.",
    help_template = HELP
)]
struct Cli {
    /// No subcommand: the dashboard in a terminal, this help otherwise.
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Run the background daemon in the foreground (used by the service).
    Daemon {
        #[arg(long)]
        no_clipboard: bool,
        #[arg(long)]
        no_proxy: bool,
        #[arg(long)]
        no_hotkey: bool,
        /// Debug logging.
        #[arg(short, long)]
        verbose: bool,
    },
    /// Open the terminal dashboard (also: `parda` alone in a terminal).
    Tui {
        /// Print every tab once as plain text instead (for scripts and bug reports).
        #[arg(long)]
        dump: bool,
    },
    /// Start parda in the background.
    Start,
    /// Stop the running daemon.
    Stop,
    /// Stop and start again (after a setting that needs it).
    Restart,
    /// Find the AI tools on this computer and send their traffic through
    /// parda: coding agents, terminals, browsers and desktop apps.
    Protect {
        /// Only these tools (ids from `parda apps`); all found by default.
        apps: Vec<String>,
        /// Answer yes to every question.
        #[arg(short, long)]
        yes: bool,
        /// Leave browsers and desktop apps out.
        #[arg(long)]
        no_web: bool,
        /// Do not start parda at login.
        #[arg(long)]
        no_service: bool,
    },
    /// Put back every setting `parda protect` changed.
    Unprotect {
        /// Only these tools; everything by default.
        apps: Vec<String>,
    },
    /// Get the newest version. It is built or downloaded beside this one and
    /// takes its place only if it starts.
    Update {
        /// Only say whether there is a newer one.
        #[arg(long)]
        check: bool,
    },
    /// Put every setting back as it was, then remove parda.
    Uninstall {
        /// Also delete your settings, names and the stored real values.
        #[arg(long)]
        data: bool,
        /// Answer yes to every question.
        #[arg(short, long)]
        yes: bool,
    },
    /// List the AI tools on this computer and whether each is protected.
    Apps {
        /// Also list tools that are not installed.
        #[arg(long)]
        all: bool,
        #[arg(long)]
        json: bool,
    },
    /// Run one program with everything it sends to an AI filtered.
    Run {
        /// The program and its arguments.
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },
    /// Show what parda finds in a text and what would be sent instead.
    Check {
        /// The text, or `-` for standard input.
        text: Option<String>,
    },
    /// Always hide this person (short for `parda rules add-person`).
    Add { name: String },
    /// Never hide this term (short for `parda rules allow`).
    Allow { term: String },
    /// Read and change settings.
    #[command(subcommand)]
    Config(ConfigCmd),
    /// Show the log.
    Logs {
        /// Keep printing new lines.
        #[arg(short, long)]
        follow: bool,
        /// How many of the last lines to show.
        #[arg(short = 'n', long, default_value_t = 40)]
        lines: usize,
    },
    /// Print a tab-completion script.
    Completions { shell: clap_complete::Shell },
    /// Turn protection on (the default).
    On,
    /// Pause protection: text is sent unredacted until `parda on`.
    Off,
    /// Show daemon status.
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Redact text (argument or `-` for stdin).
    Redact {
        text: Option<String>,
        #[arg(long)]
        scope: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Put real values back into redacted text.
    Restore {
        text: Option<String>,
        #[arg(long)]
        scope: Option<String>,
    },
    /// List the personal data found in text.
    Scan {
        text: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Paste a redacted version of the clipboard into the focused app.
    PasteSafe,
    /// First-time setup: config, model download, service, agent settings.
    Setup {
        /// Accept defaults without asking.
        #[arg(long)]
        yes: bool,
        /// Model id to use (`none` for rules only).
        #[arg(long)]
        model: Option<String>,
        /// Do not install the login service.
        #[arg(long)]
        no_service: bool,
    },
    /// Check the installation and explain problems.
    Doctor,
    /// Manage ML models.
    #[command(subcommand)]
    Model(ModelCmd),
    /// Inspect or wipe the mapping vault.
    #[command(subcommand)]
    Vault(VaultCmd),
    /// Your own names, terms and allow-list.
    #[command(subcommand)]
    Rules(RulesCmd),
    /// Start parda at login.
    #[command(subcommand)]
    Service(ServiceCmd),
    /// The local root certificate used to protect AI websites and apps.
    #[command(subcommand)]
    Ca(CaCmd),
    /// Filter AI websites and apps: point the system proxy setting at parda.
    #[command(subcommand)]
    Intercept(InterceptCmd),
    /// Print environment settings that route an agent through parda.
    Env {
        /// claude, codex, openai, gemini, shell, or a service (openrouter,
        /// groq, mistral, …; `parda env list` shows them all).
        agent: String,
    },
}

#[derive(Subcommand)]
enum ConfigCmd {
    /// Every setting and its value.
    List {
        #[arg(long)]
        json: bool,
    },
    /// Print one setting (`detect.mode`).
    Get { key: String },
    /// Change one setting; a running parda applies it at once.
    Set { key: String, value: String },
    /// Put one setting back to its default.
    Unset { key: String },
    /// Open the file in $EDITOR.
    Edit,
    /// Where the file is.
    Path,
}

#[derive(Subcommand)]
enum ModelCmd {
    /// Catalog and installed models.
    List,
    /// Download and verify a model.
    Pull { id: String },
    /// Make a model the default (`none` disables the ML tier).
    Use { id: String },
    /// Install a locally exported model directory (with manifest.json).
    Import {
        dir: std::path::PathBuf,
        #[arg(long, default_value = "parda-pii-edge")]
        id: String,
    },
}

#[derive(Subcommand)]
enum VaultCmd {
    /// Mapping counts by scope and kind.
    Stats,
    /// Delete mappings (all, or one scope).
    Wipe {
        #[arg(long)]
        scope: Option<String>,
        #[arg(long)]
        yes: bool,
    },
    /// Delete the vault and its key (use when the key is lost or corrupt).
    Reset {
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Subcommand)]
enum RulesCmd {
    /// Print rules.toml.
    Show,
    /// Open rules.toml in $EDITOR.
    Edit,
    /// Always mask a person (name variants are added automatically).
    AddPerson {
        name: String,
        #[arg(long = "alias")]
        aliases: Vec<String>,
        #[arg(long = "email")]
        emails: Vec<String>,
        #[arg(long = "handle")]
        handles: Vec<String>,
    },
    /// Never mask this exact term.
    Allow { term: String },
}

#[derive(Subcommand)]
enum ServiceCmd {
    Install,
    Uninstall,
    Status,
}

#[derive(Subcommand)]
enum CaCmd {
    /// Create the certificate (kept in parda's data folder, key encrypted).
    Create {
        /// Replace an existing certificate (re-run `parda ca install` afterwards).
        #[arg(long)]
        force: bool,
    },
    /// Print the certificate's path.
    Path,
    /// Trust the certificate for your user (the OS asks you to confirm).
    Install,
    /// Remove it from your trust store (refused while intercept is in use).
    Uninstall {
        /// Remove it even though AI sites sent to parda will then fail to load.
        #[arg(long)]
        force: bool,
    },
    /// Show whether it exists and is trusted.
    Status,
}

#[derive(Subcommand)]
enum InterceptCmd {
    /// Start filtering AI sites (needs a trusted `parda ca`); prints how to undo.
    On,
    /// Put the previous proxy settings back and stop filtering AI sites.
    Off {
        /// The saved settings cannot be read: switch off parda's automatic
        /// proxy setting wherever it is set and move the saved file aside.
        #[arg(long)]
        forget: bool,
    },
    /// Certificate, listener, system proxy and site list (changes nothing).
    Status,
}

fn main() {
    let cli = Cli::parse();
    let Some(command) = cli.command else {
        // `parda` alone: the dashboard for a person at a terminal, the
        // short help for scripts and pipes.
        let result = if std::io::stdin().is_terminal() && std::io::stdout().is_terminal() {
            commands::tui::run(false)
        } else {
            Cli::command().print_help().map_err(anyhow::Error::from)
        };
        if let Err(e) = result {
            eprintln!("parda: {e:#}");
            std::process::exit(1);
        }
        return;
    };
    let result = match command {
        Command::Daemon {
            no_clipboard,
            no_proxy,
            no_hotkey,
            verbose,
        } => commands::daemon::run(!no_proxy, !no_clipboard, !no_hotkey, verbose),
        Command::Tui { dump } => commands::tui::run(dump),
        Command::Start => commands::start::run(),
        Command::Stop => commands::status::stop(),
        Command::Restart => commands::start::restart(),
        Command::Update { check } => commands::update::update(check),
        Command::Uninstall { data, yes } => commands::uninstall::run(data, yes),
        Command::Protect {
            apps,
            yes,
            no_web,
            no_service,
        } => commands::protect::protect(&commands::protect::Options {
            apps,
            yes,
            no_web,
            no_service,
        }),
        Command::Unprotect { apps } => commands::protect::unprotect(&apps),
        Command::Apps { all, json } => commands::protect::list(all, json),
        Command::Run { command } => commands::run::run(&command),
        Command::Check { text } => commands::redact::check(text),
        Command::Add { name } => {
            commands::rules::add_person(name, Vec::new(), Vec::new(), Vec::new())
        }
        Command::Allow { term } => commands::rules::allow(term),
        Command::Config(c) => match c {
            ConfigCmd::List { json } => commands::config::list(json),
            ConfigCmd::Get { key } => commands::config::get(&key),
            ConfigCmd::Set { key, value } => commands::config::set(&key, Some(&value)),
            ConfigCmd::Unset { key } => commands::config::set(&key, None),
            ConfigCmd::Edit => commands::config::edit(),
            ConfigCmd::Path => commands::config::path(),
        },
        Command::Logs { follow, lines } => commands::status::logs(follow, lines),
        Command::Completions { shell } => {
            clap_complete::generate(shell, &mut Cli::command(), "parda", &mut std::io::stdout());
            Ok(())
        }
        Command::On => commands::protection::set(true),
        Command::Off => commands::protection::set(false),
        Command::Status { json } => commands::status::run(json),
        Command::Redact { text, scope, json } => commands::redact::redact(text, scope, json),
        Command::Restore { text, scope } => commands::redact::restore(text, scope),
        Command::Scan { text, json } => commands::redact::scan(text, json),
        Command::PasteSafe => commands::redact::paste_safe(),
        Command::Setup {
            yes,
            model,
            no_service,
        } => commands::setup::run(yes, model, no_service),
        Command::Doctor => commands::doctor::run(),
        Command::Model(m) => match m {
            ModelCmd::List => commands::model::list(),
            ModelCmd::Pull { id } => commands::model::pull(&id),
            ModelCmd::Use { id } => commands::model::use_model(&id),
            ModelCmd::Import { dir, id } => commands::model::import(&dir, &id),
        },
        Command::Vault(v) => match v {
            VaultCmd::Stats => commands::vault::stats(),
            VaultCmd::Wipe { scope, yes } => commands::vault::wipe(scope, yes),
            VaultCmd::Reset { yes } => commands::vault::reset(yes),
        },
        Command::Rules(r) => match r {
            RulesCmd::Show => commands::rules::show(),
            RulesCmd::Edit => commands::rules::edit(),
            RulesCmd::AddPerson {
                name,
                aliases,
                emails,
                handles,
            } => commands::rules::add_person(name, aliases, emails, handles),
            RulesCmd::Allow { term } => commands::rules::allow(term),
        },
        Command::Service(s) => match s {
            ServiceCmd::Install => commands::service::install(),
            ServiceCmd::Uninstall => commands::service::uninstall(),
            ServiceCmd::Status => commands::service::status(),
        },
        Command::Ca(c) => match c {
            CaCmd::Create { force } => commands::ca::create(force),
            CaCmd::Path => commands::ca::path(),
            CaCmd::Install => commands::ca::install(),
            CaCmd::Uninstall { force } => commands::ca::uninstall(force),
            CaCmd::Status => commands::ca::status(),
        },
        Command::Intercept(i) => commands::intercept::with_system(|cx| match i {
            InterceptCmd::On => commands::intercept::on(cx),
            InterceptCmd::Off { forget } => commands::intercept::off_with(cx, forget),
            InterceptCmd::Status => commands::intercept::status(cx),
        }),
        Command::Env { agent } => commands::env::run(&agent),
    };
    if let Err(e) = result {
        eprintln!("parda: {e:#}");
        std::process::exit(1);
    }
}
