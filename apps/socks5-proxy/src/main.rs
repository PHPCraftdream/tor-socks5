#[path = "commands/angel.rs"]
mod angel;
#[path = "fetch/bridges_cmd.rs"]
mod bridges_cmd;
#[path = "commands/cli.rs"]
mod cli;
mod config;
#[path = "commands/config_cmd.rs"]
mod config_cmd;
#[path = "commands/help_cmd.rs"]
mod help_cmd;
/// Local lifecycle core (desktop only): single-owner lock, owner-private
/// state, controller verbs and the owner-side command listener.
#[cfg(not(target_os = "android"))]
#[path = "lifecycle/mod.rs"]
mod lifecycle;
#[cfg(not(target_os = "android"))]
mod mcp_jack;
#[path = "commands/onion/mod.rs"]
mod onion;
#[path = "process/mod.rs"]
mod process;
#[path = "commands/service.rs"]
mod service;
#[path = "commands/users_cli/mod.rs"]
mod users_cli;

use std::io::{self, Write};
use std::process::ExitCode;

use anyhow::{Context, Result};
use clap::Parser;
use tracing::info;

use crate::cli::{Cli, Command};
use crate::users_cli::RpasswordPrompt;

/// Pin 32 worker threads so the console's arti work never starves other tasks
/// (bridge-descriptor fetches were observed to hang on small default pools).
pub(crate) fn build_runtime() -> Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(32)
        .enable_all()
        .build()
        .context("building Tokio runtime")
}

fn main() -> Result<ExitCode> {
    // Ask the console host to interpret ANSI/VT escape sequences. Windows
    // Terminal already does this on its own pty layer, but classic conhost
    // (still what plain `cmd.exe` attaches to on many setups) only does it
    // if an application explicitly turns the flag on — nothing in our
    // logging stack (tracing-subscriber / nu-ansi-term) does this for us,
    // so colored log lines rendered as raw `\x1b[...m` bytes without it.
    // This sets a property of the console *object*, not just our handle, so
    // it also fixes the PT child's (lyrebird's) colored output, since that
    // child inherits and writes to the same console.
    #[cfg(windows)]
    enable_windows_ansi_support();

    // Windows-service dispatch: when the Service Control Manager starts
    // us, the installed image path carries a marker argument. We must
    // hand control to the SCM dispatcher *before* building a Tokio
    // runtime or parsing clap (the marker is not a valid CLI arg). The
    // dispatcher blocks this thread and runs the proxy under SCM control.
    //
    // The panic hook goes in BEFORE the dispatcher: from here on there is
    // no console, so any panic must be persisted to the service diagnostic
    // file or it is lost (the SCM only ever sees the final exit code).
    #[cfg(windows)]
    {
        let marker = std::ffi::OsString::from(service::WINDOWS_SERVICE_RUN_ARG);
        if std::env::args_os().any(|a| a == marker) {
            service::windows_runtime::install_panic_hook();
            return service::windows_runtime::dispatch().map(|()| ExitCode::SUCCESS);
        }
    }

    // Busybox-style dispatch: when arti spawns us as a managed pluggable
    // transport (TOR_PT_MANAGED_TRANSPORT_VER), run the in-process lyrebird
    // PT loop instead of the proxy. Must run before clap parsing (arti passes
    // argv that would blow up the parser) and must never angelise.
    if let Some(result) = tor_socks5::pt::run_if_managed_transport() {
        return result.map(|()| ExitCode::SUCCESS);
    }

    let cli = Cli::parse();

    // Dispatch before building the proxy runtime. Only local commands need
    // proxy configuration; SDK help and management must work without it.
    #[cfg(not(target_os = "android"))]
    if let Some(Command::McpJack { local, args }) = cli.command {
        if let Some(cli::McpJackLocal::ImportCredential { file, out }) = &local {
            mcp_jack::credentials::import_credential(file, out)?;
            return Ok(ExitCode::SUCCESS);
        }
        if let Some(action) = local {
            let config = config::Config::load_with_override(cli.config.as_deref())?.into_config();
            match action {
                cli::McpJackLocal::Init => mcp_jack::credentials::init(&config)?,
                cli::McpJackLocal::Info => mcp_jack::credentials::info(&config)?,
                cli::McpJackLocal::Add {
                    name,
                    out,
                    admin,
                    url,
                } => mcp_jack::credentials::add(&config, &name, &out, admin, url.as_deref())?,
                cli::McpJackLocal::Import {
                    name,
                    public_key,
                    admin,
                    url,
                    enable,
                    #[cfg(feature = "onion-service")]
                    onion,
                } => {
                    let enable = enable.then(|| mcp_jack::credentials::Enable {
                        config_path: config::Config::resolve_path(cli.config.as_deref()),
                        #[cfg(feature = "onion-service")]
                        onion,
                    });
                    mcp_jack::credentials::import(
                        config,
                        &name,
                        &public_key,
                        admin,
                        url.as_deref(),
                        enable,
                    )?;
                }
                cli::McpJackLocal::ImportCredential { .. } => unreachable!("dispatched above"),
                // recover-admin is always an admin credential.
                cli::McpJackLocal::RecoverAdmin { name, out, url } => {
                    mcp_jack::credentials::add(&config, &name, &out, true, url.as_deref())?
                }
            }
            return Ok(ExitCode::SUCCESS);
        }
        // Forwarded help stays verbatim; the local command list is printed
        // alongside it so `tor-socks5 mcp-jack help` covers both halves.
        if matches!(args.as_slice(), [arg] if arg == "help" || arg == "--help") {
            writeln!(io::stdout(), "{}", cli::MCP_JACK_LOCAL_HELP)
                .context("writing mcp-jack local help")?;
        }
        return Ok(ExitCode::from(::mcp_jack::commands::run(
            &args,
            "tor-socks5 mcp-jack",
            &mut std::io::stdout(),
            &mut std::io::stderr(),
        )));
    }

    // `--angel` only applies to the foreground server (the bare invocation).
    // Subcommands (`users`, `bridges`, `service`, `help`, controllers) stay
    // attached to the terminal; `start` detaches the server by itself and must
    // report whether it came up.
    #[cfg(not(target_os = "android"))]
    if cli.angel && cli.command.is_none() {
        // Before forking, warn if the configured log sink is stdout/stderr:
        // the angel redirects both to /dev/null, so those records would be
        // silently lost. This must happen on the *original* stderr (post-fork
        // stderr is /dev/null), so it lives here, before `angel::angelize`.
        // If the config can't be loaded, skip the warning silently — the
        // server startup will surface the real config error.
        #[cfg(all(unix, not(target_os = "android")))]
        {
            warn_on_stdout_stderr_logging(cli.config.as_deref());
            angel::angelize(cli.pid_file.as_deref())?;
        }

        #[cfg(not(unix))]
        {
            anyhow::bail!(
                "--angel is Unix-only; on Windows install as a service instead: \
                 tor-socks5 service install"
            );
        }
    }

    let rt = crate::build_runtime()?;
    rt.block_on(async_main(cli))
}

/// Turn on `ENABLE_VIRTUAL_TERMINAL_PROCESSING` on the process's console, if
/// it has one, so ANSI escape sequences render as color instead of raw
/// bytes. A no-op (not an error) when stderr is redirected to a file/pipe —
/// `GetConsoleMode` simply fails for a non-console handle, which we ignore.
#[cfg(windows)]
fn enable_windows_ansi_support() {
    use windows_sys::Win32::System::Console::{
        GetConsoleMode, GetStdHandle, SetConsoleMode, ENABLE_VIRTUAL_TERMINAL_PROCESSING,
        STD_ERROR_HANDLE,
    };
    // SAFETY: GetStdHandle/GetConsoleMode/SetConsoleMode are plain FFI calls
    // on a well-known standard-handle constant; every return value is
    // checked before use and nothing here dereferences a pointer.
    unsafe {
        let handle = GetStdHandle(STD_ERROR_HANDLE);
        let mut mode = 0u32;
        if GetConsoleMode(handle, &mut mode) != 0 {
            SetConsoleMode(handle, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
        }
    }
}

/// If `log.output` is `stdout` or `stderr`, print a warning to the *original*
/// stderr explaining that angelisation will redirect those to `/dev/null`.
/// No-op for any other sink (file logging survives the angel fork just fine)
/// and on any config-load failure (the server startup owns surfacing that).
#[cfg(all(unix, not(target_os = "android")))]
fn warn_on_stdout_stderr_logging(config_override: Option<&std::path::Path>) {
    use crate::config::{Config, LogOutput};
    let Ok(loaded) = Config::load_with_override(config_override) else {
        return;
    };
    let cfg = loaded.into_config();
    let which = match cfg.log.output {
        LogOutput::Stdout => Some("stdout"),
        LogOutput::Stderr => Some("stderr"),
        LogOutput::File => None,
    };
    if let Some(name) = which {
        eprintln!(
            "warning: --angel detached the process, but log.output is {name} — those records go \
             to /dev/null. Set log.output=file (and log.file=...) in the config to capture angel \
             logs."
        );
    }
}

async fn async_main(cli: Cli) -> Result<ExitCode> {
    match cli.command {
        #[cfg(not(target_os = "android"))]
        Some(Command::McpJack { .. }) => {
            unreachable!("mcp-jack is dispatched before Tokio startup")
        }
        Some(Command::Users { action }) => {
            return users_cli::run(action, cli.config.as_deref(), &mut RpasswordPrompt)
                .map(|()| ExitCode::SUCCESS);
        }
        Some(Command::Bridges { action }) => {
            return bridges_cmd::cmd_bridges(action, cli.config.as_deref())
                .await
                .map(|()| ExitCode::SUCCESS);
        }
        Some(Command::Service { action, user }) => {
            return service::run(action, user, cli.config.as_deref()).map(|()| ExitCode::SUCCESS);
        }
        Some(Command::Config { action }) => {
            return config_cmd::run(action, cli.config.as_deref()).map(|()| ExitCode::SUCCESS);
        }
        #[cfg(feature = "onion-service")]
        Some(Command::Onion { action }) => {
            return crate::onion::commands::run(action, cli.config.as_deref())
                .map(|()| ExitCode::SUCCESS);
        }
        #[cfg(not(target_os = "android"))]
        Some(Command::Start) => return lifecycle_start(cli).await,
        #[cfg(not(target_os = "android"))]
        Some(Command::Stop) => return lifecycle_control("stop", cli.config.as_deref()).await,
        #[cfg(not(target_os = "android"))]
        Some(Command::Restart) => return lifecycle_control("restart", cli.config.as_deref()).await,
        #[cfg(not(target_os = "android"))]
        Some(Command::Status) => return lifecycle_control("status", cli.config.as_deref()).await,
        #[cfg(not(target_os = "android"))]
        Some(Command::Enable { now }) => return lifecycle_autostart(cli, true, now).await,
        #[cfg(not(target_os = "android"))]
        Some(Command::Disable { now }) => return lifecycle_autostart(cli, false, now).await,
        Some(Command::Help { all, topic }) => {
            help_cmd::run(all, topic);
            return Ok(ExitCode::SUCCESS);
        }
        None => {}
    }

    run_foreground(cli).await.map(|()| ExitCode::SUCCESS)
}

/// Environment variable that pins an explicit config path (see the config
/// crate's resolution order). An explicit override — this variable or
/// `--config` — disables the lifecycle first-use template creation.
#[cfg(not(target_os = "android"))]
const CONFIG_ENV_VAR: &str = "TOR_SOCKS5_CONFIG";

/// First-use template creation for the lifecycle verbs (`start` / `status` /
/// `stop` / `restart`): create the template via `Config::load_with_override`
/// only when the *default* path is missing and there is no explicit override
/// (`--config`) and no `TOR_SOCKS5_CONFIG` env override. An existing — even
/// broken — config is never parsed here: `stop`/`status` must work without
/// touching the file, and `start`/`restart` validate explicitly on their own
/// paths. (`enable`/`disable` have their own creation in
/// `lifecycle_autostart` and do not route through this helper.)
#[cfg(not(target_os = "android"))]
fn ensure_first_use_template(config: Option<&std::path::Path>) -> Result<()> {
    if config.is_none()
        && std::env::var_os(CONFIG_ENV_VAR).is_none()
        && !config::Config::resolve_path(None).exists()
    {
        config::Config::load_with_override(None).context("creating default config template")?;
    }
    Ok(())
}

/// Validate the config exactly as `tor-socks5 config check` does: parse via
/// the startup load path, load the users registry (only when auth is
/// enabled) and run the same owner-aware route/pool validation the server
/// applies at startup. Used before a restart bounces a live instance onto
/// the config, so a broken config can never be pushed onto a running one.
#[cfg(not(target_os = "android"))]
fn validate_config_like_check(config_override: Option<&std::path::Path>) -> Result<()> {
    use tor_socks5::auth::UsersConfig;

    let path = config::Config::resolve_path(config_override);
    anyhow::ensure!(
        path.exists(),
        "config {} not found (pass --config <path>)",
        path.display()
    );
    let loaded = config::Config::load_with_override(Some(&path))?;
    let cfg = loaded.into_config();
    let users = if cfg.auth.enabled {
        UsersConfig::load(&UsersConfig::resolve_configured_path(
            &path,
            &cfg.auth.users_file,
        ))
        .context("loading users registry")?
    } else {
        UsersConfig::default()
    };
    tor_socks5_server::validate_config_route_pools(
        &cfg,
        &users,
        &path,
        &tor_socks5_server::PtBinary::Environment,
    )?;
    Ok(())
}

/// The bare foreground server path (no subcommand, or an explicit `start`
/// that found nothing to delegate to): run until Ctrl-C / SIGINT / SIGTERM.
async fn run_foreground(cli: Cli) -> Result<()> {
    let shutdown = async {
        let sig = process::wait_for_signal().await;
        info!(%sig, "shutdown signal received");
    };
    // Service-managed only when the CLI carries the pinned marker (Unix
    // `service install`); a plain foreground run on Android is never managed.
    #[cfg(not(target_os = "android"))]
    let service_managed = cli.service_managed;
    #[cfg(target_os = "android")]
    let service_managed = false;
    process::run_server_process(
        cli.config,
        cli.upstream,
        cli.upstream_user,
        cli.upstream_pass,
        cli.no_upstream,
        service_managed,
        shutdown,
    )
    .await
}

/// `tor-socks5 start` (desktop): launch a detached instance that becomes
/// the lifecycle owner. Own-process only: an installed OS service is never
/// touched here — if a start fails and a service may own this config, the
/// error path advises `tor-socks5 service start`. Idempotent: a live owner
/// (running *or* still starting) makes this a harmless no-op success — the
/// core `lifecycle::start` waits
/// the existing owner out to *genuine* readiness (including a concurrent
/// start's in-progress instance) and reports [`StartOutcome::AlreadyRunning`]
/// only once the `running` record is observed.
#[cfg(not(target_os = "android"))]
async fn lifecycle_start(mut cli: Cli) -> Result<ExitCode> {
    // First use: create the default config template when absent and only
    // under the default resolution (no `--config`, no env override).
    ensure_first_use_template(cli.config.as_deref())?;
    // Forward the launch overrides verbatim; they stay in the child's argv
    // (memory-to-memory) and are never persisted.
    let mut extra_args: Vec<std::ffi::OsString> = Vec::new();
    if let Some(up) = cli.upstream.take() {
        extra_args.push("--upstream".into());
        extra_args.push(up.into());
    }
    if let Some(user) = cli.upstream_user.take() {
        extra_args.push("--upstream-user".into());
        extra_args.push(user.into());
    }
    if let Some(pass) = cli.upstream_pass.take() {
        extra_args.push("--upstream-pass".into());
        extra_args.push(pass.into());
    }
    if cli.no_upstream {
        extra_args.push("--no-upstream".into());
    }

    match lifecycle::status(cli.config.as_deref())? {
        lifecycle::StatusReport::Running { pid, address, .. } => {
            println!(
                "tor-socks5 already running (pid {}, address {})",
                pid,
                address.as_deref().unwrap_or("-")
            );
            return Ok(ExitCode::SUCCESS);
        }
        lifecycle::StatusReport::Starting { .. } => {
            // Core `start` is idempotent against a live owner (the lock is
            // already held, so it reports AlreadyRunning instead of spawning
            // a second instance); delegate to it instead of bailing.
            let report = lifecycle::start(cli.config.as_deref(), &extra_args)?;
            print_start_report(&report);
            return Ok(ExitCode::SUCCESS);
        }
        lifecycle::StatusReport::NotRunning => {}
    }
    let report = match lifecycle::start(cli.config.as_deref(), &extra_args) {
        Ok(report) => report,
        Err(e) => {
            // Start failures advise the OS-service verb: this verb never
            // touches an installed service itself.
            eprintln!(
                "note: if an installed OS service manages this config, \
                 start it with `tor-socks5 service start`"
            );
            return Err(e);
        }
    };
    print_start_report(&report);
    Ok(ExitCode::SUCCESS)
}

/// Print the report of a `lifecycle::start` call (launched or idempotent).
#[cfg(not(target_os = "android"))]
fn print_start_report(report: &lifecycle::StartReport) {
    match &report.outcome {
        lifecycle::StartOutcome::Launched { address } => {
            println!(
                "tor-socks5 started (pid {}, address {}, log: {})",
                report.pid,
                address.as_deref().unwrap_or("-"),
                report
                    .log_path
                    .as_deref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "-".into())
            );
        }
        lifecycle::StartOutcome::AlreadyRunning { address } => {
            println!(
                "tor-socks5 already running (pid {}, address {})",
                report.pid,
                address.as_deref().unwrap_or("-")
            );
        }
    }
}

/// `tor-socks5 enable` / `tor-socks5 disable` (desktop): wire launch at
/// login/boot for the canonical config in use. `enable` initializes the
/// config template before first use where absent (otherwise the lifecycle
/// core refuses an absent config path, and a typo would silently enable
/// nothing); `disable` never creates anything — a missing config means
/// nothing can be registered, so it is a fresh no-op success. Both verbs
/// are idempotent and never start or stop anything unless `--now` is given;
/// the report prints both the config path and the resulting autostart state.
#[cfg(not(target_os = "android"))]
async fn lifecycle_autostart(cli: Cli, enable: bool, now: bool) -> Result<ExitCode> {
    // Canonical config in use, resolved without creating anything.
    // `enable` performs first-use template creation (default path only) so a
    // first `enable` does not silently register nothing; canonicalisation is
    // tolerant of a deleted config, so a `disable` on a fresh install is a
    // no-op success without suppressing errors otherwise.
    if enable {
        ensure_first_use_template(cli.config.as_deref())?;
    }
    let canonical = lifecycle::canonical_config_for(cli.config.as_deref())?;

    if enable {
        lifecycle::autostart::enable(&canonical, &cli)?;
    } else {
        lifecycle::autostart::disable(&canonical)?;
    }

    if now {
        // Explicit opt-in: the only place these verbs touch process state.
        if enable {
            return lifecycle_start(cli).await;
        }
        return lifecycle_control("stop", cli.config.as_deref()).await;
    }

    let on = lifecycle::autostart::enabled(&canonical)?;
    println!("config: {}", canonical.display());
    println!("autostart: {}", if on { "enabled" } else { "disabled" });
    Ok(ExitCode::SUCCESS)
}

/// Controller verbs over a *live lifecycle owner* (`stop` / `restart` /
/// `status`): own-process only. An installed OS service is never queried or
/// acted on here — when no lifecycle instance exists, each verb advises the
/// matching `tor-socks5 service …` verb instead.
///
/// Exit contract: `status` on a not-running instance exits nonzero (a status
/// query must distinguish "running" from "not running" for scripts), and so
/// does `status` on an instance that is still starting (readiness not yet
/// published), while `stop` on a not-running instance is an idempotent
/// success — and creates nothing (no config template, no state).
///
/// `status` always reports which config it inspected and that config's
/// autostart registration — before the instance-state match, so the header
/// appears on every status outcome. When no lifecycle instance exists, the
/// reports state explicitly that an instance left running by a pre-lifecycle
/// binary (one predating the owner lock / command channel) cannot be
/// detected or controlled by these verbs.
#[cfg(not(target_os = "android"))]
const PRE_LIFECYCLE_NOTE: &str = "an instance started by a pre-lifecycle binary (older \
     version without lifecycle support) cannot be detected or controlled here";
/// Shared NotRunning/absent contract for `lifecycle_control`: advise the
/// matching `tor-socks5 service …` verb, never invoke a service manager.
#[cfg(not(target_os = "android"))]
fn absent_instance(action: &str) -> Result<ExitCode> {
    if action == "status" {
        println!("tor-socks5: not running");
        println!("note: {PRE_LIFECYCLE_NOTE}");
        println!(
            "note: if an installed OS service manages this config, \
             check it with `tor-socks5 service status`"
        );
        Ok(ExitCode::FAILURE)
    } else if action == "stop" {
        // Idempotent: stopping a non-running (or absent-config) instance is
        // a no-op success, and nothing is created on this path.
        println!("tor-socks5: not running; nothing to stop");
        println!(
            "note: if an installed OS service manages this config, \
             stop it with `tor-socks5 service stop`"
        );
        Ok(ExitCode::SUCCESS)
    } else {
        anyhow::bail!(
            "no running tor-socks5 instance for this config; \
             start one with `tor-socks5 start` (or, for an installed \
             OS service, `tor-socks5 service start`); {PRE_LIFECYCLE_NOTE}"
        )
    }
}

#[cfg(not(target_os = "android"))]
async fn lifecycle_control(
    action: &'static str,
    config: Option<&std::path::Path>,
) -> Result<ExitCode> {
    // No first-use template here: these verbs must not create anything.
    // `stop` on a missing instance is a no-op, `status` reports the resolved
    // path without parsing, and `restart` on an absent config fails in its
    // own validation with a precise error.

    // A missing config means there is no lifecycle instance for it at all:
    // act absent directly instead of failing inside canonicalisation.
    if action == "status" {
        let resolved = config::Config::resolve_path(config);
        println!("config: {}", resolved.display());
        // Always query, even when the config file itself is deleted:
        // canonicalisation is tolerant of a missing file, so a real
        // canonicalization error surfaces instead of being suppressed.
        let canonical = lifecycle::canonical_config_for(config)?;
        let on = lifecycle::autostart::enabled(&canonical)?;
        println!("autostart: {}", if on { "enabled" } else { "disabled" });
    }

    match lifecycle::status(config)? {
        lifecycle::StatusReport::NotRunning => {
            // Definitely no lifecycle instance: own-process verbs only —
            // never touch an installed OS service, only advise its verb.
            absent_instance(action)
        }
        lifecycle::StatusReport::Starting { pid } if action == "status" => {
            println!("tor-socks5: starting (pid {pid})");
            // Nonzero: the instance exists but has not published
            // readiness — scripts must not treat this as "running".
            Ok(ExitCode::FAILURE)
        }
        lifecycle::StatusReport::Running {
            pid,
            address,
            uptime_secs,
        } if action == "status" => {
            println!(
                "tor-socks5: running (pid {pid}, address {}, uptime {}s)",
                address.as_deref().unwrap_or("-"),
                uptime_secs
            );
            Ok(ExitCode::SUCCESS)
        }
        // An instance that is still starting can be stopped and restarted:
        // a long bootstrap must not leave it out of reach.
        lifecycle::StatusReport::Starting { .. } | lifecycle::StatusReport::Running { .. } => {
            match action {
                "stop" => {
                    lifecycle::stop(config).await?;
                    println!("tor-socks5 stopped");
                    Ok(ExitCode::SUCCESS)
                }
                "restart" => {
                    // Refuse to bounce a live instance onto a broken config:
                    // exactly the `config check` validation, before the bounce.
                    validate_config_like_check(config)?;
                    lifecycle::restart(config).await?;
                    println!("tor-socks5 restarted");
                    Ok(ExitCode::SUCCESS)
                }
                _ => unreachable!("unknown lifecycle controller verb {action}"),
            }
        }
    }
}

#[cfg(test)]
mod runtime_factory_tests {
    use super::build_runtime;

    #[test]
    fn runtime_has_32_workers() {
        assert_eq!(build_runtime().unwrap().metrics().num_workers(), 32);
    }
}
