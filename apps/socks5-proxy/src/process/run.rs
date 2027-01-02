//! Orchestration of everything process-wide that must happen before the
//! server tree starts.

use std::future::Future;
use std::hash::{BuildHasher, RandomState};
use std::path::PathBuf;
use std::pin::Pin;
use std::time::Duration;

use anyhow::{Context as _, Result};
use tracing_appender::non_blocking::WorkerGuard;

use tor_socks5::install_crypto_provider;
use tor_socks5::runtime::bind_child_processes_to_self;

use super::apply::{serve_applying, Apply};
use super::logging::init_tracing;
use crate::config::{Config, Loaded};
use tor_socks5_server::{DnsStartupPolicy, Server, ServerError};

/// Process-wide state that must outlive the server run.
pub(crate) struct ServerProcess {
    /// Keeps the non-blocking log writer flushing until dropped.
    _log_guard: WorkerGuard,
    /// Captures per-guard usability events from arti's tracing layer for
    /// the bridge maintenance loop to drain into the health store.
    pub(crate) obs_sink: tor_socks5::runtime::ObservationSink,
    /// The `log` config `init_tracing` was started with. Logging is configured
    /// once per process, so `config_apply` cannot change it without a restart.
    pub(crate) active_log: crate::config::LogConfig,
}

/// Initialise the process for serving: tracing, rustls provider, Job
/// Object binding and the `NO_COLOR` propagation. Call once per process.
pub(crate) fn init_server_process(cfg: &Config) -> ServerProcess {
    let (_log_guard, obs_sink) = init_tracing(cfg);
    install_crypto_provider();
    bind_child_processes_to_self();

    // The PT child (busybox dispatch, re-exec of this same binary) inherits
    // our environment and sets up its own tracing subscriber independently
    // of `cfg.log`. Propagate our own ansi choice via the NO_COLOR
    // convention (https://no-color.org) so a `log.ansi: false` config also
    // silences the child's colored output, not just ours.
    if !cfg.log.ansi {
        std::env::set_var("NO_COLOR", "1");
    }
    ServerProcess {
        _log_guard,
        obs_sink,
        active_log: cfg.log.clone(),
    }
}

/// Delays (seconds) between consecutive retry attempts. A retryable failure
/// (`Bind`/`Startup`) is retried until this list is exhausted: one initial
/// attempt plus one per delay, i.e. up to four attempts total.
const RETRY_DELAYS_SECS: [u64; 3] = [5, 10, 20];

/// Random jitter (milliseconds) added to a retry delay.
fn retry_jitter_ms(attempt_index: usize) -> u64 {
    RandomState::new().hash_one(attempt_index) % 200
}

/// Human-facing diagnostic cap, shared with the service diagnostic writer.
const DETAIL_MAX_CHARS: usize = 240;

fn sanitize_line(text: &str) -> String {
    text.chars()
        .take(DETAIL_MAX_CHARS)
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect()
}

const BOOTSTRAP_CONTEXT: &str = "failed to bootstrap Tor";
const FALLBACK_CAUSE: &str = "initialization failed";

/// Integration-provided graceful shutdown for the lifecycle command
/// listener (desktop only): cancel the server's cancellation token, then
/// return only after the server run loop has actually finished its cleanup
/// (the watch flips once `retry` has returned below).
#[cfg(not(target_os = "android"))]
struct LifecycleStop {
    token: tokio_util::sync::CancellationToken,
    done: tokio::sync::watch::Receiver<bool>,
    /// Set the moment a real STOP/RESTART enters `graceful_stop`. The
    /// owner's teardown reads it to tell a genuine controller command
    /// (whose ack and replacement spawn must still complete) apart from
    /// the server finishing on its own (Ctrl-C, startup failure).
    stop_requested: std::sync::atomic::AtomicBool,
}

#[cfg(not(target_os = "android"))]
impl crate::lifecycle::OwnerHooks for LifecycleStop {
    fn graceful_stop(
        &self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + '_>> {
        let token = self.token.clone();
        let mut done = self.done.clone();
        self.stop_requested
            .store(true, std::sync::atomic::Ordering::SeqCst);
        Box::pin(async move {
            token.cancel();
            // The stop/restart reply (and the controller's wait-for-exit
            // guarantee) hangs off this: resolve only after cleanup finished.
            let _ = done.changed().await;
        })
    }
}

/// Cap on how long teardown waits for a real STOP/RESTART listener to
/// deliver its reply and report its outcome after the done watch flips.
/// Everything the listener still does at that point (reply write,
/// replacement spawn) is bounded by `ipc::STEP_TIMEOUT` plus spawn time;
/// this is a belt-and-braces ceiling well above both.
#[cfg(not(target_os = "android"))]
const LISTENER_ACK_DRAIN: Duration = Duration::from_secs(30);

/// Joins the lifecycle command listener at teardown. A real STOP/RESTART
/// (flagged via [`LifecycleStop::stop_requested`] before it cancels the
/// token, so teardown always observes it after `retry` returned) gets a
/// bounded drain so its ack is written and its outcome is reported;
/// anything else — Ctrl-C/SIGTERM, a startup failure, natural exit — has
/// no client to answer, and awaiting the listener unconditionally would
/// hang the process forever (the listener only exits on a command).
#[cfg(not(target_os = "android"))]
async fn join_command_listener(
    listener: Option<tokio::task::JoinHandle<crate::lifecycle::Outcome>>,
    stop_requested: &std::sync::atomic::AtomicBool,
) -> Option<crate::lifecycle::Outcome> {
    let mut handle = std::pin::pin!(listener?);
    let real_command = stop_requested.load(std::sync::atomic::Ordering::SeqCst);
    let outcome = if real_command {
        match tokio::time::timeout(LISTENER_ACK_DRAIN, handle.as_mut()).await {
            Ok(joined) => joined.ok(),
            Err(_elapsed) => {
                // The ack may already have been written (writes precede
                // the listener's return); do not let a wedged peer hold
                // the process exit hostage.
                tracing::warn!("lifecycle listener did not finish in time; cancelled");
                handle.abort();
                let _ = handle.as_mut().await;
                None
            }
        }
    } else {
        // No real STOP/RESTART ever arrived: cancel and join instead of
        // blocking the exit on a listener that waits for a client.
        handle.abort();
        let _ = handle.as_mut().await;
        None
    };
    match &outcome {
        Some(crate::lifecycle::Outcome::RestartRequested) => {
            tracing::info!("restart: detached replacement spawned; exiting");
        }
        Some(outcome) => tracing::debug!(?outcome, "lifecycle listener finished"),
        None => {}
    }
    outcome
}

#[cfg(not(target_os = "android"))]
use super::readiness::attach as attach_readiness;

/// everything else in the chain collapses to `FALLBACK_CAUSE` so config,
/// bridge or credential text is never reproduced.
const SAFE_STARTUP_CAUSES: [&str; 4] = [
    "global Tor startup timed out",
    "global Tor startup wait timed out",
    "settings preparation recovery timed out",
    "DNS listener exited before reporting startup readiness",
];

/// Secret-safe diagnostic string for a server error. For the retryable
/// `Startup`/`Bind` variants the sanitized anyhow detail of the inner error
/// is used; anything else keeps its top-level message only.
pub(super) fn server_detail(err: &ServerError) -> String {
    match err {
        ServerError::Startup(inner) | ServerError::Bind(inner) => diagnostic_detail(inner),
        _ => sanitize_line(&err.to_string()),
    }
}

/// Secret-safe diagnostic string for an anyhow error: top message only,
/// except for the exact `failed to bootstrap Tor` context, where a sanitized
/// cause (allowlisted SDK startup message, typed io kind/raw code, or the
/// fixed fallback) is appended. Capped at 240 chars, control chars replaced.
pub(crate) fn diagnostic_detail(err: &anyhow::Error) -> String {
    let top = err.to_string();
    if top == BOOTSTRAP_CONTEXT {
        let cause = err
            .chain()
            .skip(1)
            .map(|cause| cause.to_string())
            .find(|msg| SAFE_STARTUP_CAUSES.contains(&msg.as_str()))
            .unwrap_or_else(|| {
                err.chain()
                    .find_map(|cause| cause.downcast_ref::<std::io::Error>())
                    .map(|io| match io.raw_os_error() {
                        Some(code) => format!("io error: {} (raw os error {code})", io.kind()),
                        None => format!("io error: {}", io.kind()),
                    })
                    .unwrap_or_else(|| FALLBACK_CAUSE.to_owned())
            });
        return sanitize_line(&format!("{BOOTSTRAP_CONTEXT}: {cause}"));
    }
    sanitize_line(&top)
}

/// Run `attempt` until it succeeds, the shutdown future resolves, or a
/// non-retryable failure occurs.
///
/// Only `ServerError::Bind` and `ServerError::Startup` are retried, with
/// interruptible backoff delays of 5/10/20 seconds plus small random
/// jitter. If shutdown resolves during an attempt, its result is returned;
/// during a backoff delay, `Ok(())` is returned.
///
/// `attempt` receives the stop signal as `Pin<&mut dyn Future<Output = ()>>`
/// so a single pinned shutdown can be reborrowed per attempt without
/// re-pinning.
pub(super) async fn retry(
    shutdown: impl Future<Output = ()>,
    mut attempt: impl AsyncFnMut(Pin<&mut dyn Future<Output = ()>>) -> Result<(), ServerError>,
) -> Result<(), ServerError> {
    tokio::pin!(shutdown);

    let mut attempt_index = 0usize;
    loop {
        let mut shutdown_consumed = false;
        let last_error;
        {
            let stop = std::pin::pin!(async {
                shutdown.as_mut().await;
                shutdown_consumed = true;
            });
            last_error = match attempt(stop).await {
                Ok(()) => return Ok(()),
                Err(err) => err,
            };
        }

        // `Recovery` describes the previous run's leftover worker group, not
        // the new configuration, so it is retried like `Bind`/`Startup`.
        let retryable = matches!(
            last_error,
            ServerError::Bind(_) | ServerError::Startup(_) | ServerError::Recovery(_)
        );
        if !retryable || shutdown_consumed || attempt_index >= RETRY_DELAYS_SECS.len() {
            return Err(last_error);
        }

        let delay = Duration::from_secs(RETRY_DELAYS_SECS[attempt_index])
            + Duration::from_millis(retry_jitter_ms(attempt_index));
        tracing::warn!(
            attempt = attempt_index + 1,
            retry_in_ms = delay.as_millis() as u64,
            error = server_detail(&last_error),
            "server startup failed; retrying"
        );
        attempt_index += 1;

        let sleep = tokio::time::sleep(delay);
        tokio::pin!(sleep);
        tokio::select! {
            biased;
            () = &mut shutdown => return Ok(()),
            () = &mut sleep => {}
        }
    }
}

#[cfg(not(target_os = "android"))]
fn mcp_jack_bind_error(error: anyhow::Error) -> ServerError {
    // bind also validates configuration and loads credentials.
    if error
        .downcast_ref::<crate::mcp_jack::credentials::DeploymentLockBusy>()
        .is_some()
    {
        ServerError::Startup(error.context("waiting for mcp-jack deployment lock"))
    } else if error.downcast_ref::<std::io::Error>().is_some_and(|io| {
        matches!(
            io.kind(),
            std::io::ErrorKind::AddrInUse | std::io::ErrorKind::AddrNotAvailable
        )
    }) {
        ServerError::Bind(error.context("binding mcp-jack listener"))
    } else {
        ServerError::Config(error.context("initializing mcp-jack endpoint"))
    }
}

#[cfg(not(target_os = "android"))]
fn finish_mcp_jack_attempt(
    result: Result<(), ServerError>,
    failure: Option<anyhow::Error>,
) -> Result<(), ServerError> {
    let Some(endpoint) = failure else {
        return result;
    };
    // Endpoint termination is fatal even if startup concurrently failed.
    // Keep the server chain without copying private details into the log message.
    Err(ServerError::Runtime(match result {
        Ok(()) => endpoint,
        Err(server) => server.into_anyhow().context(endpoint),
    }))
}

/// Load the configuration, initialise the process and run the server until
/// `shutdown` resolves. Startup failures in the bind/startup phases are
/// retried with backoff (see [`retry`]). The log guard is dropped on return,
/// so buffered records are flushed after all startup or shutdown cleanup has
/// completed. The final server error, if any, is logged before the guard is
/// dropped.
pub(crate) async fn run_server_process(
    config_override: Option<PathBuf>,
    upstream_addr: Option<String>,
    upstream_user: Option<String>,
    upstream_pass: Option<String>,
    no_upstream: bool,
    // `true` when an OS service manager owns this process's lifecycle
    // (SCM/systemd): no lifecycle ownership session, launch spec or command
    // listener is set up, since stop/restart is driven by the manager.
    managed: bool,
    shutdown: impl Future<Output = ()>,
) -> Result<()> {
    // The server requires a config path (D-H1): sibling files (users
    // registry, bridge store, DNS cache) resolve from it. With built-in
    // defaults, pin the CLI's conventional config file in the current
    // directory so nothing lands in unexpected places.
    //
    // This load happens *before* ownership acquisition, freshly, in the
    // foreground: a broken config must fail the process without ever
    // taking (or waiting up to the replacement timeout for) the owner
    // lock — otherwise a bad config would evict a live owner from the
    // lock, hold it briefly and then die, and `start` would report a
    // child that grabbed the lock only to exit early.
    let (config_path, config) = match Config::load_with_override(config_override.as_deref())
        .context("loading proxy configuration")?
    {
        Loaded::FromFile { path, config } => (path, config),
        Loaded::Defaults(config) => (
            std::env::current_dir()?.join(crate::service::DEFAULT_CONFIG_FILE),
            config,
        ),
    };

    // ---- lifecycle ownership (desktop only) ------------------------------
    // A restart replacement must take over the previous owner's lock before
    // anything binds; a fresh start becomes the single owner for this config
    // or refuses when another live instance already holds the lock. The
    // session lives behind an `Arc` so the command listener and the
    // readiness publisher can share it; the lock releases when the process
    // exits and the last handle drops.
    #[cfg(not(target_os = "android"))]
    let (owner_session, cancel_token, listener, stop_tx, hooks) = {
        let session = if managed {
            // Service-managed: the manager drives stop/restart; never take
            // the owner lock or serve lifecycle commands.
            None
        } else if std::env::var_os(crate::lifecycle::REPLACE_ENV_VAR).is_some_and(|v| !v.is_empty())
        {
            let cfg = config_override.clone();
            Some(
                tokio::task::spawn_blocking(move || {
                    crate::lifecycle::replacement_acquire(cfg.as_deref())
                })
                .await
                .context("replacement ownership wait")??,
            )
        } else {
            Some(crate::lifecycle::OwnerSession::acquire(
                config_override.as_deref(),
            )?)
        };
        let session = session.map(std::sync::Arc::new);
        // Exit guarantee: the OS owner lock releases only when the process
        // exits and the session's last handle drops. An early drop (after
        // `run_server_process` returns but before the process actually
        // exits) would let another instance grab the lock while this
        // process is still alive. Pin a clone for the *full process
        // lifetime* via a static `OnceLock`: set exactly once (never
        // reused, never touched by tests, which never construct owners)
        // and never read elsewhere — it exists purely to keep the lock
        // handle alive until the process exits.
        if let Some(session) = &session {
            static PROCESS_OWNER: std::sync::OnceLock<
                std::sync::Arc<crate::lifecycle::OwnerSession>,
            > = std::sync::OnceLock::new();
            let _ = PROCESS_OWNER.set(std::sync::Arc::clone(session));
        }
        let token = tokio_util::sync::CancellationToken::new();
        // The launch spec is only needed to serve lifecycle commands; a
        // managed process has no session and must not consult the spec (its
        // failure would abort an otherwise valid service run).
        let spec = if session.is_some() {
            Some(crate::lifecycle::current_launch_spec()?)
        } else {
            None
        };
        let (stop_tx, done_rx) = tokio::sync::watch::channel(false);
        let hooks = std::sync::Arc::new(LifecycleStop {
            token: token.clone(),
            done: done_rx,
            stop_requested: std::sync::atomic::AtomicBool::new(false),
        });
        let listener = match (&session, spec) {
            (Some(session), Some(spec)) => Some(crate::lifecycle::serve_commands(
                session.clone(),
                spec,
                hooks.clone(),
            )?),
            // No session (managed process) means no listener; the spec is
            // likewise absent, so the pairing is always consistent.
            _ => None,
        };
        (session, token, listener, stop_tx, hooks)
    };

    // The server stops on a signal, a lifecycle STOP/RESTART, or natural
    // termination — whichever resolves first.
    #[cfg(not(target_os = "android"))]
    let shutdown = {
        let token = cancel_token.clone();
        async move {
            tokio::select! {
                biased;
                () = shutdown => {}
                () = token.cancelled() => {}
            }
        }
    };

    let process = init_server_process(&config);
    let spawn_log_trimmer = tor_socks5::runtime::spawn_log_trimmer_from_env();
    #[cfg(not(target_os = "android"))]
    let launch = crate::mcp_jack::LaunchOverrides::new(
        upstream_addr.clone(),
        upstream_user.clone(),
        upstream_pass.clone(),
        no_upstream,
    );

    let apply = Apply::default();
    let reload = || {
        Config::load_with_override(Some(&config_path)).map(|loaded| match loaded {
            Loaded::FromFile { config, .. } | Loaded::Defaults(config) => config,
        })
    };
    // One start of the server; `retry` repeats it, a request to apply the saved
    // configuration runs it with that one.
    let attempt = async |config: &Config, stop: Pin<&mut dyn Future<Output = ()>>| {
        #[cfg(target_os = "android")]
        let _apply_attempt = apply.begin_attempt();

        let builder = Server::builder(config.clone())
            .config_path(config_path.clone())
            .observation_sink(process.obs_sink.clone())
            .upstream(
                upstream_addr.clone(),
                upstream_user.clone(),
                upstream_pass.clone(),
            )
            .no_upstream(no_upstream)
            // Keep the CLI's legacy non-fatal DNS listener behavior. Embedded SDK
            // callers default to requiring DNS bind readiness.
            .dns_startup_policy(DnsStartupPolicy::Background)
            .require_auth_for_non_loopback(true);

        #[cfg(not(target_os = "android"))]
        let builder = builder.cancellation_token(cancel_token.clone());

        #[cfg(not(target_os = "android"))]
        let _readiness_watcher =
            attach_readiness(&apply, owner_session.clone(), builder.subscribe())
                .map_err(ServerError::Startup)?;

        #[cfg(not(target_os = "android"))]
        if config.mcp_jack.enabled {
            // Each attempt owns a new listener and the matching SDK watches.
            let mut endpoint = match crate::mcp_jack::bind(
                config.clone(),
                process.active_log.clone(),
                config_path.clone(),
                builder.subscribe(),
                builder.subscribe_metrics(),
                launch.clone(),
                apply.clone(),
            )
            .await
            {
                Ok(endpoint) => endpoint,
                Err(error) => {
                    return Err(mcp_jack_bind_error(error));
                }
            };
            let mut failure = None;
            // Race only the stop signals: run_until must finish worker cleanup.
            let shutdown = async {
                tokio::select! {
                    biased;
                    () = stop => {}
                    result = endpoint.serve() => {
                        failure = Some(match result {
                            Ok(()) => anyhow::anyhow!("mcp-jack endpoint stopped unexpectedly"),
                            Err(error) => error.context("mcp-jack endpoint failed"),
                        });
                    }
                }
            };
            let result = builder.run_until(shutdown).await;
            // Drain every in-flight mcp-jack connection task before the next attempt starts.
            endpoint.shutdown().await;
            return finish_mcp_jack_attempt(result, failure);
        }

        builder.run_until(stop).await
    };
    let result = serve_applying(
        config.clone(),
        &apply,
        shutdown,
        reload,
        async |config: &Config, stop: Pin<&mut dyn Future<Output = ()>>| {
            retry(stop, async |stop: Pin<&mut dyn Future<Output = ()>>| {
                attempt(config, stop).await
            })
            .await
        },
    )
    .await;

    // Lifecycle teardown (desktop only): release the graceful-stop hook —
    // the STOP/RESTART reply waits on it — then cancel/join the command
    // listener, distinguishing a real STOP/RESTART (whose ack and outcome
    // must still complete) from the server finishing on its own. The owner
    // lock releases when this process exits and the session's last handle
    // drops.
    #[cfg(not(target_os = "android"))]
    {
        let _ = stop_tx.send(true);
        let _ = join_command_listener(listener, &hooks.stop_requested).await;
    }

    if let Some(handle) = spawn_log_trimmer {
        handle.abort();
    }

    // Log the final error while the log guard is still alive, so the failure
    // is flushed instead of lost when the guard drops on return.
    match result {
        Ok(()) => Ok(()),
        Err(err) => {
            tracing::error!(
                error = server_detail(&err),
                "proxy server terminated with an error"
            );
            // Preserve the original error verbatim for the caller.
            Err(err.into_anyhow())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::anyhow;
    use std::future::pending;

    fn bind_err(msg: &'static str) -> ServerError {
        ServerError::Bind(anyhow!(msg))
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn mcp_jack_address_conflict_is_retryable_but_invalid_credentials_are_not() {
        let busy = std::io::Error::from(std::io::ErrorKind::AddrInUse);
        assert!(matches!(
            mcp_jack_bind_error(busy.into()),
            ServerError::Bind(_)
        ));
        let lock_busy: anyhow::Error = crate::mcp_jack::credentials::DeploymentLockBusy::new(
            PathBuf::from("deployment.lock"),
            "locked",
        )
        .into();
        assert!(matches!(
            mcp_jack_bind_error(lock_busy),
            ServerError::Startup(_)
        ));
        let invalid = mcp_jack_bind_error(anyhow!("private credential detail"));
        assert!(matches!(invalid, ServerError::Config(_)));
        assert_eq!(server_detail(&invalid), "initializing mcp-jack endpoint");
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn mcp_jack_failure_overrides_retry_without_exposing_inner_details() {
        let endpoint = anyhow!("private detail").context("mcp-jack endpoint failed");
        let error =
            finish_mcp_jack_attempt(Err(bind_err("server failure")), Some(endpoint)).unwrap_err();
        assert!(matches!(error, ServerError::Runtime(_)));
        assert_eq!(server_detail(&error), "mcp-jack endpoint failed");
        assert_eq!(
            error.into_anyhow().root_cause().to_string(),
            "server failure"
        );
        assert!(matches!(
            finish_mcp_jack_attempt(Err(bind_err("busy")), None),
            Err(ServerError::Bind(_))
        ));
    }

    // Teardown must cancel (not wait forever on) a listener that no real
    // STOP/RESTART ever reached: without this the process would hang after
    // Ctrl-C, since the listener only exits on a command.
    #[cfg(not(target_os = "android"))]
    #[tokio::test]
    async fn teardown_cancels_listener_without_a_real_command() {
        let handle =
            tokio::spawn(async { std::future::pending::<crate::lifecycle::Outcome>().await });
        let flag = std::sync::atomic::AtomicBool::new(false);
        let outcome = join_command_listener(Some(handle), &flag).await;
        assert_eq!(outcome, None);
    }

    // A managed (service-owned) process never sets up a command listener, so
    // teardown must treat a `None` handle as an immediate no-op: regression
    // guard that the managed path skips the listener without hanging or
    // touching lifecycle IPC.
    #[cfg(not(target_os = "android"))]
    #[tokio::test]
    async fn managed_process_teardown_skips_absent_listener() {
        let flag = std::sync::atomic::AtomicBool::new(false);
        let outcome = join_command_listener(None, &flag).await;
        assert_eq!(outcome, None);
        assert!(!flag.load(std::sync::atomic::Ordering::SeqCst));
    }

    // A real STOP (flag set by graceful_stop) must be joined and its
    // outcome reported, so the controller's ack survives teardown.
    #[cfg(not(target_os = "android"))]
    #[tokio::test]
    async fn teardown_joins_a_real_stop_and_reports_its_outcome() {
        let handle = tokio::spawn(async { crate::lifecycle::Outcome::Stopped });
        let flag = std::sync::atomic::AtomicBool::new(true);
        let outcome = join_command_listener(Some(handle), &flag).await;
        assert_eq!(outcome, Some(crate::lifecycle::Outcome::Stopped));
    }

    // Paused-time tests: `#[tokio::test(start_paused = true)]` auto-advances
    // the retry sleeps, so the backoff is exercised deterministically and
    // offline, with no real wall-clock waiting and no server involved.
    #[tokio::test(start_paused = true)]
    async fn retries_bind_and_startup_then_succeeds() {
        let mut attempts = 0u32;
        let start = tokio::time::Instant::now();
        let result = retry(pending(), async |_stop| {
            attempts += 1;
            match attempts {
                1 => Err(bind_err("bind failed")),
                2 => Err(ServerError::Startup(anyhow!("startup failed"))),
                _ => Ok(()),
            }
        })
        .await;
        let elapsed = start.elapsed();

        assert!(result.is_ok());
        assert_eq!(attempts, 3);
        // Delays for the two failed attempts: 5s and 10s plus jitter.
        assert!(elapsed >= Duration::from_secs(15));
        assert!(elapsed < Duration::from_secs(16));
    }

    #[tokio::test(start_paused = true)]
    async fn non_retryable_error_is_not_retried() {
        let mut attempts = 0u32;
        let result = retry(pending(), async |_stop| {
            attempts += 1;
            Err::<(), _>(ServerError::Config(anyhow!("bad config")))
        })
        .await;

        assert!(matches!(result, Err(ServerError::Config(_))));
        assert_eq!(attempts, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn shutdown_consumed_returns_actual_error_without_retry() {
        let mut attempts = 0u32;
        let result = retry(async {}, async |stop| {
            attempts += 1;
            stop.await;
            Err(bind_err("real bind failure"))
        })
        .await;

        assert!(matches!(result, Err(ServerError::Bind(_))));
        assert_eq!(attempts, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn retries_are_exhausted_after_four_attempts() {
        let mut attempts = 0u32;
        let start = tokio::time::Instant::now();
        let result = retry(pending(), async |_stop| {
            attempts += 1;
            Err(bind_err("still failing"))
        })
        .await;
        let elapsed = start.elapsed();

        assert!(matches!(result, Err(ServerError::Bind(_))));
        assert_eq!(attempts, 4);
        // Backoff delays: 5 + 10 + 20 seconds plus jitter.
        assert!(elapsed >= Duration::from_secs(35));
        assert!(elapsed < Duration::from_secs(36));
    }

    #[tokio::test(start_paused = true)]
    async fn shutdown_during_backoff_returns_ok() {
        let mut attempts = 0u32;
        let result = retry(tokio::time::sleep(Duration::from_millis(100)), async |_| {
            attempts += 1;
            Err(bind_err("first failure"))
        })
        .await;

        assert!(result.is_ok());
        assert_eq!(attempts, 1);
    }

    // Audit #8: a `Recovery` error describes the previous run's leftover
    // worker group, not the new configuration, so it must be retried with
    // backoff instead of rolling the apply back.
    #[tokio::test(start_paused = true)]
    async fn recovery_error_is_retried_then_succeeds() {
        let mut attempts = 0u32;
        let start = tokio::time::Instant::now();
        let result = retry(pending(), async |_stop| {
            attempts += 1;
            match attempts {
                1 => Err(ServerError::Recovery(anyhow!(
                    "previous server run still retains its blocking-worker group"
                ))),
                _ => Ok(()),
            }
        })
        .await;
        let elapsed = start.elapsed();

        assert!(result.is_ok());
        assert_eq!(attempts, 2);
        // One retry delay: 5 seconds plus jitter.
        assert!(elapsed >= Duration::from_secs(5));
        assert!(elapsed < Duration::from_secs(6));
    }

    // Two different underlying causes under the same bootstrap wrapper must
    // yield different sanitized details, without leaking chain payload text.
    #[test]
    fn bootstrap_wrapper_uses_sanitized_cause() {
        let timeout = anyhow::Error::new(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "tor tunnel wait_bootstrapped: <opaque sdk payload>",
        ))
        .context("global Tor startup timed out")
        .context(BOOTSTRAP_CONTEXT);
        assert_eq!(
            server_detail(&ServerError::Startup(timeout)),
            "failed to bootstrap Tor: global Tor startup timed out"
        );

        let opaque = anyhow!("<config file echo with secret=...>").context(BOOTSTRAP_CONTEXT);
        assert_eq!(
            diagnostic_detail(&opaque),
            "failed to bootstrap Tor: initialization failed"
        );

        let io = anyhow::Error::from(std::io::Error::from_raw_os_error(10048))
            .context(BOOTSTRAP_CONTEXT);
        let detail = diagnostic_detail(&io);
        assert!(detail.starts_with("failed to bootstrap Tor: io error:"));
        assert!(detail.contains("10048"));
    }

    // Non-bootstrap errors keep top message only; config-load failures never
    // expose inner source text that can echo secrets, and long/ctrl input is
    // sanitized and capped.
    #[test]
    fn config_load_failure_stays_top_level_only() {
        let err = anyhow!("socket mode 0777 is group/world writable")
            .context("loading proxy configuration");
        assert_eq!(diagnostic_detail(&err), "loading proxy configuration");

        let secret = anyhow!("users registry secret=hunter2");
        let wrapped = secret.context(BOOTSTRAP_CONTEXT);
        assert_eq!(
            diagnostic_detail(&wrapped),
            "failed to bootstrap Tor: initialization failed"
        );

        let ctrl = "a".repeat(400);
        let long = format!("\u{7}\n{ctrl}");
        let detail = diagnostic_detail(&anyhow!(long));
        assert_eq!(detail.chars().count(), DETAIL_MAX_CHARS);
        assert!(detail.chars().all(|ch| !ch.is_control()));
    }
}
