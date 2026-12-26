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
async fn retry(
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

        let retryable = matches!(last_error, ServerError::Bind(_) | ServerError::Startup(_));
        if !retryable || shutdown_consumed || attempt_index >= RETRY_DELAYS_SECS.len() {
            return Err(last_error);
        }

        let delay = Duration::from_secs(RETRY_DELAYS_SECS[attempt_index])
            + Duration::from_millis(retry_jitter_ms(attempt_index));
        tracing::warn!(
            attempt = attempt_index + 1,
            retry_in_ms = delay.as_millis() as u64,
            error = %last_error,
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
    shutdown: impl Future<Output = ()>,
) -> Result<()> {
    // The server requires a config path (D-H1): sibling files (users
    // registry, bridge store, DNS cache) resolve from it. With built-in
    // defaults, pin the CLI's conventional config file in the current
    // directory so nothing lands in unexpected places.
    let (config_path, config) = match Config::load_with_override(config_override.as_deref())
        .context("loading proxy configuration")?
    {
        Loaded::FromFile { path, config } => (path, config),
        Loaded::Defaults(config) => (
            std::env::current_dir()?.join(crate::service::DEFAULT_CONFIG_FILE),
            config,
        ),
    };
    let process = init_server_process(&config);

    let result = retry(shutdown, async |stop: Pin<&mut dyn Future<Output = ()>>| {
        Server::builder(config.clone())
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
            .run_until(stop)
            .await
    })
    .await;

    // Log the final error while the log guard is still alive, so the failure
    // is flushed instead of lost when the guard drops on return.
    match result {
        Ok(()) => Ok(()),
        Err(err) => {
            tracing::error!(error = %err, "proxy server terminated with an error");
            Err(err.into_anyhow())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::future::pending;

    use anyhow::anyhow;

    fn bind_err(msg: &'static str) -> ServerError {
        ServerError::Bind(anyhow!(msg))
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
}
