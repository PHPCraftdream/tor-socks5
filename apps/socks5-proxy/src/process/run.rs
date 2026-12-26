//! Orchestration of everything process-wide that must happen before the
//! server tree starts.

use std::path::PathBuf;

use anyhow::Result;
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

/// Load the configuration, initialise the process and run the server until
/// `shutdown` resolves. The log guard is dropped on return, so buffered
/// records are flushed after all startup or shutdown cleanup has completed.
pub(crate) async fn run_server_process(
    config_override: Option<PathBuf>,
    upstream_addr: Option<String>,
    upstream_user: Option<String>,
    upstream_pass: Option<String>,
    no_upstream: bool,
    shutdown: impl std::future::Future<Output = ()>,
) -> Result<()> {
    // The server requires a config path (D-H1): sibling files (users
    // registry, bridge store, DNS cache) resolve from it. With built-in
    // defaults, pin the CLI's conventional config file in the current
    // directory so nothing lands in unexpected places.
    let (config_path, config) = match Config::load_with_override(config_override.as_deref())? {
        Loaded::FromFile { path, config } => (path, config),
        Loaded::Defaults(config) => (
            std::env::current_dir()?.join(crate::service::DEFAULT_CONFIG_FILE),
            config,
        ),
    };
    let process = init_server_process(&config);

    #[cfg(not(target_os = "android"))]
    let mcp_config = config.mcp.enabled.then(|| config.clone());
    let builder = Server::builder(config)
        .config_path(config_path)
        .observation_sink(process.obs_sink.clone())
        .upstream(upstream_addr, upstream_user, upstream_pass)
        .no_upstream(no_upstream)
        // Keep the CLI's legacy non-fatal DNS listener behavior. Embedded SDK
        // callers default to requiring DNS bind readiness.
        .dns_startup_policy(DnsStartupPolicy::Background);

    #[cfg(not(target_os = "android"))]
    if let Some(config) = mcp_config {
        let endpoint =
            crate::mcp::bind(config, builder.subscribe(), builder.subscribe_metrics()).await?;
        let mut failure = None;
        // Dropping serve closes the endpoint. Never race run_until itself:
        // it must finish startup cancellation and await worker cleanup.
        let stop = async {
            tokio::select! {
                () = shutdown => {}
                result = endpoint.serve() => {
                    failure = Some(match result {
                        Ok(()) => anyhow::anyhow!("MCP endpoint stopped unexpectedly"),
                        Err(error) => error.context("MCP endpoint failed"),
                    });
                }
            }
        };
        let result = builder
            .run_until(stop)
            .await
            .map_err(ServerError::into_anyhow);
        return match (result, failure) {
            (Err(server), Some(endpoint)) => Err(server.context(format!("{endpoint:#}"))),
            (Ok(()), Some(endpoint)) => Err(endpoint),
            (result, None) => result,
        };
    }

    builder
        .run_until(shutdown)
        .await
        .map_err(ServerError::into_anyhow)
}
